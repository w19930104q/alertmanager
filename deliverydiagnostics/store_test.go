// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package deliverydiagnostics

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestStoreRecordsAndPaginates(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 11, 1, 2, 3, 0, time.UTC)
	store := NewStore()
	store.now = func() time.Time { return now }
	store.SetReceivers([]string{"team-c", "team-a", "team-b"})

	store.RecordSuccess(context.Background(), "team-a")
	now = now.Add(time.Second)
	store.RecordFailure(context.Background(), "team-a", errors.New("first failure"))
	now = now.Add(time.Second)
	store.RecordFailure(context.Background(), "team-b", errors.New("second failure"))
	now = now.Add(time.Second)
	store.RecordSuccess(context.Background(), "team-b")
	now = now.Add(time.Second)
	store.RecordSuccess(context.Background(), "team-c")

	firstPage, err := store.Query(context.Background(), "", 2)
	require.NoError(t, err)
	require.Len(t, firstPage.Items, 2)
	require.Equal(t, "team-a", firstPage.Items[0].ReceiverName)
	require.Equal(t, uint64(1), firstPage.Items[0].SuccessCount)
	require.Equal(t, uint64(1), firstPage.Items[0].FailureCount)
	require.Equal(t, "first failure", firstPage.Items[0].LastErrorSummary)
	require.Equal(t, time.Date(2026, 12, 11, 1, 2, 4, 0, time.UTC), firstPage.Items[0].LastErrorAt)
	require.Equal(t, "team-b", firstPage.Items[1].ReceiverName)
	require.Equal(t, uint64(1), firstPage.Items[1].SuccessCount)
	require.Equal(t, uint64(1), firstPage.Items[1].FailureCount)

	secondPage, err := store.Query(context.Background(), firstPage.NextCursor, 2)
	require.NoError(t, err)
	require.Len(t, secondPage.Items, 1)
	require.Equal(t, "team-c", secondPage.Items[0].ReceiverName)
	require.Empty(t, secondPage.NextCursor)

	decodedCursor, err := url.QueryUnescape(firstPage.NextCursor)
	require.NoError(t, err)
	require.Equal(t, "team-b", decodedCursor)
}

func TestStoreConcurrentAccess(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.SetReceivers([]string{"receiver"})
	ctx := context.Background()
	type secretConfig struct {
		Secret string
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 1000 {
			store.RecordSuccess(ctx, "receiver")
			store.RecordFailure(ctx, "receiver", errors.New("https://example.test/private?token=secret"))
			store.AddConfigSecrets(secretConfig{Secret: "another-secret"})
		}
	}()

	for range 1000 {
		_, err := store.Query(ctx, "", 10)
		require.NoError(t, err)
	}
	<-done

	page, err := store.Query(ctx, "", 10)
	require.NoError(t, err)
	require.Len(t, page.Items, 1)
	require.Equal(t, uint64(1000), page.Items[0].SuccessCount)
	require.Equal(t, uint64(1000), page.Items[0].FailureCount)
	require.NotContains(t, page.Items[0].LastErrorSummary, "secret")
}

func TestStoreSetReceiversPreservesMatchingCounters(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.SetReceivers([]string{"kept", "removed"})
	store.RecordSuccess(context.Background(), "kept")
	store.RecordFailure(context.Background(), "removed", errors.New("failure"))

	store.SetReceivers([]string{"kept", "added"})

	page, err := store.Query(context.Background(), "", 10)
	require.NoError(t, err)
	require.Len(t, page.Items, 2)
	require.Equal(t, "added", page.Items[0].ReceiverName)
	require.Zero(t, page.Items[0].SuccessCount)
	require.Zero(t, page.Items[0].FailureCount)
	require.Equal(t, "kept", page.Items[1].ReceiverName)
	require.Equal(t, uint64(1), page.Items[1].SuccessCount)
}

func TestSanitizeRemovesSensitiveValues(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.AddConfigSecrets(struct{ Token string }{Token: "configured-secret"})

	message := store.sanitizer.Sanitize(`
		post "https://user:password@hook.example/private?token=query-secret": authorization: header-secret
		apiKey=inline-secret; configured-secret; control\x00character
	`)

	require.NotContains(t, message, "password")
	require.NotContains(t, message, "query-secret")
	require.NotContains(t, message, "private")
	require.NotContains(t, message, "header-secret")
	require.NotContains(t, message, "inline-secret")
	require.NotContains(t, message, "configured-secret")
	require.NotContains(t, message, "header")
	require.Contains(t, message, "https://hook.example")
	require.Contains(t, message, "<redacted>")
	require.NotContains(t, message, "\x00")
	require.Contains(t, message, "control")
	require.Contains(t, message, "character")
}

func TestAddConfigSecrets(t *testing.T) {
	t.Parallel()

	type headerConfig struct {
		Secrets []string
	}
	type nestedConfig struct {
		Token      string
		Password   *string
		PlainValue string
		Header     headerConfig
	}
	type testConfig struct {
		WebhookURL   url.URL
		Integrations []nestedConfig
	}

	password := "nested-password"
	store := NewStore()
	store.AddConfigSecrets(testConfig{
		WebhookURL: url.URL{Scheme: "https", Host: "hook.example", Path: "/secret-path"},
		Integrations: []nestedConfig{
			{Token: "token-value", Password: &password, PlainValue: "visible-value", Header: headerConfig{Secrets: []string{"header-secret"}}},
		},
	})

	summary := store.sanitizer.Sanitize("token-value nested-password header-secret https://hook.example/secret-path visible-value")
	require.Contains(t, summary, "visible")
	require.NotContains(t, summary, "token-value")
	require.NotContains(t, summary, "nested-password")
	require.NotContains(t, summary, "header-secret")
	require.NotContains(t, summary, "/secret-path")
}

func TestSanitizeTruncatesLongSummary(t *testing.T) {
	t.Parallel()

	summary := NewStore().sanitizer.Sanitize(strings.Repeat("x", maxErrorSummaryLength+10))
	require.Len(t, summary, maxErrorSummaryLength)
	require.True(t, strings.HasSuffix(summary, "..."))
}

func TestSanitizeSecretKeyVariants(t *testing.T) {
	t.Parallel()

	summary := NewStore().sanitizer.Sanitize("api-key=first api_key: second X-API-Key: third")

	require.NotContains(t, summary, "first")
	require.NotContains(t, summary, "second")
	require.NotContains(t, summary, "third")
	require.Contains(t, summary, "<redacted>")
}

func TestQueryRejectsInvalidInput(t *testing.T) {
	t.Parallel()

	store := NewStore()
	_, err := store.Query(context.Background(), "", 0)
	require.ErrorContains(t, err, "limit must be greater than zero")

	_, err = store.Query(context.Background(), "%zz", 10)
	require.ErrorContains(t, err, "invalid cursor")
}
