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

package history

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/common/promslog"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/pkg/labels"
)

func newTestStore(t *testing.T, retention time.Duration) *Store {
	t.Helper()
	store, err := New(Options{
		DataDir:             t.TempDir(),
		Retention:           retention,
		MaintenanceInterval: time.Hour,
		Logger:              promslog.NewNopLogger(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	return store
}

func testAlertA() AlertSnapshot {
	return AlertSnapshot{
		Fingerprint: "fp-a",
		Labels: map[string]string{
			"alertname": "HighLatency",
			"env":       "prod",
			"instance":  "a-1",
		},
		Annotations: map[string]string{"summary": "high latency"},
		StartsAt:    time.Date(2026, 12, 11, 9, 58, 0, 0, time.UTC),
	}
}

func TestStoreRecordsLifecycleDeliveryAndQueries(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, time.Hour)
	base := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	alertA := testAlertA()
	alertB := AlertSnapshot{
		Fingerprint: "fp-b",
		Labels:      map[string]string{"alertname": "BatchOnly", "env": "test", "instance": "b-1"},
		StartsAt:    base.Add(-time.Minute),
	}
	resolvedA := alertA
	resolvedA.EndsAt = base.Add(5 * time.Minute)

	trigger := store.RecordTriggered(alertA, base)
	require.Equal(t, EventTriggered, trigger.Type)
	require.True(t, trigger.Time.Equal(alertA.StartsAt))

	suppressed := store.RecordStateChange(StateChange{
		Alert:          alertA,
		State:          StateSuppressed,
		SuppressedBy:   []string{"silence-1"},
		SuppressReason: "silence",
		At:             base.Add(time.Minute),
	})
	require.NotNil(t, suppressed)

	require.Nil(t, store.RecordStateChange(StateChange{
		Alert:          alertA,
		State:          StateSuppressed,
		SuppressedBy:   []string{"silence-1"},
		SuppressReason: "silence",
		At:             base.Add(2 * time.Minute),
	}))

	active := store.RecordStateChange(StateChange{
		Alert: alertA, State: StateActive, At: base.Add(2 * time.Minute),
	})
	require.NotNil(t, active)

	delivery := store.RecordDelivery(DeliveryBatch{
		Time: base.Add(3 * time.Minute),
		Delivery: Delivery{
			Receiver: "team", Integration: "webhook", Attempt: 1, Success: true, DurationMS: 12,
		},
		Alerts: []AlertSnapshot{alertA, alertB},
	})
	require.Equal(t, EventNotificationAttempt, delivery.Type)

	resolved := store.RecordResolved(resolvedA, base.Add(6*time.Minute))
	require.True(t, resolved.Time.Equal(resolvedA.EndsAt))

	all, err := store.Query(context.Background(), QueryParams{Limit: 100})
	require.NoError(t, err)
	require.Equal(t, 5, all.Total)
	require.Len(t, all.Records, 5)
	require.True(t, all.Records[0].Time.Before(all.Records[1].Time))

	highLatency := mustMatcher(t, `alertname="HighLatency"`)
	result, err := store.Query(context.Background(), QueryParams{Matchers: []*labels.Matcher{highLatency}, Limit: 100})
	require.NoError(t, err)
	require.Equal(t, 5, result.Total)

	testEnv := mustMatcher(t, `env="test"`)
	result, err = store.Query(context.Background(), QueryParams{Matchers: []*labels.Matcher{testEnv}, Limit: 100})
	require.NoError(t, err)
	require.Equal(t, 1, result.Total)
	require.Equal(t, EventNotificationAttempt, result.Records[0].Type)

	batchMatchers := []*labels.Matcher{
		mustMatcher(t, `alertname="BatchOnly"`),
		mustMatcher(t, `env="test"`),
	}
	result, err = store.Query(context.Background(), QueryParams{Matchers: batchMatchers, Limit: 100})
	require.NoError(t, err)
	require.Equal(t, 1, result.Total)

	timeRange, err := store.Query(context.Background(), QueryParams{
		Start: base.Add(2 * time.Minute),
		End:   base.Add(4 * time.Minute),
		Limit: 100,
	})
	require.NoError(t, err)
	require.Equal(t, 2, timeRange.Total)

	page, err := store.Query(context.Background(), QueryParams{Limit: 2, Offset: 1})
	require.NoError(t, err)
	require.Equal(t, 5, page.Total)
	require.Len(t, page.Records, 2)
	require.Equal(t, EventStateChanged, page.Records[0].Type)
	require.Equal(t, StateSuppressed, page.Records[0].State)
}

func TestStoreRetentionGC(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, time.Hour)
	base := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	alert := testAlertA()
	store.RecordTriggered(alert, base)
	store.RecordDelivery(DeliveryBatch{
		Time:     base.Add(time.Minute),
		Delivery: Delivery{Receiver: "team", Integration: "slack", Attempt: 1, Success: true},
		Alerts:   []AlertSnapshot{alert},
	})

	removed := store.GC(base.Add(2 * time.Hour))
	require.Equal(t, 2, removed)
	result, err := store.Query(context.Background(), QueryParams{})
	require.NoError(t, err)
	require.Empty(t, result.Records)
}

func TestQueryEnforcesConfiguredRetention(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, time.Hour)
	oldAlert := testAlertA()
	oldAlert.StartsAt = time.Now().Add(-2 * time.Hour)
	store.RecordTriggered(oldAlert, time.Now())

	result, err := store.Query(context.Background(), QueryParams{Limit: 10})
	require.NoError(t, err)
	require.Empty(t, result.Records)
}

func TestRecordSuppressedDeduplicatesRepeatedRouteMutes(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, time.Hour)
	alert := testAlertA()
	at := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

	first := store.RecordSuppressed(alert, "team", "group-key", "mute_time_interval", at)
	require.NotNil(t, first)
	require.Nil(t, store.RecordSuppressed(alert, "team", "group-key", "mute_time_interval", at.Add(time.Minute)))
	require.Nil(t, store.RecordSuppressed(alert, "team", "group-key", "mute_time_interval", at.Add(2*time.Minute)))

	store.RecordStateChange(StateChange{Alert: alert, State: StateActive, At: at.Add(3 * time.Minute)})
	again := store.RecordSuppressed(alert, "team", "group-key", "mute_time_interval", at.Add(4*time.Minute))
	require.NotNil(t, again)

	result, err := store.Query(context.Background(), QueryParams{Limit: 100})
	require.NoError(t, err)
	require.Equal(t, 3, result.Total) // two suppression records and one active transition
}

func TestStorePersistenceRestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	alert := testAlertA()

	first, err := New(Options{DataDir: dir, Retention: DefaultRetention, MaintenanceInterval: time.Hour, Logger: promslog.NewNopLogger()})
	require.NoError(t, err)
	first.RecordTriggered(alert, alert.StartsAt)
	first.RecordDelivery(DeliveryBatch{
		Time:     alert.StartsAt.Add(time.Minute),
		Delivery: Delivery{Receiver: "team", Integration: "webhook", Attempt: 1, Success: true, DurationMS: 3},
		Alerts:   []AlertSnapshot{alert},
	})
	require.NoError(t, first.Close())

	second, err := New(Options{DataDir: dir, Retention: DefaultRetention, MaintenanceInterval: time.Hour, Logger: promslog.NewNopLogger()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, second.Close()) })

	result, err := second.Query(context.Background(), QueryParams{Matchers: []*labels.Matcher{mustMatcher(t, `alertname="HighLatency"`)}})
	require.NoError(t, err)
	require.Equal(t, 2, result.Total)
	require.Equal(t, alert.Fingerprint, result.Records[0].Alert.Fingerprint)
	require.Equal(t, EventNotificationAttempt, result.Records[1].Type)
	require.Equal(t, "webhook", result.Records[1].Delivery.Integration)
}

func mustMatcher(t *testing.T, expression string) *labels.Matcher {
	t.Helper()
	matcher, err := labels.ParseMatcher(expression)
	require.NoError(t, err)
	return matcher
}
