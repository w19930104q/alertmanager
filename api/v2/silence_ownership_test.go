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

package v2

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/go-openapi/runtime"
	"github.com/go-openapi/runtime/middleware"
	"github.com/go-openapi/strfmt"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	silence_ops "github.com/prometheus/alertmanager/api/v2/restapi/operations/silence"
	"github.com/prometheus/alertmanager/authz"
	"github.com/prometheus/alertmanager/silence"
	"github.com/prometheus/alertmanager/silence/silencepb"
)

func newOwnershipTestAPI(tb testing.TB, policy *authz.Policy) (*API, *silence.Silences) {
	tb.Helper()
	store, err := silence.New(silence.Options{Metrics: prometheus.NewRegistry()})
	require.NoError(tb, err)
	return &API{
		uptime:       time.Now(),
		silences:     store,
		logger:       promslog.NewNopLogger(),
		silenceAuthz: policy,
	}, store
}

func userRequest(method, target, user string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	if user != "" {
		req.Header.Set("X-Test-User", user)
	}
	return req
}

func writeResponderForTest(t *testing.T, responder middleware.Responder, producer runtime.Producer) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	responder.WriteResponse(w, producer)
	return w
}

func TestSilenceOwnershipAndAuditFields(t *testing.T) {
	policy := authz.NewPolicy("X-Test-User", "X-Test-Role", []string{"admin"})
	api, store := newOwnershipTestAPI(t, policy)
	start := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	end := start.Add(2 * time.Hour)

	t.Run("creator identity is server assigned and returned", func(t *testing.T) {
		silenceModel := createSilence(t, "", "request-creator", start, end)
		params := silence_ops.PostSilencesParams{
			HTTPRequest: userRequest(http.MethodPost, "/api/v2/silences", "alice"),
			Silence:     &silenceModel,
		}
		okResponse, ok := api.postSilencesHandler(params).(*silence_ops.PostSilencesOK)
		require.True(t, ok, "expected 200 response")
		silenceID := okResponse.Payload.SilenceID
		require.NotEmpty(t, silenceID)

		stored, err := store.QueryOne(t.Context(), silence.QIDs(silenceID))
		require.NoError(t, err)
		require.Equal(t, "alice", stored.CreatedBy)
		require.NotNil(t, stored.CreatedAt)
		require.WithinDuration(t, time.Now().UTC(), stored.CreatedAt.AsTime(), 5*time.Second)

		getParams := silence_ops.GetSilenceParams{
			SilenceID:   strfmt.UUID(silenceID),
			HTTPRequest: userRequest(http.MethodGet, "/api/v2/silence/"+silenceID, "alice"),
		}
		getResponse, ok := api.getSilenceHandler(getParams).(*silence_ops.GetSilenceOK)
		require.True(t, ok)
		require.Equal(t, "alice", *getResponse.Payload.CreatedBy)
		require.False(t, getResponse.Payload.CreatedAt.IsZero())
		require.Equal(t, "test", *getResponse.Payload.Comment)
	})

	createdID := ""
	t.Run("alice creates the rule used by ownership checks", func(t *testing.T) {
		silenceModel := createSilence(t, "", "alice", start, end)
		params := silence_ops.PostSilencesParams{
			HTTPRequest: userRequest(http.MethodPost, "/api/v2/silences", "alice"),
			Silence:     &silenceModel,
		}
		okResponse, ok := api.postSilencesHandler(params).(*silence_ops.PostSilencesOK)
		require.True(t, ok)
		createdID = okResponse.Payload.SilenceID
	})

	t.Run("another user cannot update or delete alice rule", func(t *testing.T) {
		updateModel := createSilence(t, createdID, "bob", start, end.Add(time.Hour))
		postParams := silence_ops.PostSilencesParams{
			HTTPRequest: userRequest(http.MethodPost, "/api/v2/silences", "bob"),
			Silence:     &updateModel,
		}
		forbidden, ok := api.postSilencesHandler(postParams).(*silence_ops.PostSilencesForbidden)
		require.True(t, ok)
		w := writeResponderForTest(t, forbidden, runtime.TextProducer())
		require.Equal(t, http.StatusForbidden, w.Code)
		require.Contains(t, w.Body.String(), "only the silence creator or an administrator")

		deleteParams := silence_ops.DeleteSilenceParams{
			SilenceID:   strfmt.UUID(createdID),
			HTTPRequest: userRequest(http.MethodDelete, "/api/v2/silence/"+createdID, "bob"),
		}
		deleteForbidden, ok := api.deleteSilenceHandler(deleteParams).(*silence_ops.DeleteSilenceForbidden)
		require.True(t, ok)
		w = writeResponderForTest(t, deleteForbidden, runtime.TextProducer())
		require.Equal(t, http.StatusForbidden, w.Code)

		stored, err := store.QueryOne(t.Context(), silence.QIDs(createdID))
		require.NoError(t, err)
		require.Equal(t, "alice", stored.CreatedBy)
		require.Equal(t, end, stored.EndsAt.AsTime())
		require.Equal(t, silence.SilenceStatePending, silence.StateFromProtoAt(stored, time.Now()))
	})

	t.Run("administrator can update and delete any rule while preserving creator", func(t *testing.T) {
		before, err := store.QueryOne(t.Context(), silence.QIDs(createdID))
		require.NoError(t, err)
		originalCreatedAt := before.CreatedAt.AsTime()

		updateModel := createSilence(t, createdID, "administrator", start, end.Add(2*time.Hour))
		postParams := silence_ops.PostSilencesParams{
			HTTPRequest: userRequest(http.MethodPost, "/api/v2/silences", "admin"),
			Silence:     &updateModel,
		}
		_, ok := api.postSilencesHandler(postParams).(*silence_ops.PostSilencesOK)
		require.True(t, ok)

		updated, err := store.QueryOne(t.Context(), silence.QIDs(createdID))
		require.NoError(t, err)
		require.Equal(t, "alice", updated.CreatedBy)
		require.Equal(t, originalCreatedAt, updated.CreatedAt.AsTime())

		deleteParams := silence_ops.DeleteSilenceParams{
			SilenceID:   strfmt.UUID(createdID),
			HTTPRequest: userRequest(http.MethodDelete, "/api/v2/silence/"+createdID, "admin"),
		}
		_, ok = api.deleteSilenceHandler(deleteParams).(*silence_ops.DeleteSilenceOK)
		require.True(t, ok)

		expired, err := store.QueryOne(t.Context(), silence.QIDs(createdID))
		require.NoError(t, err)
		require.Equal(t, silence.SilenceStateExpired, silence.StateFromProtoAt(expired, time.Now()))
	})

	t.Run("write without identity is rejected when policy enforces ownership", func(t *testing.T) {
		silenceModel := createSilence(t, "", "anonymous", start, end)
		params := silence_ops.PostSilencesParams{
			HTTPRequest: httptest.NewRequest(http.MethodPost, "/api/v2/silences", nil),
			Silence:     &silenceModel,
		}
		_, ok := api.postSilencesHandler(params).(*silence_ops.PostSilencesForbidden)
		require.True(t, ok)
	})
}

func TestSilenceCreatedByFilter(t *testing.T) {
	t.Parallel()

	api, store := newOwnershipTestAPI(t, nil)
	now := time.Now().UTC()
	for i, creator := range []string{"alice", "bob", "alice"} {
		created := &silencepb.Silence{
			CreatedBy: creator,
			Comment:   "filter test",
			MatcherSets: []*silencepb.MatcherSet{{Matchers: []*silencepb.Matcher{{
				Type: silencepb.Matcher_EQUAL, Name: "job", Pattern: "filter-" + strconv.Itoa(i),
			}}}},
			StartsAt: timestamppb.New(now.Add(time.Hour)),
			EndsAt:   timestamppb.New(now.Add(2 * time.Hour)),
		}
		require.NoError(t, store.Set(t.Context(), created))
	}

	creator := "alice"
	params := silence_ops.NewGetSilencesParams()
	params.CreatedBy = &creator
	params.HTTPRequest = httptest.NewRequest(http.MethodGet, "/api/v2/silences?createdBy=alice", nil)
	response, ok := api.getSilencesHandler(params).(*silence_ops.GetSilencesOK)
	require.True(t, ok)
	require.Len(t, response.Payload, 2)
	for _, sil := range response.Payload {
		require.Equal(t, "alice", *sil.CreatedBy)
	}
}

func TestSilenceListTenThousandLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("performance acceptance test runs only in full test mode")
	}

	api, store := newOwnershipTestAPI(t, nil)
	now := time.Now().UTC()
	for i := range 10000 {
		created := &silencepb.Silence{
			CreatedBy: "perf-user",
			Comment:   "ten thousand rules",
			MatcherSets: []*silencepb.MatcherSet{{Matchers: []*silencepb.Matcher{{
				Type: silencepb.Matcher_EQUAL, Name: "job", Pattern: "perf-" + strconv.Itoa(i),
			}}}},
			StartsAt:  timestamppb.New(now.Add(-time.Minute)),
			EndsAt:    timestamppb.New(now.Add(time.Hour)),
			UpdatedAt: timestamppb.New(now),
		}
		require.NoError(t, store.Set(t.Context(), created))
	}

	params := silence_ops.NewGetSilencesParams()
	params.HTTPRequest = httptest.NewRequest(http.MethodGet, "/api/v2/silences", nil)
	started := time.Now()
	responder := api.getSilencesHandler(params)
	response, ok := responder.(*silence_ops.GetSilencesOK)
	require.True(t, ok)
	require.Len(t, response.Payload, 10000)

	w := httptest.NewRecorder()
	response.WriteResponse(w, runtime.JSONProducer())
	require.Equal(t, http.StatusOK, w.Code)
	require.Less(t, time.Since(started), time.Second, "10k silence list query exceeded one second")
}

func BenchmarkGetSilencesHandlerTenThousand(b *testing.B) {
	api, store := newOwnershipTestAPI(b, nil)
	now := time.Now().UTC()
	for i := range 10000 {
		created := &silencepb.Silence{
			CreatedBy: "perf-user",
			Comment:   "ten thousand rules",
			MatcherSets: []*silencepb.MatcherSet{{Matchers: []*silencepb.Matcher{{
				Type: silencepb.Matcher_EQUAL, Name: "job", Pattern: "perf-" + strconv.Itoa(i),
			}}}},
			StartsAt:  timestamppb.New(now.Add(-time.Minute)),
			EndsAt:    timestamppb.New(now.Add(time.Hour)),
			UpdatedAt: timestamppb.New(now),
		}
		require.NoError(b, store.Set(b.Context(), created))
	}

	params := silence_ops.NewGetSilencesParams()
	params.HTTPRequest = httptest.NewRequest(http.MethodGet, "/api/v2/silences", nil)
	b.ResetTimer()
	for b.Loop() {
		if _, ok := api.getSilencesHandler(params).(*silence_ops.GetSilencesOK); !ok {
			b.Fatal("expected successful silence list response")
		}
	}
}
