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

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/model"
	"github.com/prometheus/common/promslog"
	"github.com/prometheus/common/route"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/auth"
	"github.com/prometheus/alertmanager/dispatch"
	"github.com/prometheus/alertmanager/eventrecorder"
	"github.com/prometheus/alertmanager/featurecontrol"
	"github.com/prometheus/alertmanager/httpserver"
	"github.com/prometheus/alertmanager/provider/mem"
	"github.com/prometheus/alertmanager/silence"
)

const (
	testAPIAuthAdminPassword  = "api-admin-secret"
	testAPIAuthViewerPassword = "api-viewer-secret"
)

type authTestHarness struct {
	api      *API
	mux      http.Handler
	logs     *bytes.Buffer
	reloadCh chan chan error
	prefix   string
}

func newAuthTestHarness(t *testing.T, authenticator *auth.Authenticator) *authTestHarness {
	return newAuthTestHarnessWithPrefix(t, authenticator, "/")
}

func newAuthTestHarnessWithPrefix(t *testing.T, authenticator *auth.Authenticator, routePrefix string) *authTestHarness {
	t.Helper()

	registry := prometheus.NewRegistry()
	store, err := silence.New(silence.Options{Metrics: registry})
	require.NoError(t, err)

	alerts, err := mem.NewAlerts(
		context.Background(),
		time.Hour,
		0,
		nil,
		promslog.NewNopLogger(),
		eventrecorder.NopRecorder(),
		registry,
		featurecontrol.NoopFlags{},
	)
	require.NoError(t, err)
	t.Cleanup(alerts.Close)

	groupFunc := func(context.Context, func(*dispatch.Route) bool, dispatch.AlertFilter) (dispatch.AlertGroups, map[model.Fingerprint][]string, error) {
		return dispatch.AlertGroups{}, map[model.Fingerprint][]string{}, nil
	}

	logs := &bytes.Buffer{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	requestDuration := prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name: "test_management_http_request_duration_seconds",
			Help: "Test request duration.",
		},
		[]string{"handler", "method", "code"},
	)
	api, err := New(Options{
		Alerts:          alerts,
		Silences:        store,
		GroupFunc:       groupFunc,
		Auth:            authenticator,
		Logger:          logger,
		Registry:        registry,
		RequestDuration: requestDuration,
	})
	require.NoError(t, err)

	router := route.New()
	if routePrefix != "/" {
		router = router.WithPrefix(routePrefix)
	}
	reloadCh := make(chan chan error, 1)
	httpserver.Register(router, reloadCh)
	mux := api.Register(router, routePrefix)

	return &authTestHarness{api: api, mux: mux, logs: logs, reloadCh: reloadCh, prefix: routePrefix}
}

func newAPITestAuthenticator(t *testing.T) *auth.Authenticator {
	t.Helper()
	a, err := auth.NewAuthenticator(auth.Config{
		Users: []auth.UserConfig{
			{Username: "admin", Role: "admin", Password: testAPIAuthAdminPassword},
			{Username: "viewer", Role: "viewer", Password: testAPIAuthViewerPassword},
		},
	})
	require.NoError(t, err)
	return a
}

func (h *authTestHarness) do(t *testing.T, method, target string, body any, username, password string) *httptest.ResponseRecorder {
	t.Helper()

	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(data)
	}
	req := httptest.NewRequest(method, target, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if username != "" {
		req.SetBasicAuth(username, password)
	}
	recorder := httptest.NewRecorder()
	h.mux.ServeHTTP(recorder, req)
	return recorder
}

func validSilenceBody(id, comment string, now time.Time) map[string]any {
	return map[string]any{
		"id":        id,
		"comment":   comment,
		"createdBy": "request-body-user",
		"startsAt":  now.UTC().Format(time.RFC3339),
		"endsAt":    now.Add(2 * time.Hour).UTC().Format(time.RFC3339),
		"matchers": []map[string]any{
			{"name": "alertname", "value": "auth-test", "isRegex": false, "isEqual": true},
		},
	}
}

func decodeSilenceIDs(t *testing.T, recorder *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	var silences []map[string]any
	require.NoError(t, json.NewDecoder(recorder.Body).Decode(&silences))
	return silences
}

func TestManagementAPIAuthenticationAndRoles(t *testing.T) {
	h := newAuthTestHarness(t, newAPITestAuthenticator(t))
	now := time.Now()

	t.Run("write requires credentials", func(t *testing.T) {
		rec := h.do(t, http.MethodPost, "/api/v2/silences", validSilenceBody("", "anonymous", now), "", "")
		require.Equal(t, http.StatusUnauthorized, rec.Code)
		require.Contains(t, rec.Body.String(), "authentication_required")
	})

	t.Run("viewer is read-only", func(t *testing.T) {
		rec := h.do(t, http.MethodPost, "/api/v2/silences", validSilenceBody("", "viewer-write", now), "viewer", testAPIAuthViewerPassword)
		require.Equal(t, http.StatusForbidden, rec.Code)
		require.Contains(t, rec.Body.String(), "forbidden")

		rec = h.do(t, http.MethodGet, "/api/v2/silences", nil, "viewer", testAPIAuthViewerPassword)
		require.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("admin creates silence and server records authenticated actor", func(t *testing.T) {
		rec := h.do(t, http.MethodPost, "/api/v2/silences", validSilenceBody("", "admin-created", now), "admin", testAPIAuthAdminPassword)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var created struct {
			SilenceID string `json:"silenceID"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
		require.NotEmpty(t, created.SilenceID)

		rec = h.do(t, http.MethodGet, "/api/v2/silences", nil, "viewer", testAPIAuthViewerPassword)
		require.Equal(t, http.StatusOK, rec.Code)
		silences := decodeSilenceIDs(t, rec)
		require.Len(t, silences, 1)
		require.Equal(t, created.SilenceID, silences[0]["id"])
		require.Equal(t, "admin", silences[0]["createdBy"])
	})

	var silenceID string
	t.Run("admin can delete and viewers cannot", func(t *testing.T) {
		rec := h.do(t, http.MethodGet, "/api/v2/silences", nil, "admin", testAPIAuthAdminPassword)
		silences := decodeSilenceIDs(t, rec)
		require.Len(t, silences, 1)
		silenceID = silences[0]["id"].(string)

		rec = h.do(t, http.MethodDelete, "/api/v2/silence/"+silenceID, nil, "viewer", testAPIAuthViewerPassword)
		require.Equal(t, http.StatusForbidden, rec.Code)

		rec = h.do(t, http.MethodDelete, "/api/v2/silence/"+silenceID, nil, "", "")
		require.Equal(t, http.StatusUnauthorized, rec.Code)

		rec = h.do(t, http.MethodDelete, "/api/v2/silence/"+silenceID, nil, "admin", testAPIAuthAdminPassword)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})

	t.Run("admin can trigger config reload", func(t *testing.T) {
		reloadDone := make(chan error, 1)
		go func() {
			select {
			case reply := <-h.reloadCh:
				reply <- nil
				reloadDone <- nil
			case <-time.After(5 * time.Second):
				reloadDone <- errors.New("reload request was not forwarded")
			}
		}()

		rec := h.do(t, http.MethodPost, "/-/reload", nil, "admin", testAPIAuthAdminPassword)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.NoError(t, <-reloadDone)
	})

	t.Run("failed authentication is logged without credentials", func(t *testing.T) {
		logsBefore := h.logs.Len()
		rec := h.do(t, http.MethodPost, "/api/v2/silences", validSilenceBody("", "bad", now), "admin", "wrong-secret")
		require.Equal(t, http.StatusUnauthorized, rec.Code)
		logText := h.logs.String()[logsBefore:]
		require.Contains(t, logText, "management API authentication rejected")
		require.Contains(t, logText, "username=admin")
		require.NotContains(t, logText, "wrong-secret")
		require.NotContains(t, logText, testAPIAuthAdminPassword)
		require.NotContains(t, logText, "Authorization")
	})
}

func TestConcurrentAdminSilenceUpdatesLinearizable(t *testing.T) {
	h := newAuthTestHarness(t, newAPITestAuthenticator(t))
	now := time.Now()

	createRec := h.do(t, http.MethodPost, "/api/v2/silences", validSilenceBody("", "original", now), "admin", testAPIAuthAdminPassword)
	require.Equal(t, http.StatusOK, createRec.Code, createRec.Body.String())
	var created struct {
		SilenceID string `json:"silenceID"`
	}
	require.NoError(t, json.Unmarshal(createRec.Body.Bytes(), &created))

	start := make(chan struct{})
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	update := func(comment string, end time.Time) {
		<-start
		body := validSilenceBody(created.SilenceID, comment, now)
		body["endsAt"] = end.UTC().Format(time.RFC3339)
		rec := h.do(t, http.MethodPost, "/api/v2/silences", body, "admin", testAPIAuthAdminPassword)
		codes <- rec.Code
	}

	wg.Go(func() { update("operation-a", now.Add(3*time.Hour)) })
	wg.Go(func() { update("operation-b", now.Add(4*time.Hour)) })
	close(start)
	wg.Wait()
	close(codes)
	for code := range codes {
		require.Equal(t, http.StatusOK, code)
	}

	rec := h.do(t, http.MethodGet, "/api/v2/silences", nil, "admin", testAPIAuthAdminPassword)
	require.Equal(t, http.StatusOK, rec.Code)
	silences := decodeSilenceIDs(t, rec)
	require.Len(t, silences, 1)
	require.Equal(t, created.SilenceID, silences[0]["id"])
	require.Contains(t, []string{"operation-a", "operation-b"}, silences[0]["comment"])
}

func TestManagementAPIAuthWithRoutePrefix(t *testing.T) {
	const prefix = "/alertmanager"
	h := newAuthTestHarnessWithPrefix(t, newAPITestAuthenticator(t), prefix)
	now := time.Now()

	rec := h.do(t, http.MethodPost, prefix+"/api/v2/silences", validSilenceBody("", "prefix-anon", now), "", "")
	require.Equal(t, http.StatusUnauthorized, rec.Code)

	rec = h.do(t, http.MethodPost, prefix+"/api/v2/silences", validSilenceBody("", "prefix-viewer", now), "viewer", testAPIAuthViewerPassword)
	require.Equal(t, http.StatusForbidden, rec.Code)

	rec = h.do(t, http.MethodPost, prefix+"/api/v2/silences", validSilenceBody("", "prefix-admin", now), "admin", testAPIAuthAdminPassword)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	reloadDone := make(chan error, 1)
	go func() {
		select {
		case reply := <-h.reloadCh:
			reply <- nil
			reloadDone <- nil
		case <-time.After(5 * time.Second):
			reloadDone <- errors.New("prefixed reload request was not forwarded")
		}
	}()
	rec = h.do(t, http.MethodPost, prefix+"/-/reload", nil, "admin", testAPIAuthAdminPassword)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, <-reloadDone)
}
