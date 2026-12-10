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

package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/app"
)

const (
	e2eAdminPassword  = "e2e-admin-password"
	e2eViewerPassword = "e2e-viewer-password"
)

func doAuthRequest(t *testing.T, inst *instance, method, path string, payload []byte, username, password string) *http.Response {
	t.Helper()

	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, inst.webURL(path), body)
	require.NoError(t, err)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if username != "" {
		req.SetBasicAuth(username, password)
	}
	resp, err := inst.httpClient.Do(req)
	require.NoError(t, err)
	return resp
}

func TestManagementAPIAuthRBAC(t *testing.T) {
	authDir := t.TempDir()
	authConfigPath := filepath.Join(authDir, "auth.yml")
	require.NoError(t, os.WriteFile(authConfigPath, []byte(`users:
  - username: admin
    role: admin
    password: `+e2eAdminPassword+`
  - username: viewer
    role: viewer
    password: `+e2eViewerPassword+`
`), 0o600))

	var logs bytes.Buffer
	inst := startInstance(t, instanceOptions{}, func(opts *app.Options) {
		opts.AuthConfigFile = authConfigPath
		opts.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})

	now := time.Now().UTC()
	silencePayload, err := json.Marshal(map[string]any{
		"comment":   "e2e auth silence",
		"createdBy": "request-body-user",
		"startsAt":  now.Format(time.RFC3339),
		"endsAt":    now.Add(time.Hour).Format(time.RFC3339),
		"matchers": []map[string]any{
			{"name": "alertname", "value": "e2e-auth", "isRegex": false, "isEqual": true},
		},
	})
	require.NoError(t, err)

	resp := doAuthRequest(t, inst, http.MethodPost, "/api/v2/silences", silencePayload, "", "")
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	_ = resp.Body.Close()

	resp = doAuthRequest(t, inst, http.MethodPost, "/api/v2/silences", silencePayload, "viewer", e2eViewerPassword)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = resp.Body.Close()

	resp = doAuthRequest(t, inst, http.MethodGet, "/api/v2/silences", nil, "viewer", e2eViewerPassword)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var silences []map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&silences))
	_ = resp.Body.Close()
	require.Empty(t, silences)

	resp = doAuthRequest(t, inst, http.MethodPost, "/api/v2/silences", silencePayload, "admin", e2eAdminPassword)
	require.Equal(t, http.StatusOK, resp.StatusCode, "admin create should succeed")
	var created struct {
		SilenceID string `json:"silenceID"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
	_ = resp.Body.Close()
	require.NotEmpty(t, created.SilenceID)

	resp = doAuthRequest(t, inst, http.MethodGet, "/api/v2/silences", nil, "viewer", e2eViewerPassword)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&silences))
	_ = resp.Body.Close()
	require.Len(t, silences, 1)
	require.Equal(t, "admin", silences[0]["createdBy"])

	resp = doAuthRequest(t, inst, http.MethodDelete, "/api/v2/silence/"+created.SilenceID, nil, "viewer", e2eViewerPassword)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = resp.Body.Close()

	resp = doAuthRequest(t, inst, http.MethodDelete, "/api/v2/silence/"+created.SilenceID, nil, "admin", e2eAdminPassword)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	resp = doAuthRequest(t, inst, http.MethodPost, "/-/reload", nil, "admin", e2eAdminPassword)
	require.Equal(t, http.StatusOK, resp.StatusCode, "admin reload should succeed")
	_ = resp.Body.Close()

	// A bad credential attempt must produce a log record but never log the secret.
	before := logs.Len()
	resp = doAuthRequest(t, inst, http.MethodPost, "/api/v2/silences", silencePayload, "admin", "wrong-e2e-secret")
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	_ = resp.Body.Close()
	logText := logs.String()[before:]
	require.Contains(t, logText, "management API authentication rejected")
	require.Contains(t, logText, "username=admin")
	require.NotContains(t, logText, "wrong-e2e-secret")
	require.NotContains(t, logText, e2eAdminPassword)
}
