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

package app

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const silenceOwnershipConfig = `route:
  receiver: default
receivers:
  - name: default
silence_authorization:
  user_header: X-Test-User
  admin_users:
    - admin
`

func TestAppSilenceOwnershipOverHTTP(t *testing.T) {
	opts := testOptions(t)
	require.NoError(t, os.WriteFile(opts.ConfigFile, []byte(silenceOwnershipConfig), 0o600))

	a, err := New(opts)
	require.NoError(t, err)
	require.NoError(t, a.Start())
	t.Cleanup(func() { _ = a.Stop(t.Context()) })

	waitHealthy(t, a.Addr())
	baseURL := "http://" + a.Addr() + "/api/v2"
	client := &http.Client{Timeout: 10 * time.Second}

	postSilence := func(t *testing.T, user, silenceID string) (int, map[string]any, []byte) {
		t.Helper()
		start := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
		end := start.Add(2 * time.Hour)
		body := map[string]any{
			"matchers": []map[string]any{{
				"name":    "alertname",
				"value":   "OwnershipTest",
				"isRegex": false,
				"isEqual": true,
			}},
			"startsAt":  start.Format(time.RFC3339),
			"endsAt":    end.Format(time.RFC3339),
			"createdBy": "request-body-user",
			"comment":   "handover ownership test",
		}
		if silenceID != "" {
			body["id"] = silenceID
		}
		raw, err := json.Marshal(body)
		require.NoError(t, err)

		req, err := http.NewRequest(http.MethodPost, baseURL+"/silences", bytes.NewReader(raw))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Test-User", user)

		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		payload, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		var decoded map[string]any
		_ = json.Unmarshal(payload, &decoded)
		return resp.StatusCode, decoded, payload
	}

	var silenceID string
	t.Run("alice creates the rule", func(t *testing.T) {
		status, body, payload := postSilence(t, "alice", "")
		require.Equal(t, http.StatusOK, status, string(payload))
		id, ok := body["silenceID"].(string)
		require.True(t, ok)
		require.NotEmpty(t, id)
		silenceID = id
	})

	t.Run("bob is denied update and delete", func(t *testing.T) {
		status, _, payload := postSilence(t, "bob", silenceID)
		require.Equal(t, http.StatusForbidden, status, string(payload))
		require.Contains(t, string(payload), "only the silence creator or an administrator")

		req, err := http.NewRequest(http.MethodDelete, baseURL+"/silence/"+silenceID, nil)
		require.NoError(t, err)
		req.Header.Set("X-Test-User", "bob")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		payload, err = io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusForbidden, resp.StatusCode, string(payload))
	})

	t.Run("list exposes creator and creation time", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, baseURL+"/silences?createdBy=alice", nil)
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		payload, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(payload))

		var silences []map[string]any
		require.NoError(t, json.Unmarshal(payload, &silences))
		require.Len(t, silences, 1)
		require.Equal(t, "alice", silences[0]["createdBy"])
		require.Contains(t, silences[0], "createdAt")
		require.NotEmpty(t, silences[0]["createdAt"])
		require.Equal(t, "handover ownership test", silences[0]["comment"])
	})

	t.Run("anonymous write is rejected", func(t *testing.T) {
		body := map[string]any{
			"matchers": []map[string]any{{
				"name": "alertname", "value": "Anonymous", "isRegex": false, "isEqual": true,
			}},
			"startsAt":  time.Now().Add(time.Hour).Format(time.RFC3339),
			"endsAt":    time.Now().Add(2 * time.Hour).Format(time.RFC3339),
			"createdBy": "anonymous",
			"comment":   "should be rejected",
		}
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		req, err := http.NewRequest(http.MethodPost, baseURL+"/silences", bytes.NewReader(raw))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		payload, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusForbidden, resp.StatusCode, string(payload))
	})

	t.Run("administrator can delete alice rule", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodDelete, baseURL+"/silence/"+silenceID, nil)
		require.NoError(t, err)
		req.Header.Set("X-Test-User", "admin")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		payload, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(payload))
	})
}
