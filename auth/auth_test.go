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

package auth

import (
	"bytes"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	testAdminPassword  = "admin-secret-value"
	testViewerPassword = "viewer-secret-value"
	testAdminToken     = "ci-admin-token-value"
	testWrongPassword  = "definitely-wrong-password"
)

func newTestAuthenticator(t testing.TB) *Authenticator {
	t.Helper()

	secretFile := filepath.Join(t.TempDir(), "viewer-password")
	require.NoError(t, os.WriteFile(secretFile, []byte("file-viewer-password\n"), 0o600))

	a, err := NewAuthenticator(Config{
		Users: []UserConfig{
			{Username: "admin", Role: "admin", Password: testAdminPassword},
			{Username: "viewer", Role: "viewer", Password: testViewerPassword},
			{Username: "file-viewer", Role: "user", PasswordFile: secretFile},
		},
		Tokens: []TokenConfig{
			{Name: "ci-admin", Role: "admin", Token: testAdminToken},
		},
	})
	require.NoError(t, err)
	return a
}

func TestLoadConfigFileResolvesRelativeSecretPaths(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "admin.password"), []byte("file-admin-password\r\n"), 0o600))
	configPath := filepath.Join(dir, "auth.yml")
	require.NoError(t, os.WriteFile(configPath, []byte(`users:
  - username: file-admin
    role: admin
    password_file: admin.password
`), 0o600))

	a, err := LoadConfigFile(configPath)
	require.NoError(t, err)
	principal, err := a.Authenticate("file-admin", "file-admin-password")
	require.NoError(t, err)
	require.Equal(t, RoleAdmin, principal.Role)
}

func TestNewAuthenticatorRejectsInvalidConfig(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		config Config
		err    string
	}{
		{name: "empty", config: Config{}, err: "at least one"},
		{name: "missing username", config: Config{Users: []UserConfig{{Role: "admin", Password: "secret"}}}, err: "username is required"},
		{name: "duplicate username", config: Config{Users: []UserConfig{
			{Username: "admin", Role: "admin", Password: "one"},
			{Username: "admin", Role: "viewer", Password: "two"},
		}}, err: "duplicate username"},
		{name: "invalid role", config: Config{Users: []UserConfig{{Username: "x", Role: "superuser-like", Password: "secret"}}}, err: "unsupported role"},
		{name: "multiple secret sources", config: Config{Users: []UserConfig{{
			Username: "x", Role: "admin", Password: "secret", PasswordSHA256: "00",
		}}}, err: "exactly one"},
		{name: "bad digest length", config: Config{Users: []UserConfig{{
			Username: "x", Role: "admin", PasswordSHA256: "abcd",
		}}}, err: "SHA-256"},
		{name: "missing token name", config: Config{Tokens: []TokenConfig{{Role: "admin", Token: "token"}}}, err: "name is required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewAuthenticator(tc.config)
			require.ErrorContains(t, err, tc.err)
		})
	}
}

func TestAuthenticateCredentials(t *testing.T) {
	t.Parallel()

	a := newTestAuthenticator(t)

	admin, err := a.Authenticate("admin", testAdminPassword)
	require.NoError(t, err)
	require.Equal(t, Principal{Name: "admin", Role: RoleAdmin}, admin)
	require.True(t, admin.IsAdmin())

	viewer, err := a.Authenticate("viewer", testViewerPassword)
	require.NoError(t, err)
	require.Equal(t, RoleViewer, viewer.Role)
	require.False(t, viewer.IsAdmin())

	fileUser, err := a.Authenticate("file-viewer", "file-viewer-password")
	require.NoError(t, err)
	require.Equal(t, RoleUser, fileUser.Role)

	tokenPrincipal, err := a.AuthenticateToken(testAdminToken)
	require.NoError(t, err)
	require.Equal(t, "ci-admin", tokenPrincipal.Name)
	require.True(t, tokenPrincipal.IsAdmin())

	for _, tc := range []struct {
		name     string
		username string
		password string
	}{
		{name: "unknown user", username: "nobody", password: testAdminPassword},
		{name: "wrong password", username: "admin", password: testWrongPassword},
		{name: "empty password", username: "admin", password: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := a.Authenticate(tc.username, tc.password)
			require.ErrorIs(t, err, ErrInvalidCredentials)
			var authErr *AuthenticationError
			require.ErrorAs(t, err, &authErr)
			require.NotEmpty(t, authErr.Reason)
		})
	}

	_, err = a.AuthenticateToken("wrong-token")
	require.ErrorIs(t, err, ErrInvalidCredentials)
}

func TestAuthenticateRequestSchemes(t *testing.T) {
	t.Parallel()

	a := newTestAuthenticator(t)

	t.Run("basic", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/api/v2/silences", nil)
		req.SetBasicAuth("admin", testAdminPassword)
		principal, err := a.AuthenticateRequest(req)
		require.NoError(t, err)
		require.Equal(t, "admin", principal.Name)
	})

	t.Run("bearer", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/api/v2/silences", nil)
		req.Header.Set("Authorization", "Bearer "+testAdminToken)
		principal, err := a.AuthenticateRequest(req)
		require.NoError(t, err)
		require.Equal(t, "ci-admin", principal.Name)
	})

	for _, header := range []string{
		"",
		"Basic",
		"Basic not-base64!",
		"Bearer",
		`Digest username="admin"`,
	} {
		t.Run("invalid/"+header, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if header != "" {
				req.Header.Set("Authorization", header)
			}
			_, err := a.AuthenticateRequest(req)
			require.ErrorIs(t, err, ErrInvalidCredentials)
		})
	}
}

func TestGateAuthorizationAndSafeReads(t *testing.T) {
	t.Parallel()

	a := newTestAuthenticator(t)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	gate := NewGate(a, logger)

	var nextPrincipal Principal
	var nextCalls int
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalls++
		nextPrincipal, _ = PrincipalFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	handler := gate.Middleware(next)

	do := func(method, target string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		for key, value := range headers {
			req.Header.Set(key, value)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder
	}
	basic := func(username, password string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
	}

	t.Run("anonymous read allowed", func(t *testing.T) {
		before := nextCalls
		rec := do(http.MethodGet, "/api/v2/silences", nil)
		require.Equal(t, http.StatusNoContent, rec.Code)
		require.Equal(t, before+1, nextCalls)
	})

	t.Run("viewer read authenticated", func(t *testing.T) {
		rec := do(http.MethodGet, "/api/v2/silences", map[string]string{
			"Authorization": basic("viewer", testViewerPassword),
		})
		require.Equal(t, http.StatusNoContent, rec.Code)
		require.Equal(t, RoleViewer, nextPrincipal.Role)
	})

	t.Run("options allowed", func(t *testing.T) {
		rec := do(http.MethodOptions, "/api/v2/silences", map[string]string{
			"Origin": "https://example.com",
		})
		require.Equal(t, http.StatusNoContent, rec.Code)
	})

	t.Run("anonymous write rejected", func(t *testing.T) {
		rec := do(http.MethodPost, "/api/v2/silences", nil)
		require.Equal(t, http.StatusUnauthorized, rec.Code)
		require.Equal(t, `Basic realm="Alertmanager management API", charset="UTF-8"`, rec.Header().Get("WWW-Authenticate"))
		require.Contains(t, rec.Body.String(), "authentication_required")
	})

	t.Run("viewer write forbidden", func(t *testing.T) {
		rec := do(http.MethodDelete, "/api/v2/silence/rule-id", map[string]string{
			"Authorization": basic("viewer", testViewerPassword),
		})
		require.Equal(t, http.StatusForbidden, rec.Code)
		require.Contains(t, rec.Body.String(), "forbidden")
		logText := logs.String()
		require.Contains(t, logText, "management API authorization denied")
		require.Contains(t, logText, "actor=viewer")
		require.Contains(t, logText, "role=viewer")
	})

	t.Run("admin basic write allowed", func(t *testing.T) {
		rec := do(http.MethodPost, "/api/v2/silences", map[string]string{
			"Authorization": basic("admin", testAdminPassword),
		})
		require.Equal(t, http.StatusNoContent, rec.Code)
		require.Equal(t, Principal{Name: "admin", Role: RoleAdmin}, nextPrincipal)
	})

	t.Run("admin bearer write allowed", func(t *testing.T) {
		rec := do(http.MethodDelete, "/-/reload", map[string]string{
			"Authorization": "Bearer " + testAdminToken,
		})
		require.Equal(t, http.StatusNoContent, rec.Code)
		require.Equal(t, "ci-admin", nextPrincipal.Name)
		require.Contains(t, logs.String(), "authorized management write")
		require.Contains(t, logs.String(), "actor=ci-admin")
	})

	t.Run("invalid credentials rejected and logged without secrets", func(t *testing.T) {
		logs.Reset()
		rec := do(http.MethodPost, "/api/v2/silence/rule-id", map[string]string{
			"Authorization": basic("admin", testWrongPassword),
		})
		require.Equal(t, http.StatusUnauthorized, rec.Code)
		logText := logs.String()
		require.Contains(t, logText, "management API authentication rejected")
		require.Contains(t, logText, "username=admin")
		require.Contains(t, logText, "incorrect password")
		for _, secret := range []string{testAdminPassword, testViewerPassword, testAdminToken, testWrongPassword, "Authorization"} {
			require.NotContains(t, logText, secret)
		}
	})

	t.Run("invalid credentials on read rejected", func(t *testing.T) {
		logs.Reset()
		rec := do(http.MethodGet, "/api/v2/silences", map[string]string{
			"Authorization": basic("viewer", testWrongPassword),
		})
		require.Equal(t, http.StatusUnauthorized, rec.Code)
		require.Contains(t, logs.String(), "authentication rejected")
		require.NotContains(t, logs.String(), testWrongPassword)
	})
}

func TestAuthenticatorConcurrent1000(t *testing.T) {
	t.Parallel()

	a := newTestAuthenticator(t)
	const requests = 1000
	var wg sync.WaitGroup
	errCh := make(chan error, requests)

	for range requests {
		wg.Go(func() {
			principal, err := a.Authenticate("admin", testAdminPassword)
			if err != nil {
				errCh <- err
				return
			}
			if !principal.IsAdmin() {
				errCh <- ErrInvalidCredentials
			}
		})
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}
}

func BenchmarkAuthenticate(b *testing.B) {
	a := newTestAuthenticator(b)
	b.ReportAllocs()
	for b.Loop() {
		_, err := a.Authenticate("admin", testAdminPassword)
		require.NoError(b, err)
	}
}

func BenchmarkAuthenticateConcurrent1000(b *testing.B) {
	a := newTestAuthenticator(b)
	b.ReportAllocs()
	for b.Loop() {
		var wg sync.WaitGroup
		for range 1000 {
			wg.Go(func() {
				_, _ = a.Authenticate("admin", testAdminPassword)
			})
		}
		wg.Wait()
	}
}
