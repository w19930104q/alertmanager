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
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"
)

// Gate applies authentication and admin-only authorization to management
// HTTP handlers.
type Gate struct {
	authenticator *Authenticator
	logger        *slog.Logger
}

// NewGate creates an HTTP authorization gate. A nil logger uses a discard
// logger.
func NewGate(authenticator *Authenticator, logger *slog.Logger) *Gate {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Gate{authenticator: authenticator, logger: logger}
}

// Middleware authenticates requests that carry credentials and requires an
// admin principal for state-changing methods. Safe methods remain available
// to anonymous and read-only callers, matching the read-only API surface.
func (g *Gate) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			principal, err := g.authenticator.AuthenticateRequest(r)
			if err != nil {
				var authErr *AuthenticationError
				if !errors.As(err, &authErr) {
					authErr = &AuthenticationError{Reason: "authentication failed"}
				}
				g.rejectAuthentication(w, r, authErr)
				return
			}
			r = r.WithContext(ContextWithPrincipal(r.Context(), principal))
		}

		if isSafeMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}

		principal, ok := PrincipalFromContext(r.Context())
		if !ok {
			g.rejectAuthentication(w, r, &AuthenticationError{
				Scheme: "none",
				Reason: "credentials required for write operation",
			})
			return
		}
		if !principal.IsAdmin() {
			g.rejectAuthorization(w, r, principal)
			return
		}

		recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()
		next.ServeHTTP(recorder, r)
		g.logger.InfoContext(r.Context(), "authorized management write",
			"actor", principal.Name,
			"role", principal.Role,
			"method", r.Method,
			"path", r.URL.Path,
			"status", recorder.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

func isSafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func (g *Gate) rejectAuthentication(w http.ResponseWriter, r *http.Request, authErr *AuthenticationError) {
	g.logger.WarnContext(r.Context(), "management API authentication rejected",
		"method", r.Method,
		"path", r.URL.Path,
		"remote_addr", r.RemoteAddr,
		"auth_scheme", authErr.Scheme,
		"username", authErr.Username,
		"reason", authErr.Reason,
	)
	writeError(w, http.StatusUnauthorized, "authentication_required", "valid management API credentials are required")
}

func (g *Gate) rejectAuthorization(w http.ResponseWriter, r *http.Request, principal Principal) {
	g.logger.WarnContext(r.Context(), "management API authorization denied",
		"actor", principal.Name,
		"role", principal.Role,
		"method", r.Method,
		"path", r.URL.Path,
		"remote_addr", r.RemoteAddr,
	)
	writeError(w, http.StatusForbidden, "forbidden", "the admin role is required for management write operations")
}

type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func writeError(w http.ResponseWriter, status int, errorCode, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="Alertmanager management API", charset="UTF-8"`)
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorResponse{Error: errorCode, Message: message})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}
