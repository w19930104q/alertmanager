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
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// ErrInvalidCredentials is returned when credentials are missing or incorrect.
var ErrInvalidCredentials = errors.New("invalid management API credentials")

// AuthenticationError describes a rejected authentication attempt without
// containing the presented secret.
type AuthenticationError struct {
	// Scheme is basic, bearer, none, or the unsupported scheme name.
	Scheme string
	// Username is the supplied username or token audit name when known.
	Username string
	// Reason is a short safe machine-readable rejection reason.
	Reason string
}

// Error implements the error interface.
func (e *AuthenticationError) Error() string {
	if e == nil {
		return ErrInvalidCredentials.Error()
	}
	return fmt.Sprintf("%s: %s", ErrInvalidCredentials, e.Reason)
}

// Unwrap exposes ErrInvalidCredentials for errors.Is checks.
func (e *AuthenticationError) Unwrap() error {
	return ErrInvalidCredentials
}

type userCredential struct {
	principal Principal
	password  [sha256.Size]byte
}

// Authenticator verifies static users and bearer tokens using immutable maps
// built at startup. Lookups do not take locks and each password comparison is
// constant-time after the O(1) username lookup.
type Authenticator struct {
	users  map[string]userCredential
	tokens map[[sha256.Size]byte]Principal
}

// NewAuthenticator builds an Authenticator from validated configuration.
func NewAuthenticator(cfg Config) (*Authenticator, error) {
	a := &Authenticator{
		users:  make(map[string]userCredential, len(cfg.Users)),
		tokens: make(map[[sha256.Size]byte]Principal, len(cfg.Tokens)),
	}
	if len(cfg.Users) == 0 && len(cfg.Tokens) == 0 {
		return nil, errors.New("auth configuration must define at least one user or token")
	}

	seenUsers := make(map[string]struct{}, len(cfg.Users))
	for i, user := range cfg.Users {
		name := strings.TrimSpace(user.Username)
		if name == "" {
			return nil, fmt.Errorf("users[%d]: username is required", i)
		}
		if _, exists := seenUsers[name]; exists {
			return nil, fmt.Errorf("users[%d]: duplicate username %q", i, name)
		}
		seenUsers[name] = struct{}{}

		role, err := NormalizeRole(user.Role)
		if err != nil {
			return nil, fmt.Errorf("users[%d] %q: %w", i, name, err)
		}
		passwordHash, err := secretHash(user.Password, user.PasswordFile, user.PasswordSHA256)
		if err != nil {
			return nil, fmt.Errorf("users[%d] %q: %w", i, name, err)
		}
		a.users[name] = userCredential{
			principal: Principal{Name: name, Role: role},
			password:  passwordHash,
		}
	}

	seenTokens := make(map[[sha256.Size]byte]struct{}, len(cfg.Tokens))
	for i, token := range cfg.Tokens {
		name := strings.TrimSpace(token.Name)
		if name == "" {
			return nil, fmt.Errorf("tokens[%d]: name is required", i)
		}
		role, err := NormalizeRole(token.Role)
		if err != nil {
			return nil, fmt.Errorf("tokens[%d] %q: %w", i, name, err)
		}
		tokenHash, err := secretHash(token.Token, token.TokenFile, token.TokenSHA256)
		if err != nil {
			return nil, fmt.Errorf("tokens[%d] %q: %w", i, name, err)
		}
		if _, exists := seenTokens[tokenHash]; exists {
			return nil, fmt.Errorf("tokens[%d] %q: duplicate token credential", i, name)
		}
		seenTokens[tokenHash] = struct{}{}
		a.tokens[tokenHash] = Principal{Name: name, Role: role}
	}

	return a, nil
}

// Authenticate verifies a Basic Auth username and password.
func (a *Authenticator) Authenticate(username, password string) (Principal, error) {
	credential, ok := a.users[username]
	provided := sha256.Sum256([]byte(password))
	if !ok {
		var zeroHash [sha256.Size]byte
		subtle.ConstantTimeCompare(provided[:], zeroHash[:])
		return Principal{}, &AuthenticationError{
			Scheme:   "basic",
			Username: username,
			Reason:   "unknown username",
		}
	}
	if subtle.ConstantTimeCompare(provided[:], credential.password[:]) != 1 {
		return Principal{}, &AuthenticationError{
			Scheme:   "basic",
			Username: username,
			Reason:   "incorrect password",
		}
	}
	return credential.principal, nil
}

// AuthenticateToken verifies a Bearer token.
func (a *Authenticator) AuthenticateToken(token string) (Principal, error) {
	if token == "" {
		return Principal{}, &AuthenticationError{Scheme: "bearer", Reason: "missing token"}
	}
	tokenHash := sha256.Sum256([]byte(token))
	principal, ok := a.tokens[tokenHash]
	if !ok {
		return Principal{}, &AuthenticationError{Scheme: "bearer", Reason: "unknown token"}
	}
	return principal, nil
}

// AuthenticateRequest extracts and verifies supported Authorization headers.
func (a *Authenticator) AuthenticateRequest(r *http.Request) (Principal, error) {
	header := r.Header.Get("Authorization")
	if header == "" {
		return Principal{}, &AuthenticationError{Scheme: "none", Reason: "missing Authorization header"}
	}
	fields := strings.Fields(header)
	if len(fields) != 2 {
		return Principal{}, &AuthenticationError{Scheme: "malformed", Reason: "malformed Authorization header"}
	}

	switch strings.ToLower(fields[0]) {
	case "basic":
		decoded, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(fields[1])
			if err != nil {
				return Principal{}, &AuthenticationError{Scheme: "basic", Reason: "malformed basic credentials"}
			}
		}
		username, password, found := strings.Cut(string(decoded), ":")
		if !found {
			return Principal{}, &AuthenticationError{Scheme: "basic", Reason: "malformed basic credentials"}
		}
		return a.Authenticate(username, password)
	case "bearer":
		return a.AuthenticateToken(fields[1])
	default:
		return Principal{}, &AuthenticationError{Scheme: strings.ToLower(fields[0]), Reason: "unsupported authentication scheme"}
	}
}
