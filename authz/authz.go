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

// Package authz contains the principal and ownership rules used by the
// silence API.
package authz

import (
	"context"
	"errors"
	"net/http"
	"strings"
)

// ErrUnauthenticated is returned when a write operation has no identifiable
// caller and the policy requires one.
var ErrUnauthenticated = errors.New("silence write requires an authenticated user")

// ErrForbidden is returned when a caller attempts to modify or delete a
// silence owned by another user without administrator privileges.
var ErrForbidden = errors.New("only the silence creator or an administrator can modify or delete this silence")

// Principal identifies the caller performing a silence operation.
type Principal struct {
	// Name is the authenticated username or proxy-provided user identity.
	Name string
	// Admin reports whether the caller may manage every silence.
	Admin bool
}

type principalContextKey struct{}

// WithPrincipal returns a context carrying the supplied principal.
// Server-side authentication middleware can use it to supply a verified
// identity without relying on request headers.
func WithPrincipal(ctx context.Context, principal Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, principal)
}

// PrincipalFromContext returns a principal previously attached to ctx.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	principal, ok := ctx.Value(principalContextKey{}).(Principal)
	return principal, ok && strings.TrimSpace(principal.Name) != ""
}

// Policy resolves callers and enforces silence ownership. A nil policy
// disables authorization and preserves Alertmanager's trusted-network,
// backward-compatible behavior.
type Policy struct {
	// UserHeader names a trusted reverse-proxy header containing the user.
	// When empty, Basic Auth usernames are used as the identity source.
	UserHeader string

	// AdminHeader optionally names a trusted reverse-proxy header carrying
	// an administrator role. Values true, 1, yes, and admin are accepted.
	AdminHeader string

	// AdminUsers contains exact principal names with administrator access.
	AdminUsers map[string]struct{}

	// Enforce enables ownership checks. Constructors for configured policies
	// set this to true.
	Enforce bool
}

// NewPolicy creates an enforcing policy from configuration. Header names are
// used as provided; HTTP header canonicalization happens when reading them.
func NewPolicy(userHeader, adminHeader string, adminUsers []string) *Policy {
	p := &Policy{
		UserHeader:  strings.TrimSpace(userHeader),
		AdminHeader: strings.TrimSpace(adminHeader),
		AdminUsers:  make(map[string]struct{}, len(adminUsers)),
		Enforce:     true,
	}
	for _, user := range adminUsers {
		if user = strings.TrimSpace(user); user != "" {
			p.AdminUsers[user] = struct{}{}
		}
	}
	return p
}

// Principal resolves the caller from a context principal, configured headers,
// or HTTP Basic Auth. The context principal is trusted and takes precedence.
func (p *Policy) Principal(r *http.Request) Principal {
	if r != nil {
		if principal, ok := PrincipalFromContext(r.Context()); ok {
			if p != nil {
				if _, admin := p.AdminUsers[principal.Name]; admin {
					principal.Admin = true
				}
			}
			return principal
		}
	}
	if p == nil || r == nil {
		return Principal{}
	}

	name := ""
	if p.UserHeader != "" {
		name = strings.TrimSpace(r.Header.Get(p.UserHeader))
	}
	if name == "" {
		if username, _, ok := r.BasicAuth(); ok {
			name = strings.TrimSpace(username)
		}
	}

	principal := Principal{Name: name}
	if name != "" {
		if _, ok := p.AdminUsers[name]; ok {
			principal.Admin = true
		}
	}
	if p.AdminHeader != "" && headerMeansAdmin(r.Header.Get(p.AdminHeader)) {
		principal.Admin = true
	}
	return principal
}

// AuthorizeWrite reports whether principal may modify or delete the silence
// whose creator is owner.
func (p *Policy) AuthorizeWrite(principal Principal, owner string) error {
	if p == nil || !p.Enforce {
		return nil
	}
	if principal.Name == "" {
		return ErrUnauthenticated
	}
	if principal.Admin || strings.TrimSpace(owner) == "" || owner == principal.Name {
		return nil
	}
	return ErrForbidden
}

func headerMeansAdmin(value string) bool {
	for _, part := range strings.FieldsFunc(strings.ToLower(value), func(r rune) bool {
		return r == ',' || r == ';' || r == ' '
	}) {
		switch part {
		case "true", "1", "yes", "admin", "administrator", "superuser":
			return true
		}
	}
	return false
}
