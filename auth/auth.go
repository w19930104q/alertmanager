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

// Package auth provides static credential verification and role-based
// authorization for the Alertmanager management HTTP API.
package auth

import "context"

// Role identifies the permissions granted to an authenticated principal.
type Role string

const (
	// RoleAdmin may read the API and modify silences and reload configuration.
	RoleAdmin Role = "admin"
	// RoleUser is an ordinary user with read-only access.
	RoleUser Role = "user"
	// RoleViewer is an accepted alias for the ordinary read-only role.
	RoleViewer Role = "viewer"
)

// IsAdmin reports whether the role permits management writes.
func (r Role) IsAdmin() bool {
	return r == RoleAdmin
}

// Principal is the authenticated identity attached to a request context.
type Principal struct {
	// Name is the configured username or token name.
	Name string
	// Role is the role assigned to the credential.
	Role Role
}

// IsAdmin reports whether the principal may perform management writes.
func (p Principal) IsAdmin() bool {
	return p.Role.IsAdmin()
}

type principalContextKey struct{}

// ContextWithPrincipal returns a context carrying the authenticated principal.
func ContextWithPrincipal(ctx context.Context, principal Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, principal)
}

// PrincipalFromContext returns the principal attached to the context, if any.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	principal, ok := ctx.Value(principalContextKey{}).(Principal)
	return principal, ok
}
