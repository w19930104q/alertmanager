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

package authz

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPolicyPrincipal(t *testing.T) {
	t.Parallel()

	policy := NewPolicy("X-Remote-User", "X-Remote-Role", []string{"admin-user"})

	t.Run("trusted user header wins over basic auth", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/api/v2/silences", nil)
		req.Header.Set("X-Remote-User", "proxy-user")
		req.SetBasicAuth("basic-user", "password")

		principal := policy.Principal(req)
		require.Equal(t, Principal{Name: "proxy-user"}, principal)
	})

	t.Run("basic auth is used without a user header", func(t *testing.T) {
		t.Parallel()
		policyWithoutHeader := NewPolicy("", "", nil)
		req := httptest.NewRequest(http.MethodDelete, "/api/v2/silence/id", nil)
		req.SetBasicAuth("alice", "secret")

		principal := policyWithoutHeader.Principal(req)
		require.Equal(t, Principal{Name: "alice"}, principal)
	})

	t.Run("configured admin user is administrator", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/api/v2/silences", nil)
		req.Header.Set("X-Remote-User", "admin-user")

		require.True(t, policy.Principal(req).Admin)
	})

	t.Run("admin role header is accepted", func(t *testing.T) {
		t.Parallel()
		rolePolicy := NewPolicy("X-Remote-User", "X-Remote-Role", nil)
		req := httptest.NewRequest(http.MethodPost, "/api/v2/silences", nil)
		req.Header.Set("X-Remote-User", "role-user")
		req.Header.Set("X-Remote-Role", "admin, operations")

		principal := rolePolicy.Principal(req)
		require.Equal(t, "role-user", principal.Name)
		require.True(t, principal.Admin)
	})

	t.Run("context principal takes precedence", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/api/v2/silences", nil)
		req.Header.Set("X-Remote-User", "header-user")
		req = req.WithContext(WithPrincipal(req.Context(), Principal{Name: "context-user", Admin: true}))

		principal := policy.Principal(req)
		require.Equal(t, Principal{Name: "context-user", Admin: true}, principal)
	})

	t.Run("nil policy returns zero principal", func(t *testing.T) {
		t.Parallel()
		var policy *Policy
		req := httptest.NewRequest(http.MethodPost, "/api/v2/silences", nil)
		req.SetBasicAuth("alice", "secret")
		require.Equal(t, Principal{}, policy.Principal(req))
	})
}

func TestPolicyAuthorizeWrite(t *testing.T) {
	t.Parallel()

	policy := NewPolicy("X-Remote-User", "", []string{"root"})

	cases := []struct {
		name      string
		principal Principal
		owner     string
		wantErr   error
	}{
		{name: "owner", principal: Principal{Name: "alice"}, owner: "alice"},
		{name: "administrator", principal: Principal{Name: "root", Admin: true}, owner: "alice"},
		{name: "other user", principal: Principal{Name: "bob"}, owner: "alice", wantErr: ErrForbidden},
		{name: "missing identity", principal: Principal{}, owner: "alice", wantErr: ErrUnauthenticated},
		{name: "legacy record without owner", principal: Principal{Name: "bob"}, owner: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := policy.AuthorizeWrite(tc.principal, tc.owner)
			if tc.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.wantErr)
			}
		})
	}

	t.Run("disabled policy allows trusted compatibility mode", func(t *testing.T) {
		t.Parallel()
		disabled := &Policy{Enforce: false}
		require.NoError(t, disabled.AuthorizeWrite(Principal{Name: "bob"}, "alice"))
		var nilPolicy *Policy
		require.NoError(t, nilPolicy.AuthorizeWrite(Principal{}, "alice"))
	})
}
