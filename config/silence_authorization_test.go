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

package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadSilenceAuthorizationConfig(t *testing.T) {
	t.Parallel()

	cfg, err := Load(`
route:
  receiver: default
receivers:
  - name: default
silence_authorization:
  user_header: X-Remote-User
  admin_header: X-Remote-Role
  admin_users:
    - alice
    - bob
`)
	require.NoError(t, err)
	require.NotNil(t, cfg.SilenceAuthorization)
	require.Equal(t, "X-Remote-User", cfg.SilenceAuthorization.UserHeader)
	require.Equal(t, "X-Remote-Role", cfg.SilenceAuthorization.AdminHeader)
	require.Equal(t, []string{"alice", "bob"}, cfg.SilenceAuthorization.AdminUsers)
	require.Nil(t, cfg.SilenceAuthorization.Enabled)
}

func TestLoadDisabledSilenceAuthorizationConfig(t *testing.T) {
	t.Parallel()

	cfg, err := Load(`
route:
  receiver: default
receivers:
  - name: default
silence_authorization:
  enabled: false
  admin_users:
    - alice
`)
	require.NoError(t, err)
	require.NotNil(t, cfg.SilenceAuthorization)
	require.NotNil(t, cfg.SilenceAuthorization.Enabled)
	require.False(t, *cfg.SilenceAuthorization.Enabled)
}
