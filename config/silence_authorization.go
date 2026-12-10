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

// SilenceAuthorizationConfig configures creator ownership and administrative
// access for silence write operations.
type SilenceAuthorizationConfig struct {
	// Enabled defaults to true when the silence_authorization block is present.
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`

	// UserHeader is the request header set by a trusted authentication proxy
	// that contains the authenticated username. When empty, Basic Auth
	// usernames are used.
	UserHeader string `yaml:"user_header,omitempty" json:"user_header,omitempty"`

	// AdminHeader is the request header set by a trusted authentication proxy
	// that indicates an administrator role.
	AdminHeader string `yaml:"admin_header,omitempty" json:"admin_header,omitempty"`

	// AdminUsers lists usernames that may modify and delete every silence.
	AdminUsers []string `yaml:"admin_users,omitempty" json:"admin_users,omitempty"`
}
