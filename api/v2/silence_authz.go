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

package v2

import (
	"context"
	"net/http"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/prometheus/alertmanager/authz"
	"github.com/prometheus/alertmanager/config"
	"github.com/prometheus/alertmanager/silence"
	"github.com/prometheus/alertmanager/silence/silencepb"
)

// silenceAuthorizationPolicy builds the runtime ownership policy from the
// reloadable Alertmanager configuration. A nil configuration section keeps the
// API in its backward-compatible trusted-network mode.
func silenceAuthorizationPolicy(cfg *config.Config) *authz.Policy {
	if cfg == nil || cfg.SilenceAuthorization == nil {
		return nil
	}
	authorization := cfg.SilenceAuthorization
	if authorization.Enabled != nil && !*authorization.Enabled {
		return nil
	}
	return authz.NewPolicy(
		authorization.UserHeader,
		authorization.AdminHeader,
		authorization.AdminUsers,
	)
}

func (api *API) currentSilenceAuthorization() *authz.Policy {
	api.mtx.RLock()
	defer api.mtx.RUnlock()
	return api.silenceAuthz
}

func (api *API) silencePrincipal(request *http.Request) authz.Principal {
	return api.currentSilenceAuthorization().Principal(request)
}

// storedSilence returns the current stored silence with the given ID.
func (api *API) storedSilence(ctx context.Context, id string) (*silencepb.Silence, error) {
	silences, _, err := api.silences.Query(ctx, silence.QIDs(id))
	if err != nil {
		return nil, err
	}
	if len(silences) == 0 {
		return nil, silence.ErrNotFound
	}
	return silences[0], nil
}

func (api *API) silenceOwner(ctx context.Context, id string) (string, error) {
	silence, err := api.storedSilence(ctx, id)
	if err != nil {
		return "", err
	}
	return silence.CreatedBy, nil
}

// preserveSilenceAuditFields keeps the original creator and creation time on an
// update. Clients may still send createdBy for API compatibility, but the
// server never allows an edit to rewrite the audit identity.
func preserveSilenceAuditFields(target, existing *silencepb.Silence) {
	target.CreatedBy = existing.CreatedBy
	if existing.CreatedAt != nil && !existing.CreatedAt.AsTime().IsZero() {
		target.CreatedAt = timestamppb.New(existing.CreatedAt.AsTime())
	}
}
