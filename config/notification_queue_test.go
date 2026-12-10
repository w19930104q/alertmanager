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
	"time"

	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/notify/queue"
)

func TestReceiverNotificationQueueConfig(t *testing.T) {
	t.Parallel()

	cfg, err := Load(`
route:
  receiver: default
receivers:
- name: default
  send_rate_limit: 10
  send_rate_burst: 2
  merge_cooldown: 5m
  webhook_configs:
  - url: http://127.0.0.1:1/hook
`)
	require.NoError(t, err)

	policy, enabled, err := cfg.Receivers[0].NotificationQueuePolicy()
	require.NoError(t, err)
	require.True(t, enabled)
	require.Equal(t, 10.0, policy.Rate)
	require.Equal(t, 2, policy.Burst)
	require.Equal(t, 5*time.Minute, policy.Cooldown)
}

func TestReceiverNotificationQueueAliasesAndRateExpressions(t *testing.T) {
	t.Parallel()

	cfg, err := Load(`
route:
  receiver: default
receivers:
- name: default
  rate_limit: "2/s"
  rate_burst: 3
  cooldown: 10s
  webhook_configs:
  - url: http://127.0.0.1:1/hook
`)
	require.NoError(t, err)

	policy, enabled, err := cfg.Receivers[0].NotificationQueuePolicy()
	require.NoError(t, err)
	require.True(t, enabled)
	require.Equal(t, 2.0, policy.Rate)
	require.Equal(t, 3, policy.Burst)
	require.Equal(t, 10*time.Second, policy.Cooldown)

	rate, err := ParseNotificationRate("100ms")
	require.NoError(t, err)
	require.InDelta(t, 10.0, rate, 1e-9)

	rate, err = ParseNotificationRate("1.5 per second")
	require.NoError(t, err)
	require.Equal(t, 1.5, rate)
}

func TestReceiverNotificationQueueValidation(t *testing.T) {
	t.Parallel()

	_, err := Load(`
route:
  receiver: default
receivers:
- name: default
  send_rate_limit: -1
  webhook_configs:
  - url: http://127.0.0.1:1/hook
`)
	require.ErrorContains(t, err, "send rate must not be negative")

	_, err = Load(`
route:
  receiver: default
receivers:
- name: default
  send_rate_limit: 1
  merge_cooldown: -1s
  webhook_configs:
  - url: http://127.0.0.1:1/hook
`)
	require.ErrorContains(t, err, "not a valid duration string")

	_, err = ParseNotificationRate("not-a-rate")
	require.Error(t, err)
}

func TestNotificationQueuePolicyRejectsNegativeCooldown(t *testing.T) {
	t.Parallel()

	policy := queue.Policy{Rate: 1, Cooldown: -time.Second}
	require.ErrorContains(t, policy.Validate(), "merge cooldown must not be negative")
}

func TestReceiverNotificationQueueDisabledByDefault(t *testing.T) {
	t.Parallel()

	cfg, err := Load(`
route:
  receiver: default
receivers:
- name: default
  webhook_configs:
  - url: http://127.0.0.1:1/hook
`)
	require.NoError(t, err)

	policy, enabled, err := cfg.Receivers[0].NotificationQueuePolicy()
	require.NoError(t, err)
	require.False(t, enabled)
	require.Equal(t, 0.0, policy.Rate)
}
