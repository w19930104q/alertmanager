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

package notify

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/model"
	"github.com/prometheus/common/promslog"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/eventrecorder"
	"github.com/prometheus/alertmanager/featurecontrol"
	"github.com/prometheus/alertmanager/nflog"
	"github.com/prometheus/alertmanager/nflog/nflogpb"
	"github.com/prometheus/alertmanager/notify/queue"
)

func TestCreateReceiverStageQueuesAndDelivers(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	registry := prometheus.NewRegistry()
	manager, err := queue.NewManager(queue.Options{
		RootDir:    root,
		Logger:     promslog.NewNopLogger(),
		Registerer: registry,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })

	delivered := make(chan *alert.Alert, 1)
	notifier := notifierFunc(func(_ context.Context, alerts ...*alert.Alert) NotifyVerdict {
		delivered <- alerts[0]
		return Success()
	})
	integration := NewIntegration(notifier, sendResolved(true), "webhook", 0, "test").
		WithQueuePolicy(queue.Policy{Rate: 1000, Burst: 100, Cooldown: time.Minute})

	notificationLog := &testNflog{qerr: nflog.ErrNotFound}
	notificationLog.logFunc = func(_ *nflogpb.Receiver, _ string, _, _, _ []uint64, _ *nflog.Store, _ time.Duration) error {
		return nil
	}

	stage, err := createReceiverStage(
		"test",
		[]Integration{integration},
		func() time.Duration { return 0 },
		notificationLog,
		NewMetrics(registry, featurecontrol.NoopFlags{}),
		eventrecorder.NopRecorder(),
		featurecontrol.NoopFlags{},
		manager,
		promslog.NewNopLogger(),
	)
	require.NoError(t, err)

	alertToSend := alert.New(model.Alert{
		Labels: model.LabelSet{model.AlertNameLabel: "queued-alert", "instance": "one"},
	}, time.Now().UTC(), false)

	ctx := context.Background()
	ctx = WithReceiverName(ctx, "test")
	ctx = WithGroupKey(ctx, "group-key")
	ctx = WithRepeatInterval(ctx, time.Hour)

	_, remaining, err := stage.Exec(ctx, promslog.NewNopLogger(), alertToSend)
	require.NoError(t, err)
	require.Len(t, remaining, 1, "queue stage must keep the batch visible to SetNotifiesStage")

	select {
	case got := <-delivered:
		require.Equal(t, "queued-alert", got.Name())
		require.Equal(t, "one", string(got.Labels["instance"]))
	case <-time.After(2 * time.Second):
		t.Fatal("queued notification was not delivered through RetryStage")
	}

	require.Eventually(t, func() bool {
		matches, err := filepath.Glob(filepath.Join(root, "*", "*.json"))
		require.NoError(t, err)
		return len(matches) == 0
	}, 2*time.Second, 5*time.Millisecond)
}
