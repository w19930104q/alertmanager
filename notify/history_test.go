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
	"errors"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/model"
	"github.com/prometheus/common/promslog"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/eventrecorder"
	"github.com/prometheus/alertmanager/featurecontrol"
	"github.com/prometheus/alertmanager/history"
)

func newHistoryRecorderForTest(t *testing.T) (eventrecorder.Recorder, *history.Store) {
	t.Helper()
	store, err := history.New(history.Options{
		Retention:           history.DefaultRetention,
		MaintenanceInterval: time.Hour,
		Logger:              promslog.NewNopLogger(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	recorder := eventrecorder.NopRecorder()
	recorder.SetHistoryStore(store)
	return recorder, store
}

func TestRetryStageRecordsDeliveryHistory(t *testing.T) {
	t.Parallel()

	recorder, store := newHistoryRecorderForTest(t)
	alrt := alert.New(model.Alert{
		Labels: model.LabelSet{"alertname": "HistoryDelivery", "env": "test"},
	}, time.Now(), false)

	integration := NewIntegration(
		notifierFunc(func(context.Context, ...*alert.Alert) NotifyVerdict { return Success() }),
		sendResolved(true),
		"webhook",
		0,
		"team",
	)
	stage := NewRetryStage(integration, "team", NewMetrics(prometheus.NewRegistry(), featurecontrol.NoopFlags{}), recorder)

	_, _, err := stage.Exec(context.Background(), promslog.NewNopLogger(), alrt)
	require.NoError(t, err)

	result, err := store.Query(context.Background(), history.QueryParams{Limit: 10})
	require.NoError(t, err)
	require.Equal(t, 1, result.Total)
	record := result.Records[0]
	require.Equal(t, history.EventNotificationAttempt, record.Type)
	require.NotNil(t, record.Delivery)
	require.Equal(t, "team", record.Delivery.Receiver)
	require.Equal(t, "webhook", record.Delivery.Integration)
	require.Equal(t, 1, record.Delivery.Attempt)
	require.True(t, record.Delivery.Success)
	require.Len(t, record.Alerts, 1)
	require.Equal(t, "HistoryDelivery", record.Alerts[0].Labels["alertname"])
}

func TestRetryStageRecordsFailedDeliveryHistory(t *testing.T) {
	t.Parallel()

	recorder, store := newHistoryRecorderForTest(t)
	alrt := alert.New(model.Alert{
		Labels: model.LabelSet{"alertname": "HistoryFailure"},
	}, time.Now(), false)

	integration := NewIntegration(
		notifierFunc(func(context.Context, ...*alert.Alert) NotifyVerdict {
			return Unrecoverable(errors.New("webhook returned 500"), DefaultReason)
		}),
		sendResolved(true),
		"webhook",
		1,
		"team",
	)
	stage := NewRetryStage(integration, "team", NewMetrics(prometheus.NewRegistry(), featurecontrol.NoopFlags{}), recorder)

	_, _, err := stage.Exec(context.Background(), promslog.NewNopLogger(), alrt)
	require.ErrorContains(t, err, "webhook returned 500")

	result, err := store.Query(context.Background(), history.QueryParams{Limit: 10})
	require.NoError(t, err)
	require.Equal(t, 1, result.Total)
	delivery := result.Records[0].Delivery
	require.NotNil(t, delivery)
	require.False(t, delivery.Success)
	require.Contains(t, delivery.Error, "webhook returned 500")
	require.Equal(t, "webhook", delivery.Integration)
}
