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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-openapi/strfmt"
	"github.com/prometheus/common/promslog"
	"github.com/stretchr/testify/require"

	open_api_models "github.com/prometheus/alertmanager/api/v2/models"
	alert_ops "github.com/prometheus/alertmanager/api/v2/restapi/operations/alert"
	"github.com/prometheus/alertmanager/history"
)

func TestGetAlertHistoryHandler(t *testing.T) {
	t.Parallel()

	store, err := history.New(history.Options{
		Retention:           history.DefaultRetention,
		MaintenanceInterval: time.Hour,
		Logger:              promslog.NewNopLogger(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	startedAt := time.Now().Add(-time.Minute).UTC()
	alert := history.AlertSnapshot{
		Fingerprint: "history-fp",
		Labels:      map[string]string{"alertname": "HistoryTest", "env": "test"},
		StartsAt:    startedAt,
	}
	store.RecordTriggered(alert, startedAt)
	store.RecordDelivery(history.DeliveryBatch{
		Time: time.Now().UTC(),
		Delivery: history.Delivery{
			Receiver: "team", Integration: "webhook", Attempt: 1, Success: true, DurationMS: 7,
		},
		Alerts: []history.AlertSnapshot{alert},
	})

	api := &API{history: store, logger: promslog.NewNopLogger()}
	limit := int64(10)
	offset := int64(0)
	start := strfmt.DateTime(startedAt.Add(-time.Hour))
	params := alert_ops.GetAlertHistoryParams{
		HTTPRequest: httptest.NewRequest(http.MethodGet, "/api/v2/alert-history", nil),
		Filter:      []string{`alertname="HistoryTest"`},
		Limit:       &limit,
		Offset:      &offset,
		Start:       &start,
	}

	response, ok := api.getAlertHistoryHandler(params).(*alert_ops.GetAlertHistoryOK)
	require.True(t, ok)
	require.NotNil(t, response.Payload)
	require.Equal(t, int64(2), *response.Payload.Total)
	require.Equal(t, int64(10), *response.Payload.Limit)
	require.Len(t, response.Payload.Records, 2)
	require.Equal(t, "triggered", *response.Payload.Records[0].Type)
	require.Equal(t, "notification_attempt", *response.Payload.Records[1].Type)
	require.NotNil(t, response.Payload.Records[1].Delivery)
	require.Equal(t, "webhook", *response.Payload.Records[1].Delivery.Integration)
	require.True(t, *response.Payload.Records[1].Delivery.Success)
}

func TestGetAlertHistoryHandlerInvalidMatcher(t *testing.T) {
	t.Parallel()

	store, err := history.New(history.Options{
		Retention:           history.DefaultRetention,
		MaintenanceInterval: time.Hour,
		Logger:              promslog.NewNopLogger(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	api := &API{history: store, logger: promslog.NewNopLogger()}
	params := alert_ops.GetAlertHistoryParams{
		HTTPRequest: httptest.NewRequest(http.MethodGet, "/api/v2/alert-history", nil),
		Filter:      []string{`alertname=~"["`},
	}
	response, ok := api.getAlertHistoryHandler(params).(*alert_ops.GetAlertHistoryBadRequest)
	require.True(t, ok)
	require.NotEmpty(t, response.Payload)
}

func TestGetAlertHistoryRouteThroughGeneratedHandler(t *testing.T) {
	t.Parallel()

	store, err := history.New(history.Options{
		Retention:           history.DefaultRetention,
		MaintenanceInterval: time.Hour,
		Logger:              promslog.NewNopLogger(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	store.RecordTriggered(history.AlertSnapshot{
		Fingerprint: "route-fp",
		Labels:      map[string]string{"alertname": "RouteHistory"},
		StartsAt:    time.Now().UTC(),
	}, time.Now().UTC())

	api, err := NewAPI(nil, nil, nil, nil, promslog.NewNopLogger(), nil)
	require.NoError(t, err)
	api.SetHistoryStore(store)

	request := httptest.NewRequest(http.MethodGet, "/api/v2/alert-history?filter="+`alertname%3D%22RouteHistory%22`, nil)
	recorder := httptest.NewRecorder()
	api.Handler.ServeHTTP(recorder, request)

	require.Equal(t, http.StatusOK, recorder.Code)
	var payload open_api_models.AlertHistoryResponse
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &payload))
	require.Equal(t, int64(1), *payload.Total)
	require.Len(t, payload.Records, 1)
	require.Equal(t, "route-fp", *payload.Records[0].Alert.Fingerprint)
}
