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
	"maps"
	"time"

	"github.com/go-openapi/runtime/middleware"
	"github.com/go-openapi/strfmt"

	open_api_models "github.com/prometheus/alertmanager/api/v2/models"
	alert_ops "github.com/prometheus/alertmanager/api/v2/restapi/operations/alert"
	"github.com/prometheus/alertmanager/history"
)

// SetHistoryStore attaches the queryable alert history store to the API.
func (api *API) SetHistoryStore(store *history.Store) {
	api.history = store
}

func (api *API) getAlertHistoryHandler(params alert_ops.GetAlertHistoryParams) middleware.Responder {
	logger := api.requestLogger(params.HTTPRequest)

	_, span := tracer.Start(params.HTTPRequest.Context(), "api.getAlertHistoryHandler")
	defer span.End()

	if api.history == nil {
		logger.Error("Alert history store is not configured")
		return alert_ops.NewGetAlertHistoryInternalServerError().WithPayload("alert history storage is not configured")
	}

	matchers, err := parseFilter(params.Filter)
	if err != nil {
		logger.Debug("Failed to parse history matchers", "err", err)
		return alert_ops.NewGetAlertHistoryBadRequest().WithPayload(err.Error())
	}

	query := history.QueryParams{Matchers: matchers}
	if params.Start != nil {
		query.Start = time.Time(*params.Start)
	}
	if params.End != nil {
		query.End = time.Time(*params.End)
	}
	if params.Limit != nil {
		query.Limit = int(*params.Limit)
	}
	if params.Offset != nil {
		query.Offset = int(*params.Offset)
	}

	result, err := api.history.Query(params.HTTPRequest.Context(), query)
	if err != nil {
		logger.Error("Failed to query alert history", "err", err)
		return alert_ops.NewGetAlertHistoryInternalServerError().WithPayload(err.Error())
	}

	limit := int64(query.Limit)
	if limit <= 0 {
		limit = history.DefaultQueryLimit
	}
	offset := int64(max(query.Offset, 0))
	return alert_ops.NewGetAlertHistoryOK().WithPayload(alertHistoryResponseFromStore(result, limit, offset))
}

func alertHistoryResponseFromStore(result *history.QueryResult, limit, offset int64) *open_api_models.AlertHistoryResponse {
	total := int64(result.Total)
	response := &open_api_models.AlertHistoryResponse{
		Total:   &total,
		Limit:   &limit,
		Offset:  &offset,
		Records: make([]*open_api_models.AlertHistoryRecord, 0, len(result.Records)),
	}
	for _, record := range result.Records {
		response.Records = append(response.Records, alertHistoryRecordFromStore(record))
	}
	return response
}

func alertHistoryRecordFromStore(record *history.Record) *open_api_models.AlertHistoryRecord {
	id := record.ID
	eventTime := strfmt.DateTime(record.Time)
	recordedAt := strfmt.DateTime(record.RecordedAt)
	eventType := string(record.Type)

	apiRecord := &open_api_models.AlertHistoryRecord{
		ID:             &id,
		Time:           &eventTime,
		RecordedAt:     &recordedAt,
		Type:           &eventType,
		PreviousState:  string(record.PreviousState),
		State:          string(record.State),
		SuppressedBy:   slicesCloneStrings(record.SuppressedBy),
		SuppressReason: record.SuppressReason,
		Receiver:       record.Receiver,
		GroupKey:       record.GroupKey,
		Alerts:         make([]*open_api_models.AlertHistoryAlert, 0, len(record.Alerts)),
	}
	if record.Alert != nil {
		apiRecord.Alert = alertHistoryAlertFromStore(*record.Alert)
	}
	if record.Delivery != nil {
		apiRecord.Delivery = alertHistoryDeliveryFromStore(record.Delivery)
	}
	for i := range record.Alerts {
		apiRecord.Alerts = append(apiRecord.Alerts, alertHistoryAlertFromStore(record.Alerts[i]))
	}
	return apiRecord
}

func alertHistoryAlertFromStore(alert history.AlertSnapshot) *open_api_models.AlertHistoryAlert {
	fingerprint := alert.Fingerprint
	startsAt := strfmt.DateTime(alert.StartsAt)
	apiAlert := &open_api_models.AlertHistoryAlert{
		Fingerprint:  &fingerprint,
		Labels:       alertHistoryLabelSet(alert.Labels),
		Annotations:  alertHistoryLabelSet(alert.Annotations),
		StartsAt:     &startsAt,
		GeneratorURL: alert.GeneratorURL,
	}
	if !alert.EndsAt.IsZero() {
		endsAt := strfmt.DateTime(alert.EndsAt)
		apiAlert.EndsAt = endsAt
	}
	return apiAlert
}

func alertHistoryDeliveryFromStore(delivery *history.Delivery) *open_api_models.AlertHistoryDelivery {
	receiver := delivery.Receiver
	integration := delivery.Integration
	attempt := int64(delivery.Attempt)
	integrationIndex := int64(delivery.IntegrationIndex)
	success := delivery.Success
	durationMS := delivery.DurationMS
	return &open_api_models.AlertHistoryDelivery{
		Receiver:         &receiver,
		Integration:      &integration,
		IntegrationIndex: integrationIndex,
		Attempt:          &attempt,
		Success:          &success,
		Error:            delivery.Error,
		DurationMs:       &durationMS,
		Reason:           delivery.Reason,
		GroupKey:         delivery.GroupKey,
	}
}

func alertHistoryLabelSet(labels map[string]string) open_api_models.LabelSet {
	result := make(open_api_models.LabelSet, len(labels))
	maps.Copy(result, labels)
	return result
}

func slicesCloneStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return append([]string(nil), values...)
}
