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

package eventrecorder

import (
	"time"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/history"
)

// SetHistoryStore attaches the queryable alert history store. A recorder with
// no history store silently ignores the history-specific bridge methods.
func (r Recorder) SetHistoryStore(store *history.Store) {
	if r.core == nil {
		return
	}
	r.core.history = store
}

// RecordAlertTriggered records the first occurrence of a newly stored alert.
func (r Recorder) RecordAlertTriggered(alrt *alert.Alert) {
	if r.core == nil || r.core.history == nil || alrt == nil {
		return
	}
	r.core.history.RecordTriggered(HistorySnapshot(alrt), time.Now())
}

// RecordAlertStateChange records a deduplicated alert state transition.
func (r Recorder) RecordAlertStateChange(change history.StateChange) {
	if r.core == nil || r.core.history == nil {
		return
	}
	r.core.history.RecordStateChange(change)
}

// RecordAlertState records a deduplicated state transition for one alert.
func (r Recorder) RecordAlertState(alrt *alert.Alert, state history.State, suppressedBy []string, reason, receiver, groupKey string) {
	if r.core == nil || r.core.history == nil || alrt == nil {
		return
	}
	r.core.history.RecordStateChange(history.StateChange{
		Alert:          HistorySnapshot(alrt),
		State:          state,
		SuppressedBy:   suppressedBy,
		SuppressReason: reason,
		Receiver:       receiver,
		GroupKey:       groupKey,
		At:             time.Now(),
	})
}

// RecordAlertResolved records resolution of an alert occurrence.
func (r Recorder) RecordAlertResolved(alrt *alert.Alert) {
	if r.core == nil || r.core.history == nil || alrt == nil {
		return
	}
	r.core.history.RecordResolved(HistorySnapshot(alrt), time.Now())
}

// RecordDelivery records one notification integration attempt.
func (r Recorder) RecordDelivery(batch history.DeliveryBatch) {
	if r.core == nil || r.core.history == nil {
		return
	}
	r.core.history.RecordDelivery(batch)
}

// RecordDeliveryAttempt snapshots the delivered alerts and records one attempt.
func (r Recorder) RecordDeliveryAttempt(alerts []*alert.Alert, at time.Time, delivery history.Delivery) {
	if r.core == nil || r.core.history == nil {
		return
	}
	r.core.history.RecordDelivery(history.DeliveryBatch{
		Time:     at,
		Delivery: delivery,
		Alerts:   HistorySnapshots(alerts),
	})
}

// RecordNotificationSuppressed records a mute decision that prevented delivery.
func (r Recorder) RecordNotificationSuppressed(alrt *alert.Alert, receiver, groupKey, reason string) {
	if r.core == nil || r.core.history == nil || alrt == nil {
		return
	}
	r.core.history.RecordSuppressed(HistorySnapshot(alrt), receiver, groupKey, reason, time.Now())
}

// HistorySnapshot converts one alert into an immutable history snapshot.
func HistorySnapshot(alrt *alert.Alert) history.AlertSnapshot {
	return history.AlertSnapshot{
		Fingerprint:  alrt.Fingerprint().String(),
		Labels:       labelSetMap(alrt.Labels),
		Annotations:  labelSetMap(alrt.Annotations),
		StartsAt:     alrt.StartsAt,
		EndsAt:       alrt.EndsAt,
		GeneratorURL: string(alrt.GeneratorURL),
	}
}

// HistorySnapshots converts alerts into immutable history snapshots.
func HistorySnapshots(alerts []*alert.Alert) []history.AlertSnapshot {
	result := make([]history.AlertSnapshot, 0, len(alerts))
	for _, alrt := range alerts {
		if alrt != nil {
			result = append(result, HistorySnapshot(alrt))
		}
	}
	return result
}
