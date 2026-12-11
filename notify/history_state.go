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

	"github.com/prometheus/common/model"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/eventrecorder"
	"github.com/prometheus/alertmanager/history"
	"github.com/prometheus/alertmanager/marker"
)

// RecordPipelineHistory derives the final alert state from a completed
// notification pipeline and records deduplicated history events. It is called
// after the mute and notification stages have updated the request context.
func RecordPipelineHistory(ctx context.Context, recorder eventrecorder.Recorder, alerts ...*alert.Alert) {
	mutedDetails, _ := MutedAlertDetails(ctx)
	mutedFingerprints := make(map[model.Fingerprint]struct{}, len(mutedDetails))
	for _, alrt := range mutedDetails {
		if alrt != nil {
			mutedFingerprints[alrt.Fingerprint()] = struct{}{}
		}
	}
	muteReasons, _ := MuteReasons(ctx)

	alertMarker, hasMarker := marker.FromContext(ctx)
	receiver, _ := ReceiverName(ctx)
	groupKey, _ := GroupKey(ctx)
	now, hasNow := Now(ctx)

	for _, alrt := range alerts {
		if alrt == nil {
			continue
		}
		// Resolution is recorded from the authoritative resolved slice after
		// a successful flush; do not emit a transient active state first.
		if hasNow && !alrt.EndsAt.IsZero() && !alrt.EndsAt.After(now) {
			continue
		}

		var status alert.AlertStatus
		if hasMarker {
			status = alertMarker.Status(alrt.Fingerprint())
		}

		switch {
		case len(status.SilencedBy) > 0:
			recorder.RecordAlertState(
				alrt, history.StateSuppressed, status.SilencedBy,
				SuppressedReasonSilence, receiver, groupKey,
			)
		case len(status.InhibitedBy) > 0:
			recorder.RecordAlertState(
				alrt, history.StateSuppressed, status.InhibitedBy,
				SuppressedReasonInhibition, receiver, groupKey,
			)
		default:
			if _, mutedByTimeInterval := mutedFingerprints[alrt.Fingerprint()]; mutedByTimeInterval {
				reason := muteReasons[alrt.Fingerprint()]
				if reason == "" {
					reason = SuppressedReasonMuteTimeInterval
				}
				recorder.RecordNotificationSuppressed(
					alrt, receiver, groupKey, reason,
				)
				continue
			}
			recorder.RecordAlertState(
				alrt, history.StateActive, nil, "", receiver, groupKey,
			)
		}
	}
}
