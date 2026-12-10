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

package queue

import (
	"slices"
	"sort"
	"time"

	"github.com/prometheus/common/model"

	"github.com/prometheus/alertmanager/alert"
)

// Job is one durable notification batch for one receiver integration.
type Job struct {
	// Seq is the per-queue FIFO sequence number.
	Seq uint64 `json:"seq"`
	// ID is the stable identifier used in the durable file name.
	ID string `json:"id"`
	// Key is the stable queue identity (receiver, integration and index).
	Key string `json:"key"`

	// GroupKey is the Alertmanager aggregation group key.
	GroupKey string `json:"group_key"`
	// ReceiverName is the configured receiver name.
	ReceiverName string `json:"receiver_name"`
	// Reason is the notify.NotifyReason value that caused the batch.
	Reason int `json:"reason"`
	// RepeatInterval is the route repeat interval attached to the batch.
	RepeatInterval time.Duration `json:"repeat_interval"`
	// FlushID is the aggregation group flush identifier.
	FlushID uint64 `json:"flush_id"`

	FiringAlerts   []uint64       `json:"firing_alerts,omitempty"`
	ResolvedAlerts []uint64       `json:"resolved_alerts,omitempty"`
	GroupLabels    model.LabelSet `json:"group_labels,omitempty"`
	RouteLabels    model.LabelSet `json:"route_labels,omitempty"`

	// Alerts are the complete notification payload. They are serialized
	// with the job so a restart can continue delivery without the in-memory
	// alert provider.
	Alerts []*alert.Alert `json:"alerts"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	SentAt    time.Time `json:"-"`
	Merges    int       `json:"merges,omitempty"`
}

// MergeJob combines a newer batch into an existing pending job. The existing
// job keeps its queue position and identity; the newest alert state wins.
func MergeJob(dst, src *Job, now time.Time) {
	dst.Alerts = mergeAlerts(dst.Alerts, src.Alerts)
	dst.FiringAlerts = unionUint64s(dst.FiringAlerts, src.FiringAlerts)
	dst.ResolvedAlerts = unionUint64s(dst.ResolvedAlerts, src.ResolvedAlerts)

	dst.Reason = src.Reason
	dst.RepeatInterval = src.RepeatInterval
	dst.FlushID = src.FlushID
	if len(src.GroupLabels) > 0 {
		dst.GroupLabels = src.GroupLabels
	}
	if len(src.RouteLabels) > 0 {
		dst.RouteLabels = src.RouteLabels
	}

	dst.UpdatedAt = now
	dst.Merges++
}

// SameNotificationState reports whether two jobs describe the same alert
// identity and firing/resolved partition.
func (j *Job) SameNotificationState(other *Job) bool {
	return sameUint64Set(j.FiringAlerts, other.FiringAlerts) &&
		sameUint64Set(j.ResolvedAlerts, other.ResolvedAlerts)
}

func mergeAlerts(existing, incoming []*alert.Alert) []*alert.Alert {
	byFingerprint := make(map[model.Fingerprint]int, len(existing)+len(incoming))
	merged := make([]*alert.Alert, 0, len(existing)+len(incoming))

	for _, a := range existing {
		if a == nil {
			continue
		}
		byFingerprint[a.Fingerprint()] = len(merged)
		merged = append(merged, a)
	}

	for _, a := range incoming {
		if a == nil {
			continue
		}
		fp := a.Fingerprint()
		if i, ok := byFingerprint[fp]; ok {
			merged[i] = merged[i].Merge(a)
			continue
		}
		byFingerprint[fp] = len(merged)
		merged = append(merged, a)
	}

	sort.Sort(alert.AlertSlice(merged))
	return merged
}

func unionUint64s(a, b []uint64) []uint64 {
	seen := make(map[uint64]struct{}, len(a)+len(b))
	out := make([]uint64, 0, len(a)+len(b))
	for _, v := range a {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	for _, v := range b {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

func sameUint64Set(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[uint64]struct{}, len(a))
	for _, v := range a {
		seen[v] = struct{}{}
	}
	for _, v := range b {
		if _, ok := seen[v]; !ok {
			return false
		}
	}
	return true
}
