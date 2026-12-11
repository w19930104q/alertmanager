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

// Package history stores queryable records of alert lifecycle changes and
// notification delivery attempts.
package history

import (
	"time"

	"github.com/prometheus/alertmanager/pkg/labels"
)

// EventType identifies the kind of history record.
type EventType string

const (
	// EventTriggered is recorded when an alert fingerprint first enters
	// Alertmanager for a particular StartsAt occurrence.
	EventTriggered EventType = "triggered"
	// EventStateChanged is recorded when an alert's effective state changes.
	EventStateChanged EventType = "state_changed"
	// EventResolved is recorded after a resolved alert has been processed.
	EventResolved EventType = "resolved"
	// EventNotificationAttempt is recorded for every integration send attempt.
	EventNotificationAttempt EventType = "notification_attempt"
	// EventNotificationSuppressed is recorded when a route mute prevents delivery.
	EventNotificationSuppressed EventType = "notification_suppressed"
)

// State is the lifecycle state recorded for an alert occurrence.
type State string

const (
	// StateUnprocessed means the pipeline has not evaluated the alert yet.
	StateUnprocessed State = "unprocessed"
	// StateActive means the alert is firing and is not muted.
	StateActive State = "active"
	// StateSuppressed means a silence, inhibition rule, or time interval mutes it.
	StateSuppressed State = "suppressed"
	// StateResolved means the alert's end time has been processed.
	StateResolved State = "resolved"
)

// AlertSnapshot is the immutable label and time information retained for an
// alert in a history record.
type AlertSnapshot struct {
	Fingerprint  string            `json:"fingerprint"`
	Labels       map[string]string `json:"labels"`
	Annotations  map[string]string `json:"annotations,omitempty"`
	StartsAt     time.Time         `json:"startsAt"`
	EndsAt       time.Time         `json:"endsAt,omitempty"`
	GeneratorURL string            `json:"generatorUrl,omitempty"`
}

// Delivery describes one attempt to deliver an alert batch to one integration.
type Delivery struct {
	Receiver         string `json:"receiver"`
	Integration      string `json:"integration"`
	IntegrationIndex int    `json:"integrationIndex,omitempty"`
	Attempt          int    `json:"attempt"`
	Success          bool   `json:"success"`
	Error            string `json:"error,omitempty"`
	DurationMS       int64  `json:"durationMs"`
	Reason           string `json:"reason,omitempty"`
	GroupKey         string `json:"groupKey,omitempty"`
}

// Record is one append-only alert history entry.
type Record struct {
	ID             uint64          `json:"id"`
	Time           time.Time       `json:"time"`
	RecordedAt     time.Time       `json:"recordedAt"`
	Type           EventType       `json:"type"`
	Alert          *AlertSnapshot  `json:"alert,omitempty"`
	PreviousState  State           `json:"previousState,omitempty"`
	State          State           `json:"state,omitempty"`
	SuppressedBy   []string        `json:"suppressedBy,omitempty"`
	SuppressReason string          `json:"suppressReason,omitempty"`
	Receiver       string          `json:"receiver,omitempty"`
	GroupKey       string          `json:"groupKey,omitempty"`
	Delivery       *Delivery       `json:"delivery,omitempty"`
	Alerts         []AlertSnapshot `json:"alerts,omitempty"`
}

// DeliveryBatch is the input for a notification attempt record.
type DeliveryBatch struct {
	Time     time.Time
	Delivery Delivery
	Alerts   []AlertSnapshot
}

// StateChange is the input for a deduplicated alert state transition.
type StateChange struct {
	Alert          AlertSnapshot
	State          State
	PreviousState  State
	SuppressedBy   []string
	SuppressReason string
	Receiver       string
	GroupKey       string
	At             time.Time
}

// QueryParams filters history records by business time and label matchers.
type QueryParams struct {
	Start    time.Time
	End      time.Time
	Matchers []*labels.Matcher
	Limit    int
	Offset   int
}

// QueryResult contains the page of records and the total matching count before
// pagination.
type QueryResult struct {
	Total   int
	Records []*Record
}
