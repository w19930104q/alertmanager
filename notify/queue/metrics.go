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
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
)

// Metrics contains queue observability metrics.
type Metrics struct {
	depth    *prometheus.GaugeVec
	enqueued *prometheus.CounterVec
	merged   *prometheus.CounterVec
	sent     *prometheus.CounterVec
	failed   *prometheus.CounterVec
}

func newMetrics(r prometheus.Registerer) *Metrics {
	m := &Metrics{
		depth: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "alertmanager",
			Name:      "notification_queue_depth",
			Help:      "Number of notification batches waiting in a persistent receiver queue.",
		}, []string{"receiver", "integration", "index"}),
		enqueued: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "alertmanager",
			Name:      "notification_queue_enqueued_total",
			Help:      "Total number of notification batches written to persistent receiver queues.",
		}, []string{"receiver", "integration", "index"}),
		merged: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "alertmanager",
			Name:      "notification_queue_merged_total",
			Help:      "Total number of notification batches coalesced by a receiver queue.",
		}, []string{"receiver", "integration", "index"}),
		sent: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "alertmanager",
			Name:      "notification_queue_sent_total",
			Help:      "Total number of notification batches dispatched from a receiver queue.",
		}, []string{"receiver", "integration", "index"}),
		failed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "alertmanager",
			Name:      "notification_queue_delivery_errors_total",
			Help:      "Total number of failed delivery attempts from a receiver queue.",
		}, []string{"receiver", "integration", "index"}),
	}
	if r != nil {
		r.MustRegister(m.depth, m.enqueued, m.merged, m.sent, m.failed)
	}
	return m
}

func (m *Metrics) labels(id Identity) prometheus.Labels {
	return prometheus.Labels{
		"receiver":    id.Receiver,
		"integration": id.Integration,
		"index":       strconv.Itoa(id.Index),
	}
}
