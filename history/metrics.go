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

package history

import "github.com/prometheus/client_golang/prometheus"

type metrics struct {
	recordsTotal     *prometheus.CounterVec
	queriesTotal     prometheus.Counter
	queryErrorsTotal prometheus.Counter
	queryDuration    prometheus.Histogram
	droppedEvents    *prometheus.CounterVec
	diskWriteErrors  prometheus.Counter
	gcRemoved        prometheus.Counter
}

func newMetrics(r prometheus.Registerer) *metrics {
	m := &metrics{
		recordsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "alertmanager_alert_history_records_total",
			Help: "Total number of alert history records accepted by the in-memory store.",
		}, []string{"event_type"}),
		queriesTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "alertmanager_alert_history_queries_total",
			Help: "Total number of alert history queries served.",
		}),
		queryErrorsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "alertmanager_alert_history_query_errors_total",
			Help: "Total number of alert history queries that failed.",
		}),
		queryDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:                           "alertmanager_alert_history_query_duration_seconds",
			Help:                           "Duration of alert history query evaluation.",
			Buckets:                        prometheus.ExponentialBuckets(0.001, 2, 15),
			NativeHistogramBucketFactor:    1.1,
			NativeHistogramMaxBucketNumber: 100,
		}),
		droppedEvents: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "alertmanager_alert_history_dropped_total",
			Help: "Total number of history records dropped because the disk write queue was full.",
		}, []string{"event_type"}),
		diskWriteErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "alertmanager_alert_history_disk_write_errors_total",
			Help: "Total number of failures while appending history records to disk.",
		}),
		gcRemoved: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "alertmanager_alert_history_gc_records_removed_total",
			Help: "Total number of history records removed by retention garbage collection.",
		}),
	}

	if r != nil {
		r.MustRegister(
			m.recordsTotal,
			m.queriesTotal,
			m.queryErrorsTotal,
			m.queryDuration,
			m.droppedEvents,
			m.diskWriteErrors,
			m.gcRemoved,
		)
	}
	return m
}
