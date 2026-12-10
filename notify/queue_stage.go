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
	"fmt"
	"log/slog"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/notify/queue"
)

// PipelineOption configures a PipelineBuilder.
type PipelineOption func(*PipelineBuilder)

// WithNotificationQueueManager enables durable per-integration queues.
func WithNotificationQueueManager(manager *queue.Manager) PipelineOption {
	return func(pb *PipelineBuilder) {
		pb.queue = manager
	}
}

// WithPipelineLogger sets the logger used by queue workers when they run
// the existing retry stage.
func WithPipelineLogger(logger *slog.Logger) PipelineOption {
	return func(pb *PipelineBuilder) {
		if logger != nil {
			pb.logger = logger
		}
	}
}

// QueueStage hands a deduplicated notification batch to a durable queue.
// It returns the alerts unchanged so the following SetNotifiesStage records
// the notification-log state after the batch has been durably accepted.
type QueueStage struct {
	q *queue.Queue
}

// NewQueueStage returns a QueueStage for the given queue.
func NewQueueStage(q *queue.Queue) *QueueStage {
	return &QueueStage{q: q}
}

// Exec implements Stage.
func (s *QueueStage) Exec(ctx context.Context, l *slog.Logger, alerts ...*alert.Alert) (context.Context, []*alert.Alert, error) {
	if len(alerts) == 0 {
		return ctx, alerts, nil
	}

	groupKey, ok := GroupKey(ctx)
	if !ok {
		return ctx, nil, errors.New("group key missing")
	}
	receiverName, _ := ReceiverName(ctx)
	repeatInterval, _ := RepeatInterval(ctx)
	reason, _ := NotificationReason(ctx)
	flushID, _ := FlushID(ctx)
	firingAlerts, _ := FiringAlerts(ctx)
	resolvedAlerts, _ := ResolvedAlerts(ctx)
	groupLabels, _ := GroupLabels(ctx)
	routeLabels, _ := RouteLabels(ctx)

	job := &queue.Job{
		GroupKey:       groupKey,
		ReceiverName:   receiverName,
		Reason:         int(reason),
		RepeatInterval: repeatInterval,
		FlushID:        flushID,
		FiringAlerts:   append([]uint64(nil), firingAlerts...),
		ResolvedAlerts: append([]uint64(nil), resolvedAlerts...),
		GroupLabels:    groupLabels,
		RouteLabels:    routeLabels,
		Alerts:         append([]*alert.Alert(nil), alerts...),
	}

	coalesced, err := s.q.Enqueue(ctx, job)
	if err != nil {
		return ctx, nil, fmt.Errorf("enqueue notification for group %q: %w", groupKey, err)
	}

	if coalesced {
		l.Debug("Coalesced notification into persistent queue", "receiver", receiverName, "group_key", groupKey, "num_alerts", len(alerts))
	} else {
		l.Debug("Queued notification for rate-limited delivery", "receiver", receiverName, "group_key", groupKey, "num_alerts", len(alerts))
	}
	return ctx, alerts, nil
}

// queueContext reconstructs the pipeline context needed by RetryStage and
// notification templates when a persisted job is delivered asynchronously.
func queueContext(ctx context.Context, job *queue.Job) context.Context {
	qctx := ctx
	qctx = WithReceiverName(qctx, job.ReceiverName)
	qctx = WithGroupKey(qctx, job.GroupKey)
	qctx = WithRepeatInterval(qctx, job.RepeatInterval)
	qctx = WithNotificationReason(qctx, NotifyReason(job.Reason))
	qctx = WithFlushID(qctx, job.FlushID)
	qctx = WithFiringAlerts(qctx, append([]uint64(nil), job.FiringAlerts...))
	qctx = WithResolvedAlerts(qctx, append([]uint64(nil), job.ResolvedAlerts...))
	if len(job.GroupLabels) > 0 {
		qctx = WithGroupLabels(qctx, job.GroupLabels)
	}
	if len(job.RouteLabels) > 0 {
		qctx = WithRouteLabels(qctx, job.RouteLabels)
	}
	return qctx
}
