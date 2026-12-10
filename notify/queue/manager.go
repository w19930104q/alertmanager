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
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"
)

// ErrClosed is returned when a queue is used after its manager has stopped.
var ErrClosed = errors.New("notification queue manager is closed")

// Identity uniquely identifies one integration inside one receiver.
type Identity struct {
	Receiver    string
	Integration string
	Index       int
}

// Key returns the stable queue key for an identity.
func (id Identity) Key() string {
	return fmt.Sprintf("%s\x00%s\x00%d", id.Receiver, id.Integration, id.Index)
}

// Sender delivers one durable job. It should return nil after the
// notification has been accepted by the underlying pipeline.
type Sender func(context.Context, *Job) error

// Options configures a Manager.
type Options struct {
	RootDir    string
	Logger     *slog.Logger
	Registerer prometheus.Registerer
	Now        func() time.Time
}

// Manager owns the durable queues for all configured receiver integrations.
type Manager struct {
	store   *Store
	metrics *Metrics
	logger  *slog.Logger
	now     func() time.Time

	mu     sync.Mutex
	queues map[string]*Queue
	closed bool
}

// NewManager opens the durable store and creates the queue manager. Jobs are
// recovered when an individual queue is first requested.
func NewManager(opts Options) (*Manager, error) {
	store, err := NewStore(opts.RootDir)
	if err != nil {
		return nil, err
	}
	logger := opts.Logger
	if logger == nil {
		logger = promslog.NewNopLogger()
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Manager{
		store:   store,
		metrics: newMetrics(opts.Registerer),
		logger:  logger.With("component", "notification-queue"),
		now:     now,
		queues:  make(map[string]*Queue),
	}, nil
}

// Queue returns the queue for id, creating and recovering it on first use.
// The sender and policy are updated on every configuration reload while the
// durable queue and its pending jobs remain continuous.
func (m *Manager) Queue(id Identity, policy Policy, sender Sender) (*Queue, error) {
	key := id.Key()
	policy = policy.Normalized()
	if err := policy.Validate(); err != nil {
		return nil, fmt.Errorf("invalid queue policy for %s: %w", key, err)
	}
	if sender == nil {
		return nil, fmt.Errorf("queue sender is required for %s", key)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, ErrClosed
	}

	q, ok := m.queues[key]
	if !ok {
		var err error
		q, err = newQueue(m, id, policy, sender)
		if err != nil {
			return nil, err
		}
		m.queues[key] = q
		q.start()
	} else {
		q.update(policy, sender)
	}
	return q, nil
}

// Close stops all queue workers. Persisted jobs remain on disk and are
// recovered by the next process.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	queues := make([]*Queue, 0, len(m.queues))
	for q := range maps.Values(m.queues) {
		queues = append(queues, q)
	}
	m.mu.Unlock()

	var errs []error
	for _, q := range queues {
		if err := q.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Queue is one durable FIFO queue and its rate-limited worker.
type Queue struct {
	manager *Manager
	id      Identity
	key     string
	store   *Store
	metrics *Metrics
	logger  *slog.Logger
	now     func() time.Time
	labels  prometheus.Labels

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	wake   chan struct{}

	closeOnce sync.Once
	closed    atomic.Bool

	mu         sync.Mutex
	policy     Policy
	limiter    rateLimiter
	sender     Sender
	jobs       []*Job
	byGroup    map[string]*Job
	inFlight   map[string]*Job
	cooldown   map[string]*Job
	nextSeq    uint64
	retryDelay time.Duration
}

// rateLimiter is the subset of *rate.Limiter used by Queue.
type rateLimiter interface {
	Wait(ctx context.Context) error
}

func newQueue(m *Manager, id Identity, policy Policy, sender Sender) (*Queue, error) {
	key := id.Key()
	jobs, err := m.store.Load(key)
	if err != nil {
		return nil, fmt.Errorf("recover queue %s: %w", key, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	q := &Queue{
		manager:    m,
		id:         id,
		key:        key,
		store:      m.store,
		metrics:    m.metrics,
		logger:     m.logger.With("receiver", id.Receiver, "integration", id.Integration, "index", id.Index),
		now:        m.now,
		labels:     m.metrics.labels(id),
		ctx:        ctx,
		cancel:     cancel,
		wake:       make(chan struct{}, 1),
		policy:     policy,
		limiter:    policy.limiter(),
		sender:     sender,
		byGroup:    make(map[string]*Job, len(jobs)),
		inFlight:   make(map[string]*Job),
		cooldown:   make(map[string]*Job),
		nextSeq:    1,
		retryDelay: 100 * time.Millisecond,
	}
	for _, job := range jobs {
		q.jobs = append(q.jobs, job)
		q.byGroup[job.GroupKey] = job
		q.cooldown[job.GroupKey] = job
		if job.Seq >= q.nextSeq {
			q.nextSeq = job.Seq + 1
		}
	}
	q.metrics.depth.With(q.labels).Set(float64(len(q.jobs)))
	return q, nil
}

func (q *Queue) start() {
	q.wg.Add(1)
	go q.run()
}

func (q *Queue) update(policy Policy, sender Sender) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.policy = policy
	q.limiter = policy.limiter()
	q.sender = sender
}

// Close stops the worker. It does not delete persisted jobs.
func (q *Queue) Close() error {
	q.closeOnce.Do(func() {
		q.closed.Store(true)
		q.cancel()
	})
	q.wg.Wait()
	return nil
}

// Enqueue persists a batch and either appends it or coalesces it with an
// equivalent pending/recent batch.
func (q *Queue) Enqueue(_ context.Context, job *Job) (bool, error) {
	if q.closed.Load() {
		return false, ErrClosed
	}
	if job == nil {
		return false, fmt.Errorf("cannot enqueue nil job")
	}

	now := q.now()
	q.mu.Lock()
	defer q.mu.Unlock()

	job.Key = q.key
	if job.ID == "" {
		job.ID = ulid.Make().String()
	}
	job.CreatedAt = now
	job.UpdatedAt = now

	if existing := q.byGroup[job.GroupKey]; existing != nil {
		MergeJob(existing, job, now)
		if err := q.store.Save(existing); err != nil {
			return false, err
		}
		q.metrics.merged.With(q.labels).Inc()
		q.signalLocked()
		return true, nil
	}

	if q.policy.Cooldown > 0 {
		_, delivering := q.inFlight[job.GroupKey]
		if !delivering {
			if recent := q.cooldown[job.GroupKey]; recent != nil && job.SameNotificationState(recent) {
				reference := recent.SentAt
				if reference.IsZero() {
					reference = recent.UpdatedAt
				}
				if now.Sub(reference) <= q.policy.Cooldown {
					q.metrics.merged.With(q.labels).Inc()
					return true, nil
				}
			}
		}
	}

	job.Seq = q.nextSeq
	q.nextSeq++
	q.jobs = append(q.jobs, job)
	q.byGroup[job.GroupKey] = job
	q.cooldown[job.GroupKey] = job
	if err := q.store.Save(job); err != nil {
		// Remove the in-memory reservation if durability failed.
		q.jobs = q.jobs[:len(q.jobs)-1]
		delete(q.byGroup, job.GroupKey)
		delete(q.cooldown, job.GroupKey)
		q.nextSeq--
		return false, err
	}

	q.metrics.enqueued.With(q.labels).Inc()
	q.metrics.depth.With(q.labels).Set(float64(len(q.jobs)))
	q.signalLocked()
	return false, nil
}

func (q *Queue) signalLocked() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *Queue) run() {
	defer q.wg.Done()

	for {
		job, limiter, sender, ok := q.claim()
		if !ok {
			if q.closed.Load() {
				return
			}
			select {
			case <-q.wake:
				continue
			case <-q.ctx.Done():
				return
			}
		}

		for {
			if err := limiter.Wait(q.ctx); err != nil {
				return
			}
			if err := sender(q.ctx, job); err != nil {
				if q.ctx.Err() != nil || q.closed.Load() {
					return
				}
				q.metrics.failed.With(q.labels).Inc()
				q.logger.Error("Queued notification delivery failed; retaining job", "job_id", job.ID, "group_key", job.GroupKey, "err", err)
				if !q.waitRetry() {
					return
				}
				continue
			}

			if err := q.store.Delete(job); err != nil {
				q.metrics.failed.With(q.labels).Inc()
				q.logger.Error("Failed to remove delivered queue job; it will be redelivered", "job_id", job.ID, "err", err)
				if !q.waitRetry() {
					return
				}
				continue
			}
			break
		}

		q.finish(job)
		q.metrics.sent.With(q.labels).Inc()
		q.logger.Debug("Sent queued notification", "job_id", job.ID, "group_key", job.GroupKey, "merges", job.Merges)
	}
}

func (q *Queue) claim() (*Job, rateLimiter, Sender, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.jobs) == 0 {
		return nil, nil, nil, false
	}
	job := q.jobs[0]
	q.jobs = q.jobs[1:]
	delete(q.byGroup, job.GroupKey)
	q.inFlight[job.GroupKey] = job
	q.metrics.depth.With(q.labels).Set(float64(len(q.jobs)))
	return job, q.limiter, q.sender, true
}

func (q *Queue) finish(job *Job) {
	now := q.now()
	q.mu.Lock()
	defer q.mu.Unlock()
	delete(q.inFlight, job.GroupKey)
	job.SentAt = now
	q.cooldown[job.GroupKey] = job
	q.metrics.depth.With(q.labels).Set(float64(len(q.jobs)))
}

func (q *Queue) waitRetry() bool {
	q.mu.Lock()
	delay := q.retryDelay
	q.retryDelay *= 2
	if q.retryDelay > 30*time.Second {
		q.retryDelay = 30 * time.Second
	}
	q.mu.Unlock()

	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-q.ctx.Done():
		return false
	}
}
