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
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/model"
	"github.com/prometheus/common/promslog"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/alert"
)

func testIdentity() Identity {
	return Identity{Receiver: "receiver", Integration: "webhook", Index: 0}
}

func testAlert(alertName, instance string) *alert.Alert {
	startedAt := time.Unix(1700000000, 0).UTC()
	return alert.New(model.Alert{
		Labels: model.LabelSet{
			model.AlertNameLabel: model.LabelValue(alertName),
			"instance":           model.LabelValue(instance),
		},
		StartsAt: startedAt,
	}, startedAt, false)
}

func testJob(groupKey string, alerts ...*alert.Alert) *Job {
	hashes := make([]uint64, 0, len(alerts))
	for _, a := range alerts {
		hashes = append(hashes, uint64(a.Fingerprint()))
	}
	return &Job{
		GroupKey:     groupKey,
		ReceiverName: "receiver",
		Reason:       1,
		FiringAlerts: hashes,
		Alerts:       alerts,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
}

func newTestManager(t *testing.T, policy Policy, sender Sender) (*Manager, *Queue) {
	t.Helper()
	manager, err := NewManager(Options{
		RootDir:    t.TempDir(),
		Logger:     promslog.NewNopLogger(),
		Registerer: prometheus.NewRegistry(),
	})
	require.NoError(t, err)
	q, err := manager.Queue(testIdentity(), policy, sender)
	require.NoError(t, err)
	return manager, q
}

func waitForChannel[T any](t *testing.T, ch <-chan T, timeout time.Duration, message string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(timeout):
		t.Fatal(message)
		return *new(T)
	}
}

func TestQueueRateLimitPacesBatches(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var sentAt []time.Time
	sent := make(chan string, 5)
	manager, q := newTestManager(t, Policy{Rate: 10, Burst: 1}, func(_ context.Context, job *Job) error {
		mu.Lock()
		sentAt = append(sentAt, time.Now())
		mu.Unlock()
		sent <- job.GroupKey
		return nil
	})
	t.Cleanup(func() { require.NoError(t, manager.Close()) })

	for i := range 5 {
		job := testJob(fmt.Sprintf("group-%d", i), testAlert("rate", fmt.Sprintf("instance-%d", i)))
		coalesced, err := q.Enqueue(context.Background(), job)
		require.NoError(t, err)
		require.False(t, coalesced)
	}

	for range 5 {
		waitForChannel(t, sent, 2*time.Second, "timed out waiting for rate-limited job")
	}

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, sentAt, 5)
	for i := 1; i < len(sentAt); i++ {
		gap := sentAt[i].Sub(sentAt[i-1])
		require.GreaterOrEqual(t, gap, 70*time.Millisecond, "jobs were sent too quickly: gap=%s", gap)
	}
}

func TestQueueMergesPendingGroupBatchBeforeClaim(t *testing.T) {
	t.Parallel()

	manager, err := NewManager(Options{
		RootDir:    t.TempDir(),
		Logger:     promslog.NewNopLogger(),
		Registerer: prometheus.NewRegistry(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })

	q, err := newQueue(manager, testIdentity(), Policy{Rate: 1000, Burst: 100, Cooldown: time.Minute}, nil)
	require.NoError(t, err)

	first := testJob("group", testAlert("alert", "one"))
	coalesced, err := q.Enqueue(context.Background(), first)
	require.NoError(t, err)
	require.False(t, coalesced)

	second := testJob("group", testAlert("alert", "one"), testAlert("alert", "two"))
	coalesced, err = q.Enqueue(context.Background(), second)
	require.NoError(t, err)
	require.True(t, coalesced, "repeated group batch waiting in the queue should merge")

	require.Len(t, q.jobs, 1)
	require.Len(t, q.jobs[0].Alerts, 2)
	require.Equal(t, 1, q.jobs[0].Merges)
	matches, err := filepath.Glob(filepath.Join(manager.store.Root(), "*", "*.json"))
	require.NoError(t, err)
	require.Len(t, matches, 1)
}

func TestQueueInFlightGroupUpdateIsQueuedSeparately(t *testing.T) {
	t.Parallel()

	started := make(chan struct{}, 1)
	releaseFirst := make(chan struct{})
	sent := make(chan *Job, 2)
	var mu sync.Mutex
	calls := 0
	manager, q := newTestManager(t, Policy{Rate: 1000, Burst: 100, Cooldown: time.Minute}, func(ctx context.Context, job *Job) error {
		mu.Lock()
		calls++
		call := calls
		mu.Unlock()
		if call == 1 {
			select {
			case started <- struct{}{}:
			default:
			}
			select {
			case <-releaseFirst:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		sent <- job
		return nil
	})
	t.Cleanup(func() { require.NoError(t, manager.Close()) })

	first := testJob("group", testAlert("alert", "one"))
	coalesced, err := q.Enqueue(context.Background(), first)
	require.NoError(t, err)
	require.False(t, coalesced)
	waitForChannel(t, started, time.Second, "worker did not claim first job")

	second := testJob("group", testAlert("alert", "one"), testAlert("alert", "two"))
	coalesced, err = q.Enqueue(context.Background(), second)
	require.NoError(t, err)
	require.False(t, coalesced, "an update for a claimed job must create a new durable job")

	close(releaseFirst)
	firstJob := waitForChannel(t, sent, time.Second, "first job was not delivered")
	require.Len(t, firstJob.Alerts, 1)
	secondJob := waitForChannel(t, sent, time.Second, "updated job was not delivered")
	require.Len(t, secondJob.Alerts, 2)

	mu.Lock()
	require.Equal(t, 2, calls)
	mu.Unlock()
}

func TestQueueCooldownMergesIdenticalRecentBatch(t *testing.T) {
	t.Parallel()

	delivered := make(chan *Job, 2)
	manager, q := newTestManager(t, Policy{Rate: 1000, Burst: 100, Cooldown: time.Minute}, func(_ context.Context, job *Job) error {
		delivered <- job
		return nil
	})
	t.Cleanup(func() { require.NoError(t, manager.Close()) })

	job := testJob("group", testAlert("alert", "one"))
	coalesced, err := q.Enqueue(context.Background(), job)
	require.NoError(t, err)
	require.False(t, coalesced)
	waitForChannel(t, delivered, time.Second, "first job was not delivered")

	require.Eventually(t, func() bool {
		q.mu.Lock()
		defer q.mu.Unlock()
		return len(q.jobs) == 0 && q.cooldown["group"] != nil && !q.cooldown["group"].SentAt.IsZero()
	}, time.Second, 5*time.Millisecond)

	duplicate := testJob("group", testAlert("alert", "one"))
	coalesced, err = q.Enqueue(context.Background(), duplicate)
	require.NoError(t, err)
	require.True(t, coalesced, "identical batch inside cooldown should be merged")

	select {
	case job := <-delivered:
		t.Fatalf("cooldown duplicate was delivered: %+v", job)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestQueuePersistsAndRecoversAcrossRestart(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	id := testIdentity()
	started := make(chan string, 2)
	firstManager, err := NewManager(Options{
		RootDir:    root,
		Logger:     promslog.NewNopLogger(),
		Registerer: prometheus.NewRegistry(),
	})
	require.NoError(t, err)
	firstQueue, err := firstManager.Queue(id, Policy{Rate: 1000, Burst: 100}, func(ctx context.Context, job *Job) error {
		select {
		case started <- job.GroupKey:
		default:
		}
		<-ctx.Done()
		return ctx.Err()
	})
	require.NoError(t, err)

	_, err = firstQueue.Enqueue(context.Background(), testJob("group-one", testAlert("alert", "one")))
	require.NoError(t, err)
	waitForChannel(t, started, time.Second, "first persisted job did not start")

	_, err = firstQueue.Enqueue(context.Background(), testJob("group-two", testAlert("alert", "two")))
	require.NoError(t, err)
	require.NoError(t, firstManager.Close())

	matches, err := filepath.Glob(filepath.Join(root, "*", "*.json"))
	require.NoError(t, err)
	require.Len(t, matches, 2, "expected two durable job files")

	secondManager, err := NewManager(Options{
		RootDir:    root,
		Logger:     promslog.NewNopLogger(),
		Registerer: prometheus.NewRegistry(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, secondManager.Close()) })

	delivered := make(chan *Job, 2)
	_, err = secondManager.Queue(id, Policy{Rate: 1000, Burst: 100}, func(_ context.Context, job *Job) error {
		delivered <- job
		return nil
	})
	require.NoError(t, err)

	gotGroups := make(map[string]*Job, 2)
	for range 2 {
		job := waitForChannel(t, delivered, 2*time.Second, "recovered job was not delivered")
		gotGroups[job.GroupKey] = job
	}
	require.Contains(t, gotGroups, "group-one")
	require.Contains(t, gotGroups, "group-two")
	require.Len(t, gotGroups["group-one"].Alerts, 1)
	require.Equal(t, "one", string(gotGroups["group-one"].Alerts[0].Labels["instance"]))
	require.Equal(t, "two", string(gotGroups["group-two"].Alerts[0].Labels["instance"]))
}
