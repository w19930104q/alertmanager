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

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/prometheus/alertmanager/pkg/labels"
)

const (
	// DefaultRetention is the required 30-day history retention.
	DefaultRetention = 30 * 24 * time.Hour
	// DefaultMaintenanceInterval is the default retention sweep interval.
	DefaultMaintenanceInterval = 15 * time.Minute
	// DefaultQueryLimit caps an unconstrained history query.
	DefaultQueryLimit = 10000
	// MaxQueryLimit protects clients from requesting an unbounded response.
	MaxQueryLimit = 100000
)

// Options configures a history Store.
type Options struct {
	// DataDir is the directory used for durable JSONL segments. Empty disables
	// disk persistence.
	DataDir string
	// Retention is how long records remain queryable.
	Retention time.Duration
	// MaintenanceInterval controls periodic retention sweeps.
	MaintenanceInterval time.Duration
	Logger              *slog.Logger
	Registerer          prometheus.Registerer
	Now                 func() time.Time
}

func (o *Options) withDefaults() {
	if o.Retention <= 0 {
		o.Retention = DefaultRetention
	}
	if o.MaintenanceInterval <= 0 {
		o.MaintenanceInterval = DefaultMaintenanceInterval
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
}

type stateInfo struct {
	state        State
	suppressedBy []string
	reason       string
}

type suppressionInfo struct {
	occurrenceKey string
	reason        string
}

// Store is a goroutine-safe, append-only in-memory history index. Record calls
// only take a short mutex and never perform disk I/O; durable writes are
// queued for a background writer.
type Store struct {
	opts    Options
	logger  *slog.Logger
	metrics *metrics

	mu           sync.RWMutex
	records      []*Record
	nextID       uint64
	states       map[string]stateInfo
	suppressions map[string]suppressionInfo

	persister *diskPersister

	stopCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// New creates a history store and optionally loads durable segments from
// DataDir.
func New(options Options) (*Store, error) {
	options.withDefaults()
	s := &Store{
		opts:         options,
		logger:       options.Logger.With("component", "alert-history"),
		metrics:      newMetrics(options.Registerer),
		states:       make(map[string]stateInfo),
		suppressions: make(map[string]suppressionInfo),
		stopCh:       make(chan struct{}),
	}

	if options.DataDir != "" {
		persister, err := newDiskPersister(options.DataDir, s.logger, s.metrics)
		if err != nil {
			return nil, err
		}
		s.persister = persister
		if err := s.loadFromDisk(); err != nil {
			s.logger.Error("Failed to load alert history segments", "err", err)
		}
	}

	s.wg.Add(1)
	go s.maintenanceLoop()
	return s, nil
}

// RecordTriggered stores the first observed occurrence of an alert.
func (s *Store) RecordTriggered(alert AlertSnapshot, at time.Time) *Record {
	if at.IsZero() {
		at = s.opts.Now()
	}
	alert = cloneAlert(alert)
	eventTime := at
	if !alert.StartsAt.IsZero() {
		eventTime = alert.StartsAt
	}

	record := &Record{
		Time:     eventTime,
		Type:     EventTriggered,
		Alert:    &alert,
		State:    StateActive,
		Receiver: "",
	}

	key := occurrenceKey(alert)
	s.mu.Lock()
	s.appendLocked(record)
	s.states[key] = stateInfo{state: StateActive}
	s.mu.Unlock()

	s.metrics.recordsTotal.WithLabelValues(string(EventTriggered)).Inc()
	s.persist(record)
	return record
}

// RecordStateChange stores a state transition only when the effective state
// and muting identifiers change for the alert occurrence.
func (s *Store) RecordStateChange(change StateChange) *Record {
	if change.At.IsZero() {
		change.At = s.opts.Now()
	}
	alert := cloneAlert(change.Alert)
	suppressedBy := slices.Clone(change.SuppressedBy)
	key := occurrenceKey(alert)

	s.mu.Lock()
	previous := s.states[key]
	if previous.state == change.State &&
		previous.reason == change.SuppressReason &&
		slices.Equal(previous.suppressedBy, suppressedBy) {
		s.mu.Unlock()
		return nil
	}

	record := &Record{
		Time:           change.At,
		Type:           EventStateChanged,
		Alert:          &alert,
		PreviousState:  previous.state,
		State:          change.State,
		SuppressedBy:   suppressedBy,
		SuppressReason: change.SuppressReason,
		Receiver:       change.Receiver,
		GroupKey:       change.GroupKey,
	}
	s.appendLocked(record)
	s.states[key] = stateInfo{
		state:        change.State,
		suppressedBy: suppressedBy,
		reason:       change.SuppressReason,
	}
	if change.State != StateSuppressed {
		for scopeKey, suppression := range s.suppressions {
			if suppression.occurrenceKey == key {
				delete(s.suppressions, scopeKey)
			}
		}
	}
	s.mu.Unlock()

	s.metrics.recordsTotal.WithLabelValues(string(EventStateChanged)).Inc()
	s.persist(record)
	return record
}

// RecordResolved stores resolution of an alert occurrence.
func (s *Store) RecordResolved(alert AlertSnapshot, at time.Time) *Record {
	if at.IsZero() {
		at = s.opts.Now()
	}
	alert = cloneAlert(alert)
	eventTime := at
	if !alert.EndsAt.IsZero() {
		eventTime = alert.EndsAt
	}

	key := occurrenceKey(alert)
	s.mu.Lock()
	previous := s.states[key]
	record := &Record{
		Time:          eventTime,
		Type:          EventResolved,
		Alert:         &alert,
		PreviousState: previous.state,
		State:         StateResolved,
	}
	s.appendLocked(record)
	s.states[key] = stateInfo{state: StateResolved}
	s.mu.Unlock()

	s.metrics.recordsTotal.WithLabelValues(string(EventResolved)).Inc()
	s.persist(record)
	return record
}

// RecordDelivery stores one integration attempt for a batch of alerts.
func (s *Store) RecordDelivery(batch DeliveryBatch) *Record {
	if batch.Time.IsZero() {
		batch.Time = s.opts.Now()
	}
	alerts := cloneAlerts(batch.Alerts)
	delivery := batch.Delivery
	record := &Record{
		Time:     batch.Time,
		Type:     EventNotificationAttempt,
		Delivery: &delivery,
		Alerts:   alerts,
	}

	s.mu.Lock()
	s.appendLocked(record)
	s.mu.Unlock()

	s.metrics.recordsTotal.WithLabelValues(string(EventNotificationAttempt)).Inc()
	s.persist(record)
	return record
}

// RecordSuppressed stores a route-level mute decision that prevented delivery.
// Repeated identical decisions for the same alert occurrence, route scope, and
// reason are deduplicated until the alert becomes active or resolved.
func (s *Store) RecordSuppressed(alert AlertSnapshot, receiver, groupKey, reason string, at time.Time) *Record {
	if at.IsZero() {
		at = s.opts.Now()
	}
	alert = cloneAlert(alert)
	key := occurrenceKey(alert)
	scopeKey := key + "\x00" + receiver + "\x00" + groupKey

	s.mu.Lock()
	if previous, ok := s.suppressions[scopeKey]; ok && previous.reason == reason {
		s.mu.Unlock()
		return nil
	}
	s.suppressions[scopeKey] = suppressionInfo{occurrenceKey: key, reason: reason}

	record := &Record{
		Time:     at,
		Type:     EventNotificationSuppressed,
		Alert:    &alert,
		State:    StateSuppressed,
		Receiver: receiver,
		GroupKey: groupKey,
		Delivery: &Delivery{
			Receiver: receiver,
			Reason:   reason,
		},
	}

	s.appendLocked(record)
	s.mu.Unlock()

	s.metrics.recordsTotal.WithLabelValues(string(EventNotificationSuppressed)).Inc()
	s.persist(record)
	return record
}

// Query returns matching records in chronological order.
func (s *Store) Query(ctx context.Context, params QueryParams) (*QueryResult, error) {
	started := s.opts.Now()
	defer func() {
		s.metrics.queryDuration.Observe(time.Since(started).Seconds())
	}()

	if err := ctx.Err(); err != nil {
		s.metrics.queryErrorsTotal.Inc()
		return nil, err
	}

	limit := params.Limit
	if limit <= 0 {
		limit = DefaultQueryLimit
	}
	if limit > MaxQueryLimit {
		limit = MaxQueryLimit
	}
	offset := max(params.Offset, 0)

	s.mu.RLock()
	records := slices.Clone(s.records)
	s.mu.RUnlock()

	// Query always enforces retention even if a segment loaded at startup
	// still contains records whose daily file has not yet been removed.
	retentionCutoff := s.opts.Now().Add(-s.opts.Retention)
	filtered := make([]*Record, 0, len(records))
	for _, record := range records {
		if record.Time.Before(retentionCutoff) {
			continue
		}
		if !params.Start.IsZero() && record.Time.Before(params.Start) {
			continue
		}
		if !params.End.IsZero() && record.Time.After(params.End) {
			continue
		}
		if !recordMatches(record, params.Matchers) {
			continue
		}
		filtered = append(filtered, record)
	}

	sort.SliceStable(filtered, func(i, j int) bool {
		if filtered[i].Time.Equal(filtered[j].Time) {
			return filtered[i].ID < filtered[j].ID
		}
		return filtered[i].Time.Before(filtered[j].Time)
	})

	total := len(filtered)
	result := &QueryResult{Total: total, Records: []*Record{}}
	if offset >= total {
		s.metrics.queriesTotal.Inc()
		return result, nil
	}
	end := min(offset+limit, total)
	result.Records = filtered[offset:end]

	s.metrics.queriesTotal.Inc()
	return result, nil
}

// GC removes records older than the configured retention and prunes old
// daily disk segments. It returns the number of removed records.
func (s *Store) GC(now time.Time) int {
	if now.IsZero() {
		now = s.opts.Now()
	}
	cutoff := now.Add(-s.opts.Retention)

	s.mu.Lock()
	kept := make([]*Record, 0, len(s.records))
	removed := 0
	for _, record := range s.records {
		if record.Time.Before(cutoff) {
			removed++
			continue
		}
		kept = append(kept, record)
	}
	s.records = kept
	s.rebuildStateIndexLocked()
	aliveOccurrences := make(map[string]struct{}, len(kept))
	for _, record := range kept {
		if record.Alert != nil {
			aliveOccurrences[occurrenceKey(*record.Alert)] = struct{}{}
		}
	}
	for scopeKey, suppression := range s.suppressions {
		if _, ok := aliveOccurrences[suppression.occurrenceKey]; !ok {
			delete(s.suppressions, scopeKey)
		}
	}
	s.mu.Unlock()

	if s.persister != nil {
		if err := removeExpiredHistoryFiles(s.opts.DataDir, cutoff); err != nil {
			s.logger.Error("Failed to remove expired alert history segments", "err", err)
			s.metrics.diskWriteErrors.Inc()
		}
	}
	if removed > 0 {
		s.metrics.gcRemoved.Add(float64(removed))
		s.logger.Debug("Pruned alert history records", "removed", removed, "retention", s.opts.Retention)
	}
	return removed
}

// Close stops maintenance and waits for the disk writer to drain.
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		close(s.stopCh)
	})
	s.wg.Wait()
	if s.persister != nil {
		return s.persister.Close()
	}
	return nil
}

func (s *Store) maintenanceLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.opts.MaintenanceInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			s.GC(s.opts.Now())
		case <-s.stopCh:
			return
		}
	}
}

func (s *Store) appendLocked(record *Record) {
	s.nextID++
	record.ID = s.nextID
	if record.RecordedAt.IsZero() {
		record.RecordedAt = s.opts.Now()
	}
	if record.Time.IsZero() {
		record.Time = record.RecordedAt
	}
	s.records = append(s.records, record)
}

func (s *Store) rebuildStateIndexLocked() {
	s.states = make(map[string]stateInfo)
	for _, record := range s.records {
		if record.Alert == nil {
			continue
		}
		key := occurrenceKey(*record.Alert)
		switch record.Type {
		case EventTriggered:
			s.states[key] = stateInfo{state: StateActive}
		case EventStateChanged:
			s.states[key] = stateInfo{
				state:        record.State,
				suppressedBy: slices.Clone(record.SuppressedBy),
				reason:       record.SuppressReason,
			}
		case EventResolved:
			s.states[key] = stateInfo{state: StateResolved}
		}
	}
}

func (s *Store) persist(record *Record) {
	if s.persister != nil {
		s.persister.enqueue(record)
	}
}

func cloneAlert(in AlertSnapshot) AlertSnapshot {
	out := in
	out.Labels = maps.Clone(in.Labels)
	out.Annotations = maps.Clone(in.Annotations)
	return out
}

func cloneAlerts(in []AlertSnapshot) []AlertSnapshot {
	if in == nil {
		return nil
	}
	out := make([]AlertSnapshot, len(in))
	for i := range in {
		out[i] = cloneAlert(in[i])
	}
	return out
}

func occurrenceKey(alert AlertSnapshot) string {
	return alert.Fingerprint + "\x00" + alert.StartsAt.UTC().Format(time.RFC3339Nano)
}

func recordMatches(record *Record, matchers []*labels.Matcher) bool {
	if len(matchers) == 0 {
		return true
	}
	sets := labelSets(record)
	for _, labels := range sets {
		if allMatchersMatch(matchers, labels) {
			return true
		}
	}
	return false
}

func labelSets(record *Record) []map[string]string {
	sets := make([]map[string]string, 0, len(record.Alerts)+1)
	if record.Alert != nil {
		sets = append(sets, record.Alert.Labels)
	}
	for i := range record.Alerts {
		sets = append(sets, record.Alerts[i].Labels)
	}
	return sets
}

func allMatchersMatch(matchers []*labels.Matcher, labelSet map[string]string) bool {
	for _, matcher := range matchers {
		if !matcherMatches(matcher, labelSet) {
			return false
		}
	}
	return true
}

func matcherMatches(matcher *labels.Matcher, labelSet map[string]string) bool {
	value, present := labelSet[matcher.Name]
	switch matcher.Type {
	case labels.MatchNotEqual, labels.MatchNotRegexp:
		if matcher.Value == "" && present {
			return true
		}
		return matcher.Matches(value)
	default:
		if matcher.Value == "" && !present {
			return true
		}
		return matcher.Matches(value)
	}
}
