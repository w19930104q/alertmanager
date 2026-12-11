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
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/prometheus/alertmanager/pkg/labels"
)

func newBenchmarkStore(b *testing.B) *Store {
	b.Helper()
	store, err := New(Options{
		Retention:           DefaultRetention,
		MaintenanceInterval: time.Hour,
		Logger:              slog.New(slog.DiscardHandler),
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = store.Close() })
	return store
}

func seedTenThousandRecords(b *testing.B, store *Store) {
	b.Helper()
	now := time.Now()
	for i := range 10000 {
		alert := AlertSnapshot{
			Fingerprint: fmt.Sprintf("fingerprint-%05d", i),
			Labels: map[string]string{
				"alertname": "BenchmarkAlert",
				"env":       "prod",
				"instance":  fmt.Sprintf("instance-%05d", i),
			},
			StartsAt: now.Add(-time.Duration(i) * time.Second),
		}
		store.RecordTriggered(alert, now)
	}
}

func BenchmarkQueryTenThousandRecords(b *testing.B) {
	store := newBenchmarkStore(b)
	seedTenThousandRecords(b, store)

	b.ResetTimer()
	for range b.N {
		result, err := store.Query(context.Background(), QueryParams{Limit: 10000})
		if err != nil {
			b.Fatal(err)
		}
		if result.Total != 10000 || len(result.Records) != 10000 {
			b.Fatalf("unexpected result: total=%d records=%d", result.Total, len(result.Records))
		}
	}
}

func BenchmarkQueryTenThousandLabelFilter(b *testing.B) {
	store := newBenchmarkStore(b)
	seedTenThousandRecords(b, store)
	matcher, err := labels.NewMatcher(labels.MatchEqual, "alertname", "BenchmarkAlert")
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for range b.N {
		result, err := store.Query(context.Background(), QueryParams{Matchers: []*labels.Matcher{matcher}, Limit: 10000})
		if err != nil {
			b.Fatal(err)
		}
		if result.Total != 10000 {
			b.Fatalf("unexpected total: %d", result.Total)
		}
	}
}
