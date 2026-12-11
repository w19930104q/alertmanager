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

package v2

import (
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/common/promslog"

	"github.com/prometheus/alertmanager/history"
)

func BenchmarkGetAlertHistoryHTTPTenThousand(b *testing.B) {
	store, err := history.New(history.Options{
		Retention:           history.DefaultRetention,
		MaintenanceInterval: time.Hour,
		Logger:              promslog.NewNopLogger(),
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = store.Close() })

	now := time.Now()
	for i := range 10000 {
		store.RecordTriggered(history.AlertSnapshot{
			Fingerprint: fmt.Sprintf("fingerprint-%05d", i),
			Labels: map[string]string{
				"alertname": "BenchmarkHistory",
				"env":       "prod",
				"instance":  fmt.Sprintf("instance-%05d", i),
			},
			StartsAt: now.Add(-time.Duration(i) * time.Second),
		}, now)
	}

	api, err := NewAPI(nil, nil, nil, nil, promslog.NewNopLogger(), nil)
	if err != nil {
		b.Fatal(err)
	}
	api.SetHistoryStore(store)
	request := httptest.NewRequest("GET", "/api/v2/alert-history?limit=10000", nil)

	b.ResetTimer()
	for range b.N {
		recorder := httptest.NewRecorder()
		api.Handler.ServeHTTP(recorder, request)
		if recorder.Code != 200 {
			b.Fatalf("unexpected status %d: %s", recorder.Code, recorder.Body.String())
		}
	}
}
