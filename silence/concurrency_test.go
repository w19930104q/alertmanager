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

package silence

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/prometheus/alertmanager/silence/silencepb"
)

func TestSilencesConcurrentUpdatesSameID(t *testing.T) {
	t.Parallel()

	store, err := New(Options{
		Metrics:   prometheus.NewRegistry(),
		Retention: time.Hour,
	})
	require.NoError(t, err)

	start := store.nowUTC()
	initial := &pb.Silence{
		MatcherSets: []*pb.MatcherSet{{
			Matchers: []*pb.Matcher{{Name: "alertname", Pattern: "concurrent-update"}},
		}},
		StartsAt: timestamppb.New(start),
		EndsAt:   timestamppb.New(start.Add(time.Hour)),
	}
	require.NoError(t, store.Set(t.Context(), initial))

	const writers = 32
	comments := make([]string, writers)
	barrier := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan error, writers)

	for i := range writers {
		comment := fmt.Sprintf("concurrent-comment-%02d", i)
		comments[i] = comment
		wg.Go(func() {
			<-barrier
			updated := proto.Clone(initial).(*pb.Silence)
			updated.Comment = comment
			if err := store.Set(t.Context(), updated); err != nil {
				errCh <- err
			}
		})
	}

	close(barrier)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}

	current, err := store.QueryOne(t.Context(), QIDs(initial.Id))
	require.NoError(t, err)
	require.Contains(t, comments, current.Comment)
}
