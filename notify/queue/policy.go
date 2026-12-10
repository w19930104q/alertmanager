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

// Package queue implements a durable, rate-limited FIFO queue for
// notification batches.
package queue

import (
	"errors"
	"fmt"
	"math"
	"time"

	"golang.org/x/time/rate"
)

// Policy controls the rate and duplicate coalescing behavior of one queue.
type Policy struct {
	// Rate is the maximum number of notification batches sent per second.
	// A non-positive value disables rate limiting and queueing.
	Rate float64
	// Burst is the maximum number of batches that may be sent immediately
	// when the queue has been idle. A non-positive value uses a burst of one.
	Burst int
	// Cooldown is the window in which identical notification batches are
	// coalesced. A zero value disables additional cooldown coalescing after
	// a batch has been dispatched; pending batches for the same group are
	// still merged.
	Cooldown time.Duration
}

// Enabled reports whether the policy enables the persistent queue.
func (p Policy) Enabled() bool {
	return p.Rate > 0
}

// Normalized returns a copy with safe default values.
func (p Policy) Normalized() Policy {
	if math.IsNaN(p.Rate) || math.IsInf(p.Rate, 0) || p.Rate < 0 {
		p.Rate = 0
	}
	if p.Burst <= 0 {
		p.Burst = 1
	}
	if p.Cooldown < 0 {
		p.Cooldown = 0
	}
	return p
}

// Validate reports whether the policy contains invalid values.
func (p Policy) Validate() error {
	if math.IsNaN(p.Rate) || math.IsInf(p.Rate, 0) {
		return errors.New("send rate must be a finite number")
	}
	if p.Rate < 0 {
		return fmt.Errorf("send rate must not be negative: %g", p.Rate)
	}
	if p.Burst < 0 {
		return fmt.Errorf("send burst must not be negative: %d", p.Burst)
	}
	if p.Cooldown < 0 {
		return fmt.Errorf("merge cooldown must not be negative: %s", p.Cooldown)
	}
	return nil
}

// limiter creates the token bucket used by a queue worker.
func (p Policy) limiter() *rate.Limiter {
	p = p.Normalized()
	return rate.NewLimiter(rate.Limit(p.Rate), p.Burst)
}
