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

package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/common/model"

	"github.com/prometheus/alertmanager/notify/queue"
)

// NotificationRate is a notification sending rate measured in batches per
// second. A bare YAML number is interpreted as requests per second. A string
// may use the forms "10/s", "10 per second", or a duration such as "100ms"
// (the interval between sends).
type NotificationRate float64

// UnmarshalYAML implements yaml.Unmarshaler.
func (r *NotificationRate) UnmarshalYAML(unmarshal func(any) error) error {
	var number float64
	if err := unmarshal(&number); err == nil {
		*r = NotificationRate(number)
		return nil
	}

	var text string
	if err := unmarshal(&text); err != nil {
		return err
	}
	rate, err := ParseNotificationRate(text)
	if err != nil {
		return err
	}
	*r = NotificationRate(rate)
	return nil
}

// ParseNotificationRate parses a numeric rate or a rate expression.
func ParseNotificationRate(text string) (float64, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, errors.New("empty notification rate")
	}

	switch {
	case strings.HasSuffix(text, "/s"):
		value := strings.TrimSuffix(text, "/s")
		rate, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil {
			return 0, fmt.Errorf("invalid notification rate %q: %w", text, err)
		}
		return rate, nil
	case strings.HasSuffix(text, " per second"):
		value := strings.TrimSuffix(text, " per second")
		rate, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil {
			return 0, fmt.Errorf("invalid notification rate %q: %w", text, err)
		}
		return rate, nil
	}

	if duration, err := model.ParseDuration(text); err == nil {
		if duration <= 0 {
			return 0, fmt.Errorf("notification rate interval must be positive: %q", text)
		}
		return 1 / time.Duration(duration).Seconds(), nil
	}

	rate, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid notification rate %q: expected a number of notifications per second or a duration interval", text)
	}
	return rate, nil
}

// NotificationQueuePolicy converts the receiver's queue settings into the
// runtime queue policy. A false result means queueing is disabled.
func (r Receiver) NotificationQueuePolicy() (queue.Policy, bool, error) {
	rate := 0.0
	rateSet := false
	if r.SendRateLimit != nil {
		rate = float64(*r.SendRateLimit)
		rateSet = true
	} else if r.RateLimit != nil {
		rate = float64(*r.RateLimit)
		rateSet = true
	}
	if !rateSet || rate == 0 {
		return queue.Policy{}, false, nil
	}

	burst := r.SendRateBurst
	if burst == 0 {
		burst = r.RateBurst
	}
	cooldown := time.Duration(r.MergeCooldown)
	if cooldown == 0 {
		cooldown = time.Duration(r.Cooldown)
	}

	policy := queue.Policy{
		Rate:     rate,
		Burst:    burst,
		Cooldown: cooldown,
	}
	if err := policy.Validate(); err != nil {
		return queue.Policy{}, false, fmt.Errorf("receiver %q notification queue: %w", r.Name, err)
	}
	return policy, true, nil
}
