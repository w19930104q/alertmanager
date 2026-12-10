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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/prometheus/alertmanager/alert"
)

// Store is a durable file-backed store for queue jobs. Each queue identity
// has its own directory, and each job is one atomically renamed JSON file.
type Store struct {
	root string
}

// NewStore creates the root directory for the queue store.
func NewStore(root string) (*Store, error) {
	if root == "" {
		return nil, fmt.Errorf("queue store root directory is required")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("create queue store directory %q: %w", root, err)
	}
	return &Store{root: root}, nil
}

// Root returns the store root directory.
func (s *Store) Root() string { return s.root }

func (s *Store) directory(key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(s.root, hex.EncodeToString(sum[:]))
}

func jobFileName(j *Job) string {
	return fmt.Sprintf("%020d-%s.json", j.Seq, j.ID)
}

// Save atomically writes a job. The job identity and sequence must already
// be assigned.
func (s *Store) Save(j *Job) error {
	if j == nil {
		return fmt.Errorf("cannot save nil job")
	}
	if j.Key == "" || j.ID == "" || j.Seq == 0 {
		return fmt.Errorf("job key, ID and sequence are required")
	}
	dir := s.directory(j.Key)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create queue directory for %q: %w", j.Key, err)
	}

	finalPath := filepath.Join(dir, jobFileName(j))
	tmp, err := os.CreateTemp(dir, ".job-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary queue job: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	encoder := json.NewEncoder(tmp)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(j); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("encode queue job %s: %w", j.ID, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync queue job %s: %w", j.ID, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close queue job %s: %w", j.ID, err)
	}
	if err := os.Rename(tmpName, finalPath); err != nil {
		return fmt.Errorf("replace queue job %s: %w", j.ID, err)
	}
	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf("sync queue directory for %q: %w", j.Key, err)
	}
	return nil
}

// Delete removes a persisted job. Deleting an already absent job is not an
// error.
func (s *Store) Delete(j *Job) error {
	if j == nil {
		return fmt.Errorf("cannot delete nil job")
	}
	path := filepath.Join(s.directory(j.Key), jobFileName(j))
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("delete queue job %s: %w", j.ID, err)
	}
	if err := syncDirectory(s.directory(j.Key)); err != nil {
		return fmt.Errorf("sync queue directory after delete: %w", err)
	}
	return nil
}

// Load reads all persisted jobs for one queue identity in FIFO order.
func (s *Store) Load(key string) ([]*Job, error) {
	dir := s.directory(key)
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read queue directory for %q: %w", key, err)
	}

	jobs := make([]*Job, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("read queue job %s: %w", name, err)
		}
		var j Job
		if err := json.Unmarshal(raw, &j); err != nil {
			return nil, fmt.Errorf("decode queue job %s: %w", name, err)
		}
		for i, a := range j.Alerts {
			if a == nil {
				continue
			}
			j.Alerts[i] = alert.New(a.Alert, a.UpdatedAt, a.Timeout)
		}
		jobs = append(jobs, &j)
	}

	sort.Slice(jobs, func(i, j int) bool {
		if jobs[i].Seq != jobs[j].Seq {
			return jobs[i].Seq < jobs[j].Seq
		}
		return jobs[i].ID < jobs[j].ID
	})
	return jobs, nil
}

func syncDirectory(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
