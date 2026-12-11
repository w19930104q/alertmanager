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
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	segmentPrefix = "alert-history-"
	segmentSuffix = ".jsonl"
	persistQueue  = 8192
	maxLineBytes  = 16 * 1024 * 1024
)

type diskPersister struct {
	dir     string
	logger  *slog.Logger
	metrics *metrics

	ch        chan *Record
	done      chan struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once

	file        *os.File
	currentDate string
}

func newDiskPersister(dir string, logger *slog.Logger, m *metrics) (*diskPersister, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create alert history directory %q: %w", dir, err)
	}
	p := &diskPersister{
		dir:     dir,
		logger:  logger,
		metrics: m,
		ch:      make(chan *Record, persistQueue),
		done:    make(chan struct{}),
	}
	p.wg.Add(1)
	go p.writeLoop()
	return p, nil
}

func (p *diskPersister) enqueue(record *Record) {
	select {
	case p.ch <- record:
	default:
		p.metrics.droppedEvents.WithLabelValues(string(record.Type)).Inc()
	}
}

func (p *diskPersister) Close() error {
	p.closeOnce.Do(func() {
		close(p.done)
	})
	p.wg.Wait()
	return nil
}

func (p *diskPersister) writeLoop() {
	defer p.wg.Done()
	for {
		select {
		case record := <-p.ch:
			p.writeRecord(record)
		case <-p.done:
			// Drain records already accepted before shutdown. The queue is
			// never closed, so a caller racing Close cannot panic on a
			// send to a closed channel.
			for {
				select {
				case record := <-p.ch:
					p.writeRecord(record)
				default:
					p.closeFile()
					return
				}
			}
		}
	}
}

func (p *diskPersister) writeRecord(record *Record) {
	if err := p.write(record); err != nil {
		p.logger.Error("Failed to append alert history record", "id", record.ID, "type", record.Type, "err", err)
		p.metrics.diskWriteErrors.Inc()
	}
}

func (p *diskPersister) closeFile() {
	if p.file != nil {
		if err := p.file.Close(); err != nil {
			p.logger.Error("Failed to close alert history segment", "err", err)
		}
		p.file = nil
	}
}

func (p *diskPersister) write(record *Record) error {
	date := record.Time.UTC().Format("2006-01-02")
	if p.file == nil || p.currentDate != date {
		if err := p.rotate(date); err != nil {
			return err
		}
	}

	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("marshal history record %d: %w", record.ID, err)
	}
	data = append(data, '\n')
	if _, err := p.file.Write(data); err != nil {
		return fmt.Errorf("write history record %d: %w", record.ID, err)
	}
	if err := p.file.Sync(); err != nil {
		return fmt.Errorf("sync history segment: %w", err)
	}
	return nil
}

func (p *diskPersister) rotate(date string) error {
	if p.file != nil {
		if err := p.file.Close(); err != nil {
			return fmt.Errorf("close previous history segment: %w", err)
		}
	}
	path := filepath.Join(p.dir, segmentPrefix+date+segmentSuffix)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open history segment %q: %w", path, err)
	}
	p.file = file
	p.currentDate = date
	return nil
}

func (s *Store) loadFromDisk() error {
	records, err := readSegmentRecords(s.opts.DataDir)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, record := range records {
		if record.ID > s.nextID {
			s.nextID = record.ID
		}
		s.records = append(s.records, record)
	}
	s.rebuildStateIndexLocked()
	return nil
}

func readSegmentRecords(dir string) ([]*Record, error) {
	pattern := filepath.Join(dir, segmentPrefix+"*"+segmentSuffix)
	paths, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("list history segments: %w", err)
	}
	sort.Strings(paths)

	var records []*Record
	var loadErr error
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			loadErr = errors.Join(loadErr, fmt.Errorf("open %s: %w", path, err))
			continue
		}

		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 0, 64*1024), maxLineBytes)
		for scanner.Scan() {
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			var record Record
			if err := json.Unmarshal(line, &record); err != nil {
				loadErr = errors.Join(loadErr, fmt.Errorf("decode %s: %w", path, err))
				continue
			}
			records = append(records, &record)
		}
		if err := scanner.Err(); err != nil {
			loadErr = errors.Join(loadErr, fmt.Errorf("read %s: %w", path, err))
		}
		_ = file.Close()
	}
	return records, loadErr
}

func removeExpiredHistoryFiles(dir string, cutoff time.Time) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read history directory: %w", err)
	}
	cutoffDate := cutoff.UTC().Format("2006-01-02")
	var errs []error
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, segmentPrefix) || !strings.HasSuffix(name, segmentSuffix) {
			continue
		}
		date := strings.TrimSuffix(strings.TrimPrefix(name, segmentPrefix), segmentSuffix)
		if date < cutoffDate {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}
