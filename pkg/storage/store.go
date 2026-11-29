package storage

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"sync"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

const (
	maxStateHashesInMem = 500000
	maxLastRecordsInMem = 50000
)

// Store abstracts single-node lightweight storage and distributed OpenSearch/ClickHouse sinks.
type Store interface {
	SaveAsset(ctx context.Context, record *schema.AssetRecord) error
	SaveEvent(ctx context.Context, event *schema.AssetEvent) error
	GetLastStateHash(ctx context.Context, assetKey string) (string, bool, error)
	Close() error
}

// SnapshotStore is an optional extension of Store allowing enricher to compute exact field-level diffs.
type SnapshotStore interface {
	GetLastRecord(ctx context.Context, assetKey string) (*schema.AssetRecord, bool, error)
}

// LiteStore is a zero-dependency single-node store writing JSONL files and tracking state hashes in memory.
type LiteStore struct {
	mu          sync.Mutex
	assetFile   *os.File
	assetWriter *bufio.Writer
	eventFile   *os.File
	eventWriter *bufio.Writer
	stateHashes map[string]string
	lastRecords map[string]*schema.AssetRecord
	assetCount  int
	eventCount  int
	pendingOps  int
}

// NewLiteStore creates a JSONL-backed lightweight store suitable for --role=all single-binary mode,
// warming state hashes and compact diff snapshots from existing assetPath on restart.
func NewLiteStore(assetPath, eventPath string) (*LiteStore, error) {
	ls := &LiteStore{
		stateHashes: make(map[string]string),
		lastRecords: make(map[string]*schema.AssetRecord),
	}
	if assetPath != "" {
		// Warm state hashes & compact snapshots from existing JSONL so restarts detect true diffs.
		ls.warmFromExisting(assetPath)
		f, err := os.OpenFile(assetPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return nil, err
		}
		ls.assetFile = f
		ls.assetWriter = bufio.NewWriterSize(f, 64*1024)
	}
	if eventPath != "" {
		ef, err := os.OpenFile(eventPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			if ls.assetFile != nil {
				_ = ls.assetFile.Close()
			}
			return nil, err
		}
		ls.eventFile = ef
		ls.eventWriter = bufio.NewWriterSize(ef, 32*1024)
	}
	return ls, nil
}

func (s *LiteStore) warmFromExisting(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var rec schema.AssetRecord
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			continue
		}
		key := rec.Key()
		if rec.StateHash != "" && len(s.stateHashes) < maxStateHashesInMem {
			s.stateHashes[key] = rec.StateHash
		}
		if len(s.lastRecords) < maxLastRecordsInMem {
			s.lastRecords[key] = compactSnapshot(&rec)
		}
	}
}

// compactSnapshot strips bulky BodyPreview/Headers/Banner before retaining an in-memory record for diffing,
// slashing memory overhead by >30x (from ~35 KiB/record down to <1 KiB/record).
func compactSnapshot(rec *schema.AssetRecord) *schema.AssetRecord {
	if rec == nil {
		return nil
	}
	cp := *rec
	cp.Banner = ""
	cp.Metadata = nil
	if rec.HTTP != nil {
		h := *rec.HTTP
		h.BodyPreview = ""
		h.Headers = nil
		h.RobotsPreview = ""
		h.JSPaths = nil
		cp.HTTP = &h
	}
	return &cp
}

func (s *LiteStore) SaveAsset(_ context.Context, record *schema.AssetRecord) error {
	// Marshal outside mutex to reduce lock contention across concurrent enricher workers.
	b, err := json.Marshal(record)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.assetWriter != nil {
		if _, err := s.assetWriter.Write(b); err != nil {
			return err
		}
		if err := s.assetWriter.WriteByte('\n'); err != nil {
			return err
		}
		s.pendingOps++
		if s.pendingOps >= 100 {
			_ = s.assetWriter.Flush()
			if s.eventWriter != nil {
				_ = s.eventWriter.Flush()
			}
			s.pendingOps = 0
		}
	}
	if record.StateHash != "" {
		if len(s.stateHashes) >= maxStateHashesInMem {
			// Evict 20% to keep long-running daemon memory bounded.
			drop := maxStateHashesInMem / 5
			for k := range s.stateHashes {
				delete(s.stateHashes, k)
				drop--
				if drop <= 0 {
					break
				}
			}
		}
		s.stateHashes[record.Key()] = record.StateHash
	}
	if len(s.lastRecords) >= maxLastRecordsInMem {
		drop := maxLastRecordsInMem / 5
		for k := range s.lastRecords {
			delete(s.lastRecords, k)
			drop--
			if drop <= 0 {
				break
			}
		}
	}
	s.lastRecords[record.Key()] = compactSnapshot(record)
	s.assetCount++
	return nil
}

func (s *LiteStore) SaveEvent(_ context.Context, event *schema.AssetEvent) error {
	b, err := json.Marshal(event)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.eventWriter != nil {
		if _, err := s.eventWriter.Write(b); err != nil {
			return err
		}
		if err := s.eventWriter.WriteByte('\n'); err != nil {
			return err
		}
		s.pendingOps++
		if s.pendingOps >= 100 {
			_ = s.eventWriter.Flush()
			if s.assetWriter != nil {
				_ = s.assetWriter.Flush()
			}
			s.pendingOps = 0
		}
	}
	s.eventCount++
	return nil
}

// Flush flushes buffered writers to the OS page cache.
func (s *LiteStore) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var firstErr error
	if s.assetWriter != nil {
		if err := s.assetWriter.Flush(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.eventWriter != nil {
		if err := s.eventWriter.Flush(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	s.pendingOps = 0
	return firstErr
}

func (s *LiteStore) GetLastStateHash(_ context.Context, assetKey string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.stateHashes[assetKey]
	return h, ok, nil
}

func (s *LiteStore) GetLastRecord(_ context.Context, assetKey string) (*schema.AssetRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.lastRecords[assetKey]
	if !ok || r == nil {
		return nil, false, nil
	}
	cp := *r
	return &cp, true, nil
}

// Stats returns the number of assets and drift events persisted.
func (s *LiteStore) Stats() (assets, events int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.assetCount, s.eventCount
}

func (s *LiteStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var firstErr error
	if s.assetWriter != nil {
		if err := s.assetWriter.Flush(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.assetFile != nil {
		_ = s.assetFile.Sync()
		if err := s.assetFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.eventWriter != nil {
		if err := s.eventWriter.Flush(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.eventFile != nil {
		_ = s.eventFile.Sync()
		if err := s.eventFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
