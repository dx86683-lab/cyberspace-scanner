package storage

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

const (
	maxStateHashesInMem   = 500000
	maxLastRecordsInMem   = 50000
	maxSeenEventsInMem    = 100000
	maxDisappearedInMem   = 500000
	evictedEventBloomBits = 1 << 22 // 4M bits (512 KiB), allocated lazily on first event ID eviction
	evictedEventBloomMask = evictedEventBloomBits - 1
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

// ContextFlusher is an optional extension of Store for backends (e.g. OpenSearch) whose buffered
// writes must be explicitly flushed and confirmed before acknowledging durable bus deliveries.
type ContextFlusher interface {
	Flush(ctx context.Context) error
}

// SimpleFlusher is an optional extension of Store (e.g. LiteStore) supporting synchronous flush.
type SimpleFlusher interface {
	Flush() error
}

// ConfirmedStore is an optional extension of Store for batched/buffered backends (such as OpenSearch)
// that persists a record or event and waits specifically for THAT item's own durability receipt
// rather than a shared buffer-wide Flush error. This guarantees that concurrent enricher workers
// sharing a single /_bulk batch never misattribute one item's rejection to another item's delivery ACK.
type ConfirmedStore interface {
	SaveAssetConfirmed(ctx context.Context, record *schema.AssetRecord) error
	SaveEventConfirmed(ctx context.Context, event *schema.AssetEvent) error
}

// PermanentError wraps a non-retryable backend rejection (such as HTTP 400 mapping/document errors).
type PermanentError struct {
	Err error
}

func (e *PermanentError) Error() string {
	if e == nil || e.Err == nil {
		return "permanent storage error"
	}
	return e.Err.Error()
}

func (e *PermanentError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// IsPermanent reports whether err represents a non-retryable storage rejection.
func IsPermanent(err error) bool {
	var pe *PermanentError
	return errors.As(err, &pe)
}

// shouldKeepPrev returns true when prev must be preserved over next:
//  1. Verified observations are never downgraded by unverified ("unknown"/empty) observations.
//  2. Verified observations ALWAYS promote unverified observations regardless of timestamp skew.
//  3. Within the same trust tier (both verified or both unverified), keep strictly newer ProbedAt.
func shouldKeepPrev(prev, next *schema.AssetRecord) bool {
	if prev == nil || next == nil {
		return false
	}
	prevVerified := prev.Protocol != "" && prev.Protocol != "unknown"
	nextVerified := next.Protocol != "" && next.Protocol != "unknown"
	if prevVerified && !nextVerified {
		return true
	}
	if !prevVerified && nextVerified {
		return false
	}
	if !next.ProbedAt.IsZero() && !prev.ProbedAt.IsZero() && next.ProbedAt.Before(prev.ProbedAt) {
		return true
	}
	return false
}

type stateHashEntry struct {
	hash     string
	probedAt time.Time
	verified bool
}

func shouldKeepStateHash(prev stateHashEntry, next *schema.AssetRecord) bool {
	if prev.hash == "" || next == nil {
		return false
	}
	nextVerified := next.Protocol != "" && next.Protocol != "unknown"
	if prev.verified && !nextVerified {
		return true
	}
	if !prev.verified && nextVerified {
		return false
	}
	if !next.ProbedAt.IsZero() && !prev.probedAt.IsZero() && next.ProbedAt.Before(prev.probedAt) {
		return true
	}
	return false
}

// LiteStore is a zero-dependency single-node store writing JSONL files and tracking state hashes in memory.
type LiteStore struct {
	mu                    sync.Mutex
	assetFile             *os.File
	eventFile             *os.File
	eventPath             string
	stateHashes           map[string]stateHashEntry
	lastRecords           map[string]*schema.AssetRecord
	seenEventIDs          map[string]struct{}
	seenEventsEvicted     bool
	evictedEventBloom     []uint64
	disappearedAt         map[string]time.Time
	disappearedEvicted    bool
	disappearedEvictedMax time.Time
	assetCount            int
	eventCount            int
}

// NewLiteStore creates a JSONL-backed lightweight store suitable for --role=all single-binary mode,
// warming state hashes and compact diff snapshots from existing assetPath on restart while honoring
// persisted asset_disappeared lifecycle boundaries from eventPath.
func NewLiteStore(assetPath, eventPath string) (*LiteStore, error) {
	ls := &LiteStore{
		eventPath:     eventPath,
		stateHashes:   make(map[string]stateHashEntry),
		lastRecords:   make(map[string]*schema.AssetRecord),
		seenEventIDs:  make(map[string]struct{}),
		disappearedAt: make(map[string]time.Time),
	}
	// Warm events FIRST and pass the complete (uncapped) disappearance map to warmFromExisting
	// so persisted asset_disappeared boundaries filter out every pre-disappearance asset snapshot.
	var allDisappeared map[string]time.Time
	if eventPath != "" {
		var err error
		allDisappeared, err = ls.warmEventsFromExisting(eventPath)
		if err != nil {
			return nil, err
		}
	}
	if assetPath != "" {
		// Warm state hashes & compact snapshots from existing JSONL so restarts detect true diffs.
		if err := ls.warmFromExisting(assetPath, allDisappeared); err != nil {
			return nil, err
		}
		if err := ensureTrailingNewline(assetPath); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(assetPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, err
		}
		ls.assetFile = f
	}
	if eventPath != "" {
		if err := ensureTrailingNewline(eventPath); err != nil {
			if ls.assetFile != nil {
				_ = ls.assetFile.Close()
			}
			return nil, err
		}
		ef, err := os.OpenFile(eventPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			if ls.assetFile != nil {
				_ = ls.assetFile.Close()
			}
			return nil, err
		}
		ls.eventFile = ef
	}
	return ls, nil
}

// ensureTrailingNewline isolates a torn/unterminated tail line left by an abrupt crash before
// opening the JSONL file in append mode so subsequent valid records never glue onto a corrupt tail.
func ensureTrailingNewline(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		if fi, serr := os.Stat(path); serr == nil && !fi.Mode().IsRegular() {
			return nil
		}
		return err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Size() == 0 {
		return nil
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], fi.Size()-1); err != nil {
		return err
	}
	if last[0] == '\n' {
		return nil
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return err
	}
	if _, err := f.Write([]byte{'\n'}); err != nil {
		return err
	}
	return syncIgnoreNonRegular(f)
}

const maxJSONLLineBytes = 64 * 1024 * 1024 // 64 MiB safety cap per single JSONL record

// forEachJSONLLine streams newline-delimited JSON records up to maxJSONLLineBytes (avoiding
// bufio.Scanner's 4 MiB truncation cliff while bounding memory against malformed newline-free inputs)
// and surfaces every I/O or oversized-line error.
func forEachJSONLLine(r io.Reader, fn func(line []byte) error) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var acc []byte
	for {
		frag, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if len(acc)+len(frag) > maxJSONLLineBytes {
				return errors.New("storage: JSONL record exceeds 64 MiB limit")
			}
			acc = append(acc, frag...)
			continue
		}
		var line []byte
		if len(acc) > 0 {
			if len(acc)+len(frag) > maxJSONLLineBytes {
				return errors.New("storage: JSONL record exceeds 64 MiB limit")
			}
			acc = append(acc, frag...)
			line = acc
		} else {
			line = frag
		}
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				if cbErr := fn(trimmed); cbErr != nil {
					return cbErr
				}
			}
		}
		acc = acc[:0]
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func (s *LiteStore) warmFromExisting(path string, allDisappeared map[string]time.Time) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer func() { _ = f.Close() }()
	if fi, serr := f.Stat(); serr == nil && !fi.Mode().IsRegular() {
		return nil
	}
	return forEachJSONLLine(f, func(line []byte) error {
		var rec schema.AssetRecord
		if json.Unmarshal(line, &rec) != nil {
			return nil
		}
		key := rec.Key()
		if goneAt, gone := allDisappeared[key]; gone && (rec.ProbedAt.IsZero() || !rec.ProbedAt.After(goneAt)) {
			return nil
		}
		if prev, ok := s.lastRecords[key]; ok && shouldKeepPrev(prev, &rec) {
			return nil
		}
		if prevSH, ok := s.stateHashes[key]; ok && shouldKeepStateHash(prevSH, &rec) {
			return nil
		}
		if rec.StateHash != "" && (len(s.stateHashes) < maxStateHashesInMem || s.stateHashes[key].hash != "") {
			s.stateHashes[key] = stateHashEntry{
				hash:     rec.StateHash,
				probedAt: rec.ProbedAt,
				verified: rec.Protocol != "" && rec.Protocol != "unknown",
			}
		}
		if len(s.lastRecords) < maxLastRecordsInMem || s.lastRecords[key] != nil {
			s.lastRecords[key] = compactSnapshot(&rec)
		}
		return nil
	})
}

func (s *LiteStore) warmEventsFromExisting(path string) (map[string]time.Time, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if fi, serr := f.Stat(); serr == nil && !fi.Mode().IsRegular() {
		return nil, nil
	}
	allDisappeared := make(map[string]time.Time)
	// Retain the NEWEST maxSeenEventsInMem event IDs via a ring buffer so recent redeliveries
	// right after a restart remain deduplicated even on long-lived logs.
	seenRing := make([]string, 0, min(maxSeenEventsInMem, 1024))
	ringIdx := 0
	ringFull := false
	if err := forEachJSONLLine(f, func(line []byte) error {
		var ev schema.AssetEvent
		if json.Unmarshal(line, &ev) != nil {
			return nil
		}
		if ev.EventType == "asset_disappeared" && ev.AssetKey != "" {
			if prev, ok := allDisappeared[ev.AssetKey]; !ok || ev.ObservedAt.After(prev) {
				allDisappeared[ev.AssetKey] = ev.ObservedAt
			}
		}
		if id := ev.EnsureEventID(); id != "" {
			if !ringFull {
				seenRing = append(seenRing, id)
				if len(seenRing) == maxSeenEventsInMem {
					ringFull = true
				}
			} else {
				s.markEvictedEventIDLocked(seenRing[ringIdx])
				seenRing[ringIdx] = id
				ringIdx = (ringIdx + 1) % maxSeenEventsInMem
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	for _, id := range seenRing {
		s.seenEventIDs[id] = struct{}{}
	}
	// Populate disappearedAt from deduplicated max timestamps, evicting ONLY the oldest entries if
	// capped so disappearedEvictedMax remains a true low-water mark strictly <= retained timestamps.
	if len(allDisappeared) <= maxDisappearedInMem {
		for k, ts := range allDisappeared {
			s.disappearedAt[k] = ts
		}
	} else {
		type kv struct {
			k  string
			ts time.Time
		}
		items := make([]kv, 0, len(allDisappeared))
		for k, ts := range allDisappeared {
			items = append(items, kv{k: k, ts: ts})
		}
		sort.Slice(items, func(i, j int) bool {
			return items[i].ts.Before(items[j].ts)
		})
		evictCount := len(items) - maxDisappearedInMem
		for i := 0; i < evictCount; i++ {
			if !s.disappearedEvicted || items[i].ts.After(s.disappearedEvictedMax) {
				s.disappearedEvictedMax = items[i].ts
			}
			s.disappearedEvicted = true
		}
		for i := evictCount; i < len(items); i++ {
			s.disappearedAt[items[i].k] = items[i].ts
		}
	}
	return allDisappeared, nil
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
	if len(b)+1 > maxJSONLLineBytes {
		return &PermanentError{Err: errors.New("storage: JSONL record exceeds 64 MiB limit")}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Write directly to os.File (no hidden bufio pre-flush state poisoning on ENOSPC/disk-full, ST-07/BU-03).
	if s.assetFile != nil {
		line := append(b, '\n')
		if _, err := s.assetFile.Write(line); err != nil {
			return err
		}
	}
	key := record.Key()
	// CT-06 / ST-07: Ignore pre-disappearance snapshots for an already-disappeared lifecycle boundary,
	// checking persisted eventPath if disappearedAt ever spilled past maxDisappearedInMem.
	staleDisappeared := false
	if goneAt, gone := s.lookupDisappearedLocked(key, record.ProbedAt); gone && (record.ProbedAt.IsZero() || !record.ProbedAt.After(goneAt)) {
		staleDisappeared = true
	}
	// Prevent strictly older observations or transient "unknown" probe failures from degrading a newer verified snapshot.
	keepPrev := staleDisappeared || shouldKeepPrev(s.lastRecords[key], record) || shouldKeepStateHash(s.stateHashes[key], record)
	if !keepPrev {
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
			s.stateHashes[key] = stateHashEntry{
				hash:     record.StateHash,
				probedAt: record.ProbedAt,
				verified: record.Protocol != "" && record.Protocol != "unknown",
			}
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
		s.lastRecords[key] = compactSnapshot(record)
	}
	s.assetCount++
	return nil
}

func (s *LiteStore) SaveEvent(_ context.Context, event *schema.AssetEvent) error {
	if event == nil {
		return nil
	}
	eventID := event.EnsureEventID()
	b, err := json.Marshal(event)
	if err != nil {
		return err
	}
	if len(b)+1 > maxJSONLLineBytes {
		return &PermanentError{Err: errors.New("storage: JSONL record exceeds 64 MiB limit")}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if eventID != "" {
		if _, dup := s.seenEventIDs[eventID]; dup {
			return nil // idempotent skip on redelivery
		}
		if s.evictedBloomMayContainLocked(eventID) && s.eventExistsOnDisk(eventID) {
			return nil // durable deduplication for IDs older than the in-memory ring window (BU-04)
		}
	}
	if s.eventFile != nil {
		line := append(b, '\n')
		if _, err := s.eventFile.Write(line); err != nil {
			return err
		}
	}
	// Mark seen ONLY after OS write succeeds so failed writes are retried cleanly on redelivery (BU-04/ST-07).
	if eventID != "" {
		if len(s.seenEventIDs) >= maxSeenEventsInMem {
			drop := maxSeenEventsInMem / 5
			for k := range s.seenEventIDs {
				s.markEvictedEventIDLocked(k)
				delete(s.seenEventIDs, k)
				drop--
				if drop <= 0 {
					break
				}
			}
		}
		s.seenEventIDs[eventID] = struct{}{}
	}
	// Advance disappearance lifecycle boundary and clear pre-disappearance diff baselines
	// (including stateHashes even if lastRecords previously evicted this key).
	if event.EventType == "asset_disappeared" && event.AssetKey != "" {
		s.recordDisappearedLocked(event.AssetKey, event.ObservedAt)
		if last, ok := s.lastRecords[event.AssetKey]; ok && (last.ProbedAt.IsZero() || !last.ProbedAt.After(event.ObservedAt)) {
			delete(s.lastRecords, event.AssetKey)
		}
		if sh, ok := s.stateHashes[event.AssetKey]; ok && (sh.probedAt.IsZero() || !sh.probedAt.After(event.ObservedAt)) {
			delete(s.stateHashes, event.AssetKey)
		}
	}
	s.eventCount++
	return nil
}

var errEventIDFound = errors.New("storage: event id found")

func eventBloomHashes(id string) (uint64, uint64) {
	const (
		offset1 uint64 = 14695981039346656037
		prime1  uint64 = 1099511628211
		offset2 uint64 = 0x9e3779b97f4a7c15
		prime2  uint64 = 0xbf58476d1ce4e5b9
	)
	h1, h2 := offset1, offset2
	for i := 0; i < len(id); i++ {
		c := uint64(id[i])
		h1 ^= c
		h1 *= prime1
		h2 ^= c + uint64(i)*31
		h2 *= prime2
	}
	h1 ^= h1 >> 33
	h1 *= 0xff51afd7ed558ccd
	h1 ^= h1 >> 33
	h2 ^= h2 >> 30
	h2 *= 0xbf58476d1ce4e5b9
	h2 ^= h2 >> 27
	if h2 == 0 {
		h2 = 1
	}
	return h1, h2
}

func (s *LiteStore) markEvictedEventIDLocked(id string) {
	if id == "" {
		return
	}
	if s.evictedEventBloom == nil {
		s.evictedEventBloom = make([]uint64, evictedEventBloomBits/64)
	}
	s.seenEventsEvicted = true
	h1, h2 := eventBloomHashes(id)
	for k := uint64(0); k < 4; k++ {
		bit := (h1 + k*h2) & evictedEventBloomMask
		s.evictedEventBloom[bit>>6] |= 1 << (bit & 63)
	}
}

func (s *LiteStore) evictedBloomMayContainLocked(id string) bool {
	if !s.seenEventsEvicted || s.evictedEventBloom == nil || id == "" {
		return false
	}
	h1, h2 := eventBloomHashes(id)
	for k := uint64(0); k < 4; k++ {
		bit := (h1 + k*h2) & evictedEventBloomMask
		if s.evictedEventBloom[bit>>6]&(1<<(bit&63)) == 0 {
			return false
		}
	}
	return true
}

func (s *LiteStore) eventExistsOnDisk(eventID string) bool {
	if s.eventPath == "" || eventID == "" {
		return false
	}
	f, err := os.Open(s.eventPath)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	if fi, serr := f.Stat(); serr == nil && !fi.Mode().IsRegular() {
		return false
	}
	idBytes := []byte(eventID)
	fieldKey := []byte(`"event_id"`)
	err = forEachJSONLLine(f, func(line []byte) error {
		if bytes.Contains(line, fieldKey) && !bytes.Contains(line, idBytes) {
			return nil
		}
		var ev schema.AssetEvent
		if json.Unmarshal(line, &ev) != nil {
			return nil
		}
		if ev.EnsureEventID() == eventID {
			return errEventIDFound
		}
		return nil
	})
	return errors.Is(err, errEventIDFound)
}

// recordDisappearedLocked bounds disappearedAt memory by evicting the OLDEST 20% of entries
// whenever maxDisappearedInMem is reached, keeping disappearedEvictedMax as a true low-water
// mark so recent observations never scan eventPath. When an out-of-order older disappearance
// arrives for a previously evicted key, it reconciles against eventPath so disk history is
// never shadowed by an older timestamp.
func (s *LiteStore) recordDisappearedLocked(key string, at time.Time) {
	if key == "" {
		return
	}
	if prev, ok := s.disappearedAt[key]; ok {
		if at.After(prev) {
			s.disappearedAt[key] = at
		}
		return
	}
	if s.disappearedEvicted && s.eventPath != "" && (at.IsZero() || !at.After(s.disappearedEvictedMax)) {
		if diskLatest, found := s.scanLatestDisappearedOnDisk(key); found && diskLatest.After(at) {
			at = diskLatest
		}
	}
	if len(s.disappearedAt) >= maxDisappearedInMem {
		type kv struct {
			k  string
			ts time.Time
		}
		items := make([]kv, 0, len(s.disappearedAt))
		for k, v := range s.disappearedAt {
			items = append(items, kv{k: k, ts: v})
		}
		sort.Slice(items, func(i, j int) bool {
			return items[i].ts.Before(items[j].ts)
		})
		drop := maxDisappearedInMem / 5
		if drop > len(items) {
			drop = len(items)
		}
		for i := 0; i < drop; i++ {
			if !s.disappearedEvicted || items[i].ts.After(s.disappearedEvictedMax) {
				s.disappearedEvictedMax = items[i].ts
			}
			s.disappearedEvicted = true
			delete(s.disappearedAt, items[i].k)
		}
	}
	s.disappearedAt[key] = at
}

func (s *LiteStore) scanLatestDisappearedOnDisk(key string) (time.Time, bool) {
	f, err := os.Open(s.eventPath)
	if err != nil {
		return time.Time{}, false
	}
	defer func() { _ = f.Close() }()
	if fi, serr := f.Stat(); serr == nil && !fi.Mode().IsRegular() {
		return time.Time{}, false
	}
	var latest time.Time
	found := false
	_ = forEachJSONLLine(f, func(line []byte) error {
		var ev schema.AssetEvent
		if json.Unmarshal(line, &ev) != nil {
			return nil
		}
		if ev.EventType == "asset_disappeared" && ev.AssetKey == key {
			if !found || ev.ObservedAt.After(latest) {
				latest = ev.ObservedAt
				found = true
			}
		}
		return nil
	})
	return latest, found
}

func (s *LiteStore) lookupDisappearedLocked(key string, probedAt time.Time) (time.Time, bool) {
	if goneAt, ok := s.disappearedAt[key]; ok {
		return goneAt, true
	}
	if !s.disappearedEvicted || s.eventPath == "" {
		return time.Time{}, false
	}
	if !probedAt.IsZero() && probedAt.After(s.disappearedEvictedMax) {
		return time.Time{}, false
	}
	latest, found := s.scanLatestDisappearedOnDisk(key)
	if found {
		s.disappearedAt[key] = latest
	}
	return latest, found
}

func syncIgnoreNonRegular(f *os.File) error {
	if f == nil {
		return nil
	}
	err := f.Sync()
	if err == nil {
		return nil
	}
	// Only ignore sync-unsupported errors on non-regular files (e.g. /dev/null, pipes, char devices).
	// Never swallow EBADF, EROFS, or I/O errors on regular data files.
	if fi, serr := f.Stat(); serr == nil && !fi.Mode().IsRegular() {
		if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EROFS) {
			return nil
		}
	}
	return err
}

// Flush syncs backing JSONL files to stable storage.
func (s *LiteStore) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var firstErr error
	if err := syncIgnoreNonRegular(s.assetFile); err != nil && firstErr == nil {
		firstErr = err
	}
	if err := syncIgnoreNonRegular(s.eventFile); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func (s *LiteStore) GetLastStateHash(_ context.Context, assetKey string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh, ok := s.stateHashes[assetKey]
	return sh.hash, ok && sh.hash != "", nil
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
	if s.assetFile != nil {
		if err := syncIgnoreNonRegular(s.assetFile); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := s.assetFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.eventFile != nil {
		if err := syncIgnoreNonRegular(s.eventFile); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := s.eventFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
