package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestAuditBulkFailedItemRetried(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/_mget") {
			fmt.Fprint(w, `{"docs":[]}`)
			return
		}
		if r.URL.Path == "/_bulk" {
			if calls.Add(1) == 1 {
				fmt.Fprint(w, `{"errors":true,"items":[{"index":{"status":201}},{"index":{"status":429,"error":{"type":"overloaded"}}}]}`)
				return
			}
			fmt.Fprint(w, `{"errors":false,"items":[{"index":{"status":201}}]}`)
		}
	}))
	defer server.Close()
	ctx := context.Background()
	s, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: server.URL, BulkSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	for _, p := range []uint16{80, 443} {
		if err := s.SaveAsset(ctx, &schema.AssetRecord{IP: "192.0.2.1", Port: p}); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.Flush(ctx); err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("did not detect item error: %v", err)
	}
	if err = s.Flush(ctx); err != nil {
		t.Fatalf("second flush retry failed: %v", err)
	}
	if calls.Load() != 2 {
		t.Errorf("after second Flush, backend received %d bulk request(s), want 2", calls.Load())
	}
}

func TestAuditBulkMalformedSuccess(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/_mget") {
			fmt.Fprint(w, `{"docs":[]}`)
			return
		}
		if r.URL.Path == "/_bulk" {
			fmt.Fprint(w, `{"errors":`)
		}
	}))
	defer server.Close()
	ctx := context.Background()
	s, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: server.URL, BulkSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.SaveAsset(ctx, &schema.AssetRecord{IP: "192.0.2.1", Port: 80}); err == nil {
		t.Error("SaveAsset accepted HTTP 200 with truncated JSON")
	}
}

func TestAuditOpenSearchHistoryDeterministicID(t *testing.T) {
	var bulkBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/_mget") {
			fmt.Fprint(w, `{"docs":[]}`)
			return
		}
		if r.URL.Path == "/_bulk" {
			buf := new(strings.Builder)
			var tmp [4096]byte
			for {
				n, err := r.Body.Read(tmp[:])
				if n > 0 {
					buf.Write(tmp[:n])
				}
				if err != nil {
					break
				}
			}
			bulkBody = buf.String()
			fmt.Fprint(w, `{"errors":false,"items":[{"index":{"status":201}},{"index":{"status":201}}]}`)
		}
	}))
	defer server.Close()
	ctx := context.Background()
	s, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: server.URL, BulkSize: 10, EnableHistory: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	rec := &schema.AssetRecord{IP: "192.0.2.1", Port: 443, Transport: "tcp", Protocol: "https", ProbedAt: time.Unix(2000, 0), StateHash: "abc"}
	if err := s.SaveAsset(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(bulkBody), "\n")
	if len(lines) < 4 {
		t.Fatalf("expected asset + history bulk lines, got %d", len(lines))
	}
	var meta map[string]map[string]any
	if err := json.Unmarshal([]byte(lines[2]), &meta); err != nil {
		t.Fatal(err)
	}
	if id, _ := meta["index"]["_id"].(string); id == "" {
		t.Fatalf("history index bulk metadata missing deterministic _id: %s", lines[2])
	}
}

func TestAuditLiteStoreRestartMonotonic(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.jsonl")
	s, err := NewLiteStore(path, "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(2000, 0)
	a := schema.AssetRecord{IP: "192.0.2.1", Port: 80, Protocol: "https", ProbedAt: now, StateHash: "good"}
	b := a
	b.ProbedAt = now.Add(-time.Minute)
	b.StateHash = "older"
	b.Protocol = "unknown"
	for _, r := range []*schema.AssetRecord{&a, &b} {
		if err := s.SaveAsset(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	one, _, _ := s.GetLastStateHash(ctx, a.Key())
	if one != "good" {
		t.Fatalf("expected good before restart, got %q", one)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = NewLiteStore(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	two, _, _ := s.GetLastStateHash(ctx, a.Key())
	if two != one {
		t.Errorf("last state before restart=%s after=%s", one, two)
	}
}

func TestAuditPeriodicFlushPropagatesDiskFull(t *testing.T) {
	s, err := NewLiteStore("/dev/full", "")
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = s.Close() }()
	a := &schema.AssetRecord{IP: "192.0.2.1", Port: 80}
	for i := 0; i < 100; i++ {
		if err := s.SaveAsset(context.Background(), a); err != nil {
			return
		}
	}
	if err := s.Flush(); err != nil {
		t.Errorf("100 successful SaveAsset calls despite flush failure at threshold; explicit Flush=%v", err)
	}
}

func TestAuditLiteStoreEventDedupAfterWriteOnly(t *testing.T) {
	s, err := NewLiteStore("", "/dev/full")
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = s.Close() }()
	ev := &schema.AssetEvent{EventType: "asset_discovered", AssetKey: "192.0.2.1:80/tcp/", ObservedAt: time.Unix(1000, 0)}
	ev.EnsureEventID()
	// Fill until flush threshold fails on /dev/full.
	var sawErr bool
	for i := 0; i < 105; i++ {
		e := *ev
		e.EventID = fmt.Sprintf("evt-%d", i)
		if err := s.SaveEvent(context.Background(), &e); err != nil {
			sawErr = true
			// The failed event must NOT be marked seen in memory.
			if _, ok := s.seenEventIDs[e.EventID]; ok {
				t.Fatalf("failed SaveEvent %s was prematurely marked seen in seenEventIDs", e.EventID)
			}
			break
		}
	}
	if !sawErr {
		t.Fatalf("expected write/flush failure on /dev/full")
	}
}

func TestAuditBulkEmptyAndTruncatedResponsesRequeued(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_bulk" {
			return
		}
		switch calls.Add(1) {
		case 1:
			// Empty HTTP 200 body must be rejected and requeued.
			w.WriteHeader(http.StatusOK)
		case 2:
			// Truncated items array despite errors:false must be rejected and requeued.
			fmt.Fprint(w, `{"errors":false,"items":[]}`)
		default:
			fmt.Fprint(w, `{"errors":false,"items":[{"index":{"status":201}}]}`)
		}
	}))
	defer server.Close()
	ctx := context.Background()
	s, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: server.URL, BulkSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.SaveAsset(ctx, &schema.AssetRecord{IP: "192.0.2.5", Port: 443, Protocol: "https"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(ctx); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected empty 200 bulk error, got %v", err)
	}
	if err := s.Flush(ctx); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected truncated items bulk error, got %v", err)
	}
	if err := s.Flush(ctx); err != nil {
		t.Fatalf("expected third flush to succeed after requeues, got %v", err)
	}
	if calls.Load() != 3 {
		t.Fatalf("expected 3 bulk calls, got %d", calls.Load())
	}
}

func TestAuditOpenSearchMonotonicSkipsAssetIndexOverwrite(t *testing.T) {
	var payloads []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_bulk" {
			return
		}
		var buf [65536]byte
		n, _ := r.Body.Read(buf[:])
		payload := string(buf[:n])
		payloads = append(payloads, payload)
		lines := strings.Split(strings.TrimSpace(payload), "\n")
		items := make([]string, 0, len(lines)/2)
		for i := 0; i < len(lines)/2; i++ {
			items = append(items, `{"index":{"status":201}}`)
		}
		fmt.Fprintf(w, `{"errors":false,"items":[%s]}`, strings.Join(items, ","))
	}))
	defer server.Close()
	ctx := context.Background()
	s, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: server.URL, BulkSize: 10, EnableHistory: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	now := time.Unix(3000, 0).UTC()
	good := &schema.AssetRecord{IP: "192.0.2.9", Port: 443, Transport: "tcp", Protocol: "https", ProbedAt: now, StateHash: "good"}
	bad := &schema.AssetRecord{IP: "192.0.2.9", Port: 443, Transport: "tcp", Protocol: "unknown", ProbedAt: now.Add(time.Minute), StateHash: "bad"}
	if err := s.SaveAsset(ctx, good); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAsset(ctx, bad); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(payloads, "\n")
	// Good record writes AssetIndex once; bad "unknown" record must NOT overwrite AssetIndex.
	if c := strings.Count(all, `"_index":"cyberspace_assets"`); c != 1 {
		t.Fatalf("expected exactly 1 AssetIndex write (skipping unknown degradation), got %d in:\n%s", c, all)
	}
	if got, ok, _ := s.GetLastStateHash(ctx, good.Key()); !ok || got != "good" {
		t.Fatalf("expected OpenSearch stateHash preserved as good, got ok=%v hash=%q", ok, got)
	}
}

func TestAuditLiteStoreDiskFullNoStatePoisoning(t *testing.T) {
	s, err := NewLiteStore("/dev/full", "/dev/full")
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = s.Close() }()
	rec := &schema.AssetRecord{IP: "192.0.2.50", Port: 443, Transport: "tcp", Protocol: "https", StateHash: "h1"}
	if err := s.SaveAsset(context.Background(), rec); err == nil {
		t.Fatal("expected first SaveAsset on /dev/full to fail immediately")
	}
	if _, ok, _ := s.GetLastStateHash(context.Background(), rec.Key()); ok {
		t.Fatal("failed SaveAsset poisoned in-memory stateHashes")
	}
	ev := &schema.AssetEvent{EventID: "ev-full-1", EventType: "asset_discovered", AssetKey: rec.Key()}
	if err := s.SaveEvent(context.Background(), ev); err == nil {
		t.Fatal("expected first SaveEvent on /dev/full to fail immediately")
	}
	if _, ok := s.seenEventIDs[ev.EventID]; ok {
		t.Fatal("failed SaveEvent poisoned in-memory seenEventIDs")
	}
}

func TestAuditSubmillisecondExternalGTEOrdering(t *testing.T) {
	// ST-03: Two observations 800ns apart within the same millisecond MUST emit strictly distinct
	// external_gte version numbers (UnixNano) so an older observation never overwrites a newer one.
	var versions []int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_bulk" {
			w.WriteHeader(http.StatusOK)
			return
		}
		var buf [65536]byte
		n, _ := r.Body.Read(buf[:])
		lines := strings.Split(strings.TrimSpace(string(buf[:n])), "\n")
		items := make([]string, 0, len(lines)/2)
		for i := 0; i+1 < len(lines); i += 2 {
			var meta struct {
				Index struct {
					Version int64 `json:"version"`
				} `json:"index"`
			}
			if err := json.Unmarshal([]byte(lines[i]), &meta); err == nil {
				versions = append(versions, meta.Index.Version)
			}
			items = append(items, `{"index":{"status":201}}`)
		}
		fmt.Fprintf(w, `{"errors":false,"items":[%s]}`, strings.Join(items, ","))
	}))
	defer server.Close()

	ctx := context.Background()
	s1, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: server.URL, BulkSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s1.Close() }()
	s2, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: server.URL, BulkSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()

	tNew := time.Unix(1700000000, 1000).UTC()
	tOld := time.Unix(1700000000, 200).UTC() // 800ns earlier, SAME millisecond!
	if err := s1.SaveAssetConfirmed(ctx, &schema.AssetRecord{IP: "192.0.2.77", Port: 443, Transport: "tcp", Protocol: "https", ProbedAt: tNew}); err != nil {
		t.Fatal(err)
	}
	if err := s2.SaveAssetConfirmed(ctx, &schema.AssetRecord{IP: "192.0.2.77", Port: 443, Transport: "tcp", Protocol: "http", ProbedAt: tOld}); err != nil {
		t.Fatal(err)
	}
	if len(versions) != 2 || versions[0] <= versions[1] {
		t.Fatalf("expected strictly greater external_gte version for +800ns observation, got versions=%v", versions)
	}
}

func TestAuditPendingNewerRejectedOlderStillPersists(t *testing.T) {
	// BU-03 / CT-01: An older SaveAssetConfirmed MUST wait for an in-flight newer observation
	// on the same key and persist itself if the newer observation is rejected.
	received := make(chan struct{})
	release := make(chan struct{})
	var accepted atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_bulk" {
			return
		}
		dec := json.NewDecoder(r.Body)
		var items []map[string]any
		failed := false
		for {
			var meta map[string]any
			if err := dec.Decode(&meta); err == io.EOF {
				break
			} else if err != nil {
				t.Error(err)
				return
			}
			var rec schema.AssetRecord
			if err := dec.Decode(&rec); err != nil {
				t.Error(err)
				return
			}
			if rec.StateHash == "new" {
				close(received)
				<-release
				failed = true
				items = append(items, map[string]any{"index": map[string]any{"status": 400, "error": map[string]any{"type": "mapper_parsing_exception"}}})
			} else {
				accepted.Add(1)
				items = append(items, map[string]any{"index": map[string]any{"status": 201}})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"errors": failed, "items": items})
	}))
	defer server.Close()

	ctx := context.Background()
	s, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: server.URL, BulkSize: 200})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	newer := schema.AssetRecord{IP: "192.0.2.7", Port: 443, Transport: "tcp", Protocol: "https", StateHash: "new", ProbedAt: time.Unix(2000, 0).UTC()}
	older := newer
	older.StateHash = "old"
	older.ProbedAt = older.ProbedAt.Add(-time.Second)

	newDone, oldDone := make(chan error, 1), make(chan error, 1)
	go func() { newDone <- s.SaveAssetConfirmed(ctx, &newer) }()
	<-received
	go func() { oldDone <- s.SaveAssetConfirmed(ctx, &older) }()

	select {
	case err := <-oldDone:
		close(release)
		t.Fatalf("older observation returned before in-flight newer observation settled: err=%v", err)
	case <-time.After(120 * time.Millisecond):
		close(release)
	}
	if err := <-newDone; err == nil {
		t.Fatal("expected newer observation to fail with 400")
	}
	if err := <-oldDone; err != nil {
		t.Fatalf("expected older observation to persist after newer failed, got %v", err)
	}
	if accepted.Load() != 1 {
		t.Fatalf("expected 1 persisted record, got %d", accepted.Load())
	}
}

func TestAuditRequeueOverflowOnDropNoDeadlock(t *testing.T) {
	// ST-01: Overflowing maxRequeueBulkBytes (>16 MiB) on failed unconfirmed Flush MUST NOT deadlock in onDrop.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/_mget") {
			fmt.Fprint(w, `{"docs":[]}`)
			return
		}
		if r.URL.Path == "/_bulk" {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"overloaded"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	ctx := context.Background()
	s, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: server.URL, BulkSize: 10000})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	bigBanner := strings.Repeat("A", 1024*1024) // 1 MiB per doc -> 17 docs exceed 16 MiB requeue cap
	for i := 0; i < 17; i++ {
		if err := s.SaveAsset(ctx, &schema.AssetRecord{
			IP:        fmt.Sprintf("192.0.2.%d", i+1),
			Port:      80,
			Transport: "tcp",
			Protocol:  "http",
			Banner:    bigBanner,
			ProbedAt:  time.Unix(3000+int64(i), 0).UTC(),
		}); err != nil {
			t.Fatalf("SaveAsset %d: %v", i, err)
		}
	}
	done := make(chan error, 1)
	go func() { done <- s.Flush(ctx) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected Flush error on 503 overload")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ST-01 deadlock: Flush hung during >16 MiB requeue overflow onDrop")
	}
	s.mu.Lock()
	remainingPending := len(s.pendingRecords)
	s.mu.Unlock()
	if remainingPending != 0 {
		t.Fatalf("expected dropped overflow entries cleared from pendingRecords, got %d", remainingPending)
	}
}

func TestAuditLiteStoreSyncDoesNotSwallowRegularEBADF(t *testing.T) {
	// ST-07: syncIgnoreNonRegular must NOT swallow EBADF on a regular data file, while tolerating /dev/null.
	f, err := os.CreateTemp(t.TempDir(), "regular-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if err := syncIgnoreNonRegular(f); err == nil {
		t.Fatal("expected syncIgnoreNonRegular to return error on closed regular file")
	}
	if devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err == nil {
		defer func() { _ = devNull.Close() }()
		if serr := syncIgnoreNonRegular(devNull); serr != nil {
			t.Fatalf("expected syncIgnoreNonRegular to tolerate non-regular %s, got %v", os.DevNull, serr)
		}
	}
}
