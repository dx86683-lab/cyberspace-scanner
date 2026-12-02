package enricher

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/storage"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
)

func TestAuditDeliveryWaitsForBackend(t *testing.T) {
	var bulk atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_bulk" {
			bulk.Add(1)
			body, _ := io.ReadAll(r.Body)
			lines := strings.Split(strings.TrimSpace(string(body)), "\n")
			nItems := len(lines) / 2
			items := make([]string, 0, nItems)
			for i := 0; i < nItems; i++ {
				items = append(items, `{"index":{"status":201}}`)
			}
			fmt.Fprintf(w, `{"errors":false,"items":[%s]}`, strings.Join(items, ","))
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, err := storage.NewOpenSearchStore(ctx, storage.OpenSearchConfig{BaseURL: server.URL, BulkSize: 200})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	bus := &mockDeliveryBus{ch: make(chan *transport.Delivery, 1)}
	worker := NewWorker(bus, s, nil)
	worker.SetWorkers(1)
	result := make(chan int32, 1)
	bus.ch <- transport.NewDelivery(transport.TopicScanProbed, "audit",
		&schema.AssetRecord{IP: "192.0.2.1", Port: 80, Transport: "tcp", Protocol: "http", ProbedAt: time.Unix(1000, 0)},
		func() error { result <- bulk.Load(); return nil }, nil, nil)
	close(bus.ch)
	if err := worker.Run(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case n := <-result:
		if n == 0 {
			t.Error("worker acknowledged delivery before backend received any bulk request")
		}
	default:
		t.Error("missing settlement")
	}
}

type auditFailFirstEvent struct {
	storage.Store
	writes int
}

func (s *auditFailFirstEvent) SaveEvent(ctx context.Context, ev *schema.AssetEvent) error {
	s.writes++
	if s.writes == 1 {
		return fmt.Errorf("simulated event store failure")
	}
	return s.Store.SaveEvent(ctx, ev)
}

func TestAuditDriftEventSurvivesSaveEventFailure(t *testing.T) {
	ls, err := storage.NewLiteStore("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ls.Close() }()
	fs := &auditFailFirstEvent{Store: ls}
	bus := &mockDeliveryBus{ch: make(chan *transport.Delivery, 2)}
	w := NewWorker(bus, fs, nil)
	w.SetWorkers(1)
	rec := schema.AssetRecord{IP: "192.0.2.1", Port: 80, Transport: "tcp", Protocol: "http", ProbedAt: time.Unix(1000, 0)}
	repeat := rec
	ack, nak := 0, 0
	for _, r := range []*schema.AssetRecord{&rec, &repeat} {
		bus.ch <- transport.NewDelivery(transport.TopicScanProbed, "observation", r,
			func() error { ack++; return nil },
			func(time.Duration) error { nak++; return nil }, nil)
	}
	close(bus.ch)
	if err := w.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, events := ls.Stats()
	if ack != 1 || nak != 1 || events != 1 {
		t.Errorf("delivery attempts=2, ACK=%d NAK=%d persisted events=%d (want 1)", ack, nak, events)
	}
}

func TestAuditConcurrentBulkPerItemReceipts(t *testing.T) {
	// BU-03 / ST-01: Two concurrent enricher workers sharing an OpenSearchStore whose items coalesce
	// into a single /_bulk request (one 400 rejected, one 201 accepted) MUST settle independently:
	// rejected item A -> NAK, accepted item B -> ACK.
	firstGate := make(chan struct{})
	releaseFirst := make(chan struct{})
	var bulkReqCount atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_bulk" {
			w.WriteHeader(http.StatusOK)
			return
		}
		reqNum := bulkReqCount.Add(1)
		body, _ := io.ReadAll(r.Body)
		if reqNum == 1 {
			close(firstGate)
			<-releaseFirst
		}
		lines := strings.Split(strings.TrimSpace(string(body)), "\n")
		items := make([]string, 0, len(lines)/2)
		hasErr := false
		for i := 0; i+1 < len(lines); i += 2 {
			if strings.Contains(lines[i+1], `"ip":"192.0.2.10"`) {
				hasErr = true
				items = append(items, `{"index":{"status":400,"error":{"type":"mapper_parsing_exception","reason":"bad doc"}}}`)
			} else {
				items = append(items, `{"index":{"status":201}}`)
			}
		}
		fmt.Fprintf(w, `{"errors":%v,"items":[%s]}`, hasErr, strings.Join(items, ","))
	}))
	defer server.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	osStore, err := storage.NewOpenSearchStore(ctx, storage.OpenSearchConfig{BaseURL: server.URL, BulkSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = osStore.Close() }()

	// Seed a warmup write holding flushMu so deliveries A and B coalesce into the next /_bulk batch.
	warmupDone := make(chan error, 1)
	go func() {
		warmupDone <- osStore.SaveAssetConfirmed(ctx, &schema.AssetRecord{
			IP: "192.0.2.1", Port: 80, Transport: "tcp", Protocol: "http", ProbedAt: time.Unix(1000, 0),
		})
	}()
	<-firstGate

	bus := &mockDeliveryBus{ch: make(chan *transport.Delivery, 2)}
	w := NewWorker(bus, osStore, nil)
	w.SetWorkers(2)

	var aAck, aNak, bAck, bNak atomic.Int32
	recA := &schema.AssetRecord{TaskID: "t-bulk-receipt", IP: "192.0.2.10", Port: 80, Transport: "tcp", Protocol: "http", ProbedAt: time.Unix(1001, 0)}
	recB := &schema.AssetRecord{TaskID: "t-bulk-receipt", IP: "192.0.2.20", Port: 80, Transport: "tcp", Protocol: "http", ProbedAt: time.Unix(1002, 0)}
	bus.ch <- transport.NewDelivery(transport.TopicScanProbed, "a", recA,
		func() error { aAck.Add(1); return nil },
		func(time.Duration) error { aNak.Add(1); return nil }, nil)
	bus.ch <- transport.NewDelivery(transport.TopicScanProbed, "b", recB,
		func() error { bAck.Add(1); return nil },
		func(time.Duration) error { bNak.Add(1); return nil }, nil)
	close(bus.ch)

	runDone := make(chan error, 1)
	go func() { runDone <- w.Run(ctx) }()
	time.Sleep(40 * time.Millisecond) // allow both workers to enqueue onto shared bulk buffer
	close(releaseFirst)

	if err := <-warmupDone; err != nil {
		t.Fatalf("warmup write failed: %v", err)
	}
	if err := <-runDone; err != nil {
		t.Fatalf("worker.Run failed: %v", err)
	}
	if aAck.Load() != 0 || aNak.Load() != 1 {
		t.Fatalf("rejected item A mis-settled: ack=%d nak=%d (want 0/1)", aAck.Load(), aNak.Load())
	}
	if bAck.Load() != 1 || bNak.Load() != 0 {
		t.Fatalf("accepted item B mis-settled: ack=%d nak=%d (want 1/0)", bAck.Load(), bNak.Load())
	}
}

func TestAuditReview05CrossStagePartEvidence(t *testing.T) {
	// DS-05: Enricher mergeFingerprints MUST preserve distinct CPE parts and avoid attaching
	// generic part-less versions onto either part when both a: and o: parts are present.
	generic := schema.FingerprintMatch{RuleID: "a-generic", Vendor: "acme", Product: "Desk", Version: "4.2"}
	app := schema.FingerprintMatch{RuleID: "b-app", Vendor: "acme", Product: "Desk", CPE: "cpe:2.3:a:acme:desk:*:*:*:*:*:*:*:*"}
	osFP := schema.FingerprintMatch{RuleID: "c-os", Vendor: "acme", Product: "Desk", CPE: "cpe:2.3:o:acme:desk:*:*:*:*:*:*:*:*"}
	existing := []schema.FingerprintMatch{{Product: "Unrelated", Vendor: "other"}}

	merged := mergeFingerprints(existing, []schema.FingerprintMatch{generic, app, osFP})
	if len(merged) != 4 {
		t.Fatalf("expected 4 independent fingerprints after cross-stage merge, got %d: %+v", len(merged), merged)
	}
	for _, fp := range merged {
		if fp.CPE != "" && fp.Version != "" {
			t.Fatalf("generic version %q leaked onto typed CPE %q", fp.Version, fp.CPE)
		}
	}

	// DS-05 (Review-06): Conflicting concrete versions for the same identity MUST merge deterministically
	// favoring higher-confidence evidence regardless of stage order.
	low := schema.FingerprintMatch{RuleID: "weak", Vendor: "acme", Product: "widget", Confidence: 30, Version: "1.0", CPE: "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"}
	high := schema.FingerprintMatch{RuleID: "strong", Vendor: "acme", Product: "widget", Confidence: 99, Version: "2.0", CPE: "cpe:2.3:a:acme:widget:2.0:*:*:*:*:*:*:*"}
	m1 := mergeFingerprints([]schema.FingerprintMatch{high}, []schema.FingerprintMatch{low})
	m2 := mergeFingerprints([]schema.FingerprintMatch{low}, []schema.FingerprintMatch{high})
	if len(m1) != 1 || len(m2) != 1 || m1[0].Version != "2.0" || m2[0].Version != "2.0" || m1[0].CPE != m2[0].CPE {
		t.Fatalf("order-dependent conflicting version merge: m1=%+v m2=%+v", m1, m2)
	}

	// DS-05 (Review-07): Higher-confidence version without CPE MUST rewrite lower-confidence concrete CPE version,
	// and unversioned high-confidence evidence MUST NOT cause version choice to depend on remaining slice order.
	strongNoCPE := schema.FingerprintMatch{RuleID: "strong", Vendor: "acme", Product: "widget", Confidence: 99, Version: "2.0"}
	agreed := mergeFingerprints([]schema.FingerprintMatch{strongNoCPE}, []schema.FingerprintMatch{low})
	if len(agreed) != 1 || agreed[0].Version != "2.0" || agreed[0].CPE != "cpe:2.3:a:acme:widget:2.0:*:*:*:*:*:*:*" {
		t.Fatalf("merged CPE contradicts winning Version: got %+v", agreed)
	}
	highUnv := schema.FingerprintMatch{RuleID: "high", Vendor: "acme", Product: "widget", Confidence: 99}
	midVer := schema.FingerprintMatch{RuleID: "mid", Vendor: "acme", Product: "widget", Confidence: 80, Version: "2.0"}
	pA := mergeFingerprints([]schema.FingerprintMatch{low, midVer}, []schema.FingerprintMatch{highUnv})
	pB := mergeFingerprints([]schema.FingerprintMatch{midVer, low}, []schema.FingerprintMatch{highUnv})
	if len(pA) != 1 || len(pB) != 1 || pA[0].Version != "2.0" || pB[0].Version != "2.0" {
		t.Fatalf("unversioned high-confidence evidence made version order-dependent: pA=%+v pB=%+v", pA, pB)
	}

	// DS-05 (Review-08): Cross-stage merge in Worker MUST preserve version provenance confidence so a
	// 30-conf DSL version paired with a 99-conf name-only rule cannot override an 80-conf prior version.
	eng, err := dsl.NewEngine([]dsl.Rule{
		{ID: "strong-name-only", Product: "Widget", Vendor: "acme", Confidence: 99, Field: "title", Contains: []string{"Workbench"}},
		{ID: "weak-version", Product: "Widget", Vendor: "acme", Confidence: 30, Field: "server", Contains: []string{"Widget/"}, VersionRegex: `Widget/([0-9.]+)`},
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := &schema.AssetRecord{
		IP:       "192.0.2.1",
		Protocol: "http",
		HTTP:     &schema.HTTPInfo{Title: "Workbench", Server: "Widget/1.0"},
		Fingerprints: []schema.FingerprintMatch{
			{RuleID: "probe-version", Product: "Widget", Vendor: "acme", Confidence: 80, Version: "2.0"},
		},
	}
	w := &Worker{dsl: eng}
	if err := w.enrichAndSave(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	if len(rec.Fingerprints) != 1 || rec.Fingerprints[0].Version != "2.0" {
		t.Fatalf("cross-stage merge lost version provenance: got %+v", rec.Fingerprints)
	}
}
