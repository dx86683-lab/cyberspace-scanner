package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
)

type mockDistBus struct {
	mu        sync.Mutex
	published []*schema.ScanTask
}

func (b *mockDistBus) Publish(_ context.Context, topic string, msg any) error {
	if topic == transport.TopicScanTasks {
		if st, ok := msg.(*schema.ScanTask); ok {
			b.mu.Lock()
			b.published = append(b.published, st)
			b.mu.Unlock()
		}
	}
	return nil
}
func (b *mockDistBus) Subscribe(_ string, _ int) (<-chan any, error) { return make(chan any), nil }
func (b *mockDistBus) CloseTopic(_ string) error                     { return nil }
func (b *mockDistBus) Close() error                                  { return nil }

func TestSimilarGraphExcludesAndDistributedDispatch(t *testing.T) {
	srv, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatalf("NewSearchServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	srv.UpsertAsset(&schema.AssetRecord{
		IP: "203.0.113.10", Port: 443, Transport: "tcp", Protocol: "https",
		HTTP: &schema.HTTPInfo{Title: "Acme Portal", DOMSimHash: "a1b2c3d4e5f60718", ICP: "京ICP备20269999号"},
		TLS:  &schema.TLSInfo{SPKISHA256: "cafebabe01"},
	})
	srv.UpsertAsset(&schema.AssetRecord{
		IP: "203.0.113.11", Port: 443, Transport: "tcp", Protocol: "https",
		HTTP: &schema.HTTPInfo{Title: "Acme Portal Mirror", DOMSimHash: "a1b3c3d5e5f70718"},
		TLS:  &schema.TLSInfo{SPKISHA256: "cafebabe01"},
	})

	h := srv.Handler()

	// 1. O(1) Manku LSH /api/v1/similar
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/similar?dom_simhash=a1b2c3d4e5f60718&max_dist=6", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1/similar status=%d body=%s", rec.Code, rec.Body.String())
	}
	var simResp struct {
		Total int `json:"total"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &simResp)
	if simResp.Total != 2 {
		t.Fatalf("expected 2 LSH matches, got %+v", simResp)
	}

	// 2. Entity Graph pivot + entity lookup
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/graph/pivot?ip=203.0.113.10", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1/graph/pivot status=%d body=%s", rec.Code, rec.Body.String())
	}
	var pivResp struct {
		EntityID string `json:"entity_id"`
		Cluster  struct {
			Size int `json:"size"`
		} `json:"cluster"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pivResp)
	if pivResp.EntityID == "" || pivResp.Cluster.Size != 2 {
		t.Fatalf("unexpected pivot response: %+v", pivResp)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/entity/"+pivResp.EntityID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1/entity status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3. Dynamic runtime opt-out /api/v1/excludes
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/excludes", bytes.NewBufferString(`{"cidr":"198.51.100.0/24","reason":"abuse opt-out"}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/excludes status=%d body=%s", rec.Code, rec.Body.String())
	}
	if dyn := srv.dynExcludes.Load(); dyn == nil || !dyn.ContainsString("198.51.100.42") {
		t.Fatal("expected dynamic opt-out CIDR to take effect atomically")
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/v1/excludes?cidr=198.51.100.0/24", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/v1/excludes status=%d", rec.Code)
	}

	// 4. Real distributed NATS sharded dispatch across 3 online discovery workers.
	bus := &mockDistBus{}
	srv.cluster.Heartbeat(WorkerNodeStatus{WorkerID: "disc-1", Role: "discovery"})
	srv.cluster.Heartbeat(WorkerNodeStatus{WorkerID: "disc-2", Role: "discovery"})
	srv.cluster.Heartbeat(WorkerNodeStatus{WorkerID: "disc-3", Role: "discovery"})
	srv.SetDistributedBus(bus)

	if _, err := srv.tm.Submit(TaskRequest{Targets: "203.0.113.0/24", Ports: "80,443"}); err != nil {
		t.Fatalf("Submit distributed task: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	var nShards int
	for time.Now().Before(deadline) {
		bus.mu.Lock()
		nShards = len(bus.published)
		bus.mu.Unlock()
		if nShards >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if nShards != 3 {
		t.Fatalf("expected 3 sharded ScanTasks published to NATS bus, got %d", nShards)
	}
}
