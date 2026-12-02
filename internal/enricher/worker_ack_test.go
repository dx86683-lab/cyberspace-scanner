package enricher

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/storage"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
)

type flakyStore struct {
	backing   storage.Store
	failFirst atomic.Bool
}

func (f *flakyStore) SaveAsset(ctx context.Context, record *schema.AssetRecord) error {
	if f.failFirst.CompareAndSwap(true, false) {
		return errors.New("simulated transient storage failure")
	}
	return f.backing.SaveAsset(ctx, record)
}
func (f *flakyStore) SaveEvent(ctx context.Context, event *schema.AssetEvent) error {
	return f.backing.SaveEvent(ctx, event)
}
func (f *flakyStore) GetLastStateHash(ctx context.Context, key string) (string, bool, error) {
	return f.backing.GetLastStateHash(ctx, key)
}
func (f *flakyStore) Close() error { return f.backing.Close() }

type mockDeliveryBus struct {
	ch chan *transport.Delivery
}

func (m *mockDeliveryBus) Publish(_ context.Context, _ string, _ any) error { return nil }
func (m *mockDeliveryBus) Subscribe(_ string, _ int) (<-chan any, error)    { return nil, nil }
func (m *mockDeliveryBus) CloseTopic(_ string) error                        { return nil }
func (m *mockDeliveryBus) Close() error                                     { return nil }
func (m *mockDeliveryBus) SubscribeDelivery(_ context.Context, _ string, _ int) (<-chan *transport.Delivery, error) {
	return m.ch, nil
}

func TestEnricherNaksOnStorageFailureAcksOnRecoveryAndDeduplicatesEvents(t *testing.T) {
	dir := t.TempDir()
	ls, err := storage.NewLiteStore(filepath.Join(dir, "assets.jsonl"), filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatalf("NewLiteStore: %v", err)
	}
	defer func() { _ = ls.Close() }()

	store := &flakyStore{backing: ls}
	store.failFirst.Store(true)

	bus := &mockDeliveryBus{ch: make(chan *transport.Delivery, 4)}
	w := NewWorker(bus, store, nil)
	w.SetWorkers(1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = w.Run(ctx)
	}()

	probedAt := time.Date(2026, 12, 1, 8, 30, 15, 0, time.UTC)
	rec := &schema.AssetRecord{
		TaskID:    "t-ack",
		IP:        "203.0.113.55",
		Port:      443,
		Transport: "tcp",
		Protocol:  "https",
		ProbedAt:  probedAt,
	}

	var nak1, ack1, ack2 atomic.Bool
	d1Done := make(chan struct{})
	d1 := transport.NewDelivery(transport.TopicScanProbed, "m1", rec,
		func() error { ack1.Store(true); close(d1Done); return nil },
		func(time.Duration) error { nak1.Store(true); close(d1Done); return nil },
		nil,
	)
	bus.ch <- d1

	select {
	case <-d1Done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for delivery 1 settlement")
	}
	if !nak1.Load() || ack1.Load() {
		t.Fatalf("expected delivery 1 to be NAKed on SaveAsset error (nak=%v ack=%v)", nak1.Load(), ack1.Load())
	}

	// Redeliver identical AssetRecord after storage recovers -> must ACK cleanly.
	recCopy := *rec
	d2Done := make(chan struct{})
	d2 := transport.NewDelivery(transport.TopicScanProbed, "m1", &recCopy,
		func() error { ack2.Store(true); close(d2Done); return nil },
		func(time.Duration) error { close(d2Done); return nil },
		nil,
	)
	bus.ch <- d2

	select {
	case <-d2Done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for delivery 2 settlement")
	}
	if !ack2.Load() {
		t.Fatal("expected redelivered asset to be ACKed once storage succeeded")
	}

	// Verify LiteStore deduplicated the asset_discovered event across both attempts using deterministic EventID!
	_, evCount := ls.Stats()
	if evCount != 1 {
		t.Fatalf("expected exactly 1 deduplicated event across redelivery, got %d", evCount)
	}

	close(bus.ch)
	wg.Wait()
}
