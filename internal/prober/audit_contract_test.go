package prober

import (
	"context"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/internal/prober/plugins"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
)

type slowCancelProbe struct {
	started chan struct{}
}

func (p slowCancelProbe) Name() string      { return "slowcancel" }
func (p slowCancelProbe) Transport() string { return "tcp" }
func (p slowCancelProbe) Grab(ctx context.Context, target plugins.Target) (*schema.AssetRecord, error) {
	close(p.started)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(500 * time.Millisecond):
		return &schema.AssetRecord{TaskID: target.TaskID, IP: target.IP, Port: target.Port, Protocol: "slowcancel"}, nil
	}
}

type panickingReviewProbe struct{}

func (panickingReviewProbe) Name() string      { return "injected" }
func (panickingReviewProbe) Transport() string { return "tcp" }
func (panickingReviewProbe) Grab(context.Context, plugins.Target) (*schema.AssetRecord, error) {
	panic("test-only fault")
}

func TestReviewPanicDisposition(t *testing.T) {
	b := transport.NewInMemBus(10)
	out, _ := b.Subscribe(transport.TopicScanProbed, 1)
	w := NewWorker(b, Config{})
	w.registry.Register(panickingReviewProbe{})
	err := w.safeHandleHit(context.Background(), &schema.DiscoveryHit{TaskID: "demo", IP: "127.0.0.1", Port: 22, Transport: "tcp", ProtocolHint: "injected"})
	if err == nil && len(out) == 0 {
		t.Error("panic recovered, returned nil with zero output records")
	}
}

func TestAuditInFlightCancelAbortsAndPublishesZero(t *testing.T) {
	b := transport.NewInMemBus(10)
	out, _ := b.Subscribe(transport.TopicScanProbed, 10)
	w := NewWorker(b, Config{ProbeTimeout: time.Second})
	started := make(chan struct{})
	w.registry.Register(slowCancelProbe{started: started})

	done := make(chan error, 1)
	go func() {
		done <- w.safeHandleHit(context.Background(), &schema.DiscoveryHit{
			TaskID: "cancel-inflight", IP: "127.0.0.1", Port: 9999, Transport: "tcp", ProtocolHint: "slowcancel",
		})
	}()
	<-started
	w.CancelTask("cancel-inflight")

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil error on cancelled task, got %v", err)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("in-flight probe did not abort promptly on CancelTask")
	}
	if len(out) != 0 {
		t.Fatalf("expected 0 published records after in-flight cancel, got %d", len(out))
	}
}
