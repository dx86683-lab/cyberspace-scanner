package discovery

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
)

func TestWorkerExplicitGPSPairsAndIPv6TGAWiring(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	openPort := uint16(ln.Addr().(*net.TCPAddr).Port)

	excl, _ := netengine.NewExcludeList([]string{"198.51.100.0/24"})
	bus := transport.NewInMemBus(64)
	defer func() { _ = bus.Close() }()

	hitsCh, err := bus.Subscribe(transport.TopicScanDiscovered, 64)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	w := NewWorker(bus, Config{
		Engine:         "connect",
		Workers:        8,
		ConnectTimeout: 500 * time.Millisecond,
		Exclude:        excl,
		IPv6Seeds: []netip.Addr{
			netip.MustParseAddr("2001:db8:1::1"),
			netip.MustParseAddr("2001:db8:1::2"),
			netip.MustParseAddr("2001:db8:1::3"),
		},
		IPv6Budget:     4,
		IPv6AliasCheck: false,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- w.Run(ctx)
	}()

	// Dispatch a GPS-predicted ExplicitPairs task + excluded IP + non-routable IPv6 TGA seeds.
	task := &schema.ScanTask{
		TaskID: "gps-task-1",
		Ports:  []uint16{openPort},
		ExplicitPairs: []schema.HostPort{
			{IP: "127.0.0.1", Port: openPort},
			{IP: "198.51.100.9", Port: 80}, // excluded!
		},
		Profile: schema.ProfileIntranet,
		RatePPS: 1000,
	}
	if err := bus.Publish(ctx, transport.TopicScanTasks, task); err != nil {
		t.Fatalf("publish task: %v", err)
	}
	_ = bus.CloseTopic(transport.TopicScanTasks)
	<-done
	_ = bus.CloseTopic(transport.TopicScanDiscovered)

	var hits []*schema.DiscoveryHit
	for msg := range hitsCh {
		if h, ok := msg.(*schema.DiscoveryHit); ok {
			hits = append(hits, h)
		}
	}
	if len(hits) != 1 || hits[0].IP != "127.0.0.1" || hits[0].Port != openPort {
		t.Fatalf("expected 1 GPS ExplicitPair hit on 127.0.0.1:%d, got %+v", openPort, hits)
	}
}
