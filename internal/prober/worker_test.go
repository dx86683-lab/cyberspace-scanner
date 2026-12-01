package prober

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
)

func TestSanitizeSANForVHost(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"App.Example.Org", "app.example.org"},
		{"*.example.org", ""},
		{"127.0.0.1", ""},
		{"203.0.113.10", ""},
		{"localhost", ""},
		{"printer.local", ""},
		{"db.corp.internal", ""},
		{"bad host.org", ""},
		{"singlelabel", ""},
		{"test.example", ""},
		{"api.vendor-cloud.io", "api.vendor-cloud.io"},
	}
	for _, tc := range cases {
		if got := sanitizeSANForVHost(tc.raw); got != tc.want {
			t.Errorf("sanitizeSANForVHost(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestAttachHitTCPTarpitFlagging(t *testing.T) {
	rec := &schema.AssetRecord{}
	hit := &schema.DiscoveryHit{
		TCP: &schema.TCPInfo{TTL: 64, Window: 8, IsTarpit: true, OSGuess: "Linux"},
	}
	attachHitTCP(rec, hit)
	if rec.TCP == nil || !rec.IsHoneypot || rec.HoneypotReason != "tcp_tiny_window_tarpit" {
		t.Fatalf("expected tarpit TCPInfo to flag honeypot, got %+v", rec)
	}
	// Mutating hit.TCP afterward must not mutate copied rec.TCP.
	hit.TCP.TTL = 128
	if rec.TCP.TTL != 64 {
		t.Fatal("expected deep copy of TCPInfo")
	}
}

func TestWorkerRunUDPFakeBreakerAndLiveHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Caddy")
		_, _ = w.Write([]byte("<html><head><title>Prober Test Page</title></head><body>ok</body></html>"))
	}))
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	portNum, _ := strconv.Atoi(portStr)

	bus := transport.NewInMemBus(64)
	outCh, err := bus.Subscribe(transport.TopicScanProbed, 16)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	w := NewWorker(bus, Config{
		Workers:           2,
		ProbeTimeout:      2 * time.Second,
		MaxOpenPortsPerIP: 1, // 2nd TCP hit on same (task, ip) trips fake-port circuit breaker
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = w.Run(ctx)
	}()

	// 1. Classified stateless UDP hit (SNMP) passes straight through with TCP metadata.
	_ = bus.Publish(ctx, transport.TopicScanDiscovered, &schema.DiscoveryHit{
		TaskID:        "t-udp",
		IP:            "203.0.113.20",
		Port:          161,
		Transport:     "udp",
		ProtocolHint:  "snmp",
		InitialBanner: []byte("Linux router sysDescr"),
	})

	// 2. First TCP hit on task "t-tcp" hits live loopback HTTP server.
	_ = bus.Publish(ctx, transport.TopicScanDiscovered, &schema.DiscoveryHit{
		TaskID:       "t-tcp",
		IP:           host,
		Port:         uint16(portNum),
		Transport:    "tcp",
		ProtocolHint: "http",
	})

	// Collect first two records before sending the 2nd TCP hit so ordering is deterministic.
	var got []*schema.AssetRecord
	collect := func(n int) {
		deadline := time.After(5 * time.Second)
		for len(got) < n {
			select {
			case msg := <-outCh:
				got = append(got, msg.(*schema.AssetRecord))
			case <-deadline:
				t.Fatalf("timed out waiting for %d probed records (got %d)", n, len(got))
			}
		}
	}
	collect(2)

	// 3. Second TCP hit on same (task "t-tcp", host) trips MaxOpenPortsPerIP=1 fake-port breaker.
	_ = bus.Publish(ctx, transport.TopicScanDiscovered, &schema.DiscoveryHit{
		TaskID:       "t-tcp",
		IP:           host,
		Port:         uint16(portNum + 1),
		Transport:    "tcp",
		ProtocolHint: "http",
	})
	collect(3)

	cancel()
	<-done

	var sawUDP, sawHTTP, sawFake bool
	for _, r := range got {
		switch {
		case r.Transport == "udp" && r.Protocol == "snmp":
			sawUDP = true
		case r.Protocol == "http" && r.HTTP != nil && r.HTTP.Title == "Prober Test Page":
			sawHTTP = true
		case r.SuspectFake && r.Protocol == "suspect_fake":
			sawFake = true
		}
	}
	if !sawUDP || !sawHTTP || !sawFake {
		t.Fatalf("expected UDP=%v HTTP=%v SuspectFake=%v to all be true; records=%+v", sawUDP, sawHTTP, sawFake, got)
	}
}
