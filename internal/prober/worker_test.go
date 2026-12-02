package prober

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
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

func TestWorkerExcludeListAndAltSvcScopeGuard(t *testing.T) {
	// Start an HTTP server advertising an arbitrary out-of-scope Alt-Svc UDP port.
	udpPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer func() { _ = udpPC.Close() }()
	_, udpPortStr, _ := net.SplitHostPort(udpPC.LocalAddr().String())

	gotUDPPkt := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 1500)
		_ = udpPC.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
		if n, _, rerr := udpPC.ReadFrom(buf); rerr == nil && n > 0 {
			gotUDPPkt <- struct{}{}
		}
	}()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", `h3=":`+udpPortStr+`"`)
		_, _ = w.Write([]byte("<html><title>AltSvc Test</title></html>"))
	}))
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	portNum, _ := strconv.Atoi(portStr)

	bus := transport.NewInMemBus(32)
	outCh, _ := bus.Subscribe(transport.TopicScanProbed, 16)
	w := NewWorker(bus, Config{
		Workers:      1,
		ProbeTimeout: 1 * time.Second,
	})
	w.handleHit(context.Background(), &schema.DiscoveryHit{
		TaskID:       "t-altsvc",
		IP:           host,
		Port:         uint16(portNum),
		Transport:    "tcp",
		ProtocolHint: "http",
	})
	select {
	case <-gotUDPPkt:
		t.Fatalf("Alt-Svc coerced prober into probing out-of-scope UDP port %s", udpPortStr)
	case <-time.After(250 * time.Millisecond):
	}
	select {
	case msg := <-outCh:
		rec := msg.(*schema.AssetRecord)
		if rec.HTTP == nil || rec.HTTP.Title != "AltSvc Test" {
			t.Fatalf("unexpected HTTP record: %+v", rec)
		}
	default:
		t.Fatal("expected HTTP record to be published")
	}

	// Verify ExcludeList blocks dialing completely in prober.
	ex, err := netengine.NewExcludeList([]string{"127.0.0.1/32"})
	if err != nil {
		t.Fatalf("NewExcludeList: %v", err)
	}
	wEx := NewWorker(bus, Config{Workers: 1, Exclude: ex})
	wEx.handleHit(context.Background(), &schema.DiscoveryHit{
		TaskID:       "t-ex",
		IP:           "127.0.0.1",
		Port:         uint16(portNum),
		Transport:    "tcp",
		ProtocolHint: "http",
	})
	select {
	case msg := <-outCh:
		t.Fatalf("expected excluded IP hit to be dropped, got %+v", msg)
	default:
	}
}
