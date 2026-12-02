package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/metrics"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
)

func TestReviewIPv6UDPEmptySuccess(t *testing.T) {
	b := transport.NewInMemBus(1)
	w := NewWorker(b, Config{})
	before := metrics.Default.DiscoverySent.Load()
	err := w.executeTask(context.Background(), &schema.ScanTask{TaskID: "demo", Targets: []string{"::1"}, Ports: []uint16{53}, UDP: true})
	if n := metrics.Default.DiscoverySent.Load() - before; n == 0 && err == nil {
		t.Error("IPv6-only UDP task returned success with zero endpoints attempted")
	}
}

func TestReviewIPv6ShardUniqueHit(t *testing.T) {
	ln, e := net.Listen("tcp6", "[::1]:0")
	if e != nil {
		t.Skipf("ipv6 loopback unavailable: %v", e)
	}
	defer func() { _ = ln.Close() }()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	b := transport.NewInMemBus(10)
	out, _ := b.Subscribe(transport.TopicScanDiscovered, 10)
	w := NewWorker(b, Config{Workers: 1, ConnectTimeout: 100 * time.Millisecond})
	for i := 0; i < 2; i++ {
		if e = w.executeTask(context.Background(), &schema.ScanTask{TaskID: "example", Targets: []string{"::1"}, Ports: []uint16{port}, ShardID: uint64(i), ShardTotal: 2}); e != nil {
			t.Fatal(e)
		}
	}
	if got := len(out); got != 1 {
		t.Errorf("one IPv6 endpoint across two shards produced %d hits (want 1)", got)
	}
}

func TestAuditSNMPCookieValidation(t *testing.T) {
	probe := &SNMPv2cProbe{}
	reqBuf := make([]byte, 128)
	cookie := uint64(0x12345678)
	n, err := probe.Prepare(ProbeTarget{IP: "192.0.2.1", Port: 161}, cookie, reqBuf)
	if err != nil || n == 0 {
		t.Fatalf("Prepare failed: n=%d err=%v", n, err)
	}
	// Construct a matching SNMPv2c GetResponse (PDU tag 0xa2) echoing request-id.
	resp := append([]byte(nil), reqBuf[:n]...)
	resp[13] = 0xa2 // GetResponse-PDU
	if _, ok := probe.Classify(ProbeTarget{IP: "192.0.2.1", Port: 161}, resp, cookie, time.Now()); !ok {
		t.Fatal("expected SNMP Classify to accept response with matching request-id cookie")
	}
	// Mutate request-id to simulate a stale/spoofed response from another task.
	binary.BigEndian.PutUint32(resp[17:21], 0x76543210)
	if _, ok := probe.Classify(ProbeTarget{IP: "192.0.2.1", Port: 161}, resp, cookie, time.Now()); ok {
		t.Fatal("expected SNMP Classify to reject response with mismatched request-id cookie")
	}
	// DI-02: Unmodified echoed GetRequest-PDU (0xa0) MUST be rejected even when request-id matches!
	if _, ok := probe.Classify(ProbeTarget{IP: "192.0.2.1", Port: 161}, reqBuf[:n], cookie, time.Now()); ok {
		t.Fatal("expected SNMP Classify to reject echoed GetRequest-PDU")
	}
}

func TestAuditDiscoveryNegativeOutcomesDistinguished(t *testing.T) {
	// DI-03: Closed loopback port emits outcome="refused" (distinguished from "timeout" and "open").
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()

	var obs []EndpointObservation
	b := transport.NewInMemBus(10)
	w := NewWorker(b, Config{
		Workers:        1,
		ConnectTimeout: 200 * time.Millisecond,
		ObservationSink: func(o EndpointObservation) {
			obs = append(obs, o)
		},
	})
	if err := w.executeTask(context.Background(), &schema.ScanTask{
		TaskID:  "neg-obs-1",
		Targets: []string{"127.0.0.1"},
		Ports:   []uint16{closedPort},
	}); err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 || obs[0].Outcome != "refused" || obs[0].Port != closedPort {
		t.Fatalf("expected 1 refused observation on closed port %d, got %+v", closedPort, obs)
	}
}

func TestAuditExplicitPairsObservationAndTwoShardOverlapDedup(t *testing.T) {
	// DI-03: ExplicitPairs MUST emit per-endpoint refused observation.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := uint16(closedLn.Addr().(*net.TCPAddr).Port)
	_ = closedLn.Close()

	var obs []EndpointObservation
	b1 := transport.NewInMemBus(10)
	w1 := NewWorker(b1, Config{
		Workers:        1,
		ConnectTimeout: 200 * time.Millisecond,
		ObservationSink: func(o EndpointObservation) {
			obs = append(obs, o)
		},
	})
	if err := w1.executeTask(context.Background(), &schema.ScanTask{
		TaskID:        "explicit-refused",
		ExplicitPairs: []schema.HostPort{{IP: "127.0.0.1", Port: closedPort}},
	}); err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 || obs[0].Outcome != "refused" {
		t.Fatalf("expected 1 refused observation from ExplicitPairs, got %+v", obs)
	}

	// DI-08: Overlapping Targets + ExplicitPairs across 2 shards MUST emit exactly 1 hit total.
	openLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = openLn.Close() }()
	openPort := uint16(openLn.Addr().(*net.TCPAddr).Port)

	b2 := transport.NewInMemBus(10)
	out, _ := b2.Subscribe(transport.TopicScanDiscovered, 10)
	w2 := NewWorker(b2, Config{Workers: 1, ConnectTimeout: 200 * time.Millisecond})
	for shard := uint64(0); shard < 2; shard++ {
		if err := w2.executeTask(context.Background(), &schema.ScanTask{
			TaskID:        "two-shard-overlap",
			Targets:       []string{"127.0.0.1"},
			Ports:         []uint16{openPort},
			ExplicitPairs: []schema.HostPort{{IP: "127.0.0.1", Port: openPort}, {IP: "127.0.0.1", Port: openPort}},
			ShardID:       shard,
			ShardTotal:    2,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(out); got != 1 {
		t.Fatalf("expected exactly 1 hit across 2 overlapping shards, got %d", got)
	}
}

func TestAuditUDPOnlyExplicitPairsMappedCIDRAndONVIF(t *testing.T) {
	// PR-02 / DI-07: UDP-only task with ExplicitPairs MUST NOT open any TCP connection.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ep := ln.Addr().(*net.TCPAddr)
	w := NewWorker(transport.NewInMemBus(2), Config{Workers: 1, ConnectTimeout: 200 * time.Millisecond})
	err = w.executeTask(context.Background(), &schema.ScanTask{
		TaskID:        "udp-only-explicit",
		UDP:           true,
		ExplicitPairs: []schema.HostPort{{IP: ep.IP.String(), Port: uint16(ep.Port)}},
	})
	if err == nil {
		t.Fatal("expected error for TCP-only ExplicitPairs on UDP-only task")
	}
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(150 * time.Millisecond))
	if conn, aerr := ln.Accept(); aerr == nil {
		_ = conn.Close()
		t.Fatal("UDP-only task opened a TCP connection on ExplicitPairs")
	}

	// DI-08: IPv4-mapped IPv6 CIDR (::ffff:127.0.0.1/128) MUST normalize and dedup with IPv4 127.0.0.1.
	v4, v6, _, err := CompileDualStackTargets([]string{"127.0.0.1", "::ffff:127.0.0.1/128"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v4.Total() != 1 || len(v6) != 0 {
		t.Fatalf("expected 1 IPv4 and 0 IPv6 targets, got v4=%d v6=%v", v4.Total(), v6)
	}

	// DI-02: ONVIFProbe.Classify MUST reject plain text lacking SOAP/WS-Discovery evidence and accept valid ProbeMatches XML.
	probe := &ONVIFProbe{}
	if _, ok := probe.Classify(ProbeTarget{IP: "127.0.0.1", Port: 3702}, []byte("ordinary local text without soap evidence"), 1, time.Now()); ok {
		t.Fatal("ONVIFProbe matched plain text without SOAP/WS-Discovery evidence")
	}
	validXML := `<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><s:Body><d:ProbeMatches/></s:Body></s:Envelope>`
	if _, ok := probe.Classify(ProbeTarget{IP: "127.0.0.1", Port: 3702}, []byte(validXML), 1, time.Now()); !ok {
		t.Fatal("ONVIFProbe rejected valid WS-Discovery ProbeMatches XML")
	}
	// DI-02 (Review-05): HTML documentation mentioning XML and ONVIF.org MUST NOT classify as ONVIF.
	htmlDoc := []byte("<html><title>Introduction to XML and ONVIF.org</title></html>")
	if _, ok := probe.Classify(ProbeTarget{IP: "127.0.0.1", Port: 3702}, htmlDoc, 1, time.Now()); ok {
		t.Fatal("ONVIFProbe misclassified HTML documentation page as ONVIF")
	}

	// PR-02 / DI-07 (Review-05): StreamStdinDiscovery MUST enforce task.UDP transport boundary.
	bus := transport.NewInMemBus(8)
	defer bus.Close()
	udpTask := &schema.ScanTask{TaskID: "stdin-udp-only", UDP: true, Ports: []uint16{53}}
	n, err := StreamStdinDiscovery(context.Background(), strings.NewReader("127.0.0.1,53,tcp\n127.0.0.1,53,udp\n"), bus, udpTask, nil)
	if err != nil {
		t.Fatalf("StreamStdinDiscovery udp-only: %v", err)
	}
	if n != 1 {
		t.Fatalf("UDP-only stdin import emitted %d hits, want 1 (TCP hit must be dropped)", n)
	}
	tcpTask := &schema.ScanTask{TaskID: "stdin-tcp-only", Ports: []uint16{80}}
	n2, err := StreamStdinDiscovery(context.Background(), strings.NewReader("127.0.0.1,53,udp\n127.0.0.1,80,tcp\n"), bus, tcpTask, nil)
	if err != nil {
		t.Fatalf("StreamStdinDiscovery tcp-only: %v", err)
	}
	if n2 != 1 {
		t.Fatalf("TCP-only stdin import emitted %d hits, want 1 (UDP hit must be dropped)", n2)
	}

	// DI-02 (Review-06): XML comments containing example tags MUST NOT match ONVIF,
	// while valid default-namespace SOAP with <Header/> MUST match.
	commentDoc := []byte("<notes><!-- Example: <Envelope><ProbeMatches/></Envelope> --></notes>")
	if _, ok := probe.Classify(ProbeTarget{IP: "192.0.2.2", Port: 3702}, commentDoc, 1, time.Now()); ok {
		t.Fatal("ONVIFProbe misclassified XML comment example as protocol response")
	}
	defaultNS := []byte(`<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><Header/><Body><d:ProbeMatches><d:ProbeMatch/></d:ProbeMatches></Body></Envelope>`)
	if _, ok := probe.Classify(ProbeTarget{IP: "192.0.2.2", Port: 3702}, defaultNS, 1, time.Now()); !ok {
		t.Fatal("ONVIFProbe rejected valid default-namespace SOAP Envelope with <Header/>")
	}

	// PR-02 / DI-07 (Review-06): Mixed TCP/UDP stdin import MUST check each UDP hit's port against task.UDPPorts.
	mixedTask := &schema.ScanTask{TaskID: "stdin-mixed", Ports: []uint16{80}, UDPPorts: []uint16{53}}
	n3, err := StreamStdinDiscovery(context.Background(), strings.NewReader("127.0.0.1,53,udp\n127.0.0.1,161,udp\n127.0.0.1,80,tcp\n"), bus, mixedTask, nil)
	if err != nil {
		t.Fatalf("StreamStdinDiscovery mixed: %v", err)
	}
	if n3 != 2 {
		t.Fatalf("mixed stdin import emitted %d hits, want 2 (disallowed UDP port 161 must be dropped)", n3)
	}

	// DI-02 (Review-07): Passive SOAP WS-Discovery Probe request MUST NOT classify as an ONVIF device response.
	probeReq := []byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><s:Body><d:Probe/></s:Body></s:Envelope>`)
	if _, ok := probe.Classify(ProbeTarget{IP: "192.0.2.2", Port: 3702}, probeReq, 1, time.Now()); ok {
		t.Fatal("ONVIFProbe misclassified a WS-Discovery Probe request as a device response")
	}

	// CT-03 / PR-02 / DI-07 (Review-08): Pure UDP stdin import with empty UDPPorts MUST enforce Ports fallback.
	udpFallbackTask := &schema.ScanTask{TaskID: "stdin-udp-ports-fallback", UDP: true, Ports: []uint16{53}}
	n4, err := StreamStdinDiscovery(context.Background(), strings.NewReader("127.0.0.1,53,udp\n127.0.0.1,161,udp\n"), bus, udpFallbackTask, nil)
	if err != nil {
		t.Fatalf("StreamStdinDiscovery udp fallback: %v", err)
	}
	if n4 != 1 {
		t.Fatalf("pure UDP stdin fallback emitted %d hits, want 1 (disallowed port 161 must be dropped)", n4)
	}
	// CT-03 / PR-02 / DI-07 (Review-09): Pure UDP stdin with BOTH UDPPorts and Ports empty MUST emit 0 hits.
	emptyUDPTask := &schema.ScanTask{TaskID: "stdin-udp-empty-ports", UDP: true}
	n5, err := StreamStdinDiscovery(context.Background(), strings.NewReader("127.0.0.1,53,udp\n"), bus, emptyUDPTask, nil)
	if err != nil || n5 != 0 {
		t.Fatalf("pure UDP stdin with no authorized ports emitted %d hits (err=%v), want 0", n5, err)
	}
}

func TestUDPProbesRejectEchoedRequests(t *testing.T) {
	probes := []StatelessUDPProbe{
		&BACnetProbe{},
		&IPMIProbe{},
		&KNXProbe{},
		&XDMCPProbe{},
		&SSDPProbe{},
	}
	buf := make([]byte, 1024)
	for _, p := range probes {
		target := ProbeTarget{IP: "192.0.2.10", Port: p.DefaultPorts()[0]}
		n, err := p.Prepare(target, 0x11223344, buf)
		if err != nil || n == 0 {
			t.Fatalf("%s Prepare failed: n=%d err=%v", p.Name(), n, err)
		}
		if _, ok := p.Classify(target, buf[:n], 0x11223344, time.Now()); ok {
			t.Fatalf("%s Classify falsely matched its own echoed request packet", p.Name())
		}
	}
}
