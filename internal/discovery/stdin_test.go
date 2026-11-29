package discovery

import (
	"context"
	"strings"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
)

func TestParseStdinHitLineFormats(t *testing.T) {
	cases := []struct {
		line      string
		wantCount int
		wantIP    string
		wantPort  uint16
		wantTr    string
		wantSNI   string
	}{
		{`{"saddr":"1.2.3.4","sport":443,"sni":"api.example.com"}`, 1, "1.2.3.4", 443, "tcp", "api.example.com"},
		{`{"ip":"2001:db8::1","port":8443,"proto":"tcp"}`, 1, "2001:db8::1", 8443, "tcp", ""},
		{`saddr,sport`, 0, "", 0, "", ""},
		{`8.8.8.8,53,udp`, 1, "8.8.8.8", 53, "udp", ""},
		{`203.0.113.57:22`, 1, "203.0.113.57", 22, "tcp", ""},
		{`[2001:db8::2]:80`, 1, "2001:db8::2", 80, "tcp", ""},
		{`198.51.100.5`, 2, "198.51.100.5", 80, "tcp", ""},
	}
	for _, tc := range cases {
		hits, ok := ParseStdinHitLine(tc.line, []uint16{80, 443}, "tcp")
		if tc.wantCount == 0 {
			if ok || len(hits) != 0 {
				t.Fatalf("line %q expected skip, got %d hits", tc.line, len(hits))
			}
			continue
		}
		if !ok || len(hits) != tc.wantCount {
			t.Fatalf("line %q: got %d hits (ok=%v), want %d", tc.line, len(hits), ok, tc.wantCount)
		}
		h := hits[0]
		if h.IP != tc.wantIP || h.Port != tc.wantPort || h.Transport != tc.wantTr {
			t.Fatalf("line %q: got %+v, want ip=%s port=%d tr=%s", tc.line, h, tc.wantIP, tc.wantPort, tc.wantTr)
		}
		if tc.wantSNI != "" && (len(h.SNIs) == 0 || h.SNIs[0] != tc.wantSNI) {
			t.Fatalf("line %q: want SNI %q, got %v", tc.line, tc.wantSNI, h.SNIs)
		}
	}
}

func TestStreamStdinDiscoveryExcludeAndSNI(t *testing.T) {
	bus := transport.NewInMemBus(16)
	defer bus.Close()
	ch, err := bus.Subscribe(transport.TopicScanDiscovered, 16)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	excl, _ := netengine.NewExcludeList([]string{"10.0.0.0/8"})
	input := strings.NewReader("# zmap output\n10.0.0.5:443\n198.51.100.9:443\n198.51.100.9,80\n")
	task := &schema.ScanTask{
		TaskID: "stdin-test",
		Ports:  []uint16{443},
		SNIMap: map[string][]string{"198.51.100.9": {"web.example.org"}},
	}
	n, err := StreamStdinDiscovery(context.Background(), input, bus, task, excl)
	if err != nil {
		t.Fatalf("StreamStdinDiscovery: %v", err)
	}
	if n != 2 {
		t.Fatalf("emitted = %d, want 2 (10.0.0.5 must be excluded)", n)
	}
	h1 := (<-ch).(*schema.DiscoveryHit)
	h2 := (<-ch).(*schema.DiscoveryHit)
	if h1.IP != "198.51.100.9" || h1.Port != 443 || len(h1.SNIs) != 1 || h1.SNIs[0] != "web.example.org" {
		t.Fatalf("unexpected hit 1: %+v", h1)
	}
	if h2.IP != "198.51.100.9" || h2.Port != 80 {
		t.Fatalf("unexpected hit 2: %+v", h2)
	}
}
