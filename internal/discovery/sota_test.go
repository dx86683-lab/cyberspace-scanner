package discovery

import (
	"context"
	"fmt"
	"net/netip"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestGPSLite65KPredictor(t *testing.T) {
	// Train GPS-Lite on a /24 where Kubernetes nodes expose 6443 + 10250 + 31280.
	var train []schema.AssetRecord
	for i := 1; i <= 10; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		for _, port := range []uint16{22, 443, 6443, 10250, 31280} {
			train = append(train, schema.AssetRecord{
				IP: ip, Port: port, Transport: "tcp",
				Geo: &schema.GeoInfo{ASN: "AS64512"},
			})
		}
	}
	gps := NewGPSPredictor()
	gps.Train(train)

	// New host in same /24 observed with seed ports 22, 443, 6443 -> must predict 10250 & 31280 at the top!
	preds := gps.PredictForHost(SeedHost{
		IP:        "198.51.100.99",
		ASN:       "AS64512",
		OpenPorts: []uint16{22, 443, 6443},
	}, 5)
	if len(preds) < 2 {
		t.Fatalf("expected >= 2 predictions, got %+v", preds)
	}
	found10250, found31280 := false, false
	for _, p := range preds[:2] {
		if p.Port == 10250 {
			found10250 = true
		}
		if p.Port == 31280 {
			found31280 = true
		}
	}
	if !found10250 || !found31280 {
		t.Fatalf("expected top-2 predictions to be 10250 and 31280, got %+v", preds)
	}
}

func TestIPv6AliasedDetectorStructuredAnd6Tree6HitTGA(t *testing.T) {
	// 1. Gasser IMC '18 orthogonal-nibble coverage: every IID nibble 16..31 must see all 16 hex digits.
	p64 := netip.MustParsePrefix("2001:db8:abcd:1::/64")
	probes := OrthogonalNibbleProbes(p64)
	if len(probes) != 16 {
		t.Fatalf("expected 16 probes, got %d", len(probes))
	}
	for nib := 16; nib < 32; nib++ {
		var seen [16]bool
		for _, a := range probes {
			nibs := addrToNibbles(a)
			seen[nibs[nib]] = true
		}
		for v, ok := range seen {
			if !ok {
				t.Fatalf("nibble %d missing hex value %x (not orthogonal)", nib, v)
			}
		}
	}

	// 2. AliasedPrefixDetector flags catch-all /64 and skips non-aliased /64.
	det := NewAliasedPrefixDetector(12)
	aliasedP64 := netip.MustParsePrefix("2001:db8:dead:beef::/64")
	if !det.CheckPrefix(context.Background(), aliasedP64, func(_ context.Context, _ netip.Addr) bool { return true }) {
		t.Fatal("expected catch-all /64 to be flagged as aliased")
	}
	if !det.IsAliased(netip.MustParseAddr("2001:db8:dead:beef::1234")) {
		t.Fatal("expected address inside aliased /64 to match PrefixTrie")
	}
	if det.CheckPrefix(context.Background(), p64, func(_ context.Context, _ netip.Addr) bool { return false }) {
		t.Fatal("expected silent /64 not to be aliased")
	}

	// 3. XMap structured IID generator respects ExcludeList.
	excl, _ := netengine.NewExcludeList([]string{"2001:db8:abcd:1::1/128"})
	gen := GenerateStructuredIPv6Targets(p64, 16, excl)
	if len(gen) != 16 {
		t.Fatalf("expected 16 structured IPv6 targets, got %d", len(gen))
	}
	for _, a := range gen {
		if a == netip.MustParseAddr("2001:db8:abcd:1::1") {
			t.Fatal("excluded IPv6 address leaked into structured generator output")
		}
	}

	// 4. 6Tree + 6Hit TGA builds regions from clustered seeds and adapts via UCB1 feedback.
	var seeds []netip.Addr
	for i := 1; i <= 10; i++ {
		seeds = append(seeds, netip.MustParseAddr(fmt.Sprintf("2001:db8:1111:2222::%x", i)))
		seeds = append(seeds, netip.MustParseAddr(fmt.Sprintf("2001:db8:3333:4444::%x", i)))
	}
	tga := NewIPv6TGA(seeds, 10, excl, det)
	if tga.RegionCount() < 2 {
		t.Fatalf("expected 6Tree to split into >= 2 regions, got %d", tga.RegionCount())
	}
	batch := tga.NextBatch(10)
	if len(batch) == 0 {
		t.Fatal("expected 6Hit TGA to generate unseen IPv6 candidates")
	}
	// Reward addresses in 2001:db8:1111:2222::/64 and verify RegionStats tracks hits.
	for _, a := range batch {
		if netip.MustParsePrefix("2001:db8:1111:2222::/64").Contains(a) {
			tga.Feedback(a, true)
		}
	}
	stats := tga.RegionStats()
	if len(stats) == 0 || stats[0].Hits == 0 {
		t.Fatalf("expected positive UCB1 reward tracking, got %+v", stats)
	}
}
