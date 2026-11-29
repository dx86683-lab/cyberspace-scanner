package discovery

import (
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
)

func TestExpandIPv4RangeOOMGuard(t *testing.T) {
	if _, err := ExpandIPv4Targets([]string{"0.0.0.0-255.255.255.255"}); err == nil {
		t.Fatalf("expected error for full IPv4 range exceeding MaxExpandedTargets")
	}
	if _, err := ExpandIPv4Targets([]string{"10.0.0.0/8"}); err == nil {
		t.Fatalf("expected error for /8 CIDR exceeding limit")
	}
	ips, err := ExpandIPv4Targets([]string{"192.0.2.1-192.0.2.4", "198.51.100.0/30"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ips) != 8 {
		t.Fatalf("expected 8 IPs, got %d", len(ips))
	}
}

func TestExpandDualStackIPv6AndExclude(t *testing.T) {
	excl, err := netengine.NewExcludeList([]string{"2001:db8::1/128", "192.0.2.2/32"})
	if err != nil {
		t.Fatalf("exclude list: %v", err)
	}
	v4, v6, excluded, err := ExpandDualStackTargets([]string{"192.0.2.1-192.0.2.3", "2001:db8::/126"}, excl)
	if err != nil {
		t.Fatalf("ExpandDualStackTargets: %v", err)
	}
	if len(v4) != 2 || len(v6) != 3 || excluded != 2 {
		t.Fatalf("got v4=%d v6=%d excluded=%d, want 2, 3, 2", len(v4), len(v6), excluded)
	}
	if _, _, _, err := ExpandDualStackTargets([]string{"2001:db8::/64"}, nil); err == nil {
		t.Fatalf("expected error for oversized IPv6 /64 CIDR")
	}
}

func TestParsePortsPresetsAndValidation(t *testing.T) {
	udpPorts, err := ParsePorts("udp-all")
	if err != nil || len(udpPorts) < 10 {
		t.Fatalf("udp-all preset failed: len=%d err=%v", len(udpPorts), err)
	}
	top, err := ParsePorts("top100")
	if err != nil || len(top) < 80 {
		t.Fatalf("top100 preset failed: len=%d err=%v", len(top), err)
	}
	if _, err := ParsePorts("80-70"); err == nil {
		t.Fatalf("expected error for inverted port range")
	}
}
