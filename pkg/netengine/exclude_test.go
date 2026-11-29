package netengine

import (
	"net/netip"
	"testing"
)

func TestExcludeListIPv4AndIPv6(t *testing.T) {
	el, err := NewExcludeList([]string{"10.0.0.0/8", "192.168.1.15", "fe80::/10"})
	if err != nil {
		t.Fatalf("NewExcludeList: %v", err)
	}
	if !el.Contains(netip.MustParseAddr("10.1.2.3")) {
		t.Fatal("expected 10.1.2.3 to be excluded")
	}
	if !el.ContainsString("192.168.1.15") {
		t.Fatal("expected 192.168.1.15 to be excluded")
	}
	if !el.ContainsString("fe80::1") {
		t.Fatal("expected fe80::1 to be excluded")
	}
	if el.ContainsString("203.0.113.57") {
		t.Fatal("did not expect 203.0.113.57 to be excluded")
	}
}
