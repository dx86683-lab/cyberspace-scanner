package netengine

import (
	"fmt"
	"net/netip"
	"testing"
)

func TestPrefixTrieDualStackAndIPv4MappedSSRF(t *testing.T) {
	el, err := NewExcludeList([]string{
		"169.254.169.254/32",
		"10.0.0.0/8",
		"2001:db8:bad::/48",
		"::ffff:192.168.1.0/120",
	})
	if err != nil {
		t.Fatalf("NewExcludeList: %v", err)
	}
	// Add 2000 IPv6 prefixes to exercise deep radix trie branching.
	for i := 0; i < 2000; i++ {
		_ = el.Add(fmt.Sprintf("2001:db8:%x::/48", 0x1000+i))
	}

	checks := []struct {
		ip   string
		want bool
	}{
		{"169.254.169.254", true},
		{"::ffff:169.254.169.254", true}, // IPv4-mapped IPv6 IMDS MUST be blocked!
		{"10.255.0.1", true},
		{"192.168.1.42", true},
		{"1.1.1.1", false},
		{"2001:db8:bad::1", true},
		{"2001:db8:13e8::99", true},
		{"2001:db8:ffff::1", false},
	}
	for _, tc := range checks {
		if got := el.ContainsString(tc.ip); got != tc.want {
			t.Fatalf("ContainsString(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}

	target := netip.MustParseAddr("2001:db8:13e8::99")
	allocs := testing.AllocsPerRun(1000, func() {
		if !el.Contains(target) {
			t.Fatal("expected trie hit")
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op on PrefixTrie.Contains, got %.2f", allocs)
	}
}
