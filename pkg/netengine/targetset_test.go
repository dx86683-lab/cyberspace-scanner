package netengine

import (
	"net"
	"net/netip"
	"testing"
)

func TestIPv4TargetSetFullInternetSlashZero(t *testing.T) {
	bogons := NewBogonExcludeList()
	ts, err := NewIPv4TargetSet([]string{"0.0.0.0/0"}, bogons)
	if err != nil {
		t.Fatalf("NewIPv4TargetSet(/0): %v", err)
	}
	// Entire IPv4 space (4,294,967,296) minus IANA bogons (~592,708,864) == 3,702,258,432 public IPs.
	if ts.Total()+ts.Excluded() != (uint64(1) << 32) {
		t.Fatalf("Total(%d) + Excluded(%d) != 2^32", ts.Total(), ts.Excluded())
	}
	if ts.Total() < 3_700_000_000 || ts.Total() > 3_710_000_000 {
		t.Fatalf("unexpected public IPv4 count: %d", ts.Total())
	}
	if ts.IntervalCount() > 32 {
		t.Fatalf("expected O(1) compact intervals (~16), got %d", ts.IntervalCount())
	}
	// First public IP after 0.0.0.0/8 is 1.0.0.0; last before 224.0.0.0/4 is 223.255.255.255.
	if got := Uint32ToIPv4(ts.At(0)).String(); got != "1.0.0.0" {
		t.Fatalf("At(0) = %s, want 1.0.0.0", got)
	}
	if got := Uint32ToIPv4(ts.At(ts.Total() - 1)).String(); got != "223.255.255.255" {
		t.Fatalf("At(last) = %s, want 223.255.255.255", got)
	}

	// Verify BlackRock permutes the entire /0 * 100 ports (370 billion space) with 0 bogons hit.
	const numPorts = uint64(100)
	br := NewBlackRock(ts.Total()*numPorts, 0xdeadbeef, 4)
	seen := make(map[uint64]bool, 2000)
	for i := uint64(0); i < 2000; i++ {
		perm := br.Permute(i)
		if seen[perm] {
			t.Fatalf("duplicate BlackRock permutation at i=%d: %d", i, perm)
		}
		seen[perm] = true
		ip := ts.At(perm / numPorts)
		addr, _ := netip.AddrFromSlice(Uint32ToIPv4(ip).To4())
		if bogons.Contains(addr) {
			t.Fatalf("permuted /0 target hit bogon address %s", addr)
		}
	}
}

func TestIPv4TargetSetOverlapAndExactSubtraction(t *testing.T) {
	excl, err := NewExcludeList([]string{"192.0.2.10/31", "192.0.2.20"})
	if err != nil {
		t.Fatalf("exclude: %v", err)
	}
	// Overlapping CIDR + range + single IP
	ts, err := NewIPv4TargetSet([]string{"192.0.2.0/28", "192.0.2.12-192.0.2.25", "192.0.2.20"}, excl)
	if err != nil {
		t.Fatalf("NewIPv4TargetSet: %v", err)
	}
	// Union is [192.0.2.0 .. 192.0.2.25] = 26 IPs; excluded = .10, .11, .20 (3 IPs) => 23 IPs.
	if ts.Total() != 23 || ts.Excluded() != 3 {
		t.Fatalf("got total=%d excluded=%d, want 23, 3", ts.Total(), ts.Excluded())
	}
	for i := uint64(0); i < ts.Total(); i++ {
		ip := Uint32ToIPv4(ts.At(i)).String()
		if ip == "192.0.2.10" || ip == "192.0.2.11" || ip == "192.0.2.20" {
			t.Fatalf("excluded IP %s leaked at index %d", ip, i)
		}
	}
}

func BenchmarkIPv4TargetSetAtSlashZero(b *testing.B) {
	ts, err := NewIPv4TargetSet([]string{"0.0.0.0/0"}, NewBogonExcludeList())
	if err != nil {
		b.Fatal(err)
	}
	total := ts.Total()
	var sink uint32
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sink ^= ts.At(uint64(i*7919) % total)
	}
	_ = sink
}

func TestIPv4TargetSetContainsAndSharedSeedSharding(t *testing.T) {
	ex, _ := NewExcludeList([]string{"203.0.113.5/32"})
	ts, err := NewIPv4TargetSet([]string{"203.0.113.0/28"}, ex)
	if err != nil {
		t.Fatalf("NewIPv4TargetSet: %v", err)
	}
	if !ts.Contains(IPv4ToUint32(net.ParseIP("203.0.113.4").To4())) {
		t.Fatal("expected 203.0.113.4 in target set")
	}
	if ts.Contains(IPv4ToUint32(net.ParseIP("203.0.113.5").To4())) {
		t.Fatal("expected excluded 203.0.113.5 NOT in target set")
	}
	if ts.Contains(IPv4ToUint32(net.ParseIP("198.51.100.1").To4())) {
		t.Fatal("expected out-of-scope IP NOT in target set")
	}

	// Verify shared-seed BlackRock + ShardBounds covers 100% of space with 0 duplicates and 0 omissions.
	const total uint64 = 1000
	const shards uint64 = 4
	seen := make([]int, total)
	for sid := uint64(0); sid < shards; sid++ {
		br := NewBlackRock(total, 0x20261127, 4)
		start, end := ShardBounds(total, sid, shards)
		for idx := start; idx < end; idx++ {
			p := br.Permute(idx)
			seen[p]++
		}
	}
	for i, c := range seen {
		if c != 1 {
			t.Fatalf("index %d visited %d times across %d shards (want 1)", i, c, shards)
		}
	}
}
