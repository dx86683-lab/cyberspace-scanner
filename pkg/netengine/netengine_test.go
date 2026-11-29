package netengine

import (
	"net"
	"testing"
)

func TestBlackRockBijectionAndShards(t *testing.T) {
	sizes := []uint64{1, 2, 7, 16, 100, 1009, 4096}
	for _, n := range sizes {
		br := NewBlackRock(n, 42, 4)
		seen := make([]bool, n)
		for i := uint64(0); i < n; i++ {
			p := br.Permute(i)
			if p >= n {
				t.Fatalf("n=%d: Permute(%d)=%d out of bounds", n, i, p)
			}
			if seen[p] {
				t.Fatalf("n=%d: duplicate output %d", n, p)
			}
			seen[p] = true
		}
	}

	// Verify distributed ShardBounds partitions [0, 1003) cleanly across 7 shards.
	const total = 1003
	const shards = 7
	var covered uint64
	var prevEnd uint64
	for s := uint64(0); s < shards; s++ {
		start, end := ShardBounds(total, s, shards)
		if start != prevEnd {
			t.Fatalf("shard %d gap/overlap: start=%d prevEnd=%d", s, start, prevEnd)
		}
		covered += end - start
		prevEnd = end
	}
	if covered != total {
		t.Fatalf("expected %d covered, got %d", total, covered)
	}
}

func TestSipHashCookies(t *testing.T) {
	cg := NewCookieGenWithKey(0x0102030405060708, 0x1112131415161718)
	dstIP := IPv4ToUint32(net.ParseIP("192.168.1.15"))
	seq := cg.TCPSyncookie(dstIP, 443, 54321)
	if !cg.VerifyTCPAck(dstIP, 443, 54321, seq+1) {
		t.Fatal("expected valid SYN-ACK verification")
	}
	if cg.VerifyTCPAck(dstIP, 443, 54321, seq+2) {
		t.Fatal("expected invalid ACK to fail verification")
	}
	c1 := cg.UDPCookie(dstIP, 53, 40000, 100)
	c2 := cg.UDPCookie(dstIP, 53, 40000, 101)
	if c1 == c2 {
		t.Fatal("expected different UDP cookies for different time buckets")
	}
}

func TestPacketBuildAndParseZeroAlloc(t *testing.T) {
	srcMAC, _ := net.ParseMAC("00:11:22:33:44:55")
	dstMAC, _ := net.ParseMAC("66:77:88:99:aa:bb")
	tpl := NewPacketTemplate(srcMAC, dstMAC, net.ParseIP("10.0.0.1"))
	dstIP := IPv4ToUint32(net.ParseIP("10.0.0.2"))

	buf := make([]byte, 128)
	n := tpl.BuildTCPSYN(buf, dstIP, 40000, 80, 0x12345678)
	if n != EthHeaderLen+IPv4HeaderLen+TCPSYNHeaderLen {
		t.Fatalf("unexpected TCP SYN length: %d", n)
	}

	// Simulate SYN-ACK by flipping flags in-place and verify p0f/JA4TS passive TCP parsing.
	buf[EthHeaderLen+IPv4HeaderLen+13] = TCPFlagSYN | TCPFlagACK
	var parsed ParsedSYNACK
	if !ParseEthernetSYNACK(buf[:n], &parsed) {
		t.Fatal("expected ParseEthernetSYNACK to succeed")
	}
	if parsed.DstPort != 80 || parsed.MSS != 1460 || !parsed.HasWScale || parsed.WScale != 7 || parsed.TTL != 64 {
		t.Fatalf("unexpected parsed SYN-ACK TCP options: %+v", parsed)
	}
	tcpInfo := BuildTCPInfo(&parsed)
	if tcpInfo == nil || tcpInfo.JA4TS != "64240_2-4-8-1-3_1460_7" || tcpInfo.OSGuess != "Linux" || tcpInfo.IsTarpit {
		t.Fatalf("unexpected BuildTCPInfo: %+v", tcpInfo)
	}

	// Verify LaBrea tiny-window tarpit detection (window = 5).
	parsed.Window = 5
	tarpitInfo := BuildTCPInfo(&parsed)
	if !tarpitInfo.IsTarpit {
		t.Fatalf("expected tiny TCP window=5 to flag IsTarpit: %+v", tarpitInfo)
	}

	allocs := testing.AllocsPerRun(1000, func() {
		_ = tpl.BuildTCPSYN(buf, dstIP, 40000, 80, 0x12345678)
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op on BuildTCPSYN hot path, got %.2f", allocs)
	}
}

func TestAdaptiveLimiterBackoff(t *testing.T) {
	lim := NewAdaptiveLimiter(1000, true)
	lim.ReportCongestion()
	if lim.CurrentRate() != 500 {
		t.Fatalf("expected rate 500 after backoff, got %v", lim.CurrentRate())
	}
	lim.ReportHealthy()
	if lim.CurrentRate() <= 500 {
		t.Fatalf("expected rate recovery above 500, got %v", lim.CurrentRate())
	}
}

func BenchmarkBuildTCPSYN(b *testing.B) {
	srcMAC, _ := net.ParseMAC("00:11:22:33:44:55")
	dstMAC, _ := net.ParseMAC("66:77:88:99:aa:bb")
	tpl := NewPacketTemplate(srcMAC, dstMAC, net.ParseIP("10.0.0.1"))
	dstIP := IPv4ToUint32(net.ParseIP("10.0.0.2"))
	cg := NewCookieGenWithKey(1, 2)
	buf := make([]byte, 128)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		seq := cg.TCPSyncookie(dstIP, 443, 40000)
		_ = tpl.BuildTCPSYN(buf, dstIP, 40000, 443, seq)
	}
}
