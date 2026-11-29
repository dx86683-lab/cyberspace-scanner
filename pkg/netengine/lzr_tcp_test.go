package netengine

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func buildMockRemoteTCPFrame(srcIP, dstIP uint32, srcPort, dstPort uint16, seq, ack uint32, flags uint8, win uint16, payload []byte, padTrailer int) []byte {
	tpl := NewPacketTemplate(
		net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01},
		net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02},
		Uint32ToIPv4(srcIP),
	)
	buf := make([]byte, 1600)
	n := tpl.BuildTCPData(buf, dstIP, srcPort, dstPort, seq, ack, flags, payload)
	// Override Window field and recompute TCP checksum so tarpit / p0f tests reflect exact window.
	tcp := buf[EthHeaderLen+IPv4HeaderLen : n]
	binary.BigEndian.PutUint16(tcp[14:16], win)
	tcp[16], tcp[17] = 0, 0
	pseudo := pseudoHeaderSum(tpl.SrcIP, dstIP, IPProtoTCP, uint16(len(tcp)))
	binary.BigEndian.PutUint16(tcp[16:18], checksum(tcp, pseudo))

	if padTrailer > 0 {
		// Append Ethernet padding bytes beyond IP TotalLength to verify clamping strips padding!
		for i := 0; i < padTrailer; i++ {
			buf[n+i] = 0x55
		}
		return buf[:n+padTrailer]
	}
	return buf[:n]
}

func TestUserspaceLZRStateMachineAndMiddleboxFilters(t *testing.T) {
	localIP := IPv4ToUint32(net.ParseIP("192.0.2.10"))
	tpl := NewPacketTemplate(
		net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		net.ParseIP("192.0.2.10"),
	)
	cookies := NewCookieGen()

	var sentFrames [][]byte
	var results []LZRResult

	sm := NewLZRStateMachine(tpl, cookies, 500*time.Millisecond, func(frame []byte) error {
		sentFrames = append(sentFrames, append([]byte(nil), frame...))
		return nil
	}, func(res LZRResult) {
		results = append(results, res)
	})

	now := time.Now()

	// Scenario 1: Client-first HTTP on port 8080 (with trailing Ethernet padding to verify clamping)
	dst1 := IPv4ToUint32(net.ParseIP("203.0.113.10"))
	sp1, dp1 := uint16(50001), uint16(8080)
	synSeq1 := cookies.TCPSyncookie(dst1, dp1, sp1)
	synAck1 := buildMockRemoteTCPFrame(dst1, localIP, dp1, sp1, 9000, synSeq1+1, TCPFlagSYN|TCPFlagACK, 65160, nil, 0)
	sm.HandleFrame(synAck1, now)
	if len(sentFrames) != 1 {
		t.Fatalf("expected 1 ACK+PSH probe frame after SYN-ACK, got %d", len(sentFrames))
	}
	var parsedProbe ParsedTCPFrame
	if !ParseEthernetTCP(sentFrames[0], &parsedProbe) || parsedProbe.Flags != (TCPFlagACK|TCPFlagPSH) || !bytes.HasPrefix(parsedProbe.Payload, []byte("GET / HTTP/1.0")) {
		t.Fatalf("unexpected ACK+PSH probe: flags=0x%x payload=%q", parsedProbe.Flags, string(parsedProbe.Payload))
	}
	httpResp := buildMockRemoteTCPFrame(dst1, localIP, dp1, sp1, 9001, synSeq1+1+uint32(len(parsedProbe.Payload)), TCPFlagACK|TCPFlagPSH, 65160, []byte("HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n"), 12)
	sm.HandleFrame(httpResp, now.Add(10*time.Millisecond))
	if len(results) != 1 || results[0].MiddleboxFiltered || string(results[0].InitialBanner) != "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n" {
		t.Fatalf("HTTP LZR capture failed (or leaked Ethernet padding): %+v (banner=%q)", results, string(results[0].InitialBanner))
	}
	// Verify clean RST|ACK transmitted to avoid kernel TIME_WAIT
	var parsedRST ParsedTCPFrame
	if len(sentFrames) < 2 || !ParseEthernetTCP(sentFrames[1], &parsedRST) || parsedRST.Flags&TCPFlagRST == 0 {
		t.Fatalf("expected clean RST frame after banner capture")
	}

	// Scenario 2: Server-first SSH on port 22 (sends pure ACK first, receives SSH banner)
	dst2 := IPv4ToUint32(net.ParseIP("203.0.113.11"))
	sp2, dp2 := uint16(50002), uint16(22)
	synSeq2 := cookies.TCPSyncookie(dst2, dp2, sp2)
	sm.HandleFrame(buildMockRemoteTCPFrame(dst2, localIP, dp2, sp2, 3000, synSeq2+1, TCPFlagSYN|TCPFlagACK, 64240, nil, 0), now)
	var ackOnly ParsedTCPFrame
	if !ParseEthernetTCP(sentFrames[len(sentFrames)-1], &ackOnly) || ackOnly.Flags != TCPFlagACK || len(ackOnly.Payload) != 0 {
		t.Fatalf("expected pure 0-byte ACK for server-first port 22, got flags=0x%x len=%d", ackOnly.Flags, len(ackOnly.Payload))
	}
	sm.HandleFrame(buildMockRemoteTCPFrame(dst2, localIP, dp2, sp2, 3001, synSeq2+1, TCPFlagACK|TCPFlagPSH, 64240, []byte("SSH-2.0-OpenSSH_9.6\r\n"), 0), now.Add(5*time.Millisecond))
	if len(results) != 2 || string(results[1].InitialBanner) != "SSH-2.0-OpenSSH_9.6\r\n" {
		t.Fatalf("SSH server-first LZR failed: %+v", results)
	}

	// Scenario 3: RST-after-handshake SYN-proxy middlebox -> filtered
	dst3 := IPv4ToUint32(net.ParseIP("203.0.113.12"))
	sp3, dp3 := uint16(50003), uint16(80)
	synSeq3 := cookies.TCPSyncookie(dst3, dp3, sp3)
	sm.HandleFrame(buildMockRemoteTCPFrame(dst3, localIP, dp3, sp3, 4000, synSeq3+1, TCPFlagSYN|TCPFlagACK, 65535, nil, 0), now)
	sm.HandleFrame(buildMockRemoteTCPFrame(dst3, localIP, dp3, sp3, 4001, synSeq3+1, TCPFlagRST, 0, nil, 0), now.Add(5*time.Millisecond))
	if len(results) != 3 || !results[2].MiddleboxFiltered || results[2].FilterReason != "rst_after_handshake_middlebox" {
		t.Fatalf("expected RST middlebox filtered, got %+v", results[2])
	}

	// Scenario 4: Echo middlebox -> filtered
	dst4 := IPv4ToUint32(net.ParseIP("203.0.113.13"))
	sp4, dp4 := uint16(50004), uint16(8081)
	synSeq4 := cookies.TCPSyncookie(dst4, dp4, sp4)
	sm.HandleFrame(buildMockRemoteTCPFrame(dst4, localIP, dp4, sp4, 5000, synSeq4+1, TCPFlagSYN|TCPFlagACK, 65535, nil, 0), now)
	sm.HandleFrame(buildMockRemoteTCPFrame(dst4, localIP, dp4, sp4, 5001, synSeq4+1, TCPFlagACK|TCPFlagPSH, 65535, lzrHTTPProbe, 0), now.Add(5*time.Millisecond))
	if len(results) != 4 || !results[3].MiddleboxFiltered || results[3].FilterReason != "echo_middlebox" {
		t.Fatalf("expected echo middlebox filtered, got %+v", results[3])
	}

	// Scenario 5: LaBrea TCP tarpit (tiny window <= 16) -> immediately filtered with 0 tracked flows
	dst5 := IPv4ToUint32(net.ParseIP("203.0.113.14"))
	sp5, dp5 := uint16(50005), uint16(443)
	synSeq5 := cookies.TCPSyncookie(dst5, dp5, sp5)
	sm.HandleFrame(buildMockRemoteTCPFrame(dst5, localIP, dp5, sp5, 6000, synSeq5+1, TCPFlagSYN|TCPFlagACK, 5, nil, 0), now)
	if len(results) != 5 || !results[4].MiddleboxFiltered || results[4].FilterReason != "tcp_tarpit_tiny_window" {
		t.Fatalf("expected tarpit filtered, got %+v", results[4])
	}
	if sm.ActiveFlows() != 0 {
		t.Fatalf("expected 0 leaked flows, got %d", sm.ActiveFlows())
	}
}

func BenchmarkBuildTCPData(b *testing.B) {
	tpl := NewPacketTemplate(
		net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		net.ParseIP("192.0.2.10"),
	)
	dstIP := IPv4ToUint32(net.ParseIP("203.0.113.10"))
	var buf [256]byte
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = tpl.BuildTCPData(buf[:], dstIP, 50001, 80, uint32(i), 12345, TCPFlagACK|TCPFlagPSH, lzrHTTPProbe)
	}
}
