package dnsx

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func buildMockDNSReply(req []byte, truncateUDP bool) []byte {
	if len(req) < 12 {
		return nil
	}
	txID := binary.BigEndian.Uint16(req[0:2])
	qname, next, err := decodeDNSName(req, 12)
	if err != nil || next+4 > len(req) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(req[next : next+2])
	qnameLower := strings.ToLower(qname)

	// Build minimal reply
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[0:2], txID)
	flags := uint16(0x8180) // QR=1, RD=1, RA=1, NOERROR
	if truncateUDP && qnameLower == "big.real.test" && qtype == TypeTXT {
		flags |= 0x0200 // TC=1 -> triggers TCP fallback
	}
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1) // QDCOUNT=1
	// Copy question
	out = append(out, req[12:next+4]...)

	if truncateUDP && qnameLower == "big.real.test" && qtype == TypeTXT {
		return out
	}

	var rdata []byte
	var ansType uint16
	switch {
	case strings.HasSuffix(qnameLower, ".wild.test") && qtype == TypeA:
		// Wildcard zone returns 203.0.113.99 for EVERY subdomain
		ansType = TypeA
		rdata = net.IPv4(203, 0, 113, 99).To4()
	case qnameLower == "app.real.test" && qtype == TypeA:
		ansType = TypeA
		rdata = net.IPv4(198, 51, 100, 42).To4()
	case qnameLower == "app.real.test" && qtype == TypeAAAA:
		ansType = TypeAAAA
		rdata = net.ParseIP("2001:db8::42").To16()
	case qnameLower == "app.real.test" && qtype == TypeCAA:
		ansType = TypeCAA
		rdata = append([]byte{0, 5}, []byte("issueletsencrypt.org")...)
	case qnameLower == "big.real.test" && qtype == TypeTXT:
		ansType = TypeTXT
		txt := "v=spf1 include:_spf.real.test ~all"
		rdata = append([]byte{byte(len(txt))}, []byte(txt)...)
	case qnameLower == "big.real.test":
		// RFC 1034 NODATA: domain exists (has TXT) so non-TXT queries return NOERROR with 0 answers.
		return out
	case qnameLower == "42.100.51.198.in-addr.arpa" && qtype == TypePTR:
		ansType = TypePTR
		rdata, _ = encodeDNSName("app.real.test")
	case strings.HasSuffix(qnameLower, ".co.uk") && qtype == TypeA:
		// Simulate wildcard on a public suffix so eTLD+1 apex protection can be verified.
		ansType = TypeA
		rdata = net.IPv4(198, 51, 100, 77).To4()
	default:
		// NXDOMAIN
		binary.BigEndian.PutUint16(out[2:4], 0x8183)
		return out
	}

	binary.BigEndian.PutUint16(out[6:8], 1) // ANCOUNT=1
	// Compressed pointer 0xC00C to question name
	out = append(out, 0xc0, 0x0c)
	var tail [10]byte
	binary.BigEndian.PutUint16(tail[0:2], ansType)
	binary.BigEndian.PutUint16(tail[2:4], ClassIN)
	binary.BigEndian.PutUint32(tail[4:8], 300)
	binary.BigEndian.PutUint16(tail[8:10], uint16(len(rdata)))
	out = append(out, tail[:]...)
	out = append(out, rdata...)
	return out
}

func startMockDNSServer(t *testing.T) (string, func()) {
	t.Helper()
	udpPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	addr := udpPC.LocalAddr().String()
	tcpLN, err := net.Listen("tcp4", addr)
	if err != nil {
		udpPC.Close()
		t.Fatalf("tcp listen on same port %s: %v", addr, err)
	}

	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			if rep := buildMockDNSReply(buf[:n], true); len(rep) > 0 {
				_, _ = udpPC.WriteTo(rep, from)
			}
		}
	}()
	go func() {
		for {
			c, err := tcpLN.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lb [2]byte
				if _, err := io.ReadFull(conn, lb[:]); err != nil {
					return
				}
				qlen := int(binary.BigEndian.Uint16(lb[:]))
				q := make([]byte, qlen)
				if _, err := io.ReadFull(conn, q); err != nil {
					return
				}
				rep := buildMockDNSReply(q, false)
				var rlb [2]byte
				binary.BigEndian.PutUint16(rlb[:], uint16(len(rep)))
				_, _ = conn.Write(append(rlb[:], rep...))
			}(c)
		}
	}()
	return addr, func() {
		_ = udpPC.Close()
		_ = tcpLN.Close()
	}
}

func TestUDPPoolResolveWildcardTCPFallbackAndPTR(t *testing.T) {
	srvAddr, stop := startMockDNSServer(t)
	defer stop()

	pool := NewUDPPool(PoolConfig{
		Servers:        []string{srvAddr},
		Workers:        8,
		Timeout:        2 * time.Second,
		Retries:        2,
		WildcardFilter: true,
	})

	recs, ips, sniMap := pool.ResolveAll(context.Background(), []string{
		"app.real.test",
		"fake123.wild.test",
		"big.real.test",
	})
	if len(recs) != 3 {
		t.Fatalf("expected 3 records, got %d", len(recs))
	}

	byDom := make(map[string]Record)
	for _, r := range recs {
		byDom[r.Domain] = r
	}
	// Real domain passes with A, AAAA, CAA
	app := byDom["app.real.test"]
	if app.Wildcard || len(app.A) != 1 || app.A[0] != "198.51.100.42" || len(app.AAAA) != 1 || len(app.CAA) != 1 {
		t.Fatalf("unexpected app.real.test record: %+v", app)
	}
	// Wildcard domain detected & excluded from scan targets
	wild := byDom["fake123.wild.test"]
	if !wild.Wildcard {
		t.Fatalf("expected fake123.wild.test to be flagged as wildcard: %+v", wild)
	}
	for _, ip := range ips {
		if ip == "203.0.113.99" {
			t.Fatalf("wildcard IP 203.0.113.99 leaked into target IPs: %v", ips)
		}
	}
	if len(sniMap["198.51.100.42"]) != 1 || sniMap["198.51.100.42"][0] != "app.real.test" {
		t.Fatalf("unexpected sniMap: %+v", sniMap)
	}
	// Truncated UDP -> TCP fallback resolved TXT record
	big := byDom["big.real.test"]
	if len(big.TXT) != 1 || !strings.Contains(big.TXT[0], "v=spf1") {
		t.Fatalf("expected TCP fallback TXT record on big.real.test, got %+v", big)
	}

	// Reverse PTR batch lookup
	ptrs := pool.LookupPTRBatch(context.Background(), []string{"198.51.100.42"})
	if len(ptrs["198.51.100.42"]) != 1 || ptrs["198.51.100.42"][0] != "app.real.test" {
		t.Fatalf("unexpected PTR batch result: %+v", ptrs)
	}
	// Multi-label public-suffix apex (example.co.uk) must NEVER be filtered as a wildcard subdomain.
	apexRec := pool.ResolveOne(context.Background(), "example.co.uk")
	if apexRec.Wildcard || len(apexRec.A) != 1 {
		t.Fatalf("expected example.co.uk apex to be preserved (not wildcard-filtered), got %+v", apexRec)
	}
	// NXDOMAIN short-circuit returns empty record cleanly.
	nxRec := pool.ResolveOne(context.Background(), "doesnotexist.real.test")
	if len(nxRec.A) != 0 || len(nxRec.TXT) != 0 {
		t.Fatalf("expected empty NXDOMAIN record, got %+v", nxRec)
	}
}

func TestWireCompressionLoopGuardAndReverseIPv6(t *testing.T) {
	// Malformed self-referencing compression pointer at offset 12 (0xC00C)
	malformed := []byte{0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1}
	if _, err := ParseResponse(malformed); err == nil {
		t.Fatalf("expected error on compression pointer loop")
	}
	rev6, err := ReverseIPName("2001:db8::1")
	if err != nil || !strings.HasPrefix(rev6, "1.0.0.0.") || !strings.HasSuffix(rev6, ".8.b.d.0.1.0.0.2.ip6.arpa") {
		t.Fatalf("unexpected IPv6 reverse name: %q err=%v", rev6, err)
	}
}

func TestFetchCTDomains(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `[
			{"common_name":"*.example.org","name_value":"*.example.org\napi.example.org\nwww.example.org"},
			{"common_name":"evil.other.com","name_value":"evil.other.com\nadmin.example.org"}
		]`)
	}))
	defer srv.Close()

	doms, err := FetchCTDomains(context.Background(), "example.org", srv.URL+"/?q=%s", 2*time.Second)
	if err != nil {
		t.Fatalf("FetchCTDomains: %v", err)
	}
	want := []string{"admin.example.org", "api.example.org", "example.org", "www.example.org"}
	if strings.Join(doms, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", doms, want)
	}
}
