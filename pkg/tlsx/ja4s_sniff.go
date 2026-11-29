package tlsx

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
)

// tls13HelloRetryMagic is the RFC 8446 SHA-256("HelloRetryRequest") ServerHello random sentinel.
var tls13HelloRetryMagic = []byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

// SniffJA4SConn wraps a net.Conn to passively inspect the server's raw TLS ServerHello record
// during the primary TLS handshake and extract a FoxIO-compliant JA4S fingerprint with ZERO
// extra TCP dials. Once ServerHello is captured (or 4 KiB read), Read passes straight through.
type SniffJA4SConn struct {
	net.Conn
	mu     sync.Mutex
	buf    []byte
	parsed *ParsedServerHello
	done   bool
}

// NewSniffJA4SConn returns a transparent net.Conn wrapper that sniffs the first TLS ServerHello.
func NewSniffJA4SConn(c net.Conn) *SniffJA4SConn {
	return &SniffJA4SConn{Conn: c}
}

func (s *SniffJA4SConn) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	if n <= 0 {
		return n, err
	}
	s.mu.Lock()
	if !s.done {
		const maxSniff = 4096
		rem := maxSniff - len(s.buf)
		if rem > 0 {
			take := n
			if take > rem {
				take = rem
			}
			s.buf = append(s.buf, p[:take]...)
		}
		s.tryParseLocked()
		if len(s.buf) >= maxSniff {
			s.done = true
			s.buf = nil
		}
	}
	s.mu.Unlock()
	return n, err
}

func (s *SniffJA4SConn) tryParseLocked() {
	off := 0
	for off+5 <= len(s.buf) {
		recType := s.buf[off]
		if recType != 0x16 { // Not a TLS Handshake record; stop sniffing.
			if recType == 0x14 || recType == 0x15 || recType == 0x17 {
				recLen := int(binary.BigEndian.Uint16(s.buf[off+3 : off+5]))
				if off+5+recLen > len(s.buf) {
					return // wait for full record
				}
				off += 5 + recLen
				continue
			}
			s.done = true
			s.buf = nil
			return
		}
		recLen := int(binary.BigEndian.Uint16(s.buf[off+3 : off+5]))
		if recLen <= 0 || recLen > 16384 {
			s.done = true
			s.buf = nil
			return
		}
		if off+5+recLen > len(s.buf) {
			return // wait for remaining bytes of this TLS ServerHello record
		}
		rec := s.buf[off : off+5+recLen]
		// Skip TLS 1.3 HelloRetryRequest (ServerHello with magic random) so we capture the real ServerHello.
		if len(rec) >= 43 && rec[5] == 0x02 && bytes.Equal(rec[11:43], tls13HelloRetryMagic) {
			off += 5 + recLen
			continue
		}
		if sh, ok := ParseServerHello(rec); ok {
			s.parsed = sh
			s.done = true
			s.buf = nil
			return
		}
		off += 5 + recLen
	}
}

// JA4S returns the FoxIO spec-compliant JA4S string captured during the primary handshake.
// Pass negotiatedALPN from tls.ConnectionState.NegotiatedProtocol so TLS 1.3 encrypted ALPN is included.
func (s *SniffJA4SConn) JA4S(negotiatedALPN string) string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	sh := s.parsed
	s.mu.Unlock()
	if sh == nil {
		return ""
	}
	cp := *sh
	if cp.ALPN == "" && negotiatedALPN != "" {
		cp.ALPN = negotiatedALPN
	}
	return FormatJA4S(&cp)
}
