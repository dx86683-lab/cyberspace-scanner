package tlsx

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSniffJA4SConnZeroRedial(t *testing.T) {
	// Spin up an in-memory TLS 1.3 server over net.Pipe and verify SniffJA4SConn captures
	// true FoxIO JA4S during the primary handshake with ZERO extra dials.
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "sniff.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srv := tls.Server(c2, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	go func() {
		_ = srv.Handshake()
		_ = srv.Close()
	}()

	sniff := NewSniffJA4SConn(c1)
	cli := tls.Client(sniff, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec
		ServerName:         "sniff.test",
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err := cli.Handshake(); err != nil {
		t.Fatalf("client handshake failed: %v", err)
	}
	cs := cli.ConnectionState()
	ja4s := sniff.JA4S(cs.NegotiatedProtocol)
	if !strings.HasPrefix(ja4s, "t13") || !strings.Contains(ja4s, "h2_") || strings.HasSuffix(ja4s, "_000000000000") {
		t.Fatalf("expected spec-compliant non-zero-hash TLS 1.3 h2 JA4S, got %q", ja4s)
	}
}

func TestQUICInitialEncryptDecryptAndAssembler(t *testing.T) {
	dcid := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	scid := []byte{0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18}
	dummyPub := bytes.Repeat([]byte{0x2a}, 32)
	ch := buildQUICClientHello("quic.example.com", scid, dummyPub)
	pkt, err := buildQUICInitialPacket(dcid, scid, nil, ch, 0)
	if err != nil {
		t.Fatalf("buildQUICInitialPacket: %v", err)
	}
	if len(pkt) < 1200 {
		t.Fatalf("RFC 9000 requires Initial >= 1200B, got %d", len(pkt))
	}

	// Decrypt using client Initial keys and verify exact ClientHello CRYPTO frame round-trip.
	cliKeys := deriveQUICInitialKeys(dcid, true)
	sliced, consumed, ok := sliceQUICLongPacket(pkt)
	if !ok || consumed != len(pkt) {
		t.Fatalf("sliceQUICLongPacket failed: ok=%v consumed=%d len=%d", ok, consumed, len(pkt))
	}
	plain, err := decryptQUICLongPacket(sliced, cliKeys)
	if err != nil {
		t.Fatalf("decryptQUICLongPacket: %v", err)
	}
	asm := newCryptoAssembler()
	extractQUICCryptoFrames(plain, asm)
	msgType, msgRaw, ok := asm.NextHandshakeMessage()
	if !ok || msgType != 0x01 || !bytes.Equal(msgRaw, ch) {
		t.Fatalf("decrypted QUIC CRYPTO handshake mismatch: ok=%v type=0x%02x len=%d want=%d", ok, msgType, len(msgRaw), len(ch))
	}

	// Verify out-of-order CRYPTO stream reassembly.
	asm2 := newCryptoAssembler()
	asm2.Add(4, ch[4:])
	if _, _, ready := asm2.NextHandshakeMessage(); ready {
		t.Fatal("should not emit handshake message before offset 0 arrives")
	}
	asm2.Add(0, ch[:4])
	if mt, raw, ready := asm2.NextHandshakeMessage(); !ready || mt != 0x01 || !bytes.Equal(raw, ch) {
		t.Fatalf("out-of-order reassembly failed: ready=%v mt=0x%02x", ready, mt)
	}
}

func TestExtractQUICCryptoFramesMalformedACKNoInfiniteLoop(t *testing.T) {
	// Crafted ACK frame: type=0x02, largest_ack=0, delay=0,
	// rangeCnt=0x3fffffffffffffff (8-byte varint), first_range=0, followed by truncated 8-byte varint 0xc0.
	// Previously caused an infinite loop when readQUICVarint returned 0 bytes consumed.
	malformed := []byte{
		0x02,       // ACK
		0x00,       // largest_ack
		0x00,       // ack_delay
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // rangeCnt = 2^62 - 1
		0x00,       // first_ack_range
		0xc0,       // truncated 8-byte varint -> readQUICVarint returns 0
	}
	asm := newCryptoAssembler()
	extractQUICCryptoFrames(malformed, asm)
	if _, _, ready := asm.NextHandshakeMessage(); ready {
		t.Fatal("expected no handshake message from malformed ACK")
	}

	// Also verify ACK_ECN (0x03) with truncated ECN count terminates immediately.
	malformedECN := []byte{0x03, 0x00, 0x00, 0x00, 0x00, 0xc0}
	extractQUICCryptoFrames(malformedECN, asm)
}
