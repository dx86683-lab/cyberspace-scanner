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
