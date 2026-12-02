package tlsx

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ztls "github.com/zmap/zcrypto/tls"
	zx509 "github.com/zmap/zcrypto/x509"
)

func TestPureGo10ProbeJARMAndRawJA4SAndCertLint(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	addr := ts.Listener.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. 10-probe Salesforce JARM
	jarm := ComputeJARM(ctx, addr, "localhost", 800*time.Millisecond)
	if len(jarm) != 62 || jarm == strings.Repeat("0", 62) {
		t.Fatalf("expected valid non-zero 62-char JARM hash, got %q", jarm)
	}
	// Cached 2nd call should return identical value immediately
	if jarm2 := ComputeJARM(ctx, addr, "localhost", 800*time.Millisecond); jarm2 != jarm {
		t.Fatalf("JARM mismatch across calls: %q vs %q", jarm, jarm2)
	}

	// 2. Raw-ServerHello FoxIO JA4S
	ja4s := ComputeRawJA4S(ctx, addr, "localhost", 800*time.Millisecond)
	parts := strings.Split(ja4s, "_")
	if len(parts) != 3 || !strings.HasPrefix(parts[0], "t1") || len(parts[1]) != 4 || len(parts[2]) != 12 {
		t.Fatalf("expected FoxIO spec JA4S t<ver><cnt><alpn>_<cipher>_<12hex>, got %q", ja4s)
	}

	// 3. ExtractTLSInfo includes IP SANs and runs deep X.509 certlint
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	cs := conn.ConnectionState()
	_ = conn.Close()

	info := ExtractTLSInfo(cs, "")
	if info == nil || len(info.SANs) == 0 {
		t.Fatalf("expected IP/DNS SANs extracted from httptest cert, got %+v", info)
	}
	if !info.SelfSigned {
		t.Fatalf("expected httptest cert to verify as cryptographically SelfSigned=true")
	}
	t.Logf("Verified pure-Go JARM=%s | JA4S=%s | SANs=%v | LintWarnings=%v", jarm, ja4s, info.SANs, info.LintWarnings)
}

func TestJARMFuzzyHashSeparatorNoZeroCacheAndZCryptoFallback(t *testing.T) {
	// 1. Verify jarmFuzzyHash matches official Salesforce jarm.py reference vector (PR-11).
	raw := []string{
		"1301|0304|h2|002b-0033",
		"|||",
		"|||",
		"|||",
		"|||",
		"|||",
		"|||",
		"|||",
		"|||",
		"|||",
	}
	got := jarmFuzzyHash(raw)
	sum := sha256.Sum256([]byte("h2002b-0033"))
	wantSuffix := hex.EncodeToString(sum[:16])
	if wantSuffix != "b4e841a10609d3a14bc49632ecea131d" {
		t.Fatalf("unexpected reference constant %s", wantSuffix)
	}
	if !strings.HasSuffix(got, wantSuffix) {
		t.Fatalf("jarmFuzzyHash suffix mismatch: got=%s wantSuffix=%s", got, wantSuffix)
	}
	if !strings.HasPrefix(got, "41e") {
		t.Fatalf("expected 1301|0304 to map to prefix 41e (official Salesforce cipher_bytes index 65), got %s", got)
	}
	// Verify 002f|0303 maps to 06d (index 6 in sorted cipher_bytes table, NOT 35d).
	all002f := make([]string, 10)
	for i := range all002f {
		all002f[i] = "002f|0303||"
	}
	if full := jarmFuzzyHash(all002f); !strings.HasPrefix(full, strings.Repeat("06d", 10)) {
		t.Fatalf("expected 002f|0303x10 prefix 06dx10, got %s", full)
	}

	// 2. Verify failed all-zero JARM is NOT cached.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	deadAddr := "127.0.0.1:1"
	z := ComputeJARM(ctx, deadAddr, "dead.invalid", 50*time.Millisecond)
	if z != strings.Repeat("0", 62) {
		t.Fatalf("expected all-zero JARM for closed port, got %q", z)
	}
	jarmCacheMu.Lock()
	_, cached := jarmCache[deadAddr+"|dead.invalid"]
	jarmCacheMu.Unlock()
	if cached {
		t.Fatal("failed all-zero JARM hash must NOT be cached")
	}

	// 3. Verify zcrypto fallback helpers & ExtractZCryptoTLSInfo.
	if !IsTLSHandshakeError(context.DeadlineExceeded) == false {
		t.Fatal("DeadlineExceeded should not be treated as TLS handshake error")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(77),
		Subject:               pkix.Name{CommonName: "legacy.test"},
		DNSNames:              []string{"legacy.test"},
		NotBefore:             time.Now().UTC().Add(-time.Hour),
		NotAfter:              time.Now().UTC().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	zcert, err := zx509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("zx509.ParseCertificate: %v", err)
	}
	zinfo := ExtractZCryptoTLSInfo(ztls.ConnectionState{
		Version:          ztls.VersionTLS12,
		CipherSuite:      ztls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		PeerCertificates: []*zx509.Certificate{zcert},
	}, "legacy.test")
	if zinfo.KeyAlgorithm != "ECDSA" || zinfo.KeyBits != 256 || !zinfo.SelfSigned {
		t.Fatalf("ExtractZCryptoTLSInfo mismatch: %+v", zinfo)
	}
}
