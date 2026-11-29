package tlsx

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
