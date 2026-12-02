package plugins

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func selfSignedTLSConfig(t *testing.T, cn string) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
}

func TestHTTPProbeBlocksCrossSchemeRedirectAndPopulatesBanner(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		w.Header().Set("Location", "https://example.com:443/login")
		w.WriteHeader(http.StatusMovedPermanently)
		_, _ = w.Write([]byte("<html><title>Moved</title><body>redirecting</body></html>"))
	}))
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	var port uint16
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	probe := &HTTPProbe{useTLS: false}
	rec, err := probe.Grab(context.Background(), Target{
		IP:      host,
		Port:    port,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("HTTPProbe.Grab failed on cross-scheme 301: %v", err)
	}
	if rec.HTTP == nil || rec.HTTP.StatusCode != 301 {
		t.Fatalf("expected HTTP 301, got %+v", rec.HTTP)
	}
	if len(rec.HTTP.RedirectChain) == 0 || !strings.HasPrefix(rec.HTTP.RedirectChain[0], "https://") {
		t.Fatalf("expected redirect chain to capture https target, got %v", rec.HTTP.RedirectChain)
	}
	if !strings.Contains(rec.Banner, "Server: nginx/1.24.0") {
		t.Fatalf("expected rec.Banner to include HTTP headers, got %q", rec.Banner)
	}
}

func TestSTARTTLSProbeSMTP(t *testing.T) {
	tlsCfg := selfSignedTLSConfig(t, "mail.test.local")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("220 mail.test.local ESMTP Postfix\r\n"))
		r := bufio.NewReader(conn)
		line, _ := r.ReadString('\n')
		if strings.HasPrefix(strings.ToUpper(line), "EHLO") {
			_, _ = conn.Write([]byte("250-mail.test.local\r\n250 STARTTLS\r\n"))
		}
		line, _ = r.ReadString('\n')
		if strings.HasPrefix(strings.ToUpper(line), "STARTTLS") {
			_, _ = conn.Write([]byte("220 2.0.0 Ready to start TLS\r\n"))
			tlsConn := tls.Server(conn, tlsCfg)
			_ = tlsConn.Handshake()
			_ = tlsConn.Close()
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port uint16
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	probe, ok := NewDefaultRegistry().Get("smtp")
	if !ok {
		t.Fatalf("smtp probe missing from default registry")
	}
	rec, err := probe.Grab(context.Background(), Target{IP: host, Port: port, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("STARTTLSProbe failed: %v", err)
	}
	if !strings.Contains(rec.Banner, "Postfix") {
		t.Fatalf("expected SMTP banner, got %q", rec.Banner)
	}
	if rec.TLS == nil || !strings.Contains(rec.TLS.Subject, "mail.test.local") {
		t.Fatalf("expected STARTTLS certificate for mail.test.local, got %+v", rec.TLS)
	}
}

func TestMongoDBProbeOPMsg(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		if err != nil || n < 16 {
			return
		}
		opCode := binary.LittleEndian.Uint32(buf[12:16])
		if opCode != 2013 { // OP_MSG
			return
		}
		// Craft minimal OP_MSG reply containing "ismaster" and "maxWireVersion"
		payload := []byte("ismaster\x00maxWireVersion\x007.0.5\x00")
		total := 16 + 5 + len(payload)
		resp := make([]byte, total)
		binary.LittleEndian.PutUint32(resp[0:4], uint32(total))
		binary.LittleEndian.PutUint32(resp[4:8], 2)
		binary.LittleEndian.PutUint32(resp[8:12], 1)
		binary.LittleEndian.PutUint32(resp[12:16], 2013)
		copy(resp[21:], payload)
		_, _ = conn.Write(resp)
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port uint16
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	probe := &MongoDBProbe{}
	rec, err := probe.Grab(context.Background(), Target{IP: host, Port: port, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("MongoDBProbe failed: %v", err)
	}
	if rec.Protocol != "mongodb" || !strings.Contains(rec.Banner, "ismaster") {
		t.Fatalf("unexpected MongoDB record: protocol=%q banner=%q", rec.Protocol, rec.Banner)
	}
}

func TestHTTPProbeRedactsSensitiveHeadersPreservingCookieNames(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "JSESSIONID=top-secret-session-value-999; Path=/; HttpOnly")
		w.Header().Set("Authorization", "Bearer leaked-token-123")
		w.Header().Set("WWW-Authenticate", `Basic realm="AcmeRouter"`)
		_, _ = w.Write([]byte("<html><title>Portal</title></html>"))
	}))
	defer ts.Close()

	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(ts.URL, "http://"))
	var port uint16
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	probe := &HTTPProbe{useTLS: false}
	rec, err := probe.Grab(context.Background(), Target{IP: host, Port: port, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("HTTPProbe.Grab: %v", err)
	}
	sc := rec.HTTP.Headers["set-cookie"]
	if strings.Contains(sc, "top-secret-session-value-999") || strings.Contains(rec.Banner, "top-secret-session-value-999") {
		t.Fatalf("Set-Cookie secret value leaked! headers=%q banner=%q", sc, rec.Banner)
	}
	if !strings.Contains(sc, "JSESSIONID=[REDACTED]") {
		t.Fatalf("expected cookie name preserved with redacted value, got %q", sc)
	}
	if len(rec.HTTP.Cookies) != 1 || rec.HTTP.Cookies[0] != "JSESSIONID" {
		t.Fatalf("expected Cookies=[JSESSIONID], got %v", rec.HTTP.Cookies)
	}
	if rec.HTTP.Headers["authorization"] != "[REDACTED]" {
		t.Fatalf("expected Authorization redacted, got %q", rec.HTTP.Headers["authorization"])
	}
	if rec.HTTP.Headers["www-authenticate"] != `Basic realm="AcmeRouter"` {
		t.Fatalf("expected WWW-Authenticate realm preserved for fingerprinting, got %q", rec.HTTP.Headers["www-authenticate"])
	}
}

func TestAuditFTPProbeRejectsSMTPGreetingAndClosedConn(t *testing.T) {
	// LZ-02: FTP probe MUST reject a mail server greeting ("220 mail ESMTP" or silent close after "220 ").
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_, _ = c.Write([]byte("220 mail.example.test ESMTP Postfix\r\n"))
			_ = c.Close()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	ftpProbe, ok := NewDefaultRegistry().Get("ftp")
	if !ok {
		t.Fatal("missing ftp probe")
	}
	if rec, err := ftpProbe.Grab(context.Background(), Target{IP: "127.0.0.1", Port: uint16(addr.Port), Timeout: time.Second}); err == nil && rec != nil {
		t.Fatalf("FTP probe misclassified SMTP greeting + close as %+v", rec)
	}
}
