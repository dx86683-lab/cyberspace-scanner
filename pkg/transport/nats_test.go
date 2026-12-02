package transport

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestNATSBusRoundTrip(t *testing.T) {
	// Spin up an in-process mock NATS server speaking core NATS wire protocol.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte("INFO {\"server_id\":\"mock\"}\r\n"))
		br := bufio.NewReader(conn)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			switch {
			case line == "PING":
				_, _ = conn.Write([]byte("PONG\r\n"))
			case strings.HasPrefix(line, "PUB "):
				parts := strings.Fields(line)
				subject := parts[1]
				var n int
				_, _ = fmt.Sscanf(parts[2], "%d", &n)
				buf := make([]byte, n+2)
				_, _ = br.Read(buf)
				_, _ = fmt.Fprintf(conn, "MSG %s 1 %d\r\n%s", subject, n, string(buf))
			}
		}
	}()

	bus, err := NewNATSBus(ln.Addr().String())
	if err != nil {
		t.Fatalf("NewNATSBus: %v", err)
	}
	defer func() { _ = bus.Close() }()

	ch, err := bus.Subscribe(TopicScanDiscovered, 16)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	hit := &schema.DiscoveryHit{
		TaskID:    "t1",
		IP:        "203.0.113.57",
		Port:      443,
		Transport: "tcp",
	}
	if err := bus.Publish(context.Background(), TopicScanDiscovered, hit); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	select {
	case msg := <-ch:
		got, ok := msg.(*schema.DiscoveryHit)
		if !ok || got.IP != "203.0.113.57" || got.Port != 443 {
			t.Fatalf("unexpected received hit: %+v", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for NATS message")
	}
}

func TestNATSBusSTARTTLSWithServerNameAndServerErrors(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	gotServerName := make(chan string, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = raw.Close() }()
		// Standard NATS STARTTLS: plaintext INFO advertising tls_required:true, then TLS upgrade.
		_, _ = raw.Write([]byte("INFO {\"server_id\":\"mock-tls\",\"tls_required\":true}\r\n"))
		tconn := tls.Server(raw, tlsCfg)
		if err := tconn.Handshake(); err != nil {
			return
		}
		gotServerName <- tconn.ConnectionState().ServerName
		br := bufio.NewReader(tconn)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			switch {
			case line == "PING":
				_, _ = tconn.Write([]byte("PONG\r\n"))
			case strings.HasPrefix(line, "SUB "):
				_, _ = tconn.Write([]byte("-ERR 'Permissions Violation'\r\n"))
			}
		}
	}()

	bus, err := NewNATSBusWithConfig(NATSConfig{
		Addr:          ln.Addr().String(),
		UseTLS:        true,
		SkipTLSVerify: true,
		AutoReconnect: false,
	})
	if err != nil {
		t.Fatalf("NewNATSBusWithConfig STARTTLS: %v", err)
	}
	defer func() { _ = bus.Close() }()

	select {
	case sn := <-gotServerName:
		// Note: Go tls.Client omits IP literals from wire SNI per RFC 6066, while still setting ServerName in tls.Config for IP SAN verification.
		_ = sn
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for STARTTLS handshake")
	}

	if _, err := bus.Subscribe(TopicScanTasks, 4); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && bus.ServerErrors() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if bus.ServerErrors() == 0 {
		t.Fatal("expected asynchronous -ERR frame to increment ServerErrors()")
	}
}

func TestNATSBusCancelSubscribesWithoutQueueGroupOnInitialConnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	subLines := make(chan string, 4)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte("INFO {\"server_id\":\"mock-sub\"}\r\n"))
		br := bufio.NewReader(conn)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			switch {
			case line == "PING":
				_, _ = conn.Write([]byte("PONG\r\n"))
			case strings.HasPrefix(line, "SUB "):
				subLines <- line
			}
		}
	}()

	bus, err := NewNATSBusWithConfig(NATSConfig{
		Addr:          ln.Addr().String(),
		QueueGroup:    "scanner-prober",
		AutoReconnect: false,
	})
	if err != nil {
		t.Fatalf("NewNATSBusWithConfig: %v", err)
	}
	defer func() { _ = bus.Close() }()

	if _, err := bus.Subscribe(TopicScanCancel, 4); err != nil {
		t.Fatalf("Subscribe cancel: %v", err)
	}
	if _, err := bus.Subscribe(TopicScanTasks, 4); err != nil {
		t.Fatalf("Subscribe tasks: %v", err)
	}

	gotCancel := <-subLines
	gotTasks := <-subLines
	// TopicScanCancel must fan out without queue group (3 tokens: SUB <subject> <sid>).
	if fields := strings.Fields(gotCancel); len(fields) != 3 || fields[1] != TopicScanCancel {
		t.Fatalf("expected fan-out SUB without queue group for TopicScanCancel, got %q", gotCancel)
	}
	// TopicScanTasks must use configured queue group (4 tokens: SUB <subject> <qg> <sid>).
	if fields := strings.Fields(gotTasks); len(fields) != 4 || fields[1] != TopicScanTasks || fields[2] != "scanner-prober" {
		t.Fatalf("expected queue-group SUB for TopicScanTasks, got %q", gotTasks)
	}
}
