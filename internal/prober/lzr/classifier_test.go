package lzr

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestClassifyBannerProtocols(t *testing.T) {
	cases := []struct {
		name   string
		banner []byte
		want   string
	}{
		{"empty", nil, ""},
		{"ssh", []byte("SSH-2.0-OpenSSH_9.6p1\r\n"), "ssh"},
		{"http1", []byte("HTTP/1.1 200 OK\r\nServer: nginx\r\n"), "http"},
		{"http2", []byte("HTTP/2 400 Bad Request\r\n"), "http"},
		{"smtp", []byte("220 mail.example.test ESMTP Postfix\r\n"), "smtp"},
		{"smtp_hostname_with_ftp_ambiguous", []byte("220 ftp.example.test ready\r\n"), ""},
		{"ftp", []byte("220 (vsFTPd 3.0.5)\r\n"), "ftp"},
		{"ftp_multiline_filezilla", []byte("220-FileZilla Server 1.8.0\r\n"), "ftp"},
		{"ftp_service", []byte("220 Microsoft FTP Service\r\n"), "ftp"},
		{"pop3", []byte("+OK Dovecot ready.\r\n"), "pop3"},
		{"imap", []byte("* OK [CAPABILITY IMAP4rev1] ready\r\n"), "imap"},
		{"vnc", []byte("RFB 003.008\n"), "vnc"},
		{"nats", []byte(`INFO {"server_id":"NA123","version":"2.10.0"}`), "nats"},
		{"rsync", []byte("@RSYNCD: 31.0\n"), "rsync"},
		{"redis_pong", []byte("+PONG\r\n"), "redis"},
		{"redis_noauth", []byte("-NOAUTH Authentication required.\r\n"), "redis"},
		{"redis_err", []byte("-ERR unknown command 'HEAD', with args beginning with: \r\n"), "redis"},
		{"pop3_err_not_redis", []byte("-ERR Authorization failed\r\n"), ""},
		{"nats_err_not_redis", []byte("-ERR 'Unknown Protocol Operation'\r\n"), ""},
		{"mysql", []byte{0x4a, 0x00, 0x00, 0x00, 0x0a, '8', '.', '0', '.', '3', '6', 0x00}, "mysql"},
		{"mysql_bogus_len_not_mysql", []byte{0x00, 0x00, 0x00, 0x00, 0x0a, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, ""},
		{"tls_handshake", []byte{0x16, 0x03, 0x03, 0x00, 0x2a}, "tls"},
		{"tls_alert", []byte{0x15, 0x03, 0x01, 0x00, 0x02}, "tls"},
		{"unknown", []byte("HELLO-CUSTOM-PROTO\n"), ""},
	}
	for _, tc := range cases {
		if got := ClassifyBanner(tc.banner); got != tc.want {
			t.Errorf("ClassifyBanner(%s) = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestRecordOpenPortCircuitBreakerAndTaskScoping(t *testing.T) {
	c := NewClassifier(3, 100*time.Millisecond)
	for i := 1; i <= 3; i++ {
		if c.RecordOpenPortForTask("task-1", "203.0.113.5") {
			t.Fatalf("unexpected trip at port #%d (threshold=3)", i)
		}
	}
	// 4th port in task-1 MUST trip breaker.
	if !c.RecordOpenPortForTask("task-1", "203.0.113.5") {
		t.Fatal("expected fake-port breaker to trip on 4th port for task-1")
	}
	// Different task ID for same IP MUST start fresh.
	if c.RecordOpenPortForTask("task-2", "203.0.113.5") {
		t.Fatal("expected task-2 counter to be isolated from task-1")
	}
	// Default unscoped helper uses empty taskID.
	if c.RecordOpenPort("203.0.113.6") {
		t.Fatal("unexpected trip on first unscoped port")
	}
	// Duplicate hits on the same (task, ip, port) must NOT falsely trip the breaker.
	for i := 0; i < 10; i++ {
		if c.RecordOpenPortForTarget("task-3", "203.0.113.7", 443) {
			t.Fatalf("duplicate hit #%d on same port 443 falsely tripped breaker", i)
		}
	}
	if c.RecordOpenPortForTarget("task-3", "203.0.113.7", 80) || c.RecordOpenPortForTarget("task-3", "203.0.113.7", 22) {
		t.Fatal("expected up to 3 distinct ports not to trip threshold=3")
	}
	if !c.RecordOpenPortForTarget("task-3", "203.0.113.7", 8080) {
		t.Fatal("expected 4th distinct port to trip threshold=3")
	}
	// CT-03/CT-07: Task-level MaxOpenPortsPerIP override must allow >3 distinct ports when limit=6.
	for p := uint16(1001); p <= 1006; p++ {
		if c.RecordOpenPortForTargetWithLimit("task-high", "203.0.113.8", p, 6) {
			t.Fatalf("task-level limit=6 unexpectedly tripped on port %d", p)
		}
	}
	if !c.RecordOpenPortForTargetWithLimit("task-high", "203.0.113.8", 1007, 6) {
		t.Fatal("expected 7th distinct port to trip task-level limit=6")
	}
}

func TestPreClassifyWellKnownAndLiveLoopback(t *testing.T) {
	c := NewClassifier(50, 300*time.Millisecond)

	// Fast-path well-known ports should not dial.
	wellKnown := map[uint16]string{
		443: "https", 8080: "http", 22: "ssh", 6379: "redis", 3306: "mysql",
		5432: "postgres", 502: "modbus", 102: "s7", 445: "smb", 3389: "rdp",
		465: "tls", 88: "kerberos",
	}
	for p, want := range wellKnown {
		if res := c.PreClassify(context.Background(), "127.0.0.1:1", p); res.ProtocolHint != want {
			t.Errorf("PreClassify(port=%d) = %q, want %q", p, res.ProtocolHint, want)
		}
	}

	// 1. Live server-first non-standard port (SSH banner on ephemeral port).
	lnSSH, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh mock: %v", err)
	}
	defer func() { _ = lnSSH.Close() }()
	go func() {
		conn, err := lnSSH.Accept()
		if err == nil {
			_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.3p1\r\n"))
			_ = conn.Close()
		}
	}()
	resSSH := c.PreClassify(context.Background(), lnSSH.Addr().String(), 54321)
	if resSSH.ProtocolHint != "ssh" || len(resSSH.InitialBanner) == 0 {
		t.Fatalf("expected server-first SSH classification, got %+v", resSSH)
	}

	// 2. Live client-first non-standard port (waits for HEAD request, replies HTTP/1.1).
	lnHTTP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen http mock: %v", err)
	}
	defer func() { _ = lnHTTP.Close() }()
	go func() {
		conn, err := lnHTTP.Accept()
		if err == nil {
			buf := make([]byte, 256)
			_, _ = conn.Read(buf)
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nServer: Caddy\r\n\r\n"))
			_ = conn.Close()
		}
	}()
	resHTTP := c.PreClassify(context.Background(), lnHTTP.Addr().String(), 54322)
	if resHTTP.ProtocolHint != "http" {
		t.Fatalf("expected client-first HTTP classification, got %+v", resHTTP)
	}
}
