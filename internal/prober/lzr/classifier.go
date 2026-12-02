// Package lzr implements Stage A fast protocol pre-classification and per-(task, IP)
// SYN-Proxy/honeypot fake-port circuit breaking inspired by LZR (USENIX Security '21).
package lzr

import (
	"bytes"
	"context"
	"net"
	"sync"
	"time"
)

// Result summarizes Stage A LZR protocol pre-classification.
type Result struct {
	ProtocolHint  string
	InitialBanner []byte
	SuspectFake   bool
}

const maxTrackedIPs = 100000

// Classifier implements LZR-inspired fast protocol pre-classification and fake-port circuit breaking.
type Classifier struct {
	mu                sync.Mutex
	maxOpenPortsPerIP int
	ipOpenCounts      map[string]int
	ipSeenPorts       map[string]map[uint16]struct{}
	readTimeout       time.Duration
}

// NewClassifier creates a Stage A LZR classifier.
func NewClassifier(maxOpenPortsPerIP int, readTimeout time.Duration) *Classifier {
	if maxOpenPortsPerIP <= 0 {
		maxOpenPortsPerIP = 50
	}
	if readTimeout <= 0 {
		readTimeout = 450 * time.Millisecond
	}
	return &Classifier{
		maxOpenPortsPerIP: maxOpenPortsPerIP,
		ipOpenCounts:      make(map[string]int),
		ipSeenPorts:       make(map[string]map[uint16]struct{}),
		readTimeout:       readTimeout,
	}
}

// RecordOpenPort tracks per-IP open port counts and trips the circuit breaker on SYN-Proxy/honeypot storms.
func (c *Classifier) RecordOpenPort(ip string) (suspectFake bool) {
	return c.RecordOpenPortForTask("", ip)
}

// RecordOpenPortForTask tracks open port counts scoped per (taskID, ip) with bounded memory.
func (c *Classifier) RecordOpenPortForTask(taskID, ip string) (suspectFake bool) {
	key := ip
	if taskID != "" {
		key = taskID + "|" + ip
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.ipOpenCounts) >= maxTrackedIPs {
		// Evict half to keep daemon memory strictly bounded.
		evict := maxTrackedIPs / 2
		for k := range c.ipOpenCounts {
			delete(c.ipOpenCounts, k)
			delete(c.ipSeenPorts, k)
			evict--
			if evict <= 0 {
				break
			}
		}
	}
	c.ipOpenCounts[key]++
	return c.ipOpenCounts[key] > c.maxOpenPortsPerIP
}

// RecordOpenPortForTarget deduplicates (taskID, ip, port) so retransmitted SYN-ACKs or repeated
// hits on the same open port never falsely trip the per-IP fake-port circuit breaker.
func (c *Classifier) RecordOpenPortForTarget(taskID, ip string, port uint16) (suspectFake bool) {
	return c.RecordOpenPortForTargetWithLimit(taskID, ip, port, 0)
}

// RecordOpenPortForTargetWithLimit tracks open port counts per (taskID, ip), honoring an optional
// per-task MaxOpenPortsPerIP override propagated from control/discovery (CT-03/CT-07).
func (c *Classifier) RecordOpenPortForTargetWithLimit(taskID, ip string, port uint16, limit int) (suspectFake bool) {
	effectiveLimit := c.maxOpenPortsPerIP
	if limit > 0 {
		effectiveLimit = limit
	}
	key := ip
	if taskID != "" {
		key = taskID + "|" + ip
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ipOpenCounts[key] > effectiveLimit {
		return true
	}
	if len(c.ipOpenCounts) >= maxTrackedIPs {
		evict := maxTrackedIPs / 2
		for k := range c.ipOpenCounts {
			delete(c.ipOpenCounts, k)
			delete(c.ipSeenPorts, k)
			evict--
			if evict <= 0 {
				break
			}
		}
	}
	seen := c.ipSeenPorts[key]
	if seen == nil {
		seen = make(map[uint16]struct{}, 8)
		c.ipSeenPorts[key] = seen
	}
	if _, exists := seen[port]; exists {
		return false
	}
	c.ipOpenCounts[key]++
	if c.ipOpenCounts[key] > effectiveLimit {
		// Release per-port map once tripped so fake-port storms stay O(1) memory per IP.
		delete(c.ipSeenPorts, key)
		return true
	}
	seen[port] = struct{}{}
	return false
}

// ClassifyBanner inspects an initial server banner and returns a protocol hint.
func ClassifyBanner(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	switch {
	case bytes.HasPrefix(b, []byte("SSH-")):
		return "ssh"
	case bytes.HasPrefix(b, []byte("HTTP/1.")), bytes.HasPrefix(b, []byte("HTTP/2")):
		return "http"
	case isSMTPBanner(b):
		return "smtp"
	case isFTPBanner(b):
		return "ftp"
	case isPOP3Greeting(b):
		return "pop3"
	case bytes.HasPrefix(b, []byte("* OK")):
		return "imap"
	case isVNCGreeting(b):
		return "vnc"
	case bytes.HasPrefix(b, []byte("INFO {")) && bytes.Contains(b, []byte("server_id")):
		return "nats"
	case bytes.HasPrefix(b, []byte("@RSYNCD:")):
		return "rsync"
	case bytes.HasPrefix(b, []byte("+PONG")), bytes.HasPrefix(b, []byte("-NOAUTH")), isRedisErrorBanner(b):
		return "redis"
	case isMySQLGreeting(b):
		return "mysql"
	// Match both TLS Handshake (0x16) and TLS Alert (0x15) as generic "tls"; downstream prober
	// upgrades client-first TLS services to HTTPS when no server-first inner banner is sent.
	case len(b) >= 5 && (b[0] == 0x16 || b[0] == 0x15) && b[1] == 0x03 && b[2] <= 0x04:
		return "tls"
	}
	return ""
}

func is220Greeting(b []byte) bool {
	return bytes.HasPrefix(b, []byte("220 ")) || bytes.HasPrefix(b, []byte("220-"))
}

func isSMTPBanner(b []byte) bool {
	if !is220Greeting(b) {
		return false
	}
	low := bytes.ToLower(b)
	return bytes.Contains(low, []byte("esmtp")) ||
		bytes.Contains(low, []byte("smtp")) ||
		bytes.Contains(low, []byte("postfix")) ||
		bytes.Contains(low, []byte("exim")) ||
		bytes.Contains(low, []byte("sendmail"))
}

// isFTPBanner requires explicit FTP daemon/service markers rather than a bare "ftp" substring
// so SMTP greetings whose hostname happens to start with "ftp." (e.g. "220 ftp.example.test ready")
// are left ambiguous for Stage B live EHLO/NOOP verification instead of misrouted to FTP (LZ-02 / LZ-06).
func isFTPBanner(b []byte) bool {
	if !is220Greeting(b) {
		return false
	}
	low := bytes.ToLower(b)
	ftpMarkers := [][]byte{
		[]byte("vsftpd"),
		[]byte("proftpd"),
		[]byte("pure-ftpd"),
		[]byte("filezilla"),
		[]byte("wu-ftpd"),
		[]byte("ncftpd"),
		[]byte("bftpd"),
		[]byte("ftpd"),
		[]byte("ftp server"),
		[]byte("ftp service"),
		[]byte("ftp daemon"),
		[]byte("ftp ready"),
		[]byte("(ftp)"),
	}
	for _, m := range ftpMarkers {
		if bytes.Contains(low, m) {
			return true
		}
	}
	return false
}

func isPOP3Greeting(b []byte) bool {
	if !bytes.HasPrefix(b, []byte("+OK")) {
		return false
	}
	return len(b) == 3 || b[3] == ' ' || b[3] == '\r' || b[3] == '\n'
}

// isVNCGreeting enforces RFC 6143 "RFB ddd.ddd\n" format (e.g. "RFB 003.008\n") (LZ-06).
func isVNCGreeting(b []byte) bool {
	if len(b) < 11 || !bytes.HasPrefix(b, []byte("RFB ")) || b[7] != '.' {
		return false
	}
	for _, idx := range []int{4, 5, 6, 8, 9, 10} {
		if b[idx] < '0' || b[idx] > '9' {
			return false
		}
	}
	return true
}

func isRedisErrorBanner(b []byte) bool {
	if !bytes.HasPrefix(b, []byte("-ERR ")) {
		return false
	}
	// Redis emits lowercase "-ERR unknown command..." (unlike POP3 "-ERR Authorization failed" / "-ERR Unknown command"
	// and NATS "-ERR 'Unknown Protocol Operation'").
	if bytes.HasPrefix(b, []byte("-ERR unknown command")) {
		return true
	}
	low := bytes.ToLower(b)
	return bytes.Contains(low, []byte("with args beginning with")) ||
		bytes.Contains(low, []byte("wrong number of arguments")) ||
		bytes.Contains(low, []byte("client sent auth")) ||
		bytes.Contains(low, []byte("operation not permitted")) ||
		bytes.Contains(low, []byte("max number of clients")) ||
		bytes.Contains(low, []byte("loading the dataset"))
}

func isMySQLGreeting(b []byte) bool {
	if len(b) < 12 || b[3] != 0x00 || (b[4] != 0x0a && b[4] != 0x09) {
		return false
	}
	pktLen := int(b[0]) | int(b[1])<<8 | int(b[2])<<16
	if pktLen < 10 || pktLen > 4096 {
		return false
	}
	nul := bytes.IndexByte(b[5:], 0x00)
	if nul <= 0 || nul > 64 {
		return false
	}
	// MySQL/MariaDB server version strings begin with an ASCII digit (e.g. "5.7.42", "8.0.36", "10.11").
	return b[5] >= '0' && b[5] <= '9'
}

// PreClassify opens a short-lived check for non-standard ports to identify server-first banners
// or distinguish TLS vs HTTP in at most 1-2 round trips.
func (c *Classifier) PreClassify(ctx context.Context, addr string, port uint16) Result {
	// Only skip pre-probe on unambiguous well-known ports.
	// Ports 8000 and 9000 are intentionally NOT hardcoded because they frequently host HTTP/HTTPS apps.
	switch port {
	case 443, 8443, 6443, 10250:
		return Result{ProtocolHint: "https"}
	case 80, 2375, 2379, 3000, 5000, 5601, 5984, 5985, 7474, 8080, 8086, 8088, 8123, 8200, 8500, 8545, 8888, 8983, 9001, 9090, 9200, 9870, 49152:
		return Result{ProtocolHint: "http"}
	case 465, 636, 990, 993, 995, 8883:
		return Result{ProtocolHint: "tls"}
	case 22, 2222:
		return Result{ProtocolHint: "ssh"}
	case 6379:
		return Result{ProtocolHint: "redis"}
	case 3306:
		return Result{ProtocolHint: "mysql"}
	case 5432:
		return Result{ProtocolHint: "postgres"}
	case 27017:
		return Result{ProtocolHint: "mongodb"}
	case 1433:
		return Result{ProtocolHint: "mssql"}
	case 445:
		return Result{ProtocolHint: "smb"}
	case 3389:
		return Result{ProtocolHint: "rdp"}
	case 102:
		return Result{ProtocolHint: "s7"}
	case 5672:
		return Result{ProtocolHint: "amqp"}
	case 1080:
		return Result{ProtocolHint: "socks5"}
	case 5005:
		return Result{ProtocolHint: "jdwp"}
	case 8009:
		return Result{ProtocolHint: "ajp"}
	case 1883:
		return Result{ProtocolHint: "mqtt"}
	case 502:
		return Result{ProtocolHint: "modbus"}
	case 25, 587:
		return Result{ProtocolHint: "smtp"}
	case 21:
		return Result{ProtocolHint: "ftp"}
	case 110:
		return Result{ProtocolHint: "pop3"}
	case 143:
		return Result{ProtocolHint: "imap"}
	case 23:
		return Result{ProtocolHint: "telnet"}
	case 5900:
		return Result{ProtocolHint: "vnc"}
	case 4222:
		return Result{ProtocolHint: "nats"}
	case 873:
		return Result{ProtocolHint: "rsync"}
	case 389, 3268:
		return Result{ProtocolHint: "ldap"}
	case 88:
		return Result{ProtocolHint: "kerberos"}
	}

	dialer := &net.Dialer{Timeout: c.readTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Result{}
	}
	defer func() { _ = conn.Close() }()
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	// Step 1: Wait briefly for server-initiated banner (SSH/MySQL/SMTP/FTP).
	buf := make([]byte, 512)
	_ = conn.SetReadDeadline(time.Now().Add(c.readTimeout))
	n, _ := conn.Read(buf)
	if ctx.Err() != nil {
		return Result{}
	}
	if n > 0 {
		banner := append([]byte(nil), buf[:n]...)
		return Result{
			ProtocolHint:  ClassifyBanner(banner),
			InitialBanner: banner,
		}
	}

	// Step 2: Client-first probe (lightweight HTTP HEAD) to trigger HTTP or TLS Alert (0x15) responses.
	_ = conn.SetWriteDeadline(time.Now().Add(c.readTimeout))
	_, _ = conn.Write([]byte("HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(c.readTimeout))
	n, _ = conn.Read(buf)
	if ctx.Err() != nil {
		return Result{}
	}
	if n > 0 {
		resp := append([]byte(nil), buf[:n]...)
		hint := ClassifyBanner(resp)
		if hint == "" {
			low := bytes.ToLower(resp)
			if bytes.Contains(low, []byte("sent to https port")) || bytes.Contains(low, []byte("speaking plain http to an ssl")) {
				hint = "https"
			}
		}
		return Result{
			ProtocolHint:  hint,
			InitialBanner: resp,
		}
	}

	return Result{}
}
