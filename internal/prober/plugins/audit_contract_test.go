package plugins

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestReviewSMTPNegativeBanner(t *testing.T) {
	reg := NewDefaultRegistry()
	for _, proto := range []string{"smtp", "vnc", "nats", "rsync"} {
		p, ok := reg.Get(proto)
		if !ok {
			t.Fatalf("missing probe %q", proto)
		}
		// Each Grab dials once, so start a fresh listener per protocol.
		ln2, lerr := net.Listen("tcp4", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		go func(l net.Listener) {
			defer func() { _ = l.Close() }()
			c, e := l.Accept()
			if e == nil {
				defer func() { _ = c.Close() }()
				_, _ = c.Write([]byte("weather station ready\r\n"))
			}
		}(ln2)
		r, e := p.Grab(context.Background(), Target{IP: "127.0.0.1", Port: uint16(ln2.Addr().(*net.TCPAddr).Port), Timeout: 200 * time.Millisecond})
		if e == nil && r != nil && r.Protocol == proto {
			t.Errorf("generic banner %q classified as %s", r.Banner, r.Protocol)
		}
	}
}

func TestAuditSMTPHostnameContainingFTPAccepted(t *testing.T) {
	// LZ-02: A real SMTP service whose greeting hostname contains "ftp" MUST be classified as smtp via EHLO -> 250.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, e := ln.Accept()
		if e != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = fmt.Fprint(conn, "220 ftp.example.test ready\r\n")
		rd := bufio.NewReader(conn)
		for {
			line, rerr := rd.ReadString('\n')
			if rerr != nil {
				return
			}
			if strings.HasPrefix(line, "EHLO ") || strings.HasPrefix(line, "HELO ") {
				_, _ = fmt.Fprint(conn, "250 ftp.example.test\r\n")
			} else {
				_, _ = fmt.Fprint(conn, "502 unsupported\r\n")
			}
		}
	}()
	p, _ := NewDefaultRegistry().Get("smtp")
	r, err := p.Grab(context.Background(), Target{IP: "127.0.0.1", Port: uint16(ln.Addr().(*net.TCPAddr).Port), Timeout: time.Second})
	<-done
	if err != nil || r == nil || r.Protocol != "smtp" {
		t.Fatalf("expected SMTP service with ftp hostname to pass EHLO verification, got r=%+v err=%v", r, err)
	}
}

func TestFTPProbeRejectsSMTPWithFTPHostnameAnd502Replies(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, e := ln.Accept()
		if e != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = fmt.Fprint(conn, "220 ftp.example.test ESMTP Postfix\r\n")
		rd := bufio.NewReader(conn)
		for {
			if _, rerr := rd.ReadString('\n'); rerr != nil {
				return
			}
			_, _ = fmt.Fprint(conn, "502 5.5.2 Error: command not recognized\r\n")
		}
	}()
	ftpProbe, _ := NewDefaultRegistry().Get("ftp")
	if r, err := ftpProbe.Grab(context.Background(), Target{IP: "127.0.0.1", Port: uint16(ln.Addr().(*net.TCPAddr).Port), Timeout: time.Second}); err == nil && r != nil {
		t.Fatalf("FTP probe misclassified SMTP server returning 502 on SYST as %+v", r)
	}
}
