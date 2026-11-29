package transport

import (
	"bufio"
	"context"
	"fmt"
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
