package transport

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestNATSBusAutoReconnectAndSubReplay(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var connCount atomic.Int32
	var sawToken atomic.Bool
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := connCount.Add(1)
			go func(conn net.Conn, id int32) {
				defer conn.Close()
				_, _ = conn.Write([]byte("INFO {\"server_id\":\"test\"}\r\n"))
				br := bufio.NewReader(conn)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if strings.HasPrefix(line, "CONNECT ") && strings.Contains(line, `"auth_token":"secret-tok"`) {
						sawToken.Store(true)
					}
					if strings.HasPrefix(line, "PING") {
						_, _ = conn.Write([]byte("PONG\r\n"))
					}
					if strings.HasPrefix(line, "SUB ") {
						parts := strings.Fields(line)
						sid := parts[len(parts)-1]
						if id == 1 {
							// Force disconnect right after initial SUB to exercise reconnect + sub replay!
							return
						}
						payload := `{"task_id":"reconnected-task"}`
						_, _ = fmt.Fprintf(conn, "MSG %s %s %d\r\n%s\r\n", TopicScanTasks, sid, len(payload), payload)
					}
				}
			}(c, n)
		}
	}()

	bus, err := NewNATSBusWithConfig(NATSConfig{
		Addr:          ln.Addr().String(),
		Token:         "secret-tok",
		AutoReconnect: true,
	})
	if err != nil {
		t.Fatalf("NewNATSBusWithConfig: %v", err)
	}
	defer bus.Close()

	ch, err := bus.Subscribe(TopicScanTasks, 8)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	select {
	case msg, ok := <-ch:
		if !ok {
			t.Fatalf("subscription channel closed instead of reconnecting")
		}
		task, ok := msg.(*schema.ScanTask)
		if !ok || task.TaskID != "reconnected-task" {
			t.Fatalf("unexpected task after reconnect: %+v", msg)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for replayed NATS message after reconnect (conns=%d)", connCount.Load())
	}
	if !sawToken.Load() {
		t.Fatalf("expected auth_token to be sent in CONNECT")
	}
}
