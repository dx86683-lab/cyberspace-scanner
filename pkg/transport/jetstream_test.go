package transport

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

type mockJSServer struct {
	ln           net.Listener
	enableJS     bool
	mu           sync.Mutex
	streamExists bool
	consumers    map[string]bool
	seenMsgIDs   map[string]bool
	queue        []mockJSMsg
	acked        int
	naked        int
	inProgress   int
	seq          uint64
}

type mockJSMsg struct {
	seq     uint64
	subject string
	msgID   string
	payload []byte
}

func startMockJSServer(t *testing.T, enableJS bool) *mockJSServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock js: %v", err)
	}
	s := &mockJSServer{
		ln:         ln,
		enableJS:   enableJS,
		consumers:  make(map[string]bool),
		seenMsgIDs: make(map[string]bool),
	}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *mockJSServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *mockJSServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	info := fmt.Sprintf("INFO {\"server_id\":\"mock-js\",\"headers\":true,\"jetstream\":%t}\r\n", s.enableJS)
	_, _ = conn.Write([]byte(info))

	br := bufio.NewReader(conn)
	var writeMu sync.Mutex
	subs := make(map[string]int) // subject -> sid
	send := func(raw string) {
		writeMu.Lock()
		_, _ = conn.Write([]byte(raw))
		writeMu.Unlock()
	}

	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case line == "PING":
			send("PONG\r\n")
		case strings.HasPrefix(line, "CONNECT "), strings.HasPrefix(line, "UNSUB "):
			continue
		case strings.HasPrefix(line, "SUB "):
			parts := strings.Fields(line)
			if len(parts) >= 3 {
				sid, _ := strconv.Atoi(parts[len(parts)-1])
				subs[parts[1]] = sid
			}
		case strings.HasPrefix(line, "PUB "), strings.HasPrefix(line, "HPUB "):
			isHPUB := strings.HasPrefix(line, "HPUB ")
			parts := strings.Fields(line)
			subject := parts[1]
			reply := ""
			var hdrLen, totalLen int
			if isHPUB {
				if len(parts) == 5 {
					reply = parts[2]
					hdrLen, _ = strconv.Atoi(parts[3])
					totalLen, _ = strconv.Atoi(parts[4])
				} else {
					hdrLen, _ = strconv.Atoi(parts[2])
					totalLen, _ = strconv.Atoi(parts[3])
				}
			} else {
				if len(parts) == 4 {
					reply = parts[2]
					totalLen, _ = strconv.Atoi(parts[3])
				} else {
					totalLen, _ = strconv.Atoi(parts[2])
				}
			}
			buf := make([]byte, totalLen+2)
			if _, err := io.ReadFull(br, buf); err != nil {
				return
			}
			var hdrs map[string]string
			body := buf[:totalLen]
			if isHPUB && hdrLen <= totalLen {
				_, hdrs = parseNATSHeaders(buf[:hdrLen])
				body = buf[hdrLen:totalLen]
			}
			s.handlePublish(subject, reply, hdrs, body, subs, send)
		}
	}
}

func (s *mockJSServer) handlePublish(subject, reply string, hdrs map[string]string, body []byte, subs map[string]int, send func(string)) {
	replyJSON := func(obj any) {
		if reply == "" {
			return
		}
		sid := subs[reply]
		b, _ := json.Marshal(obj)
		send(fmt.Sprintf("MSG %s %d %d\r\n%s\r\n", reply, sid, len(b), string(b)))
	}

	switch {
	case strings.HasPrefix(subject, "$JS.API.STREAM.INFO."):
		s.mu.Lock()
		exists := s.streamExists
		s.mu.Unlock()
		if !exists {
			replyJSON(map[string]any{"error": map[string]any{"code": 404, "err_code": 10059, "description": "stream not found"}})
		} else {
			replyJSON(map[string]any{"config": map[string]any{"name": "CYBERSPACE", "storage": "file", "subjects": []string{"scan.>", "asset.>"}}})
		}
	case strings.HasPrefix(subject, "$JS.API.STREAM.CREATE."):
		s.mu.Lock()
		s.streamExists = true
		s.mu.Unlock()
		replyJSON(map[string]any{"config": map[string]any{"name": "CYBERSPACE"}})
	case strings.HasPrefix(subject, "$JS.API.CONSUMER.DURABLE.CREATE."):
		s.mu.Lock()
		s.consumers[subject] = true
		s.mu.Unlock()
		replyJSON(map[string]any{"name": subject})
	case strings.HasPrefix(subject, "$JS.API.CONSUMER.MSG.NEXT."):
		sid := subs[reply]
		s.mu.Lock()
		if len(s.queue) == 0 {
			s.mu.Unlock()
			hdr := "NATS/1.0 408 Request Timeout\r\n\r\n"
			send(fmt.Sprintf("HMSG %s %d %d %d\r\n%s\r\n", reply, sid, len(hdr), len(hdr), hdr))
			return
		}
		msg := s.queue[0]
		s.queue = s.queue[1:]
		s.mu.Unlock()
		ackSubj := fmt.Sprintf("$JS.ACK.CYBERSPACE.cons.1.%d.%d", msg.seq, msg.seq)
		if msg.msgID != "" {
			hdr := fmt.Sprintf("NATS/1.0\r\nNats-Msg-Id: %s\r\n\r\n", msg.msgID)
			total := len(hdr) + len(msg.payload)
			send(fmt.Sprintf("HMSG %s %d %s %d %d\r\n%s%s\r\n", msg.subject, sid, ackSubj, len(hdr), total, hdr, string(msg.payload)))
		} else {
			send(fmt.Sprintf("MSG %s %d %s %d\r\n%s\r\n", msg.subject, sid, ackSubj, len(msg.payload), string(msg.payload)))
		}
	case strings.HasPrefix(subject, "$JS.ACK."):
		cmd := string(body)
		s.mu.Lock()
		switch {
		case strings.HasPrefix(cmd, "+ACK"):
			s.acked++
		case strings.HasPrefix(cmd, "+WPI"):
			s.inProgress++
		case strings.HasPrefix(cmd, "-NAK"):
			s.naked++
			// Simulate JetStream redelivery on NAK by re-enqueuing last sequence payload.
			var ev schema.AssetEvent
			ev = schema.AssetEvent{
				EventID:   "evt-redelivered-1",
				EventType: "asset_discovered",
				AssetKey:  "203.0.113.9:443/tcp/",
				IP:        "203.0.113.9",
				Port:      443,
				Protocol:  "https",
			}
			b, _ := json.Marshal(&ev)
			s.seq++
			s.queue = append(s.queue, mockJSMsg{seq: s.seq, subject: TopicAssetEvents, msgID: ev.EventID, payload: b})
		}
		s.mu.Unlock()
	default:
		// JetStream durable publish with Nats-Msg-Id deduplication.
		msgID := ""
		if hdrs != nil {
			msgID = hdrs["nats-msg-id"]
		}
		s.mu.Lock()
		dup := false
		if msgID != "" {
			if s.seenMsgIDs[msgID] {
				dup = true
			} else {
				s.seenMsgIDs[msgID] = true
			}
		}
		if !dup {
			s.seq++
			s.queue = append(s.queue, mockJSMsg{
				seq:     s.seq,
				subject: subject,
				msgID:   msgID,
				payload: append([]byte(nil), body...),
			})
		}
		seq := s.seq
		s.mu.Unlock()
		replyJSON(map[string]any{"stream": "CYBERSPACE", "seq": seq, "duplicate": dup})
	}
}

func TestJetStreamBusDurablePublishDeduplicationPullAckNakInProgress(t *testing.T) {
	srv := startMockJSServer(t, true)

	bus, jsEnabled, err := NewNATSOrJetStreamBus(JetStreamConfig{
		NATS: NATSConfig{
			Addr:          srv.ln.Addr().String(),
			QueueGroup:    "scanner-enricher",
			AutoReconnect: false,
		},
		PullBatch:   1,
		PullExpires: 200 * time.Millisecond,
	}, true, true)
	if err != nil || !jsEnabled {
		t.Fatalf("NewNATSOrJetStreamBus expected JetStream enabled: js=%v err=%v", jsEnabled, err)
	}
	defer func() { _ = bus.Close() }()

	db, ok := bus.(DeliveryBus)
	if !ok {
		t.Fatal("expected JetStreamBus to implement DeliveryBus")
	}

	ev := &schema.AssetEvent{
		EventType:  "asset_discovered",
		AssetKey:   "203.0.113.9:443/tcp/",
		IP:         "203.0.113.9",
		Port:       443,
		Protocol:   "https",
		Detail:     "new https service",
		ObservedAt: time.Now().UTC(),
	}
	ev.EnsureEventID()

	// Publish same event twice: second publish must be deduplicated via Nats-Msg-Id header.
	if err := bus.Publish(context.Background(), TopicAssetEvents, ev); err != nil {
		t.Fatalf("Publish 1: %v", err)
	}
	if err := bus.Publish(context.Background(), TopicAssetEvents, ev); err != nil {
		t.Fatalf("Publish 2 (dup): %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dch, err := db.SubscribeDelivery(ctx, TopicAssetEvents, 4)
	if err != nil {
		t.Fatalf("SubscribeDelivery: %v", err)
	}

	// Attempt 1: call InProgress (+WPI) then Nak (-NAK) to trigger redelivery.
	var d1 *Delivery
	select {
	case d1 = <-dch:
	case <-ctx.Done():
		t.Fatal("timed out waiting for delivery 1")
	}
	got1, ok := d1.Payload.(*schema.AssetEvent)
	if !ok || got1.EventID != ev.EventID || d1.MessageID != ev.EventID {
		t.Fatalf("unexpected delivery 1: msgID=%q payload=%+v", d1.MessageID, d1.Payload)
	}
	if err := d1.InProgress(); err != nil {
		t.Fatalf("InProgress: %v", err)
	}
	if err := d1.Nak(10 * time.Millisecond); err != nil {
		t.Fatalf("Nak: %v", err)
	}

	// Attempt 2 (redelivered after NAK): call Ack (+ACK).
	var d2 *Delivery
	select {
	case d2 = <-dch:
	case <-ctx.Done():
		t.Fatal("timed out waiting for redelivery after NAK")
	}
	if err := d2.Ack(); err != nil {
		t.Fatalf("Ack: %v", err)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		a, n, wpi := srv.acked, srv.naked, srv.inProgress
		srv.mu.Unlock()
		if a == 1 && n == 1 && wpi == 1 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	t.Fatalf("expected acked=1 naked=1 inProgress=1, got acked=%d naked=%d inProgress=%d", srv.acked, srv.naked, srv.inProgress)
}

func TestNewNATSOrJetStreamFallbackAndFailClosed(t *testing.T) {
	srv := startMockJSServer(t, false) // broker does NOT advertise jetstream:true

	// 1. requireJS=false -> graceful fallback to Core NATS.
	bus, jsEnabled, err := NewNATSOrJetStreamBus(JetStreamConfig{
		NATS: NATSConfig{Addr: srv.ln.Addr().String(), AutoReconnect: false},
	}, true, false)
	if err != nil || jsEnabled {
		t.Fatalf("expected graceful fallback to Core NATS, got js=%v err=%v", jsEnabled, err)
	}
	_ = bus.Close()

	// 2. requireJS=true -> fail-closed error.
	if b2, _, err := NewNATSOrJetStreamBus(JetStreamConfig{
		NATS: NATSConfig{Addr: srv.ln.Addr().String(), AutoReconnect: false},
	}, true, true); err == nil {
		_ = b2.Close()
		t.Fatal("expected fail-closed error when requireJS=true and broker lacks JetStream")
	}
}

func TestAuditJetStreamExistingStreamRequiresCancelSubject(t *testing.T) {
	// BU-06: Upgrading from a legacy 4-subject stream lacking scan.cancel MUST fail validation.
	b := &JetStreamBus{cfg: JetStreamConfig{StreamName: "CYBERSPACE", Storage: "file"}}
	legacy := []byte(`{"config":{"storage":"file","subjects":["scan.tasks","scan.discovered","scan.probed","asset.events"]}}`)
	if ok, err := b.validateExistingStream(legacy); ok || err == nil {
		t.Fatalf("expected legacy 4-subject stream without scan.cancel to fail validation, got ok=%v err=%v", ok, err)
	}
	complete := []byte(`{"config":{"storage":"file","subjects":["scan.tasks","scan.discovered","scan.probed","asset.events","scan.cancel"]}}`)
	if ok, err := b.validateExistingStream(complete); !ok || err != nil {
		t.Fatalf("expected 5-subject stream with scan.cancel to pass validation, got ok=%v err=%v", ok, err)
	}
}
