package transport

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/metrics"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

const (
	maxNATSPayloadBytes = 16 * 1024 * 1024 // 16 MiB wire safety cap
	maxNATSControlLine  = 64 * 1024        // 64 KiB control-line cap (prevents unbounded ReadString OOM)
)

// NATSConfig holds production connection, auth, TLS, and auto-reconnect settings for NATSBus.
type NATSConfig struct {
	Addr          string
	QueueGroup    string
	Token         string
	Username      string
	Password      string
	UseTLS        bool
	SkipTLSVerify bool
	AutoReconnect bool
}

type natsRawMsg struct {
	Subject    string
	Reply      string
	StatusCode int
	Headers    map[string]string
	Payload    []byte
}

type natsSubEntry struct {
	topic        string
	queueGroup   string
	ch           chan any
	rawCh        chan *natsRawMsg
	closeOnce    sync.Once
}

func (e *natsSubEntry) closeCh() {
	e.closeOnce.Do(func() {
		if e.ch != nil {
			close(e.ch)
		}
		if e.rawCh != nil {
			close(e.rawCh)
		}
	})
}

// NATSBus implements the distributed transport.Bus interface over the NATS text wire protocol
// with Queue Group load-balancing, SID-based routing, HPUB/HMSG header support, verified Auth/STARTTLS,
// race-free automatic reconnect + subscription replay, backpressure delivery, and clean shutdown.
// Lock order is strictly: b.mu -> b.subMu (never inverted).
type NATSBus struct {
	cfg             NATSConfig
	conn            net.Conn
	bw              *bufio.Writer
	mu              sync.Mutex
	serverJetStream bool

	subMu     sync.RWMutex
	subs      map[int]*natsSubEntry
	nextID    int
	closed    bool
	stopCh    chan struct{}
	done      chan struct{}
	inboxSeq  atomic.Uint64
	inboxPref string

	droppedMsgs  atomic.Uint64
	serverErrors atomic.Uint64
}

// JetStreamSupported reports whether the connected NATS server advertised "jetstream":true in INFO.
func (b *NATSBus) JetStreamSupported() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.serverJetStream
}

// DroppedMessages returns the number of inbound messages dropped due to slow subscriber backpressure.
func (b *NATSBus) DroppedMessages() uint64 { return b.droppedMsgs.Load() }

// ServerErrors returns the number of asynchronous -ERR protocol frames received from NATS.
func (b *NATSBus) ServerErrors() uint64 { return b.serverErrors.Load() }

func readLineBounded(br *bufio.Reader, maxLen int) (string, error) {
	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		buf = append(buf, frag...)
		if len(buf) > maxLen {
			return "", fmt.Errorf("nats control line exceeded %d bytes", maxLen)
		}
		if err == nil {
			return string(buf), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", err
		}
	}
}

// NewNATSBus connects to a NATS server (e.g. "127.0.0.1:14222") with an optional queueGroup
// and automatic reconnect enabled by default.
func NewNATSBus(addr string, queueGroup ...string) (*NATSBus, error) {
	qg := ""
	if len(queueGroup) > 0 {
		qg = strings.TrimSpace(queueGroup[0])
	}
	return NewNATSBusWithConfig(NATSConfig{
		Addr:          addr,
		QueueGroup:    qg,
		AutoReconnect: true,
	})
}

// NewNATSBusWithConfig connects to NATS with explicit Auth, TLS, and AutoReconnect configuration.
func NewNATSBusWithConfig(cfg NATSConfig) (*NATSBus, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, br, bw, hasJS, err := dialNATS(ctx, cfg)
	if err != nil {
		return nil, err
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	b := &NATSBus{
		cfg:             cfg,
		conn:            conn,
		bw:              bw,
		serverJetStream: hasJS,
		subs:            make(map[int]*natsSubEntry),
		stopCh:          make(chan struct{}),
		done:            make(chan struct{}),
		inboxPref:       "_INBOX.cs." + hex.EncodeToString(rnd[:]) + ".",
	}
	go b.readLoop(br)
	return b, nil
}

func (b *NATSBus) newInbox() string {
	return b.inboxPref + strconv.FormatUint(b.inboxSeq.Add(1), 10)
}

func dialNATS(ctx context.Context, cfg NATSConfig) (net.Conn, *bufio.Reader, *bufio.Writer, bool, error) {
	addr := strings.TrimSpace(cfg.Addr)
	useTLS := cfg.UseTLS
	if strings.HasPrefix(addr, "tls://") {
		useTLS = true
		addr = strings.TrimPrefix(addr, "tls://")
	} else if strings.HasPrefix(addr, "nats://") {
		addr = strings.TrimPrefix(addr, "nats://")
	}

	host, _, splitErr := net.SplitHostPort(addr)
	if splitErr != nil || host == "" {
		host = addr
	}
	tlsCfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: cfg.SkipTLSVerify, //nolint:gosec
		MinVersion:         tls.VersionTLS12,
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, nil, false, fmt.Errorf("nats dial %s: %w", addr, err)
	}

	conn := rawConn
	br := bufio.NewReaderSize(conn, 64*1024)
	bw := bufio.NewWriterSize(conn, 64*1024)

	infoDeadline := 5 * time.Second
	if useTLS {
		// Leave room inside caller's dial context for TLS-first fallback if plaintext INFO stalls.
		infoDeadline = 2 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(infoDeadline))
	infoLine, err := readLineBounded(br, maxNATSControlLine)
	if err != nil || !strings.HasPrefix(infoLine, "INFO ") {
		_ = conn.Close()
		// Fallback for TLS-first proxies/servers that perform TLS handshake before sending INFO.
		if useTLS {
			tlsRaw, derr := dialer.DialContext(ctx, "tcp", addr)
			if derr != nil {
				return nil, nil, nil, false, fmt.Errorf("nats dial %s: %w", addr, derr)
			}
			tconn := tls.Client(tlsRaw, tlsCfg)
			if herr := tconn.HandshakeContext(ctx); herr != nil {
				_ = tlsRaw.Close()
				return nil, nil, nil, false, fmt.Errorf("nats tls handshake %s: %w", addr, herr)
			}
			conn = tconn
			br = bufio.NewReaderSize(conn, 64*1024)
			bw = bufio.NewWriterSize(conn, 64*1024)
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			infoLine, err = readLineBounded(br, maxNATSControlLine)
			if err != nil || !strings.HasPrefix(infoLine, "INFO ") {
				_ = conn.Close()
				return nil, nil, nil, false, fmt.Errorf("nats expected INFO after TLS, got %q (%v)", infoLine, err)
			}
			useTLS = false // already upgraded to TLS
		} else {
			return nil, nil, nil, false, fmt.Errorf("nats expected INFO, got %q (%v)", infoLine, err)
		}
	}

	var serverInfo struct {
		TLSRequired bool `json:"tls_required"`
		JetStream   bool `json:"jetstream"`
	}
	_ = json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(infoLine, "INFO "))), &serverInfo)

	// Standard NATS protocol performs STARTTLS immediately after receiving plaintext INFO.
	if useTLS || serverInfo.TLSRequired {
		tconn := tls.Client(conn, tlsCfg)
		if herr := tconn.HandshakeContext(ctx); herr != nil {
			_ = conn.Close()
			return nil, nil, nil, false, fmt.Errorf("nats starttls handshake %s: %w", addr, herr)
		}
		conn = tconn
		br = bufio.NewReaderSize(conn, 64*1024)
		bw = bufio.NewWriterSize(conn, 64*1024)
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	}

	connectOpts := map[string]any{
		"verbose":    false,
		"pedantic":   false,
		"headers":    true,
		"no_responders": true,
		"lang":       "go",
		"version":    "1.5.1",
	}
	if cfg.Username != "" {
		connectOpts["user"] = cfg.Username
		connectOpts["pass"] = cfg.Password
	} else if cfg.Token != "" {
		// BU-05: Support role-scoped "user:password" credentials in --nats-token / NATS_TOKEN alongside bare tokens.
		if u, p, ok := strings.Cut(cfg.Token, ":"); ok && u != "" && p != "" {
			connectOpts["user"] = u
			connectOpts["pass"] = p
		} else {
			connectOpts["auth_token"] = cfg.Token
		}
	}
	optJSON, _ := json.Marshal(connectOpts)
	if _, err := fmt.Fprintf(bw, "CONNECT %s\r\nPING\r\n", string(optJSON)); err != nil {
		_ = conn.Close()
		return nil, nil, nil, false, err
	}
	if err := bw.Flush(); err != nil {
		_ = conn.Close()
		return nil, nil, nil, false, err
	}
	// Verify server responds PONG (fail fast on -ERR Authorization Violation instead of spinning).
	for {
		respLine, rerr := readLineBounded(br, maxNATSControlLine)
		if rerr != nil {
			_ = conn.Close()
			return nil, nil, nil, false, fmt.Errorf("nats handshake failed: %w", rerr)
		}
		respLine = strings.TrimRight(respLine, "\r\n")
		if respLine == "PONG" {
			break
		}
		if strings.HasPrefix(respLine, "-ERR") {
			_ = conn.Close()
			return nil, nil, nil, false, fmt.Errorf("nats server rejected connect: %s", respLine)
		}
		if respLine == "PING" {
			_, _ = bw.WriteString("PONG\r\n")
			_ = bw.Flush()
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, br, bw, serverInfo.JetStream, nil
}

func (b *NATSBus) closeAllSubs() {
	b.subMu.Lock()
	for sid, ent := range b.subs {
		ent.closeCh()
		delete(b.subs, sid)
	}
	b.subMu.Unlock()
}

func (b *NATSBus) reconnect() (*bufio.Reader, bool) {
	backoff := 100 * time.Millisecond
	for attempt := 0; attempt < 30; attempt++ {
		timer := time.NewTimer(backoff)
		select {
		case <-b.stopCh:
			timer.Stop()
			return nil, false
		case <-timer.C:
		}
		if backoff < 5*time.Second {
			backoff *= 2
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		go func() {
			select {
			case <-b.stopCh:
				cancel()
			case <-ctx.Done():
			}
		}()
		conn, br, bw, hasJS, err := dialNATS(ctx, b.cfg)
		cancel()
		if err != nil {
			continue
		}

		// Snapshot active subscriptions and replay onto local bw BEFORE swapping b.conn under lock.
		b.subMu.RLock()
		type subSpec struct {
			sid        int
			topic      string
			queueGroup string
		}
		specs := make([]subSpec, 0, len(b.subs))
		for sid, ent := range b.subs {
			specs = append(specs, subSpec{sid: sid, topic: ent.topic, queueGroup: ent.queueGroup})
		}
		b.subMu.RUnlock()

		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		var replayErr error
		for _, sp := range specs {
			if sp.queueGroup != "" {
				_, replayErr = fmt.Fprintf(bw, "SUB %s %s %d\r\n", sp.topic, sp.queueGroup, sp.sid)
			} else {
				_, replayErr = fmt.Fprintf(bw, "SUB %s %d\r\n", sp.topic, sp.sid)
			}
			if replayErr != nil {
				break
			}
		}
		if replayErr == nil {
			replayErr = bw.Flush()
		}
		_ = conn.SetWriteDeadline(time.Time{})
		if replayErr != nil {
			_ = conn.Close()
			continue
		}

		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			_ = conn.Close()
			return nil, false
		}
		// Replay any subscriptions added concurrently while dialNATS was in flight (preserves b.mu -> b.subMu order).
		replayed := make(map[int]struct{}, len(specs))
		for _, sp := range specs {
			replayed[sp.sid] = struct{}{}
		}
		b.subMu.RLock()
		var delta []subSpec
		for sid, ent := range b.subs {
			if _, ok := replayed[sid]; !ok {
				delta = append(delta, subSpec{sid: sid, topic: ent.topic, queueGroup: ent.queueGroup})
			}
		}
		b.subMu.RUnlock()
		if len(delta) > 0 {
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			for _, sp := range delta {
				if sp.queueGroup != "" {
					_, replayErr = fmt.Fprintf(bw, "SUB %s %s %d\r\n", sp.topic, sp.queueGroup, sp.sid)
				} else {
					_, replayErr = fmt.Fprintf(bw, "SUB %s %d\r\n", sp.topic, sp.sid)
				}
				if replayErr != nil {
					break
				}
			}
			if replayErr == nil {
				replayErr = bw.Flush()
			}
			_ = conn.SetWriteDeadline(time.Time{})
			if replayErr != nil {
				b.mu.Unlock()
				_ = conn.Close()
				continue
			}
		}
		oldConn := b.conn
		b.conn = conn
		b.bw = bw
		b.serverJetStream = hasJS
		b.mu.Unlock()
		if oldConn != nil {
			_ = oldConn.Close()
		}
		return br, true
	}
	return nil, false
}

func (b *NATSBus) tryReconnect() (*bufio.Reader, bool) {
	b.mu.Lock()
	isClosed := b.closed
	autoRec := b.cfg.AutoReconnect
	b.mu.Unlock()
	if isClosed || !autoRec {
		return nil, false
	}
	return b.reconnect()
}

func (b *NATSBus) readLoop(br *bufio.Reader) {
	defer func() {
		b.closeAllSubs()
		close(b.done)
	}()
	for {
		line, err := readLineBounded(br, maxNATSControlLine)
		if err != nil {
			newBR, ok := b.tryReconnect()
			if !ok {
				return
			}
			br = newBR
			continue
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case line == "PING":
			b.mu.Lock()
			if !b.closed && b.conn != nil {
				_ = b.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				_, _ = b.bw.WriteString("PONG\r\n")
				_ = b.bw.Flush()
			}
			b.mu.Unlock()
		case line == "PONG", line == "+OK", strings.HasPrefix(line, "INFO "):
			continue
		case strings.HasPrefix(line, "-ERR"):
			if n := b.serverErrors.Add(1); n == 1 || n%100 == 0 {
				fmt.Fprintf(os.Stderr, "[nats] server error (#%d): %s\n", n, line)
			}
			continue
		case strings.HasPrefix(line, "HMSG "):
			parts := strings.Fields(line)
			if len(parts) < 5 {
				continue
			}
			subject := parts[1]
			sid, serr := strconv.Atoi(parts[2])
			replyTo := ""
			hdrIdx := 3
			totIdx := 4
			if len(parts) >= 6 {
				replyTo = parts[3]
				hdrIdx = 4
				totIdx = 5
			}
			hdrBytes, herr := strconv.Atoi(parts[hdrIdx])
			totalBytes, terr := strconv.Atoi(parts[totIdx])
			if serr != nil || herr != nil || terr != nil || hdrBytes < 0 || totalBytes < hdrBytes || totalBytes > maxNATSPayloadBytes {
				return
			}
			rawFrame := make([]byte, totalBytes+2)
			if _, err := io.ReadFull(br, rawFrame); err != nil {
				newBR, ok := b.tryReconnect()
				if !ok {
					return
				}
				br = newBR
				continue
			}
			statusCode, hdrMap := parseNATSHeaders(rawFrame[:hdrBytes])
			bodyBytes := rawFrame[hdrBytes:totalBytes]
			if !b.dispatchInbound(sid, &natsRawMsg{
				Subject:    subject,
				Reply:      replyTo,
				StatusCode: statusCode,
				Headers:    hdrMap,
				Payload:    bodyBytes,
			}) {
				return
			}
		case strings.HasPrefix(line, "MSG "):
			parts := strings.Fields(line)
			if len(parts) < 4 {
				continue
			}
			subject := parts[1]
			sid, serr := strconv.Atoi(parts[2])
			replyTo := ""
			sizeStr := parts[len(parts)-1]
			if len(parts) >= 5 {
				replyTo = parts[3]
			}
			nBytes, err := strconv.Atoi(sizeStr)
			if serr != nil || err != nil || nBytes < 0 || nBytes > maxNATSPayloadBytes {
				return
			}
			payload := make([]byte, nBytes+2)
			if _, err := io.ReadFull(br, payload); err != nil {
				newBR, ok := b.tryReconnect()
				if !ok {
					return
				}
				br = newBR
				continue
			}
			if !b.dispatchInbound(sid, &natsRawMsg{
				Subject: subject,
				Reply:   replyTo,
				Payload: payload[:nBytes],
			}) {
				return
			}
		}
	}
}

func parseNATSHeaders(raw []byte) (int, map[string]string) {
	if len(raw) == 0 {
		return 0, nil
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\r\n"), "\r\n")
	if len(lines) == 0 {
		return 0, nil
	}
	statusCode := 0
	if fields := strings.Fields(lines[0]); len(fields) >= 2 && strings.HasPrefix(fields[0], "NATS/") {
		if sc, err := strconv.Atoi(fields[1]); err == nil {
			statusCode = sc
		}
	}
	var hdrs map[string]string
	for _, ln := range lines[1:] {
		k, v, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		if hdrs == nil {
			hdrs = make(map[string]string, 4)
		}
		hdrs[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return statusCode, hdrs
}

// dispatchInbound routes an inbound MSG/HMSG frame to either a raw JetStream/inbox subscriber
// or a decoded typed subscriber. Returns false only if stopCh fired during shutdown.
func (b *NATSBus) dispatchInbound(sid int, raw *natsRawMsg) bool {
	b.subMu.RLock()
	ent, ok := b.subs[sid]
	b.subMu.RUnlock()
	if !ok {
		return true
	}
	if ent.rawCh != nil {
		select {
		case ent.rawCh <- raw:
			return true
		case <-b.stopCh:
			return false
		default:
			timer := time.NewTimer(2 * time.Second)
			select {
			case ent.rawCh <- raw:
				timer.Stop()
				return true
			case <-b.stopCh:
				timer.Stop()
				return false
			case <-timer.C:
				metrics.Default.BusDropped.Add(1)
				if n := b.droppedMsgs.Add(1); n == 1 || n%1000 == 0 {
					fmt.Fprintf(os.Stderr, "[nats] warn: raw subscriber buffer full on %s; dropped=%d\n", raw.Subject, n)
				}
				return true
			}
		}
	}
	if raw.StatusCode >= 400 || (raw.StatusCode == 100 && len(raw.Payload) == 0) {
		return true
	}
	msgObj := decodeTopicPayload(raw.Subject, raw.Payload)
	if msgObj == nil {
		return true
	}
	// Only readLoop closes ent.ch (in defer closeAllSubs), so sending from readLoop is race-free.
	select {
	case ent.ch <- msgObj:
		return true
	default:
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case ent.ch <- msgObj:
			timer.Stop()
			return true
		case <-b.stopCh:
			timer.Stop()
			return false
		case <-timer.C:
			metrics.Default.BusDropped.Add(1)
			if n := b.droppedMsgs.Add(1); n == 1 || n%1000 == 0 {
				fmt.Fprintf(os.Stderr, "[nats] warn: subscriber buffer full on %s; dropped=%d\n", raw.Subject, n)
			}
			return true
		}
	}
}

func decodeTopicPayload(topic string, data []byte) any {
	switch topic {
	case TopicScanTasks:
		var t schema.ScanTask
		if err := json.Unmarshal(data, &t); err == nil {
			return &t
		}
		return nil
	case TopicScanDiscovered:
		var h schema.DiscoveryHit
		if err := json.Unmarshal(data, &h); err == nil {
			return &h
		}
		return nil
	case TopicScanProbed:
		var r schema.AssetRecord
		if err := json.Unmarshal(data, &r); err == nil {
			return &r
		}
		return nil
	case TopicAssetEvents:
		var e schema.AssetEvent
		if err := json.Unmarshal(data, &e); err == nil {
			return &e
		}
		return nil
	case TopicScanCancel:
		var c schema.CancelBroadcast
		if err := json.Unmarshal(data, &c); err == nil {
			return &c
		}
		return nil
	}
	return data
}

func (b *NATSBus) Publish(ctx context.Context, topic string, payload any) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var hdrs map[string]string
	if b.JetStreamSupported() {
		if idp, ok := payload.(MessageIDProvider); ok {
			if id := idp.DeduplicationID(); id != "" {
				hdrs = map[string]string{"Nats-Msg-Id": id}
			}
		}
	}
	err = b.publishRaw(ctx, topic, "", hdrs, data)
	if err != nil {
		metrics.Default.BusPublishErrors.Add(1)
	}
	return err
}

func (b *NATSBus) publishRaw(ctx context.Context, subject, replyTo string, headers map[string]string, data []byte) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.conn == nil {
		return errors.New("nats: bus closed")
	}
	deadline := time.Now().Add(5 * time.Second)
	if ctx != nil {
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
	}
	_ = b.conn.SetWriteDeadline(deadline)
	if len(headers) > 0 {
		var hb strings.Builder
		hb.WriteString("NATS/1.0\r\n")
		for k, v := range headers {
			hb.WriteString(k)
			hb.WriteString(": ")
			hb.WriteString(v)
			hb.WriteString("\r\n")
		}
		hb.WriteString("\r\n")
		hdrBytes := []byte(hb.String())
		totalLen := len(hdrBytes) + len(data)
		var err error
		if replyTo != "" {
			_, err = fmt.Fprintf(b.bw, "HPUB %s %s %d %d\r\n", subject, replyTo, len(hdrBytes), totalLen)
		} else {
			_, err = fmt.Fprintf(b.bw, "HPUB %s %d %d\r\n", subject, len(hdrBytes), totalLen)
		}
		if err != nil {
			return err
		}
		if _, err := b.bw.Write(hdrBytes); err != nil {
			return err
		}
	} else {
		var err error
		if replyTo != "" {
			_, err = fmt.Fprintf(b.bw, "PUB %s %s %d\r\n", subject, replyTo, len(data))
		} else {
			_, err = fmt.Fprintf(b.bw, "PUB %s %d\r\n", subject, len(data))
		}
		if err != nil {
			return err
		}
	}
	if _, err := b.bw.Write(data); err != nil {
		return err
	}
	if _, err := b.bw.WriteString("\r\n"); err != nil {
		return err
	}
	return b.bw.Flush()
}

func (b *NATSBus) subscribeRaw(subject string, bufferSize int, autoUnsub int) (int, <-chan *natsRawMsg, error) {
	if bufferSize <= 0 {
		bufferSize = 64
	}
	ent := &natsSubEntry{
		topic: subject,
		rawCh: make(chan *natsRawMsg, bufferSize),
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.conn == nil {
		ent.closeCh()
		return 0, nil, errors.New("nats: bus closed")
	}
	b.subMu.Lock()
	b.nextID++
	sid := b.nextID
	b.subs[sid] = ent
	b.subMu.Unlock()

	_ = b.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := fmt.Fprintf(b.bw, "SUB %s %d\r\n", subject, sid)
	if err == nil && autoUnsub > 0 {
		_, err = fmt.Fprintf(b.bw, "UNSUB %d %d\r\n", sid, autoUnsub)
	}
	if err == nil {
		err = b.bw.Flush()
	}
	if err != nil {
		b.subMu.Lock()
		delete(b.subs, sid)
		b.subMu.Unlock()
		ent.closeCh()
		return 0, nil, err
	}
	return sid, ent.rawCh, nil
}

func (b *NATSBus) unsubscribeRaw(sid int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.subMu.Lock()
	_, exists := b.subs[sid]
	delete(b.subs, sid)
	b.subMu.Unlock()
	if exists && !b.closed && b.conn != nil {
		_ = b.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = fmt.Fprintf(b.bw, "UNSUB %d\r\n", sid)
		_ = b.bw.Flush()
	}
}

func (b *NATSBus) requestRaw(ctx context.Context, subject string, headers map[string]string, data []byte) (*natsRawMsg, error) {
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
	} else if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	inbox := b.newInbox()
	sid, ch, err := b.subscribeRaw(inbox, 1, 1)
	if err != nil {
		return nil, err
	}
	defer b.unsubscribeRaw(sid)

	if err := b.publishRaw(ctx, subject, inbox, headers, data); err != nil {
		return nil, err
	}
	select {
	case msg, ok := <-ch:
		if !ok || msg == nil {
			return nil, errors.New("nats: bus closed while awaiting reply")
		}
		if msg.StatusCode == 503 {
			return nil, fmt.Errorf("nats: no responders available for %s", subject)
		}
		return msg, nil
	case <-b.stopCh:
		return nil, errors.New("nats: bus closed")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (b *NATSBus) Subscribe(topic string, bufferSize int) (<-chan any, error) {
	if bufferSize <= 0 {
		bufferSize = 1024
	}
	qg := b.cfg.QueueGroup
	if topic == TopicScanCancel {
		// CT-05: Cancellation signals MUST fan-out broadcast to every worker, never load-balance via queue group.
		qg = ""
	}
	ent := &natsSubEntry{
		topic:      topic,
		queueGroup: qg,
		ch:         make(chan any, bufferSize),
	}

	// Strictly hold b.mu before b.subMu so Close()/reconnect() never race with Subscribe().
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.conn == nil {
		ent.closeCh()
		return nil, errors.New("nats: bus closed")
	}

	b.subMu.Lock()
	b.nextID++
	sid := b.nextID
	b.subs[sid] = ent
	b.subMu.Unlock()

	_ = b.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	var err error
	if qg != "" {
		_, err = fmt.Fprintf(b.bw, "SUB %s %s %d\r\n", topic, qg, sid)
	} else {
		_, err = fmt.Fprintf(b.bw, "SUB %s %d\r\n", topic, sid)
	}
	if err == nil {
		err = b.bw.Flush()
	}
	if err != nil {
		b.subMu.Lock()
		delete(b.subs, sid)
		b.subMu.Unlock()
		ent.closeCh()
		return nil, err
	}
	return ent.ch, nil
}

func (b *NATSBus) CloseTopic(_ string) error {
	return nil
}

func (b *NATSBus) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	close(b.stopCh)
	if b.bw != nil {
		_ = b.bw.Flush()
	}
	var err error
	if b.conn != nil {
		err = b.conn.Close()
	}
	b.mu.Unlock()
	<-b.done
	return err
}
