package transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

const maxNATSPayloadBytes = 16 * 1024 * 1024 // 16 MiB wire safety cap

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

type natsSubEntry struct {
	topic     string
	ch        chan any
	closeOnce sync.Once
}

func (e *natsSubEntry) closeCh() {
	e.closeOnce.Do(func() {
		close(e.ch)
	})
}

// NATSBus implements the distributed transport.Bus interface over the NATS text wire protocol
// with Queue Group load-balancing, SID-based routing, verified Auth/TLS, race-free automatic
// reconnect + subscription replay, backpressure delivery, and clean shutdown.
// Lock order is strictly: b.mu -> b.subMu (never inverted).
type NATSBus struct {
	cfg  NATSConfig
	conn net.Conn
	bw   *bufio.Writer
	mu   sync.Mutex

	subMu  sync.RWMutex
	subs   map[int]*natsSubEntry
	nextID int
	closed bool
	stopCh chan struct{}
	done   chan struct{}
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
	conn, br, bw, err := dialNATS(ctx, cfg)
	if err != nil {
		return nil, err
	}
	b := &NATSBus{
		cfg:    cfg,
		conn:   conn,
		bw:     bw,
		subs:   make(map[int]*natsSubEntry),
		stopCh: make(chan struct{}),
		done:   make(chan struct{}),
	}
	go b.readLoop(br)
	return b, nil
}

func dialNATS(ctx context.Context, cfg NATSConfig) (net.Conn, *bufio.Reader, *bufio.Writer, error) {
	addr := strings.TrimSpace(cfg.Addr)
	useTLS := cfg.UseTLS
	if strings.HasPrefix(addr, "tls://") {
		useTLS = true
		addr = strings.TrimPrefix(addr, "tls://")
	} else if strings.HasPrefix(addr, "nats://") {
		addr = strings.TrimPrefix(addr, "nats://")
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	var (
		conn net.Conn
		err  error
	)
	if useTLS {
		rawConn, derr := dialer.DialContext(ctx, "tcp", addr)
		if derr != nil {
			return nil, nil, nil, fmt.Errorf("nats dial %s: %w", addr, derr)
		}
		tconn := tls.Client(rawConn, &tls.Config{
			InsecureSkipVerify: cfg.SkipTLSVerify, //nolint:gosec
			MinVersion:         tls.VersionTLS12,
		})
		if herr := tconn.HandshakeContext(ctx); herr != nil {
			_ = rawConn.Close()
			return nil, nil, nil, fmt.Errorf("nats tls handshake %s: %w", addr, herr)
		}
		conn = tconn
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("nats dial %s: %w", addr, err)
		}
	}

	br := bufio.NewReaderSize(conn, 64*1024)
	bw := bufio.NewWriterSize(conn, 64*1024)

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	infoLine, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(infoLine, "INFO ") {
		_ = conn.Close()
		return nil, nil, nil, fmt.Errorf("nats expected INFO, got %q (%v)", infoLine, err)
	}

	connectOpts := map[string]any{
		"verbose":  false,
		"pedantic": false,
		"lang":     "go",
		"version":  "1.5.0",
	}
	if cfg.Token != "" {
		connectOpts["auth_token"] = cfg.Token
	}
	if cfg.Username != "" {
		connectOpts["user"] = cfg.Username
		connectOpts["pass"] = cfg.Password
	}
	optJSON, _ := json.Marshal(connectOpts)
	if _, err := fmt.Fprintf(bw, "CONNECT %s\r\nPING\r\n", string(optJSON)); err != nil {
		_ = conn.Close()
		return nil, nil, nil, err
	}
	if err := bw.Flush(); err != nil {
		_ = conn.Close()
		return nil, nil, nil, err
	}
	// Verify server responds PONG (fail fast on -ERR Authorization Violation instead of spinning).
	for {
		respLine, rerr := br.ReadString('\n')
		if rerr != nil {
			_ = conn.Close()
			return nil, nil, nil, fmt.Errorf("nats handshake failed: %w", rerr)
		}
		respLine = strings.TrimRight(respLine, "\r\n")
		if respLine == "PONG" {
			break
		}
		if strings.HasPrefix(respLine, "-ERR") {
			_ = conn.Close()
			return nil, nil, nil, fmt.Errorf("nats server rejected connect: %s", respLine)
		}
		if respLine == "PING" {
			_, _ = bw.WriteString("PONG\r\n")
			_ = bw.Flush()
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, br, bw, nil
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
		conn, br, bw, err := dialNATS(ctx, b.cfg)
		cancel()
		if err != nil {
			continue
		}

		// Snapshot active subscriptions and replay onto local bw BEFORE swapping b.conn under lock.
		b.subMu.RLock()
		type subSpec struct {
			sid   int
			topic string
		}
		specs := make([]subSpec, 0, len(b.subs))
		for sid, ent := range b.subs {
			specs = append(specs, subSpec{sid: sid, topic: ent.topic})
		}
		b.subMu.RUnlock()

		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		var replayErr error
		for _, sp := range specs {
			if b.cfg.QueueGroup != "" {
				_, replayErr = fmt.Fprintf(bw, "SUB %s %s %d\r\n", sp.topic, b.cfg.QueueGroup, sp.sid)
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
		oldConn := b.conn
		b.conn = conn
		b.bw = bw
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
		line, err := br.ReadString('\n')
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
			continue
		case strings.HasPrefix(line, "HMSG "):
			parts := strings.Fields(line)
			if len(parts) < 5 {
				continue
			}
			totalBytes, err := strconv.Atoi(parts[len(parts)-1])
			if err != nil || totalBytes < 0 || totalBytes > maxNATSPayloadBytes {
				return
			}
			if _, err := io.CopyN(io.Discard, br, int64(totalBytes+2)); err != nil {
				newBR, ok := b.tryReconnect()
				if !ok {
					return
				}
				br = newBR
				continue
			}
		case strings.HasPrefix(line, "MSG "):
			parts := strings.Fields(line)
			if len(parts) < 4 {
				continue
			}
			subject := parts[1]
			sid, serr := strconv.Atoi(parts[2])
			sizeStr := parts[len(parts)-1]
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
			msgObj := decodeTopicPayload(subject, payload[:nBytes])
			if msgObj == nil {
				continue
			}
			// Lookup entry under RLock, then deliver outside lock so PING/PONG never stalls.
			b.subMu.RLock()
			ent, ok := b.subs[sid]
			b.subMu.RUnlock()
			if !ok {
				continue
			}
			// Only readLoop closes ent.ch (in defer closeAllSubs), so sending from readLoop is race-free.
			select {
			case ent.ch <- msgObj:
			default:
				timer := time.NewTimer(100 * time.Millisecond)
				select {
				case ent.ch <- msgObj:
					timer.Stop()
				case <-b.stopCh:
					timer.Stop()
					return
				case <-timer.C:
				}
			}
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
	if _, err := fmt.Fprintf(b.bw, "PUB %s %d\r\n", topic, len(data)); err != nil {
		return err
	}
	if _, err := b.bw.Write(data); err != nil {
		return err
	}
	if _, err := b.bw.WriteString("\r\n"); err != nil {
		return err
	}
	return b.bw.Flush()
}

func (b *NATSBus) Subscribe(topic string, bufferSize int) (<-chan any, error) {
	if bufferSize <= 0 {
		bufferSize = 1024
	}
	ent := &natsSubEntry{
		topic: topic,
		ch:    make(chan any, bufferSize),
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
	if b.cfg.QueueGroup != "" {
		_, err = fmt.Fprintf(b.bw, "SUB %s %s %d\r\n", topic, b.cfg.QueueGroup, sid)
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
