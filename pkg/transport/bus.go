package transport

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

const (
	TopicScanTasks      = "scan.tasks"
	TopicScanDiscovered = "scan.discovered"
	TopicScanProbed     = "scan.probed"
	TopicAssetEvents    = "asset.events"
	TopicScanCancel     = "scan.cancel"
)

var (
	ErrTopicClosed = errors.New("transport: topic closed")
)

// MessageIDProvider can be implemented by payloads (e.g. schema.AssetEvent) to supply
// a deterministic deduplication ID (Nats-Msg-Id / Kafka idempotency key) to durable brokers.
type MessageIDProvider interface {
	DeduplicationID() string
}

// Delivery represents an individual message delivered by an at-least-once DeliveryBus
// (such as NATS JetStream or Kafka) with explicit per-message acknowledgement hooks.
type Delivery struct {
	Topic      string
	MessageID  string
	Payload    any
	ackFn      func() error
	nakFn      func(delay time.Duration) error
	progressFn func() error
	settled    atomic.Bool
}

// NewDelivery creates a Delivery envelope with optional Ack/Nak/InProgress callbacks.
func NewDelivery(topic, msgID string, payload any, ack func() error, nak func(time.Duration) error, progress func() error) *Delivery {
	return &Delivery{
		Topic:      topic,
		MessageID:  msgID,
		Payload:    payload,
		ackFn:      ack,
		nakFn:      nak,
		progressFn: progress,
	}
}

// Ack confirms durable processing of this delivery. Idempotent: subsequent Ack/Nak calls are no-ops.
func (d *Delivery) Ack() error {
	if d == nil || !d.settled.CompareAndSwap(false, true) {
		return nil
	}
	if d.ackFn != nil {
		return d.ackFn()
	}
	return nil
}

// Nak negatively acknowledges this delivery so the broker redelivers it (optionally after delay).
// Idempotent: subsequent Ack/Nak calls are no-ops.
func (d *Delivery) Nak(delay ...time.Duration) error {
	if d == nil || !d.settled.CompareAndSwap(false, true) {
		return nil
	}
	var wait time.Duration
	if len(delay) > 0 && delay[0] > 0 {
		wait = delay[0]
	}
	if d.nakFn != nil {
		return d.nakFn(wait)
	}
	return nil
}

// InProgress resets the broker's AckWait timer for long-running work (e.g. full CIDR scans or slow HTTPS+JARM probes).
func (d *Delivery) InProgress() error {
	if d == nil || d.settled.Load() {
		return nil
	}
	if d.progressFn != nil {
		return d.progressFn()
	}
	return nil
}

// Bus abstracts in-memory RingBuffer/Channel (--role=all) and distributed brokers (NATS/JetStream/Kafka).
type Bus interface {
	Publish(ctx context.Context, topic string, payload any) error
	Subscribe(topic string, bufferSize int) (<-chan any, error)
	CloseTopic(topic string) error
	Close() error
}

// DeliveryBus is an optional extension of Bus implemented by durable brokers (NATS JetStream, Kafka)
// to provide explicit per-message Ack/Nak/InProgress delivery semantics without impacting InMemBus zero-overhead single-node execution.
type DeliveryBus interface {
	Bus
	SubscribeDelivery(ctx context.Context, topic string, bufferSize int) (<-chan *Delivery, error)
}

type inMemTopic struct {
	ch       chan any
	closing  chan struct{}
	closed   bool
	senders  sync.WaitGroup
	closeMu  sync.Mutex
}

func (t *inMemTopic) closeSafe() {
	t.closeMu.Lock()
	if t.closed {
		t.closeMu.Unlock()
		return
	}
	t.closed = true
	close(t.closing)
	t.closeMu.Unlock()

	// Wait for all in-flight Publish() calls to exit before closing ch (prevents send-on-closed-channel panic).
	t.senders.Wait()
	close(t.ch)
}

// InMemBus is a zero-dependency bounded-channel bus with backpressure and race-free shutdown.
type InMemBus struct {
	mu     sync.Mutex
	topics map[string]*inMemTopic
	bufCap int
}

// NewInMemBus creates a new in-memory Bus with a default channel capacity.
func NewInMemBus(defaultBuffer int) *InMemBus {
	if defaultBuffer <= 0 {
		defaultBuffer = 4096
	}
	return &InMemBus{
		topics: make(map[string]*inMemTopic),
		bufCap: defaultBuffer,
	}
}

func (b *InMemBus) getOrCreate(topic string, bufSize int) *inMemTopic {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ts, ok := b.topics[topic]; ok {
		return ts
	}
	if bufSize <= 0 {
		bufSize = b.bufCap
	}
	ts := &inMemTopic{
		ch:      make(chan any, bufSize),
		closing: make(chan struct{}),
	}
	b.topics[topic] = ts
	return ts
}

// Publish sends a payload to a topic, blocking under backpressure until ctx is cancelled or topic closes.
func (b *InMemBus) Publish(ctx context.Context, topic string, payload any) error {
	ts := b.getOrCreate(topic, 0)
	ts.closeMu.Lock()
	if ts.closed {
		ts.closeMu.Unlock()
		return ErrTopicClosed
	}
	ts.senders.Add(1)
	ts.closeMu.Unlock()
	defer ts.senders.Done()

	select {
	case ts.ch <- payload:
		return nil
	case <-ts.closing:
		return ErrTopicClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Subscribe returns a receive-only channel for the given topic.
// If the topic was already closed after messages were buffered, it returns the closed channel
// so subscribers can still drain any buffered messages cleanly.
func (b *InMemBus) Subscribe(topic string, bufferSize int) (<-chan any, error) {
	b.mu.Lock()
	if ts, ok := b.topics[topic]; ok {
		b.mu.Unlock()
		return ts.ch, nil
	}
	if bufferSize <= 0 {
		bufferSize = b.bufCap
	}
	ts := &inMemTopic{
		ch:      make(chan any, bufferSize),
		closing: make(chan struct{}),
	}
	b.topics[topic] = ts
	b.mu.Unlock()
	return ts.ch, nil
}

// CloseTopic closes a single topic channel to signal downstream consumers to drain and exit.
func (b *InMemBus) CloseTopic(topic string) error {
	b.mu.Lock()
	ts, ok := b.topics[topic]
	if !ok {
		ts = &inMemTopic{
			ch:      make(chan any),
			closing: make(chan struct{}),
			closed:  true,
		}
		close(ts.closing)
		close(ts.ch)
		b.topics[topic] = ts
		b.mu.Unlock()
		return nil
	}
	b.mu.Unlock()
	ts.closeSafe()
	return nil
}

// Close closes all open topics safely.
func (b *InMemBus) Close() error {
	b.mu.Lock()
	list := make([]*inMemTopic, 0, len(b.topics))
	for _, ts := range b.topics {
		list = append(list, ts)
	}
	b.mu.Unlock()
	for _, ts := range list {
		ts.closeSafe()
	}
	return nil
}
