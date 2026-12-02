package transport

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl/plain"
	"github.com/twmb/franz-go/pkg/sasl/scram"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/metrics"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

const TopicDeadLetter = "scan.dlq"

// KafkaConfig configures the pure-Go (CGO_ENABLED=0) Kafka/Redpanda DeliveryBus backed by franz-go.
type KafkaConfig struct {
	Brokers           []string      // e.g. []string{"127.0.0.1:9092"}
	ConsumerGroup     string        // e.g. "scanner-prober"
	TopicPrefix       string        // optional topic namespace prefix (e.g. "prod.")
	Partitions        int32         // auto-created topic partition count (default 12)
	ReplicationFactor int16         // auto-created topic replication factor (default 1)
	RetentionMs       int64         // topic retention.ms (default 7 days)
	MaxRetries        int           // per-record Nak retry budget before DLQ routing (default 3)
	SASLMechanism     string        // "" | "plain" | "scram256" | "scram512"
	Username          string
	Password          string
	UseTLS            bool
	SkipTLSVerify     bool
	DisableAutoCreate bool
}

// KafkaBus implements DeliveryBus over Apache Kafka / Redpanda using pure-Go franz-go:
//   - Zero CGO (preserves 3-platform static builds)
//   - Zstd/LZ4 batch compression & RequiredAcks(AllISRAcks) synchronous durable publish
//   - Auto-provisions pipeline topics (including scan.dlq) via Kafka Admin API (kadm)
//   - Per-partition contiguous high-watermark offset tracking so concurrent prober/enricher
//     workers can Ack out of order without ever committing past unfinished earlier offsets
//   - Bounded in-process Nak retries with automatic Dead Letter Queue routing to prevent partition stalls
type KafkaBus struct {
	cfg      KafkaConfig
	baseOpts []kgo.Opt
	prod     *kgo.Client

	mu           sync.Mutex
	closed       bool
	stopCh       chan struct{}
	wg           sync.WaitGroup
	cancelSubSeq atomic.Uint64
}

// NewKafkaBus connects to Kafka/Redpanda, validates broker connectivity, and auto-provisions topics.
func NewKafkaBus(cfg KafkaConfig) (*KafkaBus, error) {
	var cleanBrokers []string
	for _, b := range cfg.Brokers {
		if s := strings.TrimSpace(b); s != "" {
			cleanBrokers = append(cleanBrokers, s)
		}
	}
	if len(cleanBrokers) == 0 {
		return nil, errors.New("kafka: at least one broker address is required")
	}
	cfg.Brokers = cleanBrokers
	if strings.TrimSpace(cfg.ConsumerGroup) == "" {
		cfg.ConsumerGroup = "scanner"
	}
	if cfg.Partitions <= 0 {
		cfg.Partitions = 12
	}
	if cfg.ReplicationFactor <= 0 {
		cfg.ReplicationFactor = 1
	}
	if cfg.RetentionMs <= 0 {
		cfg.RetentionMs = int64((7 * 24 * time.Hour) / time.Millisecond)
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = 3
	}

	baseOpts, err := buildKafkaBaseOpts(cfg)
	if err != nil {
		return nil, err
	}

	prodOpts := append([]kgo.Opt{}, baseOpts...)
	prodOpts = append(prodOpts,
		kgo.AllowAutoTopicCreation(),
		kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.ProducerBatchCompression(kgo.ZstdCompression(), kgo.Lz4Compression(), kgo.GzipCompression()),
		kgo.RecordDeliveryTimeout(10*time.Second),
		kgo.ProduceRequestTimeout(10*time.Second),
	)
	prod, err := kgo.NewClient(prodOpts...)
	if err != nil {
		return nil, fmt.Errorf("kafka create producer: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := prod.Ping(ctx); err != nil {
		prod.Close()
		return nil, fmt.Errorf("kafka ping %v: %w", cfg.Brokers, err)
	}

	kb := &KafkaBus{
		cfg:      cfg,
		baseOpts: baseOpts,
		prod:     prod,
		stopCh:   make(chan struct{}),
	}
	if !cfg.DisableAutoCreate {
		if err := kb.ensureTopics(ctx); err != nil {
			// Warn rather than hard-fail if broker restricts Admin CreateTopics ACLs (topics may be pre-created).
			fmt.Fprintf(os.Stderr, "[kafka] warn: auto-create topics skipped/partial: %v\n", err)
		}
	}
	return kb, nil
}

func buildKafkaBaseOpts(cfg KafkaConfig) ([]kgo.Opt, error) {
	opts := []kgo.Opt{
		kgo.SeedBrokers(cfg.Brokers...),
		kgo.ClientID("cyberspace-scanner-" + cfg.ConsumerGroup),
		kgo.ConnIdleTimeout(60 * time.Second),
		kgo.MetadataMaxAge(60 * time.Second),
	}
	if cfg.UseTLS {
		opts = append(opts, kgo.DialTLSConfig(&tls.Config{
			InsecureSkipVerify: cfg.SkipTLSVerify, //nolint:gosec
			MinVersion:         tls.VersionTLS12,
		}))
	}
	if cfg.Username != "" {
		mech := strings.ToLower(strings.TrimSpace(cfg.SASLMechanism))
		switch mech {
		case "", "plain":
			opts = append(opts, kgo.SASL(plain.Auth{User: cfg.Username, Pass: cfg.Password}.AsMechanism()))
		case "scram256", "scram-sha-256":
			opts = append(opts, kgo.SASL(scram.Auth{User: cfg.Username, Pass: cfg.Password}.AsSha256Mechanism()))
		case "scram512", "scram-sha-512":
			opts = append(opts, kgo.SASL(scram.Auth{User: cfg.Username, Pass: cfg.Password}.AsSha512Mechanism()))
		default:
			return nil, fmt.Errorf("kafka: unsupported SASL mechanism %q (want plain|scram256|scram512)", cfg.SASLMechanism)
		}
	}
	return opts, nil
}

func (b *KafkaBus) fullTopic(logical string) string {
	return b.cfg.TopicPrefix + logical
}

func (b *KafkaBus) ensureTopics(ctx context.Context) error {
	adm := kadm.NewClient(b.prod)
	topics := []string{
		b.fullTopic(TopicScanTasks),
		b.fullTopic(TopicScanDiscovered),
		b.fullTopic(TopicScanProbed),
		b.fullTopic(TopicAssetEvents),
		b.fullTopic(TopicScanCancel),
		b.fullTopic(TopicDeadLetter),
	}
	retStr := strconv.FormatInt(b.cfg.RetentionMs, 10)
	configs := map[string]*string{
		"retention.ms": &retStr,
	}
	resp, err := adm.CreateTopics(ctx, b.cfg.Partitions, b.cfg.ReplicationFactor, configs, topics...)
	if err != nil {
		return err
	}
	var errs []string
	for _, r := range resp.Sorted() {
		if r.Err != nil && !strings.Contains(strings.ToLower(r.Err.Error()), "already exists") {
			errs = append(errs, fmt.Sprintf("%s: %v", r.Topic, r.Err))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// kafkaPartitionKey derives a balanced, locality-preserving Kafka record key for pipeline payloads.
func kafkaPartitionKey(payload any) []byte {
	switch v := payload.(type) {
	case *schema.ScanTask:
		if v != nil {
			return []byte(fmt.Sprintf("%s:%d", v.TaskID, v.ShardID))
		}
	case schema.ScanTask:
		return []byte(fmt.Sprintf("%s:%d", v.TaskID, v.ShardID))
	case *schema.DiscoveryHit:
		if v != nil {
			// Key by (IP, Port) so high-port-count hosts spread evenly across partitions & prober replicas.
			return []byte(fmt.Sprintf("%s:%d", v.IP, v.Port))
		}
	case schema.DiscoveryHit:
		return []byte(fmt.Sprintf("%s:%d", v.IP, v.Port))
	case *schema.AssetRecord:
		if v != nil {
			// Canonical AssetRecord.Key() preserves strict per-asset ordering in enricher/storage.
			return []byte(v.Key())
		}
	case schema.AssetRecord:
		return []byte(v.Key())
	case *schema.AssetEvent:
		if v != nil {
			return []byte(v.AssetKey)
		}
	case schema.AssetEvent:
		return []byte(v.AssetKey)
	}
	return nil
}

// Publish serializes payload as JSON and synchronously produces it to Kafka with AllISRAcks durability.
func (b *KafkaBus) Publish(ctx context.Context, topic string, payload any) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	b.mu.Lock()
	closed := b.closed
	b.mu.Unlock()
	if closed {
		return errors.New("kafka: bus closed")
	}

	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	rec := &kgo.Record{
		Topic: b.fullTopic(topic),
		Key:   kafkaPartitionKey(payload),
		Value: data,
	}
	if idp, ok := payload.(MessageIDProvider); ok {
		if id := idp.DeduplicationID(); id != "" {
			rec.Headers = append(rec.Headers, kgo.RecordHeader{
				Key:   "x-event-id",
				Value: []byte(id),
			})
		}
	}
	pubCtx := ctx
	if pubCtx == nil {
		var cancel context.CancelFunc
		pubCtx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
	}
	if err := b.prod.ProduceSync(pubCtx, rec).FirstErr(); err != nil {
		metrics.Default.BusPublishErrors.Add(1)
		return fmt.Errorf("kafka publish %s: %w", rec.Topic, err)
	}
	return nil
}

func (b *KafkaBus) publishToDLQ(src *kgo.Record, attempts int) error {
	if src == nil {
		return nil
	}
	dlqRec := &kgo.Record{
		Topic: b.fullTopic(TopicDeadLetter),
		Key:   src.Key,
		Value: src.Value,
		Headers: []kgo.RecordHeader{
			{Key: "x-dlq-source-topic", Value: []byte(src.Topic)},
			{Key: "x-dlq-partition", Value: []byte(strconv.FormatInt(int64(src.Partition), 10))},
			{Key: "x-dlq-offset", Value: []byte(strconv.FormatInt(src.Offset, 10))},
			{Key: "x-dlq-attempts", Value: []byte(strconv.Itoa(attempts))},
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := b.prod.ProduceSync(ctx, dlqRec).FirstErr(); err != nil {
		metrics.Default.BusPublishErrors.Add(1)
		fmt.Fprintf(os.Stderr, "[kafka] DLQ publish failed for %s[%d]@%d: %v\n", src.Topic, src.Partition, src.Offset, err)
		return err
	}
	return nil
}

// --- Contiguous High-Watermark Per-Partition Offset Tracker ---

type trackedOffset struct {
	rec  *kgo.Record
	done bool
}

type partitionTracker struct {
	mu      sync.Mutex
	items   []*trackedOffset
	revoked atomic.Bool
}

func (pt *partitionTracker) track(rec *kgo.Record) *trackedOffset {
	slot := &trackedOffset{rec: rec}
	pt.mu.Lock()
	pt.items = append(pt.items, slot)
	pt.mu.Unlock()
	return slot
}

func (pt *partitionTracker) markRevoked() {
	pt.revoked.Store(true)
}

func (pt *partitionTracker) isRevoked() bool {
	return pt.revoked.Load()
}

// complete marks slot done and returns the highest contiguous completed *kgo.Record ready for
// Kafka offset commit, or nil if an earlier offset in the same partition is still in-flight
// or the partition was already revoked during a rebalance.
func (pt *partitionTracker) complete(slot *trackedOffset) *kgo.Record {
	if slot == nil || pt.revoked.Load() {
		return nil
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	if pt.revoked.Load() {
		return nil
	}
	slot.done = true
	var highest *kgo.Record
	consumed := 0
	for consumed < len(pt.items) && pt.items[consumed].done {
		highest = pt.items[consumed].rec
		consumed++
	}
	if consumed > 0 {
		copy(pt.items, pt.items[consumed:])
		for i := len(pt.items) - consumed; i < len(pt.items); i++ {
			pt.items[i] = nil
		}
		pt.items = pt.items[:len(pt.items)-consumed]
	}
	return highest
}

type topicPartition struct {
	topic     string
	partition int32
}

type offsetCoordinator struct {
	mu         sync.Mutex
	partitions map[topicPartition]*partitionTracker
}

func newOffsetCoordinator() *offsetCoordinator {
	return &offsetCoordinator{
		partitions: make(map[topicPartition]*partitionTracker),
	}
}

func (oc *offsetCoordinator) track(rec *kgo.Record) (*partitionTracker, *trackedOffset) {
	tp := topicPartition{topic: rec.Topic, partition: rec.Partition}
	oc.mu.Lock()
	pt := oc.partitions[tp]
	if pt == nil {
		pt = &partitionTracker{}
		oc.partitions[tp] = pt
	}
	oc.mu.Unlock()
	return pt, pt.track(rec)
}

func (oc *offsetCoordinator) drop(revoked map[string][]int32) {
	oc.mu.Lock()
	for topic, parts := range revoked {
		for _, p := range parts {
			tp := topicPartition{topic: topic, partition: p}
			if pt := oc.partitions[tp]; pt != nil {
				pt.markRevoked()
			}
			delete(oc.partitions, tp)
		}
	}
	oc.mu.Unlock()
}

func (oc *offsetCoordinator) inFlight() int {
	oc.mu.Lock()
	pts := make([]*partitionTracker, 0, len(oc.partitions))
	for _, pt := range oc.partitions {
		pts = append(pts, pt)
	}
	oc.mu.Unlock()
	total := 0
	for _, pt := range pts {
		pt.mu.Lock()
		total += len(pt.items)
		pt.mu.Unlock()
	}
	return total
}

func (b *KafkaBus) consumerGroupForWireTopic(wireTopic string) string {
	// CT-05 / BU-07: Cancel broadcasts must fan out to EVERY worker replica rather than competing
	// inside a shared ConsumerGroup where only one replica would receive each cancellation record.
	if wireTopic == b.fullTopic(TopicScanCancel) {
		host, _ := os.Hostname()
		if host == "" {
			host = "node"
		}
		return fmt.Sprintf("%s-cancel-%s-%d-%d", b.cfg.ConsumerGroup, host, os.Getpid(), b.cancelSubSeq.Add(1))
	}
	return b.cfg.ConsumerGroup
}

func (b *KafkaBus) buildConsumerOpts(wireTopic string, coord *offsetCoordinator) []kgo.Opt {
	resetOff := kgo.NewOffset().AtStart()
	if wireTopic == b.fullTopic(TopicScanCancel) {
		// Fresh per-instance cancel consumers should only observe live cancellations, not days of history.
		resetOff = kgo.NewOffset().AtEnd()
	}
	consOpts := append([]kgo.Opt{}, b.baseOpts...)
	consOpts = append(consOpts,
		kgo.ConsumerGroup(b.consumerGroupForWireTopic(wireTopic)),
		kgo.ConsumeTopics(wireTopic),
		kgo.ConsumeResetOffset(resetOff),
		// AutoCommitMarks commits ONLY offsets explicitly marked via MarkCommitRecords (never unmarked in-flight offsets).
		kgo.AutoCommitMarks(),
		kgo.AutoCommitInterval(1*time.Second),
		kgo.BlockRebalanceOnPoll(),
		kgo.FetchMaxWait(250*time.Millisecond),
		kgo.OnPartitionsRevoked(func(rctx context.Context, cl *kgo.Client, revoked map[string][]int32) {
			_ = cl.CommitMarkedOffsets(rctx)
			coord.drop(revoked)
		}),
		kgo.OnPartitionsLost(func(_ context.Context, _ *kgo.Client, lost map[string][]int32) {
			coord.drop(lost)
		}),
	)
	return consOpts
}

// SubscribeDelivery starts a Kafka Consumer Group loop with contiguous out-of-order offset commit,
// rebalance offset flushing, bounded Nak retries, and automatic DLQ routing.
func (b *KafkaBus) SubscribeDelivery(ctx context.Context, topic string, bufferSize int) (<-chan *Delivery, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if bufferSize <= 0 {
		bufferSize = 256
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, errors.New("kafka: bus closed")
	}
	b.mu.Unlock()

	wireTopic := b.fullTopic(topic)
	coord := newOffsetCoordinator()
	consOpts := b.buildConsumerOpts(wireTopic, coord)

	cl, err := kgo.NewClient(consOpts...)
	if err != nil {
		return nil, fmt.Errorf("kafka create consumer (%s/%s): %w", b.cfg.ConsumerGroup, wireTopic, err)
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		cl.Close()
		return nil, errors.New("kafka: bus closed")
	}
	b.mu.Unlock()

	out := make(chan *Delivery, bufferSize)
	loopCtx, loopCancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-b.stopCh:
			loopCancel()
		case <-loopCtx.Done():
		}
	}()

	var (
		retryMu  sync.Mutex
		stopping bool
		retryWG  sync.WaitGroup
	)
	scheduleAsync := func(fn func()) bool {
		retryMu.Lock()
		if stopping || loopCtx.Err() != nil {
			retryMu.Unlock()
			return false
		}
		retryWG.Add(1)
		retryMu.Unlock()
		go func() {
			defer retryWG.Done()
			fn()
		}()
		return true
	}

	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		defer func() {
			retryMu.Lock()
			stopping = true
			retryMu.Unlock()
			loopCancel()
			retryWG.Wait()
			// Flush all contiguous completed offsets cleanly before closing consumer.
			cctx, ccancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = cl.CommitMarkedOffsets(cctx)
			ccancel()
			cl.Close()
			close(out)
		}()

		scheduleDLQ := func(rec *kgo.Record, pt *partitionTracker, slot *trackedOffset, attempt int) {
			scheduleAsync(func() {
				backoff := 500 * time.Millisecond
				for {
					t := time.NewTimer(backoff)
					select {
					case <-loopCtx.Done():
						t.Stop()
						return
					case <-t.C:
					}
					if pt.isRevoked() || loopCtx.Err() != nil {
						return
					}
					if derr := b.publishToDLQ(rec, attempt); derr == nil {
						if high := pt.complete(slot); high != nil && !pt.isRevoked() {
							cl.MarkCommitRecords(high)
						}
						return
					}
					if backoff < 15*time.Second {
						backoff *= 2
					}
				}
			})
		}

		var makeDelivery func(rec *kgo.Record, decoded any, pt *partitionTracker, slot *trackedOffset, attempt int) *Delivery
		makeDelivery = func(rec *kgo.Record, decoded any, pt *partitionTracker, slot *trackedOffset, attempt int) *Delivery {
			msgID := ""
			for _, h := range rec.Headers {
				if strings.EqualFold(h.Key, "x-event-id") {
					msgID = string(h.Value)
					break
				}
			}
			return NewDelivery(
				topic,
				msgID,
				decoded,
				func() error {
					if pt.isRevoked() {
						return nil
					}
					metrics.Default.BusAcked.Add(1)
					if high := pt.complete(slot); high != nil && !pt.isRevoked() {
						cl.MarkCommitRecords(high)
					}
					return nil
				},
				func(delay time.Duration) error {
					metrics.Default.BusNaked.Add(1)
					// If shutting down or partition revoked, leave offset uncommitted for immediate handoff.
					if pt.isRevoked() || loopCtx.Err() != nil {
						return nil
					}
					if attempt >= b.cfg.MaxRetries {
						// Commit source offset only once DLQ write succeeds; retry DLQ async on transient errors
						// so a temporary broker blip never wedges the partition high-watermark forever.
						if derr := b.publishToDLQ(rec, attempt); derr != nil {
							scheduleDLQ(rec, pt, slot, attempt)
							return derr
						}
						if high := pt.complete(slot); high != nil && !pt.isRevoked() {
							cl.MarkCommitRecords(high)
						}
						return nil
					}
					if delay <= 0 {
						delay = 500 * time.Millisecond
					}
					scheduleAsync(func() {
						t := time.NewTimer(delay)
						defer t.Stop()
						select {
						case <-loopCtx.Done():
							return
						case <-t.C:
						}
						if pt.isRevoked() || loopCtx.Err() != nil {
							return
						}
						// Re-decode from raw Kafka bytes so in-place mutations from earlier attempts never leak.
						fresh := decodeTopicPayload(topic, rec.Value)
						if fresh == nil {
							if derr := b.publishToDLQ(rec, attempt+1); derr == nil {
								if high := pt.complete(slot); high != nil && !pt.isRevoked() {
									cl.MarkCommitRecords(high)
								}
							} else {
								scheduleDLQ(rec, pt, slot, attempt+1)
							}
							return
						}
						nextDeliv := makeDelivery(rec, fresh, pt, slot, attempt+1)
						select {
						case out <- nextDeliv:
						case <-loopCtx.Done():
						}
					})
					return nil
				},
				// Kafka consumer heartbeats run automatically in franz-go; InProgress is a clean no-op.
				func() error { return nil },
			)
		}

		maxInFlight := max(1024, bufferSize*4)
		for {
			// Backpressure: pause polling when an earlier unsettled offset holds too many tracked records in memory.
			if coord.inFlight() >= maxInFlight {
				cl.AllowRebalance()
				select {
				case <-loopCtx.Done():
					return
				case <-time.After(50 * time.Millisecond):
				}
				continue
			}
			fetches := cl.PollRecords(loopCtx, bufferSize)
			if loopCtx.Err() != nil {
				cl.AllowRebalance()
				return
			}
			if errs := fetches.Errors(); len(errs) > 0 {
				for _, fe := range errs {
					if !errors.Is(fe.Err, context.Canceled) {
						fmt.Fprintf(os.Stderr, "[kafka] poll error %s[%d]: %v\n", fe.Topic, fe.Partition, fe.Err)
					}
				}
			}

			iter := fetches.RecordIter()
			for !iter.Done() {
				rec := iter.Next()
				pt, slot := coord.track(rec)
				decoded := decodeTopicPayload(topic, rec.Value)
				if decoded == nil {
					if derr := b.publishToDLQ(rec, 1); derr == nil {
						if high := pt.complete(slot); high != nil && !pt.isRevoked() {
							cl.MarkCommitRecords(high)
						}
					} else {
						scheduleDLQ(rec, pt, slot, 1)
					}
					continue
				}
				deliv := makeDelivery(rec, decoded, pt, slot, 1)
				select {
				case out <- deliv:
				case <-loopCtx.Done():
					cl.AllowRebalance()
					return
				}
			}
			cl.AllowRebalance()
		}
	}()

	return out, nil
}

// Subscribe satisfies legacy Bus consumers by auto-acknowledging deliveries pulled from Kafka.
func (b *KafkaBus) Subscribe(topic string, bufferSize int) (<-chan any, error) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-b.stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	dch, err := b.SubscribeDelivery(ctx, topic, bufferSize)
	if err != nil {
		cancel()
		return nil, err
	}
	out := make(chan any, max(16, bufferSize))
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		defer cancel()
		defer close(out)
		for d := range dch {
			select {
			case out <- d.Payload:
				_ = d.Ack()
			case <-b.stopCh:
				return
			}
		}
	}()
	return out, nil
}

func (b *KafkaBus) CloseTopic(_ string) error {
	return nil
}

// Close flushes committed offsets, stops all consumer loops cleanly, and closes the Kafka producer.
func (b *KafkaBus) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	close(b.stopCh)
	b.mu.Unlock()

	b.wg.Wait()
	if b.prod != nil {
		b.prod.Close()
	}
	return nil
}
