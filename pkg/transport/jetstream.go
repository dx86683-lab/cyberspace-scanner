package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/metrics"
)

// JetStreamConfig configures the pure-Go NATS JetStream durable at-least-once Bus.
type JetStreamConfig struct {
	NATS         NATSConfig
	StreamName   string        // default "CYBERSPACE"
	ConsumerName string        // durable consumer prefix (defaults to NATS.QueueGroup or "scanner")
	Storage      string        // "file" (default) | "memory"
	MaxAge       time.Duration // default 7 * 24h
	MaxBytes     int64         // default 4 GiB
	Replicas     int           // default 1
	AckWait      time.Duration // default 60s
	MaxDeliver   int           // default 5
	PullBatch    int           // default 32
	PullExpires  time.Duration // default 3s
}

// JetStreamBus implements DeliveryBus over pure-Go NATS JetStream wire API ($JS.API.*)
// with zero external dependencies:
//   - Auto-provisions the durable CYBERSPACE stream over all 4 pipeline subjects
//   - Publishes via HPUB with Nats-Msg-Id deduplication and synchronous PubAck durability confirmation
//   - Consumes via durable Pull Consumers with explicit per-message +ACK / -NAK / +WPI (InProgress)
//   - Gracefully NAKs undelivered prefetched messages on shutdown so peer replicas take over immediately
type JetStreamBus struct {
	nats   *NATSBus
	cfg    JetStreamConfig
	stopCh chan struct{}
	once   sync.Once
	wg     sync.WaitGroup
}

type jsAPIError struct {
	Code        int    `json:"code"`
	ErrCode     int    `json:"err_code"`
	Description string `json:"description"`
}

func (e *jsAPIError) Error() string {
	return fmt.Sprintf("jetstream error %d/%d: %s", e.Code, e.ErrCode, e.Description)
}

type jsPubAck struct {
	Stream    string      `json:"stream"`
	Seq       uint64      `json:"seq"`
	Duplicate bool        `json:"duplicate,omitempty"`
	Error     *jsAPIError `json:"error,omitempty"`
}

// NewJetStreamBus connects to a JetStream-enabled NATS server and auto-provisions the durable stream.
func NewJetStreamBus(cfg JetStreamConfig) (*JetStreamBus, error) {
	nb, err := NewNATSBusWithConfig(cfg.NATS)
	if err != nil {
		return nil, err
	}
	jsb, err := AttachJetStream(nb, cfg)
	if err != nil {
		_ = nb.Close()
		return nil, err
	}
	return jsb, nil
}

// NewNATSOrJetStreamBus connects to NATS and upgrades automatically to JetStreamBus when enabled and
// supported by the broker (nats-server -js). If requireJS is true and the broker does not support
// JetStream, it returns an error instead of falling back to Core NATS.
func NewNATSOrJetStreamBus(cfg JetStreamConfig, useJetStream, requireJS bool) (Bus, bool, error) {
	nb, err := NewNATSBusWithConfig(cfg.NATS)
	if err != nil {
		return nil, false, err
	}
	if !useJetStream {
		return nb, false, nil
	}
	if !nb.JetStreamSupported() {
		if requireJS {
			_ = nb.Close()
			return nil, false, errors.New("nats broker does not advertise JetStream support (start nats-server with -js)")
		}
		fmt.Fprintf(os.Stderr, "[nats] warn: broker %s does not advertise JetStream (-js); falling back to Core NATS\n", cfg.NATS.Addr)
		return nb, false, nil
	}
	jsb, err := AttachJetStream(nb, cfg)
	if err != nil {
		if requireJS {
			_ = nb.Close()
			return nil, false, err
		}
		fmt.Fprintf(os.Stderr, "[nats] warn: JetStream stream init failed (%v); falling back to Core NATS\n", err)
		return nb, false, nil
	}
	return jsb, true, nil
}

// AttachJetStream wraps an already-connected NATSBus with JetStream stream provisioning and Pull Consumers.
func AttachJetStream(nb *NATSBus, cfg JetStreamConfig) (*JetStreamBus, error) {
	if nb == nil {
		return nil, errors.New("jetstream: nil NATSBus")
	}
	if strings.TrimSpace(cfg.StreamName) == "" {
		cfg.StreamName = "CYBERSPACE"
	}
	if strings.TrimSpace(cfg.ConsumerName) == "" {
		if nb.cfg.QueueGroup != "" {
			cfg.ConsumerName = nb.cfg.QueueGroup
		} else {
			cfg.ConsumerName = "scanner"
		}
	}
	if cfg.Storage == "" {
		cfg.Storage = "file"
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = 7 * 24 * time.Hour
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 4 << 30 // 4 GiB
	}
	if cfg.Replicas <= 0 {
		cfg.Replicas = 1
	}
	if cfg.AckWait <= 0 {
		cfg.AckWait = 60 * time.Second
	}
	if cfg.MaxDeliver <= 0 {
		cfg.MaxDeliver = 5
	}
	if cfg.PullBatch <= 0 {
		cfg.PullBatch = 32
	}
	if cfg.PullExpires <= 0 {
		cfg.PullExpires = 3 * time.Second
	}

	b := &JetStreamBus{
		nats:   nb,
		cfg:    cfg,
		stopCh: make(chan struct{}),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := b.ensureStream(ctx); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *JetStreamBus) validateExistingStream(payload []byte) (bool, error) {
	var info struct {
		Error  *jsAPIError `json:"error,omitempty"`
		Config *struct {
			Subjects []string `json:"subjects"`
			Storage  string   `json:"storage"`
		} `json:"config,omitempty"`
	}
	if err := json.Unmarshal(payload, &info); err != nil {
		return false, err
	}
	if info.Error != nil {
		return false, nil
	}
	// Strictly require stream config metadata with matching storage durability and required subjects (BU-06).
	if info.Config == nil || len(info.Config.Subjects) == 0 {
		return false, fmt.Errorf("jetstream stream %s returned missing config or empty subjects", b.cfg.StreamName)
	}
	if b.cfg.Storage == "file" && !strings.EqualFold(strings.TrimSpace(info.Config.Storage), "file") {
		return false, fmt.Errorf("jetstream stream %s storage=%q; file storage required", b.cfg.StreamName, info.Config.Storage)
	}
	required := []string{TopicScanTasks, TopicScanDiscovered, TopicScanProbed, TopicAssetEvents, TopicScanCancel}
	for _, req := range required {
		covered := false
		for _, sub := range info.Config.Subjects {
			if natsSubjectCovers(sub, req) {
				covered = true
				break
			}
		}
		if !covered {
			return false, fmt.Errorf("jetstream stream %s missing required subject %q (configured: %v)",
				b.cfg.StreamName, req, info.Config.Subjects)
		}
	}
	return true, nil
}

func natsSubjectCovers(pattern, subject string) bool {
	if pattern == subject || pattern == ">" {
		return true
	}
	if strings.HasSuffix(pattern, ".>") {
		prefix := strings.TrimSuffix(pattern, ">")
		return strings.HasPrefix(subject, prefix)
	}
	pParts := strings.Split(pattern, ".")
	sParts := strings.Split(subject, ".")
	if len(pParts) != len(sParts) {
		return false
	}
	for i := range pParts {
		if pParts[i] != "*" && pParts[i] != sParts[i] {
			return false
		}
	}
	return true
}

func (b *JetStreamBus) ensureStream(ctx context.Context) error {
	infoSubj := "$JS.API.STREAM.INFO." + b.cfg.StreamName
	resp, err := b.nats.requestRaw(ctx, infoSubj, nil, nil)
	if err == nil && resp != nil {
		exists, verr := b.validateExistingStream(resp.Payload)
		if verr != nil {
			return verr
		}
		if exists {
			return nil
		}
	}

	createReq := map[string]any{
		"name":         b.cfg.StreamName,
		"subjects":     []string{TopicScanTasks, TopicScanDiscovered, TopicScanProbed, TopicAssetEvents, TopicScanCancel},
		"retention":    "limits",
		"storage":      b.cfg.Storage,
		"max_age":      b.cfg.MaxAge.Nanoseconds(),
		"max_bytes":    b.cfg.MaxBytes,
		"discard":      "old",
		"num_replicas": b.cfg.Replicas,
	}
	reqBytes, _ := json.Marshal(createReq)
	createSubj := "$JS.API.STREAM.CREATE." + b.cfg.StreamName
	cresp, err := b.nats.requestRaw(ctx, createSubj, nil, reqBytes)
	if err != nil {
		return fmt.Errorf("jetstream create stream %s: %w", b.cfg.StreamName, err)
	}
	var out struct {
		Error *jsAPIError `json:"error,omitempty"`
	}
	if err := json.Unmarshal(cresp.Payload, &out); err != nil {
		return fmt.Errorf("jetstream decode stream create response: %w", err)
	}
	if out.Error != nil {
		// Only tolerate concurrent stream-already-exists (err_code 10058) after re-verifying the existing stream.
		if out.Error.ErrCode == 10058 {
			if r2, e2 := b.nats.requestRaw(ctx, infoSubj, nil, nil); e2 == nil && r2 != nil {
				exists, verr := b.validateExistingStream(r2.Payload)
				if verr != nil {
					return verr
				}
				if exists {
					return nil
				}
			}
		}
		return fmt.Errorf("jetstream create stream %s: %w", b.cfg.StreamName, out.Error)
	}
	return nil
}

func sanitizeDurableName(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('_')
		}
	}
	out := strings.Trim(sb.String(), "_")
	if out == "" {
		return "scanner"
	}
	return out
}

func (b *JetStreamBus) ensureConsumer(ctx context.Context, topic, durable string) error {
	createReq := map[string]any{
		"stream_name": b.cfg.StreamName,
		"config": map[string]any{
			"durable_name":   durable,
			"filter_subject": topic,
			"ack_policy":     "explicit",
			"ack_wait":       b.cfg.AckWait.Nanoseconds(),
			"max_deliver":    b.cfg.MaxDeliver,
			"deliver_policy": "all",
			"replay_policy":  "instant",
		},
	}
	reqBytes, _ := json.Marshal(createReq)
	subj := fmt.Sprintf("$JS.API.CONSUMER.DURABLE.CREATE.%s.%s", b.cfg.StreamName, durable)
	resp, err := b.nats.requestRaw(ctx, subj, nil, reqBytes)
	if err != nil {
		return fmt.Errorf("jetstream create consumer %s/%s: %w", b.cfg.StreamName, durable, err)
	}
	var out struct {
		Error *jsAPIError `json:"error,omitempty"`
	}
	if err := json.Unmarshal(resp.Payload, &out); err != nil {
		return fmt.Errorf("jetstream decode consumer create response: %w", err)
	}
	if out.Error != nil {
		// BU-06: On "already exists", verify the existing durable consumer actually matches our filter_subject & ack_policy!
		if out.Error.Code == 400 && strings.Contains(strings.ToLower(out.Error.Description), "already exists") {
			infoSubj := fmt.Sprintf("$JS.API.CONSUMER.INFO.%s.%s", b.cfg.StreamName, durable)
			if iresp, ierr := b.nats.requestRaw(ctx, infoSubj, nil, nil); ierr == nil && iresp != nil {
				var cinfo struct {
					Error  *jsAPIError `json:"error,omitempty"`
					Config *struct {
						FilterSubject string `json:"filter_subject"`
						AckPolicy     string `json:"ack_policy"`
					} `json:"config,omitempty"`
				}
				if json.Unmarshal(iresp.Payload, &cinfo) == nil && cinfo.Error == nil && cinfo.Config != nil {
					if cinfo.Config.FilterSubject == topic && strings.EqualFold(cinfo.Config.AckPolicy, "explicit") {
						return nil
					}
					return fmt.Errorf("jetstream consumer %s/%s incompatible config (filter=%q ack=%q; want filter=%q ack=explicit)",
						b.cfg.StreamName, durable, cinfo.Config.FilterSubject, cinfo.Config.AckPolicy, topic)
				}
			}
		}
		return fmt.Errorf("jetstream create consumer %s/%s: %w", b.cfg.StreamName, durable, out.Error)
	}
	return nil
}

// Publish persists payload durably into JetStream with optional Nats-Msg-Id deduplication
// and blocks until the broker returns a PubAck confirming storage.
func (b *JetStreamBus) Publish(ctx context.Context, topic string, payload any) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var hdrs map[string]string
	if idp, ok := payload.(MessageIDProvider); ok {
		if id := idp.DeduplicationID(); id != "" {
			hdrs = map[string]string{"Nats-Msg-Id": id}
		}
	}
	pubCtx := ctx
	if pubCtx == nil {
		var cancel context.CancelFunc
		pubCtx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
	} else if _, hasDeadline := pubCtx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		pubCtx, cancel = context.WithTimeout(pubCtx, 5*time.Second)
		defer cancel()
	}
	resp, err := b.nats.requestRaw(pubCtx, topic, hdrs, data)
	if err != nil {
		metrics.Default.BusPublishErrors.Add(1)
		return fmt.Errorf("jetstream publish %s: %w", topic, err)
	}
	var ack jsPubAck
	if err := json.Unmarshal(resp.Payload, &ack); err != nil {
		metrics.Default.BusPublishErrors.Add(1)
		return fmt.Errorf("jetstream decode puback %s: %w", topic, err)
	}
	if ack.Error != nil {
		metrics.Default.BusPublishErrors.Add(1)
		return fmt.Errorf("jetstream puback %s: %w", topic, ack.Error)
	}
	return nil
}

// SubscribeDelivery starts a durable Pull Consumer loop delivering messages with explicit Ack/Nak/InProgress.
func (b *JetStreamBus) SubscribeDelivery(ctx context.Context, topic string, bufferSize int) (<-chan *Delivery, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if bufferSize <= 0 {
		bufferSize = b.cfg.PullBatch * 2
	}
	durable := sanitizeDurableName(b.cfg.ConsumerName + "_" + topic)
	initCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	err := b.ensureConsumer(initCtx, topic, durable)
	cancel()
	if err != nil {
		return nil, err
	}

	inbox := b.nats.newInbox()
	batch := b.cfg.PullBatch
	if bufferSize < batch {
		batch = bufferSize
	}
	if batch <= 0 {
		batch = 1
	}
	sid, rawCh, err := b.nats.subscribeRaw(inbox, batch*2, 0)
	if err != nil {
		return nil, err
	}

	out := make(chan *Delivery, bufferSize)
	nextSubj := fmt.Sprintf("$JS.API.CONSUMER.MSG.NEXT.%s.%s", b.cfg.StreamName, durable)
	nextReq, _ := json.Marshal(map[string]any{
		"batch":   batch,
		"expires": b.cfg.PullExpires.Nanoseconds(),
	})

	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		sendAck := func(reply string, body []byte) error {
			if reply == "" {
				return nil
			}
			actx, acancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer acancel()
			return b.nats.publishRaw(actx, reply, "", nil, body)
		}
		defer func() {
			b.nats.unsubscribeRaw(sid)
			// Drain and NAK any buffered messages left in rawCh so peers redeliver immediately.
			for {
				select {
				case raw, ok := <-rawCh:
					if !ok {
						goto drained
					}
					if raw != nil && raw.Reply != "" && raw.StatusCode == 0 {
						_ = sendAck(raw.Reply, []byte("-NAK"))
					}
				default:
					goto drained
				}
			}
		drained:
			close(out)
		}()

		for {
			select {
			case <-ctx.Done():
				return
			case <-b.stopCh:
				return
			default:
			}

			if err := b.nats.publishRaw(ctx, nextSubj, inbox, nil, nextReq); err != nil {
				select {
				case <-ctx.Done():
					return
				case <-b.stopCh:
					return
				case <-time.After(300 * time.Millisecond):
					continue
				}
			}

			received := 0
			batchTimer := time.NewTimer(b.cfg.PullExpires + time.Second)
			for received < batch {
				select {
				case <-ctx.Done():
					batchTimer.Stop()
					return
				case <-b.stopCh:
					batchTimer.Stop()
					return
				case <-batchTimer.C:
					received = batch // pull timed out on wire; re-issue pull
				case raw, ok := <-rawCh:
					if !ok {
						batchTimer.Stop()
						return
					}
					if raw.StatusCode == 408 || raw.StatusCode == 404 {
						received = batch // normal idle batch expiration
						continue
					}
					if raw.StatusCode == 409 {
						// Consumer metadata changed or deleted; re-ensure consumer and retry.
						rctx, rcancel := context.WithTimeout(ctx, 3*time.Second)
						_ = b.ensureConsumer(rctx, topic, durable)
						rcancel()
						received = batch
						continue
					}
					if raw.StatusCode == 100 && len(raw.Payload) == 0 {
						continue // idle heartbeat
					}
					received++
					decoded := decodeTopicPayload(topic, raw.Payload)
					if decoded == nil {
						// Poison/unparseable payload: acknowledge so it does not spin forever.
						_ = sendAck(raw.Reply, []byte("+TERM"))
						continue
					}
					replySubj := raw.Reply
					msgID := ""
					if raw.Headers != nil {
						msgID = raw.Headers["nats-msg-id"]
					}
					deliv := NewDelivery(
						topic,
						msgID,
						decoded,
						func() error {
							metrics.Default.BusAcked.Add(1)
							return sendAck(replySubj, []byte("+ACK"))
						},
						func(delay time.Duration) error {
							metrics.Default.BusNaked.Add(1)
							if delay > 0 {
								return sendAck(replySubj, []byte(fmt.Sprintf(`-NAK {"delay":%d}`, delay.Nanoseconds())))
							}
							return sendAck(replySubj, []byte("-NAK"))
						},
						func() error {
							return sendAck(replySubj, []byte("+WPI"))
						},
					)
					select {
					case out <- deliv:
					case <-ctx.Done():
						_ = deliv.Nak(0)
						batchTimer.Stop()
						return
					case <-b.stopCh:
						_ = deliv.Nak(0)
						batchTimer.Stop()
						return
					}
				}
			}
			batchTimer.Stop()
		}
	}()

	return out, nil
}

// Subscribe satisfies legacy Bus consumers by pulling from JetStream and acknowledging upon delivery.
func (b *JetStreamBus) Subscribe(topic string, bufferSize int) (<-chan any, error) {
	if topic == TopicScanCancel {
		// CT-05: Fan-out cancel broadcasts immediately to every worker via underlying NATS pub/sub.
		return b.nats.Subscribe(topic, bufferSize)
	}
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
				_ = d.Nak(0)
				return
			}
		}
	}()
	return out, nil
}

func (b *JetStreamBus) CloseTopic(_ string) error {
	return nil
}

// Close stops all active Pull Consumers (NAKing any unconsumed prefetched deliveries)
// and cleanly closes the underlying NATS connection.
func (b *JetStreamBus) Close() error {
	b.once.Do(func() {
		close(b.stopCh)
	})
	b.wg.Wait()
	return b.nats.Close()
}
