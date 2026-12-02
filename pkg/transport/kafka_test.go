package transport

import (
	"testing"

	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestKafkaPartitionTrackerContiguousOutOfOrderCommit(t *testing.T) {
	oc := newOffsetCoordinator()
	r100 := &kgo.Record{Topic: TopicScanDiscovered, Partition: 2, Offset: 100}
	r101 := &kgo.Record{Topic: TopicScanDiscovered, Partition: 2, Offset: 101}
	r102 := &kgo.Record{Topic: TopicScanDiscovered, Partition: 2, Offset: 102}
	r103 := &kgo.Record{Topic: TopicScanDiscovered, Partition: 2, Offset: 103}

	pt, s100 := oc.track(r100)
	_, s101 := oc.track(r101)
	_, s102 := oc.track(r102)
	_, s103 := oc.track(r103)

	// Out-of-order completion of 102 and 103 MUST NOT commit ahead of unfinished 100/101.
	if got := pt.complete(s102); got != nil {
		t.Fatalf("expected nil commit when 100/101 still in-flight, got offset=%d", got.Offset)
	}
	if got := pt.complete(s103); got != nil {
		t.Fatalf("expected nil commit when 100/101 still in-flight, got offset=%d", got.Offset)
	}

	// Completing 100 advances contiguous watermark strictly to 100.
	if got := pt.complete(s100); got == nil || got.Offset != 100 {
		t.Fatalf("expected commit at offset 100, got %+v", got)
	}

	// Completing 101 leaps contiguous watermark all the way to 103 (draining 101, 102, 103).
	if got := pt.complete(s101); got == nil || got.Offset != 103 {
		t.Fatalf("expected leap commit at offset 103, got %+v", got)
	}

	// Revocation cleans up partition entry cleanly.
	oc.drop(map[string][]int32{TopicScanDiscovered: {2}})
	oc.mu.Lock()
	remaining := len(oc.partitions)
	oc.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 tracked partitions after revoke drop, got %d", remaining)
	}
}

func TestKafkaPartitionKeyAndBaseOptsValidation(t *testing.T) {
	kTask := string(kafkaPartitionKey(&schema.ScanTask{TaskID: "t1", ShardID: 3}))
	if kTask != "t1:3" {
		t.Fatalf("unexpected ScanTask key: %q", kTask)
	}
	kHit := string(kafkaPartitionKey(&schema.DiscoveryHit{IP: "203.0.113.5", Port: 443}))
	if kHit != "203.0.113.5:443" {
		t.Fatalf("unexpected DiscoveryHit key: %q", kHit)
	}
	kAsset := string(kafkaPartitionKey(&schema.AssetRecord{IP: "203.0.113.5", Port: 443, Transport: "tcp", SNI: "App.Test."}))
	if kAsset != "203.0.113.5:443/tcp/app.test" {
		t.Fatalf("unexpected canonical AssetRecord key: %q", kAsset)
	}

	// Unsupported SASL mechanism must fail cleanly.
	if _, err := buildKafkaBaseOpts(KafkaConfig{
		Brokers:       []string{"127.0.0.1:9092"},
		Username:      "alice",
		Password:      "secret",
		SASLMechanism: "bogus",
	}); err == nil {
		t.Fatal("expected error for unsupported SASL mechanism")
	}
	// Valid SASL/TLS configs compile cleanly.
	for _, mech := range []string{"plain", "scram256", "scram512"} {
		if _, err := buildKafkaBaseOpts(KafkaConfig{
			Brokers:       []string{"127.0.0.1:9092"},
			Username:      "alice",
			Password:      "secret",
			SASLMechanism: mech,
			UseTLS:        true,
		}); err != nil {
			t.Fatalf("buildKafkaBaseOpts(%s): %v", mech, err)
		}
	}

	// Verify consumer kgo.Opt combination passes franz-go cfg.validate() (catches mutually exclusive options like DisableAutoCommit+AutoCommitMarks).
	cfg := KafkaConfig{Brokers: []string{"127.0.0.1:9092"}, ConsumerGroup: "scanner-test"}
	baseOpts, err := buildKafkaBaseOpts(cfg)
	if err != nil {
		t.Fatalf("buildKafkaBaseOpts: %v", err)
	}
	kb := &KafkaBus{cfg: cfg, baseOpts: baseOpts}
	cl, err := kgo.NewClient(kb.buildConsumerOpts(TopicScanProbed, newOffsetCoordinator())...)
	if err != nil {
		t.Fatalf("kgo.NewClient consumer options validation failed: %v", err)
	}
	cl.Close()

	// CT-05 / BU-07: TopicScanCancel subscribers MUST receive distinct per-subscriber consumer groups for fan-out.
	g1 := kb.consumerGroupForWireTopic(kb.fullTopic(TopicScanCancel))
	g2 := kb.consumerGroupForWireTopic(kb.fullTopic(TopicScanCancel))
	if g1 == kb.cfg.ConsumerGroup || g2 == kb.cfg.ConsumerGroup || g1 == g2 {
		t.Fatalf("expected unique fan-out cancel consumer groups, got g1=%q g2=%q base=%q", g1, g2, kb.cfg.ConsumerGroup)
	}
	if gp := kb.consumerGroupForWireTopic(kb.fullTopic(TopicScanProbed)); gp != kb.cfg.ConsumerGroup {
		t.Fatalf("expected work topic to retain shared consumer group %q, got %q", kb.cfg.ConsumerGroup, gp)
	}
}
