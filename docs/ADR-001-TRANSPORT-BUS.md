# ADR-001: Durable At-Least-Once Transport Bus (`DeliveryBus` + Pure-Go NATS JetStream)

- **Status**: Accepted & Implemented
- **Scope**: `pkg/transport`, `pkg/schema`, `pkg/storage`, `internal/{discovery,prober,enricher,control}`
- **Addresses Audit Items**: `BU-01`, `BU-02`, `BU-03`, `BU-04`, `BU-06`, `BU-11`, `BU-12`

## Context

Cyberspace Scanner operates in two distinct deployment modes:
1. **Single-Binary All-in-One (`--role=all`)**: Runs discovery -> prober -> enricher -> storage inside one process over `InMemBus` (bounded Go channels) with zero external services.
2. **Distributed Multi-Node (`--role=control|discovery|prober|enricher`)**: Connects independent horizontally-scaled workers over a message broker across 4 subjects: `scan.tasks`, `scan.discovered`, `scan.probed`, `asset.events`.

Previously, distributed mode used Core NATS fire-and-forget `PUB`/`SUB` without persistence, acknowledgements, or idempotent event keys—risking silent message drops under backpressure, lost assets on worker crash/storage blips, and duplicate events on redelivery.

## Decision

### 1. Zero-Overhead Single-Node Preservation (`--role=all`)
`InMemBus` remains the default single-node bus with **zero extra goroutines, zero wrapper allocations, and zero broker dependencies**. Workers detect durable acknowledgement support via an optional `DeliveryBus` extension interface (`SubscribeDelivery(ctx, topic, bufferSize) (<-chan *Delivery, error)`).

### 2. Explicit Per-Message Acknowledgement & Idempotency Contract (`BU-12`)
- `transport.Delivery` provides idempotent `Ack()`, `Nak(delay...)`, and `InProgress()` hooks.
- `transport.MessageIDProvider` allows payloads (`schema.AssetEvent`) to supply deterministic deduplication keys (`EventID`), automatically transmitted via `Nats-Msg-Id` (or Kafka idempotency headers in future backends).
- End-to-end persistence contract:
  - **Discovery**: sends periodic `InProgress()` heartbeats while scanning, `Ack()` on completion, `Nak()` on failure/cancellation.
  - **Prober**: `Ack()`s `scan.discovered` only after publishing `AssetRecord` to `scan.probed` succeeds; extends `AckWait` via `InProgress()` if a probe exceeds 20s.
  - **Enricher**: `Ack()`s `scan.probed` only after `Store.SaveAsset` and `Store.SaveEvent` succeed; `Nak(2s)` on transient storage errors.
  - **Storage & Control**: `OpenSearchStore.SaveEvent` indexes with deterministic `_id = event.EnsureEventID()`; `LiteStore` & `SearchServer.AppendEvent` deduplicate by `EventID` with bounded memory; `AssetRecord.Key()` canonicalization + monotonic `ProbedAt` prevents stale/unknown overwrites.

### 3. Pure-Go NATS JetStream Default (`pkg/transport/jetstream.go`)
- Chosen over hard-requiring Kafka as the default distributed broker because:
  - `scan.discovered -> prober` has heavy long-tail latency variance (50ms SSH vs 15–30s slow HTTPS+JARM+SAN). JetStream durable Pull Consumers provide **per-message Ack/Nak/InProgress** without Kafka's partition head-of-line blocking or rebalance churn.
  - NATS runs in ~20–30 MB RAM and supports edge Leaf Nodes for distributed vantage points.
  - JetStream's control/data plane (`$JS.API.STREAM.CREATE`, `CONSUMER.DURABLE.CREATE`, `MSG.NEXT`, `HPUB`/`HMSG`, `+ACK`/`-NAK`/`+WPI`) speaks plain NATS frames, enabling a **100% pure-Go implementation with zero new external dependencies in `go.mod`** and preserving `CGO_ENABLED=0` 3-platform builds.
- Auto-detected via NATS `INFO {"jetstream":true}` (`--nats-jetstream=true` default, `--nats-jetstream-required` fail-closed in production Compose).

### 4. Pure-Go Apache Kafka / Redpanda Backend (`pkg/transport/kafka.go`)
- Implemented alongside JetStream over the exact same `DeliveryBus` contract using 100% pure-Go **`twmb/franz-go`** (`CGO_ENABLED=0` preserved for Linux/macOS/Windows static builds):
  - **Auto-Topic Provisioning (`kadm`)**: idempotently creates `scan.tasks`, `scan.discovered`, `scan.probed`, `asset.events`, and `scan.dlq` (default 12 partitions, 7-day retention).
  - **Compression & Durability**: Zstd/LZ4/Gzip batch compression + `RequiredAcks(AllISRAcks)` synchronous `ProduceSync`, keying `DiscoveryHit` by `IP:Port` (even partition spread) and `AssetRecord`/`AssetEvent` by canonical `AssetRecord.Key()` (strict per-asset ordering).
  - **Contiguous High-Watermark Per-Partition Offset Tracker**: concurrent prober/enricher workers can finish and `Ack()` out of order without ever committing past an unfinished earlier offset in the same partition; `OnPartitionsRevoked` flushes committed marks cleanly on rebalance.
  - **Bounded `Nak` Retry + Dead Letter Queue**: failed records retry up to `MaxRetries` (default 3) before routing to `scan.dlq` with diagnostic headers so poison records never stall a partition.
  - **Deployment**: `--transport=kafka --kafka-brokers=...` (with SASL PLAIN/SCRAM-SHA-256/SCRAM-SHA-512 & TLS) and turnkey KRaft Compose at `deploy/docker-compose.kafka.yml`.
