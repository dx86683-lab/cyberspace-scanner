# Cyberspace Scanner

Clean-room, **Apache-2.0**, pure-Go (`CGO_ENABLED=0`, zero external dependencies) cyberspace asset mapping and protocol probing engine designed for both **intranet asset discovery** and **Internet-wide intelligence scanning**.

See [docs/SOURCE_CODE_GUIDE.md](docs/SOURCE_CODE_GUIDE.md) for the complete source code & architecture guide (ZH), [docs/HIGH_PERFORMANCE_GUIDE.md](docs/HIGH_PERFORMANCE_GUIDE.md) for the fingerprint engine & probe high-performance internals guide (ZH), [docs/DESIGN.md](docs/DESIGN.md) for the V2 architecture RFC, and [CHANGELOG.md](CHANGELOG.md) for release highlights.

---

## Key Features

- **Zero CGo / Zero AGPL**: Compiles to a single ~18 MB static binary (`CGO_ENABLED=0`), strictly 5 pure-Go direct dependencies (`zcrypto`, `zlint/v3`, `x/text`, `twmb/franz-go`, `twmb/franz-go/pkg/kadm`).
- **Dual Deployment Modes**:
  - **Single-Binary (`--role=all`)**: Zero broker dependencies; bounded in-memory RingBuffer + JSONL lite store + durable `--state-file` control-plane persistence.
  - **Distributed (`--role=discovery|prober|enricher|control`)**: Horizontally scalable workers over explicit-ACK **NATS JetStream** or pure-Go **Apache Kafka / Redpanda** (`--transport=nats|kafka`) with `--control-url` heartbeats + OpenSearch/ES 8 multi-shard bulk storage & monthly history templates.
- **Zero-Alloc Stateless Discovery & Academic SOTA (`pkg/netengine`, `internal/discovery`)**: Pure-Go Linux `AF_PACKET` SYN-Cookie engine with zero-extra-packet passive **`p0f/JA4TS`** OS & tarpit fingerprinting, async decoupled stateless UDP, BlackRock Feistel sharding, dual-stack 128-bit `PrefixTrie` opt-out exclusions, **SIGCOMM '22 GPS-Lite** predictive 65K port scanning (`--gps-history`), and **6Tree/6Hit UCB1 + Gasser IMC '18** aliased `/64` IPv6 target generation (`--ipv6-seeds`).
- **LZR + Dual-Layer Protocol Probing**: Stage A LZR non-standard port pre-classifier & fake-port circuit breaker + Stage B Go `StatefulProbe` plugins (including pure-Go **RFC 9001 TLS-in-QUIC**, Kerberos, IKEv2, WireGuard, OpenVPN, S7/Modbus/BACnet, SMB2/NTLM, MySQL/MSSQL/LDAP STARTTLS) + declarative YAML probes + tiered hybrid Flat+CSR DFA DSL engine (`25,000+ assets/s` across 46K+ rules in 83 MB heap).
- **Modern Web, Crypto & Entity Intelligence**: MurmurHash3 `icon_hash`, perceptual `icon_phash`, `dom_hash` / `dom_simhash` + **Manku multi-band LSH** (`GET /api/v1/similar`), zero-redial `JA4S` + 10-probe `JARM`, `zcrypto` + 250+ `zlint/v3` WebPKI compliance auditing, **IDF-weighted Multi-Modal Entity Attribution Graph** (`GET /api/v1/graph/pivot`), **Multi-Vantage Observation Diff** (`GET /api/v1/vantages/diff`), and full lifecycle **Asset Drift** (`asset_discovered` / `asset_changed` / `asset_disappeared`).
- **Built-in Enterprise ASM Console & CFS Query Engine (`pkg/query`, `internal/control`)**: Zero-build `//go:embed` dark-mode Web Console under strict `script-src 'self'` CSP (ZH/EN), RBAC + compliance audit log, DingTalk/Feishu/WeCom/Slack/Generic SSRF-protected webhooks, recurring schedules, live opt-out management, and full CFS boolean query AST (`&&`, `||`, `!`, `=`, `==`, `!=`, `*=`, `~=`, `>=`/`<=`).

---

## Quick Start

### 1. Build & Test
```bash
make build
make test
make bench
```

### 2. Single-Binary Scan (`--role=all`)
```bash
# Intranet or Internet TCP scan (use sudo + --engine=raw for AF_PACKET stateless SYN)
./bin/scanner run \
  --role=all \
  --profile=intranet \
  --targets=192.168.1.0/24 \
  --ports=22,80,443,3306,6379,8080 \
  --templates=./templates \
  --output=assets.jsonl

# Stateless UDP scan
./bin/scanner run --role=all --udp --targets=192.168.1.1 --ports=53,123,161,3478,47808 --output=assets.jsonl

# Start built-in Search API & Web Console
./bin/scanner serve --listen=0.0.0.0:18088 --data=assets.jsonl
```

### 3. Distributed Mode (NATS + OpenSearch)
```bash
docker compose -f deploy/docker-compose.opensearch.yml up -d

./bin/scanner run --role=enricher --transport=nats --nats-addr=127.0.0.1:14222 --storage=opensearch --opensearch-url=http://127.0.0.1:19201 --templates=./templates &
./bin/scanner run --role=prober   --transport=nats --nats-addr=127.0.0.1:14222 --templates=./templates &
./bin/scanner run --role=discovery --transport=nats --nats-addr=127.0.0.1:14222 --engine=connect &

# Dispatch scan task
./bin/scanner run --role=control --transport=nats --nats-addr=127.0.0.1:14222 --targets=203.0.113.57 --ports=22,80,443,502,8080

# Query via OpenSearch-backed Search API & Web UI
./bin/scanner serve --listen=0.0.0.0:18088 --storage=opensearch --opensearch-url=http://127.0.0.1:19201
```

### 4. Example CFS Boolean Queries
- `(protocol="modbus" || protocol="iec104" || protocol="opcua") && port!=80`
- `(product="Jenkins" || product="WebLogic") && protocol!="ssh"`
- `cert_lint="w_cabf_validity_gt_398d" && protocol="https"`
- `transport="udp" && tag="ics"`
- `kev="true" && severity="critical"`

### 5. Automated CPE 2.3 Fingerprint Factory (`scanner cpe-crawl`)
Synthesize precision-verified, CPE-bound CFS fingerprint rules from CISA KEV + NIST NVD 2.0 `AV:N` CVEs via cascading GitHub/Raw static artifact mining, optional loopback-only Docker sandbox probing, dual-protocol Vertex AI Express / OpenAI LLM extraction, and a built-in Negative Corpus False-Positive Gate:
```bash
# Test Vertex AI Express (AQ.*) or OpenAI-compatible LLM connectivity
export LLM_API_KEY="AQ...."          # or OpenAI-compatible sk-...
export LLM_MODEL="gemini-3.8-flash"
export LLM_UPGRADE_MODEL="gemini-4-argon"
./scanner cpe-crawl --llm-test

# Resumable automated batch crawl (optionally set NVD_API_KEY & GITHUB_TOKENS for 10x-80x speed)
./scanner cpe-crawl \
  --templates=./templates \
  --out=./templates/fingerprints/cpe_auto.jsonl \
  --drafts=./cpe_drafts.jsonl \
  --state=./cpe_crawl_state.jsonl \
  --backfill-fp=./templates/fingerprints/oss_community.jsonl \
  --workers=12 --max-products=20000
```
