# Changelog

## v1.4.1 (2026-11-30)

### Added & Improved
- **DeepSeek Native Preset & Prefix-Cache Clean Prompt (`pkg/cpegen/miners.go`)**: Added `--llm-provider=deepseek` preset (`deepseek-flash` + optional `deepseek-v4-pro` escalation), separated static `system` prompt from minimal IT-catalog `user` prompt (stripping all CVE/vulnerability text for strict policy compliance and automatic prompt prefix caching), added `--llm-qps` smooth client-side rate limiter, and added an immediate `HTTP 401/402/403` fatal circuit breaker (`ErrLLMFatal`).
- **O(1) CPE Coverage Index (`pkg/dsl/engine.go`)**: Added pre-indexed `cpeVPIndex` & `prodNameIndex` (`HasRuleForCPE` / `FindRulesByCPE`), eliminating `O(N*M)` linear scans when deduplicating 70K+ NIST CPE candidates against 10K+ loaded rules (>180x faster funnel startup).
- **Tighter Stage 1 / 2A / 3 Precision Filters (`pkg/cpegen/{funnel,miners,fp_gate}.go`)**: Filtered client-side JS/NPM libraries from the network-exposable funnel, excluded documentation/guide/HTML-entity titles in Stage 2A GitHub mining, and rejected unstructured single-word `body` tokens under `OR` logic in `NegativeCorpusGate`.

## v1.4.0 (2026-11-28)

### Added
- **Automated CPE 2.3 Fingerprint Factory (`scanner cpe-crawl`, `pkg/cpegen`)**:
  - **Stage 1 Network-Exposable CPE Funnel (`funnel.go`)**: Ingests CISA KEV + NVD API 2.0 `AV:N` CVEs + optional NIST CPE 2.0 dictionary, deduplicates by `(part, vendor, product)`, filters non-network desktop/kernel/driver software, ranks by KEV/CVSS/network exposure, extracts official GitHub/Docker references, and backfills existing JSONL packs.
  - **Stage 2A/2B/2C Cascading Miners (`miners.go`)**: Multi-token GitHub + zero-quota `raw.githubusercontent.com` deterministic `favicon.ico` MurmurHash3/HTML miner; opt-in loopback-only (`127.0.0.1`) resource-capped Docker sandbox prober with guaranteed container/image cleanup; dual-protocol LLM extractor natively supporting **Google Vertex AI Express** (`x-goog-api-key`, `gemini-3.8-flash` / `gemini-3.5-flash-lite` + automatic `locations/global` discovery and tiered escalation to `gemini-4-argon` on KEV/high-CVSS gate rejections) and **OpenAI-compatible** APIs.
  - **Stage 3 Negative Corpus False-Positive Gate (`fp_gate.go`)**: Built-in 36-specimen heterogeneous boilerplate corpus + optional scanned JSONL negative corpus enforcing RE2 compilation, anti-weak-token/anti-generic-favicon checks, positive-sample verification, and `<= 0.1%` FP rate before admitting rules to `cpe_auto.jsonl` (isolating drafts to `cpe_drafts.jsonl`).
  - **Cross-Platform Pure-Go Builds (`pkg/netengine/engine_other.go`)**: Added non-Linux `AF_PACKET` compile stubs so `scanner` builds cleanly as zero-CGo static binaries on Linux (`amd64`), macOS (`darwin/amd64`, `darwin/arm64`), and Windows.

## v1.3.0 (2026-11-28)

### Added
- **Embedded Strict-CSP Web Console (`//go:embed`)**: Modular `internal/control/web/{index.html,styles.css,app.js}` under strict `script-src 'self'` CSP with zero `innerHTML`, structured Asset Overview & Host Panorama cards, interactive IDF Entity Attribution Graph with recursive multi-hop pivot, LSH DOM/Icon similarity controls, live Runtime Opt-Out Excludes panel, Click-to-Pivot badges, CFS query syntax quick-reference, auto-polling Task Center with error diagnostics & custom port ranges, and ZH/EN language switch.
- **Control Plane Durability & Full Lifecycle Asset Drift**:
  - Atomic `0600` JSON state persistence (`--state-file`) surviving restarts for recurring schedules, SSRF-protected webhooks, and runtime opt-out CIDRs.
  - Closed-port / offline service disappearance detection (`asset_disappeared`) across re-scanned scopes while preserving chronological snapshots.
  - Live `EntityID` materialization with cached `EntityGraph` and **Multi-Vantage Observation Diff** API (`GET /api/v1/vantages/diff?ip=...`).
- **End-to-End SOTA CLI Wiring & OpenSearch Scale Hardening**:
  - Wired **SIGCOMM '22 GPS-Lite** (`--gps-history`, `--gps-budget`) and **6Tree/6Hit UCB1 + Gasser IMC '18** aliased `/64` IPv6 TGA (`--ipv6-seeds`, `--ipv6-budget`, `--ipv6-alias-check`) directly into `scanner run` and `discovery.Worker`.
  - Configurable OpenSearch primary shards/replicas (`--opensearch-shards`, `--opensearch-replicas`), `json.Number` exact `SearchAfter` sort cursors, and streaming `ScrollExport` (up to 100K records per export).
  - Pure-Go RFC 9001 TLS-in-QUIC Initial decryption, **Userspace Stateless TCP LZR** (`--engine=lzr`, USENIX Sec '21 zero-`TIME_WAIT` handshake + middlebox/tarpit filtering), passive zero-extra-packet `p0f/JA4TS`, zero-redial `JA4S`, Manku multi-band LSH, tiered Hybrid Flat+CSR DFA (`-78%` heap), async decoupled stateless UDP, `/24` statistical middlebox filter, **CISA KEV / OSV Vulnerability Sync (`scanner vuln-sync`)** + `kev="true"` query/risk boost + `/api/v1/vulns/summary`, opt-in read-only exposure posture verifier (`--safe-verify` / `--verifier-endpoint`), and ethical scanner disclosure server (`--scanner-info-listen`).

## v0.1.0 (2026-11-27)

### Added
- **Zero-CGo, Zero-Dependency Pure-Go Core (`CGO_ENABLED=0`, Apache-2.0)** with 4-subsystem Monorepo architecture (`discovery`, `prober`, `enricher`, `control`).
- **Dual Deployment Modes**:
  - Single-binary All-in-One (`--role=all --transport=inmem --storage=lite`).
  - Distributed multi-role workers (`--role=discovery|prober|enricher|control --transport=nats --storage=opensearch`).
- **High-Speed & Intranet-Safe Discovery (`pkg/netengine`, `internal/discovery`)**:
  - Pure-Go Linux `AF_PACKET` stateless SYN-Cookie engine (`125 ns/op, 0 allocs/op`) with automatic Linux route/ARP resolution and non-root TCP connect fallback.
  - BlackRock Feistel permutation sharding (`--shard-id / --shard-total`), SipHash-2-4 cookies, and intranet adaptive backoff rate limiting.
  - Stateless UDP discovery (`--udp`) supporting DNS, NTP, SNMPv2c, STUN, NetBIOS, BACnet, TFTP.
- **LZR Pre-Classification & Dual-Layer Probing (`internal/prober`, `pkg/dsl`)**:
  - Stage A LZR fast protocol pre-classifier and per-IP fake-port circuit breaker (`--max-open-ports`).
  - Stage B Go `StatefulProbe` plugins (HTTP/HTTPS, TLS/JA4S, SSH, Redis, MySQL, PostgreSQL, MongoDB, MSSQL, SMB2, RDP, Modbus, S7, MQTT, AMQP, NATS, FastCGI, JDWP, AJP, SOCKS5, POP3, IMAP, SMTP, FTP, VNC, Rsync, Telnet).
  - Declarative YAML protocol probe engine (`templates/probes/`, 39 probes including 10 ICS/OT protocols) and YAML fingerprint/version DSL (`templates/fingerprints/`, 47 rules).
  - Web crawler (`internal/prober/crawler`) with standard MurmurHash3 `icon_hash`, `dom_hash`, redirect chain tracking, and JS/meta extraction.
- **Enrichment, Compliance & Search (`pkg/certlint`, `pkg/dnsx`, `pkg/query`, `pkg/storage`)**:
  - Concurrent DNS resolver (`--domains`) with automatic SNI-aware scan chaining.
  - Web PKI / CABForum / RFC 5280 certificate linter (`pkg/certlint`) and Asset Drift state-hash event stream.
  - Full CFS boolean query AST (`( ... )`, `&&`, `||`, `=`, `!=`) compiling to both in-memory evaluation and OpenSearch/ES 8 `bool` DSL.
  - Built-in Search API & Web UI (`scanner serve`) supporting both JSONL (`lite`) and OpenSearch/ES 8 (`opensearch`).
