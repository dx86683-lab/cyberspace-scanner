# Cyberspace Scanner 源码架构与分析使用手册

本手册面向需要**阅读、分析、调试或二次开发** Cyberspace Scanner 源码的工程师，系统梳理全仓库 **27 个 Go 包（约 3.4 万行生产代码 + 6 千行测试代码）** 的目录结构、核心数据流、关键算法入口、数据结构、API 路由与扩展开发指南。

---

## 1. 项目总览与工程约束

| 维度 | 说明 |
|---|---|
| 语言与编译 | Pure-Go（`CGO_ENABLED=0`），零 C 依赖，支持 `linux` / `darwin` / `windows` × `amd64` / `arm64` 六目标静态交叉编译 |
| 直接第三方依赖 | 严格控制在 `go.mod` 中仅 **3 个纯 Go 依赖**：`zmap/zcrypto`、`zmap/zlint/v3`、`golang.org/x/text` |
| 代码规模 | `27` 个 Go 包，`~34,006` 行生产代码，`~6,140` 行单元测试（27/27 包均有覆盖，`-race` 零竞态） |
| 单二进制入口 | `cmd/scanner/main.go` 统一提供 5 个子命令：`run`、`serve`、`vuln-sync`、`cpe-gen`、`cpe-crawl` |
| 部署形态 | 单机全功能模式（`--role=all --transport=inmem --storage=lite`）与分布式集群模式（`--role=discovery\|prober\|enricher\|control --transport=nats --storage=opensearch`）共享同一套业务代码 |

---

## 2. 推荐源码阅读路线（按分析目标）

不要从头到尾按字母顺序读文件，建议根据分析目标沿以下 **4 条主线**切入：

1. **主线 A — 核心扫描流水线（最推荐首读）**
   `cmd/scanner/main.go (cmdRun)` → `pkg/schema/types.go` → `pkg/transport/bus.go` → `internal/discovery/scanner.go` → `internal/prober/worker.go` → `internal/enricher/worker.go` → `pkg/storage/store.go`
2. **主线 B — 高性能指纹引擎与查询 DSL**
   `pkg/dsl/ahocorasick.go` → `pkg/dsl/engine.go` → `pkg/dsl/probe.go` → `pkg/query/parser.go` → `templates/fingerprints/core.yaml`
3. **主线 C — 控制面 API、实体归属图谱与 Web 控制台**
   `internal/control/server.go` → `internal/control/rbac_audit.go` → `internal/control/entity_api.go` → `pkg/graph/entity.go` → `pkg/lsh/bands.go` → `internal/control/web/app.js`
4. **主线 D — 自动化 CPE 2.3 指纹工厂（Scheme B）**
   `cmd/scanner/main.go (cmdCPECrawl)` → `pkg/cpegen/crawler.go` → `pkg/cpegen/funnel.go` → `pkg/cpegen/miners.go` → `pkg/cpegen/fp_gate.go` → `pkg/cpe/cpe23.go`

---

## 3. 全局系统架构与数据流

### 3.1 扫描主链路数据流

所有扫描模块之间通过 `pkg/transport.Bus` 抽象解耦。单机模式下由零依赖有界内存通道 `InMemBus` 承载背压，分布式模式下无缝切换为 `NATSBus` 队列组（Queue Group）实现多节点水平扩展。

```mermaid
flowchart LR
    CLI["cmd/scanner run"] --> DISC["internal/discovery\nL3/L4 发现 (connect/raw/lzr/stdin/UDP/GPS/IPv6)"]
    DISC -->|"Topic: scan.discovered\n(*schema.DiscoveryHit)"| PROBER["internal/prober\nStage A LZR 预分类 + Stage B 协议插件 & Web 爬虫"]
    PROBER -->|"Topic: scan.probed\n(*schema.AssetRecord)"| ENRICH["internal/enricher\nGeoIP -> CFS DSL -> 主动版本 -> CPE/CVE -> 降噪/蜜罐 -> CertLint -> Risk -> StateHash Diff"]
    ENRICH --> STORE["pkg/storage\nLite JSONL / OpenSearch 持久化与月度历史快照"]
    ENRICH -->|"Topic: asset.events\n(*schema.AssetEvent)"| CTRL["internal/control\nREST API / RBAC / Webhook / 实体图谱 / Web UI"]
    STORE <--> CTRL
```

### 3.2 总线 Topic 与核心消息载体

定义位于 `pkg/transport/bus.go` 与 `pkg/schema/types.go`：

| Topic 常量 | Topic 名 | 生产者 | 消费者 | 消息结构体 |
|---|---|---|---|---|
| `TopicScanTasks` | `scan.tasks` | `internal/control` | 分布式 `discovery` | 扫描任务载荷 |
| `TopicScanDiscovered` | `scan.discovered` | `internal/discovery` | `internal/prober` | `*schema.DiscoveryHit` |
| `TopicScanProbed` | `scan.probed` | `internal/prober` | `internal/enricher` | `*schema.AssetRecord` |
| `TopicAssetEvents` | `asset.events` | `internal/enricher` | `internal/control` / Webhook | `*schema.AssetEvent` |

---

## 4. 全仓库 27 个包全景地图

### 4.1 入口层（`cmd/`）

| 包路径 | 核心文件 | 代码量 | 核心职责 |
|---|---|---|---|
| `cmd/scanner` | `main.go`, `main_test.go` | 1,310 + 98 | 统一 CLI 入口，解析 5 个子命令（`run`/`serve`/`vuln-sync`/`cpe-gen`/`cpe-crawl`），装配 Bus、Engine、Store、Metrics 与合规声明页 |

### 4.2 业务编排层（`internal/`）

| 包路径 | 核心文件 | 代码量 | 核心职责 |
|---|---|---|---|
| `internal/discovery` | `scanner.go`, `targets.go`, `lzr_raw.go`, `udp_probe.go`, `udp_extra.go`, `gps.go`, `ipv6_tga.go`, `stdin.go`, `checkpoint.go`, `presets.go` | 3,373 + 344 | L3/L4 端口发现引擎：Connect / AF_PACKET Raw SYN / 用户态无状态 LZR / Stdin 管道、无状态 UDP、GPS-Lite 65K 端口预测、IPv6 6Tree/6Hit TGA、断点续扫 |
| `internal/prober` | `worker.go` | 390 + 146 | Stage A（LZR 预分类与假端口熔断）与 Stage B（原生协议插件 + YAML 探针 + SAN VHost 二次探测 + Alt-Svc QUIC 追踪）调度器 |
| `internal/prober/lzr` | `classifier.go` | 209 + 114 | 单 IP 假端口熔断（`MaxOpenPortsPerIP`）与 450ms 快速首包协议预分类（区分真实服务与防火墙透明代理/黑洞） |
| `internal/prober/plugins` | `plugins.go`, `deep_protocols.go`, `extra.go`, `protosim_extra.go`, `quic_kerberos.go` | 2,981 + 370 | 20+ 状态化 L7 协议探测插件（HTTP/TLS、SSH HASSH、SMB/NTLMSSP、MySQL/PG/Redis/Mongo、RDP、LDAP、SNMP、DNS、S7/Modbus/BACnet 工控、QUIC/HTTP3、Kerberos 等） |
| `internal/prober/crawler` | `crawler.go`, `charset.go`, `filter.go`, `similarity.go` | 1,175 + 177 | Web 深度采集器：Title/Meta/Header/Cookie/JS/Robots/ICP/CDN/WAF 提取、多编码 GBK/UTF-8 解码、Favicon MMH3 & pHash、DOM Hash & SimHash |
| `internal/prober/version` | `active.go` | 107 + 71 | 命中高价值指纹后的低开销主动版本提取（如特定只读接口/元数据端点） |
| `internal/enricher` | `worker.go`, `noise.go`, `middlebox.go` | 501 + 81 | 资产丰富化流水线：GeoIP、CFS DSL 匹配、主动版本、CPE/CVE/KEV、蜜罐与 `/24` 中间盒降噪、只读暴露面校验、CertLint、Risk 评分、StateHash 漂移 Diff |
| `internal/control` | `server.go`, `entity_api.go`, `rbac_audit.go`, `taskmgr.go`, `runner.go`, `cluster.go`, `similar.go`, `history_cursor.go`, `report.go`, `webhook.go`, `state_persist.go`, `ui.go`, `web/*` | 4,134 + 961 | 控制面 HTTP 服务、28 个 REST API、三级 RBAC 与审计日志、任务与定时调度、集群心跳、相似资产/实体图谱/历史时间轴 API、高管 HTML 报告、内嵌严格 CSP Web UI |

### 4.3 可复用核心库（`pkg/`）

| 包路径 | 核心文件 | 代码量 | 核心职责 |
|---|---|---|---|
| `pkg/schema` | `types.go` | 345 + 78 | 全系统数据契约：`DiscoveryHit`、`AssetRecord`（含 `HTTPInfo`/`TLSInfo`/`TCPInfo`/`SSHInfo`/`SMBInfo`/`ICSInfo`）、`FingerprintMatch`、`VulnMatch`、`RiskAssessment`、`AssetEvent` 及确定性 `ComputeStateHash()` |
| `pkg/netengine` | `blackrock.go`, `cookie.go`, `engine_linux.go`, `engine_other.go`, `mmsg_linux*.go`, `packet.go`, `lzr_tcp.go`, `route_linux.go`, `ratelimit.go`, `targetset.go`, `exclude.go`, `exclude_trie.go` | 2,389 + 512 | 纯 Go 高速网络原语：ZMap 风格 BlackRock 伪随机置换（支持 `/0` 全网无状态遍历与分片）、无状态 SYN Cookie、Linux `AF_PACKET` + `sendmmsg`/`recvmmsg` 批量收发、非 Linux 编译桩、原子热切换 IPv4/IPv6 Radix 排除 Trie、令牌桶限速 |
| `pkg/dsl` | `engine.go`, `ahocorasick.go`, `probe.go` | 2,464 + 572 | CFS v1.1 声明式指纹引擎（Phase-0 O(1) 哈希索引 + Phase-1 8 路 Sticky-Buffer Aho-Corasick Flat DFA + Phase-2 精确/RE2/AST 校验 + `cpeVPIndex` O(1) CPE 检索）及 YAML 协议探针引擎 |
| `pkg/query` | `parser.go` | 1,536 + 179 | 类 Shodan/Censys 检索查询语言编译器（词法/递归下降 AST、布尔逻辑 `&&`/`||`/`!`、CIDR/正则/精确/模糊算子），同时编译为内存求值器与 OpenSearch DSL JSON |
| `pkg/cpe` | `cpe23.go` | 453 + 55 | NIST CPE 2.3 WFN 解析、转义处理、格式化、版本区间语义比较与归一化 |
| `pkg/cpegen` | `crawler.go`, `funnel.go`, `miners.go`, `fp_gate.go`, `generator.go` | 3,876 + 514 | 自动化 CPE 2.3 指纹工厂：Stage 1 KEV/NVD 漏斗 -> Stage 2A GitHub 静态资产挖掘（含仓库归属校验） -> Stage 2B Docker 127.0.0.1 沙箱 -> Stage 2C DeepSeek/Vertex 分级 LLM（前缀缓存 + 401/402 熔断） -> Stage 3 负样本 FP 门禁 |
| `pkg/vuln` | `cve.go`, `loader.go`, `sync.go`, `nvd_sync.go`, `verify.go` | 1,824 + 308 | 本地 CPE->CVE 映射引擎、CISA KEV/OSV/NVD 2.0 同步器、历史指纹包 CPE 2.3 自动回填、只读安全暴露面校验器（`--safe-verify`） |
| `pkg/tlsx` | `jarm.go`, `ja4s_sniff.go`, `quic_initial.go`, `zcrypto_fallback.go` | 1,926 + 158 | TLS 主动/被动指纹：10 探针 JARM、JA4S 被动抓取、QUIC Initial 包加密/解密与证书提取、`zcrypto` 弱算法/老旧 TLS 回退握手 |
| `pkg/certlint` | `lint.go`, `zlint_bridge.go` | 360 + 169 | X.509 证书与 Web PKI / CABForum / RFC 5280 合规检查（桥接 `zmap/zlint/v3`） |
| `pkg/dnsx` | `resolver.go`, `wire.go`, `ct.go`, `wildcard.go` | 1,334 + 243 | 纯 Go 高并发自定义 UDP DNS 报文编解码解析池、证书透明度（CT）子域名枚举、泛解析（Wildcard DNS）自动探测过滤、PTR 反查 |
| `pkg/geoip` | `mmdb.go`, `enricher.go` | 554 + 64 | 纯 Go MaxMind MMDB 二进制树读取器（零外部库）、City/ASN/云厂商/CDN/内外网属性标注 |
| `pkg/graph` | `entity.go` | 389 + 52 | IDF 加权多模态实体归属聚类引擎（基于 SPKI SHA256、ICP 备案号、SSH HostKey、TLS SAN、Favicon/DOM 关联跨 IP 实体与图谱 Pivot） |
| `pkg/lsh` | `bands.go` | 182 + 37 | Manku 多带局部敏感哈希（LSH Bands）索引，将 DOM SimHash 与 Favicon pHash 相似度检索降至 O(1) |
| `pkg/risk` | `scorer.go` | 184 + 137 | 确定性暴露面风险评分模型（综合 KEV/CVE、高危端口、TLS 缺陷、未授权/工控/数据库暴露与蜜罐降权，输出 `0-100` 分与 `low/medium/high/critical`） |
| `pkg/storage` | `store.go`, `opensearch.go`, `diff.go` | 1,260 + 310 | 双存储引擎：`LiteStore`（本地 JSONL + 内存索引）与 `OpenSearchStore`（月度历史快照双写 + 深度游标分页），以及 `DiffAssets()` 字段级变更追踪 |
| `pkg/transport` | `bus.go`, `nats.go` | 680 + 176 | 零依赖 `InMemBus`（带背压与无竞态优雅关闭 `closeSafe`）与纯 Go 协议实现的 `NATSBus`（含断线重连与 Queue Group） |
| `pkg/metrics` | `metrics.go` | 70 + 65 | 零依赖原子计数器与 Prometheus 文本格式 `/metrics` 暴露器 |

### 4.4 规则模板与集成测试（`templates/`、`tests/`）

- `templates/fingerprints/`：`core.yaml`、`extended.yaml`、`cloud_web.yaml`、`cfs_v2_samples.yaml`、`oss_community.jsonl`（及后续合入的自动化 CPE 黄金指纹包）。
- `templates/probes/`：`core.yaml`、`enterprise.yaml`、`ics_ot.yaml`、`network_more.yaml`（声明式 TCP/UDP 探测载荷与正则提取）。
- `templates/vulns/`：`core_cves.yaml`（内置高危 CVE 与 KEV 规则基线）。
- `tests/`：端到端集成测试（完整覆盖 发现 -> 探测 -> 丰富化 -> 存储 -> 控制面查询）。

---

## 5. 核心子系统源码深度剖析

### 5.1 统一入口与角色装配（`cmd/scanner/main.go`）

- **`main()`（L48-L70）**：按 `os.Args[1]` 分发到 5 个处理函数：
  - `cmdRun`（L76）：核心扫描引擎。通过 `--role` 控制本进程启动哪些组件：`all` 同时拉起 `discovery + prober + enricher` 并挂载 `InMemBus`；分布式部署时按 `discovery` / `prober` / `enricher` 独立运行并通过 `--transport=nats` 互联。
  - `cmdServe`：启动控制面 HTTP Server（搜索、主机视图、历史时间轴、实体聚类、任务调度与内嵌 Web UI）。
  - `cmdVulnSync`：同步 CISA KEV / OSV / NVD 2.0 漏洞数据，支持向历史 JSONL 指纹包回填 CPE 2.3。
  - `cmdCPEGen`：针对单个 CPE 2.3 生成并自验证一条 CFS YAML 规则。
  - `cmdCPECrawl`（L1126）：运行自动化批量 CPE 指纹工厂（支持断点续跑、多供应商 LLM 预设、QPS 限流与 `--llm-test` 连通性探活）。

### 5.2 L3/L4 发现引擎与网络原语（`internal/discovery` + `pkg/netengine`）

阅读顺序建议：`pkg/netengine/targetset.go` → `blackrock.go` → `engine_linux.go` → `internal/discovery/scanner.go`

1. **无状态全网遍历（`pkg/netengine/blackrock.go` + `targetset.go`）**
   - `TargetSet` 将任意多个 CIDR（最大支持 `0.0.0.0/0`）压缩为有序区间数组，避免把数十亿 IP 展开进内存。
   - `BlackRock` 基于 Feistel 密码网络实现 `O(1)` 空间的双射伪随机置换，将线性索引 `i ∈ [0, N)` 打散映射到全网 `(IP, Port)`，避免顺序扫描打爆单个 C 段；并天然支持 `--shard-id / --shard-total` 分布式零重叠分片及 `internal/discovery/checkpoint.go` 断点续扫。
2. **Linux 零拷贝/批量发包与跨平台编译（`pkg/netengine/engine_linux.go`、`mmsg_linux*.go`、`engine_other.go`）**
   - Linux 下使用 `AF_PACKET` + `sendmmsg`/`recvmmsg` 系统调用批量构造以太网/IP/TCP SYN 帧，并在 TCP 序列号中嵌入 `cookie.go` 的无状态 SipHash SYN Cookie；收到 SYN-ACK 时同步提取 TTL/Window/MSS/WScale 计算被动 `p0f / JA4TS` 并识别极小窗口 TCP Tarpit 蜜罐。
   - macOS / Windows 通过 `//go:build !linux` 桩文件 `engine_other.go` 保证纯 Go 交叉编译通过（非 Linux 环境默认使用 `--engine=connect`）。
3. **前沿发现扩展**
   - **LZR 用户态无状态 TCP**（`pkg/netengine/lzr_tcp.go` + `internal/discovery/lzr_raw.go`）：完成握手后立即在原始套接字发送协议探测载荷，过滤大量中间件假端口。
   - **GPS-Lite 65K 端口预测**（`internal/discovery/gps.go`）：基于历史资产特征关联，在有限发包预算下预测非标高端口服务。
   - **IPv6 目标生成算法**（`internal/discovery/ipv6_tga.go`）：实现 6Tree/6Hit 启发式地址空间搜索，并内置 16 探针正交半字节别名（Aliased `/64`）过滤器。
   - **动态合规排除**（`pkg/netengine/exclude_trie.go`）：前缀 Radix Trie 支持 O(32)/O(128) 查询与控制面 `/api/v1/excludes` 原子热更新（免重启生效）。

### 5.3 协议探测与深度采集（`internal/prober` + `pkg/tlsx`）

核心调度入口在 `internal/prober/worker.go` 的 `handleHit(ctx, hit)`：

1. **Stage A — LZR 预分类与假端口熔断（`internal/prober/lzr/classifier.go`）**
   - 统计每个 IP 开放端口数，超过 `--max-open-ports` 触发熔断防止扫描器陷入黑洞/防火墙全端口放行。
   - 通过短超时首包探测快速识别底层真实协议，修正非标端口（如 8080 跑 SSH、2222 跑 HTTP）。
2. **Stage B — 协议插件与多轮深度采集（`internal/prober/plugins/` + `crawler/`）**
   - 所有协议插件实现统一的 `StatefulProbe` 接口注册在 `plugins.Registry` 中。
   - **HTTP/HTTPS**：调用 `internal/prober/crawler/crawler.go` 采集状态码、重定向链、Title、Headers、Cookies、JS 路径、Meta Generator、ICP 备案号、WAF/CDN 特征；同步计算 `BodyMMH3`、`HeaderHash`、`DOMHash`、`DOMSimHash`（+ LSH Bands）、`FaviconHash`（标准 RFC 2045 Base64-76 换行的 MurmurHash3-32）与 `FaviconPHash`（+ LSH Bands）。
   - **TLS 与 QUIC**（`pkg/tlsx/`）：提取证书链、SANs、SPKI SHA256、JA4S、JARM；遇到老旧加密套件自动回退到 `zcrypto_fallback.go`；对 UDP QUIC 或 HTTP `Alt-Svc: h3=":443"` 响应，触发 `quic_initial.go` 完成 TLS-in-QUIC 解密提取证书与 `q13` JA4S。
   - **SAN VHost 自动二次探测**：在 `worker.go` 中从证书 SAN 提取虚拟主机域名（最多 `maxSANVHostReprobes = 3`），带 SNI + `Host` 头重新抓取隐藏站点。
   - **声明式 YAML 探针兜底**：未知或非标准端口转交 `pkg/dsl/probe.go`（`ProbeEngine`）按 `templates/probes/*.yaml` 发送自定义载荷并做正则提取。

### 5.4 Enricher 丰富化、降噪与资产漂移（`internal/enricher/worker.go`）

`enrichAndSave(ctx, rec)` 是每条资产落库前必经的 **6 步串行确定性管道**（代码位于 `internal/enricher/worker.go` L109-L257）：

```mermaid
sequenceDiagram
    participant W as Enricher.enrichAndSave
    participant Geo as pkg/geoip
    participant DSL as pkg/dsl + activeVer
    participant Vuln as pkg/vuln
    participant Noise as Noise & Middlebox
    participant Audit as CertLint & Risk
    participant Store as pkg/storage

    W->>Geo: 1. Lookup(IP) -> 国家/ASN/云厂商/CDN 标签
    W->>DSL: 2. dsl.Match(rec) + 主动版本补全 -> Fingerprints
    W->>Vuln: 3. vuln.Enrich(rec) -> CPE 2.3 + CVE + CISA KEV 标签
    W->>Noise: 4. ClassifyInternetNoise + /24 MiddleboxFilter + 可选 SafeVerifier
    W->>Audit: 5. certlint.Audit(TLS) + risk.Evaluate(rec) -> 0-100 风险分
    W->>Store: 6. ComputeStateHash() 对比历史快照 -> DiffAssets -> SaveAsset + SaveEvent
```

- **蜜罐与垃圾页识别（`internal/enricher/noise.go`、`middlebox.go`）**：识别 Cowrie/Conpot/Elasticpot 等蜜罐及停放页/默认页；`MiddleboxFilter` 监测同一 `/24` 网段内大量 IP 返回完全相同指纹的透明代理/拦截器。
- **资产漂移检测（`pkg/schema/types.go` + `pkg/storage/diff.go`）**：`rec.ComputeStateHash()` 对关键暴露面状态（协议、端口、指纹、版本、证书、风险等）生成稳定哈希；与 `Store.GetLastStateHash` 比对后自动生成 `asset_discovered` 或带字段级差异摘要的 `asset_changed` 事件。

### 5.5 高性能 CFS v1.1 指纹引擎与查询 DSL（`pkg/dsl` + `pkg/query`）

这是全项目最核心的性能敏感模块，建议精读 `pkg/dsl/engine.go` 与 `pkg/dsl/ahocorasick.go`：

- **三阶段零拷贝匹配架构（`Engine.Match(rec)`）**
  - **Phase 0（O(1) 精确哈希表）**：对 `icon_hash`、`dom_hash`、`body_hash`、`header_hash`、`jarm`、`ja4s` 直接查哈希桶，微秒内命中。
  - **Phase 1（Suricata 风格 Sticky-Buffer Flat DFA）**：将规则按匹配字段拆分编译进 8 个独立的扁平数组 Aho-Corasick 自动机（`serverAC`、`titleAC`、`headersAC`、`bodyAC`、`metaAC`、`bannerAC`、`certAC`、`anyAC`），避免拼接整包大字符串；支持 `fast_pattern` 稀有锚点优先剪枝。
  - **Phase 2（精确验证与 Coraza 零清理 Scratch Pool）**：借助单调递增代际计数器 `matchScratch.gen`（复用 `sync.Pool`）实现 O(1) 去重，仅对 Phase 1 召回的候选规则执行完整 `AND/OR` 匹配器、`NotContains`、`Regex`（Go RE2 线性时间）、布尔表达式 AST（`Expr`）、版本正则提取（`VersionRegex`）以及 Wappalyzer 风格 `Implies`/`Excludes` 推理消歧。
  - **实测性能**：加载 **14,667 条规则**（现有规则 + CPE 工厂规则）仅需约 `787 ms` 编译时间与 `43.5 MB` 堆内存增量，单资产平均匹配耗时仅 **`18 µs`**。
- **O(1) CPE 覆盖率索引**：`Engine` 启动时构建 `cpeVPIndex`（`part:vendor:product` -> 规则下标）与 `prodNameIndex`，供 `cpe-crawl` 在 7 万+ 候选去重时实现 `< 1s` 的 O(1) 查找。
- **查询语言引擎（`pkg/query/parser.go`）**：手写词法分析器与递归下降解析器，支持 `port=443 && (title="Grafana" || icon_hash="12345") && !is_honeypot=true`、`ip="10.0.0.0/8"` 等语法；同一颗 AST 既可由 `LiteStore` 在内存直接 `Eval(rec)`，也可由 `OpenSearchStore` 编译为标准 OpenSearch Query DSL。

### 5.6 控制面 API、实体图谱与 Web UI（`internal/control` + `pkg/graph` + `pkg/lsh`）

路由注册集中在 `internal/control/server.go`（L436-L470），通过 `authRoleWrap(role, handler)` 强制执行 **Viewer / Operator / Admin** 三级 RBAC 与审计日志（`rbac_audit.go`）：

| 分组 | 核心 API 路由 | 权限 | 对应源码文件 |
|---|---|---|---|
| 资产检索 | `/api/v1/search`, `/api/v1/search/all`, `/api/v1/search/next` | Viewer | `server.go`, `history_cursor.go` |
| 主机与历史 | `/api/v1/host/{ip}`, `/api/v1/history/{key}`, `/api/v1/events`, `/api/v1/vantages/diff` | Viewer | `server.go`, `history_cursor.go` |
| 相似与图谱 | `/api/v1/similar`, `/api/v1/entity/{id}`, `/api/v1/graph/pivot` | Viewer | `similar.go`, `entity_api.go`, `pkg/graph/entity.go`, `pkg/lsh/bands.go` |
| 漏洞与 CPE | `/api/v1/vulns/summary`, `/api/v1/cpe/lookup`, `/api/v1/cpe/generate` | Viewer / Operator | `server.go`, `pkg/cpegen/generator.go` |
| 任务与调度 | `/api/v1/tasks`, `/api/v1/tasks/{id}`, `/api/v1/schedules`, `/api/v1/excludes` | Operator | `taskmgr.go`, `runner.go`, `state_persist.go` |
| 集群与管理 | `/api/v1/cluster/workers`, `/api/v1/cluster/heartbeat`, `/api/v1/webhooks`, `/api/v1/audit` | Viewer / Operator / Admin | `cluster.go`, `webhook.go`, `rbac_audit.go` |
| 报表与前端 | `/api/v1/stats`, `/api/v1/export`, `/api/v1/report`, `/metrics`, `/` | Viewer | `report.go`, `ui.go`, `web/{index.html,app.js,styles.css}` |

- **实体归属聚类（`pkg/graph/entity.go`）**：利用逆文档频率（IDF）对高共享基础设施（CDN、公共云泛域名证书）降权，对高独占属性（私有 SPKI、ICP 备案号、独立 SSH 主机密钥）加权，自动归并同一组织的跨 IP 资产。
- **Web 控制台（`internal/control/ui.go` + `web/`）**：通过 Go `//go:embed` 打包进单二进制，强制严格 CSP（无外部 CDN、无内联脚本）。

### 5.7 自动化 CPE 2.3 指纹工厂（`pkg/cpegen/`）

流水线入口在 `pkg/cpegen/crawler.go`（`RunCrawlPipeline`），采用 **四阶段级联 + 严格门禁 + JSONL 断点续传**：

```mermaid
flowchart LR
    S1["Stage 1 漏斗\nfunnel.go\nCISA KEV + NVD AV:N + CPE 词典\n过滤本地/JS库 + O(1)去重排序"] --> S2A["Stage 2A 静态资产\nminers.go (GitHubMiner)\n仓库归属校验 + 排除 PoC/文档\n提取确定性 icon_hash & title"]
    S2A -->|未命中| S2B["Stage 2B 沙箱探测 (可选)\nminers.go (DockerMiner)\n127.0.0.1 限资源临时容器"]
    S2B -->|未命中| S2C["Stage 2C 分级 LLM\nminers.go (LLMMiner)\n静态 System 前缀缓存 + 零 CVE Prompt\nDeepSeek/Vertex + Pro 升级 + 401/402 熔断"]
    S2A & S2B & S2C --> S3["Stage 3 负样本门禁\nfp_gate.go (NegativeCorpusGate)\nRE2/CPE校验 + 弱词/默认图标黑名单\n36 异构负样本 + 外部语料 FP<=0.1%"]
    S3 -->|PASS| OUT["cpe_auto.jsonl"]
    S3 -->|REJECT| DRAFT["cpe_drafts.jsonl"]
```

- **防碰撞与安全机制**：
  - `IsRelevantGitHubRepo` & `IsNonProductGitHubRepo`（`funnel.go`）：校验 GitHub `owner/repo` 与目标 CPE 产品的语义相关性，拦截 NVD 引用中的上游依赖（如 `log4j2`/`jetty`/`azure/aks`）与 PoC 仓库（`metasploit-framework`/`dirtycow`/`cve_pentest`）。
  - `genericFrameworkFaviconHashes`（`fp_gate.go`）：拦截 Spring/React/Vite/ASP.NET Core/Next.js/Vue CLI/DataTables/ThinkPHP 等框架默认图标哈希。
  - `ErrLLMFatal` 熔断器（`miners.go`）：遇到 HTTP `401`/`402`/`403` 立即置位全局熔断并停止后续 LLM 请求，避免异常重试消耗额度。

---

## 6. 核心数据结构速查（`pkg/schema/types.go`）

在排查问题或扩展字段时，所有数据最终汇聚到 `schema.AssetRecord`：

- **身份与路由字段**：`IP`, `Port`, `Transport`, `Protocol`, `VantageID`, `Key()`（唯一键：`ip:port/transport`）、`StateHash`
- **各层探测子结构**（均采用指针按需填充，节省内存与 JSON 体积）：
  - `TCP *TCPInfo`：被动 SYN-ACK `TTL/Window/MSS/WScale/JA4TS/OSGuess/IsTarpit`
  - `TLS *TLSInfo`：协议版本、套件、ALPN、SNI、`JARM`/`JA4S`、证书主题/颁发者/SAN/SPKI/过期天数/`LintErrors`
  - `HTTP *HTTPInfo`：`StatusCode/Title/Server/Headers/BodyPreview/MetaGenerator/ICP/WAF/CDN/FaviconHash/FaviconPHash/DOMHash/DOMSimHash`
  - `SSH *SSHInfo`：`HASSH`、算法列表、主机密钥指纹
  - `SMB *SMBInfo`：SMB 方言、签名策略、NTLMSSP 域/主机名/OS 版本
  - `ICS *ICSInfo`：工控设备厂商、型号、模块、固件版本（S7/Modbus/BACnet）
- **智能分析输出**：`Geo *GeoInfo`、`Fingerprints []FingerprintMatch`、`CPEs []string`、`Vulns []VulnMatch`、`Risk *RiskAssessment`、`IsHoneypot`、`IsJunkPage`、`Tags []string`、`Metadata map[string]string`

---

## 7. 源码构建、测试与二次开发实战

### 7.1 常用编译与测试命令

```bash
# 1. 本地零 CGo 构建
CGO_ENABLED=0 go build -o bin/scanner ./cmd/scanner

# 2. 静态检查 + 全量 27 包竞态检测（推荐 -p 2 控制并发内存/临时目录占用）
go vet ./...
go test -p 2 -race -count=1 ./...

# 3. 仅测试单个包（例如指纹引擎或 CPE 工厂）
go test -v -race ./pkg/dsl/...
go test -v -race ./pkg/cpegen/...

# 4. 指纹引擎大规模匹配基准压测
go test -bench=BenchmarkEngine -benchmem ./pkg/dsl/...

# 5. 跨平台静态编译示例（macOS / Windows）
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -o dist/scanner-darwin-arm64 ./cmd/scanner
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o dist/scanner-windows-amd64.exe ./cmd/scanner
```

### 7.2 常见二次开发扩展点

1. **新增自定义指纹规则**
   - 直接在 `templates/fingerprints/` 下新增 YAML 或 JSONL（每行一条 `dsl.Rule` JSON），字段支持 `title`/`body`/`headers`/`server`/`meta_generator`/`icon_hash`/`dom_hash`/`banner`/`cert`/`jarm`/`ja4s`/`any`，条件支持 `contains`/`equals`/`prefix`/`suffix`/`hex`/`regex`/`not_contains`/`negate`。
   - 启动时可通过 `--extra-rules /path/to/custom.jsonl` 外挂加载，无需重新编译。
2. **新增一个 L7 协议探测插件**
   - 在 `internal/prober/plugins/` 中新建实现 `StatefulProbe` 接口（`Name() string` + `Probe(ctx, ip, port, timeout, snis) (*schema.AssetRecord, error)`）的结构体。
   - 在 `NewDefaultRegistry()` 中注册，并在 `internal/prober/lzr/classifier.go` 中补充端口/首包路由映射与对应单测。
3. **新增一个查询 DSL 字段**
   - 在 `pkg/query/parser.go` 中扩展允许的字段白名单、内存求值分支 `evalLeaf()` 以及 OpenSearch DSL 转换分支 `toOpenSearch()`。
   - 在 `pkg/query/m3_operators_test.go` 补充解析与双后端一致性单元测试。
4. **新增一个控制面 REST API**
   - 在 `internal/control/` 添加 handler 方法，在 `server.go` 的 `Handler()` 中通过 `s.authRoleWrap(RoleViewer|RoleOperator|RoleAdmin, handler)` 注册路由，并遵守 `rbac_audit.go` 的审计记录规范。

### 7.3 调试定位速查表

| 现象 / 需求 | 优先排查的源码文件 |
|---|---|
| 某个目标端口未发现或被跳过 | `internal/discovery/scanner.go`、`pkg/netengine/exclude_trie.go`、`internal/prober/lzr/classifier.go`（检查是否触发假端口熔断） |
| 某条指纹未命中或产生误报 | `pkg/dsl/engine.go`（检查 Phase 0/1/2 召回与 `Excludes`）、`pkg/cpegen/fp_gate.go` |
| 版本号或 CVE/KEV 未关联 | `internal/prober/version/active.go`、`pkg/cpe/cpe23.go`、`pkg/vuln/cve.go` |
| 查询语法报错或 OpenSearch 结果不一致 | `pkg/query/parser.go`、`pkg/storage/opensearch.go` |
| `cpe-crawl` LLM 超时/限流/熔断或规则被拒 | `pkg/cpegen/miners.go`（`ErrLLMFatal` / QPS 限流器）、`pkg/cpegen/fp_gate.go`、`cpe_drafts.jsonl` |
