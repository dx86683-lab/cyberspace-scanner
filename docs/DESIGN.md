# 新一代网络空间测绘系统架构设计方案（V2 RFC）

> **设计定位**：面向**内部安全资产测绘（政企内网/混合云）**与**广域互联网情报测绘（类 Censys/Shodan）**双场景，打造一套**洁净室（Clean-Room）纯 Go 核心、零 CGo / 零 AGPL 依赖、Apache-2.0 开源**的新一代网络空间测绘系统。
>
> **技术融合策略**：
> - **内核全自研（Apache-2.0）**：4 子系统 Monorepo、双运行形态（单机零依赖 / 分布式集群）、纯 Go `AF_PACKET` 发包引擎、LZR 预判、QUIC/HTTP3、JA4+、YAML 声明式协议与指纹/版本引擎、资产变更感知（Asset Drift）。
> - **合规复用 ZMap 生态（Apache-2.0）**：直接集成 `zcrypto`（容错 TLS/畸形证书）、`zlint`（Web PKI 证书合规审计）、`zdns`（高并发 DNS 测绘），参考 `zgrab2` 经典状态协议规范。
> - **前沿论文工程化**：落地 **LZR**（USENIX Security '21）、**别名区过滤**（IMC '18）、**CT/BGP 被动发现**、**SNI-Aware 探测**，并为广域场景预留 **GPS**（USENIX Security '22）与 **6Sense**（USENIX Security '24）。

---

## 一、背景、痛点与核心设计原则

| 传统体系痛点 | 新系统 V2 设计目标 |
| :--- | :--- |
| 传统 C 发包器（如 `masscan`）受 **AGPL-3.0** 协议限制，且 C 代码维护应用层/UDP 协议成本极高 | **纯 Go 自主可控内核（Apache-2.0）**：零 CGo / libpcap / AGPL 依赖，单静态二进制交付，开源生态友好且无协议传染风险 |
| 传统测绘系统拆分 7~9 个碎片进程、多次 Kafka 转发、重型存储绑定，单机与内网交付成本极高 | **4 子系统 + 双形态 + 存储分层**：同一套代码支持 `--role=all`（单机零 Kafka/轻存储，8~16GB 内存即跑）与分布式微服务集群无缝切换 |
| 协议与指纹硬编码在代码中，社区难以贡献，冷启动无法追平老牌商业库 | **双层协议 + YAML 声明式 DSL**：30+ 重交互协议用 Go 实现；长尾 TCP/UDP 协议、指纹识别与版本提取全面 YAML 化，支持社区 PR 与 LLM 离线辅助生成 |
| 内网场景怕“扫挂设备”、缺变更告警；广域场景遇防火墙假开放浪费严重、看不见 QUIC/SNI/IPv6 | **双场景 Profile 策略**：`intranet`（温和限速、丢包退避、Asset Drift 变更流）与 `internet`（高 PPS、LZR 熔断、SNI-Aware、QUIC/HTTP3、CT/BGP、IPv6）统一架构承接 |

### 知识产权与洁净室边界（Clean-Room Policy）
- **源码洁净**：新仓库所有核心框架、协议代码与开源规则库均为全新编写，或严格引入 **MIT / Apache-2.0 / BSD** 许可证的公开组件（如 ZMap 生态 `zcrypto`/`zlint`/`zdns`）。
- **知识借鉴而非整块搬运**：可参考既有实战经验中的协议边界特征、固定源端口隔离、超时容错等工程规律，按新架构接口或 YAML 模板干净重写，不直接搬运旧系统完整子系统源码与私有规则库。
- **内部 QA 基准隔离**：现有测试环境的协议仿真靶场与旧系统仅作为内部研发的**黑盒精度对标与回归基准（Oracle）**，不进入开源仓库。

---

## 二、总体架构（4 子系统 + 双运行形态）

```mermaid
flowchart TB
    subgraph Control["4. control（控制面、目标发现与智能调度）"]
        UI["Web 工作台<br/>(Vue 3 + TS)"]
        API["统一检索 / 任务 / 告警 API"]
        SCHED["分布式分片调度器<br/>(BlackRock 区间分片 / Profile 限速策略)"]
        TGEN["多源目标发现<br/>(ZDNS / CT Logs / BGP / CMDB / GPS / 6Sense)"]
    end

    subgraph Transport["统一 Transport 抽象层（单机: 内存 RingBuffer ｜ 分布式: Kafka / NATS JetStream）"]
        Q1["Topic: scan.tasks"]
        Q2["Topic: scan.discovered"]
        Q3["Topic: scan.probed"]
        Q4["Topic: asset.events (Drift)"]
    end

    subgraph Discovery["1. discovery（高 PPS / 温和双模发现节点 · CAP_NET_RAW）"]
        TX["AF_PACKET TPACKET_V3 / 预留 AF_XDP<br/>零分配发包 + BlackRock 打散 + 退避限速"]
        RX["无状态收包校验<br/>TCP SYN-Cookie / UDP Cookie 派生"]
    end

    subgraph Prober["2. prober（并发探测节点 · 普通权限）"]
        LZR["Stage A: LZR 协议预判 & 假端口/蜜罐熔断"]
        L7["Stage B: 双层协议引擎<br/>(Go 重协议 + YAML 探针 / zcrypto / QUIC / JA4+)"]
        CRAWL["Stage C: SNI-Aware 探测 & 轻量 Web 爬虫<br/>(CDN 剥离 / URL 去重 / Icon & DOM Hash)"]
    end

    subgraph Enricher["3. enricher（分析、合规审计、变更感知与入库）"]
        PIPE["内存流水线<br/>(GeoIP/ASN + YAML 指纹/版本 + ZLint 证书审计)"]
        DRIFT["资产变更引擎 (Asset Drift)<br/>(新增暴露 / 证书临期 / 版本变化)"]
        AI["离线 AI 聚类 (冷路径)<br/>(Unknown Banner -> YAML 规则草案)"]
        SINK["分层存储写入器 (Storage Interface)"]
    end

    subgraph Storage["分层存储层"]
        LITE[("单机轻存储<br/>SQLite / DuckDB / 单 OpenSearch")]
        OS[("OpenSearch / ES 8<br/>全文检索与倒排")]
        CH[("ClickHouse<br/>亿级聚合与历史时序")]
    end

    UI --> API
    API --> SCHED
    TGEN --> SCHED
    SCHED --> Q1 --> TX
    TX --> RX --> Q2 --> LZR
    LZR --> L7 --> CRAWL --> Q3 --> PIPE
    PIPE --> DRIFT --> Q4 --> API
    PIPE --> SINK
    SINK -.->|"单机模式"| LITE
    SINK -->|"分布式模式"| OS
    SINK -->|"分布式模式"| CH
    OS --> API
    CH --> API
    LITE -.-> API
    PIPE -.->|"unknown 样本"| AI -.->|"靶场 CI 通过热加载"| PIPE
```

### 双运行形态与双场景 Profile
1. **双部署形态（`Transport` + `Storage` 抽象）**：
   - **单机 All-in-One 模式（`--role=all`）**：子系统间通过带背压的进程内 RingBuffer/Channel 通信，**零 Kafka/Redis 外部依赖**，搭配单机轻存储，适用于开发联调、开源用户零门槛体验、以及 8~16GB 内存的政企内网单机交付。
   - **分布式集群模式（`--role=discovery|prober|enricher|control`）**：按资源瓶颈（发包网卡、探测并发、内存分析、存储 IO）独立水平扩缩容，通过 Kafka 或 NATS JetStream 异步解耦，接入 OpenSearch + ClickHouse 双引擎。
2. **双场景策略 Profile（`--profile=intranet|internet`）**：
   - **`intranet`（内部安全资产测绘）**：强制开启单目标 IP 并发上限、令牌桶温和限速、丢包/RST 激增自适应退避（防打挂脆弱业务/工控设备）、全端口精确扫描、开启资产变更 Diff 告警。
   - **`internet`（广域互联网情报测绘）**：高 PPS 发包、BlackRock 多节点分片、LZR 强假端口熔断、自动标注并跳过大流量 CDN/Anycast 节点、启用 CT/BGP/ZDNS/SNI-Aware 联动。

---

## 三、四大子系统详细设计

### 1. `discovery`：纯 Go 高速/温和双模无状态发现引擎

- **零 CGo 底层收发抽象（`PacketEngine`）**：
  - 默认后端：Linux **`AF_PACKET` + `TPACKET_V3`**（`mmap` 共享环形缓冲区批量收发，零 CGo、零 `libpcap`、零 AGPL 依赖），普通 4~8 核主机稳定输出 **30w ~ 100w+ pps**。
  - 高阶扩展：保留 `AF_XDP`（配合 `cilium/ebpf`）接口，待 Phase 3 万兆物理机广域场景按需启用，上层逻辑零改动。
- **零分配热路径（Zero-Alloc Hot Path）**：
  - 预构建以太网/IPv4/IPv6/TCP/UDP 帧模板，发包循环内原地改写目标 IP/端口、增量校验和与 Cookie，热路径 `0 allocs/op`，避免高 PPS 下 GC STW 抖动。
- **无状态伪随机打散与分布式分片**：
  - 纯 Go 实现 **BlackRock（Feistel 置换）**，将 `(IP, Port)` 空间映射为 `[0, N)` 线性索引，$O(1)$ 内存开销；
  - 分布式节点通过 `shard_id / shard_total`（如 `3/16`）独立扫描互不重叠区间，支持断点续扫。
- **双模限速与拥塞保护**：
  - 令牌桶平滑发包，避免突发微脉冲（micro-burst）打满交换机缓存；
  - 内网模式支持按单 IP / `/24` 维度的并发与速率限制，监测到异常丢包或响应延迟飙升时自动降速退避。
- **TCP SYN-Cookie 与无状态 UDP 探测目录**：
  - TCP：使用 `SipHash-2-4(secret, dstIP, dstPort, srcPort)` 编码进 TCP Seq，无状态校验 SYN-ACK。
  - UDP：通过 Cookie 派生事务 ID 与时间戳窗口校验，严格过滤背景噪声与反射包；内置**固定源端口隔离队列**（对要求固定源端口的物联网/工控/网络设备 UDP 协议独立调度，避免与常规扫描冲突）。

### 2. `prober`：LZR 预判 + 双层协议引擎 + SNI-Aware 爬虫

#### Stage A：LZR 协议预判与假端口熔断
- **防火墙 SYN-Proxy / 蜜罐熔断**：单 IP 短时间响应端口数超过阈值（如 > 50 且响应特征高度同质）时，自动标记为 `firewall_proxy` / `honeypot_suspect` 并降级采样，保护下游探测与存储。
- **非标端口快速定性（借鉴 LZR, USENIX Security '21）**：对未知/非标端口执行轻量 1~3 轮探测决策树（优先等待服务端主动 Banner → 再按概率发送 TLS ClientHello / HTTP GET / 高信息增益探针），精准路由至真实协议插件，避免盲目轮询。

#### Stage B：双层统一协议探测引擎
1. **核心重交互协议（Go `StatefulProbe` 插件，~30~40 个）**：
   - 覆盖需要复杂加密握手、多轮二进制状态机的核心协议（TLS/HTTPS、QUIC/HTTP3、SSH、RDP、SMB、MySQL、PostgreSQL、MSSQL、Oracle、Redis、MongoDB、LDAP、SMTP/IMAP/POP3、Modbus、S7、IEC104、BACnet、DNP3 等）。
   - **容错 TLS 与现代指纹**：直接集成 Apache-2.0 的 **`zmap/zcrypto`**，支持老旧/弱加密套件握手、畸形 X.509 证书容错解析与完整 Handshake Transcript；原生支持 **QUIC / HTTP3** 探测；采集 **JA4 / JA4S / JA4H** 与 JARM 指纹。
2. **长尾 TCP/UDP 协议（YAML 声明式探针引擎）**：
   - 将数百种简单请求-响应型 TCP/UDP 协议抽象为标准化 YAML 模板（定义默认端口、发送载荷、响应正则/字节匹配、字段提取规则）。
   - 社区贡献者无需编写 Go 代码，提交 YAML 模板 + 单元测试用例即可扩展协议覆盖面。

```go
// StatelessUDPProbe 用于 discovery 层单包高速 UDP 资产发现
type StatelessUDPProbe interface {
    Name() string
    DefaultPorts() []uint16
    RequiredSrcPort() uint16 // 0 表示不限制；非 0 则进入固定源端口隔离队列
    Prepare(ctx ProbeTarget, cookie uint64, dst []byte) (int, error)
    Classify(ctx ProbeTarget, resp []byte, cookie uint64, rxTime int64) (*DiscoveryHit, bool)
}

// StatefulProbe 用于 prober 层多轮交互协议深度抓取
type StatefulProbe interface {
    Name() string
    Transport() string // "tcp" | "udp" | "quic"
    MatchHint(banner []byte, port uint16) int // 优先级评分，配合 LZR 路由
    Grab(ctx context.Context, conn net.Conn, target Target) (*AssetRecord, error)
}
```

#### Stage C：SNI-Aware 探测与轻量化 Web 爬虫
- **SNI-Aware 多宿主识别**：结合 `control` 层下发的域名映射（来自 ZDNS / CT Logs），对同一 `IP:443` 发起带正确 SNI 的多宿主 TLS/HTTP 握手，解决云网关/反向代理直接扫 IP 仅返回 `400` 或默认证书的问题。
- **CDN / Anycast 自动标注与策略剥离**：基于 ASN/CNAME/响应头特征识别主流 CDN 节点，广域模式下可配置仅保留元信息而跳过深度全端口扫描。
- **轻量化 Web 爬虫**：同进程内置 URL 去重（内存布隆过滤器 / Redis 可选）、有限深度重定向跟踪、Title/Header/Body 提取、Favicon Murmur3 Hash、DOM Hash 提取，省去独立 `Checkurl` 与 `Crawler` 进程的多次序列化转发。

### 3. `enricher`：声明式指纹/版本、证书合规、资产变更与分层存储

- **可编排内存流水线**：
  1. **基础富化**：GeoIP（MaxMind / IP2Location）、ASN、云厂商/IDC 归属、IPv4/IPv6 归一化。
  2. **自研 YAML 声明式指纹 & 版本提取引擎**：
     - 统一 YAML DSL 同时支持产品指纹打标与版本号提取（支持匹配 HTTP Header/Body/Title/Favicon/TLS Cert/TCP Banner/JA4S 等全字段）；
     - 引擎启动时构建 **Aho-Corasick 多模字面量预筛树 + 预编译正则**，实现万级规则下的亚毫秒级匹配，并支持热加载与灰度验证。
  3. **Web PKI 证书合规与密码学审计**：直接集成 Apache-2.0 的 **`zmap/zlint`**，自动输出证书 RFC/CABForum 违规项、弱签名/弱加密套件、过期倒计时，直接服务政企密评/等保合规需求。
- **资产变更感知引擎（Asset Drift / Diff）**：
  - 对 `(ip, port, proto, sni)` 计算关键状态摘要（开放状态、服务协议、产品/版本、证书指纹与有效期），与上一周期快照比对；
  - 自动产出标准化增量事件（`port_opened`、`service_changed`、`cert_expiring`、`new_high_risk_version`）推送至 `asset.events`，驱动 Webhook/工单告警。
- **离线 AI 辅助规则闭环（冷路径，绝不进热路径）**：
  - 对高频出现但未命中任何指纹的 `unknown` Banner 进行脱敏抽样与相似度聚类，由离线 LLM 生成候选 YAML 指纹/版本草案，经靶场自动化回归与人工审核后合入规则库。
- **分层存储抽象（`Storage` Interface）**：
  - **单机轻量模式**：支持单实例 SQLite/DuckDB（元数据与聚合）或单节点 OpenSearch，适配 8~16GB 内存单机部署；
  - **分布式生产模式**：**OpenSearch / ES 8.x**（承担倒排全文检索与 CFS 布尔语法查询）+ **ClickHouse**（承担亿级多维聚合统计与历史时序快照）。

### 4. `control`：多源目标发现、智能调度与平台层

- **主被动融合的目标发现引擎（`targetgen`）**：
  - **高并发 DNS 测绘**：集成 Apache-2.0 的 **`zmap/zdns`**，批量解析 A/AAAA/CNAME/MX/TXT/CAA/DMARC/PTR，打通“域名 ↔ IP ↔ 证书 SAN ↔ 服务”资产闭环；
  - **被动数据源（广域情报核心增量）**：支持接入 **Certificate Transparency（CT）日志** 实时发现新签发域名，结合 **BGP / RPKI 路由表** 做存活前缀过滤与组织归属；
  - **内网数据源**：支持网段配置、内网私有 DNS、云厂商 API / CMDB 资产台账同步；
  - **高阶自适应扫描算法（Phase 3，面向广域场景）**：
    - **IPv4 GPS 端口预测**（USENIX Security '22）：基于全网历史画像，在有限发包预算下动态预测高概率非常规开放端口；
    - **IPv6 6Sense 自适应探测 + 别名区过滤**（USENIX Security '24 / IMC '18）：以 DNS/CT/Hitlist 为种子构建地址空间树并动态加密活跃前缀探测；内置向同 `/64` 随机发探针的**别名区（Aliased Prefix）自动检测与剔除**。
- **调度与 Web 工作台**：
  - 统一配置驱动的调度器（BlackRock 分片、黑名单/合规白名单、周期巡检任务）；
  - 现代化零构建 Web 工作台（支持 CFS 布尔检索语法、资产详情、变更时间线、合规视图与开放 REST API）。

---

## 四、推荐 Monorepo 目录结构

```text
cyberspace-scanner/
├── cmd/
│   └── scanner/              # 统一入口：scanner run --role=all|discovery|prober|enricher|control --profile=intranet|internet
├── pkg/                      # 稳定公共库与插件扩展接口（Apache-2.0）
│   ├── schema/               # Protobuf / JSON 统一资产模型（Task / DiscoveryHit / AssetRecord / AssetEvent）
│   ├── transport/            # Bus 接口：inmem (RingBuffer) / kafka / nats
│   ├── storage/              # Storage 接口：lite (SQLite/DuckDB) / opensearch / clickhouse
│   ├── netengine/            # AF_PACKET TPACKET_V3 / 预留 AF_XDP / BlackRock / SipHash Cookie / 双模限速
│   ├── tlsx/                 # 基于 zmap/zcrypto 的容错 TLS / 畸形证书解析 / JA4+ / JARM
│   └── dsl/                  # YAML 声明式协议探针、指纹与版本提取引擎（Aho-Corasick + 正则）
├── internal/
│   ├── discovery/            # 无状态 SYN + UDP Cookie 引擎 + 固定源端口隔离队列
│   ├── prober/
│   │   ├── lzr/              # 非标端口协议预判 & 假端口/蜜罐熔断
│   │   ├── plugins/          # 核心 30+ Go 重交互协议插件（TCP / UDP / QUIC）
│   │   └── crawler/          # SNI-Aware 探测 / CDN 标注 / 轻量 Web 爬虫 & Hash
│   ├── enricher/             # GeoIP / DSL 指纹与版本 / zmap/zlint 证书审计 / Asset Drift 变更引擎
│   └── control/
│       ├── scheduler/        # 分布式分片调度 / Profile 限速 / 黑白名单
│       ├── targetgen/        # zmap/zdns 集成 / CT Logs / BGP / CMDB / (Phase 3: GPS, 6Sense)
│       └── api/              # 检索语法解析 / REST API / 扩展鉴权钩子
├── templates/                # 社区开源 YAML 规则库（天然支持社区 PR）
│   ├── probes/               # 长尾 TCP/UDP 声明式协议探针
│   ├── fingerprints/         # 开源产品指纹规则
│   └── versions/             # 开源版本提取规则
├── web/                      # Vue 3 + TypeScript 前端工作台
├── deploy/                   # Docker Compose（单机/分布式）/ Kubernetes / Prometheus + Grafana
└── tests/                    # 协议单元测试 / 压测基准（PPS、GC、零分配检查）
```

---

## 五、质量保障与分阶段实施路线

### 自动化验证基线
- **协议与规则回归**：每个 Go 协议插件与 YAML 模板均附带 mock 报文单元测试；内部研发环境对接协议仿真靶场与既有测绘环境做黑盒检出率/误报率回归对标。
- **性能与内存基线**：CI 自动校验发包热路径 `0 allocs/op`；在测试机建立固定压测基线（PPS、丢包率、单机 `--role=all` 内存峰值、GC STW 停顿时间、端到端入库延迟）。

### 三阶段务实实施路线

| 阶段 | 周期 | 核心交付物 | 验收标准 |
| :--- | :---: | :--- | :--- |
| **Phase 1：开源 MVP（单机可用、发布 v0.1）** | 4~6 周 | Monorepo 骨架 + `transport`（内存/Kafka）+ `discovery`（纯 Go `AF_PACKET` + BlackRock + SYN/UDP Cookie + 双模限速）+ `prober`（LZR 预判 + 核心 20 个 Go 协议 + `zcrypto`/QUIC/JA4+ + YAML 探针引擎）+ `enricher`（YAML 指纹/版本引擎 + `zlint` + 单机轻存储）+ `zdns` 集成 | `CGO_ENABLED=0` 单静态二进制 `--role=all` 跑通端到端测绘；单机广域模式稳定 ≥ 30w pps；内网温和模式内存占用可控且无漏报；具备首批高质量开源 YAML 规则可直接发布 v0.1 |
| **Phase 2：分布式与资产运营（内网/情报双落地）** | 5~7 周 | 补齐 35+ 核心 Go 协议与 200+ YAML 协议/指纹模板 + SNI-Aware 探测 + CDN 剥离 + CT Log 种子接入 + **Asset Drift 变更流** + OpenSearch/ES 8 & ClickHouse 双引擎 + Vue 3 完整工作台 | 分布式 4 角色模式稳定运行；内网资产测绘与变更告警闭环跑通；核心服务检出率与字段完整度对标并超越既有内部基线 |
| **Phase 3：广域前沿算法与社区生态成熟** | 持续迭代 | IPv4 GPS 端口预测 + IPv6 6Sense 自适应探测与别名区过滤 + BGP/RPKI 实时联动 + `AF_XDP` 后端 + 离线 LLM Unknown Banner 聚类生成 YAML 草案 + 社区插件/模板贡献生态 | IPv6 活跃发现与非标端口召回形成明显代差，支持多节点大规模弹性扩缩容与社区高频规则迭代 |
