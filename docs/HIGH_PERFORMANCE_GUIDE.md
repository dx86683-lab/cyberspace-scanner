# Cyberspace Scanner 指纹识别器与探针引擎高性能设计及源码运行指南

本文档深入剖析 Cyberspace Scanner 中两个最核心的性能敏感子系统——**CFS v1.1 指纹识别引擎（`pkg/dsl`）**与**全栈多级探针引擎（`pkg/netengine`、`internal/discovery`、`internal/prober`、`pkg/tlsx`、`pkg/dsl/probe.go`）**——从底层数据结构、内存布局、内核系统调用、零分配热路径到源码级运行轨迹与调优方法进行系统说明。

---

## 目录

- [第一部分：指纹识别器高性能设计与源码运行指南](#第一部分指纹识别器高性能设计与源码运行指南)
  - [1.1 性能瓶颈与设计目标](#11-性能瓶颈与设计目标)
  - [1.2 三阶段匹配架构全景](#12-三阶段匹配架构全景)
  - [1.3 八大核心高性能设计剖析](#13-八大核心高性能设计剖析)
  - [1.4 指纹引擎源码运行轨迹（编译期 → 匹配期）](#14-指纹引擎源码运行轨迹编译期--匹配期)
  - [1.5 实测性能基准与压测复现](#15-实测性能基准与压测复现)
- [第二部分：探针引擎高性能设计与源码运行指南](#第二部分探针引擎高性能设计与源码运行指南)
  - [2.1 全栈四级探针漏斗架构](#21-全栈四级探针漏斗架构)
  - [2.2 L3/L4 发现探针七大高性能技术](#22-l3l4-发现探针七大高性能技术)
  - [2.3 Stage A：LZR 假端口熔断与首包预分类](#23-stage-alzr-假端口熔断与首包预分类)
  - [2.4 Stage B：协议插件、YAML 探针与 Web/TLS 零重拨采集](#24-stage-b协议插件yaml-探针与-webtls-零重拨采集)
  - [2.5 探针引擎源码运行轨迹](#25-探针引擎源码运行轨迹)
- [第三部分：生产调优参数矩阵与 Profiling 实战](#第三部分生产调优参数矩阵与-profiling-实战)

---

# 第一部分：指纹识别器高性能设计与源码运行指南

核心源码位于 `pkg/dsl/ahocorasick.go`（443 LOC）与 `pkg/dsl/engine.go`（1,634 LOC）。

## 1.1 性能瓶颈与设计目标

当指纹库规模膨胀到 **14,000 ~ 50,000+ 条规则**（涵盖 HTTP Title/Headers/Body/Favicon、TLS Cert/JARM/JA4S、TCP/UDP Banner、RE2 正则与布尔表达式 AST）时，传统遍历式指纹识别器会面临四重雪崩：

1. **计算雪崩**：对每个资产逐条执行 `strings.Contains` / `regexp.Match`，复杂度为 `O(Rules × TextLen)`，5 万规则扫一份 32 KB HTML 需数毫秒乃至数十毫秒。
2. **内存雪崩**：标准 Flat DFA Aho-Corasick 状态转移表大小为 `States × Alphabet`；5 万规则下状态数可达数十万，若全部采用 `256 × 4B` 稠密表，内存将暴涨至 **数 GB** 且彻底打穿 CPU L3 Cache。
3. **GC 分配雪崩**：每次匹配调用 `strings.ToLower(body)`、拼接 `headers+body`、创建 `visited := make([]bool, N)` 会在高并发下触发高频堆分配与 STW。
4. **正则 ReDoS 风险**：PCRE 回溯正则在畸形网页或蜜罐响应上可能出现指数级卡死。

**Cyberspace Scanner 的设计目标**：Pure-Go（`CGO_ENABLED=0`）下，在 **13,868 条内置规则**规模下实现 **编译 `< 600 ms`、堆增量 `< 45 MB`、单资产平均匹配 `16 µs`（>62,000 assets/s 单核）**，在 **46,000+ 条扩展规则**下保持 **`~83 MB` 堆内存与 `25,000+ assets/s`**。

---

## 1.2 三阶段匹配架构全景

```mermaid
flowchart TD
    IN["*schema.AssetRecord\n(HTTP/TLS/Banner/Hashes)"] --> SCRATCH["sync.Pool 获取 matchScratch\nsc.gen++ (O(1) 代际去重, 0 clear)"]

    SCRATCH --> P0["Phase 0: O(1) 精确哈希表\nexactIconHash / exactDOMHash / exactBodyHash\nexactHeaderHash / exactJARM / exactJA4S"]

    SCRATCH --> P1["Phase 1: 8 路 Suricata Sticky-Buffer 分层混合 DFA\nserverAC | titleAC | headersAC | bodyAC\nmetaAC | bannerAC | certAC | anyAC\n(就地 asciiLower 查表, 0 字符串拷贝)"]

    SCRATCH --> P2U["Phase 2a: Unanchored 兜底规则\n(纯否定/无安全字面量的极少数规则)"]

    P0 & P1 & P2U -->|"visited[idx] != gen 首次召回"| EVAL["Phase 2b: evaluateRule 精确校验\n协议过滤 -> AND/OR Matchers / Expr AST\nGo RE2 线性正则 -> VersionRegex 版本提取\nCPE 2.3 ApplyVersion"]

    EVAL --> EXCL["Wappalyzer 风格 Excludes 置信度消歧\n(防互相湮灭与传递误杀)"]
    EXCL --> OUT["[]schema.FingerprintMatch"]
```

---

## 1.3 八大核心高性能设计剖析

### 设计 1：分层混合 Flat + CSR Sparse Aho-Corasick 自动机

源码：`pkg/dsl/ahocorasick.go`（L18-L64, L158-L443）

这是整个引擎在**超高吞吐**与**极低内存**之间取得最优平衡的核心算法：

1. **BFS 重编号与双层存储切割**（`Build()`, L177-L243）
   - 将 Trie 节点严格按 **BFS（广度优先）顺序**重新编号，确保两个关键不变式：
     - 浅层高频状态 `[0, numDense)` 在内存中绝对连续；
     - 任意状态的失败指针满足 `fail[s] < s`，单趟 BFS 即可完成全部转移补全与输出闭包合并。
   - **稠密扁平层（Hot Dense Tier）**：深度 `<= maxDenseDepth (3)` 且状态数 `< maxDenseStates (4096)` 的热态全部展开为完整 DFA 一维数组 `trans[state*stride + cls]`。由于自然文本中 >95% 的字节停留在深度 0..3，扫描主循环只需 **1 次数组索引、0 次 failure 跳转、0 次分支预测失败**。
   - **压缩稀疏层（Cold CSR Sparse Tier）**：深度 `>= 4` 的深层尾态（占 5 万规则总状态数的 95%+，但出度几乎都是 `0..2`）采用图计算常用的 **CSR（Compressed Sparse Row）** 紧凑数组存储（`sparseOff []int32`、`sparseLen []uint16`、`edgeCls []uint16`、`edgeNext []int32`），消除 `States × Alphabet` 二次内存爆炸，**直接将 46K 规则 DFA 内存压缩 ~10 倍**，同时让热点 `trans` 表常驻 CPU L2/L3 缓存。
2. **字符等价类压缩（Alphabet Compression）**（L165-L173）
   - 仅统计规则中实际出现过的字节，将 256 字节映射为 `[0, stride)` 的紧凑等价类 `charClass[256]uint16`（Class 0 统一代表所有未出现字节，直接回到根节点 0），进一步缩小 `trans` 宽度。
3. **输出表扁平化与构建期内存回收**（L309-L328）
   - 每个状态命中的规则下标全部平铺到连续切片 `outRules []int32`，通过 `(outOffset[st], outLen[st])` 索引，避免 `[][]int32` 带来的指针追逐与 GC 扫描压力；
   - `Build()` 末尾立即置空 `ac.nodes = nil`（若无稀疏态连 `ac.fail` 也释放），构建期临时 `map[byte]int32` 全部交还 GC。

### 设计 2：32 字节高熵锚点滑动窗口（`selectBestAnchorWindow`）

源码：`pkg/dsl/ahocorasick.go`（L18-L21, L74-L130）

- 常量 `maxMPMAnchorLen = 32` 封顶写入自动机的模式串长度（借鉴 Suricata `fast_pattern`）。
- **数学完备性**：若输入文本包含长度为 120 字节的完整模式串 `P`，则它**必然**包含 `P` 中任意连续 32 字节子串 `W`；因此用 `W` 做 Phase-1 召回、Phase-2 校验完整 `P`，**绝不会漏报**。
- **熵与去模板打分**：窗口以步长 8 滑动 + 强制评估末尾窗口（URL/路径尾缀往往是唯一组件名），对不同字节数（`uniq*5`）与稀有字符（非 ASCII/数字/符号 `rare*2`）加分，对 `<html`、`content-type`、`javascript`、`href="` 等 20 个常见 HTML 模板片段重罚（`-35`），大幅降低 Phase-1 误召回率。

### 设计 3：全库文档频率（DF）选锚 + Go RE2 AST 必含字面量提取

源码：`pkg/dsl/engine.go`（L150-L418, L477-L630）

- **两趟编译选锚**：
  - **Pass 1**：预解析所有 `Rule.Expr` 与 `Matchers`，统计每个安全字面量在整个规则库中的文档频率 `freq[lit]`。
  - **Pass 2 稀有度 + 字段价值联合打分（`scoreFieldAnchor`）**：
    - 字段权重梯度：`exactHash (+500)` > `server / title / cert / meta_generator (+60)` > `headers (+30)` > `banner (+10)` > `body (+0)`；
    - 长度加分 `min(len, 32) * 10`，高频词惩罚 `-df * 6`，常见模板词惩罚 `-200`。
  - **逻辑语义精确锚定**：
    - `AND` 规则只需在**单一最稀有字段**注册 1 个锚点，其余条件留给 Phase-2 短路验证；
    - `OR` 规则要求每个分支均可锚定（否则安全退化至 `unanchored`，绝不漏报）；
    - `Contains`/`Hex` 内部为 AND（取最稀有 1 个），`Equals`/`Prefix`/`Suffix` 内部为 OR（全量注册）。
- **正则自动锚定（`extractRegexRequiredLiteral`）**：调用 Go 标准库 `regexp/syntax` 解析并 `Simplify()` 正则 AST，合并相邻 `OpLiteral`/`OpConcat` 节点，自动提取长度 `>= 3` 的数学必含字面量写入 Aho-Corasick（例如 `(?i)Apache/([0-9.]+)` 自动提取 `apache/`）。绝大部分资产连 `regexp.Match` 都不会触发！
- **UTF-8 / 二进制安全折叠（`asciiSafeAnchor`）**：对含中文/二进制字节的模式串仅做字节级 ASCII 小写映射，绝不调用会导致非 UTF-8 二进制被替换成 `U+FFFD` 的 `strings.ToLower`；若含非 ASCII 大小写字符（如 `É`/`Ж`）则安全抽取不含此类字符的最长连续子段。

### 设计 4：Suricata 风格 8 路 Sticky-Buffer 零拷贝就地扫描

源码：`pkg/dsl/engine.go`（L967-L1005）、`pkg/dsl/ahocorasick.go`（L5-L16, L331-L443）

- 规则按目标字段隔离编译进 **8 个独立的 Sticky-Buffer 自动机**：`serverAC`、`titleAC`、`headersAC`、`bodyAC`、`metaAC`、`bannerAC`、`certAC`、`anyAC`。
- 扫描时直接把 `rec.HTTP.Title`、`rec.HTTP.BodyPreview` 等原始只读 `string` 传给 `ScanString`，内层循环通过 `ac.charClass[asciiLower[text[i]]]` 完成**就地大小写折叠 + 状态转移**：
  - **0 次整包字符串拼接**；
  - **0 次 `strings.ToLower` 副本分配**；
  - `title` 规则绝不会去扫描 64 KB 的 `body`，从源头消除跨字段误扫开销。

### 设计 5：Coraza 风格 `sync.Pool` + 单调代际计数器 O(1) 去重

源码：`pkg/dsl/engine.go`（L85-L91, L450-L457, L882-L890, L984-L993）

```go
type matchScratch struct {
    visited []uint32 // 长度等于规则总数 nRules，跨请求复用
    gen     uint32   // 单调递增代际号；每匹配一个资产只需 sc.gen++
    hdrBuf  []byte   // 复用缓冲区，零分配序列化 HTTP Headers
}
```

- 传统 `map[int]bool` 或 `make([]bool, 50000)` 每次匹配都要分配或 `memset` 50 KB 内存；
- 采用代际计数后，单次匹配仅做 `sc.gen++`（`O(1)`，约 1 ns），判断 `visited[idx] != gen` 即可去重；仅在 `uint32` 跑满 **42.9 亿次**回绕为 0 时才执行一次 `clear(sc.visited)`。
- HTTP Headers 序列化直接复用 `sc.hdrBuf[:0]`，配合 `headersAC.ScanBytes(sc.hdrBuf, ...)` 实现零堆分配扫描。

### 设计 6：Phase-0 O(1) 精确哈希表

源码：`pkg/dsl/engine.go`（L98-L104, L941-L965）

对 `icon_hash`、`dom_hash`、`body_hash`、`header_hash`、`jarm`、`ja4s` 6 类强特征哈希直接构建 `map[string][]int`，Phase-0 直接 O(1) 查表，耗时 `< 100 ns`。

### 设计 7：线性时间 RE2 与 `Excludes` 置信度消歧

源码：`pkg/dsl/engine.go`（L1017-L1052）

- 全引擎强制使用 Go 标准库 `regexp`（Thompson NFA / RE2 实现），严格保证最坏情况时间复杂度 `O(TextLen)`，彻底免疫 ReDoS 攻击。
- `Excludes` 消歧按置信度优先结算，防止双向排斥导致互相湮灭，也防止已被抑制的规则传递误杀第三方产品。

### 设计 8：O(1) CPE 覆盖率双索引

源码：`pkg/dsl/engine.go`（L117-L118, L423-L436, L853-L872）

启动时构建 `cpeVPIndex`（`part:vendor:product` 与 `*:vendor:product` → 规则下标）和 `prodNameIndex`（规范化产品名 → 规则下标），使 `HasRuleForCPE` / `FindRulesByCPE` 从 `O(Rules)` 降至 **`O(1)`**（在 `cpe-crawl` 71,760 个候选去重场景中将耗时从 **3+ 分钟压缩至 `< 1s`**）。

---

## 1.4 指纹引擎源码运行轨迹（编译期 → 匹配期）

### 编译期（启动时执行一次）

1. **加载规则**：`dsl.LoadDir("templates/fingerprints")` 或 `dsl.LoadRulesPaths(...)`（`engine.go` L677-L745）递归解析 `.yaml` / `.yml` / `.json` / `.jsonl` 文件为 `[]dsl.Rule`。
2. **Pass 1 统计词频**：`NewEngine(rules)`（L129-L186）解析 `Rule.Expr` AST 并累加全库字面量文档频率 `freq`。
3. **Pass 2 规则编译与选锚**（L197-L437）：编译 `VersionRegex`、解码 `Hex`、编译 RE2 `Regex`，执行 `pickFastPattern` / `scoreFieldAnchor` / `extractRegexRequiredLiteral`，将锚点注册至 Phase-0 哈希表或对应 Sticky-Buffer 自动机，并填充 `cpeVPIndex`。
4. **Pass 3 自动机构建**（L439-L458）：依次调用 8 个自动机的 `.Build()`（BFS 重编号 → 稠密表 + CSR 稀疏表 → 输出表平铺 → 释放临时 Trie），初始化 `scratchPool`。

### 匹配期（每个资产调用 `eng.Match(rec)`）

1. **取 Scratch**：`sc := e.scratchPool.Get().(*matchScratch)`，`sc.gen++`（`defer Put` 归还）。
2. **Phase-0 哈希直查**：依次查 6 个精确哈希表，命中则回调 `evalCandidate(idx)`。
3. **Phase-1 8 路 Sticky-Buffer 扫描**：仅对 `rec` 中非空字段调用对应 `ScanString` / `ScanBytes`，首次命中的规则下标标记 `visited[idx] = gen` 并回调 `evalCandidate(idx)`。
4. **Phase-2 精确校验与版本提取**：`evalCandidate` 先做 `protocolMatches` 快速过滤，再调用 `evaluateRule` 验证全部 `Matchers` 或 `Expr` AST，通过后用 `cr.versionRe` 提取版本号并套用 `cpe.ApplyVersion(cr.rule.CPE, version)`。
5. **消歧输出**：扫描 `e.unanchored`（通常极少），执行 `Excludes` 置信度过滤，返回最终 `[]schema.FingerprintMatch`。

---

## 1.5 实测性能基准与压测复现

| 规则规模 | 加载与编译耗时 | 堆内存增量 | 单资产平均 `Match()` 延迟 | 单核理论吞吐 |
|---|---:|---:|---:|---:|
| **13,868 条**（`v1.5.0` 全内置规则：核心 YAML + `oss_community` + `cpe_auto_gold` + `cpe_auto_silver`） | **524 ms** | **42.57 MB** | **16 µs** | **~62,500 assets/s** |
| **46,810+ 条**（外挂大规模商业/扩展规则包实测） | ~1.8 s | **~83 MB** | **~38 µs** | **25,000+ assets/s** |

```bash
# 运行内置指纹引擎单元测试与竞态检测
go test -v -race ./pkg/dsl/...

# 运行标准匹配基准压测（含内存分配统计）
go test -bench=Benchmark -benchmem ./pkg/dsl/...

# 指定外部大规模 JSONL 规则包运行全量内存/精度/吞吐压测
CFS_BENCH_RULE_PACK=/path/to/large_pack.jsonl go test -v -run TestLargeScaleRulePackLoadMemoryAndAccuracy ./pkg/dsl/...
CFS_BENCH_RULE_PACK=/path/to/large_pack.jsonl go test -bench=BenchmarkLargeScaleRulePackMatch -benchmem ./pkg/dsl/...
```

---

# 第二部分：探针引擎高性能设计与源码运行指南

Cyberspace Scanner 的探针引擎并非单一的端口扫描器，而是一套**四级漏斗式分层探测架构**：越靠近底层的阶段并发越高、单包成本越低、状态越轻，把 99% 的关闭端口、防火墙黑洞与假端口拦截在前两层，仅让真实存活服务进入重量级 L7 深度采集。

## 2.1 全栈四级探针漏斗架构

```mermaid
flowchart LR
    subgraph L1["Layer 1: L3/L4 无状态高速发现 (internal/discovery + pkg/netengine)"]
        D1["BlackRock Feistel 全网打散 & 零重叠分片"]
        D2["Linux AF_PACKET + cBPF 内核卸载\n+ sendmmsg/recvmmsg 64帧批量收发"]
        D3["SipHash-2-4 无状态 Cookie\n+ 被动 p0f/JA4TS & Tarpit 识别"]
        D4["可选: 用户态无状态 LZR TCP (--engine=lzr)\n独立异步 UDP 池 / GPS-Lite / IPv6 TGA"]
    end

    subgraph L2["Layer 2: Stage A LZR 假端口熔断与首包预分类 (internal/prober/lzr)"]
        A1["单 IP 开放端口熔断\n(MaxOpenPortsPerIP=50, 有界内存 100K IP)"]
        A2["已知标准端口 0-RTT 直通\n非标端口 450ms 首包/HEAD 二选一分类"]
    end

    subgraph L3["Layer 3: Stage B 协议插件 & YAML 探针 (internal/prober + plugins + pkg/dsl/probe.go)"]
        B1["20+ 原生 Go StatefulProbe 插件\n(HTTP/TLS/SSH/SMB/DB/ICS/QUIC/Kerberos)"]
        B2["67 条预编译 YAML 声明式探针\n(O(1) 端口匹配 + 上限6次兜底)"]
        B3["零重拨 SniffJA4SConn / zcrypto 回退\nSAN VHost(<=3) / Alt-Svc H3 QUIC 追踪"]
    end

    subgraph L4["Layer 4: Web 深度采集与多模态指纹 (internal/prober/crawler)"]
        C1["Keep-Alive 连接池 / UTF-8 安全截断\nDOM 骨架(<=512标签) / Favicon MMH3 & pHash / SimHash+LSH"]
    end

    L1 -->|"Topic: scan.discovered\n(*schema.DiscoveryHit)"| L2
    L2 -->|"放行真实端口 + ProtocolHint"| L3
    L3 --> L4
    L4 -->|"Topic: scan.probed\n(*schema.AssetRecord)"| NEXT["internal/enricher\n(指纹引擎 + 漏洞 + 风险 + 落库)"]
```

---

## 2.2 L3/L4 发现探针七大高性能技术

### 技术 1：BlackRock Feistel 无状态全网打散与 O(1) 分片

源码：`pkg/netengine/blackrock.go`（L8-L111）、`pkg/netengine/targetset.go`

- **问题**：扫描 `/8` 或 `0.0.0.0/0` 时不能将几十亿 `(IP, Port)` 存进数组再 `rand.Shuffle`，否则直接 OOM；若顺序扫描则会瞬间打爆目标单个 `/24` 出口网关。
- **方案**：实现 ZMap / Masscan 同源的 **Cycle-Walking Luby-Rackoff（4 轮 Feistel）双射置换**（采用 SplitMix64 混合轮函数，0 堆分配），仅需 **64 字节内存** 即可将 `[0, total)` 伪随机一一映射到全网 `(IP, Port)`。
- **天然分片与断点续扫**：分布式多节点通过 `ShardBounds(total, shardID, shardTotal)` 直接切分线性区间 `[start, end)` 实现零通信、零重叠分片；`checkpoint.go` 只需落盘一个 `NextIndex uint64` 即可随时中断恢复。

### 技术 2：Linux `AF_PACKET` + Classic BPF 内核态卸载过滤

源码：`pkg/netengine/engine_linux.go`（L36-L211）

- 普通原始套接字会把网卡收到的**所有流量**（包括自己发出的 SYN 包、无关 UDP/ICMP、已建立连接的流量）全部拷贝到用户态，导致严重 CPU 空转。
- 本引擎在 `OpenAFPacket` / `OpenAFPacketLZR` 启动时直接通过 `SO_ATTACH_FILTER` 注入手写 **14 条 Classic BPF 字节码**：
  - `[0..1]` 读取 `skb->pkt_type`，内核态直接丢弃 `PACKET_OUTGOING (4)`，自己的发包绝不唤醒 RX；
  - `[2..7]` 严格校验 `EtherType == 0x0800`、`IP.Proto == 6 (TCP)`、`FragOffset == 0`（防分片偏移越界）；
  - **SYN 模式**（`attachTCPv4SYNACKBPF`）：按可变 IP 头长 `IHL` 精准定位 TCP Flags，仅放行 `(Flags & 0x12) == 0x12`（SYN+ACK），且 `snaplen = 160B`（刚好覆盖以太网 + IP + TCP Options，用于零额外发包提取被动 **`p0f / JA4TS`** 及识别极小窗口 **TCP Tarpit** 蜜罐！）；
  - **LZR 模式**（`attachTCPv4LZRPortRangeBPF`）：仅放行目的端口落入专用范围 `[50000, 50255]` 的 TCP 包，`snaplen = 1600B` 以捕获首包应用层 Banner。
- 同时将内核接收/发送缓冲区扩容至 **`16 MiB ~ 32 MiB`**（`SO_RCVBUF`/`SO_SNDBUF`），抵抗高 PPS 突发丢包。

### 技术 3：零 CGo `SYS_SENDMMSG` / `SYS_RECVMMSG` 批量系统调用

源码：`pkg/netengine/mmsg_linux.go`（L1-L121）、`internal/discovery/scanner.go`（L451-L525）

- 逐包调用 `sendto`/`recvfrom` 时，每次用户态/内核态切换（Context Switch + Spectre/Meltdown 缓解开销）会成为 PPS 的最大瓶颈。
- 本引擎直接通过 `syscall.Syscall6` 调用 Linux 原生 **`SYS_SENDMMSG` / `SYS_RECVMMSG`**（零 CGo，支持 `amd64` 与 `arm64`），单次系统调用批量收发最多 **64 个以太网帧**：
  - **零堆分配栈数组**：`n <= 64` 时直接使用栈上 `var stackMsgs [64]mmsghdr` 与 `var stackIovs [64]syscall.Iovec`；
  - **`MSG_WAITFORONE` 标志**：接收端在低流量下收到第 1 个包即刻返回（无额外延迟），在高 PPS 突发下一次 syscall 最多排空 64 个包；
  - **连续 Slab 内存池**：RX 协程启动时一次性分配 `rxSlab := make([]byte, 64*256)` 切片复用，解析使用栈上 `var parsed netengine.ParsedSYNACK`，全链路零 GC 压力；
  - **自适应批大小**：内网模式（`--profile=intranet`）或低速 `< 2000 PPS` 自动缩小批次（1..16）平滑发包防打挂内网交换机；公网高速模式自动满载 64 帧批发。

### 技术 4：无状态 SipHash-2-4 Cookie（零连接状态表）

源码：`pkg/netengine/cookie.go`（L9-L96）

- 传统有状态扫描器必须在内存中维护几百万条待响应请求表；
- `CookieGen` 用随机 128-bit 密钥执行零分配 **SipHash-2-4**（2 个 64-bit word，纯位旋转指令），将目标 IP/Port 哈希写入 TCP SYN 的初始序列号 `SeqNum`（或 UDP 探测载荷的 Transaction ID）；
- RX 收到 SYN-ACK 时仅需验证 `AckNum - 1 == Cookie(SrcIP, SrcPort, DstPort)` 即可在 **O(1) 时间、0 状态表内存** 下确认合法性并过滤伪造回包；UDP 模式支持跨分钟边界的 `[curBucket, curBucket-1]` 双时间桶校验。

### 技术 5：用户态无状态 TCP LZR 引擎（`--engine=lzr`，零 `TIME_WAIT`）

源码：`pkg/netengine/lzr_tcp.go`（L13-L230）、`internal/discovery/lzr_raw.go`

灵感源自 **USENIX Security '21 LZR**，解决全网扫描中大量防火墙/中间盒（SYN-Proxy、RST-on-data、Echo 中间盒）产生 50%+ 虚假开放端口导致下游 L7 探针雪崩的痛点：

- 收到 SYN-ACK 后，不交由内核 TCP 协议栈建连，而是由用户态 `LZRStateMachine` 直接用零分配 `BuildTCPData` 构造 `ACK`（对 SSH/SMTP/MySQL 等 Server-First 端口）或 `ACK+PSH`（携带轻量 HTTP 问候包）完成握手；
- 拿到第一个应用层响应包后立即发 `RST` 拆除连接——**完全绕过 Linux 内核连接跟踪与 `TIME_WAIT` 套接字耗尽瓶颈**；
- 每个在途流 `lzrFlow` 仅约 **64 字节**（上限 `lzrMaxFlows = 65536`，仅占 ~4 MB 内存），过滤掉中间盒假端口后再向 `TopicScanDiscovered` 投递已附带 `InitialBanner` 的真实命中！
- **部署前置要求**：开启 `--engine=lzr` 时在宿主机加一条 iptables 阻止内核对专用源端口段自动回 RST：
  ```bash
  iptables -A OUTPUT -p tcp --tcp-flags RST RST --sport 50000:50255 -j DROP
  ```

### 技术 6：收发解耦异步无状态 UDP 探针池

源码：`internal/discovery/scanner.go`（L650-L790）、`internal/discovery/udp_probe.go`、`udp_extra.go`

- 摒弃“每目标开一个协程等超时”的慢速模型：启动 **4 个共享临时 UDP Socket**（各自 `8 MiB` 收发缓冲）+ 按需绑定固定源端口（如 NTP/IKE 等要求固定源端口的协议）；
- TX 协程按 BlackRock + 令牌桶全速发包，独立 RX 协程群异步解包并结合 SipHash Cookie 分类，单包直接产出 `ProtocolHint` 与 `InitialBanner`，对于 TFTP/SSDP/mDNS 等临时端口回包协议通过 `ephPorts` 精确关联。

### 技术 7：SOTA 搜索空间剪枝与 O(32)/O(128) 排除树

- **双栈二进制 Radix 排除树（`pkg/netengine/exclude_trie.go`）**：无论加载 10 条还是 50,000 条 Bogon / Opt-out 排除 CIDR，单次查询严格 `<= 32` 次位运算（IPv4）或 `<= 128` 次（IPv6），插入超网时自动剪枝冗余子网，且支持控制面 `/api/v1/excludes` 原子热切换。
- **GPS-Lite 65K 端口预测（`internal/discovery/gps.go`）**：借鉴 SIGCOMM '22 GPS，从历史资产中学习端口/服务共现先验，在有限预算下优先探测高命中率的非标高端口。
- **IPv6 6Tree/6Hit TGA + 别名 `/64` 过滤（`internal/discovery/ipv6_tga.go`）**：通过熵分裂 + UCB1 在线反馈聚焦活跃 IPv6 地址空间，并用 Gasser IMC '18 16 探针正交半字节算法剔除泛响应别名 `/64` 网段。

---

## 2.3 Stage A：LZR 假端口熔断与首包预分类

源码：`internal/prober/lzr/classifier.go`（L1-L209）

当 `DiscoveryHit` 进入 `internal/prober/worker.go` 时，先经过 Stage A 两道极速闸门：

1. **有界内存假端口熔断器（`RecordOpenPortForTask`, L50-L71）**
   - 按 `(taskID, ip)` 统计已发现开放端口数；一旦超过 `--max-open-ports`（默认 `50`），立即熔断标记 `suspect_fake` 并跳过全部重量级 L7 探测，防止单个防火墙全端口放行 IP 拖死整个 Prober 池。
   - 追踪表硬上限 `maxTrackedIPs = 100,000`，触顶自动淘汰一半键，保障常驻守护进程内存严格有界。
2. **标准端口 0-RTT 直通 + 非标端口两步极速预分类（`PreClassify`, L110-L209）**
   - 对 40+ 个语义明确的常见端口（如 443/8443 → `https`，80/8080/9200 → `http`，22/2222 → `ssh`，6379 → `redis`，445 → `smb`，102 → `s7`，502 → `modbus` 等）**0 RTT 零探测直通** Stage B；刻意放开 8000/9000 等常见混用端口交由实测判定。
   - 对非标端口使用 `450ms` 短超时建连：
     - **Step 1**：直接 `Read(512B)` 等待 Server-First 协议吐出 Banner，通过 `ClassifyBanner` 零正则字节前缀匹配即时识别 12 类协议（SSH/HTTP/SMTP/FTP/POP3/IMAP/VNC/NATS/Rsync/Redis/MySQL/TLS）；
     - **Step 2**：若服务端静默，立刻发送 38 字节 `HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n`：返回 `HTTP/` 归类为 `http`，返回 TLS Alert (`0x15 0x03`) 或提示 HTTPS 则精准归类为 `https`！

---

## 2.4 Stage B：协议插件、YAML 探针与 Web/TLS 零重拨采集

### 1. 短路路由与并发控制（`internal/prober/worker.go`）

- 默认启动 `Workers = 32` 协程池消费 `TopicScanDiscovered`（有界缓冲区 `512`，天然向上游反压）。
- **单资产最优短路路径**：
  1. **UDP 命中直通**：非 QUIC 的单包 UDP 命中（已带 `ProtocolHint` & `InitialBanner`）直接封装 `AssetRecord` 投递 Enricher，**0 二次网络往返**；QUIC 命中走纯 Go RFC 9001 TLS-in-QUIC 解密提取 X.509 证书与 `q13` JA4S。
  2. **Stage A 假端口熔断** → 命中直接退出。
  3. **声明式 YAML 探针（`pkg/dsl/probe.go`）**：当 LZR 未判出协议时，先按 `portSet` O(1) 端口索引执行 `ExecuteForPort`；若仍无 Banner，再执行 `ExecuteFallback(..., maxProbes=6)` 严格封顶最多尝试 6 个高价值载荷，避免 Nmap 式的漫长全探针轮询。所有 YAML 探针的 `SendHex`/`ContainsHex`/`Regex`/`VersionRegex` 均在启动期一次性预编译。
  4. **20+ 原生 Go `StatefulProbe` 插件（`internal/prober/plugins/`）**：覆盖 HTTP/HTTPS、SSH（HASSH）、SMB2/NTLMSSP、MySQL/PG/MSSQL/Redis/MongoDB、RDP、LDAP STARTTLS、S7/Modbus/BACnet 工控、QUIC、Kerberos、AMQP/MQTT/SOCKS5/AJP/JDWP 等。
  5. **智能升级与多维扩展**：
     - HTTP 返回 400 `"plain HTTP request was sent to HTTPS port"` 时自动原址无缝升级重探 `https`；
     - HTTPS 证书解析出额外 SAN 虚拟主机域名时自动带 SNI + `Host` 二次抓取（硬上限 `maxSANVHostReprobes = 3` 防 CDN 巨型多域名证书放大爆炸）；
     - HTTP 响应头含 `Alt-Svc: h3=":443"` 时自动派生 UDP QUIC 探测。

### 2. TLS 零重拨 JA4S 抓取（`pkg/tlsx/ja4s_sniff.go`）

- 传统实现往往需要为采集 JA4S 单独再发起一次 TCP+TLS 握手（耗时翻倍且增加对端日志噪声）。
- `SniffJA4SConn` 包装底层 `net.Conn`，在 `crypto/tls` 执行**主 HTTPS 握手**的同一连接上旁路截获前 `4 KiB` 原始 `ServerHello` 报文并解析出完整 FoxIO 合规 `JA4S`；解析完毕（或超过 `4 KiB`）立即置位 `done = true` 并释放 `buf = nil`，后续 HTTP 正文读取完全零拷贝直通。
- 同时内置 `allTLSCipherSuites()`（包含传统/弱加密套件）并在握手失败时回退至 `zmap/zcrypto`（`pkg/tlsx/zcrypto_fallback.go`），确保老旧 TLS 1.0/1.1/RC4/3DES 设备不丢资产。

### 3. Web 采集与有界多模态计算（`internal/prober/crawler/`）

- **连接复用**：同一目标的首页、重定向、`favicon.ico` 与 `robots.txt` 共享带 Keep-Alive 的 `http.Transport` 连接池，避免重复 TCP/TLS 三次握手。
- **严格内存与 CPU 上界**：
  - `ExtractMetaJSRedirect` 仅扫描前 `8 KiB` HTML，避免在 5 MB 单页应用里跑正则；
  - `ComputeDOMHash` 最多抽取 `512` 个 HTML 标签骨架；`ExtractJSPaths` 上限 `20` 条；`ExtractTitle` UTF-8 安全截断至 `200` 字节；
  - 一次抓取同步产出 `FaviconHash`（RFC 2045 Base64-76 换行 MurmurHash3-32）、`FaviconPHash` + LSH Bands、`DOMHash`、`DOMSimHash` + LSH Bands 与 `BodyMMH3`，直接支撑后端 O(1) 相似资产检索与实体聚类。

---

## 2.5 探针引擎源码运行轨迹

以 Linux 公网高速扫描 `scanner run --engine=lzr --profile=internet --rate=20000 --targets=198.51.100.0/24 --ports=top100` 为例：

1. **任务编译**：`discovery.Worker.executeTask` 调用 `CompileDualStackTargets` 将目标压缩为 `IPv4TargetSet`（同时经 `PrefixTrie` O(32) 剔除 Bogon/排除段）。
2. **TX/RX 双协程并发**：
   - **TX 协程**：循环遍历 `ShardBounds` 区间，通过 `BlackRock.Permute(i)` 映射出随机 `(dstIP, dstPort)` → `CookieGen.TCPCookie` 算无状态 Seq → 零分配填满 64 帧 `txSlab` → `AdaptiveLimiter.Wait` 控速 → 单次 `SYS_SENDMMSG` 推出 64 帧。
   - **RX 协程**：`AF_PACKET` cBPF 内核态滤除所有无关流量 → `SYS_RECVMMSG (MSG_WAITFORONE)` 批量收帧 → `LZRStateMachine` 用户态完成 ACK/首包抓 Banner 并过滤中间盒，同时附带被动 `p0f/JA4TS` → 发送 `RST` 释放对端 → 投递 `*schema.DiscoveryHit` 至 `TopicScanDiscovered`。
3. **Stage A + Stage B 探测**：`prober.Worker` 消费命中 → 假端口熔断检查 → 若未分类则 LZR PreClassify → 按协议路由至 Go 插件（如 `HTTPProbe` 叠加 `SniffJA4SConn` 零重拨抓取 TLS/JA4S + Web 爬虫提取多模态哈希）或预编译 YAML 探针 → 投递 `*schema.AssetRecord` 至 `TopicScanProbed`。
4. **Enricher 指纹识别与落库**：`enricher.Worker` 并发池调用 `dsl.Engine.Match(rec)`（16 µs 三阶段匹配）→ 主动版本补全 → CPE/CVE/KEV → 蜜罐与 `/24` 中间盒降噪 → `zlint` 证书审计 → Risk 评分 → `StateHash` 漂移 Diff → 持久化。

---

# 第三部分：生产调优参数矩阵与 Profiling 实战

## 3.1 推荐运行参数矩阵

| 场景 | 引擎与配置 | 关键参数建议 | 工程说明 |
|---|---|---|---|
| **企业内网安全扫描** | `--engine=connect` 或 `raw` + `--profile=intranet` | `--rate=500~2000 --timeout=2s --max-open-ports=50` | 开启自适应退避限速与小批量发包（1..16 帧），避免打满防火墙连接表或触发 IDS 封禁 |
| **公网中等规模测绘** | `--engine=raw` + `--profile=internet` + `--exclude-bogons` | `--rate=10000~50000 --retries=2 --checkpoint=scan.ckpt` | 满载 64 帧 `sendmmsg` 批量收发；`--retries=2` 补偿公网丢包；支持断点续扫 |
| **公网强抗中间盒测绘** | `--engine=lzr` + `--profile=internet` + `--exclude-bogons` | 同上 + 配置 `iptables` 拦截 `50000:50255` 内核 RST | 用户态过滤 SYN-Proxy / 防火墙假端口，零 `TIME_WAIT`，大幅降低下游 Prober 负载 |
| **分布式多节点集群** | `--transport=nats --storage=opensearch` | `--shard-id=k --shard-total=N` + 独立 `--role=discovery\|prober\|enricher` | BlackRock 零重叠水平扩展，NATS Queue Group 自动负载均衡 |
| **与 ZMap/Masscan 联用** | `--engine=stdin` | `zmap -p 443 ... \| scanner run --engine=stdin` | 直接复用外部 DPDK/PF_RING 超高速发现流，无缝接入本系统 LZR + 深度协议 + 13.8K 指纹管道 |

## 3.2 Linux 宿主机内核调优（高 PPS Raw/LZR 模式）

```bash
# 1. 放宽 socket 缓冲区上限以匹配 AF_PACKET 的 16-32 MiB 设置
sudo sysctl -w net.core.rmem_max=67108864
sudo sysctl -w net.core.wmem_max=67108864
sudo sysctl -w net.core.netdev_max_backlog=250000

# 2. 赋予二进制 CAP_NET_RAW，无需 root 运行
sudo setcap cap_net_raw,cap_net_admin=eip ./scanner

# 3. 仅在 --engine=lzr 时抑制内核自动 RST
sudo iptables -A OUTPUT -p tcp --tcp-flags RST RST --sport 50000:50255 -j DROP
```

## 3.3 性能剖析与瓶颈定位命令

```bash
# 1. 指纹引擎 CPU 与内存分配火焰图（确认 ScanString/ScanBytes 为 0 allocs/op）
go test -bench=Benchmark -benchmem -cpuprofile=/tmp/dsl_cpu.prof -memprofile=/tmp/dsl_mem.prof ./pkg/dsl/...
go tool pprof -top /tmp/dsl_cpu.prof
go tool pprof -top -alloc_space /tmp/dsl_mem.prof

# 2. 检查实时扫描吞吐与各阶段丢包/熔断指标（开启 --metrics-listen=127.0.0.1:19100）
curl -s http://127.0.0.1:19100/metrics | grep -E "discovery_|prober_|enricher_"
```
