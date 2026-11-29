# 网络空间测绘系统架构对标分析：Cyberspace Scanner vs. 行业主流测绘引擎

本文档客观对标全球及国内主流网络空间测绘引擎（**Censys、Shodan、商业测绘引擎、ZoomEye、360 Quake**），逐项拆解核心功能点，明确哪些能力可以通过**架构与算法工程化达到同一甚至超越水平**，以及哪些属于**基础设施与多年数据沉淀壁垒（明确说明原因与扩展挂接点）**。

---

## 一、核心功能点逐项对标矩阵

| 能力域 | Censys | Shodan | 商业测绘引擎 | ZoomEye | 360 Quake | Cyberspace Scanner（本系统目标态） | 对标结论 |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- | :--- |
| **1. 无状态高速发包** | ZMap（单端口极速） | 自研分布式探针 | Masscan（AGPL） | 自研分布探针 | 自研分布探针 | 纯 Go `AF_PACKET` SYN-Cookie（`126 ns/op, 0 allocs/op`）+ BlackRock 分片 + 双栈排除 + 断点续扫 | **引擎层达同水平（且零 AGPL/CGo）** |
| **2. 非标端口与假开放过滤** | **LZR**（原创） | 部分支持 | 基础多协议轮询 | 支持 | 支持 | 内置 **LZR Stage A 预判 + 假端口熔断 + 非标端口 YAML 回退** | **达 Censys 同水平** |
| **3. TCP/UDP/现代协议** | ~40 核心 + QUIC | 200+ | 380+ | 200+ | 200+ | Go 重交互插件 + 67 条 YAML 探针 + 18 种 UDP（含 **QUIC/HTTP3**、13 种工控），实测 ProtoSim 命中 **85 协议** | **架构与覆盖率达开源第一梯队** |
| **4. 指纹引擎架构** | 闭源标注器 | 闭源 CPE | 多模 AC 自动机 + 跨字段布尔 | 自研组件库 | 自研多维指纹 | **V2 引擎：纯 Go Aho-Corasick 多模自动机 + 跨字段 `matchers`（AND/OR/NOT）+ 版本提取合一**，万级规则亚毫秒级 | **引擎性能与表达力达商业第一梯队水平** |
| **5. 漏洞/CVE/CPE 关联** | 商业版支持 | **强项（CPE + CVE）** | 基础版本提取 | **强项（组件+CVE）** | **强项（漏洞测绘）** | 内置 **CPE 2.3 自动生成 + SemVer 区间 CVE 匹配引擎（`pkg/vuln`）+ YAML 漏洞库** | **引擎能力达 Shodan/ZoomEye 同水平** |
| **6. 密码学与证书深度** | **行业标杆（ZCrypto/ZLint/JARM）** | JARM + 证书链 | JARM/JA3S + 基础证书 | 证书检索 | 证书检索 | **主动 JARM + JA4S + SPKI/SHA1/SHA256 + 密钥强度/签名算法 + 15+ 条 RFC/CABForum 审计** | **核心字段达 Censys/Shodan 水平** |
| **7. Web 深度测绘** | HTTP/HTML | Favicon mmh3 + 截图 | `icon_hash` + DOM Hash + 爬虫 | Web 指纹 | `icon_hash` + `body_hash` + 路径 | **Favicon mmh3 + Body mmh3 + Header Hash + DOM Hash + `/robots.txt` + WAF/CDN 检测 + 跳转链** | **除无头浏览器截图外达同水平** |
| **8. 查询语法与动态聚合** | CensQL + 动态分面 | 过滤器 + Facets | 布尔 AST + `qbase64` + 左侧聚合 | 布尔语法 + 聚合 | 布尔语法 + 聚合 | **完整括号/AND/OR/NOT AST + `qbase64` 兼容 + 随查询 `q` 实时动态聚合 Facets + OpenSearch 原生聚合** | **交互与语法达五大产品同水平** |
| **9. 主机全景视图与变更** | **Host View + Diff** | **Host Page** | 资产列表 + 聚合 | Host 视图 | 资产详情 + 变更 | **`/api/v1/host/{ip}` 主机全景画像抽屉 + Asset Drift 实时变更流 + 高危暴露告警 + 周期巡检** | **达 Censys/Shodan 同水平** |
| **10. 开源与私有化部署** | 闭源 SaaS | 闭源 SaaS | 闭源商业版 | 闭源 SaaS | 闭源 SaaS | **Apache-2.0 纯开源，单二进制秒起 + NATS Queue Group 水平扩展 + `--api-key` 鉴权 + Prometheus `/metrics`** | **显著超越（全自主可控）** |

---

## 二、客观说明：哪些能力“确无法仅靠本开源系统达到”及原因

为了不做虚幻承诺，以下 **5 类能力属于基础设施投入、多年数据沉淀或商业合规采购范畴**，任何新建开源引擎在没有同等重资产投入前都无法直接等同于商业 SaaS，但本系统已为每一项预留了**标准化的外部扩展接口**：

1. **全球全网 40 亿 IPv4 每日高频刷新（商业 SaaS 测绘核心壁垒）**
   * **达不到的原因**：本质瓶颈不是扫描器代码速度，而是**多地海外/国内 BGP 机房带宽（10G~100Gbps）、多出口 IP 池抗封禁、以及持续高昂的云带宽与存储成本**。
   * **系统已留接口**：`BlackRock` 原生分片（`--shard-id / --shard-total`）+ `NATS Queue Group` 多探针机水平扩展 + `OpenSearch` 分布式索引，只要接入多台公网探针机即可线性扩容。
2. **十年沉淀的 30,000+ 私有长尾指纹与历史漏洞库（商业闭源规则库）**
   * **达不到的原因**：需要多年全网样本人工标注与客户实战反馈累积，且受知识产权约束，不能直接搬运商业闭源指纹库。
   * **系统已留接口**：`pkg/dsl` V2（Aho-Corasick + 跨字段 YAML 规则）+ `pkg/vuln` YAML CVE 库，架构性能已具备承载 **30,000+ 规则** 的能力，通过开源社区 PR 与离线规则生成可持续积累。
3. **全球 PB 级历史资产回溯快照（Shodan History / Censys History）**
   * **达不到的原因**：依赖大规模列式存储集群（ClickHouse/BigQuery）和数年持续采集的原始历史数据。
   * **系统已留接口**：已内置 `Asset Drift` 状态哈希追踪与事件流，Phase 2/3 可直接挂接 ClickHouse Sink 实现长周期时序归档。
4. **国内商业 ICP 备案 / 企业工商股权 / 组织资产归属库（政企商业情报）**
   * **达不到的原因**：属于需要持续采购或对接第三方商业 API 的外部政企数据，非网络主动测绘所能直接获取。
   * **系统已留接口**：`pkg/geoip` 已支持标准 CSV/外挂数据源加载，可无缝挂接自定义组织/CMDB/备案映射表。
5. **全网海量 Web 页面无头浏览器截图（Shodan Screenshots）**
   * **达不到的原因**：大规模运行 Headless Chrome/Chromium 需要极高的独立 CPU/内存集群资源，与轻量零 CGo 静态二进制定位冲突。
   * **系统已留接口**：作为独立下游 NATS 消费者（订阅 `scan.probed` 中的 HTTP 资产）按需旁路挂载，不拖累主探测链路。

---

## 三、工程升级清单（彻底消除核心弱项）

1. **指纹引擎升级为 V2 工业级内核**：实现纯 Go **Aho-Corasick 多模自动机** + **跨字段 `matchers` 复合条件（AND/OR/NOT/status_code）**，通过 **万级规则压测** 验证亚毫秒级匹配性能。
2. **补齐 CPE 2.3 与 SemVer CVE 映射引擎**：实现 `pkg/vuln` + `templates/vulns/core_cves.yaml`，自动为检出组件打上标准 CPE 2.3 与高危 CVE/CVSS 标签，并支持 `cve=` / `cpe=` 检索。
3. **补齐 Web 与 TLS 深度字段**：新增 `body_mmh3`、`header_hash`、`/robots.txt` 采集、HTML 实体解码、TLS `CertSHA1` / `SPKISHA256` / `SerialNumber` / `IsCA` / `KeyUsage` 及 15+ 条合规审计规则。
4. **补齐 Host 全景聚合视图、随查询动态聚合 Facets 与 API 鉴权**：新增 `/api/v1/host/{ip}`、`/api/v1/stats?q=...` 动态分面、`--api-key` 鉴权、标准 `host=` 语法兼容，并全面升级 Web 控制台支持 Host 全景抽屉与 CVE 风险展示。
