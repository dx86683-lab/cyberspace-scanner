# Cyberspace Scanner 欠缺功能必要性分析与迭代计划（v0.2 Roadmap）

本文档基于 `v0.1.0` 现状，对所有欠缺功能按**工程必要性、投入产出比（ROI）与依赖前提**进行分级，并拆分为 **Sprint 1（立即执行）→ Sprint 2（数据画像与极限吞吐）→ Sprint 3（广域前沿壁垒）** 三个可执行阶段。

---

## 一、欠缺功能必要性评估矩阵

| 编号 | 欠缺功能点 | 必要性 | 归属阶段 | 核心判断依据 |
| :---: | :--- | :---: | :---: | :--- |
| **G1** | **NATS Queue Group 负载均衡** | **极高（阻塞分布式）** | **Sprint 1** | 无 Queue Group 时启动多个 `prober`/`enricher` 会重复消费，无法水平扩展；改动极小、立刻生效 |
| **G2** | **黑名单排除（`--exclude`）与断点续扫（`--checkpoint`）** | **极高（生产安全红线）** | **Sprint 1** | 扫企业网段或公网必须防止误扫敏感 IP/网关；大网段中断后必须能从 BlackRock 游标恢复 |
| **G3** | **LZR 非标端口与 YAML 探针动态联动** | **极高（核心识别率）** | **Sprint 1** | 实战中大量 Redis/MySQL/HTTP/工控服务跑在非标端口，YAML 探针不能仅绑定默认端口 |
| **G4** | **Prometheus `/metrics` 可观测性** | **高（运维必备）** | **Sprint 1** | 扫描吞吐、发现数、探测失败率、LZR 熔断数、入库量必须可量化监控 |
| **G5** | **Web 控制台增强（统计仪表盘 + 详情抽屉 + CSV/JSON 导出）** | **高（团队可用性）** | **Sprint 1** | 让单二进制 `scanner serve` 具备完整日常资产查询、分析与导出闭环 |
| **G6** | **IPv6 目标解析与双栈 TCP 发现** | **中高（现代网络必备）** | **Sprint 1** | 补齐 `net/netip` 双栈目标与 DNS AAAA 链路，不再丢弃 IPv6 资产 |
| **G7** | **`AF_PACKET TPACKET_V3` mmap 零拷贝 + 固定源端口 UDP 队列** | **高（广域高 PPS 刚需）** | **Sprint 2** | 突破单包 syscall 瓶颈冲刺 30w~100w+ pps，适合在独立高带宽探针机专项压测调优 |
| **G8** | **GeoIP / ASN / CDN 离线库 + GBK/GB18030 中文转码** | **高（资产画像完整度）** | **Sprint 2** | 需引入离线 MMDB 数据文件与中文字符集映射表，显著提升政企/公网数据可读性 |
| **G9** | **`zmap/zcrypto` 容错 TLS + `zmap/zlint` + QUIC/HTTP3 + JARM** | **中高（密码学深度）** | **Sprint 2** | 增强弱套件/畸形证书容错与 HTTP/3 现代协议覆盖，可在引入外部 Apache-2.0 模块时统一集成 |
| **G10** | **周期任务调度（Cron）+ ClickHouse 时序库 + 150+ 协议/1000+ 指纹** | **中高（长期运营）** | **Sprint 2** | 支撑内网持续 Asset Drift 巡检与亿级聚合统计 |
| **G11** | **CT Log / BGP 实时流 + GPS / 6Sense 别名区过滤** | **中（广域情报专项）** | **Sprint 3** | 仅在百万级以上广域持续测绘时 ROI 为正，前期过早投入属于过度设计 |
| **G12** | **`AF_XDP` 驱动 + 离线 LLM 未知 Banner 聚类生成 YAML** | **低（远期演进）** | **Sprint 3** | 依赖特定网卡驱动与大量真实 `unknown` 样本积累 |

---

## 二、Sprint 1 详细执行计划（立即落地）

1. **分布式负载均衡（G1）**：升级 `pkg/transport/nats.go` 支持 `QueueSubscribe`（`SUB <subject> <queue-group> <sid>`），让 `discovery`、`prober`、`enricher` 多实例自动分摊流量，零重复消费。
2. **安全边界与断点续扫（G2）**：
   - 新增 `pkg/netengine/exclude.go`：基于 `net/netip.Prefix` 支持 CIDR/单 IP 排除列表（`--exclude`、`--exclude-file`），支持 IPv4 & IPv6。
   - 新增 `internal/discovery/checkpoint.go`：原子写入 JSON 扫描游标（`task_id`、`last_index`、`total`、`updated_at`），重启后传入 `--checkpoint` 自动从断点继续 BlackRock 扫描。
3. **非标端口与双栈探测（G3 + G6）**：
   - `internal/discovery/targets.go` 升级为 `net/netip.Addr` 双栈解析（IPv4 CIDR/Range + IPv6 单地址），`dnsx` 同步输出 AAAA 目标。
   - `pkg/dsl/probe.go` 新增 `ExecuteFallback`（非标端口在 LZR 未定性时自动尝试高信息增益通用探针，不再被默认端口白名单锁死）。
4. **可观测性（G4）**：新增 `pkg/metrics/metrics.go`，提供零依赖原子计数器与标准 Prometheus `/metrics` 文本导出端点（`--metrics-listen` 或挂载在 `scanner serve /metrics`）。
5. **Web 控制台升级（G5）**：升级 `internal/control/server.go`，新增顶部 KPI 统计卡片、协议/产品分布条、资产 JSON 详情弹窗与 `/api/v1/export?format=csv|json&q=...` 一键导出接口。
6. **端到端验证**：本地全量 `-race` 单元测试 + 授权测试网段实测（含 **2 个并发 `prober` 进程通过 NATS Queue Group 负载均衡** + `--exclude` + `--checkpoint` + `/metrics` + 导出接口）。
