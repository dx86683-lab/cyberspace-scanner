# Cyberspace Fingerprint Specification (CFS v1.0)

> **定位**：融合 **多模自动机预筛**、**ProjectDiscovery Nuclei**、**Shodan / Censys（CPE + 密码学）**、**Wappalyzer**、**Suricata / Coraza** 与 **Nmap** 的各自长处，为 `cyberspace-scanner` 设计的**自有、开源（Apache-2.0）、全协议统一、高性能、可自测**的声明式指纹规范。

---

## 一、设计哲学：为什么不直接照搬单一平台？

| 参考生态 | 吸收的精华 | 规避的短板 |
| :--- | :--- | :--- |
| **多模 DFA + 版本提取引擎** | Aho-Corasick 多模预筛、跨字段布尔逻辑、`icon_hash`/`dom_hash`、受控二次主动探测抓版本 | 避开“指纹与版本拆成两套系统 + 专有表达式语法难读难审”的问题 |
| **Nuclei** | 极简 YAML 可读性、`matchers` 数组结构、社区 PR 友好 | 补齐大规模测绘必需的 **AC 锚点加速约束** 与 **L4/ICS 二进制协议支持** |
| **Shodan / Censys** | 一等公民 **CPE 2.3**、TLS 证书/JARM/JA4S 指纹、全协议（非仅 Web）覆盖 | 闭源黑盒不可扩展 → 全面开源声明式化 |
| **Wappalyzer / ObserverWard** | 置信度评分（`confidence`）、组件依赖推断（`implies`）、Cookie/Meta/JS 特征 | 仅限 Web 场景 → 扩展至 TCP/UDP/TLS/工控全协议 |
| **Nmap `service-probes`** | 二进制十六进制匹配（`contains_hex`）与正则版本捕获 | 避开晦涩的单行专有文本语法，改用结构化 YAML |

---

## 二、CFS v1.0 核心原则（5 条铁律）

1. **四位一体（One Rule, Four Outputs）**：单条规则同时完成 **产品识别 + 版本提取 + CPE 2.3 生成 + 标签/风险分类**，同进程一次执行完成。
2. **协议隔离（Protocol-Scoped）**：所有规则必须声明 `protocol`（如 `http` 自动兼容 `https`，或 `ssh`/`redis`/`modbus`/`tls`/`any`），从源头杜绝跨协议误报。
3. **AC 锚点优先（Aho-Corasick First）**：规则必须尽量包含至少 1 个高区分度字面量（`contains`），引擎启动时自动编译进 Aho-Corasick 自动机，保证 **10,000+ 规则仍维持微秒级（~5 µs）匹配**；纯正则规则被标记为低优先级并受 CI 数量限制。
4. **被动优先、主动受控（Passive First, Controlled Active）**：优先从首包/首页被动提取版本；仅当命中产品且无版本时，才允许触发规则内声明的**只读 GET 二次探测（`active_probe`）**，严格限制超时与字节上限。
5. **规则即测试（Self-Testing Rules）**：高质量规则应附带正例与反例样本，CI 自动执行回归，防止“修一条规则误报一片资产”。

---

## 三、完整 YAML 规范（Schema Reference）

### 1. 顶层字段

| 字段 | 类型 | 必填 | 说明 |
| :--- | :--- | :-: | :--- |
| `id` | string | 是 | 全局唯一 ID，规范：`fp-<category>-<product>`（如 `fp-devops-jenkins`） |
| `product` | string | 是 | 标准化产品名称（如 `Jenkins`、`Oracle WebLogic`） |
| `vendor` | string | 否 | 厂商名称（如 `Oracle`、`Schneider Electric`） |
| `category` | string | 是 | 资产大类：`web-server` \| `framework` \| `cms` \| `proxy` \| `database` \| `messaging` \| `devops` \| `monitoring` \| `cloud-native` \| `storage` \| `ics` \| `iot` \| `remote-access` \| `mail` \| `security` \| `network` \| `blockchain` |
| `protocol` | string | 是 | 适用协议：`http`（含 https）\| `https` \| `tls` \| `ssh` \| `redis` \| `mysql` \| `modbus` \| `any` 等 |
| `cpe` | string | 否 | CPE 2.3 模板，支持 `${version}` 占位符，如 `cpe:2.3:a:jenkins:jenkins:${version}:*:*:*:*:*:*:*` |
| `confidence` | int | 否 | 匹配置信度 `1~100`（默认 `85`；`icon_hash`/专有头建议 `95`，通用正文关键字 `70`） |
| `implies` | []string | 否 | 关联推断组件（如命中 `Jenkins` 可推断 `Java`） |
| `condition` | string | 否 | `matchers` 之间的组合逻辑：`and`（默认）\| `or` |
| `matchers` | []Matcher | 是* | V2 跨字段匹配器列表（*简单单字段规则可直接使用顶层 `field` + `contains` + `regex` 简写） |
| `version_regex` | string | 否 | 版本号提取正则（**第 1 个捕获组 `(...)`** 为版本号） |
| `active_probe` | object | 否 | 受控二次主动探测配置（仅命中产品但无版本时触发） |
| `tags` | []string | 否 | 检索与风险标签（如 `["ics", "ot", "plc"]`、`["devops", "ci"]`） |

### 2. `Matcher` 字段规范（支持跨字段 AND / OR / NOT）

| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `field` | string | 匹配目标字段（见下方全字段表） |
| `contains` | []string | 大小写不敏感字面量列表（**全部命中**，自动注册为 Aho-Corasick 锚点） |
| `not_contains` | []string | 否定字面量列表（**命中任一即排除**，防误报/防 404 错误页） |
| `contains_hex` | string | 原始二进制字节串（用于工控/数据库/二进制协议） |
| `regex` | string | 正则校验（仅在 `contains` 通过后执行） |
| `status_code` | int | 可选：限定 HTTP 状态码（如 `200`、`403`） |

### 3. 支持的 `field` 全字段清单

| 类别 | `field` 值 | 数据来源 |
| :--- | :--- | :--- |
| **通用 / 协议层** | `banner` | L7 原始响应 Banner / HTTP 状态行 / 协议握手摘要 |
| **Web 基础** | `server` / `title` / `headers` / `body` / `meta_generator` | HTTP 响应头、清洗后 `<title>`、正文预览、Meta Generator |
| **Web 哈希** | `icon_hash` / `body_hash` / `header_hash` / `dom_hash` | Favicon MurmurHash3、Body MurmurHash3、Header 骨架哈希、DOM 骨架哈希 |
| **密码学 / 证书** | `cert` / `jarm` / `ja4s` | 证书 Subject/Issuer/SAN、62 位主动 JARM、JA4S |
| **兜底全字段** | `any` | 合并 Banner + Server + Title + Body（慎用，优先精确指定字段） |

---

## 四、四类典型场景规则样例

### 样例 1：Web 应用跨字段组合 + 否定过滤（V2 `matchers`）
```yaml
- id: fp-devops-jenkins-v2
  product: Jenkins
  vendor: Jenkins Project
  category: devops
  protocol: http
  cpe: "cpe:2.3:a:jenkins:jenkins:${version}:*:*:*:*:*:*:*"
  confidence: 95
  condition: or
  matchers:
    - field: headers
      contains: ["x-jenkins"]
    - field: title
      contains: ["[Jenkins]"]
      not_contains: ["404 Not Found"]
  version_regex: '(?i)x-jenkins:\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)'
  tags: ["devops", "ci", "java"]
```

### 样例 2：安全/监控组件 + 受控二次主动版本探测
```yaml
- id: fp-monitoring-grafana-v2
  product: Grafana
  vendor: Grafana Labs
  category: monitoring
  protocol: http
  cpe: "cpe:2.3:a:grafana:grafana:${version}:*:*:*:*:*:*:*"
  confidence: 90
  condition: and
  matchers:
    - field: title
      contains: ["Grafana"]
      status_code: 200
    - field: body
      contains: ["grafana"]
      not_contains: ["Bad Gateway"]
  version_regex: '(?i)Grafana v?([0-9]+\.[0-9]+\.[0-9]+)'
  active_probe:
    path: "/api/health"
    version_regex: '"version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"'
  tags: ["monitoring", "web"]
```

### 样例 3：非 Web 数据库协议 + 版本提取
```yaml
- id: fp-db-redis
  product: Redis
  vendor: Redis Ltd.
  category: database
  protocol: redis
  cpe: "cpe:2.3:a:redis:redis:${version}:*:*:*:*:*:*:*"
  confidence: 95
  field: banner
  contains: ["redis_version"]
  version_regex: 'redis_version:([0-9]+\.[0-9]+\.[0-9]+)'
  tags: ["database", "cache"]
```

### 样例 4：工控 / OT 协议指纹
```yaml
- id: fp-ics-schneider-modbus
  product: Schneider Electric Modbus Device
  vendor: Schneider Electric
  category: ics
  protocol: modbus
  confidence: 95
  field: banner
  contains: ["5363686e6569646572"]
  tags: ["ics", "ot", "plc"]
```

---

## 六、CFS v1.1 自有语义扩展（吸收 Suricata / Coraza / YARA / Wappalyzer 精华）

在 CFS v1.0 基础上，**CFS v1.1** 正式引入正交、无歧义的高级匹配算子与消歧语义，兼顾人类/AI 可读性与 Suricata Flat-DFA 编译友好性：

| 算子 / 字段 | 借鉴来源 | 语义说明 | 编译与执行路径 |
| :--- | :--- | :--- | :--- |
| **`equals`** (`==`) | Coraza `@streq` / CFS | 整字段精确相等（去除首尾空白；区别于 `contains` / `=` 子串包含） | Flat-DFA 锚定 + 整字段校验 |
| **`prefix` / `suffix`** | Suricata `startswith` / `endswith` | 字段前缀 / 后缀匹配（极适合 `SSH-2.0-`、`220-` 等协议头） | Flat-DFA 锚定 + `HasPrefix` / `HasSuffix` |
| **`hex`** | YARA / Nuclei `binary` | 二进制十六进制字节序列匹配（如 `"00 00 00 0a 35"` 或 `"4d5a9000"`），适配 SMB/MySQL/Modbus/S7/RDP | 原始字节级 Flat-DFA 锚定 + 二进制子串校验 |
| **`fast_pattern`** | Suricata `fast_pattern` | 规则作者显式指定最优 MPM 锚点，覆盖默认稀有度启发式 | 直接注入对应 Sticky-Buffer DFA |
| **`case_sensitive`** | Suricata / Coraza | 默认 `false`（走 0 分配 ASCII 大小写折叠）；置 `true` 时精确区分大小写 | 校验阶段区分大小写 |
| **`negate`** | Coraza `!@op` / Sigma `filter` | 对整条 Matcher 结果逻辑取反（不作为正向 MPM 锚点） | 二次校验阶段取反 |
| **`excludes`** | Wappalyzer `excludes` | 互斥消歧：命中高置信度产品 A 时自动抑制易误报的宽泛产品 B（如命中 `Tengine` 时抑制 `Nginx`） | `Engine.Match` 后置消歧阶段 |
| **`expr`** | CFS 布尔 AST | 内嵌布尔表达式（严格区分 `=` 子串与 `==` 精确相等、`!=` 否定），支持 `&&` / `||` / `()` | `ExtractAnchorGroups` 自动抽锚 + `EvalContext` 惰性小写求值 |

### CFS v1.1 样例（二进制 `hex` + `prefix` + `excludes` + `fast_pattern`）
```yaml
- id: fp-web-tengine-v11
  product: Tengine
  vendor: Alibaba
  category: web-server
  protocol: http
  confidence: 95
  excludes: ["Nginx"]
  matchers:
    - field: server
      prefix: ["Tengine/"]
      fast_pattern: "tengine/"
      case_sensitive: false
  version_regex: '(?i)Tengine/([0-9]+\.[0-9]+\.[0-9]+)'
  tags: ["web-server", "reverse-proxy"]

- id: fp-db-mysql-binary-handshake
  product: MySQL
  vendor: Oracle
  category: database
  protocol: mysql
  confidence: 95
  matchers:
    - field: banner
      hex: ["00 00 00 0a 38 2e"]
  tags: ["database", "binary"]
```

---

## 五、规则治理与质量红线（社区 PR 审核标准）

1. **禁止弱锚点**：禁止在 `field: body` 中使用单字符或高频通用词（如 `"admin"`、`"login"`、`"ok"`、`"200"`）作为唯一 `contains` 锚点，必须组合特征头、`icon_hash`、`dom_hash` 或高熵字符串。
2. **禁止灾难性回溯正则**：Go 标准库 `regexp`（RE2 引擎）天然保证线性时间 $O(N)$，杜绝 ReDoS；但仍要求 `regex` 必须紧跟 `contains` 锚点之后。
3. **版本正则统一约定**：`version_regex` 必须确保第 1 个捕获组严格只捕获纯版本号（如 `2.452.1`），不包含前缀 `v` 或产品名，以保证下游 **CPE 2.3 与 SemVer CVE 匹配** 的 100% 准确性。
4. **目录组织规范**：
   - `templates/fingerprints/core.yaml`：高频基础设施（Web Server / SSH / 核心数据库）
   - `templates/fingerprints/cloud_web.yaml`：云原生、中间件、框架、CMS
   - `templates/fingerprints/ics_ot.yaml`：工控、物联网、安防设备
   - `templates/fingerprints/cfs_v2_samples.yaml`：V2 跨字段复合规则样例与规范基准
