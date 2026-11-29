'use strict';

(() => {
  // ---- State ----
  let nextCursor = '';
  let loadedCount = 0;
  let allEventsCache = [];
  let taskPollTimer = null;
  let hadActiveTasks = false;
  let dlgCtx = { ip: '', port: 0, record: null, entityTrail: [], simField: 'dom', simMaxDist: 6, simCustomHash: '' };

  // ---- Lightweight Built-in ZH / EN i18n ----
  const I18N = {
    en: {
      nav_search: 'Asset Search',
      nav_tasks: 'Tasks & Schedules',
      nav_alerts: 'Alerts & Webhooks',
      nav_ops: 'Cluster & Ops',
      nav_cpe: 'CPE Studio',
      nav_dash: 'Dashboard',
      cpe_studio_title: 'CPE 2.3 Intelligence Lookup & CFS Fingerprint Synthesizer',
      lbl_cpe_uri: 'CPE 2.3 URI (a=App / o=OS / h=Hardware)',
      lbl_cpe_srv: 'Optional Sample HTTP Server / Banner',
      lbl_cpe_title: 'Optional Sample HTML Title',
      btn_cpe_lookup: 'Lookup CPE Info',
      btn_cpe_gen: 'Generate Validated CFS YAML',
      lbl_cpe_online: 'Query Online NIST NVD 2.0',
      kpi_assets: 'Total Assets',
      kpi_protos: 'Protocols',
      kpi_prods: 'Products',
      kpi_risk: 'Critical / High Risk',
      kpi_tls: 'TLS Lint Findings',
      btn_search: 'Search',
      btn_clear: 'Clear',
      btn_syntax: '? Syntax',
      btn_csv: 'Export CSV',
      btn_json: 'Export JSON',
      btn_report: 'HTML Report',
      btn_next: 'Load Next Page →',
      btn_refresh: 'Refresh',
      btn_close: 'Close',
      syntax_title: 'CFS Boolean Query Syntax Quick Reference',
      syntax_tip: 'Click any example to apply; Shift+Click any facet or badge to append with &&',
      syn_ops: 'Operators',
      syn_net: 'Network & Passive TCP',
      syn_web: 'Web / TLS / SSH / LSH',
      syn_risk: 'Risk / Cloud / Entity',
      chip_all: 'All Assets',
      chip_risk: 'Critical / High Risk',
      chip_db: 'Databases',
      chip_web: 'Web Services',
      chip_trap: 'Tarpits / Honeypots',
      facet_risk: 'Risk Levels',
      facet_cve: 'Known CVEs',
      facet_proto: 'Top Protocols',
      facet_prod: 'Top Products',
      facet_cloud: 'Cloud Providers',
      facet_os: 'Passive TCP OS',
      facet_country: 'Countries',
      th_host: 'Host / Target / OS',
      th_proto: 'Protocol',
      th_risk: 'Risk / CVEs',
      th_fp: 'Fingerprints',
      th_crypto: 'TLS / JA4S / SSH',
      th_banner: 'Banner / Title / Actions',
      task_form_title: 'Launch On-Demand Scan Task',
      sched_form_title: 'Create Recurring ASM Schedule',
      lbl_targets: 'Targets (IP / CIDR / Range)',
      lbl_targets_short: 'Targets',
      lbl_ports: 'TCP Ports or Preset',
      lbl_tcp_ports: 'TCP Ports',
      lbl_udp: 'UDP Ports (optional)',
      lbl_udp_short: 'UDP Ports',
      lbl_domains: 'Domains (DNS -> SNI scan)',
      lbl_exclude: 'Exclude CIDRs',
      lbl_profile: 'Profile & Rate (PPS)',
      lbl_profile_short: 'Profile',
      lbl_sched_name: 'Schedule Name',
      lbl_interval: 'Interval Seconds (>=60)',
      btn_start_scan: 'Start Scan Now',
      btn_add_sched: 'Add Schedule',
      tasks_table_title: 'Recent Scan Tasks',
      sched_table_title: 'Recurring ASM Schedules',
      polling_active: 'Auto-polling (3s)',
      th_targets: 'Targets',
      th_status: 'Status',
      th_assets: 'Assets / Events',
      th_duration: 'Duration',
      th_error: 'Error / Note',
      th_action: 'Action',
      th_name: 'Name',
      th_interval: 'Interval',
      th_runs: 'Runs',
      th_last_run: 'Last / Next Run',
      wh_form_title: 'Register ASM Webhook Destination (DingTalk / Feishu / WeCom / Slack / Generic)',
      lbl_wh_type: 'Channel Type',
      lbl_wh_events: 'Event Types (unchecked all => default high-risk & drift events):',
      btn_add_wh: 'Add Webhook',
      th_type: 'Type',
      th_events: 'Event Types',
      alerts_table_title: 'Live Asset Drift & Risk Events',
      th_time: 'Time',
      th_sev: 'Severity',
      th_target: 'Target',
      th_detail: 'Detail',
      cluster_title: 'Distributed Worker Nodes',
      exclude_title: 'Dynamic Runtime Opt-Out Excludes (Zero-Restart Atomic Filter)',
      lbl_cidr: 'IP or CIDR to Exclude',
      lbl_reason: 'Reason / Abuse Ticket',
      btn_add_exclude: 'Add Opt-Out CIDR',
      th_reason: 'Reason',
      th_added_at: 'Added At',
      audit_title: 'Compliance API Audit Log (Newest First · Admin Role)',
      chart_proto: 'Top Protocols',
      chart_prod: 'Top Products',
      chart_cve: 'Top Known CVEs',
      chart_tls: 'Top TLS / X.509 ZLint Findings',
      chart_cloud: 'Cloud Providers',
      chart_os: 'Passive TCP OS Fingerprints',
      chart_country: 'Top Countries',
      tab_overview: 'Overview',
      tab_host: 'Host Panorama',
      tab_entity: 'Entity Graph',
      tab_history: 'History & Diffs',
      tab_similar: 'Similar Assets (LSH)',
      tab_raw: 'Raw JSON'
    },
    zh: {
      nav_search: '资产检索',
      nav_tasks: '任务与周期调度',
      nav_alerts: '告警与 Webhook',
      nav_ops: '集群与运维',
      nav_cpe: 'CPE 指纹工坊',
      nav_dash: '态势大盘',
      cpe_studio_title: 'CPE 2.3 情报反查 & CFS 指纹规则生成器',
      lbl_cpe_uri: 'CPE 2.3 标识 (a=应用 / o=系统 / h=硬件)',
      lbl_cpe_srv: '可选样本 HTTP Server 或协议 Banner',
      lbl_cpe_title: '可选样本 HTML Title',
      btn_cpe_lookup: '反查 CPE 情报',
      btn_cpe_gen: '生成并校验 CFS 指纹 YAML',
      lbl_cpe_online: '联机查询 NIST NVD 2.0',
      kpi_assets: '资产总数',
      kpi_protos: '协议种类',
      kpi_prods: '组件指纹',
      kpi_risk: '高危 / 严重风险',
      kpi_tls: 'TLS 合规告警',
      btn_search: '搜索',
      btn_clear: '清空',
      btn_syntax: '? 语法速查',
      btn_csv: '导出 CSV',
      btn_json: '导出 JSON',
      btn_report: '合规报告',
      btn_next: '加载下一页 →',
      btn_refresh: '刷新',
      btn_close: '关闭',
      syntax_title: 'CFS 布尔查询语法速查',
      syntax_tip: '点击示例直接检索；按住 Shift 点击左侧分面或徽章可用 && 追加条件',
      syn_ops: '运算符',
      syn_net: '网络与被动 TCP 指纹',
      syn_web: 'Web / TLS / SSH / 相似性',
      syn_risk: '风险 / 云厂商 / 实体归属',
      chip_all: '全部资产',
      chip_risk: '严重 / 高危风险',
      chip_db: '数据库',
      chip_web: 'Web 服务',
      chip_trap: '蜜罐 / Tarpit',
      facet_risk: '风险等级',
      facet_cve: '已知 CVE',
      facet_proto: '热门协议',
      facet_prod: '热门产品',
      facet_cloud: '云厂商归属',
      facet_os: '被动 TCP 操作系统',
      facet_country: '国家 / 地区',
      th_host: '目标主机 / 被动 OS',
      th_proto: '协议',
      th_risk: '风险 / CVE',
      th_fp: '应用指纹',
      th_crypto: 'TLS / JA4S / SSH',
      th_banner: '标题 / Banner / 操作',
      task_form_title: '发起即时扫描任务',
      sched_form_title: '创建周期 ASM 监测调度',
      lbl_targets: '扫描目标 (IP / CIDR / 网段)',
      lbl_targets_short: '扫描目标',
      lbl_ports: 'TCP 端口或预设',
      lbl_tcp_ports: 'TCP 端口',
      lbl_udp: 'UDP 端口（可选）',
      lbl_udp_short: 'UDP 端口',
      lbl_domains: '域名列表 (DNS -> SNI 扫描)',
      lbl_exclude: '排除网段 (CIDR)',
      lbl_profile: '模式与速率 (PPS)',
      lbl_profile_short: '模式',
      lbl_sched_name: '调度名称',
      lbl_interval: '周期秒数 (>=60)',
      btn_start_scan: '立即扫描',
      btn_add_sched: '新增调度',
      tasks_table_title: '最近扫描任务',
      sched_table_title: '周期 ASM 监测任务',
      polling_active: '任务运行中 · 自动刷新 (3s)',
      th_targets: '目标',
      th_status: '状态',
      th_assets: '资产 / 事件',
      th_duration: '耗时',
      th_error: '错误 / 说明',
      th_action: '操作',
      th_name: '名称',
      th_interval: '间隔',
      th_runs: '执行次数',
      th_last_run: '最近 / 下次执行',
      wh_form_title: '注册 ASM 告警 Webhook（钉钉 / 飞书 / 企业微信 / Slack / 通用 JSON）',
      lbl_wh_type: '通知通道类型',
      lbl_wh_events: '订阅事件类型（全不选则使用默认高危与漂移事件）：',
      btn_add_wh: '添加 Webhook',
      th_type: '类型',
      th_events: '订阅事件',
      alerts_table_title: '实时资产漂移与风险事件',
      th_time: '时间',
      th_sev: '严重度',
      th_target: '目标',
      th_detail: '详情',
      cluster_title: '分布式 Worker 节点',
      exclude_title: '动态退订黑名单 (Runtime Opt-Out · 不停机原子热更新)',
      lbl_cidr: '退订 IP 或 CIDR',
      lbl_reason: '原因 / 退订工单号',
      btn_add_exclude: '添加退订网段',
      th_reason: '原因',
      th_added_at: '添加时间',
      audit_title: '合规 API 审计日志（最新在前 · 管理员权限）',
      chart_proto: '热门协议分布',
      chart_prod: '热门组件指纹',
      chart_cve: '高发已知 CVE',
      chart_tls: 'TLS / X.509 ZLint 合规问题',
      chart_cloud: '云厂商分布',
      chart_os: '被动 TCP OS 分布',
      chart_country: '国家 / 地区分布',
      tab_overview: '结构化概览',
      tab_host: '主机全景',
      tab_entity: '实体归属图谱',
      tab_history: '历史与变更 Diff',
      tab_similar: '相似资产 (LSH)',
      tab_raw: '原始 JSON'
    }
  };

  let curLang = localStorage.getItem('scanner_ui_lang') || ((navigator.language || '').toLowerCase().startsWith('zh') ? 'zh' : 'en');
  if (!I18N[curLang]) curLang = 'en';

  function applyLang() {
    const dict = I18N[curLang] || I18N.en;
    document.documentElement.lang = curLang === 'zh' ? 'zh-CN' : 'en';
    document.querySelectorAll('[data-i18n]').forEach(el => {
      const k = el.getAttribute('data-i18n');
      if (dict[k]) el.textContent = dict[k];
    });
    const lt = document.getElementById('lang-toggle');
    if (lt) lt.textContent = curLang === 'zh' ? 'EN' : '中文';
  }

  // ---- UI Helpers (Strict DOM APIs, textContent-only) ----
  function el(tag, props, children) {
    const node = document.createElement(tag);
    if (props) {
      if (props.cls) node.className = props.cls;
      if (props.text !== undefined) node.textContent = String(props.text);
      if (props.title) node.title = props.title;
      if (props.type) node.type = props.type;
      if (props.value !== undefined) node.value = props.value;
      if (props.href) node.href = props.href;
      if (props.style) node.style.cssText = props.style;
      if (props.onClick) node.addEventListener('click', props.onClick);
    }
    if (children) {
      for (const ch of children) {
        if (ch == null) continue;
        node.appendChild(typeof ch === 'string' ? document.createTextNode(ch) : ch);
      }
    }
    return node;
  }

  function toast(msg, kind) {
    const box = document.getElementById('toast-container');
    if (!box) return;
    const item = el('div', { cls: 'toast ' + (kind || ''), text: msg });
    box.appendChild(item);
    setTimeout(() => {
      if (item.parentNode) item.parentNode.removeChild(item);
    }, 3800);
  }

  function showAuthBanner(msg) {
    const b = document.getElementById('auth-banner');
    if (!msg) {
      b.style.display = 'none';
      b.textContent = '';
      return;
    }
    b.textContent = msg;
    b.style.display = 'block';
  }

  function apiHeaders(extra) {
    const h = Object.assign({}, extra || {});
    const k = (document.getElementById('api-key').value || '').trim();
    if (k) h['X-API-Key'] = k;
    return h;
  }

  async function apiFetchJSON(url, opts) {
    const o = Object.assign({}, opts || {});
    o.headers = apiHeaders(o.headers);
    try {
      const res = await fetch(url, o);
      let data = null;
      try { data = await res.json(); } catch (_) {}
      if (res.status === 401 || res.status === 403) {
        showAuthBanner('Authentication / RBAC (' + res.status + '): ' + ((data && (data.error || data.errmsg)) || 'Enter a valid API key in the top-right box'));
        return { ok: false, status: res.status, data: data || { error: 'HTTP ' + res.status } };
      }
      if (res.ok) showAuthBanner('');
      return { ok: res.ok, status: res.status, data: data || {} };
    } catch (err) {
      return { ok: false, status: 0, data: { error: String(err) } };
    }
  }

  function makePill(cls, text, opts) {
    const p = Object.assign({ cls: 'pill ' + cls + (opts && opts.onClick ? ' pill-link' : ''), text }, opts || {});
    return el('span', p);
  }

  function riskClass(level) {
    return { critical: 'p-crit', high: 'p-high', medium: 'p-med', low: 'p-low', info: 'p-info' }[level] || 'p-info';
  }

  function quoteCFS(val) {
    return '"' + String(val).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  }

  function setQ(val, switchToSearch) {
    document.getElementById('q').value = val;
    if (switchToSearch) {
      const btn = document.querySelector('.nav-btn[data-tab="search"]');
      showTab('search', btn);
    }
    runSearch(false);
  }

  function applyFilter(field, value, appendMode, closeDlg) {
    const clause = field + '=' + quoteCFS(value);
    const input = document.getElementById('q');
    const cur = (input.value || '').trim();
    const nextQ = (appendMode && cur) ? ('(' + cur + ') && ' + clause) : clause;
    if (closeDlg) {
      const dlg = document.getElementById('dlg');
      if (dlg.open) dlg.close();
    }
    setQ(nextQ, true);
  }

  function fmtTime(iso) {
    if (!iso || iso.startsWith('0001-01-01')) return '-';
    return iso.replace('T', ' ').slice(0, 19);
  }

  function addEmptyRow(tbody, cols, msg) {
    const tr = el('tr');
    const td = el('td', { cls: 'muted', text: msg });
    td.colSpan = cols;
    tr.appendChild(td);
    tbody.appendChild(tr);
  }

  // ---- Navigation ----
  function showTab(name, btn) {
    document.querySelectorAll('.tab').forEach(s => s.classList.remove('active'));
    document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
    const target = document.getElementById('tab-' + name);
    if (target) target.classList.add('active');
    if (btn) btn.classList.add('active');

    if (name === 'tasks') {
      loadTasks();
      loadSchedules();
    } else {
      stopTaskPolling();
    }
    if (name === 'alerts') {
      loadAlerts();
      loadWebhooks();
    }
    if (name === 'ops') {
      loadCluster();
      loadExcludes();
      loadAudit();
    }
    if (name === 'dash') {
      loadStats(document.getElementById('q').value);
    }
  }

  // ---- Export & Report ----
  async function doExport(fmt) {
    const url = '/api/v1/export?format=' + encodeURIComponent(fmt) + '&q=' + encodeURIComponent(document.getElementById('q').value);
    const res = await fetch(url, { headers: apiHeaders() });
    if (!res.ok) {
      toast('Export failed: HTTP ' + res.status, 'err');
      return;
    }
    const blob = await res.blob();
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = objUrl;
    a.download = fmt === 'json' ? 'cyberspace_assets.json' : 'cyberspace_assets.csv';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(objUrl), 60000);
    toast('Exported ' + a.download, 'ok');
  }

  async function openComplianceReport() {
    const url = '/api/v1/report?q=' + encodeURIComponent(document.getElementById('q').value);
    const res = await fetch(url, { headers: apiHeaders() });
    if (!res.ok) {
      toast('Report generation failed: HTTP ' + res.status, 'err');
      return;
    }
    const blob = await res.blob();
    const objUrl = URL.createObjectURL(blob);
    window.open(objUrl, '_blank', 'noopener');
    setTimeout(() => URL.revokeObjectURL(objUrl), 60000);
  }

  // ---- Facets, Dashboard Charts & Stats ----
  function renderFacet(elId, obj, field, limit) {
    const box = document.getElementById(elId);
    if (!box) return;
    box.textContent = '';
    const items = Object.entries(obj || {}).filter(([k, v]) => k && v > 0).sort((a, b) => b[1] - a[1]).slice(0, limit);
    if (!items.length) {
      box.appendChild(el('div', { cls: 'facet-empty', text: '-' }));
      return;
    }
    for (const [k, v] of items) {
      const row = el('div', {
        cls: 'facet-item',
        title: 'Click to filter; Shift+Click to append && ' + field + '=' + quoteCFS(k),
        onClick: ev => applyFilter(field, k, ev.shiftKey, false)
      }, [
        el('span', { cls: 'facet-name', text: k }),
        el('span', { cls: 'facet-count', text: String(v) })
      ]);
      box.appendChild(row);
    }
  }

  function renderBars(elId, obj, field, limit) {
    const box = document.getElementById(elId);
    if (!box) return;
    box.textContent = '';
    const items = Object.entries(obj || {}).filter(([k, v]) => k && v > 0).sort((a, b) => b[1] - a[1]).slice(0, limit);
    if (!items.length) {
      box.appendChild(el('div', { cls: 'muted', text: 'No data' }));
      return;
    }
    const max = items[0][1] || 1;
    for (const [k, v] of items) {
      const fill = el('div', { cls: 'bar-fill' });
      fill.style.width = Math.max(3, Math.round((v / max) * 100)) + '%';
      const row = el('div', {
        cls: 'bar-row',
        title: field ? ('Filter by ' + field + '=' + quoteCFS(k)) : k,
        onClick: () => { if (field) applyFilter(field, k, false, false); }
      }, [
        el('div', { cls: 'bar-label', text: k }),
        el('div', { cls: 'bar-track' }, [fill]),
        el('div', { cls: 'bar-num', text: String(v) })
      ]);
      box.appendChild(row);
    }
  }

  async function loadStats(q) {
    const qs = q ? ('?q=' + encodeURIComponent(q)) : '';
    const r = await apiFetchJSON('/api/v1/stats' + qs);
    if (!r.ok) return;
    const s = r.data;
    document.getElementById('c-assets').textContent = s.total_assets || 0;
    document.getElementById('c-protos').textContent = Object.keys(s.protocols || {}).length;
    document.getElementById('c-prods').textContent = Object.keys(s.products || {}).length;
    const risks = s.risk_levels || {};
    document.getElementById('c-risk').textContent = (risks.critical || 0) + (risks.high || 0);
    const tlsSum = Object.values(s.tls_lint || {}).reduce((a, b) => a + b, 0);
    document.getElementById('c-tls').textContent = tlsSum;

    renderFacet('f-risk', risks, 'risk', 6);
    renderFacet('f-cve', s.cves, 'cve', 10);
    renderFacet('f-proto', s.protocols, 'protocol', 12);
    renderFacet('f-prod', s.products, 'product', 12);
    renderFacet('f-cloud', s.cloud_providers, 'cloud', 8);
    renderFacet('f-os', s.tcp_os, 'tcp_os', 8);
    renderFacet('f-country', s.countries, 'country', 8);

    renderBars('chart-proto', s.protocols, 'protocol', 15);
    renderBars('chart-prod', s.products, 'product', 15);
    renderBars('chart-cve', s.cves, 'cve', 15);
    renderBars('chart-tls', s.tls_lint, '', 15);
    renderBars('chart-cloud', s.cloud_providers, 'cloud', 12);
    renderBars('chart-os', s.tcp_os, 'tcp_os', 12);
    renderBars('chart-country', s.countries, 'country', 12);
  }

  // ---- Search & Results Table ----
  async function runSearch(appendNext) {
    const q = document.getElementById('q').value;
    const spinner = document.getElementById('search-spinner');
    spinner.classList.remove('hidden');

    if (!appendNext) {
      nextCursor = '';
      loadedCount = 0;
      loadStats(q);
    }
    let url = '/api/v1/search/next?q=' + encodeURIComponent(q) + '&size=100';
    if (appendNext && nextCursor) url += '&next=' + encodeURIComponent(nextCursor);
    const r = await apiFetchJSON(url);
    spinner.classList.add('hidden');

    if (!r.ok || r.data.error) {
      document.getElementById('meta').textContent = 'Query Error: ' + (r.data.errmsg || r.data.error || ('HTTP ' + r.status));
      return;
    }
    const data = r.data;
    const rows = data.results || [];
    const tb = document.getElementById('rows');
    if (!appendNext) tb.textContent = '';
    loadedCount += rows.length;
    nextCursor = data.next || '';
    document.getElementById('btn-next').disabled = !nextCursor;
    document.getElementById('meta').textContent =
      'Showing ' + loadedCount + ' / ' + (data.size || loadedCount) + ' assets · Click row for Overview · Click badges to pivot (Shift+Click to append)';

    if (!appendNext && rows.length === 0) {
      addEmptyRow(tb, 6, 'No assets match the current CFS query.');
      return;
    }

    for (const rec of rows) {
      const tr = el('tr', { cls: 'clickable' });

      // Col 1: Host / Target / Geo / Passive OS / Entity
      const td1 = el('td');
      const hostLink = el('a', {
        cls: 'host-link',
        href: '#',
        text: rec.ip || '',
        title: 'Open Host Panorama',
        onClick: ev => { ev.preventDefault(); ev.stopPropagation(); openInspector(rec, 'host'); }
      });
      td1.appendChild(hostLink);
      td1.appendChild(el('code', { text: ':' + rec.port + '/' + (rec.transport || 'tcp') }));
      if (rec.sni) {
        td1.appendChild(document.createElement('br'));
        td1.appendChild(el('code', {
          cls: 'code-link',
          text: rec.sni,
          title: 'Filter by sni',
          onClick: ev => { ev.stopPropagation(); applyFilter('sni', rec.sni, ev.shiftKey, false); }
        }));
      }
      if (rec.geo) {
        td1.appendChild(document.createElement('br'));
        const geoLine = el('span', { cls: 'muted' });
        if (rec.geo.cloud_provider) {
          geoLine.appendChild(makePill('p-cyan', rec.geo.cloud_provider, {
            title: 'Filter by cloud',
            onClick: ev => { ev.stopPropagation(); applyFilter('cloud', rec.geo.cloud_provider, ev.shiftKey, false); }
          }));
        } else if (rec.geo.country) {
          geoLine.appendChild(el('span', { text: rec.geo.country }));
        }
        if (rec.geo.asn) {
          geoLine.appendChild(document.createTextNode((rec.geo.cloud_provider || rec.geo.country ? ' · ' : '') + rec.geo.asn));
        }
        td1.appendChild(geoLine);
      }
      if (rec.tcp && rec.tcp.os_guess) {
        td1.appendChild(document.createElement('br'));
        td1.appendChild(makePill(rec.tcp.is_tarpit ? 'p-crit' : 'p-info', rec.tcp.os_guess + ' (TTL ' + rec.tcp.ttl + ')', {
          title: 'Filter by tcp_os',
          onClick: ev => { ev.stopPropagation(); applyFilter('tcp_os', rec.tcp.os_guess, ev.shiftKey, false); }
        }));
      }
      if (rec.entity_id) {
        td1.appendChild(document.createElement('br'));
        td1.appendChild(makePill('p-purple', rec.entity_id, {
          title: 'Open Entity Attribution Graph',
          onClick: ev => { ev.stopPropagation(); openInspector(rec, 'entity'); }
        }));
      }

      // Col 2: Protocol
      const td2 = el('td');
      if (rec.protocol) {
        td2.appendChild(makePill('p-info', rec.protocol, {
          title: 'Filter by protocol',
          onClick: ev => { ev.stopPropagation(); applyFilter('protocol', rec.protocol, ev.shiftKey, false); }
        }));
      }

      // Col 3: Risk / CVEs
      const td3 = el('td');
      if (rec.risk) {
        td3.appendChild(makePill(riskClass(rec.risk.level), rec.risk.level + ' (' + rec.risk.score + ')', {
          title: 'Filter by risk level',
          onClick: ev => { ev.stopPropagation(); applyFilter('risk', rec.risk.level, ev.shiftKey, false); }
        }));
      } else {
        td3.appendChild(makePill('p-info', 'info'));
      }
      for (const v of (rec.vulns || [])) {
        td3.appendChild(document.createElement('br'));
        td3.appendChild(makePill('p-crit', v.cve + ' (' + v.cvss + ')', {
          title: 'Filter by CVE',
          onClick: ev => { ev.stopPropagation(); applyFilter('cve', v.cve, ev.shiftKey, false); }
        }));
        if (v.kev) {
          td3.appendChild(makePill('p-high', 'KEV', {
            title: 'CISA Known Exploited Vulnerability — click to filter kev="true"',
            onClick: ev => { ev.stopPropagation(); applyFilter('kev', 'true', ev.shiftKey, false); }
          }));
        }
      }

      // Col 4: Fingerprints
      const td4 = el('td');
      if (rec.fingerprints && rec.fingerprints.length) {
        for (const f of rec.fingerprints) {
          td4.appendChild(makePill('p-blue', f.product + (f.version ? ' ' + f.version : ''), {
            title: 'Filter by product',
            onClick: ev => { ev.stopPropagation(); applyFilter('product', f.product, ev.shiftKey, false); }
          }));
        }
      } else {
        td4.textContent = '-';
      }

      // Col 5: TLS / JA4S / JARM / SSH
      const td5 = el('td');
      if (rec.tls) {
        td5.appendChild(el('span', { text: rec.tls.version || 'TLS' }));
        if (rec.tls.ja4s) {
          td5.appendChild(document.createTextNode(' '));
          td5.appendChild(el('code', {
            cls: 'code-link',
            text: rec.tls.ja4s,
            title: 'Filter by ja4s',
            onClick: ev => { ev.stopPropagation(); applyFilter('ja4s', rec.tls.ja4s, ev.shiftKey, false); }
          }));
        }
        if (rec.tls.jarm) {
          td5.appendChild(document.createElement('br'));
          td5.appendChild(el('code', {
            cls: 'code-link',
            text: 'jarm:' + rec.tls.jarm.slice(0, 16) + '…',
            title: 'Filter by jarm: ' + rec.tls.jarm,
            onClick: ev => { ev.stopPropagation(); applyFilter('jarm', rec.tls.jarm, ev.shiftKey, false); }
          }));
        }
        const lints = (rec.tls.lint_errors || []).concat(rec.tls.lint_warnings || []).slice(0, 3);
        if (lints.length) {
          td5.appendChild(document.createElement('br'));
          for (const w of lints) td5.appendChild(makePill('p-med', w));
        }
      } else if (rec.ssh && (rec.ssh.hassh || rec.ssh.host_key_sha256)) {
        if (rec.ssh.hassh) {
          td5.appendChild(el('code', {
            cls: 'code-link',
            text: 'hassh:' + rec.ssh.hassh.slice(0, 16),
            title: 'Filter by hassh',
            onClick: ev => { ev.stopPropagation(); applyFilter('hassh', rec.ssh.hassh, ev.shiftKey, false); }
          }));
        }
        if (rec.ssh.host_key_sha256) {
          td5.appendChild(document.createElement('br'));
          td5.appendChild(el('code', {
            cls: 'code-link',
            text: rec.ssh.host_key_sha256.slice(0, 26),
            title: 'Filter by ssh_host_key',
            onClick: ev => { ev.stopPropagation(); applyFilter('ssh_host_key', rec.ssh.host_key_sha256, ev.shiftKey, false); }
          }));
        }
      } else {
        td5.textContent = '-';
      }

      // Col 6: Banner / Title / ICP / WAF / Actions
      const td6 = el('td');
      if (rec.http && rec.http.title) {
        td6.appendChild(el('b', { text: rec.http.title }));
        td6.appendChild(document.createElement('br'));
      }
      if (rec.http && rec.http.icp) {
        td6.appendChild(makePill('p-green', rec.http.icp, {
          title: 'Filter by ICP',
          onClick: ev => { ev.stopPropagation(); applyFilter('icp', rec.http.icp, ev.shiftKey, false); }
        }));
      }
      if (rec.http && rec.http.waf) {
        td6.appendChild(makePill('p-high', 'WAF: ' + rec.http.waf, {
          onClick: ev => { ev.stopPropagation(); applyFilter('waf', rec.http.waf, ev.shiftKey, false); }
        }));
      }
      if (rec.http && rec.http.cdn) {
        td6.appendChild(makePill('p-cyan', 'CDN: ' + rec.http.cdn, {
          onClick: ev => { ev.stopPropagation(); applyFilter('cdn', rec.http.cdn, ev.shiftKey, false); }
        }));
      }
      if (rec.banner) {
        td6.appendChild(el('code', { text: rec.banner.slice(0, 110) }));
      }
      const actions = el('div', { cls: 'row-actions' }, [
        el('button', {
          type: 'button', cls: 'btn sec sm', text: 'Entity',
          onClick: ev => { ev.stopPropagation(); openInspector(rec, 'entity'); }
        }),
        el('button', {
          type: 'button', cls: 'btn sec sm', text: 'History',
          onClick: ev => { ev.stopPropagation(); openInspector(rec, 'history'); }
        })
      ]);
      if (rec.http && (rec.http.dom_simhash || rec.http.favicon_phash)) {
        actions.appendChild(el('button', {
          type: 'button', cls: 'btn sec sm', text: 'Similar',
          onClick: ev => { ev.stopPropagation(); openInspector(rec, 'similar'); }
        }));
      }
      td6.appendChild(actions);

      tr.appendChild(td1);
      tr.appendChild(td2);
      tr.appendChild(td3);
      tr.appendChild(td4);
      tr.appendChild(td5);
      tr.appendChild(td6);
      tr.addEventListener('click', () => openInspector(rec, 'overview'));
      tb.appendChild(tr);
    }
  }

  // ---- Structured Asset Inspector Modal ----
  function makeKVCard(title, rows, span2) {
    const valid = rows.filter(r => r && r[1] !== undefined && r[1] !== null && r[1] !== '');
    if (!valid.length) return null;
    const card = el('div', { cls: 'info-card' + (span2 ? ' span2' : '') }, [el('h4', { text: title })]);
    const tbl = el('table', { cls: 'kv-table' });
    const tb = el('tbody');
    for (const [k, v] of valid) {
      const tr = el('tr');
      tr.appendChild(el('td', { cls: 'kv-k', text: k }));
      const tdV = el('td');
      if (v instanceof Node) {
        tdV.appendChild(v);
      } else {
        tdV.appendChild(el('code', { text: String(v) }));
      }
      tr.appendChild(tdV);
      tb.appendChild(tr);
    }
    tbl.appendChild(tb);
    card.appendChild(tbl);
    return card;
  }

  function openInspector(rec, initialView) {
    const hasDom = !!(rec.http && rec.http.dom_simhash);
    const hasIcon = !!(rec.http && rec.http.favicon_phash);
    dlgCtx = {
      ip: rec.ip || '',
      port: rec.port || 0,
      record: rec,
      entityTrail: [],
      simField: hasDom ? 'dom' : (hasIcon ? 'icon' : 'dom'),
      simMaxDist: 6,
      simCustomHash: ''
    };
    document.getElementById('dlg-title').textContent =
      (rec.ip || '') + (rec.port ? (':' + rec.port + '/' + (rec.transport || 'tcp') + ' (' + (rec.protocol || '-') + ')') : ' — Host Panorama');
    const view = initialView || 'overview';
    const btn = document.querySelector('#dlg-tabs button[data-view="' + view + '"]');
    switchDlgTab(view, btn);
    const dlg = document.getElementById('dlg');
    if (!dlg.open) dlg.showModal();
  }

  async function switchDlgTab(view, btn) {
    document.querySelectorAll('#dlg-tabs button').forEach(b => b.classList.remove('active'));
    if (btn) btn.classList.add('active');
    const box = document.getElementById('dlg-content');
    box.textContent = 'Loading...';

    if (view === 'overview') { renderOverviewTab(box, dlgCtx.record); return; }
    if (view === 'host') { await renderHostTab(box, dlgCtx.ip); return; }
    if (view === 'entity') {
      dlgCtx.entityTrail = [];
      await renderEntityTab(box, { ip: dlgCtx.ip });
      return;
    }
    if (view === 'history') { await renderHistoryTab(box, dlgCtx.ip, dlgCtx.port); return; }
    if (view === 'similar') { await renderSimilarTab(box); return; }
    if (view === 'raw') { renderRawTab(box, dlgCtx.record); return; }
  }

  function renderOverviewTab(box, rec) {
    box.textContent = '';
    if (!rec) {
      box.appendChild(el('div', { cls: 'muted', text: 'No asset selected.' }));
      return;
    }
    const grid = el('div', { cls: 'info-grid' });

    // Core Endpoint & Risk card
    const riskNode = el('span');
    if (rec.risk) {
      riskNode.appendChild(makePill(riskClass(rec.risk.level), rec.risk.level + ' (' + rec.risk.score + '/100)', {
        onClick: () => applyFilter('risk', rec.risk.level, false, true)
      }));
      for (const f of (rec.risk.findings || [])) {
        riskNode.appendChild(makePill('p-med', f));
      }
    } else {
      riskNode.appendChild(makePill('p-info', 'info (0)'));
    }

    const tagsNode = el('span');
    for (const t of (rec.tags || [])) {
      tagsNode.appendChild(makePill('p-info', t, { onClick: () => applyFilter('tag', t, false, true) }));
    }

    const epCard = makeKVCard('Endpoint & Posture', [
      ['Target', (rec.ip || '') + ':' + (rec.port || '') + '/' + (rec.transport || 'tcp')],
      ['Protocol', rec.protocol],
      ['SNI / Host', rec.sni],
      ['Risk Score', riskNode],
      ['Tags', (rec.tags && rec.tags.length) ? tagsNode : ''],
      ['Entity Cluster', rec.entity_id ? makePill('p-purple', rec.entity_id, { onClick: () => applyFilter('entity_id', rec.entity_id, false, true) }) : ''],
      ['Vantage ID', rec.vantage_id],
      ['Honeypot / Fake', (rec.is_honeypot || rec.suspect_fake) ? ((rec.honeypot_reason || 'suspect') + (rec.is_junk_page ? ' (junk)' : '')) : ''],
      ['Probed At', fmtTime(rec.probed_at)]
    ]);
    if (epCard) grid.appendChild(epCard);

    // Geo & Passive TCP card
    const geoRows = [];
    if (rec.geo) {
      geoRows.push(['Location', [rec.geo.country, rec.geo.region, rec.geo.city].filter(Boolean).join(' / ')]);
      geoRows.push(['ASN / Org', [rec.geo.asn, rec.geo.org].filter(Boolean).join(' · ')]);
      if (rec.geo.cloud_provider) {
        geoRows.push(['Cloud Provider', makePill('p-cyan', rec.geo.cloud_provider, { onClick: () => applyFilter('cloud', rec.geo.cloud_provider, false, true) })]);
      }
      if (rec.geo.is_private) geoRows.push(['Scope', 'RFC 1918 / Private']);
    }
    if (rec.tcp) {
      geoRows.push(['Passive OS (p0f)', rec.tcp.os_guess ? makePill(rec.tcp.is_tarpit ? 'p-crit' : 'p-blue', rec.tcp.os_guess, { onClick: () => applyFilter('tcp_os', rec.tcp.os_guess, false, true) }) : '']);
      geoRows.push(['JA4TS', rec.tcp.ja4ts ? el('code', { cls: 'code-link', text: rec.tcp.ja4ts, onClick: () => applyFilter('ja4ts', rec.tcp.ja4ts, false, true) }) : '']);
      geoRows.push(['SYN-ACK Stack', 'TTL=' + rec.tcp.ttl + ' DF=' + Boolean(rec.tcp.df) + ' Win=' + rec.tcp.window + ' MSS=' + rec.tcp.mss + ' WScale=' + rec.tcp.wscale]);
    }
    const geoCard = makeKVCard('Geo / Network / Passive TCP (p0f & JA4TS)', geoRows);
    if (geoCard) grid.appendChild(geoCard);

    // Fingerprints & CVEs card
    if ((rec.fingerprints && rec.fingerprints.length) || (rec.vulns && rec.vulns.length)) {
      const fpNode = el('div');
      for (const f of (rec.fingerprints || [])) {
        fpNode.appendChild(makePill('p-blue', f.product + (f.version ? ' ' + f.version : '') + (f.category ? ' [' + f.category + ']' : ''), {
          onClick: () => applyFilter('product', f.product, false, true)
        }));
      }
      const cveNode = el('div');
      for (const v of (rec.vulns || [])) {
        const line = el('div', { cls: 'diff-line' }, [
          makePill(riskClass(v.severity), v.cve + ' · CVSS ' + v.cvss, { onClick: () => applyFilter('cve', v.cve, false, true) }),
          v.kev ? makePill('p-high', 'CISA KEV', { onClick: () => applyFilter('kev', 'true', false, true) }) : null,
          v.ransomware_use ? makePill('p-crit', 'Ransomware') : null,
          el('span', { cls: 'muted', text: ' ' + (v.cwe ? ('[' + v.cwe + '] ') : '') + (v.summary || v.cpe || '') })
        ]);
        cveNode.appendChild(line);
      }
      const fpCard = makeKVCard('Fingerprints, CPEs & Known CVEs', [
        ['Fingerprints', (rec.fingerprints && rec.fingerprints.length) ? fpNode : ''],
        ['CPEs', (rec.cpes && rec.cpes.length) ? rec.cpes.join(', ') : ''],
        ['Known CVEs', (rec.vulns && rec.vulns.length) ? cveNode : '']
      ], true);
      if (fpCard) grid.appendChild(fpCard);
    }

    // TLS / X.509 Card
    if (rec.tls) {
      const t = rec.tls;
      const lintNode = el('div');
      for (const e of (t.lint_errors || [])) lintNode.appendChild(makePill('p-crit', 'ERR: ' + e));
      for (const w of (t.lint_warnings || [])) lintNode.appendChild(makePill('p-med', 'WARN: ' + w));
      const expText = t.expired ? 'EXPIRED' : (t.expiring_days ? (t.expiring_days + ' days left') : '');
      const tlsCard = makeKVCard('TLS Handshake & X.509 Certificate', [
        ['Version / Cipher', (t.version || '-') + ' · ' + (t.cipher_suite || '-') + (t.alpn ? ' · ALPN=' + t.alpn : '')],
        ['JA4S', t.ja4s ? el('code', { cls: 'code-link', text: t.ja4s, onClick: () => applyFilter('ja4s', t.ja4s, false, true) }) : ''],
        ['JARM', t.jarm ? el('code', { cls: 'code-link', text: t.jarm, onClick: () => applyFilter('jarm', t.jarm, false, true) }) : ''],
        ['Subject', t.subject],
        ['Issuer', t.issuer],
        ['Public Key', t.key_algorithm ? (t.key_algorithm + (t.key_bits ? ' ' + t.key_bits + '-bit' : '') + (t.signature_algorithm ? ' · ' + t.signature_algorithm : '')) : ''],
        ['Validity', t.not_after ? (fmtTime(t.not_before) + ' → ' + fmtTime(t.not_after) + (expText ? ' (' + expText + ')' : '')) : ''],
        ['SANs', (t.sans && t.sans.length) ? t.sans.slice(0, 15).join(', ') + (t.sans.length > 15 ? ' (+' + (t.sans.length - 15) + ')' : '') : ''],
        ['SPKI SHA-256', t.spki_sha256],
        ['Cert SHA-256', t.cert_sha256],
        ['ZLint Findings', ((t.lint_errors && t.lint_errors.length) || (t.lint_warnings && t.lint_warnings.length)) ? lintNode : '']
      ], true);
      if (tlsCard) grid.appendChild(tlsCard);
    }

    // HTTP Card
    if (rec.http) {
      const h = rec.http;
      const httpCard = makeKVCard('HTTP / Web Intelligence', [
        ['Status / Server', String(h.status_code || '-') + (h.server ? ' · ' + h.server : '')],
        ['Title', h.title],
        ['Final URL', h.final_url],
        ['ICP License', h.icp ? makePill('p-green', h.icp, { onClick: () => applyFilter('icp', h.icp, false, true) }) : ''],
        ['WAF / CDN', [h.waf ? ('WAF:' + h.waf) : '', h.cdn ? ('CDN:' + h.cdn) : ''].filter(Boolean).join(' · ')],
        ['DOM SimHash', h.dom_simhash ? el('code', { cls: 'code-link', text: h.dom_simhash, onClick: () => applyFilter('similar_dom', h.dom_simhash, false, true) }) : ''],
        ['Favicon Hash / pHash', [h.favicon_hash ? ('mmh3:' + h.favicon_hash) : '', h.favicon_phash ? ('phash:' + h.favicon_phash) : ''].filter(Boolean).join(' · ')],
        ['Redirects', (h.redirect_chain && h.redirect_chain.length) ? h.redirect_chain.join(' → ') : ''],
        ['JS Paths', (h.js_paths && h.js_paths.length) ? h.js_paths.slice(0, 10).join(', ') : '']
      ], true);
      if (httpCard) {
        if (h.headers && Object.keys(h.headers).length) {
          const det = el('details', null, [
            el('summary', { text: 'HTTP Response Headers (' + Object.keys(h.headers).length + ')' }),
            el('pre', { text: Object.entries(h.headers).map(([k, v]) => k + ': ' + v).join('\n') })
          ]);
          httpCard.appendChild(det);
        }
        if (h.body_preview) {
          const det = el('details', null, [
            el('summary', { text: 'HTTP Body Preview' }),
            el('pre', { text: h.body_preview })
          ]);
          httpCard.appendChild(det);
        }
        grid.appendChild(httpCard);
      }
    }

    // SSH / SMB / ICS Cards
    if (rec.ssh) {
      const s = rec.ssh;
      const sshCard = makeKVCard('SSH / HASSH Intelligence', [
        ['Protocol Version', s.protocol_version],
        ['HASSH-Server', s.hassh ? el('code', { cls: 'code-link', text: s.hassh, onClick: () => applyFilter('hassh', s.hassh, false, true) }) : ''],
        ['Host Key', s.host_key_sha256 ? el('code', { cls: 'code-link', text: (s.host_key_type ? s.host_key_type + ' ' : '') + s.host_key_sha256, onClick: () => applyFilter('ssh_host_key', s.host_key_sha256, false, true) }) : ''],
        ['KEX Algorithms', (s.kex_algorithms || []).slice(0, 6).join(', ')],
        ['Ciphers', (s.ciphers || []).slice(0, 6).join(', ')]
      ]);
      if (sshCard) grid.appendChild(sshCard);
    }
    if (rec.smb) {
      const m = rec.smb;
      const smbCard = makeKVCard('SMB / Active Directory Identity', [
        ['Dialect / Signing', (m.dialect || '-') + ' · Signing=' + (m.signing_required ? 'Required' : (m.signing_enabled ? 'Enabled' : 'Disabled'))],
        ['DNS Domain / Host', [m.dns_domain, m.dns_computer].filter(Boolean).join(' / ')],
        ['NetBIOS Domain / Host', [m.netbios_domain, m.netbios_computer].filter(Boolean).join(' / ')],
        ['OS Version', m.os_version]
      ]);
      if (smbCard) grid.appendChild(smbCard);
    }
    if (rec.ics) {
      const ic = rec.ics;
      const icsCard = makeKVCard('ICS / OT Device Identity', [
        ['Vendor / Product', [ic.vendor, ic.product_name].filter(Boolean).join(' · ')],
        ['Model / Module', [ic.model, ic.module].filter(Boolean).join(' · ')],
        ['Firmware / Serial', [ic.firmware_version, ic.serial_number].filter(Boolean).join(' · ')],
        ['Plant / System', [ic.plant_id, ic.system_name].filter(Boolean).join(' · ')]
      ]);
      if (icsCard) grid.appendChild(icsCard);
    }

    // Metadata & Banner card
    const metaRows = [];
    if (rec.banner) metaRows.push(['Banner', rec.banner]);
    if (rec.metadata) {
      for (const [k, v] of Object.entries(rec.metadata)) {
        metaRows.push(['meta.' + k, v]);
      }
    }
    const metaCard = makeKVCard('Banner & Protocol Metadata', metaRows, true);
    if (metaCard) grid.appendChild(metaCard);

    box.appendChild(grid);
  }

  async function renderHostTab(box, ip) {
    const r = await apiFetchJSON('/api/v1/host/' + encodeURIComponent(ip));
    box.textContent = '';
    if (!r.ok) {
      box.appendChild(el('div', { cls: 'diff-card', text: 'Error: ' + (r.data.error || ('HTTP ' + r.status)) }));
      return;
    }
    const h = r.data;
    const tcpNode = el('span');
    for (const p of (h.open_tcp_ports || [])) tcpNode.appendChild(makePill('p-blue', String(p) + '/tcp'));
    const udpNode = el('span');
    for (const p of (h.open_udp_ports || [])) udpNode.appendChild(makePill('p-cyan', String(p) + '/udp'));
    const prodNode = el('span');
    for (const pr of (h.products || [])) prodNode.appendChild(makePill('p-info', pr));
    const cveNode = el('span');
    for (const v of (h.vulns || [])) {
      cveNode.appendChild(makePill(riskClass(v.severity), v.cve + ' (' + v.cvss + ')', {
        onClick: () => applyFilter('cve', v.cve, false, true)
      }));
    }

    const sumCard = makeKVCard('Host Panorama: ' + h.ip, [
      ['Max Risk', makePill(riskClass(h.max_risk_level), (h.max_risk_level || 'info') + ' (' + (h.max_risk_score || 0) + ')')],
      ['Geo / Cloud', h.geo ? [h.geo.country, h.geo.city, h.geo.cloud_provider, h.geo.asn].filter(Boolean).join(' · ') : ''],
      ['Open TCP Ports', (h.open_tcp_ports && h.open_tcp_ports.length) ? tcpNode : 'none'],
      ['Open UDP Ports', (h.open_udp_ports && h.open_udp_ports.length) ? udpNode : 'none'],
      ['Products', (h.products && h.products.length) ? prodNode : '-'],
      ['Aggregated CVEs', (h.vulns && h.vulns.length) ? cveNode : 'none']
    ], true);
    if (sumCard) box.appendChild(sumCard);

    // Multi-Vantage observation consistency check (Wan IMC '20)
    const vResp = await apiFetchJSON('/api/v1/vantages/diff?ip=' + encodeURIComponent(ip));
    if (vResp.ok && vResp.data && (vResp.data.vantage_count || 0) > 0) {
      const vd = vResp.data;
      const vRows = [
        ['Observed Vantages', (vd.vantages || []).join(', ') + ' (' + vd.vantage_count + ')'],
        ['Cross-Vantage Status', makePill(vd.consistent ? 'p-green' : 'p-high', vd.consistent ? 'Consistent' : ((vd.discrepancies || []).length + ' Discrepancies Detected'))]
      ];
      for (const ds of (vd.discrepancies || []).slice(0, 6)) {
        const pairs = Object.entries(ds.by_vantage || {}).map(([k, v]) => k + '=' + v).join(' | ');
        vRows.push([ds.port + '/' + ds.transport + ' ' + ds.field, pairs]);
      }
      const vCard = makeKVCard('Multi-Vantage Observation Diff', vRows, true);
      if (vCard) box.appendChild(vCard);
    }

    // Clickable services table
    const tbl = el('table');
    const thead = el('thead', null, [
      el('tr', null, ['Port', 'Protocol', 'SNI', 'Risk', 'Products', 'Title / Banner'].map(t => el('th', { text: t })))
    ]);
    const tb = el('tbody');
    for (const svc of (h.services || [])) {
      const tr = el('tr', {
        cls: 'clickable',
        title: 'Inspect service overview',
        onClick: () => openInspector(svc, 'overview')
      });
      tr.appendChild(el('td', null, [el('code', { text: svc.port + '/' + (svc.transport || 'tcp') })]));
      tr.appendChild(el('td', { text: svc.protocol || '-' }));
      tr.appendChild(el('td', { text: svc.sni || '-' }));
      const rTd = el('td');
      rTd.appendChild(makePill(riskClass(svc.risk ? svc.risk.level : 'info'), svc.risk ? (svc.risk.level + ' (' + svc.risk.score + ')') : 'info'));
      tr.appendChild(rTd);
      tr.appendChild(el('td', { text: (svc.fingerprints || []).map(f => f.product).join(', ') || '-' }));
      tr.appendChild(el('td', { text: (svc.http && svc.http.title) || (svc.banner || '').slice(0, 80) || '-' }));
      tb.appendChild(tr);
    }
    tbl.appendChild(thead);
    tbl.appendChild(tb);
    box.appendChild(el('div', { cls: 'table-wrap' }, [tbl]));

    box.appendChild(el('details', null, [
      el('summary', { text: 'Raw Host Panorama JSON' }),
      el('pre', { text: JSON.stringify(h, null, 2) })
    ]));
  }

  // ---- P1: IDF-Weighted Entity Attribution Graph & Recursive Pivot ----
  async function renderEntityTab(box, target) {
    box.textContent = 'Querying IDF Entity Attribution Graph...';
    const qs = target.attr
      ? ('?attr=' + encodeURIComponent(target.attr))
      : ('?ip=' + encodeURIComponent(target.ip || dlgCtx.ip));
    const r = await apiFetchJSON('/api/v1/graph/pivot' + qs);
    box.textContent = '';
    if (!r.ok) {
      box.appendChild(el('div', { cls: 'diff-card', text: 'Graph Pivot Error: ' + (r.data.error || ('HTTP ' + r.status)) }));
      return;
    }
    const d = r.data;
    const label = target.attr ? ('attr:' + target.attr) : ('ip:' + (target.ip || dlgCtx.ip));
    if (!dlgCtx.entityTrail.length || dlgCtx.entityTrail[dlgCtx.entityTrail.length - 1].label !== label) {
      dlgCtx.entityTrail.push({ label, target });
      if (dlgCtx.entityTrail.length > 8) dlgCtx.entityTrail.shift();
    }

    // Breadcrumb trail for multi-hop pivoting
    if (dlgCtx.entityTrail.length > 1) {
      const trail = el('div', { cls: 'pivot-trail' }, [el('span', { cls: 'muted', text: 'Pivot Trail:' })]);
      dlgCtx.entityTrail.forEach((step, idx) => {
        if (idx > 0) trail.appendChild(el('span', { cls: 'muted', text: '→' }));
        trail.appendChild(el('span', {
          cls: 'chip',
          text: step.label,
          onClick: () => {
            dlgCtx.entityTrail = dlgCtx.entityTrail.slice(0, idx);
            renderEntityTab(box, step.target);
          }
        }));
      });
      box.appendChild(trail);
    }

    const cl = d.cluster || null;
    const ipChips = el('span');
    for (const uip of ((cl && cl.unique_ips) || [])) {
      ipChips.appendChild(makePill('p-blue', uip, {
        title: 'Filter assets for ' + uip,
        onClick: () => applyFilter('ip', uip, false, true)
      }));
    }

    const entBadge = d.entity_id
      ? makePill('p-purple', d.entity_id, {
          title: 'Filter search by entity_id',
          onClick: () => applyFilter('entity_id', d.entity_id, false, true)
        })
      : el('span', { cls: 'muted', text: 'No multi-asset entity cluster linked yet (singleton)' });

    const sumCard = makeKVCard('IDF Multi-Modal Entity Attribution', [
      ['Seed', d.seed || label],
      ['Entity Cluster ID', entBadge],
      ['Cluster Size / Graph Nodes', (cl ? cl.size : 0) + ' assets in cluster · ' + (d.total_nodes || 0) + ' total corpus nodes'],
      ['Linked Unique IPs', (cl && cl.unique_ips && cl.unique_ips.length) ? ipChips : '-']
    ], true);
    if (sumCard) box.appendChild(sumCard);

    // IDF-Weighted Pivots Table (clickable recursive pivot!)
    const pivots = d.pivots || (cl && cl.top_pivots) || [];
    box.appendChild(el('h4', { cls: 'sec-h3', text: 'Attribution Signals (IDF-Weighted Pivots)' }));
    const pTbl = el('table');
    pTbl.appendChild(el('thead', null, [
      el('tr', null, ['Signal Kind', 'Attribute Value', 'DF (Shared By)', 'Base W', 'IDF', 'Score', 'Pivot'].map(t => el('th', { text: t })))
    ]));
    const pTb = el('tbody');
    if (!pivots.length) {
      addEmptyRow(pTb, 7, 'No shared pivot attributes (SPKI / ICP / SSH HostKey / SAN eTLD+1 / LSH Bands) extracted for this seed.');
    } else {
      for (const pv of pivots) {
        const tr = el('tr');
        tr.appendChild(el('td', null, [makePill('p-cyan', pv.kind || '-')]));
        tr.appendChild(el('td', null, [el('code', { text: pv.attr || '-' })]));
        tr.appendChild(el('td', { text: String(pv.shared_by || pv.df || 0) }));
        tr.appendChild(el('td', { text: String(pv.base_weight || 0) }));
        tr.appendChild(el('td', { text: String(pv.idf || 0) }));
        tr.appendChild(el('td', null, [makePill((pv.score || 0) >= 4.5 ? 'p-green' : 'p-info', String(pv.score || 0))]));
        tr.appendChild(el('td', null, [
          el('button', {
            type: 'button', cls: 'btn sec sm', text: 'Pivot →',
            onClick: () => renderEntityTab(box, { attr: pv.attr })
          })
        ]));
        pTb.appendChild(tr);
      }
    }
    pTbl.appendChild(pTb);
    box.appendChild(el('div', { cls: 'table-wrap' }, [pTbl]));

    // Cluster Member Assets
    if (cl && cl.assets && cl.assets.length) {
      box.appendChild(el('h4', { cls: 'sec-h3', text: 'Cluster Member Assets (' + cl.assets.length + ')' }));
      const aTbl = el('table');
      aTbl.appendChild(el('thead', null, [
        el('tr', null, ['Endpoint', 'Protocol', 'SNI', 'Title / ICP', 'Risk'].map(t => el('th', { text: t })))
      ]));
      const aTb = el('tbody');
      for (const a of cl.assets) {
        const tr = el('tr', {
          cls: 'clickable',
          onClick: () => openInspector(a, 'overview')
        });
        tr.appendChild(el('td', null, [el('code', { text: (a.ip || '') + ':' + (a.port || '') })]));
        tr.appendChild(el('td', { text: a.protocol || '-' }));
        tr.appendChild(el('td', { text: a.sni || '-' }));
        tr.appendChild(el('td', { text: [a.http && a.http.title, a.http && a.http.icp].filter(Boolean).join(' · ') || '-' }));
        const rTd = el('td');
        rTd.appendChild(makePill(riskClass(a.risk ? a.risk.level : 'info'), a.risk ? a.risk.level : 'info'));
        tr.appendChild(rTd);
        aTb.appendChild(tr);
      }
      aTbl.appendChild(aTb);
      box.appendChild(el('div', { cls: 'table-wrap' }, [aTbl]));
    }
  }

  // ---- P0 Fixed: History & Field-Level Diffs ----
  async function renderHistoryTab(box, ip, port) {
    const portQS = port ? ('?port=' + port) : '';
    const r = await apiFetchJSON('/api/v1/history/' + encodeURIComponent(ip) + portQS);
    box.textContent = '';
    if (!r.ok) {
      box.appendChild(el('div', { cls: 'diff-card', text: 'Error: ' + (r.data.error || ('HTTP ' + r.status)) }));
      return;
    }
    const d = r.data;
    const snapshots = d.snapshots || [];
    const diffs = d.diffs || [];
    const snapCount = (d.count !== undefined) ? d.count : snapshots.length;

    box.appendChild(el('div', {
      cls: 'diff-card',
      text: 'IP: ' + (d.ip || ip) + (d.port ? (':' + d.port) : '') + '  |  Snapshots: ' + snapCount + '  |  Consecutive Field Diffs: ' + diffs.length
    }));

    if (diffs.length) {
      for (const df of diffs) {
        const card = el('div', { cls: 'diff-card' });
        const title = el('div', { text: (df.asset_key || '-') + '  (' + fmtTime(df.from) + ' → ' + fmtTime(df.to) + ')' });
        title.style.fontWeight = '700';
        title.style.color = 'var(--accent)';
        card.appendChild(title);
        for (const ch of (df.changes || [])) {
          const line = el('div', { cls: 'diff-line' }, [
            el('strong', { text: ch.field + ': ' }),
            el('span', { cls: 'diff-old', text: ch.old || '(empty)' }),
            document.createTextNode('  →  '),
            el('span', { cls: 'diff-new', text: ch.new || '(empty)' })
          ]);
          card.appendChild(line);
        }
        box.appendChild(card);
      }
    } else {
      box.appendChild(el('div', { cls: 'muted', text: 'No field-level drift detected across recorded snapshots yet.' }));
    }

    if (snapshots.length) {
      const tbl = el('table');
      tbl.appendChild(el('thead', null, [
        el('tr', null, ['Probed At', 'Port', 'Protocol', 'Title / Banner', 'Risk', 'State Hash'].map(t => el('th', { text: t })))
      ]));
      const tb = el('tbody');
      for (const sn of snapshots.slice().reverse()) {
        const tr = el('tr');
        tr.appendChild(el('td', null, [el('code', { text: fmtTime(sn.probed_at) })]));
        tr.appendChild(el('td', { text: String(sn.port || '-') }));
        tr.appendChild(el('td', { text: sn.protocol || '-' }));
        tr.appendChild(el('td', { text: (sn.http && sn.http.title) || (sn.banner || '').slice(0, 70) || '-' }));
        const rTd = el('td');
        rTd.appendChild(makePill(riskClass(sn.risk ? sn.risk.level : 'info'), sn.risk ? (sn.risk.level + ' (' + sn.risk.score + ')') : 'info'));
        tr.appendChild(rTd);
        tr.appendChild(el('td', null, [el('code', { text: (sn.state_hash || '-').slice(0, 14) })]));
        tb.appendChild(tr);
      }
      tbl.appendChild(tb);
      box.appendChild(el('div', { cls: 'table-wrap', style: 'margin-top:10px' }, [tbl]));
    }

    box.appendChild(el('details', null, [
      el('summary', { text: 'Raw Snapshots JSON (' + snapshots.length + ')' }),
      el('pre', { text: JSON.stringify(snapshots, null, 2) })
    ]));
  }

  // ---- P1 Upgraded: LSH Similar Assets with Dimension & Max Hamming Distance Controls ----
  async function renderSimilarTab(box) {
    box.textContent = '';

    const fieldSel = el('select');
    fieldSel.appendChild(el('option', { value: 'dom', text: 'DOM SimHash (HTML Structure)' }));
    fieldSel.appendChild(el('option', { value: 'icon', text: 'Favicon pHash (Visual Icon)' }));
    fieldSel.value = dlgCtx.simField;

    const distSel = el('select');
    [0, 2, 4, 6, 8, 12, 16, 24].forEach(d => {
      distSel.appendChild(el('option', { value: String(d), text: 'Max Dist <= ' + d }));
    });
    distSel.value = String(dlgCtx.simMaxDist);

    const hashInp = el('input', { value: dlgCtx.simCustomHash });
    hashInp.placeholder = 'Optional 16-hex hash override';
    hashInp.style.minWidth = '210px';

    const runBtn = el('button', {
      type: 'button', cls: 'btn sm', text: 'Run LSH Query',
      onClick: () => {
        dlgCtx.simField = fieldSel.value;
        dlgCtx.simMaxDist = parseInt(distSel.value, 10) || 6;
        dlgCtx.simCustomHash = hashInp.value.trim();
        renderSimilarTab(box);
      }
    });

    const controls = el('div', { cls: 'sim-controls' }, [
      el('label', { text: 'Dimension:' }), fieldSel,
      el('label', { text: 'Hamming Threshold:' }), distSel,
      hashInp, runBtn
    ]);
    box.appendChild(controls);

    const resultBox = el('div', { cls: 'muted', text: 'Querying Manku LSH bands...' });
    box.appendChild(resultBox);

    let qs = '?max_dist=' + dlgCtx.simMaxDist + '&limit=50';
    if (dlgCtx.simCustomHash) {
      qs += (dlgCtx.simField === 'icon' ? '&icon_phash=' : '&dom_simhash=') + encodeURIComponent(dlgCtx.simCustomHash);
    } else {
      qs += '&ip=' + encodeURIComponent(dlgCtx.ip) + (dlgCtx.port ? ('&port=' + dlgCtx.port) : '') + '&field=' + encodeURIComponent(dlgCtx.simField);
    }

    const r = await apiFetchJSON('/api/v1/similar' + qs);
    resultBox.textContent = '';
    if (!r.ok) {
      resultBox.appendChild(el('div', { cls: 'diff-card', text: r.data.error || ('No SimHash/pHash available for selected dimension (HTTP ' + r.status + ')') }));
      return;
    }
    const d = r.data;
    const hdr = el('div', { cls: 'diff-card' }, [
      el('span', { text: 'Field: ' + d.field + '  |  Hash: ' }),
      el('code', { text: d.hash || '-' }),
      el('span', { text: '  |  LSH Bands: ' + (d.bands || []).join(', ') + '  |  Matches: ' + (d.total || 0) + '  ' })
    ]);
    if (d.hash) {
      const qField = d.field === 'icon_phash' ? 'similar_icon' : 'similar_dom';
      hdr.appendChild(el('button', {
        type: 'button', cls: 'btn sec sm', text: 'Apply ' + qField + ' Filter',
        onClick: () => applyFilter(qField, d.hash, false, true)
      }));
    }
    resultBox.appendChild(hdr);

    const tbl = el('table');
    tbl.appendChild(el('thead', null, [
      el('tr', null, ['Hamming Dist', 'Target', 'Protocol', 'Title', 'Matched Hash'].map(t => el('th', { text: t })))
    ]));
    const tb = el('tbody');
    const items = d.results || [];
    if (!items.length) {
      addEmptyRow(tb, 5, 'No similar assets within Hamming distance <= ' + dlgCtx.simMaxDist);
    } else {
      for (const m of items) {
        const a = m.asset || {};
        const tr = el('tr', {
          cls: 'clickable',
          onClick: () => openInspector(a, 'overview')
        });
        const distCls = m.distance === 0 ? 'p-green' : (m.distance <= 3 ? 'p-blue' : 'p-med');
        tr.appendChild(el('td', null, [makePill(distCls, String(m.distance))]));
        tr.appendChild(el('td', null, [el('code', { text: (a.ip || '') + ':' + (a.port || '') })]));
        tr.appendChild(el('td', { text: a.protocol || '-' }));
        tr.appendChild(el('td', { text: (a.http && a.http.title) || '-' }));
        const matchedHash = d.field === 'icon_phash'
          ? ((a.http && a.http.favicon_phash) || '-')
          : ((a.http && a.http.dom_simhash) || '-');
        tr.appendChild(el('td', null, [el('code', { text: matchedHash })]));
        tb.appendChild(tr);
      }
    }
    tbl.appendChild(tb);
    resultBox.appendChild(el('div', { cls: 'table-wrap' }, [tbl]));
  }

  function renderRawTab(box, rec) {
    box.textContent = '';
    const jsonText = JSON.stringify(rec, null, 2);
    const bar = el('div', { cls: 'pager' }, [
      el('span', { cls: 'muted', text: 'Raw AssetRecord JSON' }),
      el('button', {
        type: 'button', cls: 'btn sec sm', text: 'Copy JSON',
        onClick: async () => {
          try {
            await navigator.clipboard.writeText(jsonText);
            toast('Copied JSON to clipboard', 'ok');
          } catch (_) {
            toast('Clipboard unavailable in this browser context', 'err');
          }
        }
      })
    ]);
    box.appendChild(bar);
    box.appendChild(el('pre', { text: jsonText }));
  }

  // ---- Tasks & Auto-Polling ----
  function startTaskPolling() {
    document.getElementById('task-poll-badge').classList.remove('hidden');
    if (taskPollTimer) return;
    taskPollTimer = setInterval(() => {
      const activeTab = document.getElementById('tab-tasks').classList.contains('active');
      if (!activeTab) {
        stopTaskPolling();
        return;
      }
      loadTasks();
    }, 3000);
  }

  function stopTaskPolling() {
    document.getElementById('task-poll-badge').classList.add('hidden');
    if (taskPollTimer) {
      clearInterval(taskPollTimer);
      taskPollTimer = null;
    }
  }

  async function launchTask() {
    const rateVal = parseInt(document.getElementById('t-rate').value, 10);
    const payload = {
      targets: document.getElementById('t-targets').value.trim(),
      domains: document.getElementById('t-domains').value.trim(),
      ports: document.getElementById('t-ports').value.trim() || 'top100',
      udp_ports: document.getElementById('t-udp').value.trim(),
      exclude: document.getElementById('t-exclude').value.trim(),
      profile: document.getElementById('t-profile').value
    };
    if (rateVal > 0) payload.rate_pps = rateVal;

    const r = await apiFetchJSON('/api/v1/tasks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const msg = !r.ok ? ('Error: ' + (r.data.error || r.status)) : ('Launched ' + r.data.task_id);
    document.getElementById('t-msg').textContent = msg;
    toast(msg, r.ok ? 'ok' : 'err');
    if (r.ok) {
      hadActiveTasks = true;
      loadTasks();
      startTaskPolling();
    }
  }

  async function cancelTask(taskId) {
    const r = await apiFetchJSON('/api/v1/tasks/' + encodeURIComponent(taskId) + '/cancel', { method: 'POST' });
    toast(r.ok ? ('Cancelled ' + taskId) : ('Cancel failed: ' + (r.data.error || r.status)), r.ok ? 'ok' : 'err');
    loadTasks();
  }

  async function loadTasks() {
    const r = await apiFetchJSON('/api/v1/tasks');
    if (!r.ok) return;
    const tb = document.getElementById('task-rows');
    tb.textContent = '';
    const tasks = (r.data.tasks || []).slice().reverse();
    if (!tasks.length) {
      addEmptyRow(tb, 9, 'No scan tasks submitted yet.');
      stopTaskPolling();
      return;
    }

    let hasActive = false;
    for (const t of tasks) {
      if (t.status === 'running' || t.status === 'queued') hasActive = true;
      const tr = el('tr');
      tr.appendChild(el('td', null, [el('code', { text: t.task_id || '-' })]));
      tr.appendChild(el('td', { text: t.targets || t.domains || '-' }));
      tr.appendChild(el('td', { text: (t.ports || '-') + ' / ' + (t.udp_ports || '-') }));
      tr.appendChild(el('td', { text: t.profile || '-' }));

      const stCls = t.status === 'running' ? 'p-green' : (t.status === 'failed' ? 'p-crit' : (t.status === 'cancelled' ? 'p-med' : 'p-blue'));
      const stTd = el('td');
      stTd.appendChild(makePill(stCls, t.status || '-'));
      tr.appendChild(stTd);

      tr.appendChild(el('td', { text: String(t.assets_found || 0) + ' / ' + String(t.events_count || 0) }));
      tr.appendChild(el('td', { text: t.duration_ms ? (t.duration_ms + ' ms') : '-' }));
      tr.appendChild(el('td', null, [t.error ? el('code', { cls: 'v-danger', text: t.error }) : el('span', { cls: 'muted', text: '-' })]));

      const tdAct = el('td');
      if (t.status === 'running' || t.status === 'queued') {
        tdAct.appendChild(el('button', {
          type: 'button', cls: 'btn danger sm', text: 'Cancel',
          onClick: () => cancelTask(t.task_id)
        }));
      } else {
        tdAct.textContent = '-';
      }
      tr.appendChild(tdAct);
      tb.appendChild(tr);
    }

    if (hasActive) {
      hadActiveTasks = true;
      startTaskPolling();
    } else {
      stopTaskPolling();
      if (hadActiveTasks) {
        hadActiveTasks = false;
        loadStats(document.getElementById('q').value);
        runSearch(false);
        toast('Scan task finished — asset list refreshed', 'ok');
      }
    }
  }

  // ---- P0 Fixed: Schedules (Exact Flat schema.ScheduleSpec + DELETE Support) ----
  async function createSchedule() {
    const payload = {
      name: document.getElementById('s-name').value.trim(),
      targets: document.getElementById('s-targets').value.trim(),
      ports: document.getElementById('s-ports').value.trim() || 'top100',
      udp_ports: document.getElementById('s-udp').value.trim(),
      profile: document.getElementById('s-profile').value,
      interval_seconds: Math.max(60, parseInt(document.getElementById('s-interval').value, 10) || 3600)
    };
    const r = await apiFetchJSON('/api/v1/schedules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const msg = !r.ok ? ('Error: ' + (r.data.error || r.status)) : ('Created ' + r.data.id);
    document.getElementById('s-msg').textContent = msg;
    toast(msg, r.ok ? 'ok' : 'err');
    if (r.ok) loadSchedules();
  }

  async function deleteSchedule(id) {
    const r = await apiFetchJSON('/api/v1/schedules/' + encodeURIComponent(id), { method: 'DELETE' });
    toast(r.ok ? ('Deleted schedule ' + id) : ('Delete failed: ' + (r.data.error || r.status)), r.ok ? 'ok' : 'err');
    loadSchedules();
  }

  async function loadSchedules() {
    const r = await apiFetchJSON('/api/v1/schedules');
    if (!r.ok) return;
    const tb = document.getElementById('sched-rows');
    tb.textContent = '';
    const list = r.data.schedules || [];
    if (!list.length) {
      addEmptyRow(tb, 9, 'No recurring ASM schedules configured.');
      return;
    }
    for (const s of list) {
      const tr = el('tr');
      let nextStr = 'pending';
      if (s.last_run_at && !s.last_run_at.startsWith('0001-01-01')) {
        const nextMs = Date.parse(s.last_run_at) + (s.interval_seconds || 300) * 1000;
        if (!Number.isNaN(nextMs)) nextStr = fmtTime(new Date(nextMs).toISOString());
      }
      tr.appendChild(el('td', null, [el('code', { text: s.id || '-' })]));
      tr.appendChild(el('td', { text: s.name || '-' }));
      tr.appendChild(el('td', { text: s.targets || '-' }));
      tr.appendChild(el('td', { text: (s.ports || '-') + ' / ' + (s.udp_ports || '-') }));
      tr.appendChild(el('td', { text: s.profile || '-' }));
      tr.appendChild(el('td', { text: (s.interval_seconds || 0) + 's' }));
      tr.appendChild(el('td', { text: String(s.run_count || 0) }));
      tr.appendChild(el('td', null, [
        el('div', { text: 'Last: ' + fmtTime(s.last_run_at) }),
        el('div', { cls: 'muted', text: 'Next: ' + nextStr })
      ]));
      tr.appendChild(el('td', null, [
        el('button', {
          type: 'button', cls: 'btn danger sm', text: 'Delete',
          onClick: () => deleteSchedule(s.id)
        })
      ]));
      tb.appendChild(tr);
    }
  }

  // ---- P0 Fixed: Webhooks (Exact WebhookTarget: type, event_types, enabled) ----
  async function addWebhook() {
    const evs = [];
    document.querySelectorAll('input[name="w-ev"]:checked').forEach(cb => evs.push(cb.value));
    const payload = {
      name: document.getElementById('w-name').value.trim(),
      type: document.getElementById('w-type').value,
      url: document.getElementById('w-url').value.trim(),
      event_types: evs,
      enabled: true
    };
    const r = await apiFetchJSON('/api/v1/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const msg = !r.ok ? ('Error: ' + (r.data.error || r.status)) : ('Added ' + r.data.id);
    document.getElementById('w-msg').textContent = msg;
    toast(msg, r.ok ? 'ok' : 'err');
    if (r.ok) {
      document.getElementById('w-name').value = '';
      document.getElementById('w-url').value = '';
      loadWebhooks();
    }
  }

  async function deleteWebhook(id) {
    const r = await apiFetchJSON('/api/v1/webhooks/' + encodeURIComponent(id), { method: 'DELETE' });
    toast(r.ok ? ('Removed webhook ' + id) : ('Delete failed: ' + (r.data.error || r.status)), r.ok ? 'ok' : 'err');
    loadWebhooks();
  }

  async function loadWebhooks() {
    const r = await apiFetchJSON('/api/v1/webhooks');
    if (!r.ok) return;
    const tb = document.getElementById('webhook-rows');
    tb.textContent = '';
    const list = r.data.webhooks || [];
    if (!list.length) {
      addEmptyRow(tb, 7, 'No webhook destinations registered.');
      return;
    }
    for (const wh of list) {
      const tr = el('tr');
      tr.appendChild(el('td', null, [el('code', { text: wh.id || '-' })]));
      tr.appendChild(el('td', { text: wh.name || '-' }));
      tr.appendChild(el('td', null, [makePill('p-blue', wh.type || 'generic')]));
      tr.appendChild(el('td', null, [el('code', { text: wh.url || '-' })]));
      tr.appendChild(el('td', { text: (wh.event_types && wh.event_types.length) ? wh.event_types.join(', ') : 'default (high_risk / cert / drift)' }));
      tr.appendChild(el('td', null, [makePill(wh.enabled !== false ? 'p-green' : 'p-info', wh.enabled !== false ? 'enabled' : 'disabled')]));
      tr.appendChild(el('td', null, [
        el('button', {
          type: 'button', cls: 'btn danger sm', text: 'Delete',
          onClick: () => deleteWebhook(wh.id)
        })
      ]));
      tb.appendChild(tr);
    }
  }

  // ---- Alerts ----
  function renderAlertsTable() {
    const sevFilter = document.getElementById('alert-sev-filter').value;
    const tb = document.getElementById('alert-rows');
    tb.textContent = '';
    const filtered = allEventsCache.filter(e => !sevFilter || (e.severity || 'info') === sevFilter);
    if (!filtered.length) {
      addEmptyRow(tb, 6, 'No asset drift or risk events recorded.');
      return;
    }
    for (const e of filtered.slice(0, 200)) {
      const sev = e.severity || 'info';
      const tr = el('tr');
      tr.appendChild(el('td', null, [el('code', { text: fmtTime(e.observed_at) })]));
      tr.appendChild(el('td', { text: e.event_type || '-' }));
      tr.appendChild(el('td', null, [makePill(riskClass(sev), sev)]));
      const tTd = el('td');
      if (e.ip) {
        tTd.appendChild(el('a', {
          cls: 'host-link', href: '#', text: e.ip + (e.port ? (':' + e.port) : ''),
          onClick: ev => {
            ev.preventDefault();
            openInspector({ ip: e.ip, port: e.port || 0, protocol: e.protocol || '' }, 'host');
          }
        }));
      } else {
        tTd.textContent = '-';
      }
      tr.appendChild(tTd);
      tr.appendChild(el('td', { text: e.protocol || '-' }));
      tr.appendChild(el('td', null, [el('code', { text: e.detail || '-' })]));
      tb.appendChild(tr);
    }
  }

  async function loadAlerts() {
    const r = await apiFetchJSON('/api/v1/events');
    if (!r.ok) return;
    allEventsCache = (r.data.events || []).slice().sort((a, b) => String(b.observed_at || '').localeCompare(String(a.observed_at || '')));
    renderAlertsTable();
  }

  // ---- Cluster, Dynamic Opt-Out Excludes & Audit ----
  async function loadCluster() {
    const r = await apiFetchJSON('/api/v1/cluster/workers');
    if (!r.ok) return;
    document.getElementById('cluster-summary').textContent = (r.data.online || 0) + ' online / ' + (r.data.total || 0) + ' total';
    const tb = document.getElementById('cluster-rows');
    tb.textContent = '';
    const workers = r.data.workers || [];
    if (!workers.length) {
      addEmptyRow(tb, 9, 'No distributed worker heartbeats received (standalone mode).');
      return;
    }
    for (const w of workers) {
      const tr = el('tr');
      const shardText = w.shard_total ? (w.shard_id + ' / ' + w.shard_total) : '-';
      const ppsText = (w.packets_sent || 0) + ' / ' + (w.hits_found || 0) + (w.sent_pps ? (' (' + Math.round(w.sent_pps) + ' pps)') : '');
      tr.appendChild(el('td', null, [el('code', { text: w.worker_id || '-' })]));
      tr.appendChild(el('td', { text: w.role || '-' }));
      tr.appendChild(el('td', null, [makePill(w.status === 'online' ? 'p-green' : 'p-crit', w.status || '-')]));
      tr.appendChild(el('td', { text: w.hostname || '-' }));
      tr.appendChild(el('td', { text: w.vantage_id || '-' }));
      tr.appendChild(el('td', { text: shardText }));
      tr.appendChild(el('td', { text: String(w.active_tasks || 0) }));
      tr.appendChild(el('td', { text: ppsText }));
      tr.appendChild(el('td', null, [el('code', { text: fmtTime(w.last_seen) })]));
      tb.appendChild(tr);
    }
  }

  async function loadExcludes() {
    const r = await apiFetchJSON('/api/v1/excludes');
    if (!r.ok) return;
    const tb = document.getElementById('exclude-rows');
    tb.textContent = '';
    const list = r.data.excludes || [];
    if (!list.length) {
      addEmptyRow(tb, 4, 'No runtime opt-out exclusions configured.');
      return;
    }
    for (const ex of list) {
      const tr = el('tr');
      tr.appendChild(el('td', null, [el('code', { text: ex.cidr || '-' })]));
      tr.appendChild(el('td', { text: ex.reason || '-' }));
      tr.appendChild(el('td', null, [el('code', { text: fmtTime(ex.added_at) })]));
      tr.appendChild(el('td', null, [
        el('button', {
          type: 'button', cls: 'btn danger sm', text: 'Remove',
          onClick: () => deleteExclude(ex.cidr)
        })
      ]));
      tb.appendChild(tr);
    }
  }

  async function addExclude() {
    const cidr = document.getElementById('ex-cidr').value.trim();
    const reason = document.getElementById('ex-reason').value.trim();
    if (!cidr) {
      toast('CIDR or IP is required', 'err');
      return;
    }
    const r = await apiFetchJSON('/api/v1/excludes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cidr, reason })
    });
    const msg = !r.ok ? ('Error: ' + (r.data.error || r.status)) : ('Added opt-out ' + cidr);
    document.getElementById('ex-msg').textContent = msg;
    toast(msg, r.ok ? 'ok' : 'err');
    if (r.ok) {
      document.getElementById('ex-cidr').value = '';
      document.getElementById('ex-reason').value = '';
      loadExcludes();
    }
  }

  async function deleteExclude(cidr) {
    const r = await apiFetchJSON('/api/v1/excludes?cidr=' + encodeURIComponent(cidr), { method: 'DELETE' });
    toast(r.ok ? ('Removed opt-out ' + cidr) : ('Remove failed: ' + (r.data.error || r.status)), r.ok ? 'ok' : 'err');
    loadExcludes();
  }

  // ---- P0 Fixed: Audit Log (Backend Already Returns Newest First — Do Not Reverse) ----
  async function loadAudit() {
    const r = await apiFetchJSON('/api/v1/audit?limit=100');
    if (!r.ok) return;
    const tb = document.getElementById('audit-rows');
    tb.textContent = '';
    const entries = r.data.entries || [];
    if (!entries.length) {
      addEmptyRow(tb, 8, 'No API audit entries recorded yet.');
      return;
    }
    for (const a of entries) {
      const tr = el('tr');
      tr.appendChild(el('td', null, [el('code', { text: fmtTime(a.timestamp) })]));
      tr.appendChild(el('td', { text: a.actor || '-' }));
      tr.appendChild(el('td', { text: a.role || '-' }));
      tr.appendChild(el('td', null, [makePill('p-info', a.method || '-')]));
      tr.appendChild(el('td', null, [el('code', { text: a.path || '-' })]));
      const stCls = (a.status >= 400) ? 'p-crit' : 'p-green';
      tr.appendChild(el('td', null, [makePill(stCls, String(a.status || 0))]));
      tr.appendChild(el('td', { text: (a.duration_ms || 0) + ' ms' }));
      tr.appendChild(el('td', null, [el('code', { text: a.remote_addr || '-' })]));
      tb.appendChild(tr);
    }
  }

  // ---- CPE 2.3 Studio (Lookup & Fingerprint Rule Generator) ----
  function renderCPELookupCard(box, lk) {
    const w = lk.wfn || {};
    const cveNode = el('div');
    for (const v of (lk.known_cves || []).slice(0, 15)) {
      cveNode.appendChild(el('div', { cls: 'diff-line' }, [
        makePill(riskClass(v.severity), v.cve + ' · CVSS ' + v.cvss, { onClick: () => applyFilter('cve', v.cve, false, false) }),
        v.kev ? makePill('p-high', 'CISA KEV', { onClick: () => applyFilter('kev', 'true', false, false) }) : null,
        el('span', { cls: 'muted', text: ' ' + (v.summary || '') })
      ]));
    }
    const rulesNode = el('div');
    for (const r of (lk.existing_rules || []).slice(0, 10)) {
      rulesNode.appendChild(makePill('p-blue', r.id + ' (' + r.protocol + ')'));
    }
    const card = makeKVCard('CPE 2.3 Parsed Intelligence', [
      ['Canonical CPE 2.3', lk.cpe],
      ['Display Name', lk.display_name],
      ['WFN Part / Vendor / Product', (w.part || '*') + ' / ' + (w.vendor || '*') + ' / ' + (w.product || '*') + (w.version && w.version !== '*' ? (' @ ' + w.version) : '')],
      ['Official NVD Titles', (lk.official_titles && lk.official_titles.length) ? lk.official_titles.join(' · ') : ''],
      ['Matched Live Corpus Assets', String(lk.matched_assets || 0)],
      ['Existing Loaded Rules', (lk.existing_rules && lk.existing_rules.length) ? rulesNode : 'None yet (ready to generate)'],
      ['Known CVEs / CISA KEV', (lk.known_cves && lk.known_cves.length) ? cveNode : 'None in loaded feed']
    ], true);
    if (card) box.appendChild(card);
  }

  async function runCPELookup() {
    const raw = document.getElementById('cpe-input').value.trim();
    if (!raw) { toast('CPE 2.3 URI is required', 'err'); return; }
    const online = document.getElementById('cpe-online-nvd').checked ? '&online=true' : '';
    document.getElementById('cpe-msg').textContent = 'Querying...';
    const r = await apiFetchJSON('/api/v1/cpe/lookup?cpe=' + encodeURIComponent(raw) + online);
    document.getElementById('cpe-msg').textContent = r.ok ? 'OK' : ('Error: ' + (r.data.error || r.status));
    const box = document.getElementById('cpe-result');
    box.textContent = '';
    if (!r.ok) {
      box.appendChild(el('div', { cls: 'diff-card', text: r.data.error || ('HTTP ' + r.status) }));
      return;
    }
    renderCPELookupCard(box, r.data);
  }

  async function runCPEGenerate() {
    const raw = document.getElementById('cpe-input').value.trim();
    if (!raw) { toast('CPE 2.3 URI is required', 'err'); return; }
    const srvOrBanner = document.getElementById('cpe-sample-srv').value.trim();
    const title = document.getElementById('cpe-sample-title').value.trim();
    const payload = {
      cpe: raw,
      sample_title: title,
      online_nvd: document.getElementById('cpe-online-nvd').checked
    };
    if (srvOrBanner) {
      if (srvOrBanner.includes('SSH-') || srvOrBanner.includes('redis_version') || srvOrBanner.includes('RFB ')) {
        payload.sample_banner = srvOrBanner;
      } else {
        payload.sample_server = srvOrBanner;
      }
    }
    document.getElementById('cpe-msg').textContent = 'Synthesizing & validating...';
    const r = await apiFetchJSON('/api/v1/cpe/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    document.getElementById('cpe-msg').textContent = r.ok ? ('Mode: ' + r.data.evidence_mode + (r.data.validated ? ' · DSL Validated' : '')) : ('Error: ' + (r.data.error || r.status));
    const box = document.getElementById('cpe-result');
    box.textContent = '';
    if (!r.ok) {
      box.appendChild(el('div', { cls: 'diff-card', text: r.data.error || ('HTTP ' + r.status) }));
      return;
    }
    const d = r.data;
    if (d.lookup) renderCPELookupCard(box, d.lookup);

    const statusNode = el('div', null, [
      makePill(d.validated ? 'p-green' : 'p-crit', d.validated ? 'DSL Compiled OK' : 'Validation Failed'),
      makePill(d.draft ? 'p-med' : 'p-blue', 'Mode: ' + (d.evidence_mode || '-')),
      d.sample_hit ? makePill('p-green', 'Sample Matched') : null
    ]);
    const notesNode = el('div');
    for (const n of (d.review_notes || [])) notesNode.appendChild(el('div', { cls: 'muted', text: '• ' + n }));

    const genCard = makeKVCard('Generated CFS Fingerprint Rule (YAML)', [
      ['Validation', statusNode],
      ['Review Notes', (d.review_notes && d.review_notes.length) ? notesNode : 'Ready for templates/fingerprints/']
    ], true);
    if (genCard) {
      const copyBtn = el('button', {
        type: 'button', cls: 'btn sec sm', text: 'Copy YAML',
        style: 'margin:8px 0',
        onClick: async () => {
          try {
            await navigator.clipboard.writeText(d.yaml || '');
            toast('Copied CFS YAML rule to clipboard', 'ok');
          } catch (_) {
            toast('Clipboard unavailable', 'err');
          }
        }
      });
      genCard.appendChild(copyBtn);
      genCard.appendChild(el('pre', { text: d.yaml || '' }));
      box.appendChild(genCard);
    }
  }

  // ---- Wire All Event Listeners (Zero Inline JS, Strict CSP Compatible) ----
  function init() {
    document.querySelectorAll('.nav-btn').forEach(btn => {
      btn.addEventListener('click', () => showTab(btn.getAttribute('data-tab'), btn));
    });

    document.getElementById('lang-toggle').addEventListener('click', () => {
      curLang = curLang === 'zh' ? 'en' : 'zh';
      localStorage.setItem('scanner_ui_lang', curLang);
      applyLang();
    });

    const keyEl = document.getElementById('api-key');
    keyEl.value = sessionStorage.getItem('scanner_api_key') || '';
    keyEl.addEventListener('change', () => {
      sessionStorage.setItem('scanner_api_key', keyEl.value.trim());
      loadStats(document.getElementById('q').value);
      runSearch(false);
    });

    document.getElementById('q').addEventListener('keydown', e => {
      if (e.key === 'Enter') runSearch(false);
    });
    document.getElementById('btn-search').addEventListener('click', () => runSearch(false));
    document.getElementById('btn-clear-q').addEventListener('click', () => setQ('', false));
    document.getElementById('btn-syntax').addEventListener('click', () => {
      document.getElementById('syntax-help').classList.toggle('hidden');
    });
    document.getElementById('btn-exp-csv').addEventListener('click', () => doExport('csv'));
    document.getElementById('btn-exp-json').addEventListener('click', () => doExport('json'));
    document.getElementById('btn-report').addEventListener('click', () => openComplianceReport());
    document.getElementById('btn-next').addEventListener('click', () => runSearch(true));

    document.querySelectorAll('#quick-chips .chip, .syn-ex').forEach(chip => {
      chip.addEventListener('click', () => setQ(chip.getAttribute('data-q') || '', false));
    });

    document.getElementById('btn-launch-task').addEventListener('click', launchTask);
    document.getElementById('btn-add-sched').addEventListener('click', createSchedule);
    document.getElementById('btn-refresh-tasks').addEventListener('click', () => { loadTasks(); loadSchedules(); });

    document.getElementById('btn-add-wh').addEventListener('click', addWebhook);
    document.getElementById('btn-refresh-alerts').addEventListener('click', () => { loadAlerts(); loadWebhooks(); });
    document.getElementById('alert-sev-filter').addEventListener('change', renderAlertsTable);

    document.getElementById('btn-refresh-ops').addEventListener('click', () => { loadCluster(); loadExcludes(); loadAudit(); });
    document.getElementById('btn-add-exclude').addEventListener('click', addExclude);
    document.getElementById('btn-cpe-lookup').addEventListener('click', runCPELookup);
    document.getElementById('btn-cpe-gen').addEventListener('click', runCPEGenerate);

    const dlg = document.getElementById('dlg');
    document.getElementById('btn-dlg-close').addEventListener('click', () => dlg.close());
    dlg.addEventListener('click', ev => {
      if (ev.target === dlg) dlg.close();
    });
    document.querySelectorAll('#dlg-tabs button').forEach(btn => {
      btn.addEventListener('click', () => switchDlgTab(btn.getAttribute('data-view'), btn));
    });

    applyLang();
    loadStats('');
    runSearch(false);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
