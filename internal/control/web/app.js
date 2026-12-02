'use strict';
/* Cyberspace Scanner — Next-Gen Cyberspace Mapping Console (vanilla JS, strict-CSP safe, textContent-only DOM). */
// Generated offline from GeoLite2-City IPv4 /22 sampling (internet footprint density, 1.5deg grid).
// Contains no IP data: only 2-bit per-cell density levels and IP-weighted country centroids.
const CS_WORLD = { w: 240, h: 120, cells: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAARAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAgBQAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAEAAABQAAAAAAAAAAAACQm5UWAAAAAAAAAAAkAAAAAAAAAAAAAAAAAAAAAAAAAAAAEBAAAAAAAAAAAAAAAAAABQAAAAAAAAAAAACpGBF0IABAABAAAAAAAAAAAAAAAAAAAAAAAAAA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AAAAAAAAAAAAAAAAAAAAAACANQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQA4AAAAAAAAAAAAAAAAAAAAAAABAYQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAARAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABACAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAJgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', centroids: {AD:[1.5,42.5],AE:[55.1,24.8],AF:[66.6,33.4],AG:[-61.8,17.1],AI:[-63.1,18.2],AL:[19.9,41.1],AM:[44.8,40.2],AO:[17.7,-11.9],AQ:[139.2,-87.0],AR:[-61.0,-34.0],AS:[-170.5,-14.3],AT:[15.5,48.0],AU:[145.7,-34.1],AW:[-70.0,12.5],AX:[19.9,60.1],AZ:[47.9,40.5],BA:[18.0,44.3],BB:[-59.6,13.1],BD:[90.4,23.7],BE:[4.4,50.9],BF:[-1.7,12.5],BG:[24.5,42.7],BH:[50.6,26.2],BI:[29.9,-3.5],BJ:[2.2,9.2],BL:[-62.8,17.9],BM:[-64.8,32.3],BN:[114.7,4.6],BO:[-64.9,-17.2],BQ:[-67.3,13.2],BR:[-46.3,-20.4],BS:[-77.4,25.2],BT:[90.1,27.5],BV:[3.4,-54.4],BW:[25.7,-24.0],BY:[27.8,53.4],BZ:[-88.7,17.3],CA:[-87.2,48.3],CD:[22.4,-2.8],CF:[19.3,5.6],CG:[15.4,-1.5],CH:[8.0,47.1],CI:[-5.2,7.4],CK:[-159.8,-21.2],CL:[-71.0,-33.6],CM:[12.0,5.2],CN:[115.8,31.5],CO:[-74.5,5.5],CR:[-84.0,9.9],CU:[-80.9,22.5],CV:[-23.7,15.1],CW:[-69.0,12.2],CX:[105.7,-10.4],CY:[33.2,35.0],CZ:[15.2,49.9],DE:[9.6,51.1],DJ:[43.0,11.6],DK:[11.5,55.8],DM:[-61.4,15.4],DO:[-70.0,18.7],DZ:[3.5,35.8],EC:[-79.0,-1.4],EE:[25.4,59.1],EG:[31.2,30.1],EH:[-13.4,27.1],ER:[39.0,15.3],ES:[-3.1,40.1],ET:[39.5,9.0],FI:[24.9,60.5],FJ:[178.0,-18.0],FM:[158.8,6.6],FO:[-6.8,62.1],FR:[2.6,47.8],GA:[10.9,-0.5],GB:[-0.7,52.0],GD:[-61.7,12.1],GE:[44.3,41.8],GF:[-52.6,4.8],GG:[-2.6,49.4],GH:[-1.1,7.9],GI:[-5.3,36.1],GL:[-49.9,67.8],GM:[-15.6,13.5],GN:[-11.0,10.7],GP:[-61.5,16.2],GQ:[9.9,2.0],GR:[23.5,38.4],GS:[-33.0,-56.0],GT:[-90.5,14.8],GU:[144.8,13.5],GW:[-15.3,12.0],GY:[-58.9,5.3],HK:[114.2,22.3],HM:[73.5,-53.1],HN:[-87.3,14.8],HR:[16.0,45.4],HT:[-72.3,19.1],HU:[19.2,47.4],ID:[108.8,-5.8],IE:[-6.5,53.3],IL:[34.9,32.0],IM:[-4.6,54.2],IN:[77.6,20.4],IO:[72.0,-6.0],IQ:[44.4,33.3],IR:[51.4,35.5],IS:[-20.2,64.6],IT:[11.7,43.4],JE:[-2.1,49.2],JM:[-77.0,18.1],JO:[35.9,31.8],JP:[138.7,35.6],KE:[37.3,-0.3],KG:[74.7,42.3],KH:[105.0,12.6],KI:[177.8,1.5],KM:[43.8,-12.0],KN:[-62.7,17.3],KP:[127.0,40.0],KR:[127.2,37.1],KW:[47.9,29.3],KY:[-81.3,19.3],KZ:[69.9,48.2],LA:[104.8,18.0],LB:[35.8,33.8],LC:[-61.0,14.0],LI:[9.5,47.2],LK:[80.2,7.2],LR:[-9.9,6.5],LS:[27.8,-29.4],LT:[24.3,55.1],LU:[6.2,49.7],LV:[24.4,56.9],LY:[16.5,29.1],MA:[-8.9,30.5],MC:[7.4,43.7],MD:[28.8,47.0],ME:[19.1,42.4],MF:[-63.1,18.1],MG:[47.1,-19.9],MH:[170.4,7.5],MK:[21.7,41.7],ML:[-5.3,14.9],MM:[96.1,20.4],MN:[106.0,48.0],MO:[113.6,22.2],MP:[145.6,15.0],MQ:[-61.0,14.6],MR:[-11.7,19.9],MS:[-62.2,16.7],MT:[14.5,35.9],MU:[57.6,-20.3],MV:[73.4,4.0],MW:[34.0,-13.5],MX:[-100.6,21.8],MY:[102.5,3.3],MZ:[34.0,-22.0],NA:[16.8,-22.3],NC:[166.0,-21.9],NE:[6.2,16.0],NF:[167.9,-29.0],NG:[7.1,9.1],NI:[-85.6,12.6],NL:[5.0,52.3],NO:[10.4,60.4],NP:[84.4,27.9],NR:[166.9,-0.5],NU:[-169.9,-19.1],NZ:[174.3,-40.4],OM:[57.9,22.8],PA:[-79.7,9.0],PE:[-76.7,-11.9],PF:[-148.5,-17.2],PG:[146.9,-7.2],PH:[121.5,13.9],PK:[70.9,30.2],PL:[19.7,51.9],PM:[-56.2,46.8],PR:[-66.3,18.3],PS:[35.0,31.8],PT:[-9.1,39.5],PW:[134.6,7.5],PY:[-57.5,-24.7],QA:[51.5,25.3],RE:[55.5,-21.1],RO:[25.3,45.6],RS:[20.5,44.7],RU:[52.3,57.4],RW:[30.0,-2.0],SA:[44.4,24.3],SB:[159.3,-8.6],SC:[55.6,-4.6],SD:[30.1,16.0],SE:[16.9,59.1],SG:[103.8,1.3],SH:[-8.7,-13.3],SI:[14.9,46.1],SK:[18.8,48.6],SL:[-11.6,8.5],SM:[12.5,43.9],SN:[-16.8,14.7],SO:[47.7,6.1],SR:[-55.3,5.5],SS:[31.6,4.8],ST:[6.7,0.3],SV:[-89.1,13.8],SX:[-63.1,18.0],SY:[38.0,35.0],SZ:[31.3,-26.4],TC:[-72.3,21.8],TD:[18.4,14.4],TF:[67.0,-43.0],TG:[1.1,8.3],TH:[100.6,13.8],TJ:[69.8,38.9],TK:[-172.1,-8.8],TL:[125.6,-8.6],TM:[59.2,38.2],TN:[9.7,35.1],TO:[-175.0,-20.3],TR:[30.6,40.2],TT:[-61.3,10.7],TV:[178.9,-8.2],TW:[121.0,24.2],TZ:[38.4,-6.6],UA:[30.9,49.7],UG:[32.5,0.9],US:[-91.9,38.8],UY:[-56.1,-34.3],UZ:[67.2,41.3],VA:[12.5,41.9],VC:[-61.2,13.1],VE:[-66.5,8.6],VG:[-64.6,18.4],VI:[-64.9,18.1],VN:[106.6,15.8],VU:[167.9,-17.1],WF:[-176.8,-13.6],WS:[-172.0,-13.8],XK:[21.2,42.7],YE:[44.8,15.3],YT:[45.2,-12.8],ZA:[24.9,-28.9],ZM:[28.4,-14.7],ZW:[30.4,-18.4]} };

(() => {
  // =====================================================================
  // 1. I18N
  // =====================================================================
  const I18N = {
    zh: {
      nav_explore: '资产检索', nav_dash: '态势大屏', nav_tasks: '扫描任务', nav_alerts: '告警事件', nav_ops: '集群运维', nav_cpe: '指纹工坊', nav_theme: '主题', nav_settings: '设置',
      key_none: '未设置密钥', key_set: '已配置密钥',
      hero_eyebrow: '新一代网络空间资产测绘引擎', hero_t1: '看见每一个', hero_t2: '暴露在互联网的资产',
      hero_sub: '无状态端口发现 · LZR 协议预识别 · 140+ 深度协议探针 · CFS 指纹 · CVE/KEV 关联 · 实体归属图谱',
      q_ph: '输入 CFS 查询，如 protocol="redis" && country="CN"，输入字段名可自动补全', btn_search: '搜索', btn_syntax: '语法', btn_report: '合规报告', btn_next: '加载更多',
      btn_refresh: '刷新', btn_clear: '清除', btn_save: '保存并刷新', mode_cards: '卡片', mode_table: '表格',
      hk_assets: '资产总数', hk_protos: '协议种类', hk_prods: '组件指纹', hk_risk: '严重 / 高危', hk_cves: '关联 CVE',
      browse_all: '浏览全部资产', results_n: '条结果', results_loaded: '已加载', q_all: '全部资产',
      facet_risk: '风险等级', facet_port: '端口', facet_proto: '协议', facet_prod: '组件 / 产品', facet_country: '国家 / 地区', facet_org: '组织 / ASN', facet_cloud: '云厂商', facet_os: '被动 OS', facet_cve: 'CVE 漏洞', facet_tls: 'TLS 合规',
      facet_tip: '点击筛选 · Shift+点击追加 · − 排除',
      empty_t: '没有匹配的资产', empty_s: '尝试放宽查询条件，或从左侧分面重新筛选', err_q: '查询错误',
      act_host: '主机全景', act_entity: '实体', act_history: '历史', act_similar: '相似', act_json: 'JSON',
      sec_title: '标题', sec_prod: '组件', sec_tls: 'TLS', sec_cve: '漏洞', sec_ssh: 'SSH', sec_tags: '标签',
      dash_title: '全局资产态势', dash_sub: '实时聚合当前语料库的暴露面、风险与指纹分布',
      p_globe: '全球暴露面分布', p_globe_tip: '拖拽旋转 · 点击热点或图例筛选', p_risk: '风险等级', p_transport: '传输层 / 云厂商', p_proto: '协议分布', p_prod: '组件指纹', p_cve: '高发 CVE', p_country: '国家 / 地区', p_tls: 'TLS / X.509 合规', p_os: '被动 TCP 操作系统', p_events: '最新资产事件', see_all: '查看全部 →',
      k_assets: '资产总数', k_events: '资产事件', k_protos: '协议种类', k_prods: '组件指纹', k_cves: '关联 CVE', k_risk: '严重 / 高危', k_tls: 'TLS 问题', k_countries: '覆盖国家',
      no_data: '暂无数据',
      tasks_title: '扫描任务编排', tasks_sub: '即时下发探测任务或配置周期性 ASM 监测', polling: '运行中 · 自动刷新',
      task_form_title: '发起即时扫描', sched_form_title: '周期监测调度', lbl_targets: '扫描目标 (IP / CIDR / 范围)', lbl_domains: '域名 (DNS 解析后 SNI 扫描)', lbl_ports: 'TCP 端口', lbl_udp: 'UDP 端口 (可选)', lbl_exclude: '排除网段', lbl_profile: '扫描模式', lbl_rate: '速率 (PPS)', lbl_sched_name: '调度名称', lbl_interval: '周期 (秒, ≥60)',
      btn_start_scan: '立即扫描', btn_add_sched: '新增调度', tasks_list: '最近任务', sched_list: '周期调度', no_tasks: '暂无扫描任务', no_sched: '暂无周期调度',
      th_name: '名称', th_targets: '目标', th_ports: '端口', th_profile: '模式', th_interval: '周期', th_runs: '次数', th_next: '最近 / 下次', th_reason: '原因', th_added: '添加时间', th_time: '时间',
      tk_assets: '资产', tk_events: '事件', tk_dur: '耗时', btn_cancel: '取消', btn_delete: '删除', btn_remove: '移除', btn_view: '查看资产',
      alerts_title: '资产漂移与风险事件', alerts_sub: '新增暴露 · 服务变更 · 资产下线 · 证书合规 · 高危暴露', ev_filter_ph: '过滤 IP / 类型 / 详情', ev_stream: '事件时间线', wh_title: 'Webhook 通知通道', lbl_wh_type: '通道类型', lbl_wh_events: '订阅事件', btn_add_wh: '添加通道', no_events: '暂无资产事件', no_wh: '尚未配置通知通道',
      ops_title: '分布式集群与合规运维', exclude_title: '动态退订黑名单', exclude_tip: '原子热更新 · 无需重启', lbl_cidr: 'IP / CIDR', lbl_reason: '原因 / 工单', btn_add_exclude: '添加', audit_title: 'API 审计日志', audit_tip: '管理员可见 · 最新在前',
      no_workers: '未收到分布式 Worker 心跳（单机一体模式）', no_excludes: '暂无退订网段', no_audit: '暂无审计记录', online: '在线', total: '总数',
      cpe_title: 'CPE 2.3 情报与指纹工坊', cpe_sub: '反查 CPE 情报、关联 CVE / KEV，并基于样本生成经 DSL 校验的 CFS 指纹规则', lbl_cpe_uri: 'CPE 2.3 URI', lbl_cpe_srv: '样本 Server / Banner', lbl_cpe_title: '样本 HTML Title', btn_cpe_lookup: '反查情报', btn_cpe_gen: '生成并校验规则', lbl_cpe_online: '联机查询 NIST NVD',
      dv_overview: '服务详情', dv_host: '主机全景', dv_entity: '实体图谱', dv_history: '历史变更', dv_similar: '相似资产', dv_raw: '原始数据',
      set_title: '访问凭据', set_tip: '启用 RBAC 时需提供 X-API-Key。密钥仅保存在当前浏览器会话 (sessionStorage)。',
      loading: '加载中…', copied: '已复制到剪贴板', copy_fail: '当前浏览器上下文无法访问剪贴板', exported: '已导出',
      risk_score: '风险分', open_ports: '开放端口', services: '服务', vulns: '漏洞',
      c_endpoint: '端点与态势', c_geo: '地理 / 网络 / 被动 TCP', c_fp: '指纹 · CPE · 漏洞', c_tls: 'TLS 握手与 X.509 证书', c_http: 'HTTP / Web 情报', c_ssh: 'SSH / HASSH', c_smb: 'SMB / AD 身份', c_ics: '工控 / OT 设备', c_meta: 'Banner 与协议元数据', c_vantage: '多视角观测一致性',
      graph_signals: '归属信号 (IDF 加权)', graph_members: '集群成员资产', graph_none: '未提取到共享归属属性（单例资产）', pivot: '下钻 →',
      hist_none: '尚未检测到字段级变更', hist_snaps: '快照', hist_diffs: '变更', sim_none: '在当前汉明距离阈值内没有相似资产', sim_run: '执行 LSH 查询', sim_dim: '维度', sim_dist: '最大汉明距离',
      task_done: '扫描任务完成，资产列表已刷新', theme_dark: '已切换到深色主题', theme_light: '已切换到浅色主题'
    },
    en: {
      nav_explore: 'Explore', nav_dash: 'Overview', nav_tasks: 'Scans', nav_alerts: 'Alerts', nav_ops: 'Cluster', nav_cpe: 'CPE Studio', nav_theme: 'Theme', nav_settings: 'Settings',
      key_none: 'No API key', key_set: 'API key set',
      hero_eyebrow: 'NEXT-GEN CYBERSPACE ASSET INTELLIGENCE', hero_t1: 'See every asset', hero_t2: 'exposed to the Internet',
      hero_sub: 'Stateless discovery · LZR pre-classification · 140+ deep protocol probes · CFS fingerprints · CVE/KEV correlation · entity attribution graph',
      q_ph: 'CFS query, e.g. protocol="redis" && country="CN" — type a field name for autocomplete', btn_search: 'Search', btn_syntax: 'Syntax', btn_report: 'Report', btn_next: 'Load more',
      btn_refresh: 'Refresh', btn_clear: 'Clear', btn_save: 'Save & reload', mode_cards: 'Cards', mode_table: 'Table',
      hk_assets: 'Assets', hk_protos: 'Protocols', hk_prods: 'Products', hk_risk: 'Critical / High', hk_cves: 'CVEs',
      browse_all: 'Browse all assets', results_n: 'results', results_loaded: 'loaded', q_all: 'All assets',
      facet_risk: 'Risk', facet_port: 'Ports', facet_proto: 'Protocols', facet_prod: 'Products', facet_country: 'Countries', facet_org: 'Organizations / ASN', facet_cloud: 'Cloud', facet_os: 'Passive OS', facet_cve: 'CVEs', facet_tls: 'TLS lint',
      facet_tip: 'Click to filter · Shift+click to append · − to exclude',
      empty_t: 'No matching assets', empty_s: 'Relax your query or pick another facet on the left', err_q: 'Query error',
      act_host: 'Host', act_entity: 'Entity', act_history: 'History', act_similar: 'Similar', act_json: 'JSON',
      sec_title: 'Title', sec_prod: 'Product', sec_tls: 'TLS', sec_cve: 'Vulns', sec_ssh: 'SSH', sec_tags: 'Tags',
      dash_title: 'Global Attack Surface', dash_sub: 'Live aggregation of exposure, risk and fingerprint distribution',
      p_globe: 'Global exposure', p_globe_tip: 'Drag to rotate · click hotspot or legend to filter', p_risk: 'Risk levels', p_transport: 'Transport / Cloud', p_proto: 'Protocols', p_prod: 'Products', p_cve: 'Top CVEs', p_country: 'Countries', p_tls: 'TLS / X.509 lint', p_os: 'Passive TCP OS', p_events: 'Latest asset events', see_all: 'See all →',
      k_assets: 'Assets', k_events: 'Events', k_protos: 'Protocols', k_prods: 'Products', k_cves: 'CVEs', k_risk: 'Critical / High', k_tls: 'TLS findings', k_countries: 'Countries',
      no_data: 'No data',
      tasks_title: 'Scan Orchestration', tasks_sub: 'Launch on-demand scans or recurring ASM monitoring', polling: 'Running · auto refresh',
      task_form_title: 'Launch scan', sched_form_title: 'Recurring schedule', lbl_targets: 'Targets (IP / CIDR / range)', lbl_domains: 'Domains (DNS → SNI scan)', lbl_ports: 'TCP ports', lbl_udp: 'UDP ports (optional)', lbl_exclude: 'Exclude CIDRs', lbl_profile: 'Profile', lbl_rate: 'Rate (PPS)', lbl_sched_name: 'Name', lbl_interval: 'Interval (s, ≥60)',
      btn_start_scan: 'Start scan', btn_add_sched: 'Add schedule', tasks_list: 'Recent scans', sched_list: 'Schedules', no_tasks: 'No scans yet', no_sched: 'No schedules',
      th_name: 'Name', th_targets: 'Targets', th_ports: 'Ports', th_profile: 'Profile', th_interval: 'Interval', th_runs: 'Runs', th_next: 'Last / Next', th_reason: 'Reason', th_added: 'Added', th_time: 'Time',
      tk_assets: 'Assets', tk_events: 'Events', tk_dur: 'Duration', btn_cancel: 'Cancel', btn_delete: 'Delete', btn_remove: 'Remove', btn_view: 'View assets',
      alerts_title: 'Asset Drift & Risk Events', alerts_sub: 'New exposure · service change · disappeared · certificate · high risk', ev_filter_ph: 'Filter IP / type / detail', ev_stream: 'Timeline', wh_title: 'Webhook channels', lbl_wh_type: 'Channel', lbl_wh_events: 'Events', btn_add_wh: 'Add channel', no_events: 'No events', no_wh: 'No channels configured',
      ops_title: 'Cluster & Compliance Ops', exclude_title: 'Runtime opt-out excludes', exclude_tip: 'Atomic hot reload · no restart', lbl_cidr: 'IP / CIDR', lbl_reason: 'Reason / ticket', btn_add_exclude: 'Add', audit_title: 'API audit log', audit_tip: 'Admin only · newest first',
      no_workers: 'No distributed worker heartbeats (all-in-one mode)', no_excludes: 'No opt-out excludes', no_audit: 'No audit entries', online: 'online', total: 'total',
      cpe_title: 'CPE 2.3 Intelligence & Fingerprint Studio', cpe_sub: 'Look up CPE intelligence, correlate CVE / KEV and synthesize DSL-validated CFS rules', lbl_cpe_uri: 'CPE 2.3 URI', lbl_cpe_srv: 'Sample Server / Banner', lbl_cpe_title: 'Sample HTML title', btn_cpe_lookup: 'Lookup', btn_cpe_gen: 'Generate rule', lbl_cpe_online: 'Query NIST NVD online',
      dv_overview: 'Service', dv_host: 'Host', dv_entity: 'Entity graph', dv_history: 'History', dv_similar: 'Similar', dv_raw: 'Raw',
      set_title: 'Credentials', set_tip: 'Provide X-API-Key when RBAC is enabled. Stored only in this browser session (sessionStorage).',
      loading: 'Loading…', copied: 'Copied to clipboard', copy_fail: 'Clipboard unavailable in this context', exported: 'Exported',
      risk_score: 'Risk', open_ports: 'Open ports', services: 'Services', vulns: 'Vulns',
      c_endpoint: 'Endpoint & posture', c_geo: 'Geo / network / passive TCP', c_fp: 'Fingerprints · CPE · CVE', c_tls: 'TLS handshake & X.509', c_http: 'HTTP / Web', c_ssh: 'SSH / HASSH', c_smb: 'SMB / AD identity', c_ics: 'ICS / OT device', c_meta: 'Banner & metadata', c_vantage: 'Multi-vantage consistency',
      graph_signals: 'Attribution signals (IDF weighted)', graph_members: 'Cluster members', graph_none: 'No shared attribution attributes (singleton)', pivot: 'Pivot →',
      hist_none: 'No field-level drift detected yet', hist_snaps: 'snapshots', hist_diffs: 'diffs', sim_none: 'No similar assets within the Hamming threshold', sim_run: 'Run LSH query', sim_dim: 'Dimension', sim_dist: 'Max distance',
      task_done: 'Scan finished — results refreshed', theme_dark: 'Dark theme', theme_light: 'Light theme'
    }
  };
  let lang = localStorage.getItem('cs_lang') || ((navigator.language || '').toLowerCase().startsWith('zh') ? 'zh' : 'en');
  if (!I18N[lang]) lang = 'zh';
  const t = k => (I18N[lang] && I18N[lang][k]) || I18N.en[k] || k;

  function applyLang() {
    document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
    document.querySelectorAll('[data-i18n]').forEach(n => { n.textContent = t(n.getAttribute('data-i18n')); });
    document.querySelectorAll('[data-i18n-ph]').forEach(n => { n.placeholder = t(n.getAttribute('data-i18n-ph')); });
    $('btn-lang').textContent = lang === 'zh' ? 'EN' : '中文';
    regionNames = null;
    updateKeyState();
    updateCrumb();
  }

  // =====================================================================
  // 2. DOM helpers (textContent-only, no HTML string injection)
  // =====================================================================
  const $ = id => document.getElementById(id);
  const SVGNS = 'http://www.w3.org/2000/svg';

  function el(tag, props, children) {
    const n = document.createElement(tag);
    if (props) {
      for (const k in props) {
        const v = props[k];
        if (v === undefined || v === null || v === false) continue;
        if (k === 'cls') n.className = v;
        else if (k === 'text') n.textContent = String(v);
        else if (k === 'style') n.style.cssText = v;
        else if (k === 'on') { for (const ev in v) n.addEventListener(ev, v[ev]); }
        else if (k === 'onClick') n.addEventListener('click', v);
        else if (k === 'dataset') { for (const d in v) n.dataset[d] = v[d]; }
        else if (k in n && k !== 'list') n[k] = v;
        else n.setAttribute(k, v);
      }
    }
    if (children) append(n, children);
    return n;
  }
  function append(n, children) {
    for (const c of [].concat(children)) {
      if (c === null || c === undefined || c === false) continue;
      n.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
    }
    return n;
  }
  function svg(tag, attrs, children) {
    const n = document.createElementNS(SVGNS, tag);
    if (attrs) for (const k in attrs) { if (attrs[k] !== undefined && attrs[k] !== null) n.setAttribute(k, attrs[k]); }
    if (children) for (const c of [].concat(children)) { if (c) n.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); }
    return n;
  }
  function icon(paths, extra) {
    const s = svg('svg', { viewBox: '0 0 24 24', 'aria-hidden': 'true' });
    for (const d of [].concat(paths)) s.appendChild(svg('path', { d }));
    if (extra) for (const c of extra) s.appendChild(c);
    return s;
  }
  const ICON = {
    pin: () => icon(['M12 21s-6.5-6-6.5-11a6.5 6.5 0 0 1 13 0c0 5-6.5 11-6.5 11z'], [svg('circle', { cx: 12, cy: 10, r: 2.3 })]),
    net: () => icon(['M4 7h16M4 17h16M8 3v18M16 3v18']),
    cloud: () => icon(['M7 18a4.5 4.5 0 0 1-.5-9 6 6 0 0 1 11.5 1.5A3.75 3.75 0 0 1 17.5 18z']),
    cpu: () => icon(['M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3'], [svg('rect', { x: 6, y: 6, width: 12, height: 12, rx: 2 })]),
    shield: () => icon(['M12 3 5 6v6c0 4.4 3 7.6 7 9 4-1.4 7-4.6 7-9V6z']),
    lock: () => icon(['M8 11V8a4 4 0 0 1 8 0v3'], [svg('rect', { x: 5, y: 11, width: 14, height: 10, rx: 2 })]),
    globe: () => icon(['M3.5 12h17M12 3.5c2.6 2.4 3.8 5.2 3.8 8.5s-1.2 6.1-3.8 8.5M12 3.5C9.4 5.9 8.2 8.7 8.2 12s1.2 6.1 3.8 8.5'], [svg('circle', { cx: 12, cy: 12, r: 8.5 })]),
    term: () => icon(['m5 8 4 4-4 4M12 16h7'], [svg('rect', { x: 2.5, y: 4, width: 19, height: 16, rx: 2 })]),
    key: () => icon(['m11 12 8-8m-3 3 2 2m-4 0 2 2'], [svg('circle', { cx: 8, cy: 15, r: 4 })]),
    bug: () => icon(['M8 8a4 4 0 0 1 8 0v5a4 4 0 0 1-8 0zM4 12h4M16 12h4M5 7l3 2M19 7l-3 2M5 18l3-2M19 18l-3-2']),
    layers: () => icon(['m12 3 9 5-9 5-9-5z', 'm3 13 9 5 9-5']),
    clock: () => icon(['M12 7v5l3 2'], [svg('circle', { cx: 12, cy: 12, r: 8.5 })]),
    bolt: () => icon(['M13 3 5 13h6l-1 8 8-10h-6z']),
    radar: () => icon(['M12 12l6-6'], [svg('circle', { cx: 12, cy: 12, r: 8.5 }), svg('circle', { cx: 12, cy: 12, r: 4.5 })]),
    search: () => icon(['m20 20-4.2-4.2'], [svg('circle', { cx: 11, cy: 11, r: 6.5 })])
  };

  function toast(msg, kind) {
    const n = el('div', { cls: 'toast ' + (kind || ''), text: msg });
    $('toasts').appendChild(n);
    setTimeout(() => n.remove(), 3800);
  }
  async function copyText(s) {
    try { await navigator.clipboard.writeText(s); toast(t('copied'), 'ok'); } catch (_) { toast(t('copy_fail'), 'err'); }
  }
  const RISK_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
  const RISK_COLOR = { critical: '#ff4d6d', high: '#ff8a3d', medium: '#f5c542', low: '#3ddc97', info: '#7d8aa5' };
  const riskCls = l => ({ critical: 'p-crit', high: 'p-high', medium: 'p-med', low: 'p-low' }[l] || 'p-info');
  const quoteCFS = v => '"' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  const fmtNum = n => (n === undefined || n === null) ? '—' : Number(n).toLocaleString(lang === 'zh' ? 'zh-CN' : 'en-US');
  function fmtTime(iso) {
    if (!iso || String(iso).startsWith('0001-01-01')) return '—';
    const d = new Date(iso);
    if (isNaN(d)) return String(iso).replace('T', ' ').slice(0, 19);
    const p = x => String(x).padStart(2, '0');
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
  }
  function relTime(iso) {
    if (!iso || String(iso).startsWith('0001-01-01')) return '—';
    const s = (Date.now() - new Date(iso).getTime()) / 1000;
    if (isNaN(s)) return fmtTime(iso);
    const zh = lang === 'zh';
    if (s < 60) return zh ? '刚刚' : 'just now';
    if (s < 3600) return Math.floor(s / 60) + (zh ? ' 分钟前' : 'm ago');
    if (s < 86400) return Math.floor(s / 3600) + (zh ? ' 小时前' : 'h ago');
    if (s < 86400 * 30) return Math.floor(s / 86400) + (zh ? ' 天前' : 'd ago');
    return fmtTime(iso).slice(0, 10);
  }
  function fmtDur(ms) {
    if (!ms) return '—';
    if (ms < 1000) return ms + ' ms';
    if (ms < 60000) return (ms / 1000).toFixed(1) + ' s';
    return Math.floor(ms / 60000) + 'm ' + Math.round((ms % 60000) / 1000) + 's';
  }
  let regionNames = null;
  function countryName(code) {
    if (!code) return '';
    try {
      if (!regionNames) regionNames = new Intl.DisplayNames([lang === 'zh' ? 'zh-CN' : 'en'], { type: 'region' });
      return regionNames.of(String(code).toUpperCase()) || code;
    } catch (_) { return code; }
  }
  function flag(code) {
    if (!code || code.length !== 2 || !/^[A-Za-z]{2}$/.test(code)) return '';
    const up = code.toUpperCase();
    return String.fromCodePoint(0x1F1E6 + up.charCodeAt(0) - 65, 0x1F1E6 + up.charCodeAt(1) - 65);
  }
  const topEntries = (obj, n) => Object.entries(obj || {}).filter(([k, v]) => k && v > 0).sort((a, b) => b[1] - a[1]).slice(0, n);
  function emptyBlock(title, sub) {
    return el('div', { cls: 'empty' }, [ICON.search(), el('b', { text: title }), sub ? el('div', { cls: 'sm', text: sub }) : null]);
  }
  function pill(cls, text, opts) {
    const o = opts || {};
    return el('span', { cls: 'pill ' + cls + (o.onClick ? ' click' : ''), text, title: o.title, onClick: o.onClick ? (e => { e.stopPropagation(); o.onClick(e); }) : null });
  }
  function codeLink(text, onClick, title) {
    return el('code', { cls: 'click', text, title: title || text, onClick: e => { e.stopPropagation(); onClick(e); } });
  }

  // =====================================================================
  // 3. API layer
  // =====================================================================
  const apiKey = () => sessionStorage.getItem('scanner_api_key') || '';
  function headers(extra) {
    const h = Object.assign({}, extra || {});
    if (apiKey()) h['X-API-Key'] = apiKey();
    return h;
  }
  function authBanner(msg) {
    const b = $('auth-banner');
    if (!msg) { b.classList.add('hidden'); b.textContent = ''; return; }
    b.textContent = msg; b.classList.remove('hidden');
  }
  async function api(url, opts) {
    const o = Object.assign({}, opts || {});
    o.headers = headers(o.headers);
    try {
      const res = await fetch(url, o);
      let data = null;
      try { data = await res.json(); } catch (_) { /* non-JSON */ }
      if (res.status === 401 || res.status === 403) {
        authBanner('RBAC ' + res.status + ': ' + ((data && (data.error || data.errmsg)) || (lang === 'zh' ? '请在右上角配置有效的 API Key' : 'configure a valid API key (top-right)')));
      } else if (res.ok) authBanner('');
      return { ok: res.ok, status: res.status, data: data || {} };
    } catch (err) {
      return { ok: false, status: 0, data: { error: String(err) } };
    }
  }
  const errOf = r => (r.data && (r.data.errmsg || (typeof r.data.error === 'string' ? r.data.error : ''))) || ('HTTP ' + r.status);
  async function apiBlob(url) {
    const res = await fetch(url, { headers: headers() });
    if (!res.ok) {
      let detail = 'HTTP ' + res.status;
      try { const d = await res.json(); if (d && (d.error || d.errmsg)) detail = d.error || d.errmsg; } catch (_) {}
      throw new Error(detail);
    }
    return res;
  }
  function postJSON(url, body, method) {
    return api(url, { method: method || 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  }

  // =====================================================================
  // 4. App state, router, theme, settings
  // =====================================================================
  const S = {
    view: 'explore', q: '', mode: localStorage.getItem('cs_mode') || 'cards', cursor: '', loaded: 0, total: 0, results: [], searchSeq: 0,
    stats: null, events: [], evSev: '', taskTimer: null, hadActive: false, explored: false,
    drawer: { rec: null, ip: '', port: 0, view: 'overview', trail: [], simField: 'dom', simDist: 6, simHash: '', host: null }
  };
  const VIEW_TITLES = { explore: 'nav_explore', dash: 'nav_dash', tasks: 'nav_tasks', alerts: 'nav_alerts', ops: 'nav_ops', cpe: 'nav_cpe' };
  function updateCrumb() { $('tb-crumb').textContent = t(VIEW_TITLES[S.view] || 'nav_explore'); }

  function parseHash() {
    const h = location.hash.replace(/^#\/?/, '');
    const [path, qs] = h.split('?');
    const params = new URLSearchParams(qs || '');
    const parts = (path || 'explore').split('/');
    return { view: parts[0] || 'explore', arg: decodeURIComponent(parts.slice(1).join('/') || ''), q: params.get('q') };
  }
  function setHashQuiet(h) { if (location.hash !== h) history.replaceState(null, '', h); }

  function route() {
    const r = parseHash();
    if (r.view === 'host' && r.arg) { showView('explore'); openDrawer({ ip: r.arg }, 'host'); return; }
    const v = VIEW_TITLES[r.view] ? r.view : 'explore';
    showView(v);
    if (v === 'explore' && r.q !== null && r.q !== S.q) { $('q').value = r.q; runSearch(false); }
  }
  function showView(v) {
    S.view = v;
    document.querySelectorAll('.view').forEach(s => s.classList.toggle('active', s.id === 'view-' + v));
    document.querySelectorAll('.rail-item[data-view]').forEach(a => a.classList.toggle('active', a.dataset.view === v));
    updateCrumb();
    if (v !== 'tasks') stopTaskPolling();
    if (v === 'dash') loadDashboard();
    if (v === 'tasks') { loadTasks(); loadSchedules(); }
    if (v === 'alerts') { loadAlerts(); loadWebhooks(); }
    if (v === 'ops') { loadCluster(); loadExcludes(); loadAudit(); }
    Globe.visibility();
  }

  function applyTheme(th) {
    document.documentElement.setAttribute('data-theme', th);
    localStorage.setItem('cs_theme', th);
  }
  function updateKeyState() {
    const has = !!apiKey();
    $('key-state').textContent = t(has ? 'key_set' : 'key_none');
    $('btn-key').classList.toggle('ok', has);
  }
  function toggleSettings(force) {
    const p = $('pop-settings');
    const show = force !== undefined ? force : p.classList.contains('hidden');
    p.classList.toggle('hidden', !show);
    if (show) { $('api-key').value = apiKey(); $('api-key').focus(); }
  }

  // =====================================================================
  // 5. CFS field dictionary (autocomplete + syntax panel)
  // =====================================================================
  const FIELDS = [
    // [field, category, zh, en, example]
    ['ip', 'net', 'IP 或 CIDR', 'IP or CIDR', 'ip="203.0.113.0/24"'],
    ['port', 'net', '端口', 'Port', 'port==443'],
    ['transport', 'net', '传输层 tcp/udp', 'Transport tcp/udp', 'transport="udp"'],
    ['protocol', 'net', '应用层协议', 'Application protocol', 'protocol="redis"'],
    ['country', 'net', '国家代码', 'Country code', 'country="CN"'],
    ['asn', 'net', '自治系统号', 'Autonomous system', 'asn="AS13335"'],
    ['cloud', 'net', '云厂商', 'Cloud provider', 'cloud="Tencent Cloud"'],
    ['private', 'net', '私有地址', 'Private address', 'private="true"'],
    ['is_ipv6', 'net', 'IPv6 资产', 'IPv6 asset', 'is_ipv6="true"'],
    ['tcp_os', 'net', '被动 TCP OS (p0f)', 'Passive TCP OS (p0f)', 'tcp_os="Linux"'],
    ['ja4ts', 'net', 'JA4TS SYN-ACK 指纹', 'JA4TS SYN-ACK fingerprint', 'ja4ts!=""'],
    ['ttl', 'net', 'IP TTL', 'IP TTL', 'ttl<=64'],
    ['is_tarpit', 'net', 'TCP Tarpit', 'TCP tarpit', 'is_tarpit="true"'],
    ['vantage_id', 'net', '观测视角', 'Vantage point', 'vantage_id="lab-15"'],
    ['title', 'web', '网页标题', 'HTML title', 'title="登录"'],
    ['body', 'web', '响应正文', 'HTTP body', 'body="phpMyAdmin"'],
    ['header', 'web', '响应头 / Banner', 'Headers / banner', 'header="X-Powered-By"'],
    ['server', 'web', 'Server 头', 'Server header', 'server="nginx"'],
    ['status_code', 'web', 'HTTP 状态码', 'HTTP status', 'status_code==200'],
    ['banner', 'web', '协议 Banner', 'Protocol banner', 'banner="SSH-2.0-OpenSSH"'],
    ['sni', 'web', 'SNI / 虚拟主机', 'SNI / vhost', 'sni="example.com"'],
    ['icp', 'web', 'ICP 备案号', 'ICP license', 'icp!=""'],
    ['waf', 'web', 'WAF 厂商', 'WAF vendor', 'waf!=""'],
    ['cdn', 'web', 'CDN 厂商', 'CDN vendor', 'cdn!=""'],
    ['icon_hash', 'web', 'Favicon mmh3', 'Favicon mmh3', 'icon_hash="-247388890"'],
    ['similar_dom', 'web', 'DOM 结构相似 (LSH)', 'Similar DOM (LSH)', 'similar_dom="..."'],
    ['similar_icon', 'web', 'Favicon 视觉相似', 'Similar favicon', 'similar_icon="..."'],
    ['body_hash', 'web', '正文哈希', 'Body hash', 'body_hash="..."'],
    ['cert', 'tls', '证书内容', 'Certificate text', 'cert="Let\'s Encrypt"'],
    ['ja4s', 'tls', 'JA4S 服务端指纹', 'JA4S server fingerprint', 'ja4s!=""'],
    ['jarm', 'tls', 'JARM 主动 TLS 指纹', 'JARM active TLS', 'jarm="2ad2ad..."'],
    ['cert_expiring_days', 'tls', '证书剩余天数', 'Cert days left', 'cert_expiring_days<=30'],
    ['hassh', 'tls', 'SSH HASSH', 'SSH HASSH', 'hassh!=""'],
    ['ssh_host_key', 'tls', 'SSH 主机公钥', 'SSH host key', 'ssh_host_key="SHA256:..."'],
    ['product', 'risk', '组件 / 产品', 'Product', 'product="nginx"'],
    ['cpe', 'risk', 'CPE 2.3', 'CPE 2.3', 'cpe="apache:tomcat"'],
    ['cve', 'risk', 'CVE 编号', 'CVE ID', 'cve="CVE-2021-44228"'],
    ['kev', 'risk', 'CISA KEV 在野利用', 'CISA KEV', 'kev="true"'],
    ['cvss', 'risk', 'CVSS 分值', 'CVSS score', 'cvss>=9.0'],
    ['risk', 'risk', '风险等级', 'Risk level', 'risk="critical"'],
    ['risk_score', 'risk', '风险分 0-100', 'Risk score 0-100', 'risk_score>=60'],
    ['tag', 'risk', '标签', 'Tag', 'tag="ics"'],
    ['smb_domain', 'risk', 'SMB / AD 域', 'SMB / AD domain', 'smb_domain!=""'],
    ['ics_vendor', 'risk', '工控厂商', 'ICS vendor', 'ics_vendor="Siemens"'],
    ['entity_id', 'risk', '实体归属簇', 'Entity cluster', 'entity_id!=""']
  ];
  const FIELD_VALUES = { protocol: 'protocols', product: 'products', country: 'countries', cloud: 'cloud_providers', risk: 'risk_levels', cve: 'cves', tcp_os: 'tcp_os', transport: 'transports', asn: 'asns', org: 'orgs' };
  const QUICK = [
    ['🔥', { zh: '严重 / 高危', en: 'Critical / High' }, 'risk="critical" || risk="high"'],
    ['⚠', { zh: 'CISA KEV', en: 'CISA KEV' }, 'kev="true"'],
    ['◆', { zh: 'CVSS ≥ 9', en: 'CVSS ≥ 9' }, 'cvss>=9.0'],
    ['⚙', { zh: '工控 ICS/OT', en: 'ICS / OT' }, 'tag="ics"'],
    ['▤', { zh: '数据库', en: 'Databases' }, 'tag="database"'],
    ['◎', { zh: 'Web 服务', en: 'Web services' }, 'protocol="http" || protocol="https"'],
    ['⚿', { zh: 'SSH', en: 'SSH' }, 'protocol="ssh"'],
    ['⌛', { zh: '证书 30 天内过期', en: 'Cert expiring ≤30d' }, 'cert_expiring_days<=30'],
    ['☁', { zh: '云上资产', en: 'Cloud assets' }, 'cloud!=""'],
    ['🍯', { zh: '蜜罐 / Tarpit', en: 'Honeypot / Tarpit' }, 'is_tarpit="true" || tag="honeypot"']
  ];
  const CAT_NAMES = { net: { zh: '网络与地理', en: 'Network & Geo' }, web: { zh: 'Web / 内容', en: 'Web / Content' }, tls: { zh: 'TLS / SSH 指纹', en: 'TLS / SSH fingerprints' }, risk: { zh: '组件 / 漏洞 / 风险', en: 'Product / Vuln / Risk' } };

  // =====================================================================
  // 6. Search box, autocomplete, syntax panel
  // =====================================================================
  const Suggest = { items: [], sel: -1 };
  function recentQueries() { try { return JSON.parse(localStorage.getItem('cs_recent') || '[]'); } catch (_) { return []; } }
  function pushRecent(q) {
    if (!q) return;
    const r = recentQueries().filter(x => x !== q);
    r.unshift(q);
    localStorage.setItem('cs_recent', JSON.stringify(r.slice(0, 8)));
  }
  function placeSearch() {
    const hero = $('explore').classList.contains('hero-mode');
    const slot = hero ? $('hero-search-slot') : $('results-search-slot');
    slot.appendChild($('searchbox'));
    slot.appendChild($('syntax-panel'));
  }
  function setExploreMode(results) {
    $('explore').classList.toggle('results-mode', results);
    $('explore').classList.toggle('hero-mode', !results);
    placeSearch();
    Globe.visibility();
  }

  function computeSuggest() {
    const inp = $('q');
    const pos = inp.selectionStart || 0;
    const before = inp.value.slice(0, pos);
    const items = [];
    const quotes = (before.match(/(^|[^\\])"/g) || []).length;
    const valM = before.match(/([a-z_]+)\s*(==|!=|\*=|~=|=)\s*"([^"]*)$/i);
    if (quotes % 2 === 1 && valM) {
      const f = valM[1].toLowerCase(); const part = valM[3].toLowerCase();
      const key = FIELD_VALUES[f];
      const src = key && S.stats ? S.stats[key] : null;
      const asnOrgs = (f === 'asn' && S.stats && S.stats.asn_orgs) || null;
      if (src) {
        for (const [v, c] of topEntries(src, 200)) {
          const extra = asnOrgs && asnOrgs[v] ? asnOrgs[v] : '';
          if (!part || v.toLowerCase().includes(part) || (extra && extra.toLowerCase().includes(part))) {
            items.push({ kind: 'value', label: v, desc: extra ? extra + ' · ' + fmtNum(c) : fmtNum(c), start: pos - valM[3].length, insert: v.replace(/"/g, '\\"') + '"' });
          }
          if (items.length >= 12) break;
        }
      }
    } else if (quotes % 2 === 0) {
      const numM = before.match(/(?:^|[\s(!&|])(port)\s*(==|!=|>=|<=|>|<|=)\s*(\d*)$/i);
      const tokM = before.match(/(^|[\s(!&|])([a-z_]{1,})$/i);
      if (numM && S.stats && S.stats.ports) {
        const part = numM[3];
        const pprotos = S.stats.port_protos || {};
        const sortedPorts = Object.entries(S.stats.ports).filter(([k, v]) => k && v > 0).sort((a, b) => (b[1] - a[1]) || (Number(a[0]) - Number(b[0]))).slice(0, 200);
        for (const [v, c] of sortedPorts) {
          if (!part || v.startsWith(part)) {
            items.push({ kind: 'value', label: v, desc: (pprotos[v] ? pprotos[v] + ' · ' : '') + fmtNum(c), start: pos - part.length, insert: v + ' ' });
          }
          if (items.length >= 12) break;
        }
      } else if (tokM) {
        const tok = tokM[2].toLowerCase();
        for (const f of FIELDS) {
          if (f[0].startsWith(tok) && f[0] !== tok) items.push({ kind: 'field', label: f[0], desc: lang === 'zh' ? f[2] : f[3], start: pos - tok.length, insert: f[0] + '="' });
        }
        for (const f of FIELDS) {
          if (!f[0].startsWith(tok) && f[0].includes(tok)) items.push({ kind: 'field', label: f[0], desc: lang === 'zh' ? f[2] : f[3], start: pos - tok.length, insert: f[0] + '="' });
        }
      } else if (!inp.value.trim()) {
        for (const r of recentQueries()) items.push({ kind: 'recent', label: r, desc: lang === 'zh' ? '最近搜索' : 'recent', whole: r });
        for (const q of QUICK.slice(0, 6)) items.push({ kind: 'example', label: q[2], desc: q[1][lang] || q[1].en, whole: q[2] });
      } else if (/["\d)]\s+$/.test(before)) {
        for (const op of ['&& ', '|| ']) items.push({ kind: 'op', label: op.trim(), desc: op.startsWith('&') ? 'AND' : 'OR', start: pos, insert: op });
      }
    }
    Suggest.items = items.slice(0, 14);
    Suggest.sel = Suggest.items.length && (items[0].kind === 'field' || items[0].kind === 'value') ? 0 : -1;
    renderSuggest();
  }
  function renderSuggest() {
    const box = $('suggest');
    box.textContent = '';
    if (!Suggest.items.length || document.activeElement !== $('q')) { box.classList.add('hidden'); return; }
    let lastKind = '';
    const heads = { field: lang === 'zh' ? '字段' : 'Fields', value: lang === 'zh' ? '取值 (实时分面)' : 'Values (live facets)', recent: lang === 'zh' ? '最近搜索' : 'Recent', example: lang === 'zh' ? '推荐查询' : 'Suggested', op: lang === 'zh' ? '逻辑运算' : 'Operators' };
    Suggest.items.forEach((it, i) => {
      if (it.kind !== lastKind) { box.appendChild(el('div', { cls: 'sg-h', text: heads[it.kind] })); lastKind = it.kind; }
      box.appendChild(el('div', {
        cls: 'sg-item' + (i === Suggest.sel ? ' sel' : '') + (it.kind === 'recent' ? ' recent' : ''), role: 'option',
        on: { mousedown: e => { e.preventDefault(); applySuggest(i); } }
      }, [el('b', { text: it.label }), el('span', { text: it.desc })]));
    });
    box.classList.remove('hidden');
  }
  function applySuggest(i) {
    const it = Suggest.items[i];
    if (!it) return;
    const inp = $('q');
    if (it.whole !== undefined) {
      inp.value = it.whole; Suggest.items = []; renderSuggest(); runSearch(false); return;
    }
    const pos = inp.selectionStart || 0;
    inp.value = inp.value.slice(0, it.start) + it.insert + inp.value.slice(pos);
    const np = it.start + it.insert.length;
    inp.setSelectionRange(np, np);
    inp.focus();
    computeSuggest();
  }
  function onSearchKey(e) {
    const open = !$('suggest').classList.contains('hidden') && Suggest.items.length;
    if (e.key === 'ArrowDown' && open) { e.preventDefault(); Suggest.sel = (Suggest.sel + 1) % Suggest.items.length; renderSuggest(); }
    else if (e.key === 'ArrowUp' && open) { e.preventDefault(); Suggest.sel = (Suggest.sel - 1 + Suggest.items.length) % Suggest.items.length; renderSuggest(); }
    else if ((e.key === 'Tab') && open && Suggest.sel >= 0) { e.preventDefault(); applySuggest(Suggest.sel); }
    else if (e.key === 'Enter') {
      if (open && Suggest.sel >= 0 && Suggest.items[Suggest.sel].kind !== 'recent' && Suggest.items[Suggest.sel].kind !== 'example') { e.preventDefault(); applySuggest(Suggest.sel); }
      else { e.preventDefault(); Suggest.items = []; renderSuggest(); runSearch(false); }
    } else if (e.key === 'Escape') { Suggest.items = []; renderSuggest(); }
  }

  function buildSyntaxPanel() {
    const p = $('syntax-panel');
    p.textContent = '';
    const ops = el('div', { cls: 'syn-ops' }, [
      lang === 'zh' ? '运算符：' : 'Operators: ',
      el('code', { text: '=' }), lang === 'zh' ? '包含 ' : 'contains ', el('code', { text: '==' }), lang === 'zh' ? '精确 ' : 'exact ',
      el('code', { text: '!=' }), lang === 'zh' ? '不等于 ' : 'not ', el('code', { text: '*=' }), lang === 'zh' ? '通配 ' : 'wildcard ',
      el('code', { text: '~=' }), lang === 'zh' ? '正则 ' : 'regex ', el('code', { text: '> >= < <=' }), lang === 'zh' ? '数值 ' : 'numeric ',
      el('code', { text: '&& || ! ( )' }), lang === 'zh' ? '布尔组合' : 'boolean'
    ]);
    p.appendChild(ops);
    const grid = el('div', { cls: 'syn-grid' });
    for (const cat of ['net', 'web', 'tls', 'risk']) {
      const col = el('div', null, [el('div', { cls: 'syn-cat', text: CAT_NAMES[cat][lang] || CAT_NAMES[cat].en })]);
      for (const f of FIELDS.filter(x => x[1] === cat)) {
        col.appendChild(el('div', { cls: 'syn-row', title: f[4], onClick: () => { $('q').value = f[4]; p.classList.add('hidden'); runSearch(false); } }, [
          el('code', { text: f[0] }), el('span', { text: lang === 'zh' ? f[2] : f[3] })
        ]));
      }
      grid.appendChild(col);
    }
    p.appendChild(grid);
  }

  function buildHeroChips() {
    const box = $('hero-chips');
    box.textContent = '';
    box.appendChild(el('span', { cls: 'q-chip', onClick: () => { $('q').value = ''; runSearch(false, true); } }, [el('i', { text: '∗' }), t('browse_all')]));
    for (const [ic, label, q] of QUICK) {
      box.appendChild(el('span', { cls: 'q-chip', title: q, onClick: () => { $('q').value = q; runSearch(false); } }, [el('i', { text: ic }), label[lang] || label.en]));
    }
  }
  function renderHeroKPIs(s) {
    const box = $('hero-kpis');
    box.textContent = '';
    const risks = (s && s.risk_levels) || {};
    const items = [
      ['accent', fmtNum(s ? s.total_assets : null), t('hk_assets')],
      ['', fmtNum(s ? Object.keys(s.protocols || {}).length : null), t('hk_protos')],
      ['', fmtNum(s ? Object.keys(s.products || {}).length : null), t('hk_prods')],
      ['crit', fmtNum(s ? (risks.critical || 0) + (risks.high || 0) : null), t('hk_risk')],
      ['', fmtNum(s ? Object.keys(s.cves || {}).length : null), t('hk_cves')]
    ];
    for (const [c, v, k] of items) box.appendChild(el('div', { cls: 'hk ' + c }, [el('div', { cls: 'hk-v', text: v }), el('div', { cls: 'hk-k', text: k })]));
  }

  // =====================================================================
  // 7. Search execution
  // =====================================================================
  function applyFilter(field, value, append, exclude, raw) {
    const clause = raw || (field + (exclude ? '!=' : '=') + quoteCFS(value));
    const cur = $('q').value.trim();
    $('q').value = (append || exclude) && cur ? '(' + cur + ') && ' + clause : clause;
    closeDrawer();
    if (S.view !== 'explore') location.hash = '#/explore';
    runSearch(false);
  }
  function filterHandler(field, value, raw) {
    return e => applyFilter(field, value, e && e.shiftKey, false, raw);
  }

  async function runSearch(more, browseAll) {
    const q = $('q').value.trim();
    if (!more) {
      S.q = q; S.cursor = ''; S.loaded = 0; S.results = [];
      if (q || browseAll || S.explored) { S.explored = true; setExploreMode(true); }
      pushRecent(q);
      setHashQuiet('#/explore' + (q ? '?q=' + encodeURIComponent(q) : ''));
      renderSkeleton();
      loadStats(q);
    }
    const seq = ++S.searchSeq;
    const t0 = performance.now();
    let url = '/api/v1/search/next?size=50&q=' + encodeURIComponent(q);
    if (more && S.cursor) url += '&next=' + encodeURIComponent(S.cursor);
    const btn = $('btn-next'); btn.disabled = true;
    const r = await api(url);
    if (seq !== S.searchSeq) return;
    const ms = Math.round(performance.now() - t0);
    const list = $('result-list');
    if (!r.ok || r.data.error) {
      list.textContent = '';
      list.appendChild(emptyBlock(t('err_q'), errOf(r)));
      $('rs-meta').textContent = t('err_q');
      return;
    }
    const rows = r.data.results || [];
    S.cursor = r.data.next || '';
    S.total = r.data.size || 0;
    S.results = more ? S.results.concat(rows) : rows;
    S.loaded = S.results.length;
    btn.disabled = !S.cursor;
    renderMeta(ms);
    renderResults(more ? rows : S.results, more);
  }
  function renderSkeleton() {
    const list = $('result-list');
    list.textContent = '';
    for (let i = 0; i < 4; i++) list.appendChild(el('div', { cls: 'skel' }));
  }
  function renderMeta(ms) {
    const m = $('rs-meta');
    m.textContent = '';
    append(m, [el('b', { text: fmtNum(S.total) }), ' ' + t('results_n') + ' · ' + t('results_loaded') + ' ' + fmtNum(S.loaded) + '  ', el('span', { cls: 'qtime', text: ms + ' ms' })]);
  }

  async function loadStats(q) {
    const r = await api('/api/v1/stats' + (q ? '?q=' + encodeURIComponent(q) : ''));
    if (!r.ok) return null;
    S.stats = r.data;
    if (!q) {
      renderHeroKPIs(r.data);
      $('tb-live-text').textContent = fmtNum(r.data.total_assets) + (lang === 'zh' ? ' 资产' : ' assets') + ' · ' + (r.data.backend || 'lite');
      Globe.setData(r.data.countries || {}, r.data.geo_points || []);
    }
    renderFacets(r.data);
    return r.data;
  }

  // ---- Facets ----
  const FACET_DEFS = [
    // [statsKey, i18n, field, limit]
    ['risk_levels', 'facet_risk', 'risk', 6],
    ['ports', 'facet_port', 'port', 10],
    ['protocols', 'facet_proto', 'protocol', 10],
    ['products', 'facet_prod', 'product', 10],
    ['countries', 'facet_country', 'country', 8],
    ['asns', 'facet_org', 'asn', 8],
    ['cloud_providers', 'facet_cloud', 'cloud', 6],
    ['tcp_os', 'facet_os', 'tcp_os', 6],
    ['cves', 'facet_cve', 'cve', 8],
    ['tls_lint', 'facet_tls', '', 6]
  ];
  const collapsedFacets = new Set(JSON.parse(localStorage.getItem('cs_facets_collapsed') || '["tls_lint","tcp_os"]'));
  function facetLabels(key, stats) {
    if (!stats) return null;
    if (key === 'ports' && stats.port_protos) {
      const m = {};
      for (const [k, p] of Object.entries(stats.port_protos)) if (p) m[k] = k + '  ' + p;
      return m;
    }
    if (key === 'asns' && stats.asn_orgs) {
      const m = {};
      for (const [k, o] of Object.entries(stats.asn_orgs)) if (o) m[k] = k + ' · ' + o;
      return m;
    }
    return null;
  }
  function renderFacets(stats) {
    const box = $('facets');
    box.textContent = '';
    for (const def of FACET_DEFS) {
      const [key, i18n, field, limit] = def;
      const f = el('div', { cls: 'facet' + (collapsedFacets.has(key) ? ' collapsed' : ''), dataset: { key } });
      const head = el('div', { cls: 'facet-h', onClick: () => {
        f.classList.toggle('collapsed');
        if (f.classList.contains('collapsed')) collapsedFacets.add(key); else collapsedFacets.delete(key);
        localStorage.setItem('cs_facets_collapsed', JSON.stringify([...collapsedFacets]));
      } }, [el('b', { text: t(i18n) }), el('i', { text: '' })]);
      f.appendChild(head);
      f.appendChild(el('div', { cls: 'facet-items' }));
      box.appendChild(f);
      fillFacet(f, stats ? stats[key] : null, field, limit, key, facetLabels(key, stats));
    }
  }
  function fillFacet(f, obj, field, limit, key, labels) {
    const items = key === 'risk_levels'
      ? RISK_ORDER.filter(k => obj && obj[k]).map(k => [k, obj[k]])
      : (key === 'ports'
        ? Object.entries(obj || {}).filter(([k, v]) => k && v > 0).sort((a, b) => (b[1] - a[1]) || (Number(a[0]) - Number(b[0]))).slice(0, limit)
        : topEntries(obj, limit));
    const box = f.querySelector('.facet-items');
    box.textContent = '';
    f.querySelector('.facet-h i').textContent = items.length ? String(Object.keys(obj || {}).length) : '';
    if (!items.length) { box.appendChild(el('div', { cls: 'facet-empty', text: '—' })); return; }
    const max = Math.max(...items.map(x => x[1])) || 1;
    for (const [k, v] of items) {
      const isPort = field === 'port';
      const raw = isPort ? 'port==' + k : null;
      const lbl = (labels && labels[k]) || k;
      const nameNode = el('span', { cls: 'facet-name', title: lbl });
      if (key === 'risk_levels') { nameNode.appendChild(el('i', { cls: 'risk-dot', style: 'display:inline-block;margin-right:8px;background:' + RISK_COLOR[k] })); nameNode.appendChild(document.createTextNode(k)); }
      else if (key === 'countries') { nameNode.appendChild(el('span', { cls: 'flag', text: flag(k) })); nameNode.appendChild(document.createTextNode(countryName(k) + ' ')); nameNode.appendChild(el('span', { cls: 'muted', text: k })); }
      else nameNode.textContent = lbl;
      const row = el('div', {
        cls: 'facet-row', title: field ? t('facet_tip') : lbl,
        onClick: e => { if (field) applyFilter(field, k, e.shiftKey, false, raw); }
      }, [
        el('span', { cls: 'facet-bar', style: 'width:' + Math.max(4, Math.round(v / max * 100)) + '%' }),
        nameNode,
        field ? el('span', { cls: 'facet-ex', text: '−', title: 'exclude', onClick: e => { e.stopPropagation(); applyFilter(field, k, true, true, isPort ? 'port!=' + k : null); } }) : null,
        el('span', { cls: 'facet-cnt', text: fmtNum(v) })
      ]);
      box.appendChild(row);
    }
  }

  // ---- Result rendering ----
  function renderResults(rows, more) {
    const list = $('result-list');
    if (!more) list.textContent = '';
    if (!more && !rows.length) { list.appendChild(emptyBlock(t('empty_t'), t('empty_s'))); return; }
    if (S.mode === 'table') {
      let tb = list.querySelector('tbody');
      if (!more || !tb) {
        list.textContent = '';
        const heads = lang === 'zh' ? ['端点', '协议', '风险', '组件', '标题 / Banner', '地理 / ASN', '探测时间'] : ['Endpoint', 'Protocol', 'Risk', 'Products', 'Title / Banner', 'Geo / ASN', 'Probed'];
        tb = el('tbody');
        list.appendChild(el('div', { cls: 'table-wrap' }, [el('table', { cls: 'tbl' }, [el('thead', null, [el('tr', null, heads.map(h => el('th', { text: h })))]), tb])]));
      }
      for (const rec of rows) tb.appendChild(tableRow(rec));
    } else {
      for (const rec of rows) list.appendChild(resultCard(rec));
    }
  }

  function tableRow(rec) {
    const tr = el('tr', { cls: 'click', onClick: () => openDrawer(rec, 'overview') });
    tr.appendChild(el('td', { cls: 'td-ep' }, [rec.ip + ':' + rec.port, el('span', { cls: 'muted', text: '/' + (rec.transport || 'tcp') }), rec.sni ? el('div', { cls: 'muted sm', text: rec.sni }) : null]));
    tr.appendChild(el('td', null, [rec.protocol ? pill('p-cyan', rec.protocol, { onClick: filterHandler('protocol', rec.protocol) }) : '—']));
    const lv = (rec.risk && rec.risk.level) || 'info';
    tr.appendChild(el('td', null, [pill(riskCls(lv), lv + (rec.risk ? ' ' + rec.risk.score : ''), { onClick: filterHandler('risk', lv) }), (rec.vulns || []).length ? pill('p-crit', (rec.vulns || []).length + ' CVE') : null]));
    tr.appendChild(el('td', null, (rec.fingerprints || []).slice(0, 3).map(f => pill('p-blue', f.product + (f.version ? ' ' + f.version : ''), { onClick: filterHandler('product', f.product) }))));
    tr.appendChild(el('td', { style: 'max-width:340px' }, [el('div', { style: 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap', text: (rec.http && rec.http.title) || (rec.banner || '').slice(0, 120) || '—' })]));
    tr.appendChild(el('td', null, [rec.geo ? el('span', { text: flag(rec.geo.country) + ' ' + (rec.geo.country || '') }) : '—', rec.geo && rec.geo.asn ? el('div', { cls: 'muted sm', text: rec.geo.asn }) : null]));
    tr.appendChild(el('td', null, [el('code', { text: relTime(rec.probed_at), title: fmtTime(rec.probed_at) })]));
    return tr;
  }

  function bannerBox(rec) {
    const pre = el('pre', { cls: 'banner-box' });
    const h = rec.http;
    if (h && (h.status_code || (h.headers && Object.keys(h.headers).length))) {
      pre.appendChild(el('span', { cls: 'hl-s', text: 'HTTP ' + (h.status_code || '') + '\n' }));
      const pref = ['server', 'content-type', 'x-powered-by', 'set-cookie', 'location', 'www-authenticate', 'via', 'alt-svc'];
      const hs = h.headers || {};
      const keys = Object.keys(hs).sort((a, b) => (pref.indexOf(a) < 0 ? 99 : pref.indexOf(a)) - (pref.indexOf(b) < 0 ? 99 : pref.indexOf(b)));
      for (const k of keys.slice(0, 9)) {
        pre.appendChild(el('span', { cls: 'hl-k', text: k }));
        pre.appendChild(document.createTextNode(': ' + String(hs[k]).slice(0, 160) + '\n'));
      }
      if (!keys.length && rec.banner) pre.appendChild(document.createTextNode(rec.banner.slice(0, 600)));
    } else {
      pre.textContent = (rec.banner || '').slice(0, 800) || (lang === 'zh' ? '（无 Banner）' : '(no banner)');
    }
    return pre;
  }

  function resultCard(rec) {
    const lv = (rec.risk && rec.risk.level) || 'info';
    const card = el('article', { cls: 'rc r-' + lv, onClick: () => openDrawer(rec, 'overview') });
    // --- top line
    const ep = el('div', { cls: 'rc-ep' }, [
      el('a', { cls: 'rc-ip', href: '#/host/' + encodeURIComponent(rec.ip || ''), text: rec.ip || '', title: t('act_host'), onClick: e => { e.preventDefault(); e.stopPropagation(); openDrawer(rec, 'host'); } }),
      el('span', { cls: 'rc-port', text: ':' + rec.port + '/' + (rec.transport || 'tcp') }),
      rec.protocol ? pill('p-cyan', rec.protocol, { onClick: filterHandler('protocol', rec.protocol) }) : null,
      pill(riskCls(lv), lv + (rec.risk ? ' · ' + rec.risk.score : ''), { onClick: filterHandler('risk', lv) }),
      rec.is_honeypot || rec.suspect_fake ? pill('p-violet', lang === 'zh' ? '疑似蜜罐' : 'honeypot?') : null,
      rec.sni ? pill('p-info', rec.sni, { onClick: filterHandler('sni', rec.sni) }) : null
    ]);
    card.appendChild(el('div', { cls: 'rc-top' }, [ep, el('span', { cls: 'rc-time', text: relTime(rec.probed_at), title: fmtTime(rec.probed_at) })]));
    // --- geo line
    const g = rec.geo || {};
    const geo = el('div', { cls: 'rc-geo' });
    if (g.country) geo.appendChild(el('span', { cls: 'click', onClick: e => { e.stopPropagation(); applyFilter('country', g.country, e.shiftKey); } }, [ICON.pin(), flag(g.country) + ' ' + countryName(g.country) + (g.city ? ' · ' + g.city : '')]));
    if (g.asn || g.org) geo.appendChild(el('span', { onClick: g.asn ? (e => { e.stopPropagation(); applyFilter('asn', g.asn, e.shiftKey); }) : null }, [ICON.net(), [g.asn, g.org].filter(Boolean).join(' · ')]));
    if (g.cloud_provider) geo.appendChild(el('span', { onClick: e => { e.stopPropagation(); applyFilter('cloud', g.cloud_provider, e.shiftKey); } }, [ICON.cloud(), g.cloud_provider]));
    if (rec.tcp && rec.tcp.os_guess) geo.appendChild(el('span', null, [ICON.cpu(), rec.tcp.os_guess + (rec.tcp.ttl ? ' · TTL ' + rec.tcp.ttl : '')]));
    if (geo.childNodes.length) card.appendChild(geo);
    // --- body
    const left = el('div');
    if (rec.http && rec.http.title) left.appendChild(el('div', { cls: 'rc-title', text: rec.http.title, title: rec.http.title }));
    const fps = rec.fingerprints || [];
    if (fps.length) left.appendChild(el('div', { cls: 'rc-sec' }, [el('span', { cls: 'rc-sec-k', text: t('sec_prod') })].concat(fps.slice(0, 6).map(f => pill('p-blue', f.product + (f.version ? ' ' + f.version : ''), { onClick: filterHandler('product', f.product) })))));
    const vulns = rec.vulns || [];
    if (vulns.length) {
      const nodes = [el('span', { cls: 'rc-sec-k', text: t('sec_cve') })];
      for (const v of vulns.slice(0, 4)) {
        nodes.push(pill(riskCls(v.severity || 'high'), v.cve + ' · ' + v.cvss, { onClick: filterHandler('cve', v.cve) }));
        if (v.kev) nodes.push(pill('p-high', 'KEV', { onClick: filterHandler('kev', 'true') }));
      }
      if (vulns.length > 4) nodes.push(el('span', { cls: 'muted sm', text: '+' + (vulns.length - 4) }));
      left.appendChild(el('div', { cls: 'rc-sec' }, nodes));
    }
    if (rec.tls) {
      const tl = rec.tls;
      const cn = (tl.subject || '').match(/CN=([^,]+)/);
      const kv = el('div', { cls: 'rc-kv' }, [el('span', { cls: 'rc-sec-k', text: t('sec_tls') }), (tl.version || 'TLS') + ' ', cn ? el('span', { text: '· ' + cn[1] + ' ' }) : null,
        tl.jarm && !/^0+$/.test(tl.jarm) ? el('span', { cls: 'click', text: '· jarm ' + tl.jarm.slice(0, 12) + '…', title: tl.jarm, onClick: e => { e.stopPropagation(); applyFilter('jarm', tl.jarm, e.shiftKey); } }) : null,
        tl.expired ? pill('p-crit', 'expired') : (tl.expiring_days > 0 && tl.expiring_days <= 30 ? pill('p-med', tl.expiring_days + 'd') : null)]);
      left.appendChild(el('div', { cls: 'rc-sec' }, [kv]));
    }
    if (rec.ssh && rec.ssh.hassh) {
      left.appendChild(el('div', { cls: 'rc-sec' }, [el('div', { cls: 'rc-kv' }, [el('span', { cls: 'rc-sec-k', text: t('sec_ssh') }),
        el('span', { cls: 'click', text: 'hassh ' + rec.ssh.hassh, onClick: e => { e.stopPropagation(); applyFilter('hassh', rec.ssh.hassh, e.shiftKey); } })])]));
    }
    const extras = [];
    if (rec.http && rec.http.icp) extras.push(pill('p-green', rec.http.icp, { onClick: filterHandler('icp', rec.http.icp) }));
    if (rec.http && rec.http.waf) extras.push(pill('p-high', 'WAF ' + rec.http.waf, { onClick: filterHandler('waf', rec.http.waf) }));
    if (rec.http && rec.http.cdn) extras.push(pill('p-cyan', 'CDN ' + rec.http.cdn, { onClick: filterHandler('cdn', rec.http.cdn) }));
    for (const tg of (rec.tags || []).filter(x => !x.startsWith('cve:')).slice(0, 5)) extras.push(pill('p-info', tg, { onClick: filterHandler('tag', tg) }));
    if (extras.length) left.appendChild(el('div', { cls: 'rc-sec' }, [el('span', { cls: 'rc-sec-k', text: t('sec_tags') })].concat(extras)));
    card.appendChild(el('div', { cls: 'rc-body' }, [left, bannerBox(rec)]));
    // --- footer
    const acts = el('div', { cls: 'rc-actions' }, [
      el('button', { type: 'button', cls: 'btn xs ghost', text: t('act_host'), onClick: e => { e.stopPropagation(); openDrawer(rec, 'host'); } }),
      el('button', { type: 'button', cls: 'btn xs ghost', text: t('act_entity'), onClick: e => { e.stopPropagation(); openDrawer(rec, 'entity'); } }),
      el('button', { type: 'button', cls: 'btn xs ghost', text: t('act_history'), onClick: e => { e.stopPropagation(); openDrawer(rec, 'history'); } }),
      rec.http && (rec.http.dom_simhash || rec.http.favicon_phash) ? el('button', { type: 'button', cls: 'btn xs ghost', text: t('act_similar'), onClick: e => { e.stopPropagation(); openDrawer(rec, 'similar'); } }) : null,
      el('button', { type: 'button', cls: 'btn xs ghost', text: t('act_json'), onClick: e => { e.stopPropagation(); copyText(JSON.stringify(rec, null, 2)); } })
    ]);
    const meta = el('span', { cls: 'muted sm mono', text: [rec.vantage_id ? '@' + rec.vantage_id : '', rec.entity_id ? '⬡ ' + rec.entity_id : ''].filter(Boolean).join('   ') });
    card.appendChild(el('div', { cls: 'rc-foot' }, [meta, acts]));
    return card;
  }

  async function doExport(fmt) {
    try {
      const res = await apiBlob('/api/v1/export?format=' + fmt + '&q=' + encodeURIComponent($('q').value.trim()));
      if (res.headers.get('X-Export-Complete') !== 'true') {
        throw new Error(lang === 'zh' ? '导出完整性未确认' : 'export completeness unconfirmed');
      }
      const blob = await res.blob();
      const u = URL.createObjectURL(blob);
      const a = el('a', { href: u, download: 'cyberspace_assets.' + fmt });
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(u), 60000);
      toast(t('exported') + ' cyberspace_assets.' + fmt, 'ok');
    } catch (e) { toast((lang === 'zh' ? '导出失败: ' : 'Export failed: ') + e.message, 'err'); }
  }
  async function openReport() {
    try {
      const res = await apiBlob('/api/v1/report?q=' + encodeURIComponent($('q').value.trim()));
      const u = URL.createObjectURL(await res.blob());
      window.open(u, '_blank', 'noopener');
      setTimeout(() => URL.revokeObjectURL(u), 60000);
    } catch (e) { toast('Report failed: ' + e.message, 'err'); }
  }

  // =====================================================================
  // 8. Globe — dotted internet-footprint sphere (Canvas 2D, orthographic)
  // =====================================================================
  const WORLD_DOTS = (() => {
    const out = [];
    try {
      const bin = atob(CS_WORLD.cells);
      const W = CS_WORLD.w, H = CS_WORLD.h;
      for (let i = 0; i < W * H; i++) {
        const lvl = (bin.charCodeAt(i >> 2) >> ((i & 3) * 2)) & 3;
        if (!lvl) continue;
        const x = i % W, y = Math.floor(i / W);
        out.push([(x + 0.5) / W * 360 - 180, 90 - (y + 0.5) / H * 180, lvl]);
      }
    } catch (_) { /* data unavailable */ }
    return out;
  })();
  const D2R = Math.PI / 180;

  function GlobeView(canvas, opts) {
    this.c = canvas; this.ctx = canvas.getContext('2d');
    this.o = Object.assign({ interactive: false, speed: 0.045, tilt: -18, arcs: true }, opts || {});
    this.lam0 = 100; this.phi0 = this.o.tilt; this.points = []; this.arcs = []; this.t0 = performance.now();
    this.running = false; this.drag = null; this.hover = null; this.w = 0; this.h = 0;
    this.resize();
    if (window.ResizeObserver) new ResizeObserver(() => this.resize()).observe(canvas);
    if (this.o.interactive) {
      canvas.addEventListener('pointerdown', e => { this.drag = { x: e.clientX, y: e.clientY, lam: this.lam0, phi: this.phi0 }; canvas.setPointerCapture(e.pointerId); });
      canvas.addEventListener('pointermove', e => {
        if (this.drag) {
          const k = 180 / Math.max(this.R * 2, 1);
          this.lam0 = this.drag.lam - (e.clientX - this.drag.x) * k;
          this.phi0 = Math.max(-75, Math.min(75, this.drag.phi + (e.clientY - this.drag.y) * k));
        } else this.hover = this.hit(e);
        canvas.title = this.hover ? this.hover.label + ' · ' + fmtNum(this.hover.n) : '';
      });
      const end = () => { this.drag = null; };
      canvas.addEventListener('pointerup', end); canvas.addEventListener('pointercancel', end);
      canvas.addEventListener('click', e => { const h = this.hit(e); if (h && this.o.onPick) this.o.onPick(h); });
    }
  }
  GlobeView.prototype.resize = function () {
    const r = this.c.getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    this.w = r.width; this.h = r.height; this.dpr = dpr;
    this.c.width = Math.max(1, Math.round(r.width * dpr)); this.c.height = Math.max(1, Math.round(r.height * dpr));
    this.R = Math.min(r.width, r.height) * 0.42;
  };
  GlobeView.prototype.project = function (lon, lat) {
    const l = (lon - this.lam0) * D2R, p = lat * D2R, p0 = this.phi0 * D2R;
    const cosc = Math.sin(p0) * Math.sin(p) + Math.cos(p0) * Math.cos(p) * Math.cos(l);
    return {
      x: this.w / 2 + this.R * Math.cos(p) * Math.sin(l),
      y: this.h / 2 - this.R * (Math.cos(p0) * Math.sin(p) - Math.sin(p0) * Math.cos(p) * Math.cos(l)),
      z: cosc
    };
  };
  GlobeView.prototype.hit = function (e) {
    const r = this.c.getBoundingClientRect(); const mx = e.clientX - r.left, my = e.clientY - r.top;
    let best = null;
    for (const pt of this.points) {
      const p = this.project(pt.lon, pt.lat);
      if (p.z <= 0) continue;
      const d = Math.hypot(p.x - mx, p.y - my);
      if (d < Math.max(10, pt.r + 6) && (!best || d < best.d)) best = Object.assign({ d, ref: pt }, pt);
    }
    return best;
  };
  function geoSepDeg(a, b) {
    const dLon = Math.abs(a.lon - b.lon);
    return Math.hypot(Math.min(dLon, 360 - dLon), a.lat - b.lat);
  }
  GlobeView.prototype.setData = function (countries, geoPoints) {
    const cents = CS_WORLD.centroids || {};
    const gps = Array.isArray(geoPoints)
      ? geoPoints.filter(p => p && typeof p.lat === 'number' && typeof p.lon === 'number' && isFinite(p.lat) && isFinite(p.lon) && p.count > 0)
        .slice().sort((a, b) => b.count - a.count).slice(0, 120)
      : [];
    if (gps.length) {
      const max = gps[0].count || 1;
      this.points = gps.map((gp, i) => {
        const code = (gp.country || '').toUpperCase();
        const city = gp.city || '';
        const label = city
          ? city + (code ? ', ' + code : '')
          : (code ? countryName(code) : gp.lat.toFixed(1) + ', ' + gp.lon.toFixed(1));
        return {
          code, city, region: gp.region || '', precision: gp.precision || 'city',
          label, shortLabel: city || code || (gp.lat.toFixed(1) + ',' + gp.lon.toFixed(1)),
          n: gp.count, lon: gp.lon, lat: gp.lat,
          r: 3 + Math.sqrt(gp.count / max) * 10, phase: i * 0.7
        };
      });
    } else {
      const entries = topEntries(countries, 40).filter(([k]) => cents[k.toUpperCase()]);
      const max = entries.length ? entries[0][1] : 1;
      this.points = entries.map(([k, n], i) => {
        const code = k.toUpperCase();
        const c = cents[code];
        return {
          code, city: '', region: '', precision: 'country',
          label: countryName(code), shortLabel: code,
          n, lon: c[0], lat: c[1], r: 3 + Math.sqrt(n / max) * 10, phase: i * 0.7
        };
      });
    }
    // Aim the camera at the heaviest region on first data load.
    if (this.points.length && !this.aimed) { this.lam0 = this.points[0].lon - 20; this.aimed = true; }
    this.arcs = [];
    if (this.o.arcs && this.points.length) {
      const hub = this.points[0];
      const targets = this.points.slice(1).filter(p => geoSepDeg(hub, p) >= 2).slice(0, 8);
      if (targets.length) {
        for (const p of targets) this.arcs.push({ a: hub, b: p, off: Math.random() });
      } else {
        for (const k of ['US', 'DE', 'SG', 'JP', 'BR', 'GB']) {
          const c = cents[k];
          if (c && k !== hub.code && geoSepDeg(hub, { lon: c[0], lat: c[1] }) >= 12) {
            this.arcs.push({ a: hub, b: { lon: c[0], lat: c[1] }, off: Math.random(), ghost: true });
          }
        }
      }
    }
  };
  function slerp(a, b, t) {
    const toV = (lon, lat) => [Math.cos(lat * D2R) * Math.cos(lon * D2R), Math.cos(lat * D2R) * Math.sin(lon * D2R), Math.sin(lat * D2R)];
    const va = toV(a.lon, a.lat), vb = toV(b.lon, b.lat);
    const dot = Math.max(-1, Math.min(1, va[0] * vb[0] + va[1] * vb[1] + va[2] * vb[2]));
    const om = Math.acos(dot) || 1e-6;
    const s1 = Math.sin((1 - t) * om) / Math.sin(om), s2 = Math.sin(t * om) / Math.sin(om);
    const v = [va[0] * s1 + vb[0] * s2, va[1] * s1 + vb[1] * s2, va[2] * s1 + vb[2] * s2];
    return { lon: Math.atan2(v[1], v[0]) / D2R, lat: Math.atan2(v[2], Math.hypot(v[0], v[1])) / D2R, om };
  }
  GlobeView.prototype.frame = function (now) {
    const ctx = this.ctx, dpr = this.dpr, w = this.w, h = this.h, R = this.R;
    if (!w || !h) return;
    const light = document.documentElement.getAttribute('data-theme') === 'light';
    const accent = light ? [10, 168, 155] : [46, 230, 214];
    const violet = light ? [98, 67, 240] : [124, 92, 255];
    const rgba = (c, a) => 'rgba(' + c[0] + ',' + c[1] + ',' + c[2] + ',' + a + ')';
    const tt = (now - this.t0) / 1000;
    if (!this.drag) this.lam0 += this.o.speed * (this.o.interactive && this.hover ? 0.15 : 1);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const cx = w / 2, cy = h / 2;
    // atmosphere glow
    const g1 = ctx.createRadialGradient(cx, cy, R * 0.85, cx, cy, R * 1.35);
    g1.addColorStop(0, rgba(accent, light ? 0.10 : 0.16)); g1.addColorStop(0.45, rgba(violet, light ? 0.05 : 0.08)); g1.addColorStop(1, 'rgba(0,0,0,0)');
    ctx.fillStyle = g1; ctx.beginPath(); ctx.arc(cx, cy, R * 1.35, 0, Math.PI * 2); ctx.fill();
    // sphere body
    const g2 = ctx.createRadialGradient(cx - R * 0.35, cy - R * 0.4, R * 0.1, cx, cy, R);
    if (light) { g2.addColorStop(0, '#ffffff'); g2.addColorStop(1, '#dfe7f3'); }
    else { g2.addColorStop(0, '#13203a'); g2.addColorStop(0.7, '#0a1222'); g2.addColorStop(1, '#060a14'); }
    ctx.fillStyle = g2; ctx.beginPath(); ctx.arc(cx, cy, R, 0, Math.PI * 2); ctx.fill();
    ctx.strokeStyle = rgba(accent, light ? 0.35 : 0.28); ctx.lineWidth = 1; ctx.stroke();
    // graticule
    ctx.strokeStyle = rgba(accent, light ? 0.10 : 0.07); ctx.lineWidth = 0.8;
    const line = pts => { ctx.beginPath(); let pen = false; for (const [lo, la] of pts) { const p = this.project(lo, la); if (p.z > 0) { if (pen) ctx.lineTo(p.x, p.y); else ctx.moveTo(p.x, p.y); pen = true; } else pen = false; } ctx.stroke(); };
    for (let lo = -180; lo < 180; lo += 20) { const pts = []; for (let la = -90; la <= 90; la += 4) pts.push([lo, la]); line(pts); }
    for (let la = -60; la <= 60; la += 20) { const pts = []; for (let lo = -180; lo <= 180; lo += 4) pts.push([lo, la]); line(pts); }
    // land / footprint dots
    const ds = Math.max(1.1, R / 190);
    for (const d of WORLD_DOTS) {
      const p = this.project(d[0], d[1]);
      if (p.z <= 0.02) continue;
      const a = (light ? 0.25 : 0.18) + d[2] * (light ? 0.17 : 0.2);
      ctx.fillStyle = d[2] === 3 ? rgba(accent, Math.min(1, a * p.z + 0.15)) : rgba(light ? [70, 95, 140] : [120, 160, 230], a * p.z);
      const s = ds * (d[2] === 3 ? 1.35 : 1);
      ctx.fillRect(p.x - s / 2, p.y - s / 2, s, s);
    }
    // scan sweep (rotating meridian band)
    const sweepLon = (tt * 40) % 360 - 180;
    ctx.strokeStyle = rgba(accent, light ? 0.22 : 0.16); ctx.lineWidth = 2;
    { const pts = []; for (let la = -88; la <= 88; la += 3) pts.push([sweepLon + this.lam0, la]); line(pts); }
    // arcs
    for (const arc of this.arcs) {
      const N = 40; let prev = null;
      const prog = ((tt * 0.35 + arc.off) % 1);
      for (let i = 0; i <= N; i++) {
        const s = slerp(arc.a, arc.b, i / N);
        const lift = 1 + Math.sin(Math.PI * i / N) * Math.min(0.35, s.om * 0.22);
        const p = this.project(s.lon, s.lat);
        const x = cx + (p.x - cx) * lift, y = cy + (p.y - cy) * lift;
        if (prev && p.z > 0.02 && prev.z > 0.02) {
          ctx.strokeStyle = rgba(arc.ghost ? violet : accent, (arc.ghost ? 0.22 : 0.36) * Math.min(1, p.z + 0.3));
          ctx.lineWidth = 1.1; ctx.beginPath(); ctx.moveTo(prev.x, prev.y); ctx.lineTo(x, y); ctx.stroke();
        }
        if (Math.abs(i / N - prog) < 0.5 / N && p.z > 0.02) {
          ctx.fillStyle = rgba(accent, 0.95); ctx.beginPath(); ctx.arc(x, y, 2.2, 0, Math.PI * 2); ctx.fill();
        }
        prev = { x, y, z: p.z };
      }
    }
    // exposure points
    let drawnLabels = 0;
    for (const pt of this.points) {
      const p = this.project(pt.lon, pt.lat);
      if (p.z <= 0) continue;
      const pulse = ((tt * 0.8 + pt.phase) % 1);
      ctx.strokeStyle = rgba(accent, (1 - pulse) * 0.6 * p.z); ctx.lineWidth = 1.2;
      ctx.beginPath(); ctx.arc(p.x, p.y, pt.r + pulse * pt.r * 2.2, 0, Math.PI * 2); ctx.stroke();
      const gg = ctx.createRadialGradient(p.x, p.y, 0, p.x, p.y, pt.r * 1.8);
      gg.addColorStop(0, rgba(accent, 0.95 * p.z)); gg.addColorStop(0.45, rgba(accent, 0.35 * p.z)); gg.addColorStop(1, rgba(accent, 0));
      ctx.fillStyle = gg; ctx.beginPath(); ctx.arc(p.x, p.y, pt.r * 1.8, 0, Math.PI * 2); ctx.fill();
      ctx.fillStyle = light ? '#ffffff' : '#eafffc'; ctx.beginPath(); ctx.arc(p.x, p.y, Math.max(1.6, pt.r * 0.28), 0, Math.PI * 2); ctx.fill();
      const isHovered = this.hover && this.hover.ref === pt;
      if (this.o.interactive && (isHovered || (pt.r > 7 && drawnLabels < 6))) {
        ctx.font = '600 11px ' + getComputedStyle(document.body).getPropertyValue('--mono');
        ctx.fillStyle = light ? 'rgba(14,22,40,.85)' : 'rgba(230,236,248,.9)';
        ctx.fillText((isHovered ? pt.label : (pt.shortLabel || pt.code)) + ' ' + fmtNum(pt.n), p.x + pt.r + 6, p.y + 4);
        if (!isHovered) drawnLabels++;
      }
    }
  };
  GlobeView.prototype.start = function () {
    if (this.running) return;
    this.running = true;
    const loop = now => { if (!this.running) return; this.frame(now); this.raf = requestAnimationFrame(loop); };
    this.raf = requestAnimationFrame(loop);
  };
  GlobeView.prototype.stop = function () { this.running = false; if (this.raf) cancelAnimationFrame(this.raf); };

  function pickGeoPoint(pt) {
    if (!pt) return;
    if (pt.city && pt.code) {
      applyFilter('city', pt.city, false, false, 'city=' + quoteCFS(pt.city) + ' && country=' + quoteCFS(pt.code));
    } else if (pt.city) {
      applyFilter('city', pt.city, false);
    } else if (pt.code) {
      applyFilter('country', pt.code, false);
    }
  }
  const Globe = {
    views: [], data: {}, geoPoints: [],
    init() {
      this.hero = new GlobeView($('hero-globe'), { speed: 0.05, tilt: -16 });
      this.dash = new GlobeView($('dash-globe'), { interactive: true, speed: 0.03, tilt: -20, onPick: pickGeoPoint });
      this.views = [this.hero, this.dash];
    },
    setData(countries, geoPoints) {
      this.data = countries || {};
      this.geoPoints = Array.isArray(geoPoints) ? geoPoints : [];
      for (const v of this.views) v.setData(this.data, this.geoPoints);
      renderGlobeLegend(this.data, this.geoPoints);
    },
    visibility() {
      if (!this.views.length) return;
      const hidden = document.hidden;
      const heroOn = !hidden && S.view === 'explore' && $('explore').classList.contains('hero-mode');
      const dashOn = !hidden && S.view === 'dash';
      if (heroOn) { this.hero.resize(); this.hero.start(); } else this.hero.stop();
      if (dashOn) { this.dash.resize(); this.dash.start(); } else this.dash.stop();
    }
  };
  function renderGlobeLegend(countries, geoPoints) {
    const box = $('globe-legend');
    box.textContent = '';
    const cityPts = Array.isArray(geoPoints) ? geoPoints.filter(p => p && p.city && p.count > 0).slice(0, 6) : [];
    if (cityPts.length) {
      for (const p of cityPts) {
        const cc = (p.country || '').toUpperCase();
        box.appendChild(el('div', { cls: 'gl-row', title: p.lat.toFixed(2) + ', ' + p.lon.toFixed(2), onClick: () => pickGeoPoint({ city: p.city, code: cc }) }, [
          el('i'), (cc ? flag(cc) + ' ' : '') + p.city + (cc ? ', ' + cc : ''), el('b', { text: fmtNum(p.count) })
        ]));
      }
      return;
    }
    for (const [k, v] of topEntries(countries, 6)) {
      box.appendChild(el('div', { cls: 'gl-row', onClick: () => applyFilter('country', k, false) }, [el('i'), flag(k) + ' ' + countryName(k), el('b', { text: fmtNum(v) })]));
    }
  }

  // =====================================================================
  // 9. Dashboard
  // =====================================================================
  function bars(boxId, obj, field, limit, crit) {
    const box = $(boxId);
    box.textContent = '';
    const items = topEntries(obj, limit || 10);
    if (!items.length) { box.appendChild(el('div', { cls: 'muted sm', text: t('no_data') })); return; }
    const max = items[0][1] || 1;
    const wrap = el('div', { cls: 'bars' });
    for (const [k, v] of items) {
      const fill = el('div', { cls: 'bar-f' + (crit ? ' crit' : ''), style: 'width:0%' });
      const label = field === 'country' ? flag(k) + ' ' + countryName(k) : k;
      wrap.appendChild(el('div', { cls: 'bar', title: field ? field + '="' + k + '"' : k, onClick: () => { if (field) applyFilter(field, k, false); } }, [
        el('div', { cls: 'bar-l', text: label }), el('div', { cls: 'bar-t' }, [fill]), el('div', { cls: 'bar-n', text: fmtNum(v) })
      ]));
      requestAnimationFrame(() => { fill.style.width = Math.max(2, Math.round(v / max * 100)) + '%'; });
    }
    box.appendChild(wrap);
  }
  function kpiCard(ic, label, value, sub, cls) {
    return el('div', { cls: 'kpi ' + (cls || '') }, [el('div', { cls: 'kpi-k' }, [ic, label]), el('div', { cls: 'kpi-v', text: value }), sub ? el('div', { cls: 'kpi-s', text: sub }) : null]);
  }
  function donut(boxId, risks) {
    const box = $(boxId);
    box.textContent = '';
    const total = RISK_ORDER.reduce((a, k) => a + (risks[k] || 0), 0);
    const s = svg('svg', { viewBox: '0 0 120 120' });
    const r = 46, C = 2 * Math.PI * r;
    s.appendChild(svg('circle', { cx: 60, cy: 60, r, fill: 'none', stroke: 'rgba(120,150,220,.1)', 'stroke-width': 13 }));
    let off = 0;
    for (const k of RISK_ORDER) {
      const v = risks[k] || 0;
      if (!v) continue;
      const len = v / (total || 1) * C;
      s.appendChild(svg('circle', { cx: 60, cy: 60, r, fill: 'none', stroke: RISK_COLOR[k], 'stroke-width': 13, 'stroke-dasharray': Math.max(0, len - 1.5) + ' ' + (C - len + 1.5), 'stroke-dashoffset': -off, transform: 'rotate(-90 60 60)', 'stroke-linecap': 'butt' }));
      off += len;
    }
    s.appendChild(svg('text', { x: 60, y: 60, 'text-anchor': 'middle', class: 'donut-center-v' }, [fmtNum(total)]));
    s.appendChild(svg('text', { x: 60, y: 76, 'text-anchor': 'middle', class: 'donut-center-k' }, [lang === 'zh' ? '已评级资产' : 'rated assets']));
    const legend = el('div', { cls: 'donut-legend' });
    for (const k of RISK_ORDER) {
      legend.appendChild(el('div', { cls: 'dl-row', onClick: () => applyFilter('risk', k, false) }, [el('i', { style: 'background:' + RISK_COLOR[k] }), k, el('b', { text: fmtNum(risks[k] || 0) })]));
    }
    append(box, [s, legend]);
  }
  async function loadDashboard() {
    const q = S.q || '';
    const chip = $('dash-q');
    chip.textContent = q;
    chip.classList.toggle('clearable', !!q);
    chip.title = q ? (lang === 'zh' ? '点击清除筛选，查看全局态势' : 'Click to clear scope (global view)') : '';
    const r = await api('/api/v1/stats' + (q ? '?q=' + encodeURIComponent(q) : ''));
    if (!r.ok) return;
    const s = r.data;
    const risks = s.risk_levels || {};
    const tlsN = Object.values(s.tls_lint || {}).reduce((a, b) => a + b, 0);
    const k = $('dash-kpis');
    k.textContent = '';
    append(k, [
      kpiCard(ICON.layers(), t('k_assets'), fmtNum(s.total_assets), s.backend ? 'backend · ' + s.backend : ''),
      kpiCard(ICON.bolt(), t('k_events'), fmtNum(s.total_events !== undefined ? s.total_events : (S.events.length || null)), ''),
      kpiCard(ICON.radar(), t('k_protos'), fmtNum(Object.keys(s.protocols || {}).length), ''),
      kpiCard(ICON.cpu(), t('k_prods'), fmtNum(Object.keys(s.products || {}).length), ''),
      kpiCard(ICON.bug(), t('k_cves'), fmtNum(Object.keys(s.cves || {}).length), ''),
      kpiCard(ICON.shield(), t('k_risk'), fmtNum((risks.critical || 0) + (risks.high || 0)), 'TLS · ' + fmtNum(tlsN), 'crit')
    ]);
    Globe.setData(s.countries || {}, s.geo_points || []);
    donut('dash-risk', risks);
    // transport split + clouds
    const tr = $('dash-transport');
    tr.textContent = '';
    const trans = s.transports || {};
    const tot = Object.values(trans).reduce((a, b) => a + b, 0) || 1;
    const colors = { tcp: 'var(--accent)', udp: 'var(--accent-2)' };
    const split = el('div', { cls: 'split' });
    const leg = el('div', { cls: 'donut-legend', style: 'flex-direction:row;gap:14px;margin-bottom:12px' });
    for (const [kk, v] of topEntries(trans, 4)) {
      split.appendChild(el('i', { style: 'width:' + (v / tot * 100) + '%;background:' + (colors[kk] || 'var(--accent-3)') }));
      leg.appendChild(el('div', { cls: 'dl-row', onClick: () => applyFilter('transport', kk, false) }, [el('i', { style: 'background:' + (colors[kk] || 'var(--accent-3)') }), kk.toUpperCase(), el('b', { text: fmtNum(v) })]));
    }
    append(tr, [split, leg, el('div', { id: 'chart-cloud' })]);
    bars('chart-cloud', s.cloud_providers, 'cloud', 5);
    bars('chart-proto', s.protocols, 'protocol', 10);
    bars('chart-prod', s.products, 'product', 10);
    bars('chart-cve', s.cves, 'cve', 10, true);
    bars('chart-country', s.countries, 'country', 10);
    bars('chart-tls', s.tls_lint, '', 10, true);
    bars('chart-os', s.tcp_os, 'tcp_os', 10);
    // latest events
    const er = await api('/api/v1/events');
    const box = $('dash-events');
    box.textContent = '';
    const evs = ((er.ok && er.data.events) || []).slice().sort((a, b) => String(b.observed_at || '').localeCompare(String(a.observed_at || ''))).slice(0, 8);
    if (!evs.length) { box.appendChild(el('div', { cls: 'muted sm', text: t('no_events') })); return; }
    for (const e of evs) {
      box.appendChild(el('div', { cls: 'es-row' }, [
        el('code', { text: fmtTime(e.observed_at) }),
        el('span', null, [pill(riskCls(e.severity || 'info'), e.severity || 'info')]),
        el('span', { cls: 'ep', text: (e.ip || '') + (e.port ? ':' + e.port : ''), onClick: () => e.ip && openDrawer({ ip: e.ip, port: e.port || 0, protocol: e.protocol || '' }, 'host') }),
        el('span', { cls: 'det', title: e.detail || '', text: (e.event_type || '') + ' · ' + (e.detail || '') })
      ]));
    }
  }

  // =====================================================================
  // 10. Asset / Host drawer
  // =====================================================================
  const DS = S.drawer;
  function viewHash() {
    if (S.view === 'explore') return '#/explore' + (S.q ? '?q=' + encodeURIComponent(S.q) : '');
    return '#/' + S.view;
  }
  function closeDrawer() {
    if (!$('drawer').classList.contains('open')) return;
    $('drawer').classList.remove('open'); $('drawer-bd').classList.remove('open');
    $('drawer').setAttribute('aria-hidden', 'true');
    setHashQuiet(viewHash());
  }
  function gauge(score, level) {
    const r = 30, C = 2 * Math.PI * r, v = Math.max(0, Math.min(100, score || 0));
    const s = svg('svg', { viewBox: '0 0 74 74' }, [
      svg('circle', { cx: 37, cy: 37, r, fill: 'none', stroke: 'rgba(120,150,220,.14)', 'stroke-width': 6 }),
      svg('circle', { cx: 37, cy: 37, r, fill: 'none', stroke: RISK_COLOR[level] || RISK_COLOR.info, 'stroke-width': 6, 'stroke-linecap': 'round', 'stroke-dasharray': (v / 100 * C) + ' ' + C })
    ]);
    return el('div', { cls: 'gauge', title: t('risk_score') }, [s, el('div', { cls: 'gauge-v' }, [el('b', { text: String(v), style: 'color:' + (RISK_COLOR[level] || 'inherit') }), el('span', { text: level || 'info' })])]);
  }
  function renderDrawerHead(rec, host) {
    const h = $('drawer-head');
    h.textContent = '';
    const g = (rec && rec.geo) || (host && host.geo) || {};
    const ipLine = el('div', { cls: 'dh-ip' }, [DS.ip, DS.port && DS.view !== 'host' ? el('small', { text: ':' + DS.port + '/' + ((rec && rec.transport) || 'tcp') + (rec && rec.protocol ? '  ' + rec.protocol : '') }) : null]);
    const sub = el('div', { cls: 'dh-sub' });
    if (g.country) sub.appendChild(el('span', null, [ICON.pin(), flag(g.country) + ' ' + countryName(g.country) + (g.city ? ' · ' + g.city : '')]));
    if (g.asn || g.org) sub.appendChild(el('span', null, [ICON.net(), [g.asn, g.org].filter(Boolean).join(' · ')]));
    if (g.cloud_provider) sub.appendChild(el('span', null, [ICON.cloud(), g.cloud_provider]));
    if (rec && rec.tcp && rec.tcp.os_guess) sub.appendChild(el('span', null, [ICON.cpu(), rec.tcp.os_guess]));
    if (rec && rec.probed_at) sub.appendChild(el('span', null, [ICON.clock(), fmtTime(rec.probed_at)]));
    const score = DS.view === 'host' && host ? host.max_risk_score : (rec && rec.risk ? rec.risk.score : (host ? host.max_risk_score : 0));
    const level = DS.view === 'host' && host ? host.max_risk_level : (rec && rec.risk ? rec.risk.level : (host ? host.max_risk_level : 'info'));
    const right = el('div', { cls: 'dh-right' }, [
      gauge(score, level),
      el('button', { type: 'button', cls: 'btn sm ghost', text: lang === 'zh' ? '复制 IP' : 'Copy IP', onClick: () => copyText(DS.ip) }),
      el('button', { type: 'button', cls: 'btn sm ghost', text: lang === 'zh' ? '检索此 IP' : 'Search IP', onClick: () => applyFilter('ip', DS.ip, false) }),
      el('button', { type: 'button', cls: 'icon-btn', text: '✕', title: 'Esc', onClick: closeDrawer })
    ]);
    append(h, [el('div', null, [ipLine, sub]), right]);
  }

  async function openDrawer(rec, view) {
    const hasDom = !!(rec.http && rec.http.dom_simhash), hasIcon = !!(rec.http && rec.http.favicon_phash);
    Object.assign(DS, { rec: rec.probed_at ? rec : null, ip: rec.ip || '', port: rec.port || 0, trail: [], simField: hasDom ? 'dom' : (hasIcon ? 'icon' : 'dom'), simDist: 6, simHash: '', host: null });
    $('drawer').classList.add('open'); $('drawer-bd').classList.add('open'); $('drawer').setAttribute('aria-hidden', 'false');
    setHashQuiet('#/host/' + encodeURIComponent(DS.ip));
    switchDrawer(view || 'overview');
    if (!DS.rec && DS.ip) {
      const host = await fetchHost();
      if (host && DS.port) DS.rec = (host.services || []).find(s => s.port === DS.port) || null;
      if (DS.view === 'overview') switchDrawer('overview');
      else renderDrawerHead(DS.rec, host);
    }
  }
  async function fetchHost() {
    if (DS.host && DS.host.ip === DS.ip) return DS.host;
    const r = await api('/api/v1/host/' + encodeURIComponent(DS.ip));
    if (!r.ok) return null;
    DS.host = r.data;
    return DS.host;
  }
  async function switchDrawer(view) {
    DS.view = view;
    document.querySelectorAll('#drawer-tabs button').forEach(b => b.classList.toggle('active', b.dataset.dv === view));
    renderDrawerHead(DS.rec, DS.host);
    const box = $('drawer-body');
    box.textContent = '';
    box.appendChild(el('div', { cls: 'skel', style: 'height:220px' }));
    if (view === 'overview') { box.textContent = ''; if (DS.rec) box.appendChild(serviceDetail(DS.rec)); else if (!DS.ip) box.appendChild(emptyBlock(t('no_data'))); else box.appendChild(el('div', { cls: 'skel', style: 'height:220px' })); return; }
    if (view === 'host') return renderHost(box);
    if (view === 'entity') { DS.trail = []; return renderEntity(box, { ip: DS.ip }); }
    if (view === 'history') return renderHistory(box);
    if (view === 'similar') return renderSimilar(box);
    if (view === 'raw') {
      box.textContent = '';
      const obj = DS.rec || DS.host || {};
      const txt = JSON.stringify(obj, null, 2);
      append(box, [el('div', { cls: 'rs-bar' }, [el('span', { cls: 'muted sm', text: 'AssetRecord JSON · ' + fmtNum(txt.length) + ' bytes' }), el('button', { type: 'button', cls: 'btn sm', text: lang === 'zh' ? '复制 JSON' : 'Copy JSON', onClick: () => copyText(txt) })]), el('pre', { cls: 'code-block', style: 'max-height:none', text: txt })]);
    }
  }

  function kvCard(title, ic, rows, span2) {
    const valid = rows.filter(r => r && r[1] !== undefined && r[1] !== null && r[1] !== '' && !(Array.isArray(r[1]) && !r[1].length));
    if (!valid.length) return null;
    const tb = el('tbody');
    for (const [k, v] of valid) {
      const vd = el('td', { cls: 'v' });
      if (v instanceof Node) vd.appendChild(v);
      else if (Array.isArray(v)) append(vd, v);
      else vd.appendChild(el('code', { text: String(v) }));
      tb.appendChild(el('tr', null, [el('td', { cls: 'k', text: k }), vd]));
    }
    return el('div', { cls: 'ic' + (span2 ? ' span2' : '') }, [el('h4', null, [ic, title]), el('table', { cls: 'kv' }, [tb])]);
  }
  const F = (field, value, label) => codeLink(label || value, () => applyFilter(field, value, false), field + '="' + value + '"');

  function serviceDetail(rec) {
    const grid = el('div', { cls: 'info-grid' });
    const add = c => { if (c) grid.appendChild(c); };
    const lv = (rec.risk && rec.risk.level) || 'info';
    add(kvCard(t('c_endpoint'), ICON.radar(), [
      ['Endpoint', (rec.ip || '') + ':' + rec.port + '/' + (rec.transport || 'tcp')],
      ['Protocol', rec.protocol ? F('protocol', rec.protocol) : ''],
      ['SNI / Host', rec.sni ? F('sni', rec.sni) : ''],
      [t('risk_score'), [pill(riskCls(lv), lv + ' · ' + ((rec.risk && rec.risk.score) || 0) + '/100', { onClick: () => applyFilter('risk', lv) })].concat(((rec.risk && rec.risk.findings) || []).map(f => pill('p-med', f)))],
      ['Tags', (rec.tags || []).map(x => pill('p-info', x, { onClick: () => applyFilter('tag', x) }))],
      ['Entity', rec.entity_id ? pill('p-violet', rec.entity_id, { onClick: () => applyFilter('entity_id', rec.entity_id) }) : ''],
      ['Vantage', rec.vantage_id],
      ['Honeypot', (rec.is_honeypot || rec.suspect_fake) ? (rec.honeypot_reason || 'suspect') + (rec.is_junk_page ? ' (junk)' : '') : ''],
      ['Probed', fmtTime(rec.probed_at)]
    ]));
    const geoRows = [];
    if (rec.geo) {
      const g = rec.geo;
      geoRows.push(['Location', [flag(g.country), countryName(g.country), g.region, g.city].filter(Boolean).join(' ')]);
      if (g.location && typeof g.location.lat === 'number' && typeof g.location.lon === 'number') {
        geoRows.push(['Coords', g.location.lat.toFixed(4) + ', ' + g.location.lon.toFixed(4) + (g.accuracy_radius ? ' (±' + g.accuracy_radius + ' km)' : '')]);
      }
      geoRows.push(['ASN / Org', g.asn ? [F('asn', g.asn), g.org ? ' · ' + g.org : ''] : g.org]);
      if (g.cloud_provider) geoRows.push(['Cloud', F('cloud', g.cloud_provider)]);
      if (g.is_cdn) geoRows.push(['CDN', 'true']);
      if (g.is_private) geoRows.push(['Scope', 'RFC1918 / private']);
    }
    if (rec.tcp) {
      const tc = rec.tcp;
      geoRows.push(['Passive OS', tc.os_guess ? F('tcp_os', tc.os_guess) : '']);
      geoRows.push(['JA4TS', tc.ja4ts ? F('ja4ts', tc.ja4ts) : '']);
      geoRows.push(['SYN-ACK', 'TTL=' + tc.ttl + ' DF=' + !!tc.df + ' Win=' + tc.window + ' MSS=' + tc.mss + ' WS=' + tc.wscale]);
      if (tc.is_tarpit) geoRows.push(['Tarpit', pill('p-crit', 'tiny window tarpit')]);
    }
    add(kvCard(t('c_geo'), ICON.globe(), geoRows));
    if ((rec.fingerprints || []).length || (rec.vulns || []).length || (rec.cpes || []).length) {
      const cves = el('div');
      for (const v of (rec.vulns || [])) {
        cves.appendChild(el('div', { style: 'margin:3px 0' }, [
          pill(riskCls(v.severity), v.cve + ' · CVSS ' + v.cvss, { onClick: () => applyFilter('cve', v.cve) }),
          v.kev ? pill('p-high', 'CISA KEV', { onClick: () => applyFilter('kev', 'true') }) : null,
          v.ransomware_use ? pill('p-crit', 'Ransomware') : null,
          el('span', { cls: 'muted sm', text: ' ' + (v.cwe ? '[' + v.cwe + '] ' : '') + (v.summary || v.cpe || '') })
        ]));
      }
      add(kvCard(t('c_fp'), ICON.layers(), [
        ['Fingerprints', (rec.fingerprints || []).map(f => pill('p-blue', f.product + (f.version ? ' ' + f.version : '') + (f.category ? ' · ' + f.category : ''), { onClick: () => applyFilter('product', f.product), title: f.cpe || f.rule_id || '' }))],
        ['CPE', (rec.cpes || []).map(c => el('div', null, [F('cpe', c)]))],
        ['CVE', (rec.vulns || []).length ? cves : '']
      ], true));
    }
    if (rec.tls) {
      const tl = rec.tls;
      const lints = [].concat((tl.lint_errors || []).map(e => pill('p-crit', e)), (tl.lint_warnings || []).map(w => pill('p-med', w)));
      const exp = tl.expired ? pill('p-crit', 'EXPIRED') : (tl.expiring_days ? pill(tl.expiring_days <= 30 ? 'p-med' : 'p-green', tl.expiring_days + (lang === 'zh' ? ' 天' : ' days')) : null);
      add(kvCard(t('c_tls'), ICON.lock(), [
        ['Version / Cipher', (tl.version || '—') + ' · ' + (tl.cipher_suite || '—') + (tl.alpn ? ' · ALPN ' + tl.alpn : '')],
        ['JA4S', tl.ja4s ? F('ja4s', tl.ja4s) : ''],
        ['JARM', tl.jarm && !/^0+$/.test(tl.jarm) ? F('jarm', tl.jarm) : ''],
        ['Subject', tl.subject], ['Issuer', tl.issuer],
        ['Trust', [tl.trusted_ca ? pill('p-green', 'trusted') : pill('p-med', 'untrusted'), tl.self_signed ? pill('p-high', 'self-signed') : null, tl.hostname_mismatch ? pill('p-med', 'hostname mismatch') : null]],
        ['Key', tl.key_algorithm ? tl.key_algorithm + (tl.key_bits ? ' ' + tl.key_bits + '-bit' : '') + (tl.signature_algorithm ? ' · ' + tl.signature_algorithm : '') : ''],
        ['Validity', tl.not_after ? [fmtTime(tl.not_before) + ' → ' + fmtTime(tl.not_after) + ' ', exp] : ''],
        ['SANs', (tl.sans || []).slice(0, 20).join(', ') + ((tl.sans || []).length > 20 ? ' (+' + (tl.sans.length - 20) + ')' : '')],
        ['SPKI SHA-256', tl.spki_sha256], ['Cert SHA-256', tl.cert_sha256],
        ['ZLint', lints]
      ], true));
    }
    if (rec.http) {
      const h = rec.http;
      const card = kvCard(t('c_http'), ICON.globe(), [
        ['Status / Server', (h.status_code || '—') + (h.server ? ' · ' + h.server : '')],
        ['Title', h.title ? F('title', h.title) : ''],
        ['Final URL', h.final_url],
        ['ICP', h.icp ? F('icp', h.icp) : ''],
        ['WAF / CDN', [h.waf ? pill('p-high', 'WAF ' + h.waf) : null, h.cdn ? pill('p-cyan', 'CDN ' + h.cdn) : null].filter(Boolean)],
        ['Favicon', [h.favicon_hash ? F('icon_hash', h.favicon_hash, 'mmh3 ' + h.favicon_hash) : null, h.favicon_phash ? el('span', null, ['  ', F('similar_icon', h.favicon_phash, 'phash ' + h.favicon_phash)]) : null].filter(Boolean)],
        ['DOM SimHash', h.dom_simhash ? F('similar_dom', h.dom_simhash) : ''],
        ['Redirects', (h.redirect_chain || []).join(' → ')],
        ['JS paths', (h.js_paths || []).slice(0, 10).join(', ')]
      ], true);
      if (card) {
        if (h.headers && Object.keys(h.headers).length) card.appendChild(el('details', { open: true }, [el('summary', { text: 'Response headers (' + Object.keys(h.headers).length + ')' }), el('pre', { text: Object.entries(h.headers).map(([k, v]) => k + ': ' + v).join('\n') })]));
        if (h.body_preview) card.appendChild(el('details', null, [el('summary', { text: 'Body preview' }), el('pre', { text: h.body_preview })]));
        add(card);
      }
    }
    if (rec.ssh) {
      const s = rec.ssh;
      add(kvCard(t('c_ssh'), ICON.key(), [
        ['Version', s.protocol_version], ['HASSH', s.hassh ? F('hassh', s.hassh) : ''],
        ['Host key', s.host_key_sha256 ? F('ssh_host_key', s.host_key_sha256, (s.host_key_type ? s.host_key_type + ' ' : '') + s.host_key_sha256) : ''],
        ['KEX', (s.kex_algorithms || []).slice(0, 6).join(', ')], ['Ciphers', (s.ciphers || []).slice(0, 6).join(', ')]
      ]));
    }
    if (rec.smb) {
      const m = rec.smb;
      add(kvCard(t('c_smb'), ICON.shield(), [
        ['Dialect', (m.dialect || '—') + ' · signing ' + (m.signing_required ? 'required' : (m.signing_enabled ? 'enabled' : 'disabled'))],
        ['DNS', [m.dns_domain, m.dns_computer].filter(Boolean).join(' / ')], ['NetBIOS', [m.netbios_domain, m.netbios_computer].filter(Boolean).join(' / ')], ['OS', m.os_version]
      ]));
    }
    if (rec.ics) {
      const c = rec.ics;
      add(kvCard(t('c_ics'), ICON.cpu(), [
        ['Vendor / Product', [c.vendor, c.product_name].filter(Boolean).join(' · ')], ['Model / Module', [c.model, c.module].filter(Boolean).join(' · ')],
        ['Firmware / Serial', [c.firmware_version, c.serial_number].filter(Boolean).join(' · ')], ['Plant / System', [c.plant_id, c.system_name].filter(Boolean).join(' · ')]
      ]));
    }
    const meta = [];
    if (rec.metadata) for (const [k, v] of Object.entries(rec.metadata)) meta.push([k, v]);
    const mc = kvCard(t('c_meta'), ICON.term(), meta, true);
    if (rec.banner) {
      const bc = mc || el('div', { cls: 'ic span2' }, [el('h4', null, [ICON.term(), t('c_meta')])]);
      bc.appendChild(el('pre', { cls: 'code-block', text: rec.banner }));
      add(bc);
    } else add(mc);
    return grid;
  }

  async function renderHost(box) {
    const h = await fetchHost();
    if (DS.view !== 'host') return;
    box.textContent = '';
    if (!h) { box.appendChild(emptyBlock(lang === 'zh' ? '主机不存在或无权访问' : 'Host not found')); return; }
    renderDrawerHead(DS.rec, h);
    const svcs = h.services || [];
    append(box, el('div', { cls: 'host-summary' }, [
      el('div', { cls: 'hs' }, [el('b', { text: fmtNum((h.open_tcp_ports || []).length + (h.open_udp_ports || []).length) }), el('span', { text: t('open_ports') + ' · TCP ' + (h.open_tcp_ports || []).length + ' / UDP ' + (h.open_udp_ports || []).length })]),
      el('div', { cls: 'hs' }, [el('b', { text: fmtNum(svcs.length) }), el('span', { text: t('services') })]),
      el('div', { cls: 'hs' }, [el('b', { text: fmtNum((h.products || []).length) }), el('span', { text: t('k_prods') })]),
      el('div', { cls: 'hs' }, [el('b', { text: fmtNum((h.vulns || []).length), style: (h.vulns || []).length ? 'color:var(--crit)' : '' }), el('span', { text: t('vulns') })])
    ]));
    if ((h.vulns || []).length || (h.products || []).length) {
      const prods = h.products || [];
      const prodBox = el('div', null, [el('span', { cls: 'rc-sec-k', text: t('sec_prod') })]);
      const showProds = n => {
        while (prodBox.childNodes.length > 1) prodBox.removeChild(prodBox.lastChild);
        for (const p of prods.slice(0, n)) prodBox.appendChild(pill('p-blue', p, { onClick: () => applyFilter('product', p) }));
        if (prods.length > n) prodBox.appendChild(el('span', { cls: 'more-toggle', text: '+' + (prods.length - n) + (lang === 'zh' ? ' 展开' : ' more'), onClick: () => showProds(prods.length) }));
      };
      showProds(24);
      append(box, el('div', { cls: 'ic', style: 'margin-bottom:14px' }, [
        prods.length ? prodBox : null,
        (h.vulns || []).length ? el('div', { style: 'margin-top:6px' }, [el('span', { cls: 'rc-sec-k', text: t('sec_cve') })].concat((h.vulns || []).map(v => pill(riskCls(v.severity), v.cve + ' · ' + v.cvss, { onClick: () => applyFilter('cve', v.cve) })))) : null
      ]));
    }
    const vr = await api('/api/v1/vantages/diff?ip=' + encodeURIComponent(DS.ip));
    if (DS.view !== 'host') return;
    if (vr.ok && (vr.data.vantage_count || 0) > 0) {
      const vd = vr.data;
      const rows = [['Vantages', (vd.vantages || []).join(', ') + ' (' + vd.vantage_count + ')'], ['Status', pill(vd.consistent ? 'p-green' : 'p-high', vd.consistent ? 'consistent' : (vd.discrepancies || []).length + ' discrepancies')]];
      for (const d of (vd.discrepancies || []).slice(0, 6)) rows.push([d.port + '/' + d.transport + ' ' + d.field, Object.entries(d.by_vantage || {}).map(([k, v]) => k + '=' + v).join(' | ')]);
      const c = kvCard(t('c_vantage'), ICON.radar(), rows, true);
      if (c) { c.style.marginBottom = '14px'; box.appendChild(c); }
    }
    const layout = el('div', { cls: 'host-layout' });
    const rail = el('div', { cls: 'port-rail' });
    const detail = el('div');
    const select = (svc, item) => {
      rail.querySelectorAll('.pr-item').forEach(n => n.classList.remove('active'));
      item.classList.add('active');
      detail.textContent = '';
      detail.appendChild(serviceDetail(svc));
    };
    const sorted = svcs.slice().sort((a, b) => (a.transport || '').localeCompare(b.transport || '') || a.port - b.port);
    let first = null;
    for (const svc of sorted) {
      const lv = (svc.risk && svc.risk.level) || 'info';
      const item = el('div', { cls: 'pr-item', title: (svc.http && svc.http.title) || svc.banner || '' }, [
        el('span', { cls: 'pr-port', text: svc.port + '/' + (svc.transport === 'udp' ? 'u' : 't') }),
        el('span', { cls: 'pr-proto', text: svc.protocol || '—' }),
        el('i', { cls: 'pr-risk', style: 'background:' + RISK_COLOR[lv] })
      ]);
      item.addEventListener('click', () => select(svc, item));
      rail.appendChild(item);
      if (!first || svc.port === DS.port) first = [svc, item];
    }
    append(layout, [rail, detail]);
    box.appendChild(layout);
    if (first) select(first[0], first[1]);
  }

  // ---- Entity attribution graph ----
  const KIND_COLOR = ['#2ee6d6', '#7c5cff', '#3b9cff', '#ff8a3d', '#3ddc97', '#f5c542', '#ff4d6d'];
  function kindColor(kind) { let h = 0; for (const ch of String(kind)) h = (h * 31 + ch.charCodeAt(0)) >>> 0; return KIND_COLOR[h % KIND_COLOR.length]; }
  function entityGraph(d, seedLabel, onPivot, onIP) {
    const W = 900, H = 430, cx = W / 2, cy = H / 2;
    const s = svg('svg', { viewBox: '0 0 ' + W + ' ' + H, preserveAspectRatio: 'xMidYMid meet' });
    const cl = d.cluster || {};
    const pivots = (d.pivots || cl.top_pivots || []).slice(0, 14);
    const ips = (cl.unique_ips || []).slice(0, 18);
    s.appendChild(svg('circle', { cx, cy, r: 120, class: 'g-ring' }));
    s.appendChild(svg('circle', { cx, cy, r: 195, class: 'g-ring' }));
    const nodes = [];
    pivots.forEach((pv, i) => {
      const a = (i / Math.max(pivots.length, 1)) * Math.PI * 2 - Math.PI / 2;
      const attr = String(pv.attr || '');
      const short = attr.length > 22 ? attr.slice(0, 20) + '…' : attr;
      nodes.push({ x: cx + Math.cos(a) * 120 * 1.55, y: cy + Math.sin(a) * 120 * 0.86, a, r: 7 + Math.min(10, (pv.score || 0) * 1.4), color: kindColor(pv.kind), label: short, pv });
    });
    ips.forEach((ip, i) => {
      const a = (i / Math.max(ips.length, 1)) * Math.PI * 2 - Math.PI / 2 + 0.2;
      nodes.push({ x: cx + Math.cos(a) * 195 * 1.55 * 0.92, y: cy + Math.sin(a) * 195 * 0.92, a, r: 6, color: '#8cc4ff', label: ip, ip });
    });
    for (const n of nodes) s.appendChild(svg('line', { x1: cx, y1: cy, x2: n.x, y2: n.y, class: 'g-edge', 'stroke-opacity': n.ip ? 0.5 : 0.9 }));
    const center = svg('g', { class: 'g-node' }, [
      svg('circle', { cx, cy, r: 24, fill: 'rgba(46,230,214,.15)', stroke: '#2ee6d6', 'stroke-width': 2 }),
      svg('circle', { cx, cy, r: 7, fill: '#2ee6d6' }),
      svg('text', { x: cx, y: cy + 42, 'text-anchor': 'middle' }, [seedLabel])
    ]);
    s.appendChild(center);
    for (const n of nodes) {
      // Place labels radially outside the node so neighbouring labels don't collide.
      const cosA = Math.cos(n.a), sinA = Math.sin(n.a);
      const anchor = Math.abs(cosA) < 0.3 ? 'middle' : (cosA > 0 ? 'start' : 'end');
      const lx = n.x + cosA * (n.r + 6), ly = n.y + sinA * (n.r + 6) + (Math.abs(cosA) < 0.3 ? (sinA > 0 ? 10 : -4) : 4);
      const g = svg('g', { class: 'g-node' }, [
        svg('title', null, [n.pv ? (n.pv.kind + ' · ' + n.pv.attr + ' · score ' + n.pv.score + ' · shared ' + (n.pv.shared_by || n.pv.df || 0)) : n.ip]),
        svg('circle', { cx: n.x, cy: n.y, r: n.r, fill: n.color, 'fill-opacity': n.ip ? 0.35 : 0.25, stroke: n.color, 'stroke-width': 1.6 }),
        svg('text', { x: lx, y: ly, 'text-anchor': anchor }, [n.label])
      ]);
      g.addEventListener('click', () => { if (n.pv) onPivot(n.pv.attr); else onIP(n.ip); });
      s.appendChild(g);
    }
    return el('div', { cls: 'graph-box' }, [s]);
  }
  async function renderEntity(box, target) {
    const qs = target.attr ? '?attr=' + encodeURIComponent(target.attr) : '?ip=' + encodeURIComponent(target.ip || DS.ip);
    const r = await api('/api/v1/graph/pivot' + qs);
    if (DS.view !== 'entity') return;
    box.textContent = '';
    if (!r.ok) { box.appendChild(emptyBlock('Graph pivot error', errOf(r))); return; }
    const d = r.data;
    const label = target.attr ? String(target.attr).slice(0, 34) : (target.ip || DS.ip);
    if (!DS.trail.length || DS.trail[DS.trail.length - 1].label !== label) { DS.trail.push({ label, target }); if (DS.trail.length > 8) DS.trail.shift(); }
    if (DS.trail.length > 1) {
      const tr = el('div', { cls: 'trail' }, [lang === 'zh' ? '下钻路径：' : 'Pivot trail:']);
      DS.trail.forEach((st, i) => {
        if (i) tr.appendChild(document.createTextNode('→'));
        tr.appendChild(pill('p-cyan', st.label, { onClick: () => { DS.trail = DS.trail.slice(0, i); renderEntity(box, st.target); } }));
      });
      box.appendChild(tr);
    }
    const cl = d.cluster || {};
    box.appendChild(el('div', { cls: 'host-summary' }, [
      el('div', { cls: 'hs' }, [el('b', { text: d.entity_id || '—', style: 'font-size:14px' }), el('span', { text: 'Entity cluster' })]),
      el('div', { cls: 'hs' }, [el('b', { text: fmtNum(cl.size || 0) }), el('span', { text: lang === 'zh' ? '簇内资产' : 'assets in cluster' })]),
      el('div', { cls: 'hs' }, [el('b', { text: fmtNum((cl.unique_ips || []).length) }), el('span', { text: lang === 'zh' ? '关联 IP' : 'linked IPs' })]),
      el('div', { cls: 'hs' }, [el('b', { text: fmtNum(d.total_nodes || 0) }), el('span', { text: lang === 'zh' ? '语料图节点' : 'corpus nodes' })])
    ]));
    const pivots = d.pivots || cl.top_pivots || [];
    if (pivots.length || (cl.unique_ips || []).length) {
      box.appendChild(entityGraph(d, label, attr => renderEntity(box, { attr }), ip => applyFilter('ip', ip, false)));
    } else box.appendChild(emptyBlock(t('graph_none')));
    if (pivots.length) {
      box.appendChild(el('div', { cls: 'section-h' }, [el('h3', { text: t('graph_signals') })]));
      const tb = el('tbody');
      for (const pv of pivots) {
        tb.appendChild(el('tr', null, [
          el('td', null, [el('span', { cls: 'pill', style: 'color:' + kindColor(pv.kind) + ';border-color:' + kindColor(pv.kind) + '55', text: pv.kind || '—' })]),
          el('td', null, [el('code', { text: pv.attr || '—' })]),
          el('td', { text: String(pv.shared_by || pv.df || 0) }), el('td', { text: String(pv.idf || 0) }),
          el('td', null, [pill((pv.score || 0) >= 4.5 ? 'p-green' : 'p-info', String(pv.score || 0))]),
          el('td', null, [el('button', { type: 'button', cls: 'btn xs', text: t('pivot'), onClick: () => renderEntity(box, { attr: pv.attr }) })])
        ]));
      }
      box.appendChild(el('div', { cls: 'table-wrap' }, [el('table', { cls: 'tbl' }, [el('thead', null, [el('tr', null, ['Kind', 'Attribute', 'DF', 'IDF', 'Score', ''].map(x => el('th', { text: x })))]), tb])]));
    }
    if ((cl.assets || []).length) {
      box.appendChild(el('div', { cls: 'section-h' }, [el('h3', { text: t('graph_members') + ' (' + cl.assets.length + ')' })]));
      const tb = el('tbody');
      for (const a of cl.assets) tb.appendChild(tableRow(a));
      box.appendChild(el('div', { cls: 'table-wrap' }, [el('table', { cls: 'tbl' }, [tb])]));
    }
  }

  async function renderHistory(box) {
    const r = await api('/api/v1/history/' + encodeURIComponent(DS.ip) + (DS.port ? '?port=' + DS.port : ''));
    if (DS.view !== 'history') return;
    box.textContent = '';
    if (!r.ok) { box.appendChild(emptyBlock('History error', errOf(r))); return; }
    const d = r.data, snaps = d.snapshots || [], diffs = d.diffs || [];
    box.appendChild(el('div', { cls: 'host-summary' }, [
      el('div', { cls: 'hs' }, [el('b', { text: fmtNum(d.count !== undefined ? d.count : snaps.length) }), el('span', { text: t('hist_snaps') })]),
      el('div', { cls: 'hs' }, [el('b', { text: fmtNum(diffs.length) }), el('span', { text: t('hist_diffs') })]),
      el('div', { cls: 'hs' }, [el('b', { text: snaps.length ? relTime(snaps[0].probed_at) : '—', style: 'font-size:15px' }), el('span', { text: lang === 'zh' ? '首次发现' : 'first seen' })]),
      el('div', { cls: 'hs' }, [el('b', { text: snaps.length ? relTime(snaps[snaps.length - 1].probed_at) : '—', style: 'font-size:15px' }), el('span', { text: lang === 'zh' ? '最近探测' : 'last seen' })])
    ]));
    if (!diffs.length) box.appendChild(emptyBlock(t('hist_none')));
    else {
      const tl = el('div', { cls: 'hist' });
      for (const df of diffs.slice().reverse()) {
        const item = el('div', { cls: 'hist-item' }, [el('div', { cls: 'hist-h' }, [el('span', { text: df.asset_key || '' }), el('span', { text: fmtTime(df.from) + '  →  ' + fmtTime(df.to) })])]);
        for (const ch of (df.changes || [])) item.appendChild(el('div', { cls: 'diff' }, [el('b', { text: ch.field }), el('span', { cls: 'old', text: ch.old || '∅' }), el('span', { cls: 'new', text: ch.new || '∅' })]));
        tl.appendChild(item);
      }
      box.appendChild(tl);
    }
    if (snaps.length) {
      box.appendChild(el('div', { cls: 'section-h' }, [el('h3', { text: (lang === 'zh' ? '快照记录' : 'Snapshots') + ' (' + snaps.length + ')' })]));
      const tb = el('tbody');
      for (const sn of snaps.slice().reverse()) {
        const lv = (sn.risk && sn.risk.level) || 'info';
        tb.appendChild(el('tr', { cls: 'click', onClick: () => { DS.rec = sn; switchDrawer('overview'); } }, [
          el('td', null, [el('code', { text: fmtTime(sn.probed_at) })]), el('td', { cls: 'td-ep', text: sn.port + '/' + (sn.transport || 'tcp') }),
          el('td', { text: sn.protocol || '—' }), el('td', { text: (sn.http && sn.http.title) || (sn.banner || '').slice(0, 70) || '—' }),
          el('td', null, [pill(riskCls(lv), lv)]), el('td', null, [el('code', { text: (sn.state_hash || '—').slice(0, 14) })])
        ]));
      }
      box.appendChild(el('div', { cls: 'table-wrap' }, [el('table', { cls: 'tbl' }, [tb])]));
    }
  }

  async function renderSimilar(box) {
    box.textContent = '';
    const fsel = el('select', null, [el('option', { value: 'dom', text: 'DOM SimHash' }), el('option', { value: 'icon', text: 'Favicon pHash' })]);
    fsel.value = DS.simField;
    const dsel = el('select', null, [0, 2, 4, 6, 8, 12, 16, 24].map(d => el('option', { value: String(d), text: '≤ ' + d })));
    dsel.value = String(DS.simDist);
    const hin = el('input', { value: DS.simHash, placeholder: '16-hex hash override', style: 'width:220px' });
    const run = el('button', { type: 'button', cls: 'btn sm primary', text: t('sim_run'), onClick: () => { DS.simField = fsel.value; DS.simDist = parseInt(dsel.value, 10) || 0; DS.simHash = hin.value.trim(); renderSimilar(box); } });
    box.appendChild(el('div', { cls: 'sim-ctrl' }, [el('span', { cls: 'muted sm', text: t('sim_dim') }), fsel, el('span', { cls: 'muted sm', text: t('sim_dist') }), dsel, hin, run]));
    const out = el('div', null, [el('div', { cls: 'skel', style: 'height:160px' })]);
    box.appendChild(out);
    let qs = '?max_dist=' + DS.simDist + '&limit=50';
    qs += DS.simHash ? (DS.simField === 'icon' ? '&icon_phash=' : '&dom_simhash=') + encodeURIComponent(DS.simHash) : '&ip=' + encodeURIComponent(DS.ip) + (DS.port ? '&port=' + DS.port : '') + '&field=' + DS.simField;
    const r = await api('/api/v1/similar' + qs);
    if (DS.view !== 'similar') return;
    out.textContent = '';
    if (!r.ok) { out.appendChild(emptyBlock(lang === 'zh' ? '当前维度没有可用的 SimHash / pHash' : 'No SimHash / pHash for this dimension', errOf(r))); return; }
    const d = r.data;
    out.appendChild(el('div', { cls: 'ic', style: 'margin-bottom:12px' }, [
      el('div', { cls: 'rc-kv' }, [el('span', { cls: 'rc-sec-k', text: d.field || '' }), el('code', { text: d.hash || '—' }), '   bands ' + (d.bands || []).join(',') + '   matches ' + (d.total || 0) + '   ',
        d.hash ? el('button', { type: 'button', cls: 'btn xs', text: lang === 'zh' ? '以此检索' : 'Search with it', onClick: () => applyFilter(d.field === 'icon_phash' ? 'similar_icon' : 'similar_dom', d.hash, false) }) : null])
    ]));
    const items = d.results || [];
    if (!items.length) { out.appendChild(emptyBlock(t('sim_none'))); return; }
    const tb = el('tbody');
    for (const m of items) {
      const a = m.asset || {};
      const cls = m.distance === 0 ? 'p-green' : (m.distance <= 3 ? 'p-blue' : 'p-med');
      tb.appendChild(el('tr', { cls: 'click', onClick: () => openDrawer(a, 'overview') }, [
        el('td', null, [el('span', { cls: 'dist ' + cls, text: String(m.distance) })]), el('td', { cls: 'td-ep', text: (a.ip || '') + ':' + (a.port || '') }),
        el('td', { text: a.protocol || '—' }), el('td', { text: (a.http && a.http.title) || '—' }),
        el('td', null, [el('code', { text: d.field === 'icon_phash' ? ((a.http && a.http.favicon_phash) || '—') : ((a.http && a.http.dom_simhash) || '—') })])
      ]));
    }
    out.appendChild(el('div', { cls: 'table-wrap' }, [el('table', { cls: 'tbl' }, [el('thead', null, [el('tr', null, ['Δ', 'Endpoint', 'Protocol', 'Title', 'Hash'].map(x => el('th', { text: x })))]), tb])]));
  }

  // =====================================================================
  // 11. Tasks & schedules
  // =====================================================================
  const PORT_PRESETS = ['top100', 'top1000', 'web', 'db', 'ics', '1-1024', '22,80,443,3306,6379,8080'];
  function buildPresets() {
    const box = $('t-port-presets');
    box.textContent = '';
    for (const p of PORT_PRESETS) {
      box.appendChild(el('button', { type: 'button', cls: 'preset' + ($('t-ports').value === p ? ' active' : ''), text: p, onClick: () => { $('t-ports').value = p; buildPresets(); } }));
    }
  }
  function msg(id, text, ok) { const n = $(id); n.textContent = text; n.className = 'form-msg ' + (ok ? 'ok' : 'err'); }
  function startTaskPolling() {
    $('task-poll-badge').classList.remove('hidden');
    if (S.taskTimer) return;
    S.taskTimer = setInterval(() => { if (S.view !== 'tasks') { stopTaskPolling(); return; } loadTasks(); }, 3000);
  }
  function stopTaskPolling() {
    $('task-poll-badge').classList.add('hidden');
    if (S.taskTimer) { clearInterval(S.taskTimer); S.taskTimer = null; }
  }
  async function launchTask() {
    const body = {
      targets: $('t-targets').value.trim(), domains: $('t-domains').value.trim(), ports: $('t-ports').value.trim() || 'top100',
      udp_ports: $('t-udp').value.trim(), exclude: $('t-exclude').value.trim(), profile: $('t-profile').value
    };
    const rate = parseInt($('t-rate').value, 10);
    if (rate > 0) body.rate_pps = rate;
    const r = await postJSON('/api/v1/tasks', body);
    const m = r.ok ? '✓ ' + r.data.task_id : '✕ ' + errOf(r);
    msg('t-msg', m, r.ok); toast(m, r.ok ? 'ok' : 'err');
    if (r.ok) { S.hadActive = true; loadTasks(); startTaskPolling(); }
  }
  async function cancelTask(id) {
    const r = await api('/api/v1/tasks/' + encodeURIComponent(id) + '/cancel', { method: 'POST' });
    toast(r.ok ? 'Cancelled ' + id : 'Cancel failed: ' + errOf(r), r.ok ? 'ok' : 'err');
    loadTasks();
  }
  const STATUS_CLS = { running: 'p-green', queued: 'p-blue', completed: 'p-cyan', failed: 'p-crit', cancelled: 'p-med', interrupted: 'p-high' };
  async function loadTasks() {
    const r = await api('/api/v1/tasks');
    if (!r.ok) return;
    const box = $('task-list');
    box.textContent = '';
    const tasks = r.data.tasks || [];
    if (!tasks.length) { box.appendChild(emptyBlock(t('no_tasks'))); stopTaskPolling(); return; }
    let active = false;
    for (const tk of tasks) {
      const st = tk.status || '—';
      const base = st.split(' ')[0];
      const live = base === 'running' || base === 'queued';
      if (live) active = true;
      box.appendChild(el('div', { cls: 'tk' }, [
        el('div', { cls: 'tk-top' }, [el('span', { cls: 'tk-id', text: tk.task_id || '' }), pill(STATUS_CLS[base] || 'p-info', st)]),
        el('div', { cls: 'tk-tgt', title: tk.targets || tk.domains || '', text: tk.targets || tk.domains || '—' }),
        el('div', { cls: 'tk-meta' }, [
          el('div', null, [el('b', { text: fmtNum(tk.assets_found || 0) }), el('span', { text: t('tk_assets') })]),
          el('div', null, [el('b', { text: fmtNum(tk.events_count || 0) }), el('span', { text: t('tk_events') })]),
          el('div', null, [el('b', { text: fmtDur(tk.duration_ms) }), el('span', { text: t('tk_dur') })])
        ]),
        live ? el('div', { cls: 'prog' }, [el('i')]) : null,
        tk.error ? el('div', { cls: 'tk-err', text: tk.error }) : null,
        el('div', { cls: 'tk-foot' }, [
          el('span', { text: (tk.ports || '—') + (tk.udp_ports ? ' · udp ' + tk.udp_ports : '') + ' · ' + (tk.profile || '') + ' · ' + relTime(tk.created_at) }),
          live ? el('button', { type: 'button', cls: 'btn xs danger', text: t('btn_cancel'), onClick: () => cancelTask(tk.task_id) })
            : (tk.assets_found ? el('button', { type: 'button', cls: 'btn xs', text: t('btn_view'), onClick: () => { $('q').value = ''; location.hash = '#/explore'; runSearch(false, true); } }) : null)
        ])
      ]));
    }
    if (active) { S.hadActive = true; startTaskPolling(); }
    else {
      stopTaskPolling();
      if (S.hadActive) { S.hadActive = false; loadStats(''); toast(t('task_done'), 'ok'); }
    }
  }
  async function createSchedule() {
    const r = await postJSON('/api/v1/schedules', {
      name: $('s-name').value.trim(), targets: $('s-targets').value.trim(), ports: $('s-ports').value.trim() || 'top100',
      udp_ports: $('s-udp').value.trim(), profile: $('s-profile').value, interval_seconds: Math.max(60, parseInt($('s-interval').value, 10) || 3600)
    });
    const m = r.ok ? '✓ ' + r.data.id : '✕ ' + errOf(r);
    msg('s-msg', m, r.ok); toast(m, r.ok ? 'ok' : 'err');
    if (r.ok) loadSchedules();
  }
  async function loadSchedules() {
    const r = await api('/api/v1/schedules');
    if (!r.ok) return;
    const tb = $('sched-rows');
    tb.textContent = '';
    const list = r.data.schedules || [];
    if (!list.length) { tb.appendChild(el('tr', null, [el('td', { colSpan: 9, cls: 'muted', text: t('no_sched') })])); return; }
    for (const s of list) {
      let next = 'pending';
      if (s.last_run_at && !s.last_run_at.startsWith('0001')) next = fmtTime(new Date(Date.parse(s.last_run_at) + (s.interval_seconds || 300) * 1000).toISOString());
      tb.appendChild(el('tr', null, [
        el('td', null, [el('code', { text: s.id })]), el('td', { text: s.name || '—' }), el('td', { cls: 'td-ep', text: s.targets || '—' }),
        el('td', null, [el('code', { text: (s.ports || '—') + (s.udp_ports ? ' / ' + s.udp_ports : '') })]), el('td', { text: s.profile || '—' }),
        el('td', { text: (s.interval_seconds || 0) + 's' }), el('td', { text: String(s.run_count || 0) }),
        el('td', null, [el('div', { text: fmtTime(s.last_run_at) }), el('div', { cls: 'muted sm', text: '→ ' + next })]),
        el('td', null, [el('button', { type: 'button', cls: 'btn xs danger', text: t('btn_delete'), onClick: async () => {
          const d = await api('/api/v1/schedules/' + encodeURIComponent(s.id), { method: 'DELETE' });
          toast(d.ok ? 'Deleted ' + s.id : errOf(d), d.ok ? 'ok' : 'err'); loadSchedules();
        } })])
      ]));
    }
  }

  // =====================================================================
  // 12. Alerts, timeline & webhooks
  // =====================================================================
  const EV_ICON = { asset_discovered: '＋', asset_changed: '△', asset_disappeared: '－', high_risk_exposure: '!', cert_lint_error: '⚿', cert_expiring: '⌛' };
  async function loadAlerts() {
    const r = await api('/api/v1/events');
    if (!r.ok) return;
    S.events = (r.data.events || []).slice().sort((a, b) => String(b.observed_at || '').localeCompare(String(a.observed_at || '')));
    renderAlertBadge();
    renderAlerts();
  }
  function renderAlertBadge() {
    const n = S.events.filter(e => e.severity === 'critical' || e.severity === 'high').length;
    const b = $('rail-alert-badge');
    b.textContent = n > 99 ? '99+' : String(n);
    b.classList.toggle('hidden', !n);
  }
  function renderAlerts() {
    const sum = $('ev-summary');
    sum.textContent = '';
    const types = {};
    for (const e of S.events) types[e.event_type || 'other'] = (types[e.event_type || 'other'] || 0) + 1;
    for (const [k, v] of topEntries(types, 5)) {
      sum.appendChild(el('div', { cls: 'evs', onClick: () => { $('ev-filter').value = k; renderAlerts(); } }, [el('b', { text: fmtNum(v) }), el('span', { text: (EV_ICON[k] || '•') + ' ' + k })]));
    }
    const f = ($('ev-filter').value || '').toLowerCase();
    const list = S.events.filter(e => (!S.evSev || (e.severity || 'info') === S.evSev) && (!f || [e.ip, e.event_type, e.detail, e.protocol].join(' ').toLowerCase().includes(f)));
    $('ev-count').textContent = fmtNum(list.length) + ' / ' + fmtNum(S.events.length);
    const tl = $('ev-timeline');
    tl.textContent = '';
    if (!list.length) { tl.appendChild(emptyBlock(t('no_events'))); return; }
    let day = '';
    for (const e of list.slice(0, 300)) {
      const ft = fmtTime(e.observed_at);
      const d = ft.slice(0, 10);
      if (d !== day) { day = d; tl.appendChild(el('div', { cls: 'tl-day', text: d })); }
      const sev = e.severity || 'info';
      tl.appendChild(el('div', { cls: 'tl-item' }, [
        el('div', { cls: 'tl-time', text: ft.slice(11, 19) }),
        el('div', { cls: 'tl-dot' }, [el('i', { style: 'background:' + RISK_COLOR[sev] + ';box-shadow:0 0 0 3px var(--panel-solid),0 0 10px ' + RISK_COLOR[sev] })]),
        el('div', { cls: 'tl-body' }, [
          el('div', { cls: 'tl-head' }, [
            pill(riskCls(sev), sev), el('b', { text: (EV_ICON[e.event_type] || '') + ' ' + (e.event_type || '') }),
            e.ip ? el('span', { cls: 'ep', text: e.ip + (e.port ? ':' + e.port : ''), onClick: () => openDrawer({ ip: e.ip, port: e.port || 0, protocol: e.protocol || '' }, e.port ? 'overview' : 'host') }) : null,
            e.protocol ? pill('p-cyan', e.protocol) : null
          ]),
          e.detail ? el('div', { cls: 'tl-det', text: e.detail }) : null
        ])
      ]));
    }
  }
  async function addWebhook() {
    const evs = [...document.querySelectorAll('input[name="w-ev"]:checked')].map(c => c.value);
    const r = await postJSON('/api/v1/webhooks', { name: $('w-name').value.trim(), type: $('w-type').value, url: $('w-url').value.trim(), event_types: evs, enabled: true });
    const m = r.ok ? '✓ ' + r.data.id : '✕ ' + errOf(r);
    msg('w-msg', m, r.ok); toast(m, r.ok ? 'ok' : 'err');
    if (r.ok) { $('w-name').value = ''; $('w-url').value = ''; loadWebhooks(); }
  }
  async function loadWebhooks() {
    const r = await api('/api/v1/webhooks');
    const box = $('wh-list');
    box.textContent = '';
    if (!r.ok) { box.appendChild(el('div', { cls: 'muted sm', text: r.status === 403 ? (lang === 'zh' ? '需要集群管理员权限' : 'cluster admin required') : errOf(r) })); return; }
    const list = r.data.webhooks || [];
    if (!list.length) { box.appendChild(el('div', { cls: 'muted sm', text: t('no_wh') })); return; }
    for (const w of list) {
      box.appendChild(el('div', { cls: 'wh' }, [
        pill('p-violet', w.type || 'generic'),
        el('div', { cls: 'wh-main' }, [el('b', { text: w.name || w.id }), el('code', { text: w.url || '' }), el('span', { cls: 'muted sm', text: (w.event_types || []).join(', ') || 'default' })]),
        pill(w.enabled !== false ? 'p-green' : 'p-info', w.enabled !== false ? 'on' : 'off'),
        el('button', { type: 'button', cls: 'btn xs danger', text: t('btn_delete'), onClick: async () => {
          const d = await api('/api/v1/webhooks/' + encodeURIComponent(w.id), { method: 'DELETE' });
          toast(d.ok ? 'Removed ' + w.id : errOf(d), d.ok ? 'ok' : 'err'); loadWebhooks();
        } })
      ]));
    }
  }

  // =====================================================================
  // 13. Cluster / excludes / audit
  // =====================================================================
  async function loadCluster() {
    const r = await api('/api/v1/cluster/workers');
    const grid = $('worker-grid');
    grid.textContent = '';
    if (!r.ok) { $('cluster-summary').textContent = errOf(r); return; }
    $('cluster-summary').textContent = fmtNum(r.data.online || 0) + ' ' + t('online') + ' / ' + fmtNum(r.data.total || 0) + ' ' + t('total');
    const ws = r.data.workers || [];
    if (!ws.length) { grid.appendChild(el('div', { cls: 'panel', style: 'grid-column:1/-1' }, [emptyBlock(t('no_workers'))])); return; }
    for (const w of ws) {
      const on = w.status === 'online';
      grid.appendChild(el('div', { cls: 'wk' }, [
        el('div', { cls: 'wk-top' }, [pill('p-violet', w.role || '—'), el('span', { cls: 'sm', style: 'display:flex;align-items:center;gap:6px;color:var(--text-2)' }, [el('i', { cls: 'pulse-dot' + (on ? '' : ' off') }), w.status || '—'])]),
        el('div', { cls: 'wk-id', title: w.worker_id, text: w.worker_id || '—' }),
        el('div', { cls: 'muted sm', text: (w.hostname || '') + (w.vantage_id ? ' · @' + w.vantage_id : '') }),
        el('div', { cls: 'wk-meta' }, [
          el('div', null, [el('span', { text: 'Shard' }), el('b', { text: w.shard_total ? w.shard_id + ' / ' + w.shard_total : '—' })]),
          el('div', null, [el('span', { text: 'Tasks' }), el('b', { text: fmtNum(w.active_tasks || 0) })]),
          el('div', null, [el('span', { text: 'Sent / Hits' }), el('b', { text: fmtNum(w.packets_sent || 0) + ' / ' + fmtNum(w.hits_found || 0) })]),
          el('div', null, [el('span', { text: 'PPS' }), el('b', { text: w.sent_pps ? fmtNum(Math.round(w.sent_pps)) : '—' })])
        ]),
        el('div', { cls: 'muted sm mono', style: 'margin-top:8px', text: '♥ ' + relTime(w.last_seen) })
      ]));
    }
  }
  async function loadExcludes() {
    const r = await api('/api/v1/excludes');
    const tb = $('exclude-rows');
    tb.textContent = '';
    if (!r.ok) return;
    const list = r.data.excludes || [];
    if (!list.length) { tb.appendChild(el('tr', null, [el('td', { colSpan: 4, cls: 'muted', text: t('no_excludes') })])); return; }
    for (const ex of list) {
      tb.appendChild(el('tr', null, [
        el('td', { cls: 'td-ep', text: ex.cidr }), el('td', { text: ex.reason || '—' }), el('td', null, [el('code', { text: fmtTime(ex.added_at) })]),
        el('td', null, [el('button', { type: 'button', cls: 'btn xs danger', text: t('btn_remove'), onClick: async () => {
          const d = await api('/api/v1/excludes?cidr=' + encodeURIComponent(ex.cidr), { method: 'DELETE' });
          toast(d.ok ? 'Removed ' + ex.cidr : errOf(d), d.ok ? 'ok' : 'err'); loadExcludes();
        } })])
      ]));
    }
  }
  async function addExclude() {
    const cidr = $('ex-cidr').value.trim();
    if (!cidr) { msg('ex-msg', 'CIDR required', false); return; }
    const r = await postJSON('/api/v1/excludes', { cidr, reason: $('ex-reason').value.trim() });
    const m = r.ok ? '✓ ' + cidr : '✕ ' + errOf(r);
    msg('ex-msg', m, r.ok); toast(m, r.ok ? 'ok' : 'err');
    if (r.ok) { $('ex-cidr').value = ''; $('ex-reason').value = ''; loadExcludes(); }
  }
  async function loadAudit() {
    const r = await api('/api/v1/audit?limit=100');
    const tb = $('audit-rows');
    tb.textContent = '';
    if (!r.ok) { tb.appendChild(el('tr', null, [el('td', { colSpan: 7, cls: 'muted', text: r.status === 403 ? (lang === 'zh' ? '需要管理员权限' : 'admin role required') : errOf(r) })])); return; }
    const list = r.data.entries || [];
    if (!list.length) { tb.appendChild(el('tr', null, [el('td', { colSpan: 7, cls: 'muted', text: t('no_audit') })])); return; }
    for (const a of list) {
      tb.appendChild(el('tr', null, [
        el('td', null, [el('code', { text: fmtTime(a.timestamp) })]), el('td', { text: a.actor || '—' }), el('td', { text: (a.role || '—') + (a.tenant ? ' · ' + a.tenant : '') }),
        el('td', null, [pill('p-info', a.method || '—')]), el('td', null, [el('code', { text: a.path || '—' })]),
        el('td', null, [pill(a.status >= 400 ? 'p-crit' : 'p-green', String(a.status || 0))]), el('td', { cls: 'mono sm', text: String(a.duration_ms || 0) })
      ]));
    }
  }

  // =====================================================================
  // 14. CPE studio
  // =====================================================================
  function cpeLookupCard(lk) {
    const w = lk.wfn || {};
    const cves = (lk.known_cves || []).slice(0, 20).map(v => el('div', { style: 'margin:3px 0' }, [
      pill(riskCls(v.severity), v.cve + ' · CVSS ' + v.cvss, { onClick: () => applyFilter('cve', v.cve) }), v.kev ? pill('p-high', 'KEV') : null, el('span', { cls: 'muted sm', text: ' ' + (v.summary || '') })
    ]));
    return kvCard(lang === 'zh' ? 'CPE 2.3 解析情报' : 'CPE 2.3 intelligence', ICON.layers(), [
      ['CPE 2.3', lk.cpe], ['Name', lk.display_name],
      ['Part / Vendor / Product', (w.part || '*') + ' / ' + (w.vendor || '*') + ' / ' + (w.product || '*') + (w.version && w.version !== '*' ? ' @ ' + w.version : '')],
      ['NVD titles', (lk.official_titles || []).join(' · ')],
      [lang === 'zh' ? '语料命中资产' : 'Matched assets', fmtNum(lk.matched_assets || 0)],
      [lang === 'zh' ? '已加载规则' : 'Loaded rules', (lk.existing_rules || []).slice(0, 12).map(r => pill('p-blue', r.id + ' · ' + r.protocol))],
      ['CVE / KEV', cves]
    ], true);
  }
  async function runCPELookup() {
    const raw = $('cpe-input').value.trim();
    if (!raw) { msg('cpe-msg', 'CPE required', false); return; }
    msg('cpe-msg', t('loading'), true);
    const r = await api('/api/v1/cpe/lookup?cpe=' + encodeURIComponent(raw) + ($('cpe-online-nvd').checked ? '&online=true' : ''));
    msg('cpe-msg', r.ok ? 'OK' : errOf(r), r.ok);
    const box = $('cpe-result');
    box.textContent = '';
    if (!r.ok) { box.appendChild(emptyBlock('Lookup failed', errOf(r))); return; }
    const c = cpeLookupCard(r.data);
    if (c) box.appendChild(el('div', { cls: 'info-grid' }, [c]));
  }
  async function runCPEGenerate() {
    const raw = $('cpe-input').value.trim();
    if (!raw) { msg('cpe-msg', 'CPE required', false); return; }
    const sb = $('cpe-sample-srv').value.trim();
    const body = { cpe: raw, sample_title: $('cpe-sample-title').value.trim(), online_nvd: $('cpe-online-nvd').checked };
    if (sb) { if (/SSH-|redis_version|RFB /.test(sb)) body.sample_banner = sb; else body.sample_server = sb; }
    msg('cpe-msg', t('loading'), true);
    const r = await postJSON('/api/v1/cpe/generate', body);
    msg('cpe-msg', r.ok ? 'mode=' + r.data.evidence_mode + (r.data.validated ? ' · DSL ✓' : '') : errOf(r), r.ok);
    const box = $('cpe-result');
    box.textContent = '';
    if (!r.ok) { box.appendChild(emptyBlock('Generate failed', errOf(r))); return; }
    const d = r.data;
    const grid = el('div', { cls: 'info-grid' });
    if (d.lookup) { const c = cpeLookupCard(d.lookup); if (c) grid.appendChild(c); }
    const gen = kvCard(lang === 'zh' ? '生成的 CFS 指纹规则' : 'Generated CFS rule', ICON.shield(), [
      ['Validation', [pill(d.validated ? 'p-green' : 'p-crit', d.validated ? 'DSL compiled' : 'validation failed'), pill(d.draft ? 'p-med' : 'p-blue', 'mode ' + (d.evidence_mode || '—')), d.sample_hit ? pill('p-green', 'sample matched') : null]],
      ['Notes', (d.review_notes || []).map(n => el('div', { cls: 'muted sm', text: '• ' + n }))]
    ], true);
    if (gen) {
      gen.appendChild(el('div', { style: 'margin-top:10px' }, [el('button', { type: 'button', cls: 'btn sm', text: lang === 'zh' ? '复制 YAML' : 'Copy YAML', onClick: () => copyText(d.yaml || '') })]));
      gen.appendChild(el('pre', { cls: 'code-block', text: d.yaml || '' }));
      grid.appendChild(gen);
    }
    box.appendChild(grid);
  }

  // =====================================================================
  // 15. Bootstrap & event wiring (no inline handlers — strict CSP)
  // =====================================================================
  function setMode(mode) {
    S.mode = mode;
    localStorage.setItem('cs_mode', mode);
    document.querySelectorAll('#view-seg button').forEach(b => b.classList.toggle('active', b.dataset.mode === mode));
    renderResults(S.results, false);
  }
  function init() {
    applyTheme(localStorage.getItem('cs_theme') || 'dark');
    Globe.init();
    placeSearch();
    applyLang();
    buildSyntaxPanel();
    buildHeroChips();
    buildPresets();
    renderHeroKPIs(null);
    document.querySelectorAll('#view-seg button').forEach(b => b.classList.toggle('active', b.dataset.mode === S.mode));

    const q = $('q');
    q.addEventListener('keydown', onSearchKey);
    q.addEventListener('input', computeSuggest);
    q.addEventListener('focus', computeSuggest);
    q.addEventListener('click', computeSuggest);
    q.addEventListener('blur', () => setTimeout(() => { Suggest.items = []; renderSuggest(); }, 120));
    $('btn-search').addEventListener('click', () => runSearch(false, true));
    $('btn-clear-q').addEventListener('click', () => { q.value = ''; q.focus(); computeSuggest(); });
    $('btn-syntax').addEventListener('click', () => $('syntax-panel').classList.toggle('hidden'));
    $('btn-next').addEventListener('click', () => runSearch(true));
    $('btn-exp-csv').addEventListener('click', () => doExport('csv'));
    $('btn-exp-json').addEventListener('click', () => doExport('json'));
    $('btn-report').addEventListener('click', openReport);
    document.querySelectorAll('#view-seg button').forEach(b => b.addEventListener('click', () => setMode(b.dataset.mode)));

    $('btn-lang').addEventListener('click', () => {
      lang = lang === 'zh' ? 'en' : 'zh';
      localStorage.setItem('cs_lang', lang);
      applyLang(); buildSyntaxPanel(); buildHeroChips(); renderHeroKPIs(S.stats && !S.q ? S.stats : null);
      if (S.stats) renderFacets(S.stats);
      if (S.results.length) renderResults(S.results, false);
      Globe.setData(Globe.data, Globe.geoPoints);
      if (S.view !== 'explore') showView(S.view);
    });
    $('btn-theme').addEventListener('click', () => {
      const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      applyTheme(next); toast(t(next === 'light' ? 'theme_light' : 'theme_dark'), 'ok');
    });
    $('btn-key').addEventListener('click', () => toggleSettings());
    $('btn-settings').addEventListener('click', () => toggleSettings());
    $('pop-close').addEventListener('click', () => toggleSettings(false));
    $('btn-key-save').addEventListener('click', () => {
      sessionStorage.setItem('scanner_api_key', $('api-key').value.trim());
      toggleSettings(false); updateKeyState(); loadStats(''); runSearch(false); route();
    });
    $('btn-key-clear').addEventListener('click', () => { sessionStorage.removeItem('scanner_api_key'); $('api-key').value = ''; updateKeyState(); });
    $('api-key').addEventListener('keydown', e => { if (e.key === 'Enter') $('btn-key-save').click(); });

    $('btn-dash-refresh').addEventListener('click', loadDashboard);
    $('dash-q').addEventListener('click', () => { if (!S.q) return; S.q = ''; $('q').value = ''; loadDashboard(); });
    $('btn-launch-task').addEventListener('click', launchTask);
    $('btn-add-sched').addEventListener('click', createSchedule);
    $('btn-refresh-tasks').addEventListener('click', () => { loadTasks(); loadSchedules(); });
    $('t-ports').addEventListener('input', buildPresets);
    $('btn-add-wh').addEventListener('click', addWebhook);
    $('btn-refresh-alerts').addEventListener('click', () => { loadAlerts(); loadWebhooks(); });
    $('ev-filter').addEventListener('input', renderAlerts);
    document.querySelectorAll('#sev-seg button').forEach(b => b.addEventListener('click', () => {
      S.evSev = b.dataset.sev;
      document.querySelectorAll('#sev-seg button').forEach(x => x.classList.toggle('active', x === b));
      renderAlerts();
    }));
    $('btn-refresh-ops').addEventListener('click', () => { loadCluster(); loadExcludes(); loadAudit(); });
    $('btn-add-exclude').addEventListener('click', addExclude);
    $('btn-cpe-lookup').addEventListener('click', runCPELookup);
    $('btn-cpe-gen').addEventListener('click', runCPEGenerate);

    $('drawer-bd').addEventListener('click', closeDrawer);
    document.querySelectorAll('#drawer-tabs button').forEach(b => b.addEventListener('click', () => switchDrawer(b.dataset.dv)));
    document.addEventListener('keydown', e => {
      const typing = /INPUT|TEXTAREA|SELECT/.test((document.activeElement || {}).tagName || '');
      if (e.key === 'Escape') { closeDrawer(); toggleSettings(false); $('syntax-panel').classList.add('hidden'); }
      else if ((e.key === '/' && !typing) || ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k')) {
        e.preventDefault();
        if (S.view !== 'explore') location.hash = '#/explore';
        q.focus(); q.select();
      }
    });
    document.addEventListener('click', e => {
      const p = $('pop-settings');
      if (!p.classList.contains('hidden') && !p.contains(e.target) && !e.target.closest('#btn-key') && !e.target.closest('#btn-settings')) toggleSettings(false);
    });
    document.addEventListener('visibilitychange', () => Globe.visibility());
    window.addEventListener('hashchange', route);

    loadStats('');
    api('/api/v1/events').then(r => { if (r.ok) { S.events = (r.data.events || []).slice().sort((a, b) => String(b.observed_at || '').localeCompare(String(a.observed_at || ''))); renderAlertBadge(); } });
    const r0 = parseHash();
    if (r0.view === 'explore' && r0.q) { q.value = r0.q; runSearch(false); }
    route();
    if (S.view === 'explore' && !r0.q) setExploreMode(false);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
