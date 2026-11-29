package control

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/geoip"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/graph"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/lsh"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/metrics"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/query"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/storage"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/vuln"
)

const maxAPIRequestBodyBytes = 1 << 20 // 1 MiB cap for JSON API POST payloads

// SearchServer provides the Control Plane REST API, Host View, History Timeline,
// Task/Schedule Manager, Webhook Alerting, Multi-Tenant RBAC, Audit Log, Cluster Registry, and Web Console.
type SearchServer struct {
	mu       sync.RWMutex
	assetMap map[string]schema.AssetRecord
	history  map[string][]schema.AssetRecord // bounded per-IP chronological snapshots (LiteStore mode)
	assets   []schema.AssetRecord
	dirty    bool
	events   []schema.AssetEvent
	os       *storage.OpenSearchStore
	tm       *TaskManager
	rbac           *RBACManager
	webhooks       *WebhookDispatcher
	cluster        *ClusterRegistry
	domLSH         *lsh.BandIndex
	iconLSH        *lsh.BandIndex
	entityGraph    *graph.EntityGraph
	dynExcludes    atomic.Pointer[netengine.ExcludeList]
	dynExcludeList []ExcludeEntry
	stateMu        sync.Mutex
	stateFile      string
}

// SetAPIKey enables constant-time Admin X-API-Key / Bearer token authentication on /api/v1/* and /metrics.
func (s *SearchServer) SetAPIKey(key string) {
	if s.rbac == nil {
		s.rbac = NewRBACManager()
	}
	s.rbac.AddKey("default-admin", RoleAdmin, key, "")
}

// LoadRBACKeys configures multi-tenant role-scoped API keys ("admin:k1,operator:k2,viewer:k3") fail-closed.
func (s *SearchServer) LoadRBACKeys(spec string) error {
	if s.rbac == nil {
		s.rbac = NewRBACManager()
	}
	return s.rbac.LoadKeySpecs(spec)
}

// SetAuditLogFile enables durable JSONL audit logging for compliance.
func (s *SearchServer) SetAuditLogFile(path string) error {
	if s.rbac == nil {
		s.rbac = NewRBACManager()
	}
	return s.rbac.SetAuditFile(path)
}

// AddWebhook registers an Enterprise ASM alert destination (DingTalk/Feishu/WeCom/Slack/Generic).
func (s *SearchServer) AddWebhook(target WebhookTarget) (*WebhookTarget, error) {
	if s.webhooks == nil {
		s.webhooks = NewWebhookDispatcher()
	}
	return s.webhooks.Add(target)
}

// SetGeoEnricher attaches a GeoIP enricher for Web-dispatched scans.
func (s *SearchServer) SetGeoEnricher(g *geoip.Enricher) {
	if s.tm != nil {
		s.tm.SetGeoEnricher(g)
	}
}

// SetAllowPrivate enables or disables scanning and webhook delivery against loopback/IMDS/private addresses.
func (s *SearchServer) SetAllowPrivate(allow bool) {
	if s.tm != nil {
		s.tm.SetAllowPrivate(allow)
	}
	if s.webhooks != nil {
		s.webhooks.SetAllowPrivate(allow)
	}
}

// SetDistributedBus attaches a NATS Bus so Web-submitted scan tasks shard across distributed workers.
func (s *SearchServer) SetDistributedBus(bus transport.Bus) {
	if s.tm != nil {
		s.tm.SetDistributedBus(bus, s.cluster)
	}
}

// SetVantageID tags Web-dispatched scans with a vantage point identifier.
func (s *SearchServer) SetVantageID(id string) {
	if s.tm != nil {
		s.tm.SetVantageID(id)
	}
}

// Close gracefully stops background schedulers, webhook workers, audit logs, and underlying storage.
func (s *SearchServer) Close() error {
	if s.webhooks != nil {
		s.webhooks.Close()
	}
	if s.rbac != nil {
		_ = s.rbac.Close()
	}
	if s.tm != nil {
		return s.tm.Close()
	}
	return nil
}

// NewSearchServer loads assets and events from JSONL files into an in-memory queryable index.
func NewSearchServer(assetPath, eventPath string, dslEng *dsl.Engine, probeEng *dsl.ProbeEngine) (*SearchServer, error) {
	srv := &SearchServer{
		assetMap: make(map[string]schema.AssetRecord),
		history:  make(map[string][]schema.AssetRecord),
		rbac:     NewRBACManager(),
		webhooks: NewWebhookDispatcher(),
		cluster:  NewClusterRegistry(30 * time.Second),
		domLSH:   lsh.NewBandIndex(),
		iconLSH:  lsh.NewBandIndex(),
	}
	if assetPath != "" {
		if _, err := os.Stat(assetPath); err == nil {
			if err := srv.loadAssets(assetPath); err != nil {
				return nil, err
			}
		}
	}
	if eventPath != "" {
		_ = srv.loadEvents(eventPath)
	}
	srv.tm = NewTaskManager(assetPath, eventPath, nil, dslEng, probeEng, srv.UpsertAsset, srv.AppendEvent)
	srv.tm.SetDynamicExcludes(&srv.dynExcludes)
	srv.tm.SetDisappearReconciler(srv.reconcileDisappearedAssets)
	return srv, nil
}

// NewOpenSearchServer creates a SearchServer backed directly by OpenSearch / ES 8.
func NewOpenSearchServer(osStore *storage.OpenSearchStore, dslEng *dsl.Engine, probeEng *dsl.ProbeEngine) *SearchServer {
	srv := &SearchServer{
		assetMap: make(map[string]schema.AssetRecord),
		history:  make(map[string][]schema.AssetRecord),
		os:       osStore,
		rbac:     NewRBACManager(),
		webhooks: NewWebhookDispatcher(),
		cluster:  NewClusterRegistry(30 * time.Second),
		domLSH:   lsh.NewBandIndex(),
		iconLSH:  lsh.NewBandIndex(),
	}
	srv.tm = NewTaskManager("", "", osStore, dslEng, probeEng, nil, srv.AppendEvent)
	srv.tm.SetDynamicExcludes(&srv.dynExcludes)
	return srv
}

func overlayKEVMetadata(rec *schema.AssetRecord) {
	if rec == nil || len(rec.Vulns) == 0 {
		return
	}
	for i := range rec.Vulns {
		if ke, ok := vuln.LookupKEV(rec.Vulns[i].CVE); ok {
			rec.Vulns[i].KEV = true
			if ke.RansomwareUse {
				rec.Vulns[i].RansomwareUse = true
			}
			if rec.Vulns[i].CWE == "" && ke.CWE != "" {
				rec.Vulns[i].CWE = ke.CWE
			}
		}
	}
}

// UpsertAsset hot-updates the live searchable asset index in O(1), deferring sort until next read.
func (s *SearchServer) UpsertAsset(rec *schema.AssetRecord) {
	if rec == nil {
		return
	}
	s.mu.Lock()
	cp := *rec
	if len(rec.Vulns) > 0 {
		cp.Vulns = append([]schema.VulnMatch(nil), rec.Vulns...)
		overlayKEVMetadata(&cp)
	}
	s.indexAssetLSHLocked(&cp)
	s.assetMap[cp.Key()] = cp
	s.appendHistoryLocked(cp)
	s.dirty = true
	s.mu.Unlock()
}

// AppendEvent appends a live drift/risk event to the in-memory alert stream and triggers async Webhooks.
func (s *SearchServer) AppendEvent(ev *schema.AssetEvent) {
	if ev == nil {
		return
	}
	s.mu.Lock()
	s.events = append(s.events, *ev)
	if len(s.events) > 5000 {
		s.events = s.events[len(s.events)-5000:]
	}
	s.mu.Unlock()
	if s.webhooks != nil {
		s.webhooks.Notify(ev)
	}
}

func (s *SearchServer) snapshotAssets() []schema.AssetRecord {
	s.mu.RLock()
	if !s.dirty {
		snap := s.assets
		s.mu.RUnlock()
		return snap
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dirty {
		s.rebuildSortedLocked()
		s.dirty = false
	}
	return s.assets
}

func (s *SearchServer) rebuildSortedLocked() {
	list := make([]schema.AssetRecord, 0, len(s.assetMap))
	for _, rec := range s.assetMap {
		list = append(list, rec)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].IP != list[j].IP {
			return list[i].IP < list[j].IP
		}
		return list[i].Port < list[j].Port
	})
	g := graph.BuildEntityGraph(list)
	for i := range list {
		if eid := g.KeyToEnt[list[i].Key()]; eid != "" {
			if cl := g.Clusters[eid]; cl != nil && cl.Size >= 2 {
				list[i].EntityID = eid
			}
		}
	}
	s.entityGraph = g
	s.assets = list
}

// reconcileDisappearedAssets emits asset_disappeared drift events for previously-known open services
// within the completed task's target IP & port scope that did not respond in the latest scan.
func (s *SearchServer) reconcileDisappearedAssets(_ context.Context, targetSpecs []string, tcpPorts, udpPorts []uint16, seenKeys map[string]bool) []*schema.AssetEvent {
	scope := compileIPScope(targetSpecs)
	if scope == nil {
		return nil
	}
	tcpSet := make(map[uint16]bool, len(tcpPorts))
	for _, p := range tcpPorts {
		tcpSet[p] = true
	}
	udpSet := make(map[uint16]bool, len(udpPorts))
	for _, p := range udpPorts {
		udpSet[p] = true
	}

	now := time.Now().UTC()
	var disappeared []*schema.AssetEvent
	s.mu.Lock()
	for key, rec := range s.assetMap {
		if seenKeys[key] {
			continue
		}
		if !scope.contains(rec.IP) {
			continue
		}
		inPortScope := (rec.Transport == "udp" && udpSet[rec.Port]) || (rec.Transport != "udp" && tcpSet[rec.Port])
		if !inPortScope {
			continue
		}
		delete(s.assetMap, key)
		s.dirty = true
		disappeared = append(disappeared, &schema.AssetEvent{
			EventType:  "asset_disappeared",
			Severity:   "medium",
			AssetKey:   key,
			IP:         rec.IP,
			Port:       rec.Port,
			Protocol:   rec.Protocol,
			Detail:     fmt.Sprintf("service %s on %s:%d/%s no longer responding", rec.Protocol, rec.IP, rec.Port, rec.Transport),
			ObservedAt: now,
		})
	}
	s.mu.Unlock()
	return disappeared
}

type ipScopeMatcher struct {
	prefixes []netip.Prefix
	ranges   [][2]netip.Addr
}

func compileIPScope(specs []string) *ipScopeMatcher {
	m := &ipScopeMatcher{}
	for _, raw := range specs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if p, err := netip.ParsePrefix(s); err == nil {
				m.prefixes = append(m.prefixes, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()))
			}
			continue
		}
		if a, b, ok := strings.Cut(s, "-"); ok {
			start, e1 := netip.ParseAddr(strings.TrimSpace(a))
			end, e2 := netip.ParseAddr(strings.TrimSpace(b))
			if e1 == nil && e2 == nil {
				su, eu := start.Unmap(), end.Unmap()
				if su.Compare(eu) <= 0 {
					m.ranges = append(m.ranges, [2]netip.Addr{su, eu})
				}
			}
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			u := addr.Unmap()
			m.prefixes = append(m.prefixes, netip.PrefixFrom(u, u.BitLen()))
		}
	}
	if len(m.prefixes) == 0 && len(m.ranges) == 0 {
		return nil
	}
	return m
}

func (m *ipScopeMatcher) contains(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	u := addr.Unmap()
	for _, p := range m.prefixes {
		if p.Contains(u) {
			return true
		}
	}
	for _, rg := range m.ranges {
		if u.Compare(rg[0]) >= 0 && u.Compare(rg[1]) <= 0 {
			return true
		}
	}
	return false
}

func (s *SearchServer) loadAssets(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	s.mu.Lock()
	defer s.mu.Unlock()
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec schema.AssetRecord
		if err := json.Unmarshal([]byte(line), &rec); err == nil {
			overlayKEVMetadata(&rec)
			s.indexAssetLSHLocked(&rec)
			s.assetMap[rec.Key()] = rec
			s.appendHistoryLocked(rec)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	s.rebuildSortedLocked()
	s.dirty = false
	return nil
}

func (s *SearchServer) loadEvents(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	var evs []schema.AssetEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var ev schema.AssetEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err == nil {
			evs = append(evs, ev)
		}
	}
	if len(evs) > 5000 {
		evs = evs[len(evs)-5000:]
	}
	s.mu.Lock()
	s.events = evs
	s.mu.Unlock()
	return sc.Err()
}

// Handler returns the HTTP handler with security headers, RBAC + audit enforcement, REST endpoints, /healthz, /metrics, and Web Console.
func (s *SearchServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONStatus(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("/api/v1/search", s.authRoleWrap(RoleViewer, s.handleSearch))
	mux.HandleFunc("/api/v1/search/all", s.authRoleWrap(RoleViewer, s.handleSearch))      // Search alias supporting Base64 query parameter (qbase64)
	mux.HandleFunc("/api/v1/search/next", s.authRoleWrap(RoleViewer, s.handleSearchNext)) // Cursor-based deep pagination + field projection
	mux.HandleFunc("/api/v1/history/", s.authRoleWrap(RoleViewer, s.handleHistory))       // Censys/Shodan chronological Asset History & field-level diffs
	mux.HandleFunc("/api/v1/similar", s.authRoleWrap(RoleViewer, s.handleSimilar))        // Manku multi-band LSH O(1) DOM SimHash / Favicon pHash similarity
	mux.HandleFunc("/api/v1/entity/", s.authRoleWrap(RoleViewer, s.handleEntity))         // IDF-weighted Multi-Modal Entity Attribution Cluster
	mux.HandleFunc("/api/v1/graph/pivot", s.authRoleWrap(RoleViewer, s.handleGraphPivot)) // Graph pivot by IP or attribute (SPKI/ICP/SSH-Key/SAN)
	mux.HandleFunc("/api/v1/vantages/diff", s.authRoleWrap(RoleViewer, s.handleVantageDiff))
	mux.HandleFunc("/api/v1/vulns/summary", s.authRoleWrap(RoleViewer, s.handleVulnSummary))
	mux.HandleFunc("/api/v1/cpe/lookup", s.authRoleWrap(RoleViewer, s.handleCPELookup))
	mux.HandleFunc("/api/v1/cpe/generate", s.authRoleWrap(RoleOperator, s.handleCPEGenerate))
	mux.HandleFunc("/api/v1/excludes", s.handleExcludesAuth) // Live opt-out exclude list (atomic swap, zero restart)
	mux.HandleFunc("/api/v1/host/", s.authRoleWrap(RoleViewer, s.handleHost))             // Censys/Shodan Host View aggregation
	mux.HandleFunc("/api/v1/stats", s.authRoleWrap(RoleViewer, s.handleStats))
	mux.HandleFunc("/api/v1/events", s.authRoleWrap(RoleViewer, s.handleEvents))
	mux.HandleFunc("/api/v1/export", s.authRoleWrap(RoleViewer, s.handleExport))
	mux.HandleFunc("/api/v1/report", s.authRoleWrap(RoleViewer, s.handleReport)) // Executive ASM HTML/JSON compliance report
	mux.HandleFunc("/api/v1/tasks", s.handleTasksAuth)
	mux.HandleFunc("/api/v1/tasks/", s.authRoleWrap(RoleOperator, s.handleTaskAction)) // DELETE / POST /cancel
	mux.HandleFunc("/api/v1/schedules", s.handleSchedulesAuth)
	mux.HandleFunc("/api/v1/schedules/", s.handleSchedulesAuth)
	mux.HandleFunc("/api/v1/webhooks", s.authRoleWrap(RoleAdmin, s.handleWebhooks))
	mux.HandleFunc("/api/v1/webhooks/", s.authRoleWrap(RoleAdmin, s.handleWebhookDelete))
	mux.HandleFunc("/api/v1/cluster/workers", s.authRoleWrap(RoleViewer, s.handleClusterWorkers))
	mux.HandleFunc("/api/v1/cluster/heartbeat", s.authRoleWrap(RoleOperator, s.handleClusterHeartbeat))
	mux.HandleFunc("/api/v1/audit", s.authRoleWrap(RoleAdmin, s.handleAudit))
	metricsHandler := metrics.Default.Handler()
	mux.HandleFunc("/metrics", s.authRoleWrap(RoleViewer, func(w http.ResponseWriter, r *http.Request) {
		metricsHandler.ServeHTTP(w, r)
	}))
	mux.HandleFunc("/assets/", s.handleUIAsset)
	mux.HandleFunc("/", s.handleUI)
	return securityHeadersWrap(mux)
}

func securityHeadersWrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *SearchServer) authRoleWrap(minRole Role, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t0 := time.Now()
		got := strings.TrimSpace(r.Header.Get("X-API-Key"))
		if got == "" {
			auth := strings.TrimSpace(r.Header.Get("Authorization"))
			if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
				got = strings.TrimSpace(auth[7:])
			}
		}
		var principal APIPrincipal
		if s.rbac != nil && s.rbac.Enabled() {
			var ok bool
			principal, ok = s.rbac.Authenticate(got)
			if !ok {
				writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized: invalid or missing API key"})
				s.rbac.RecordAudit(AuditEntry{
					Timestamp:  time.Now().UTC(),
					Actor:      "unauthenticated",
					Method:     r.Method,
					Path:       r.URL.Path,
					RemoteAddr: r.RemoteAddr,
					Status:     http.StatusUnauthorized,
					DurationMs: time.Since(t0).Milliseconds(),
				})
				return
			}
			if !Authorize(principal, minRole) {
				writeJSONStatus(w, http.StatusForbidden, map[string]any{"error": fmt.Sprintf("forbidden: requires role %q (have %q)", minRole, principal.Role)})
				s.rbac.RecordAudit(AuditEntry{
					Timestamp:  time.Now().UTC(),
					Actor:      principal.Name,
					Role:       principal.Role,
					Method:     r.Method,
					Path:       r.URL.Path,
					RemoteAddr: r.RemoteAddr,
					Status:     http.StatusForbidden,
					DurationMs: time.Since(t0).Milliseconds(),
				})
				return
			}
		} else {
			principal = APIPrincipal{Name: "anonymous", Role: RoleAdmin}
		}

		cw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
		next(cw, r)
		if s.rbac != nil {
			s.rbac.RecordAudit(AuditEntry{
				Timestamp:  time.Now().UTC(),
				Actor:      principal.Name,
				Role:       principal.Role,
				Method:     r.Method,
				Path:       r.URL.Path,
				RemoteAddr: r.RemoteAddr,
				Status:     cw.status,
				DurationMs: time.Since(t0).Milliseconds(),
			})
		}
	}
}

func (s *SearchServer) handleTasksAuth(w http.ResponseWriter, r *http.Request) {
	role := RoleViewer
	if r.Method != http.MethodGet {
		role = RoleOperator
	}
	s.authRoleWrap(role, s.handleTasks)(w, r)
}

func (s *SearchServer) handleSchedulesAuth(w http.ResponseWriter, r *http.Request) {
	role := RoleViewer
	if r.Method != http.MethodGet {
		role = RoleOperator
	}
	s.authRoleWrap(role, s.handleSchedules)(w, r)
}

func (s *SearchServer) handleExcludesAuth(w http.ResponseWriter, r *http.Request) {
	role := RoleViewer
	if r.Method != http.MethodGet {
		role = RoleOperator
	}
	s.authRoleWrap(role, s.handleExcludes)(w, r)
}

func (s *SearchServer) handleTaskAction(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/tasks/")
	path = strings.TrimSuffix(path, "/cancel")
	taskID := strings.TrimSpace(path)
	if taskID == "" {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "missing task_id"})
		return
	}
	if r.Method != http.MethodDelete && r.Method != http.MethodPost {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "use DELETE or POST /cancel"})
		return
	}
	if s.tm.CancelTask(taskID) {
		writeJSON(w, map[string]any{"task_id": taskID, "status": "cancelled"})
		return
	}
	writeJSONStatus(w, http.StatusNotFound, map[string]any{"error": "running task not found", "task_id": taskID})
}

func (s *SearchServer) handleWebhooks(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]any{"webhooks": s.webhooks.List()})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBodyBytes)
		var req WebhookTarget
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		created, err := s.webhooks.Add(req)
		if err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		s.saveState()
		writeJSONStatus(w, http.StatusCreated, created)
	default:
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (s *SearchServer) handleWebhookDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	id := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v1/webhooks/"))
	if id == "" || !s.webhooks.Remove(id) {
		writeJSONStatus(w, http.StatusNotFound, map[string]any{"error": "webhook not found"})
		return
	}
	s.saveState()
	writeJSON(w, map[string]any{"deleted": id})
}

func (s *SearchServer) handleClusterWorkers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	workers := s.cluster.List()
	online := 0
	for _, wk := range workers {
		if wk.Status == "online" {
			online++
		}
	}
	writeJSON(w, map[string]any{
		"total":   len(workers),
		"online":  online,
		"workers": workers,
	})
}

func (s *SearchServer) handleClusterHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBodyBytes)
	var hb WorkerNodeStatus
	if err := json.NewDecoder(r.Body).Decode(&hb); err != nil || strings.TrimSpace(hb.WorkerID) == "" {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "valid worker_id payload required"})
		return
	}
	saved := s.cluster.Heartbeat(hb)
	writeJSON(w, saved)
}

func (s *SearchServer) handleAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, map[string]any{"entries": s.rbac.RecentAudit(limit)})
}

// handleHost returns a Censys/Shodan-style consolidated Host Panorama for GET /api/v1/host/{ip}.
func (s *SearchServer) handleHost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	rawIP := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v1/host/"))
	addr, err := netip.ParseAddr(rawIP)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "invalid ip in /api/v1/host/{ip}"})
		return
	}
	ip := addr.String()

	var services []schema.AssetRecord
	if s.os != nil {
		expr, perr := query.Parse(fmt.Sprintf(`ip="%s"`, ip))
		if perr != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": perr.Error()})
			return
		}
		_, res, err := s.os.Search(r.Context(), expr, 1, 1000)
		if err != nil {
			writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		services = res
	} else {
		assets := s.snapshotAssets()
		for i := range assets {
			if assets[i].IP == ip {
				services = append(services, assets[i])
			}
		}
	}

	if len(services) == 0 {
		writeJSONStatus(w, http.StatusNotFound, map[string]any{"error": "host not found", "ip": ip})
		return
	}

	summary := schema.HostSummary{
		IP:           ip,
		MaxRiskLevel: "info",
		Services:     services,
	}
	tcpPortSet := make(map[uint16]bool)
	udpPortSet := make(map[uint16]bool)
	protoSet := make(map[string]bool)
	prodSet := make(map[string]bool)
	cpeSet := make(map[string]bool)
	cveSet := make(map[string]bool)
	tagSet := make(map[string]bool)

	for i := range services {
		svc := &services[i]
		if summary.Geo == nil && svc.Geo != nil {
			summary.Geo = svc.Geo
		}
		if svc.Transport == "udp" {
			if !udpPortSet[svc.Port] {
				udpPortSet[svc.Port] = true
				summary.OpenUDPPorts = append(summary.OpenUDPPorts, svc.Port)
			}
		} else {
			if !tcpPortSet[svc.Port] {
				tcpPortSet[svc.Port] = true
				summary.OpenTCPPorts = append(summary.OpenTCPPorts, svc.Port)
			}
		}
		if svc.Risk != nil && svc.Risk.Score > summary.MaxRiskScore {
			summary.MaxRiskScore = svc.Risk.Score
			summary.MaxRiskLevel = svc.Risk.Level
		}
		protoSet[svc.Protocol] = true
		for _, fp := range svc.Fingerprints {
			label := fp.Product
			if fp.Version != "" {
				label += " " + fp.Version
			}
			prodSet[label] = true
		}
		for _, c := range svc.CPEs {
			cpeSet[c] = true
		}
		for _, v := range svc.Vulns {
			if !cveSet[v.CVE] {
				cveSet[v.CVE] = true
				summary.Vulns = append(summary.Vulns, v)
			}
		}
		for _, t := range svc.Tags {
			tagSet[t] = true
		}
	}

	sort.Slice(summary.OpenTCPPorts, func(i, j int) bool { return summary.OpenTCPPorts[i] < summary.OpenTCPPorts[j] })
	sort.Slice(summary.OpenUDPPorts, func(i, j int) bool { return summary.OpenUDPPorts[i] < summary.OpenUDPPorts[j] })
	for k := range protoSet {
		summary.Protocols = append(summary.Protocols, k)
	}
	for k := range prodSet {
		summary.Products = append(summary.Products, k)
	}
	for k := range cpeSet {
		summary.CPEs = append(summary.CPEs, k)
	}
	for k := range tagSet {
		summary.Tags = append(summary.Tags, k)
	}
	sort.Strings(summary.Protocols)
	sort.Strings(summary.Products)
	sort.Strings(summary.CPEs)
	sort.Strings(summary.Tags)

	if s.os != nil {
		if evs, err := s.os.RecentEvents(r.Context(), ip, 30); err == nil {
			summary.RecentEvents = evs
		}
	} else {
		s.mu.RLock()
		for i := len(s.events) - 1; i >= 0 && len(summary.RecentEvents) < 30; i-- {
			if s.events[i].IP == ip {
				summary.RecentEvents = append(summary.RecentEvents, s.events[i])
			}
		}
		s.mu.RUnlock()
	}

	writeJSON(w, summary)
}

func extractQueryParam(r *http.Request) (string, error) {
	if qb := strings.TrimSpace(r.URL.Query().Get("qbase64")); qb != "" {
		dec, err := base64.StdEncoding.DecodeString(qb)
		if err != nil {
			dec, err = base64.URLEncoding.DecodeString(qb)
		}
		if err != nil {
			return "", fmt.Errorf("invalid qbase64: %w", err)
		}
		return strings.TrimSpace(string(dec)), nil
	}
	return strings.TrimSpace(r.URL.Query().Get("q")), nil
}

func (s *SearchServer) handleTasks(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]any{"tasks": s.tm.ListTasks()})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBodyBytes)
		var req TaskRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		summary, err := s.tm.Submit(req)
		if err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSONStatus(w, http.StatusAccepted, summary)
	default:
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (s *SearchServer) handleSchedules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]any{"schedules": s.tm.ListSchedules()})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBodyBytes)
		var spec schema.ScheduleSpec
		if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if strings.TrimSpace(spec.Targets) == "" {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "targets is required"})
			return
		}
		created := s.tm.AddSchedule(spec)
		s.saveState()
		writeJSONStatus(w, http.StatusCreated, created)
	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" && strings.HasPrefix(r.URL.Path, "/api/v1/schedules/") {
			id = strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v1/schedules/"))
		}
		if id == "" {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "schedule id is required"})
			return
		}
		if !s.tm.DeleteSchedule(id) {
			writeJSONStatus(w, http.StatusNotFound, map[string]any{"error": "schedule not found", "id": id})
			return
		}
		s.saveState()
		writeJSON(w, map[string]any{"deleted": id})
	default:
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

// sanitizeCSVCell neutralizes Excel/Sheets CSV formula injection (=, +, -, @, \t, \r).
func sanitizeCSVCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func (s *SearchServer) handleExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	q, err := extractQueryParam(r)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "csv"
	}
	expr, err := query.Parse(q)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	maxExport := 100000
	if lq, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && lq > 0 && lq < maxExport {
		maxExport = lq
	}

	var matched []schema.AssetRecord
	if s.os != nil {
		if err := s.os.ScrollExport(r.Context(), expr, maxExport, func(rec schema.AssetRecord) error {
			matched = append(matched, rec)
			return nil
		}); err != nil {
			writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
	} else {
		assets := s.snapshotAssets()
		for i := range assets {
			if expr.Eval(&assets[i]) {
				matched = append(matched, assets[i])
				if len(matched) >= maxExport {
					break
				}
			}
		}
	}

	if format == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="cyberspace_assets.json"`)
		_ = json.NewEncoder(w).Encode(matched)
		return
	}

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="cyberspace_assets.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"ip", "port", "transport", "protocol", "risk_level", "risk_score", "cloud", "products", "title", "tls_version", "ja4s", "jarm", "tags", "banner"})
	for _, a := range matched {
		var prods []string
		for _, fp := range a.Fingerprints {
			if fp.Version != "" {
				prods = append(prods, fp.Product+" "+fp.Version)
			} else {
				prods = append(prods, fp.Product)
			}
		}
		title := ""
		if a.HTTP != nil {
			title = a.HTTP.Title
		}
		tlsVer, ja4s, jarm := "", "", ""
		if a.TLS != nil {
			tlsVer, ja4s, jarm = a.TLS.Version, a.TLS.JA4S, a.TLS.JARM
		}
		riskLvl, riskScore := "info", "0"
		if a.Risk != nil {
			riskLvl = a.Risk.Level
			riskScore = fmt.Sprintf("%d", a.Risk.Score)
		}
		cloud := ""
		if a.Geo != nil {
			cloud = a.Geo.CloudProvider
		}
		banner := strings.ReplaceAll(strings.ReplaceAll(a.Banner, "\r", " "), "\n", " ")
		if len(banner) > 200 {
			banner = banner[:200]
		}
		_ = cw.Write([]string{
			a.IP, fmt.Sprintf("%d", a.Port), a.Transport, a.Protocol,
			riskLvl, riskScore,
			sanitizeCSVCell(cloud),
			sanitizeCSVCell(strings.Join(prods, "; ")),
			sanitizeCSVCell(title),
			tlsVer, ja4s, jarm,
			sanitizeCSVCell(strings.Join(a.Tags, ",")),
			sanitizeCSVCell(banner),
		})
	}
	cw.Flush()
}

func (s *SearchServer) handleSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	q, err := extractQueryParam(r)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		if pn, _ := strconv.Atoi(r.URL.Query().Get("pn")); pn > 0 {
			page = pn
		} else {
			page = 1
		}
	}
	size, _ := strconv.Atoi(r.URL.Query().Get("size"))
	if size <= 0 || size > 500 {
		if ps, _ := strconv.Atoi(r.URL.Query().Get("ps")); ps > 0 && ps <= 500 {
			size = ps
		} else {
			size = 50
		}
	}

	expr, err := query.Parse(q)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "query": q})
		return
	}

	if s.os != nil {
		total, results, err := s.os.Search(r.Context(), expr, page, size)
		if err != nil {
			writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, map[string]any{
			"backend": "opensearch",
			"query":   q,
			"total":   total,
			"page":    page,
			"size":    size,
			"results": results,
		})
		return
	}

	assets := s.snapshotAssets()
	var matched []schema.AssetRecord
	for i := range assets {
		if expr.Eval(&assets[i]) {
			matched = append(matched, assets[i])
		}
	}

	total := len(matched)
	start := (page - 1) * size
	if start > total {
		start = total
	}
	end := start + size
	if end > total {
		end = total
	}

	writeJSON(w, map[string]any{
		"backend": "lite",
		"query":   q,
		"total":   total,
		"page":    page,
		"size":    size,
		"results": matched[start:end],
	})
}

func (s *SearchServer) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	q, err := extractQueryParam(r)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	expr, err := query.Parse(q)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	if s.os != nil {
		var filterExpr query.Expr
		if q != "" {
			filterExpr = expr
		}
		stats, err := s.os.AggregateStatsFiltered(r.Context(), filterExpr)
		if err != nil {
			writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		stats["query"] = q
		writeJSON(w, stats)
		return
	}

	assets := s.snapshotAssets()
	protos := make(map[string]int)
	products := make(map[string]int)
	transports := make(map[string]int)
	tlsWarnings := make(map[string]int)
	riskLevels := make(map[string]int)
	clouds := make(map[string]int)
	countries := make(map[string]int)
	tcpOS := make(map[string]int)
	cves := make(map[string]int)
	matchedAssets := 0

	for i := range assets {
		a := &assets[i]
		if !expr.Eval(a) {
			continue
		}
		matchedAssets++
		protos[a.Protocol]++
		transports[a.Transport]++
		if a.Risk != nil {
			riskLevels[a.Risk.Level]++
		}
		if a.Geo != nil {
			if a.Geo.CloudProvider != "" {
				clouds[a.Geo.CloudProvider]++
			}
			if a.Geo.Country != "" {
				countries[a.Geo.Country]++
			}
		}
		if a.TCP != nil && a.TCP.OSGuess != "" {
			tcpOS[a.TCP.OSGuess]++
		}
		for _, fp := range a.Fingerprints {
			// Index by Product name alone so clicking a product facet matches product="..." accurately.
			if fp.Product != "" {
				products[fp.Product]++
			}
		}
		for _, v := range a.Vulns {
			cves[v.CVE]++
		}
		if a.TLS != nil {
			for _, lw := range a.TLS.LintWarnings {
				tlsWarnings[lw]++
			}
			for _, le := range a.TLS.LintErrors {
				tlsWarnings[le]++
			}
		}
	}

	s.mu.RLock()
	evCount := len(s.events)
	s.mu.RUnlock()

	writeJSON(w, map[string]any{
		"backend":         "lite",
		"query":           q,
		"total_assets":    matchedAssets,
		"total_events":    evCount,
		"protocols":       protos,
		"transports":      transports,
		"products":        products,
		"cves":            cves,
		"risk_levels":     riskLevels,
		"cloud_providers": clouds,
		"countries":       countries,
		"tcp_os":          tcpOS,
		"tls_lint":        tlsWarnings,
	})
}

func (s *SearchServer) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if s.os != nil {
		evs, err := s.os.RecentEvents(r.Context(), "", 200)
		if err != nil {
			writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, map[string]any{
			"total":  len(evs),
			"events": evs,
		})
		return
	}
	s.mu.RLock()
	evs := append([]schema.AssetEvent(nil), s.events...)
	s.mu.RUnlock()
	writeJSON(w, map[string]any{
		"total":  len(evs),
		"events": evs,
	})
}

// MatchesQuery evaluates a CFS boolean expression using pkg/query.
func MatchesQuery(a *schema.AssetRecord, q string) bool {
	expr, err := query.Parse(q)
	if err != nil {
		return false
	}
	return expr.Eval(a)
}

func writeJSON(w http.ResponseWriter, v any) {
	writeJSONStatus(w, http.StatusOK, v)
}

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
