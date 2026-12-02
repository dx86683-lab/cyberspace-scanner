package control

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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
	assets       []schema.AssetRecord
	dirty        bool
	events       []schema.AssetEvent
	seenEventIDs map[string]struct{}
	os           *storage.OpenSearchStore
	tm       *TaskManager
	rbac           *RBACManager
	webhooks       *WebhookDispatcher
	cluster        *ClusterRegistry
	domLSH             *lsh.BandIndex
	iconLSH            *lsh.BandIndex
	entityGraph        *graph.EntityGraph
	geo                atomic.Pointer[geoip.Enricher]
	dynExcludes        atomic.Pointer[netengine.ExcludeList]
	dynExcludeList      []ExcludeEntry
	disappearMisses     map[string]int
	disappearMissBaseAt map[string]time.Time // CT-06: latest observation ProbedAt when miss was recorded (rejects stale replays & reconciles failed checkpoints)
	lastObservedAt      map[string]time.Time // CT-06: latest liveness timestamp per asset key (tracks newer transient "unknown" separately from verified snapshot)
	lastUpsertStale     map[string]bool      // CT-06: true when only stale/repeated observations arrived since last reconciliation (prevents seenKeys from clearing misses)
	cycleFreshObserved  map[string]bool      // CT-06: true when at least one genuinely newer observation arrived since last reconciliation
	disappearedAt       map[string]time.Time // CT-06: bounded live disappearance timestamps matching LiteStore
	disappearThreshold  int                  // CT-06: consecutive missed scans required before deleting an asset (default 2)
	exportSem          chan struct{}
	stateMu            sync.Mutex
	stateFile          string
}

func tenantFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if p, ok := PrincipalFromContext(r.Context()); ok {
		return strings.TrimSpace(p.Tenant)
	}
	return ""
}

func assetVisibleToTenant(rec *schema.AssetRecord, tenant string) bool {
	if tenant == "" {
		return true
	}
	return rec != nil && rec.Tenant == tenant
}

func eventVisibleToTenant(ev *schema.AssetEvent, tenant string) bool {
	if tenant == "" {
		return true
	}
	return ev != nil && ev.Tenant == tenant
}

func (s *SearchServer) snapshotAssetsForTenant(tenant string) []schema.AssetRecord {
	all := s.snapshotAssets()
	if tenant == "" {
		return all
	}
	out := make([]schema.AssetRecord, 0, len(all))
	for i := range all {
		if all[i].Tenant == tenant {
			out = append(out, all[i])
		}
	}
	return out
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

// SetGeoEnricher attaches a GeoIP enricher for Web-dispatched scans and backfills
// missing coordinates on already-loaded historical LiteStore records when a City MMDB is attached.
func (s *SearchServer) SetGeoEnricher(g *geoip.Enricher) {
	s.geo.Store(g)
	if s.tm != nil {
		s.tm.SetGeoEnricher(g)
	}
	s.backfillGeo(g)
}

func mergeGeoLocation(rec *schema.AssetRecord, info *schema.GeoInfo) bool {
	if rec == nil || info == nil {
		return false
	}
	if rec.Geo == nil {
		cpGeo := *info
		if info.Location != nil {
			loc := *info.Location
			cpGeo.Location = &loc
		}
		rec.Geo = &cpGeo
		return true
	}
	if rec.Geo.Location != nil || rec.Geo.IsPrivate || info.Location == nil {
		return false
	}
	cpGeo := *rec.Geo
	loc := *info.Location
	cpGeo.Location = &loc
	if cpGeo.AccuracyRadius == 0 {
		cpGeo.AccuracyRadius = info.AccuracyRadius
	}
	if cpGeo.City == "" && info.City != "" {
		cpGeo.City = info.City
	}
	if cpGeo.Region == "" && info.Region != "" {
		cpGeo.Region = info.Region
	}
	if (cpGeo.Country == "" || cpGeo.Country == "PUBLIC") && info.Country != "" {
		cpGeo.Country = info.Country
	}
	rec.Geo = &cpGeo
	return true
}

func (s *SearchServer) backfillGeo(g *geoip.Enricher) {
	if g == nil || !g.HasCityMMDB() {
		return
	}
	need := make(map[string]struct{})
	s.mu.RLock()
	for _, a := range s.assetMap {
		if a.IP == "" {
			continue
		}
		if a.Geo == nil || (a.Geo.Location == nil && !a.Geo.IsPrivate) {
			need[a.IP] = struct{}{}
		}
	}
	s.mu.RUnlock()
	if len(need) == 0 {
		return
	}
	resolved := make(map[string]*schema.GeoInfo, len(need))
	for ip := range need {
		if info := g.Lookup(ip); info != nil && (info.Location != nil || info.IsPrivate) {
			resolved[ip] = info
		}
	}
	if len(resolved) == 0 {
		return
	}
	s.mu.Lock()
	changed := false
	for k, a := range s.assetMap {
		if info, ok := resolved[a.IP]; ok {
			if mergeGeoLocation(&a, info) {
				s.assetMap[k] = a
				changed = true
			}
		}
	}
	if changed {
		s.dirty = true
	}
	s.mu.Unlock()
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

// Close gracefully stops background schedulers/tasks first, then webhook workers and audit logs
// so draining scan tasks never drop events into a closed webhook pool.
func (s *SearchServer) Close() error {
	var err error
	if s.tm != nil {
		err = s.tm.Close()
	}
	if s.webhooks != nil {
		s.webhooks.Close()
	}
	if s.rbac != nil {
		if rerr := s.rbac.Close(); rerr != nil && err == nil {
			err = rerr
		}
	}
	return err
}

// NewSearchServer loads assets and events from JSONL files into an in-memory queryable index.
func NewSearchServer(assetPath, eventPath string, dslEng *dsl.Engine, probeEng *dsl.ProbeEngine) (*SearchServer, error) {
	srv := &SearchServer{
		assetMap:            make(map[string]schema.AssetRecord),
		history:             make(map[string][]schema.AssetRecord),
		disappearMisses:     make(map[string]int),
		disappearMissBaseAt: make(map[string]time.Time),
		lastObservedAt:      make(map[string]time.Time),
		lastUpsertStale:     make(map[string]bool),
		cycleFreshObserved:  make(map[string]bool),
		disappearedAt:       make(map[string]time.Time),
		disappearThreshold:  2,
		rbac:                NewRBACManager(),
		webhooks:            NewWebhookDispatcher(),
		cluster:             NewClusterRegistry(30 * time.Second),
		domLSH:              lsh.NewBandIndex(),
		iconLSH:             lsh.NewBandIndex(),
		exportSem:           make(chan struct{}, 4),
	}
	cleanupOnErr := func(err error) (*SearchServer, error) {
		_ = srv.Close()
		return nil, err
	}
	var disappearedAt map[string]time.Time
	if eventPath != "" {
		var err error
		disappearedAt, err = srv.loadEvents(eventPath)
		if err != nil && !os.IsNotExist(err) {
			return cleanupOnErr(fmt.Errorf("load events %s: %w", eventPath, err))
		}
	}
	if assetPath != "" {
		if err := srv.loadAssetsWithDisappear(assetPath, disappearedAt); err != nil && !os.IsNotExist(err) {
			return cleanupOnErr(fmt.Errorf("load assets %s: %w", assetPath, err))
		}
	}
	tm, err := newTaskManagerWithError(assetPath, eventPath, nil, dslEng, probeEng, srv.UpsertAsset, srv.AppendEvent)
	if err != nil {
		return cleanupOnErr(err)
	}
	srv.tm = tm
	srv.tm.SetDynamicExcludes(&srv.dynExcludes)
	srv.tm.SetDisappearReconciler(srv.reconcileDisappearedAssets)
	srv.tm.SetStatePersister(srv.saveStateErr)
	srv.tm.setDirectSubmitPersister(srv.saveStateWithCandidateTask)
	return srv, nil
}

// NewOpenSearchServer creates a SearchServer backed directly by OpenSearch / ES 8.
func NewOpenSearchServer(osStore *storage.OpenSearchStore, dslEng *dsl.Engine, probeEng *dsl.ProbeEngine) *SearchServer {
	srv := &SearchServer{
		assetMap:            make(map[string]schema.AssetRecord),
		history:             make(map[string][]schema.AssetRecord),
		disappearMisses:     make(map[string]int),
		disappearMissBaseAt: make(map[string]time.Time),
		lastObservedAt:      make(map[string]time.Time),
		lastUpsertStale:     make(map[string]bool),
		cycleFreshObserved:  make(map[string]bool),
		disappearedAt:       make(map[string]time.Time),
		disappearThreshold:  2,
		os:                  osStore,
		rbac:               NewRBACManager(),
		webhooks:           NewWebhookDispatcher(),
		cluster:            NewClusterRegistry(30 * time.Second),
		domLSH:             lsh.NewBandIndex(),
		iconLSH:            lsh.NewBandIndex(),
		exportSem:          make(chan struct{}, 4),
	}
	srv.tm = NewTaskManager("", "", osStore, dslEng, probeEng, nil, srv.AppendEvent)
	srv.tm.SetDynamicExcludes(&srv.dynExcludes)
	srv.tm.SetStatePersister(srv.saveStateErr)
	srv.tm.setDirectSubmitPersister(srv.saveStateWithCandidateTask)
	return srv
}

// SetDisappearThreshold sets how many consecutive missed scans are required before removing an asset (CT-06).
func (s *SearchServer) SetDisappearThreshold(n int) {
	if n < 1 {
		n = 1
	}
	s.mu.Lock()
	s.disappearThreshold = n
	s.mu.Unlock()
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

// shouldKeepPrevAsset aligns live UpsertAsset and persisted JSONL loadExisting with LiteStore's
// protocol-trust-first ordering (ST-03 / CT-06):
//  1. Verified protocol never downgrades to unknown regardless of timestamp.
//  2. Verified protocol always promotes unknown even if ProbedAt is earlier.
//  3. Within the same trust tier, older ProbedAt does not overwrite newer ProbedAt.
func shouldKeepPrevAsset(prev, next *schema.AssetRecord) bool {
	if prev == nil || next == nil {
		return false
	}
	prevVerified := prev.Protocol != "" && prev.Protocol != "unknown"
	nextVerified := next.Protocol != "" && next.Protocol != "unknown"
	if prevVerified && !nextVerified {
		return true
	}
	if !prevVerified && nextVerified {
		return false
	}
	return !next.ProbedAt.IsZero() && !prev.ProbedAt.IsZero() && next.ProbedAt.Before(prev.ProbedAt)
}

func (s *SearchServer) latestObservationLocked(key string) time.Time {
	var best time.Time
	if rec, ok := s.assetMap[key]; ok && !rec.ProbedAt.IsZero() {
		best = rec.ProbedAt
	}
	if ts, ok := s.lastObservedAt[key]; ok && ts.After(best) {
		best = ts
	}
	return best
}

// UpsertAsset hot-updates the live searchable asset index in O(1), deferring sort until next read.
// Protects against out-of-order stale observations and transient "unknown" probe failures overwriting
// an existing verified service record.
func (s *SearchServer) UpsertAsset(rec *schema.AssetRecord) {
	if rec == nil {
		return
	}
	cp := *rec
	if g := s.geo.Load(); g != nil && g.HasCityMMDB() && cp.IP != "" &&
		(cp.Geo == nil || (cp.Geo.Location == nil && !cp.Geo.IsPrivate)) {
		if info := g.Lookup(cp.IP); info != nil {
			mergeGeoLocation(&cp, info)
		}
	}
	s.mu.Lock()
	if rec.HTTP != nil {
		// Copy HTTPInfo before indexAssetLSHLocked mutates band slices so caller's record is never mutated.
		hcp := *rec.HTTP
		cp.HTTP = &hcp
	}
	if len(rec.Vulns) > 0 {
		cp.Vulns = append([]schema.VulnMatch(nil), rec.Vulns...)
		overlayKEVMetadata(&cp)
	}
	key := cp.Key()
	// Reject late pre-disappearance observations in live search consistently with LiteStore.
	if goneAt, gone := s.disappearedAt[key]; gone && (cp.ProbedAt.IsZero() || !cp.ProbedAt.After(goneAt)) {
		s.mu.Unlock()
		return
	}
	prev, exists := s.assetMap[key]
	keepPrev := exists && shouldKeepPrevAsset(&prev, &cp)
	// CT-06: Track the latest liveness timestamp independently from the best verified snapshot so a
	// genuinely newer transient "unknown" observation advances liveness and clears pending misses
	// without downgrading the verified snapshot, while replaying an older or already-observed
	// timestamp never clears pending misses or lets cycle-end seenKeys erase them.
	baseAt := s.disappearMissBaseAt[key]
	if prevObs := s.latestObservationLocked(key); prevObs.After(baseAt) {
		baseAt = prevObs
	}
	isFresh := baseAt.IsZero() || (!cp.ProbedAt.IsZero() && cp.ProbedAt.After(baseAt))
	if isFresh {
		if !cp.ProbedAt.IsZero() {
			if s.lastObservedAt == nil {
				s.lastObservedAt = make(map[string]time.Time)
			}
			if cp.ProbedAt.After(s.lastObservedAt[key]) {
				s.lastObservedAt[key] = cp.ProbedAt
			}
		}
		if s.cycleFreshObserved == nil {
			s.cycleFreshObserved = make(map[string]bool)
		}
		s.cycleFreshObserved[key] = true
		delete(s.lastUpsertStale, key)
	} else if !s.cycleFreshObserved[key] {
		if s.lastUpsertStale == nil {
			s.lastUpsertStale = make(map[string]bool)
		}
		s.lastUpsertStale[key] = true
	}
	clearedMiss := false
	if _, hadMiss := s.disappearMisses[key]; hadMiss && isFresh {
		delete(s.disappearMisses, key)
		delete(s.disappearMissBaseAt, key)
		clearedMiss = true
	}
	if keepPrev {
		s.mu.Unlock()
		if clearedMiss {
			s.saveState()
		}
		return
	}
	s.indexAssetLSHLocked(&cp)
	s.assetMap[key] = cp
	s.appendHistoryLocked(cp)
	s.dirty = true
	s.mu.Unlock()
	if clearedMiss {
		s.saveState()
	}
}

func (s *SearchServer) recordDisappearedLocked(key string, at time.Time) {
	if key == "" {
		return
	}
	if s.disappearedAt == nil {
		s.disappearedAt = make(map[string]time.Time)
	}
	if prev, ok := s.disappearedAt[key]; ok {
		if at.After(prev) {
			s.disappearedAt[key] = at
		}
		return
	}
	if len(s.disappearedAt) >= 50000 {
		drop := 10000
		for k := range s.disappearedAt {
			delete(s.disappearedAt, k)
			drop--
			if drop <= 0 {
				break
			}
		}
	}
	s.disappearedAt[key] = at
}

// AppendEvent appends a live drift/risk event to the in-memory alert stream and triggers async Webhooks.
// Deduplicates by EventID so at-least-once bus redeliveries never duplicate events or webhook alerts.
func (s *SearchServer) AppendEvent(ev *schema.AssetEvent) {
	if ev == nil {
		return
	}
	evID := ev.EnsureEventID()
	s.mu.Lock()
	if evID != "" {
		if s.seenEventIDs == nil {
			s.seenEventIDs = make(map[string]struct{}, 256)
		}
		if _, dup := s.seenEventIDs[evID]; dup {
			s.mu.Unlock()
			return
		}
		if len(s.seenEventIDs) >= 20000 {
			drop := 4000
			for k := range s.seenEventIDs {
				delete(s.seenEventIDs, k)
				drop--
				if drop <= 0 {
					break
				}
			}
		}
		s.seenEventIDs[evID] = struct{}{}
	}
	s.events = append(s.events, *ev)
	if len(s.events) > 5000 {
		s.events = s.events[len(s.events)-5000:]
	}
	clearedMiss := false
	if ev.EventType == "asset_disappeared" && ev.AssetKey != "" {
		s.recordDisappearedLocked(ev.AssetKey, ev.ObservedAt)
		obsAt := s.latestObservationLocked(ev.AssetKey)
		if cur, ok := s.assetMap[ev.AssetKey]; ok &&
			(cur.ProbedAt.IsZero() || !cur.ProbedAt.After(ev.ObservedAt)) &&
			(obsAt.IsZero() || !obsAt.After(ev.ObservedAt)) {
			delete(s.assetMap, ev.AssetKey)
			delete(s.lastObservedAt, ev.AssetKey)
			delete(s.lastUpsertStale, ev.AssetKey)
			delete(s.cycleFreshObserved, ev.AssetKey)
			s.dirty = true
		}
		if _, had := s.disappearMisses[ev.AssetKey]; had {
			delete(s.disappearMisses, ev.AssetKey)
			delete(s.disappearMissBaseAt, ev.AssetKey)
			clearedMiss = true
		}
	}
	s.mu.Unlock()
	if clearedMiss {
		s.saveState()
	}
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
// within the completed task's target IP, port, and tenant scope that did not respond in the latest scan,
// never deleting dynamically-excluded, task-excluded, or cross-tenant assets (CT-06 / AP-01).
func (s *SearchServer) reconcileDisappearedAssets(_ context.Context, targetSpecs []string, tcpPorts, udpPorts []uint16, seenKeys map[string]bool, taskExclude *netengine.ExcludeList, tenant string) []*schema.AssetEvent {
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
	dynExcl := s.dynExcludes.Load()
	var disappeared []*schema.AssetEvent
	missesChanged := false
	s.mu.Lock()
	threshold := s.disappearThreshold
	if threshold <= 0 {
		threshold = 2
	}
	if s.disappearMisses == nil {
		s.disappearMisses = make(map[string]int)
	}
	if s.disappearMissBaseAt == nil {
		s.disappearMissBaseAt = make(map[string]time.Time)
	}
	hasDurableEventStore := (s.tm != nil && s.tm.liteStore != nil) || s.os != nil
	for key, rec := range s.assetMap {
		staleOnly := s.lastUpsertStale[key] && !s.cycleFreshObserved[key]
		if seenKeys[key] && !staleOnly {
			delete(s.lastUpsertStale, key)
			delete(s.cycleFreshObserved, key)
			if _, had := s.disappearMisses[key]; had {
				delete(s.disappearMisses, key)
				delete(s.disappearMissBaseAt, key)
				missesChanged = true
			}
			continue
		}
		if tenant != "" && rec.Tenant != tenant {
			continue
		}
		if (dynExcl != nil && dynExcl.ContainsString(rec.IP)) || (taskExclude != nil && taskExclude.ContainsString(rec.IP)) {
			delete(s.lastUpsertStale, key)
			delete(s.cycleFreshObserved, key)
			if _, had := s.disappearMisses[key]; had {
				delete(s.disappearMisses, key)
				delete(s.disappearMissBaseAt, key)
				missesChanged = true
			}
			continue
		}
		if !scope.contains(rec.IP) {
			continue
		}
		inPortScope := (rec.Transport == "udp" && udpSet[rec.Port]) || (rec.Transport != "udp" && tcpSet[rec.Port])
		if !inPortScope {
			continue
		}
		delete(s.lastUpsertStale, key)
		delete(s.cycleFreshObserved, key)
		// CT-06: Require consecutive missed scans (>= threshold) before removing an asset so a single
		// transient timeout / packet drop never falsely deletes a live endpoint.
		s.disappearMisses[key]++
		obsAt := s.latestObservationLocked(key)
		if !obsAt.IsZero() {
			s.disappearMissBaseAt[key] = obsAt
		}
		missesChanged = true
		if s.disappearMisses[key] < threshold {
			continue
		}
		evTime := now
		if obsAt.After(evTime) {
			evTime = obsAt
		}
		ev := &schema.AssetEvent{
			Tenant:     rec.Tenant,
			EventType:  "asset_disappeared",
			Severity:   "medium",
			AssetKey:   key,
			IP:         rec.IP,
			Port:       rec.Port,
			Protocol:   rec.Protocol,
			Detail:     fmt.Sprintf("service %s on %s:%d/%s missed %d consecutive scans", rec.Protocol, rec.IP, rec.Port, rec.Transport, threshold),
			ObservedAt: evTime,
		}
		ev.EnsureEventID()
		if !hasDurableEventStore {
			// Pure in-memory server without a durable event store: commit removal immediately.
			delete(s.disappearMisses, key)
			delete(s.disappearMissBaseAt, key)
			delete(s.lastObservedAt, key)
			delete(s.assetMap, key)
			s.recordDisappearedLocked(key, evTime)
			s.dirty = true
		}
		// When a durable event store is attached, retain assetMap and disappearMisses until the
		// caller persists ev and commits removal via AppendEvent(ev) (CT-06 / ST-07).
		disappeared = append(disappeared, ev)
	}
	s.mu.Unlock()
	if missesChanged {
		s.saveState()
	}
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
				if norm := netengine.NormalizePrefix(p); norm.IsValid() {
					m.prefixes = append(m.prefixes, norm)
				}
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

const maxControlJSONLLineBytes = 64 * 1024 * 1024

func forEachControlJSONLLine(r io.Reader, fn func(line []byte) error) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var acc []byte
	for {
		frag, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if len(acc)+len(frag) > maxControlJSONLLineBytes {
				return errors.New("control: JSONL record exceeds 64 MiB limit")
			}
			acc = append(acc, frag...)
			continue
		}
		var line []byte
		if len(acc) > 0 {
			if len(acc)+len(frag) > maxControlJSONLLineBytes {
				return errors.New("control: JSONL record exceeds 64 MiB limit")
			}
			acc = append(acc, frag...)
			line = acc
		} else {
			line = frag
		}
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				if cbErr := fn(trimmed); cbErr != nil {
					return cbErr
				}
			}
		}
		acc = acc[:0]
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func (s *SearchServer) loadAssetsWithDisappear(path string, disappearedAt map[string]time.Time) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if fi, serr := f.Stat(); serr == nil && !fi.Mode().IsRegular() {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := forEachControlJSONLLine(f, func(line []byte) error {
		var rec schema.AssetRecord
		if err := json.Unmarshal(line, &rec); err == nil {
			overlayKEVMetadata(&rec)
			key := rec.Key()
			s.appendHistoryLocked(rec)
			// CT-06: Observations at or before a persisted asset_disappeared event belong to the
			// superseded pre-disappearance lifecycle; skip them from active assetMap so later
			// re-observations (including unknown) replay identically to the live in-memory state.
			if goneAt, gone := disappearedAt[key]; gone && (rec.ProbedAt.IsZero() || !rec.ProbedAt.After(goneAt)) {
				return nil
			}
			// CT-06: Track latest observed liveness timestamp across both verified and transient
			// "unknown" records so restarts reconcile miss checkpoints identically to live state.
			if !rec.ProbedAt.IsZero() {
				if s.lastObservedAt == nil {
					s.lastObservedAt = make(map[string]time.Time)
				}
				if rec.ProbedAt.After(s.lastObservedAt[key]) {
					s.lastObservedAt[key] = rec.ProbedAt
				}
			}
			// Preserve monotonic protocol-trust-first state on reload (ST-03 / CT-06), matching live UpsertAsset and LiteStore.
			if prev, exists := s.assetMap[key]; exists && shouldKeepPrevAsset(&prev, &rec) {
				return nil
			}
			s.indexAssetLSHLocked(&rec)
			s.assetMap[key] = rec
		}
		return nil
	}); err != nil {
		return err
	}
	s.rebuildSortedLocked()
	s.dirty = false
	return nil
}

func (s *SearchServer) loadEvents(path string) (map[string]time.Time, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if fi, serr := f.Stat(); serr == nil && !fi.Mode().IsRegular() {
		return nil, nil
	}
	var evs []schema.AssetEvent
	// CT-06: Track the latest persisted disappearance timestamp per canonical asset key across
	// the entire event log (before UI truncation) so restarted Lite stores reconcile assetMap
	// identically to live execution, including post-disappearance re-observations.
	disappearedAt := make(map[string]time.Time)
	if err := forEachControlJSONLLine(f, func(line []byte) error {
		var ev schema.AssetEvent
		if err := json.Unmarshal(line, &ev); err == nil {
			evs = append(evs, ev)
			if ev.EventType == "asset_disappeared" && ev.AssetKey != "" {
				if prev, ok := disappearedAt[ev.AssetKey]; !ok || ev.ObservedAt.After(prev) {
					disappearedAt[ev.AssetKey] = ev.ObservedAt
				}
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if len(evs) > 5000 {
		evs = evs[len(evs)-5000:]
	}
	s.mu.Lock()
	s.events = evs
	if s.seenEventIDs == nil {
		s.seenEventIDs = make(map[string]struct{}, len(evs))
	}
	for i := range evs {
		if id := evs[i].EnsureEventID(); id != "" {
			s.seenEventIDs[id] = struct{}{}
		}
	}
	for key, goneAt := range disappearedAt {
		s.recordDisappearedLocked(key, goneAt)
	}
	s.mu.Unlock()
	return disappearedAt, nil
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
		if tenantFromRequest(r) != "" {
			writeJSONStatus(w, http.StatusForbidden, map[string]any{"error": "forbidden: /metrics requires cluster-global principal"})
			return
		}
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
					Tenant:     principal.Tenant,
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

		r = r.WithContext(WithPrincipal(r.Context(), principal))
		cw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
		next(cw, r)
		if s.rbac != nil {
			s.rbac.RecordAudit(AuditEntry{
				Timestamp:  time.Now().UTC(),
				Actor:      principal.Name,
				Role:       principal.Role,
				Tenant:     principal.Tenant,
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
	switch r.Method {
	case http.MethodDelete:
		// Removing an opt-out block is a privileged compliance action reserved for Admin.
		role = RoleAdmin
	case http.MethodPost, http.MethodPut, http.MethodPatch:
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
	tenant := tenantFromRequest(r)
	cancelled, forbidden, err := s.tm.CancelTaskWithError(taskID, tenant)
	if forbidden {
		writeJSONStatus(w, http.StatusForbidden, map[string]any{"error": "forbidden: task belongs to another tenant", "task_id": taskID})
		return
	}
	if err != nil {
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "task_id": taskID})
		return
	}
	if cancelled {
		writeJSON(w, map[string]any{"task_id": taskID, "status": "cancelled"})
		return
	}
	writeJSONStatus(w, http.StatusNotFound, map[string]any{"error": "running task not found", "task_id": taskID})
}

func (s *SearchServer) handleWebhooks(w http.ResponseWriter, r *http.Request) {
	if tenantFromRequest(r) != "" {
		writeJSONStatus(w, http.StatusForbidden, map[string]any{"error": "forbidden: webhooks require cluster-global admin"})
		return
	}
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
	if tenantFromRequest(r) != "" {
		writeJSONStatus(w, http.StatusForbidden, map[string]any{"error": "forbidden: webhooks require cluster-global admin"})
		return
	}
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
	// AP-01: Cluster worker topology is a cluster-global resource.
	if tenantFromRequest(r) != "" {
		writeJSONStatus(w, http.StatusForbidden, map[string]any{"error": "forbidden: cluster worker registry requires cluster-global principal"})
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
	// AP-01: Prevent tenant-scoped operators from spoofing or mutating global cluster worker registrations.
	if tenantFromRequest(r) != "" {
		writeJSONStatus(w, http.StatusForbidden, map[string]any{"error": "forbidden: cluster heartbeat requires cluster-global principal"})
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
	entries := s.rbac.RecentAuditForTenant(tenantFromRequest(r), limit)
	if entries == nil {
		entries = make([]AuditEntry, 0)
	}
	writeJSON(w, map[string]any{"entries": entries})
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
	ip := addr.Unmap().String()

	var services []schema.AssetRecord
	tenant := tenantFromRequest(r)
	if s.os != nil {
		expr, perr := query.Parse(fmt.Sprintf(`ip="%s"`, ip))
		if perr != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": perr.Error()})
			return
		}
		_, res, err := s.os.SearchForTenant(r.Context(), expr, tenant, 1, 1000)
		if err != nil {
			writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		services = res
	} else {
		assets := s.snapshotAssetsForTenant(tenant)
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
		if evs, err := s.os.RecentEventsForTenant(r.Context(), ip, tenant, 30); err == nil {
			summary.RecentEvents = evs
		}
	} else {
		s.mu.RLock()
		for i := len(s.events) - 1; i >= 0 && len(summary.RecentEvents) < 30; i-- {
			if s.events[i].IP == ip && eventVisibleToTenant(&s.events[i], tenant) {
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
	tenant := tenantFromRequest(r)
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]any{"tasks": s.tm.ListTasksForTenant(tenant)})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBodyBytes)
		var req TaskRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if tenant != "" {
			req.Tenant = tenant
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
	tenant := tenantFromRequest(r)
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]any{"schedules": s.tm.ListSchedulesForTenant(tenant)})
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
		if tenant != "" {
			spec.Tenant = tenant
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
		deleted, forbidden := s.tm.DeleteScheduleForTenant(id, tenant)
		if forbidden {
			writeJSONStatus(w, http.StatusForbidden, map[string]any{"error": "forbidden: schedule belongs to another tenant", "id": id})
			return
		}
		if !deleted {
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

	// Bounded export concurrency (AP-03) to prevent simultaneous heavy exports from exhausting memory/CPU.
	if s.exportSem != nil {
		select {
		case s.exportSem <- struct{}{}:
			defer func() { <-s.exportSem }()
		default:
			writeJSONStatus(w, http.StatusTooManyRequests, map[string]any{"error": "too many concurrent export requests; retry shortly"})
			return
		}
	}

	tenant := tenantFromRequest(r)

	// Stream directly to ResponseWriter so exports never accumulate 100,000 full records in memory (AP-03).
	writeCSVRow := func(cw *csv.Writer, a schema.AssetRecord) {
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

	const maxExportSpoolBytes = 256 << 20 // 256 MiB per-request temp-file spool cap (AP-03)
	tmp, err := os.CreateTemp("", "cs-export-*")
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"error": "export spool unavailable"})
		return
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()
	spool := &boundedSpoolWriter{w: bufio.NewWriterSize(tmp, 64*1024), limit: maxExportSpoolBytes}

	if format == "json" {
		// AP-03: Spool full export to a bounded temp file before sending HTTP 200 so mid-stream
		// backend failures always return HTTP 502 JSON to browsers and API clients alike (never partial 200).
		if _, werr := spool.Write([]byte("[")); werr != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"error": werr.Error()})
			return
		}
		written := 0
		emitJSON := func(rec schema.AssetRecord) error {
			if !assetVisibleToTenant(&rec, tenant) {
				return nil
			}
			if written >= maxExport {
				return nil
			}
			b, merr := json.Marshal(rec)
			if merr != nil {
				return merr
			}
			if written > 0 {
				if _, werr := spool.Write([]byte(",")); werr != nil {
					return werr
				}
			}
			if _, werr := spool.Write(b); werr != nil {
				return werr
			}
			written++
			return nil
		}
		var streamErr error
		if s.os != nil {
			streamErr = s.os.ScrollExportForTenant(r.Context(), expr, tenant, maxExport, emitJSON)
		} else {
			assets := s.snapshotAssetsForTenant(tenant)
			for i := range assets {
				if expr.Eval(&assets[i]) {
					if err := emitJSON(assets[i]); err != nil {
						streamErr = err
						break
					}
					if written >= maxExport {
						break
					}
				}
			}
		}
		if streamErr != nil {
			fmt.Fprintf(os.Stderr, "[api] json export aborted before response: %v\n", streamErr)
			writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": sanitizeExportTrailer(streamErr.Error())})
			return
		}
		if _, werr := spool.Write([]byte("]\n")); werr != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"error": werr.Error()})
			return
		}
		serveSpoolExport(w, tmp, spool, "application/json; charset=utf-8", "cyberspace_assets.json")
		return
	}

	cw := csv.NewWriter(spool)
	if werr := cw.Write([]string{"ip", "port", "transport", "protocol", "risk_level", "risk_score", "cloud", "products", "title", "tls_version", "ja4s", "jarm", "tags", "banner"}); werr != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"error": werr.Error()})
		return
	}
	written := 0
	emitCSV := func(rec schema.AssetRecord) error {
		if !assetVisibleToTenant(&rec, tenant) {
			return nil
		}
		if written >= maxExport {
			return nil
		}
		writeCSVRow(cw, rec)
		written++
		if written%256 == 0 {
			cw.Flush()
			if err := cw.Error(); err != nil {
				return err
			}
		}
		return nil
	}
	var csvErr error
	if s.os != nil {
		csvErr = s.os.ScrollExportForTenant(r.Context(), expr, tenant, maxExport, emitCSV)
	} else {
		assets := s.snapshotAssetsForTenant(tenant)
		for i := range assets {
			if expr.Eval(&assets[i]) {
				if err := emitCSV(assets[i]); err != nil {
					csvErr = err
					break
				}
				if written >= maxExport {
					break
				}
			}
		}
	}
	if csvErr != nil {
		fmt.Fprintf(os.Stderr, "[api] csv export aborted before response: %v\n", csvErr)
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": sanitizeExportTrailer(csvErr.Error())})
		return
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": sanitizeExportTrailer(err.Error())})
		return
	}
	serveSpoolExport(w, tmp, spool, "text/csv; charset=utf-8", "cyberspace_assets.csv")
}

func serveSpoolExport(w http.ResponseWriter, tmp *os.File, spool *boundedSpoolWriter, contentType, filename string) {
	if err := spool.Flush(); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	size, err := tmp.Seek(0, io.SeekCurrent)
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("X-Export-Complete", "true")
	_, _ = io.Copy(w, tmp)
}

type boundedSpoolWriter struct {
	w       *bufio.Writer
	written int64
	limit   int64
}

func (b *boundedSpoolWriter) Write(p []byte) (int, error) {
	if b.written+int64(len(p)) > b.limit {
		return 0, fmt.Errorf("export size exceeded %d bytes cap", b.limit)
	}
	n, err := b.w.Write(p)
	b.written += int64(n)
	return n, err
}

func (b *boundedSpoolWriter) Flush() error {
	return b.w.Flush()
}

func sanitizeExportTrailer(msg string) string {
	s := strings.NewReplacer("\r", " ", "\n", " ").Replace(strings.TrimSpace(msg))
	if len(s) > 512 {
		s = s[:512]
	}
	if s == "" {
		return "export stream aborted"
	}
	return s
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

	tenant := tenantFromRequest(r)
	if s.os != nil {
		// AP-01: Filter by tenant natively inside OpenSearch so total and pagination are exact.
		total, results, err := s.os.SearchForTenant(r.Context(), expr, tenant, page, size)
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

	assets := s.snapshotAssetsForTenant(tenant)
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

	tenant := tenantFromRequest(r)
	if s.os != nil {
		var filterExpr query.Expr
		if q != "" {
			filterExpr = expr
		}
		stats, err := s.os.AggregateStatsForTenant(r.Context(), filterExpr, tenant)
		if err != nil {
			writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		stats["query"] = q
		writeJSON(w, stats)
		return
	}

	assets := s.snapshotAssetsForTenant(tenant)
	protos := make(map[string]int)
	products := make(map[string]int)
	transports := make(map[string]int)
	tlsWarnings := make(map[string]int)
	riskLevels := make(map[string]int)
	clouds := make(map[string]int)
	countries := make(map[string]int)
	tcpOS := make(map[string]int)
	cves := make(map[string]int)
	ports := make(map[string]int)
	portProtoVotes := make(map[string]map[string]int)
	asns := make(map[string]int)
	asnOrgVotes := make(map[string]map[string]int)
	orgs := make(map[string]int)
	type geoAggBucket struct {
		sumLat    float64
		sumLon    float64
		count     int
		country   string
		region    string
		city      string
		precision string
	}
	geoBuckets := make(map[string]*geoAggBucket)
	matchedAssets := 0

	for i := range assets {
		a := &assets[i]
		if !assetVisibleToTenant(a, tenant) || !expr.Eval(a) {
			continue
		}
		matchedAssets++
		protos[a.Protocol]++
		transports[a.Transport]++
		if a.Port > 0 {
			pk := strconv.Itoa(int(a.Port))
			ports[pk]++
			if a.Protocol != "" && a.Protocol != "unknown" {
				if portProtoVotes[pk] == nil {
					portProtoVotes[pk] = make(map[string]int)
				}
				portProtoVotes[pk][a.Protocol]++
			}
		}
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
			if a.Geo.ASN != "" {
				asns[a.Geo.ASN]++
				if a.Geo.Org != "" {
					if asnOrgVotes[a.Geo.ASN] == nil {
						asnOrgVotes[a.Geo.ASN] = make(map[string]int)
					}
					asnOrgVotes[a.Geo.ASN][a.Geo.Org]++
				}
			}
			if a.Geo.Org != "" {
				orgs[a.Geo.Org]++
			}
			if !a.Geo.IsPrivate && !strings.EqualFold(a.Geo.Country, "PRIVATE") && a.Geo.Location != nil {
				lat, lon := a.Geo.Location.Lat, a.Geo.Location.Lon
				if !math.IsNaN(lat) && !math.IsInf(lat, 0) && !math.IsNaN(lon) && !math.IsInf(lon, 0) &&
					lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180 {
					cc := strings.ToUpper(strings.TrimSpace(a.Geo.Country))
					var bk, prec string
					if a.Geo.City != "" && (a.Geo.AccuracyRadius == 0 || a.Geo.AccuracyRadius < 1000) {
						bk = "city|" + cc + "|" + a.Geo.Region + "|" + a.Geo.City
						prec = "city"
					} else if a.Geo.AccuracyRadius >= 1000 && cc != "" {
						bk = "country|" + cc
						prec = "country"
					} else {
						qLat := math.Round(lat*4) / 4
						qLon := math.Round(lon*4) / 4
						bk = fmt.Sprintf("grid|%s|%.2f|%.2f", cc, qLat, qLon)
						prec = "grid"
					}
					b := geoBuckets[bk]
					if b == nil {
						b = &geoAggBucket{
							country:   cc,
							region:    a.Geo.Region,
							city:      a.Geo.City,
							precision: prec,
						}
						geoBuckets[bk] = b
					}
					b.sumLat += lat
					b.sumLon += lon
					b.count++
				}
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

	topPorts := topNPortMap(ports, 200)
	portProtos := make(map[string]string, len(topPorts))
	for pk := range topPorts {
		if label := dominantLabel(portProtoVotes[pk]); label != "" {
			portProtos[pk] = label
		}
	}
	topASNs := topNCountMap(asns, 100)
	asnOrgs := make(map[string]string, len(topASNs))
	for ak := range topASNs {
		if label := dominantLabel(asnOrgVotes[ak]); label != "" {
			asnOrgs[ak] = label
		}
	}
	topOrgs := topNCountMap(orgs, 100)

	geoPoints := make([]schema.GeoCluster, 0, len(geoBuckets))
	for _, b := range geoBuckets {
		if b.count <= 0 {
			continue
		}
		geoPoints = append(geoPoints, schema.GeoCluster{
			Lat:       math.Round((b.sumLat/float64(b.count))*10000) / 10000,
			Lon:       math.Round((b.sumLon/float64(b.count))*10000) / 10000,
			Country:   b.country,
			Region:    b.region,
			City:      b.city,
			Count:     b.count,
			Precision: b.precision,
		})
	}
	sort.Slice(geoPoints, func(i, j int) bool {
		if geoPoints[i].Count != geoPoints[j].Count {
			return geoPoints[i].Count > geoPoints[j].Count
		}
		if geoPoints[i].Country != geoPoints[j].Country {
			return geoPoints[i].Country < geoPoints[j].Country
		}
		if geoPoints[i].City != geoPoints[j].City {
			return geoPoints[i].City < geoPoints[j].City
		}
		if geoPoints[i].Lat != geoPoints[j].Lat {
			return geoPoints[i].Lat < geoPoints[j].Lat
		}
		return geoPoints[i].Lon < geoPoints[j].Lon
	})
	if len(geoPoints) > 200 {
		geoPoints = geoPoints[:200]
	}

	s.mu.RLock()
	evCount := 0
	for i := range s.events {
		if eventVisibleToTenant(&s.events[i], tenant) {
			evCount++
		}
	}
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
		"ports":           topPorts,
		"port_protos":     portProtos,
		"asns":            topASNs,
		"asn_orgs":        asnOrgs,
		"orgs":            topOrgs,
		"geo_points":      geoPoints,
	})
}

func topNPortMap(m map[string]int, limit int) map[string]int {
	if limit <= 0 || len(m) <= limit {
		return m
	}
	type kv struct {
		k string
		n int
		v int
	}
	arr := make([]kv, 0, len(m))
	for k, v := range m {
		n, _ := strconv.Atoi(k)
		arr = append(arr, kv{k: k, n: n, v: v})
	}
	sort.Slice(arr, func(i, j int) bool {
		if arr[i].v != arr[j].v {
			return arr[i].v > arr[j].v
		}
		if arr[i].n != arr[j].n {
			return arr[i].n < arr[j].n
		}
		return arr[i].k < arr[j].k
	})
	out := make(map[string]int, limit)
	for _, it := range arr[:limit] {
		out[it.k] = it.v
	}
	return out
}

func topNCountMap(m map[string]int, limit int) map[string]int {
	if limit <= 0 || len(m) <= limit {
		return m
	}
	type kv struct {
		k string
		v int
	}
	arr := make([]kv, 0, len(m))
	for k, v := range m {
		arr = append(arr, kv{k, v})
	}
	sort.Slice(arr, func(i, j int) bool {
		if arr[i].v != arr[j].v {
			return arr[i].v > arr[j].v
		}
		return arr[i].k < arr[j].k
	})
	out := make(map[string]int, limit)
	for _, it := range arr[:limit] {
		out[it.k] = it.v
	}
	return out
}

func dominantLabel(votes map[string]int) string {
	bestKey := ""
	bestCnt := 0
	for k, c := range votes {
		if c > bestCnt || (c == bestCnt && (bestKey == "" || k < bestKey)) {
			bestKey = k
			bestCnt = c
		}
	}
	return bestKey
}

func (s *SearchServer) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	tenant := tenantFromRequest(r)
	if s.os != nil {
		evs, err := s.os.RecentEventsForTenant(r.Context(), "", tenant, 200)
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
	evs := make([]schema.AssetEvent, 0, len(s.events))
	for i := range s.events {
		if eventVisibleToTenant(&s.events[i], tenant) {
			evs = append(evs, s.events[i])
		}
	}
	s.mu.RUnlock()
	writeJSON(w, map[string]any{
		"total":  len(evs),
		"events": evs,
	})
}

// MatchesQuery evaluates a CFS boolean expression using pkg/query.
func writeJSON(w http.ResponseWriter, v any) {
	writeJSONStatus(w, http.StatusOK, v)
}

// writeJSONStatus marshals v into memory BEFORE committing the HTTP status header so encoding
// failures (e.g. out-of-range timestamps or NaN floats) return HTTP 500 JSON instead of HTTP 200
// with an empty or truncated body.
func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "[control] json encode error: %v\n", err)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("{\"error\":\"json encoding failed\"}\n"))
		return
	}
	b = append(b, '\n')
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
