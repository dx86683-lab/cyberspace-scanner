package control

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/internal/discovery"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dnsx"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/geoip"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/storage"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
)

// TaskRequest represents a POST /api/v1/tasks payload.
type TaskRequest struct {
	Targets  string         `json:"targets"`
	Domains  string         `json:"domains,omitempty"`
	Ports    string         `json:"ports"`
	UDPPorts string         `json:"udp_ports,omitempty"`
	Profile  schema.Profile `json:"profile"`
	Exclude  string         `json:"exclude,omitempty"`
	RatePPS  int            `json:"rate_pps,omitempty"`
}

// Default SSRF safety exclusions (loopback + cloud metadata IMDS) applied to Web-dispatched scans
// unless AllowPrivateTargets is explicitly enabled by the operator.
var defaultSSRFExcludes = []string{
	"0.0.0.0/8",
	"127.0.0.0/8",
	"100.100.100.200/32", // Alibaba Cloud IMDS
	"169.254.169.254/32", // AWS/GCP/Azure IMDS
	"169.254.0.0/16",
	"::/128",
	"::1/128",
	"fe80::/10",
	"fd00:ec2::254/128",
}

// TaskManager runs live asynchronous scans and periodic scheduled jobs from the Control Plane
// with bounded concurrency, race-free snapshots, shared LiteStore serialization, and clean shutdown.
type TaskManager struct {
	mu           sync.RWMutex
	tasks        []*schema.TaskSummary
	cancels      map[string]context.CancelFunc
	schedules    map[string]*schema.ScheduleSpec
	taskSeq      atomic.Uint64
	sem          chan struct{}
	liteStore    *storage.LiteStore
	osStore      *storage.OpenSearchStore
	dslEngine    *dsl.Engine
	probeEngine  *dsl.ProbeEngine
	geoEnricher  *geoip.Enricher
	allowPrivate bool
	vantageID    string
	dynExcludes  *atomic.Pointer[netengine.ExcludeList]
	distBus      transport.Bus
	clusterReg   *ClusterRegistry
	onAsset      func(*schema.AssetRecord)
	onEvent      func(*schema.AssetEvent)
	onDisappear  func(ctx context.Context, targets []string, tcpPorts, udpPorts []uint16, seenKeys map[string]bool) []*schema.AssetEvent

	stopOnce sync.Once
	stopCh   chan struct{}
	schedWG  sync.WaitGroup
	taskWG   sync.WaitGroup
}

// NewTaskManager initializes the Control Plane task & schedule runner.
func NewTaskManager(assetPath, eventPath string, osStore *storage.OpenSearchStore, dslEng *dsl.Engine, probeEng *dsl.ProbeEngine, onAsset func(*schema.AssetRecord), onEvent func(*schema.AssetEvent)) *TaskManager {
	var ls *storage.LiteStore
	if osStore == nil && assetPath != "" {
		if s, err := storage.NewLiteStore(assetPath, eventPath); err == nil {
			ls = s
		}
	}
	tm := &TaskManager{
		cancels:     make(map[string]context.CancelFunc),
		schedules:   make(map[string]*schema.ScheduleSpec),
		sem:         make(chan struct{}, 4), // cap concurrent web-dispatched scans to prevent FD/CPU DoS
		liteStore:   ls,
		osStore:     osStore,
		dslEngine:   dslEng,
		probeEngine: probeEng,
		onAsset:     onAsset,
		onEvent:     onEvent,
		stopCh:      make(chan struct{}),
	}
	tm.schedWG.Add(1)
	go tm.schedulerLoop()
	return tm
}

// SetGeoEnricher attaches a GeoIP enricher (with optional MMDBs) for Web-dispatched scans.
func (tm *TaskManager) SetGeoEnricher(g *geoip.Enricher) {
	tm.mu.Lock()
	tm.geoEnricher = g
	tm.mu.Unlock()
}

// SetAllowPrivate enables or disables scanning loopback/link-local/IMDS addresses from the Web API.
func (tm *TaskManager) SetAllowPrivate(allow bool) {
	tm.mu.Lock()
	tm.allowPrivate = allow
	tm.mu.Unlock()
}

// SetVantageID tags Web-dispatched scans with a multi-vantage scanner location ID.
func (tm *TaskManager) SetVantageID(id string) {
	tm.mu.Lock()
	tm.vantageID = strings.TrimSpace(id)
	tm.mu.Unlock()
}

// SetDynamicExcludes links the Control Plane's atomic live opt-out ExcludeList into every scan.
func (tm *TaskManager) SetDynamicExcludes(ptr *atomic.Pointer[netengine.ExcludeList]) {
	tm.mu.Lock()
	tm.dynExcludes = ptr
	tm.mu.Unlock()
}

// SetDistributedBus enables real sharded NATS dispatch across online distributed discovery workers.
func (tm *TaskManager) SetDistributedBus(bus transport.Bus, cluster *ClusterRegistry) {
	tm.mu.Lock()
	tm.distBus = bus
	tm.clusterReg = cluster
	tm.mu.Unlock()
}

// SetDisappearReconciler attaches a callback invoked after a clean scan completes to detect
// previously reachable ports/services within the scanned scope that have disappeared (closed/offline).
func (tm *TaskManager) SetDisappearReconciler(fn func(ctx context.Context, targets []string, tcpPorts, udpPorts []uint16, seenKeys map[string]bool) []*schema.AssetEvent) {
	tm.mu.Lock()
	tm.onDisappear = fn
	tm.mu.Unlock()
}

// Close stops the periodic scheduler loop, cancels and drains active scans, and closes LiteStore cleanly.
func (tm *TaskManager) Close() error {
	tm.stopOnce.Do(func() {
		close(tm.stopCh)
	})
	tm.mu.Lock()
	for id, fn := range tm.cancels {
		fn()
		delete(tm.cancels, id)
	}
	tm.mu.Unlock()
	tm.schedWG.Wait()
	tm.taskWG.Wait()
	if tm.liteStore != nil {
		return tm.liteStore.Close()
	}
	return nil
}

// Submit queues and executes a scan task asynchronously.
func (tm *TaskManager) Submit(req TaskRequest) (*schema.TaskSummary, error) {
	if strings.TrimSpace(req.Targets) == "" && strings.TrimSpace(req.Domains) == "" {
		return nil, fmt.Errorf("targets or domains is required")
	}
	if strings.TrimSpace(req.Ports) == "" && strings.TrimSpace(req.UDPPorts) == "" {
		req.Ports = "top100"
	}
	if req.Profile == "" {
		req.Profile = schema.ProfileIntranet
	}
	if req.RatePPS <= 0 {
		req.RatePPS = 1000
	}
	if req.RatePPS > 50000 {
		req.RatePPS = 50000
	}

	seq := tm.taskSeq.Add(1)
	summary := &schema.TaskSummary{
		TaskID:    fmt.Sprintf("task-%d-%d", time.Now().UnixMilli(), seq),
		Targets:   req.Targets,
		Domains:   req.Domains,
		Ports:     req.Ports,
		UDPPorts:  req.UDPPorts,
		Profile:   req.Profile,
		Status:    "queued",
		CreatedAt: time.Now().UTC(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	tm.mu.Lock()
	tm.tasks = append([]*schema.TaskSummary{summary}, tm.tasks...)
	if len(tm.tasks) > 100 {
		tm.tasks = tm.tasks[:100]
	}
	tm.cancels[summary.TaskID] = cancel
	snapshot := *summary
	tm.mu.Unlock()

	tm.taskWG.Add(1)
	go tm.runTask(ctx, cancel, summary, req)
	return &snapshot, nil
}

func (tm *TaskManager) runTask(ctx context.Context, cancel context.CancelFunc, summary *schema.TaskSummary, req TaskRequest) {
	defer tm.taskWG.Done()
	defer func() {
		cancel()
		tm.mu.Lock()
		delete(tm.cancels, summary.TaskID)
		tm.mu.Unlock()
	}()

	select {
	case tm.sem <- struct{}{}:
		defer func() { <-tm.sem }()
	case <-ctx.Done():
		tm.finishTask(summary, time.Now(), 0, 0, ctx.Err())
		return
	case <-tm.stopCh:
		tm.finishTask(summary, time.Now(), 0, 0, fmt.Errorf("server shutting down"))
		return
	}

	tm.mu.Lock()
	if summary.Status == "cancelled" || ctx.Err() != nil {
		tm.mu.Unlock()
		return
	}
	summary.Status = "running"
	allowPriv := tm.allowPrivate
	geoEnr := tm.geoEnricher
	tm.mu.Unlock()

	t0 := time.Now()
	go func() {
		select {
		case <-tm.stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()

	var targetList []string
	if strings.TrimSpace(req.Targets) != "" {
		targetList = append(targetList, strings.Split(req.Targets, ",")...)
	}
	var sniMap map[string][]string
	if strings.TrimSpace(req.Domains) != "" {
		res := dnsx.NewResolver(16, 3*time.Second)
		_, ips, snis := res.ResolveAll(ctx, strings.Split(req.Domains, ","))
		targetList = append(targetList, ips...)
		sniMap = snis
	}

	var tcpPorts []uint16
	if strings.TrimSpace(req.Ports) != "" {
		p, err := discovery.ParsePorts(req.Ports)
		if err != nil {
			tm.finishTask(summary, t0, 0, 0, err)
			return
		}
		tcpPorts = p
	}
	var udpPorts []uint16
	if strings.TrimSpace(req.UDPPorts) != "" {
		up, err := discovery.ParsePorts(req.UDPPorts)
		if err != nil {
			tm.finishTask(summary, t0, 0, 0, err)
			return
		}
		udpPorts = up
	}

	var exSpecs []string
	if !allowPriv {
		exSpecs = append(exSpecs, defaultSSRFExcludes...)
	}
	if strings.TrimSpace(req.Exclude) != "" {
		exSpecs = append(exSpecs, strings.Split(req.Exclude, ",")...)
	}
	var excludeList *netengine.ExcludeList
	if len(exSpecs) > 0 {
		el, err := netengine.NewExcludeList(exSpecs)
		if err != nil {
			tm.finishTask(summary, t0, 0, 0, err)
			return
		}
		excludeList = el
	}
	tm.mu.RLock()
	dynPtr := tm.dynExcludes
	distBus := tm.distBus
	clusterReg := tm.clusterReg
	vantageID := tm.vantageID
	tm.mu.RUnlock()
	if dynPtr != nil {
		if dyn := dynPtr.Load(); dyn != nil && dyn.Count() > 0 {
			if excludeList == nil {
				excludeList, _ = netengine.NewExcludeList(nil)
			}
			excludeList.Merge(dyn)
		}
	}

	// Real distributed dispatch: when connected to a NATS bus, shard the task across live discovery workers.
	if distBus != nil {
		shards := uint64(1)
		if clusterReg != nil {
			if n := clusterReg.OnlineCount("discovery"); n > 1 {
				shards = uint64(n)
			}
		}
		var pubErr error
		for sid := uint64(0); sid < shards; sid++ {
			st := &schema.ScanTask{
				TaskID:     summary.TaskID,
				Targets:    targetList,
				Ports:      tcpPorts,
				UDPPorts:   udpPorts,
				Profile:    req.Profile,
				RatePPS:    req.RatePPS,
				ShardID:    sid,
				ShardTotal: shards,
				SNIMap:     sniMap,
			}
			if err := distBus.Publish(ctx, transport.TopicScanTasks, st); err != nil {
				pubErr = err
				break
			}
		}
		tm.mu.Lock()
		summary.CompletedAt = time.Now().UTC()
		summary.DurationMs = time.Since(t0).Milliseconds()
		if pubErr != nil {
			summary.Status = "failed"
			summary.Error = pubErr.Error()
		} else {
			summary.Status = fmt.Sprintf("dispatched (%d shards)", shards)
		}
		tm.mu.Unlock()
		return
	}

	var backing storage.Store
	if tm.osStore != nil {
		backing = tm.osStore
	} else if tm.liteStore != nil {
		backing = tm.liteStore
	}

	hooked := &liveHookStore{
		backing: backing,
		onAsset: func(rec *schema.AssetRecord) {
			tm.mu.Lock()
			summary.AssetsFound++
			tm.mu.Unlock()
			if tm.onAsset != nil {
				tm.onAsset(rec)
			}
		},
		onEvent: func(ev *schema.AssetEvent) {
			tm.mu.Lock()
			summary.EventsCount++
			tm.mu.Unlock()
			if tm.onEvent != nil {
				tm.onEvent(ev)
			}
		},
	}

	scanTask := &schema.ScanTask{
		TaskID:   summary.TaskID,
		Targets:  targetList,
		Ports:    tcpPorts,
		UDPPorts: udpPorts,
		Profile:  req.Profile,
		RatePPS:  req.RatePPS,
		SNIMap:   sniMap,
	}

	err := RunAllInOne(ctx, PipelineConfig{
		Engine:            "connect",
		ConnectTimeout:    2 * time.Second,
		ProbeTimeout:      3 * time.Second,
		MaxOpenPortsPerIP: 300,
		Exclude:           excludeList,
		ProbeEngine:       tm.probeEngine,
		DSLEngine:         tm.dslEngine,
		GeoEnricher:       geoEnr,
		VantageID:         vantageID,
		Store:             hooked,
	}, []*schema.ScanTask{scanTask})

	if err == nil && ctx.Err() == nil {
		tm.mu.RLock()
		reconcileFn := tm.onDisappear
		tm.mu.RUnlock()
		if reconcileFn != nil {
			for _, ev := range reconcileFn(ctx, targetList, tcpPorts, udpPorts, hooked.SeenKeys()) {
				if backing != nil {
					_ = backing.SaveEvent(ctx, ev)
				}
				tm.mu.Lock()
				summary.EventsCount++
				tm.mu.Unlock()
				if tm.onEvent != nil {
					tm.onEvent(ev)
				}
			}
		}
	}

	if tm.liteStore != nil {
		_ = tm.liteStore.Flush()
	}

	assets, events := hooked.Counts()
	tm.mu.RLock()
	if summary.EventsCount > events {
		events = summary.EventsCount
	}
	tm.mu.RUnlock()
	tm.finishTask(summary, t0, assets, events, err)
}

func (tm *TaskManager) finishTask(summary *schema.TaskSummary, t0 time.Time, assets, events int, err error) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	summary.AssetsFound = assets
	summary.EventsCount = events
	summary.CompletedAt = time.Now().UTC()
	summary.DurationMs = time.Since(t0).Milliseconds()
	if summary.Status == "cancelled" {
		return
	}
	if err != nil {
		summary.Status = "failed"
		summary.Error = err.Error()
	} else {
		summary.Status = "completed"
	}
}

// CancelTask aborts a running or queued scan task cleanly by ID.
func (tm *TaskManager) CancelTask(taskID string) bool {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	cancelFn, hasCancel := tm.cancels[taskID]
	found := false
	for _, t := range tm.tasks {
		if t.TaskID == taskID {
			if t.Status == "running" || t.Status == "queued" {
				t.Status = "cancelled"
				t.Error = "cancelled by operator"
				found = true
			}
			break
		}
	}
	if hasCancel {
		cancelFn()
		delete(tm.cancels, taskID)
		return true
	}
	return found
}

// ListTasks returns race-free value copies of recent task summaries.
func (tm *TaskManager) ListTasks() []*schema.TaskSummary {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	out := make([]*schema.TaskSummary, len(tm.tasks))
	for i, t := range tm.tasks {
		cp := *t
		out[i] = &cp
	}
	return out
}

// AddSchedule registers a recurring periodic scan schedule.
func (tm *TaskManager) AddSchedule(spec schema.ScheduleSpec) *schema.ScheduleSpec {
	if spec.ID == "" {
		spec.ID = fmt.Sprintf("sched-%d-%d", time.Now().UnixMilli(), tm.taskSeq.Add(1))
	}
	if spec.IntervalSeconds < 60 {
		spec.IntervalSeconds = 300
	}
	if spec.Profile == "" {
		spec.Profile = schema.ProfileIntranet
	}
	spec.Enabled = true
	stored := spec
	tm.mu.Lock()
	tm.schedules[spec.ID] = &stored
	tm.mu.Unlock()
	cp := stored
	return &cp
}

// DeleteSchedule removes a recurring periodic scan schedule by ID.
func (tm *TaskManager) DeleteSchedule(id string) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if _, ok := tm.schedules[id]; !ok {
		return false
	}
	delete(tm.schedules, id)
	return true
}

// ListSchedules returns race-free value copies of all configured periodic scan schedules.
func (tm *TaskManager) ListSchedules() []*schema.ScheduleSpec {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	out := make([]*schema.ScheduleSpec, 0, len(tm.schedules))
	for _, s := range tm.schedules {
		cp := *s
		out = append(out, &cp)
	}
	// Deterministic ordering by schedule ID so UI tables remain stable across refreshes.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].ID < out[j-1].ID; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func (tm *TaskManager) schedulerLoop() {
	defer tm.schedWG.Done()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-tm.stopCh:
			return
		case <-ticker.C:
			now := time.Now().UTC()
			tm.mu.Lock()
			var due []schema.ScheduleSpec
			for _, s := range tm.schedules {
				if !s.Enabled {
					continue
				}
				if s.LastRunAt.IsZero() || now.Sub(s.LastRunAt) >= time.Duration(s.IntervalSeconds)*time.Second {
					s.LastRunAt = now
					s.RunCount++
					due = append(due, *s)
				}
			}
			tm.mu.Unlock()
			for _, s := range due {
				_, _ = tm.Submit(TaskRequest{
					Targets:  s.Targets,
					Ports:    s.Ports,
					UDPPorts: s.UDPPorts,
					Profile:  s.Profile,
				})
			}
		}
	}
}

type liveHookStore struct {
	mu       sync.Mutex
	backing  storage.Store
	onAsset  func(*schema.AssetRecord)
	onEvent  func(*schema.AssetEvent)
	seenKeys map[string]bool
	assets   int
	events   int
}

func (h *liveHookStore) Counts() (int, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.assets, h.events
}

func (h *liveHookStore) SeenKeys() map[string]bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make(map[string]bool, len(h.seenKeys))
	for k := range h.seenKeys {
		out[k] = true
	}
	return out
}

func (h *liveHookStore) SaveAsset(ctx context.Context, rec *schema.AssetRecord) error {
	h.mu.Lock()
	h.assets++
	if rec != nil {
		if h.seenKeys == nil {
			h.seenKeys = make(map[string]bool)
		}
		h.seenKeys[rec.Key()] = true
	}
	h.mu.Unlock()
	if h.onAsset != nil {
		h.onAsset(rec)
	}
	if h.backing != nil {
		return h.backing.SaveAsset(ctx, rec)
	}
	return nil
}

func (h *liveHookStore) SaveEvent(ctx context.Context, ev *schema.AssetEvent) error {
	h.mu.Lock()
	h.events++
	h.mu.Unlock()
	if h.onEvent != nil {
		h.onEvent(ev)
	}
	if h.backing != nil {
		return h.backing.SaveEvent(ctx, ev)
	}
	return nil
}

func (h *liveHookStore) GetLastStateHash(ctx context.Context, key string) (string, bool, error) {
	if h.backing != nil {
		return h.backing.GetLastStateHash(ctx, key)
	}
	return "", false, nil
}

func (h *liveHookStore) GetLastRecord(ctx context.Context, key string) (*schema.AssetRecord, bool, error) {
	if ss, ok := h.backing.(storage.SnapshotStore); ok {
		return ss.GetLastRecord(ctx, key)
	}
	return nil, false, nil
}

func (h *liveHookStore) Close() error { return nil }
