package control

import (
	"context"
	"fmt"
	"net/netip"
	"os"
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

// DefaultMaxOpenPortsPerIP aligns single-node Web and distributed Prober LZR thresholds (CT-07).
const DefaultMaxOpenPortsPerIP = 50

// TaskRequest represents a POST /api/v1/tasks payload.
type TaskRequest struct {
	Targets      string         `json:"targets"`
	Domains      string         `json:"domains,omitempty"`
	Ports        string         `json:"ports"`
	UDPPorts     string         `json:"udp_ports,omitempty"`
	Profile      schema.Profile `json:"profile"`
	Exclude      string         `json:"exclude,omitempty"`
	RatePPS      int            `json:"rate_pps,omitempty"`
	MaxOpenPorts int            `json:"max_open_ports,omitempty"`
	Tenant       string         `json:"tenant,omitempty"`
}

func validateTargetSpecs(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	validCount := 0
	for _, part := range strings.Split(raw, ",") {
		spec := strings.TrimSpace(part)
		if spec == "" {
			continue
		}
		if strings.Contains(spec, "/") {
			if _, err := netip.ParsePrefix(spec); err != nil {
				return fmt.Errorf("invalid target CIDR %q: %w", spec, err)
			}
			validCount++
			continue
		}
		if strings.Contains(spec, "-") {
			if _, err := netengine.NewIPv4TargetSet([]string{spec}, nil); err != nil {
				return fmt.Errorf("invalid target range %q: %w", spec, err)
			}
			validCount++
			continue
		}
		if _, err := netip.ParseAddr(spec); err != nil {
			return fmt.Errorf("invalid target IP %q: %w", spec, err)
		}
		validCount++
	}
	if validCount == 0 {
		return fmt.Errorf("targets contains no valid IP, CIDR, or range")
	}
	return nil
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

const maxRetainedRemoteTasks = 10000

// TaskManager runs live asynchronous scans and periodic scheduled jobs from the Control Plane
// with bounded concurrency, race-free snapshots, shared LiteStore serialization, and clean shutdown.
type TaskManager struct {
	mu                    sync.RWMutex
	commitMu              sync.Mutex // Serializes fallback Submit mutate+persist commits when custom SetStatePersister is installed.
	tasks                 []*schema.TaskSummary
	cancels               map[string]context.CancelFunc
	distTasks             map[string]bool
	distTaskOrder         []string
	remoteTasks           map[string]*schema.TaskSummary
	pendingCancelPersist  map[string]bool // Tasks cancelled in memory/broker whose state-file write failed and can be retried (CT-05).
	taskTenants           map[string]string
	schedules             map[string]*schema.ScheduleSpec
	taskSeq               atomic.Uint64
	sem                   chan struct{}
	liteStore             *storage.LiteStore
	osStore               *storage.OpenSearchStore
	dslEngine             *dsl.Engine
	probeEngine           *dsl.ProbeEngine
	geoEnricher           *geoip.Enricher
	allowPrivate          bool
	vantageID             string
	dynExcludes           *atomic.Pointer[netengine.ExcludeList]
	distBus               transport.Bus
	clusterReg            *ClusterRegistry
	onAsset               func(*schema.AssetRecord)
	onEvent               func(*schema.AssetEvent)
	onDisappear           func(ctx context.Context, targets []string, tcpPorts, udpPorts []uint16, seenKeys map[string]bool, exclude *netengine.ExcludeList, tenant string) []*schema.AssetEvent
	statePersister        func() error
	directSubmitPersister func(candidate schema.TaskSummary, onCommit func()) error
	generation            atomic.Int64

	stopOnce sync.Once
	stopCh   chan struct{}
	schedWG  sync.WaitGroup
	taskWG   sync.WaitGroup
}

// NewTaskManager initializes the Control Plane task & schedule runner.
func NewTaskManager(assetPath, eventPath string, osStore *storage.OpenSearchStore, dslEng *dsl.Engine, probeEng *dsl.ProbeEngine, onAsset func(*schema.AssetRecord), onEvent func(*schema.AssetEvent)) *TaskManager {
	tm, err := newTaskManagerWithError(assetPath, eventPath, osStore, dslEng, probeEng, onAsset, onEvent)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[control] warning: failed to open LiteStore (%s, %s): %v\n", assetPath, eventPath, err)
		tm, _ = newTaskManagerWithError("", "", osStore, dslEng, probeEng, onAsset, onEvent)
	}
	return tm
}

func newTaskManagerWithError(assetPath, eventPath string, osStore *storage.OpenSearchStore, dslEng *dsl.Engine, probeEng *dsl.ProbeEngine, onAsset func(*schema.AssetRecord), onEvent func(*schema.AssetEvent)) (*TaskManager, error) {
	var ls *storage.LiteStore
	if osStore == nil && (assetPath != "" || eventPath != "") {
		s, err := storage.NewLiteStore(assetPath, eventPath)
		if err != nil {
			return nil, fmt.Errorf("open LiteStore (%s, %s): %w", assetPath, eventPath, err)
		}
		ls = s
	}
	tm := &TaskManager{
		cancels:              make(map[string]context.CancelFunc),
		distTasks:            make(map[string]bool),
		remoteTasks:          make(map[string]*schema.TaskSummary),
		pendingCancelPersist: make(map[string]bool),
		taskTenants:          make(map[string]string),
		schedules:            make(map[string]*schema.ScheduleSpec),
		sem:                  make(chan struct{}, 4), // cap concurrent web-dispatched scans to prevent FD/CPU DoS
		liteStore:            ls,
		osStore:              osStore,
		dslEngine:            dslEng,
		probeEngine:          probeEng,
		onAsset:              onAsset,
		onEvent:              onEvent,
		stopCh:               make(chan struct{}),
	}
	tm.schedWG.Add(1)
	go tm.schedulerLoop()
	return tm, nil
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
func (tm *TaskManager) SetDisappearReconciler(fn func(ctx context.Context, targets []string, tcpPorts, udpPorts []uint16, seenKeys map[string]bool, exclude *netengine.ExcludeList, tenant string) []*schema.AssetEvent) {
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
	if err := validateTargetSpecs(req.Targets); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Ports) == "" && strings.TrimSpace(req.UDPPorts) == "" {
		req.Ports = "top100"
	}
	if strings.TrimSpace(req.Ports) != "" {
		if _, err := discovery.ParsePorts(req.Ports); err != nil {
			return nil, fmt.Errorf("invalid ports: %w", err)
		}
	}
	if strings.TrimSpace(req.UDPPorts) != "" {
		if _, err := discovery.ParsePorts(req.UDPPorts); err != nil {
			return nil, fmt.Errorf("invalid udp_ports: %w", err)
		}
	}
	if strings.TrimSpace(req.Exclude) != "" {
		if _, err := netengine.NewExcludeList(strings.Split(req.Exclude, ",")); err != nil {
			return nil, fmt.Errorf("invalid exclude: %w", err)
		}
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
	if req.MaxOpenPorts <= 0 {
		req.MaxOpenPorts = DefaultMaxOpenPortsPerIP
	}

	seq := tm.taskSeq.Add(1)
	summary := &schema.TaskSummary{
		TaskID:    fmt.Sprintf("task-%d-%d", time.Now().UnixMilli(), seq),
		Tenant:    strings.TrimSpace(req.Tenant),
		Targets:   req.Targets,
		Domains:   req.Domains,
		Ports:     req.Ports,
		UDPPorts:  req.UDPPorts,
		Profile:   req.Profile,
		Status:    "queued",
		CreatedAt: time.Now().UTC(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	snapshot := *summary

	tm.mu.RLock()
	distFull := tm.distBus != nil && tm.activeDistributedCountLocked() >= maxRetainedRemoteTasks
	directPersist := tm.directSubmitPersister
	tm.mu.RUnlock()
	if distFull {
		cancel()
		return nil, fmt.Errorf("remote task ledger capacity reached (%d active tasks); cancel existing tasks before submitting more", maxRetainedRemoteTasks)
	}

	if directPersist != nil {
		// Atomically persist the snapshot including summary BEFORE exposing summary in tm.tasks;
		// directPersist serializes under SearchServer.stateMu, and we re-check remote capacity inside
		// commit so concurrent submits at capacity never evict active remote tasks.
		var capErr error
		err := directPersist(snapshot, func() {
			tm.mu.Lock()
			if tm.distBus != nil && tm.activeDistributedCountLocked() >= maxRetainedRemoteTasks {
				capErr = fmt.Errorf("remote task ledger capacity reached (%d active tasks); cancel existing tasks before submitting more", maxRetainedRemoteTasks)
				tm.mu.Unlock()
				return
			}
			tm.tasks, _ = trimTaskSummaries(append([]*schema.TaskSummary{summary}, tm.tasks...), 100)
			tm.cancels[summary.TaskID] = cancel
			tm.taskTenants[summary.TaskID] = summary.Tenant
			tm.pruneTaskMapsLocked()
			tm.mu.Unlock()
		})
		if err != nil {
			cancel()
			return nil, fmt.Errorf("persist task state before dispatch: %w", err)
		}
		if capErr != nil {
			cancel()
			_ = tm.persistState()
			return nil, capErr
		}
	} else {
		// Custom SetStatePersister path: preflight durability BEFORE mutating shared tm.tasks and
		// WITHOUT holding commitMu so concurrent submits never block on preflight I/O, then commit
		// atomically under commitMu with capacity re-check and full history rollback on failure (CT-02).
		if err := tm.persistState(); err != nil {
			cancel()
			return nil, fmt.Errorf("persist task state before dispatch: %w", err)
		}
		tm.commitMu.Lock()
		tm.mu.Lock()
		if tm.distBus != nil && tm.activeDistributedCountLocked() >= maxRetainedRemoteTasks {
			tm.mu.Unlock()
			tm.commitMu.Unlock()
			cancel()
			return nil, fmt.Errorf("remote task ledger capacity reached (%d active tasks); cancel existing tasks before submitting more", maxRetainedRemoteTasks)
		}
		var evicted []*schema.TaskSummary
		tm.tasks, evicted = trimTaskSummaries(append([]*schema.TaskSummary{summary}, tm.tasks...), 100)
		tm.cancels[summary.TaskID] = cancel
		tm.taskTenants[summary.TaskID] = summary.Tenant
		tm.mu.Unlock()
		if err := tm.persistState(); err != nil {
			cancel()
			tm.mu.Lock()
			for i, t := range tm.tasks {
				if t != nil && t.TaskID == summary.TaskID {
					tm.tasks = append(tm.tasks[:i], tm.tasks[i+1:]...)
					break
				}
			}
			for _, ev := range evicted {
				if ev == nil {
					continue
				}
				already := false
				for _, t := range tm.tasks {
					if t != nil && t.TaskID == ev.TaskID {
						already = true
						break
					}
				}
				if !already {
					tm.tasks = append(tm.tasks, ev)
					tm.taskTenants[ev.TaskID] = ev.Tenant
				}
			}
			delete(tm.cancels, summary.TaskID)
			delete(tm.taskTenants, summary.TaskID)
			tm.mu.Unlock()
			tm.commitMu.Unlock()
			return nil, fmt.Errorf("persist task state before dispatch: %w", err)
		}
		tm.mu.Lock()
		tm.pruneTaskMapsLocked()
		tm.mu.Unlock()
		tm.commitMu.Unlock()
	}

	tm.taskWG.Add(1)
	go tm.runTask(ctx, cancel, summary, req)
	return &snapshot, nil
}

func (tm *TaskManager) activeDistributedCountLocked() int {
	if tm.distBus == nil {
		return 0
	}
	count := len(tm.distTasks)
	for _, t := range tm.tasks {
		if t == nil || tm.distTasks[t.TaskID] {
			continue
		}
		if t.Status == "queued" || t.Status == "running" {
			count++
		}
	}
	return count
}

func isRetainedTaskSummaryStatus(status string) bool {
	return status == "queued" ||
		status == "running" ||
		status == "interrupted" ||
		strings.HasPrefix(status, "dispatching") ||
		strings.HasPrefix(status, "dispatch_uncertain")
}

// trimTaskSummaries retains ALL active/interrupted/uncertain tasks (up to maxRetainedRemoteTasks)
// so accepted queued or restarted-interrupted IDs are never silently evicted by the 100-item
// recent UI ring across restarts and subsequent saves (CT-02 / CT-04).
func trimTaskSummaries(tasks []*schema.TaskSummary, maxRecent int) (kept []*schema.TaskSummary, evicted []*schema.TaskSummary) {
	kept = make([]*schema.TaskSummary, 0, len(tasks))
	activeCount := 0
	recentCount := 0
	for _, t := range tasks {
		if t == nil {
			continue
		}
		if isRetainedTaskSummaryStatus(t.Status) {
			if activeCount < maxRetainedRemoteTasks {
				kept = append(kept, t)
				activeCount++
			} else {
				evicted = append(evicted, t)
			}
			continue
		}
		if recentCount < maxRecent {
			kept = append(kept, t)
			recentCount++
		} else {
			evicted = append(evicted, t)
		}
	}
	return kept, evicted
}

func trimTaskSummaryValues(tasks []schema.TaskSummary, maxRecent int) []schema.TaskSummary {
	kept := make([]schema.TaskSummary, 0, len(tasks))
	activeCount := 0
	recentCount := 0
	for _, t := range tasks {
		if isRetainedTaskSummaryStatus(t.Status) {
			if activeCount < maxRetainedRemoteTasks {
				kept = append(kept, t)
				activeCount++
			}
			continue
		}
		if recentCount < maxRecent {
			kept = append(kept, t)
			recentCount++
		}
	}
	return kept
}

type evictedRemoteTask struct {
	id      string
	summary *schema.TaskSummary
	tenant  string
}

func (tm *TaskManager) removeDistTaskOrderLocked(taskID string) {
	for i := 0; i < len(tm.distTaskOrder); i++ {
		if tm.distTaskOrder[i] == taskID {
			tm.distTaskOrder = append(tm.distTaskOrder[:i], tm.distTaskOrder[i+1:]...)
			i--
		}
	}
}

// trackDistTaskLocked records a non-terminal distributed task (entering dispatching/dispatched)
// for cancellation, ownership, and restart recovery independent of the 100-item recent UI ring.
// Compacts stale tombstones before evicting live entries so cancelled tasks always release capacity (CT-02 / CT-04 / CT-05).
func (tm *TaskManager) trackDistTaskLocked(summary *schema.TaskSummary) []evictedRemoteTask {
	if summary == nil || summary.TaskID == "" {
		return nil
	}
	taskID := summary.TaskID
	if tm.remoteTasks == nil {
		tm.remoteTasks = make(map[string]*schema.TaskSummary)
	}
	tm.remoteTasks[taskID] = summary
	if tm.distTasks[taskID] {
		return nil
	}
	tm.distTasks[taskID] = true
	tm.distTaskOrder = append(tm.distTaskOrder, taskID)
	var evicted []evictedRemoteTask
	for len(tm.distTaskOrder) > maxRetainedRemoteTasks {
		oldest := tm.distTaskOrder[0]
		tm.distTaskOrder = tm.distTaskOrder[1:]
		if !tm.distTasks[oldest] {
			continue // Skip stale tombstone without evicting any live remote task.
		}
		if len(tm.distTasks) <= maxRetainedRemoteTasks {
			// Capacity is already satisfied after discarding tombstones; put oldest back.
			tm.distTaskOrder = append([]string{oldest}, tm.distTaskOrder...)
			break
		}
		if _, active := tm.cancels[oldest]; !active {
			evicted = append(evicted, evictedRemoteTask{
				id:      oldest,
				summary: tm.remoteTasks[oldest],
				tenant:  tm.taskTenants[oldest],
			})
			delete(tm.distTasks, oldest)
			delete(tm.remoteTasks, oldest)
		}
	}
	return evicted
}

func (tm *TaskManager) rollbackDistTaskLocked(taskID string, evicted []evictedRemoteTask) {
	delete(tm.distTasks, taskID)
	delete(tm.remoteTasks, taskID)
	for i := len(tm.distTaskOrder) - 1; i >= 0; i-- {
		if tm.distTaskOrder[i] == taskID {
			tm.distTaskOrder = append(tm.distTaskOrder[:i], tm.distTaskOrder[i+1:]...)
			break
		}
	}
	if len(evicted) > 0 {
		prefix := make([]string, 0, len(evicted))
		for _, ev := range evicted {
			if ev.id == "" || tm.distTasks[ev.id] {
				continue
			}
			tm.distTasks[ev.id] = true
			if ev.summary != nil {
				tm.remoteTasks[ev.id] = ev.summary
			}
			if ev.tenant != "" {
				tm.taskTenants[ev.id] = ev.tenant
			}
			prefix = append(prefix, ev.id)
		}
		if len(prefix) > 0 {
			tm.distTaskOrder = append(prefix, tm.distTaskOrder...)
		}
	}
}

// pruneTaskMapsLocked drops ownership metadata for evicted inactive tasks while preserving
// ownership and cancellation records for all local active tasks, non-terminal remote distributed
// tasks, pending-persist cancellations, and retained summaries (AP-01 / CT-04 / CT-05).
func (tm *TaskManager) pruneTaskMapsLocked() {
	retained := make(map[string]bool, len(tm.tasks))
	for _, t := range tm.tasks {
		if t != nil {
			retained[t.TaskID] = true
		}
	}
	for id := range tm.taskTenants {
		if !retained[id] && !tm.distTasks[id] && !tm.pendingCancelPersist[id] {
			if _, active := tm.cancels[id]; !active {
				delete(tm.taskTenants, id)
			}
		}
	}
}

func (tm *TaskManager) runTask(ctx context.Context, cancel context.CancelFunc, summary *schema.TaskSummary, req TaskRequest) {
	defer tm.taskWG.Done()
	defer func() {
		cancel()
		tm.mu.Lock()
		delete(tm.cancels, summary.TaskID)
		tm.pruneTaskMapsLocked()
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
	if summary.Status == "cancelled" {
		tm.mu.Unlock()
		return
	}
	if ctx.Err() != nil {
		tm.mu.Unlock()
		tm.finishTask(summary, time.Now(), 0, 0, ctx.Err())
		return
	}
	summary.Status = "running"
	allowPriv := tm.allowPrivate
	geoEnr := tm.geoEnricher
	tm.mu.Unlock()
	tm.notifyStateChange()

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

	// Real distributed dispatch: when connected to a NATS/Kafka bus, shard the task across live discovery workers
	// and divide the total task RatePPS evenly across shards so aggregate scan rate respects the task budget (CT-03).
	if distBus != nil {
		shards := uint64(1)
		if clusterReg != nil {
			if n := clusterReg.OnlineCount("discovery"); n > 1 {
				shards = uint64(n)
			}
		}
		// CT-03: Never allow total PPS across shards to exceed task budget (even when RatePPS < shards).
		if req.RatePPS > 0 && uint64(req.RatePPS) < shards {
			shards = uint64(req.RatePPS)
		}
		perShardRate := req.RatePPS
		if shards > 1 && perShardRate > 0 {
			perShardRate = req.RatePPS / int(shards)
			if perShardRate < 1 {
				perShardRate = 1
			}
		}
		maxOpen := req.MaxOpenPorts
		if maxOpen <= 0 {
			maxOpen = DefaultMaxOpenPortsPerIP
		}
		tm.mu.Lock()
		if summary.Status == "cancelled" {
			tm.mu.Unlock()
			return
		}
		if ctx.Err() != nil {
			tm.mu.Unlock()
			tm.finishTask(summary, t0, 0, 0, ctx.Err())
			return
		}
		if !tm.distTasks[summary.TaskID] && len(tm.distTasks) >= maxRetainedRemoteTasks {
			summary.DurationMs = time.Since(t0).Milliseconds()
			summary.CompletedAt = time.Now().UTC()
			summary.Status = "failed"
			summary.Error = fmt.Sprintf("remote task ledger capacity reached (%d active tasks)", maxRetainedRemoteTasks)
			tm.mu.Unlock()
			tm.notifyStateChange()
			return
		}
		summary.Status = "dispatching"
		evictedRemote := tm.trackDistTaskLocked(summary)
		tm.mu.Unlock()
		// Durably persist "dispatching" intent BEFORE publishing shard 0; if configured state
		// persistence fails, abort dispatch and restore any evicted remote task record.
		if err := tm.persistState(); err != nil {
			tm.mu.Lock()
			summary.DurationMs = time.Since(t0).Milliseconds()
			summary.CompletedAt = time.Now().UTC()
			if summary.Status != "cancelled" {
				summary.Status = "failed"
				summary.Error = fmt.Sprintf("persist dispatching state failed: %v", err)
			}
			tm.rollbackDistTaskLocked(summary.TaskID, evictedRemote)
			tm.mu.Unlock()
			return
		}

		var pubErr error
		var dispatchedShards uint64
		var dispatchAttempted bool
		excludeSpecs := excludeList.Specs()
		for sid := uint64(0); sid < shards; sid++ {
			tm.mu.RLock()
			aborted := summary.Status == "cancelled" || ctx.Err() != nil
			tm.mu.RUnlock()
			if aborted {
				pubErr = context.Canceled
				break
			}
			st := &schema.ScanTask{
				TaskID:            summary.TaskID,
				Tenant:            summary.Tenant,
				Targets:           targetList,
				Exclude:           excludeSpecs,
				Ports:             tcpPorts,
				UDPPorts:          udpPorts,
				Profile:           req.Profile,
				RatePPS:           perShardRate,
				MaxOpenPortsPerIP: maxOpen,
				ShardID:           sid,
				ShardTotal:        shards,
				SNIMap:            sniMap,
			}
			dispatchAttempted = true
			if err := distBus.Publish(ctx, transport.TopicScanTasks, st); err != nil {
				pubErr = err
				break
			}
			dispatchedShards++
		}
		tm.mu.Lock()
		summary.DurationMs = time.Since(t0).Milliseconds()
		if summary.Status == "cancelled" {
			// Cancel broadcast already succeeded; preserve terminal cancelled ledger.
		} else if dispatchedShards > 0 {
			// CT-05: Keep distributed dispatched status retryable whenever >=1 shard was accepted
			// by the broker and no cancel broadcast has succeeded yet.
			summary.Status = fmt.Sprintf("dispatched (%d shards)", dispatchedShards)
			if pubErr != nil {
				summary.Error = pubErr.Error()
			}
		} else if pubErr != nil && dispatchAttempted {
			// CT-01 / CT-05: A Publish error (e.g. receipt timeout) does not prove the broker
			// rejected the shard. Retain non-terminal dispatch_uncertain status and distTasks
			// tracking so operators can still reconcile and broadcast scan.cancel.
			summary.Status = "dispatch_uncertain"
			summary.Error = pubErr.Error()
		} else if pubErr != nil {
			summary.CompletedAt = time.Now().UTC()
			summary.Status = "failed"
			summary.Error = pubErr.Error()
			delete(tm.distTasks, summary.TaskID)
			delete(tm.remoteTasks, summary.TaskID)
			tm.removeDistTaskOrderLocked(summary.TaskID)
		} else {
			// Dispatched is non-terminal (storage confirmation happens asynchronously in distributed workers).
			summary.Status = fmt.Sprintf("dispatched (%d shards)", shards)
		}
		tm.tasks, _ = trimTaskSummaries(tm.tasks, 100)
		tm.mu.Unlock()
		tm.notifyStateChange()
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

	var storeForRun storage.Store = hooked
	if _, ok := backing.(storage.ConfirmedStore); ok {
		storeForRun = &confirmedLiveHookStore{liveHookStore: hooked}
	}

	maxOpen := req.MaxOpenPorts
	if maxOpen <= 0 {
		maxOpen = DefaultMaxOpenPortsPerIP
	}
	scanTask := &schema.ScanTask{
		TaskID:            summary.TaskID,
		Tenant:            summary.Tenant,
		Targets:           targetList,
		Exclude:           excludeList.Specs(),
		Ports:             tcpPorts,
		UDPPorts:          udpPorts,
		Profile:           req.Profile,
		RatePPS:           req.RatePPS,
		MaxOpenPortsPerIP: maxOpen,
		SNIMap:            sniMap,
	}
	err := RunAllInOne(ctx, PipelineConfig{
		Engine:            "connect",
		ConnectTimeout:    2 * time.Second,
		ProbeTimeout:      3 * time.Second,
		MaxOpenPortsPerIP: maxOpen,
		Exclude:           excludeList,
		ProbeEngine:       tm.probeEngine,
		DSLEngine:         tm.dslEngine,
		GeoEnricher:       geoEnr,
		VantageID:         vantageID,
		Store:             storeForRun,
	}, []*schema.ScanTask{scanTask})

	if err == nil && ctx.Err() == nil {
		tm.mu.RLock()
		reconcileFn := tm.onDisappear
		tm.mu.RUnlock()
		if reconcileFn != nil {
			for _, ev := range reconcileFn(ctx, targetList, tcpPorts, udpPorts, hooked.SeenKeys(), excludeList, summary.Tenant) {
				if backing != nil {
					if serr := backing.SaveEvent(ctx, ev); serr != nil {
						if err == nil {
							err = serr
						}
						continue
					}
					if flusher, ok := backing.(storage.SimpleFlusher); ok {
						if ferr := flusher.Flush(); ferr != nil {
							if err == nil {
								err = ferr
							}
							continue
						}
					} else if ctxFlusher, ok := backing.(storage.ContextFlusher); ok {
						if ferr := ctxFlusher.Flush(ctx); ferr != nil {
							if err == nil {
								err = ferr
							}
							continue
						}
					}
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

	if tm.osStore != nil {
		if ferr := tm.osStore.Flush(ctx); ferr != nil && err == nil {
			err = fmt.Errorf("opensearch flush failed: %w", ferr)
		}
	}
	if tm.liteStore != nil {
		if ferr := tm.liteStore.Flush(); ferr != nil && err == nil {
			err = fmt.Errorf("litestore flush failed: %w", ferr)
		}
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
	summary.AssetsFound = assets
	summary.EventsCount = events
	summary.CompletedAt = time.Now().UTC()
	summary.DurationMs = time.Since(t0).Milliseconds()
	if summary.Status != "cancelled" {
		if err != nil {
			summary.Status = "failed"
			summary.Error = err.Error()
		} else {
			summary.Status = "completed"
		}
	}
	tm.mu.Unlock()
	tm.notifyStateChange()
}

// SetStatePersister registers a durable persistence callback whose error aborts unrecoverable
// operations such as distributed shard dispatch before broker publish.
func (tm *TaskManager) SetStatePersister(fn func() error) {
	tm.mu.Lock()
	tm.statePersister = fn
	tm.directSubmitPersister = nil
	tm.mu.Unlock()
}

func (tm *TaskManager) setDirectSubmitPersister(fn func(candidate schema.TaskSummary, onCommit func()) error) {
	tm.mu.Lock()
	tm.directSubmitPersister = fn
	tm.mu.Unlock()
}

func (tm *TaskManager) persistState() error {
	tm.mu.RLock()
	persist := tm.statePersister
	tm.mu.RUnlock()
	if persist == nil {
		return nil
	}
	err := persist()
	if err == nil {
		tm.mu.Lock()
		if len(tm.pendingCancelPersist) > 0 {
			clear(tm.pendingCancelPersist)
			tm.pruneTaskMapsLocked()
		}
		tm.mu.Unlock()
	}
	return err
}

func (tm *TaskManager) notifyStateChange() {
	_ = tm.persistState()
}

// isCancellableDistributedStatus centralizes the non-terminal distributed ledger state check
// shared across controller restart recovery and operator cancellation (CT-02 / CT-05).
func isCancellableDistributedStatus(status string) bool {
	return strings.HasPrefix(status, "dispatching") ||
		strings.HasPrefix(status, "dispatched") ||
		strings.HasPrefix(status, "dispatch_uncertain")
}

// ExportTasks returns a race-free snapshot of the recent/in-flight task ledger for durable persistence (CT-02).
func (tm *TaskManager) ExportTasks() []schema.TaskSummary {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	out := make([]schema.TaskSummary, 0, len(tm.tasks))
	for _, t := range tm.tasks {
		if t != nil {
			out = append(out, *t)
		}
	}
	return out
}

// ExportRemoteTasks returns race-free copies of all non-terminal distributed tasks (including those
// evicted from the 100-item recent UI summary ring) so controller restarts retain full cancel ability (CT-02 / CT-05).
func (tm *TaskManager) ExportRemoteTasks() []schema.TaskSummary {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	if len(tm.distTasks) == 0 {
		return nil
	}
	out := make([]schema.TaskSummary, 0, len(tm.distTasks))
	seen := make(map[string]bool, len(tm.distTasks))
	for _, id := range tm.distTaskOrder {
		if !tm.distTasks[id] || seen[id] {
			continue
		}
		seen[id] = true
		if s, ok := tm.remoteTasks[id]; ok && s != nil {
			if s.Status != "" && !isCancellableDistributedStatus(s.Status) {
				continue
			}
			out = append(out, *s)
		} else {
			out = append(out, schema.TaskSummary{
				TaskID: id,
				Tenant: tm.taskTenants[id],
				Status: "dispatched",
			})
		}
	}
	for id := range tm.distTasks {
		if seen[id] {
			continue
		}
		if s, ok := tm.remoteTasks[id]; ok && s != nil {
			if s.Status != "" && !isCancellableDistributedStatus(s.Status) {
				continue
			}
			out = append(out, *s)
		} else {
			out = append(out, schema.TaskSummary{
				TaskID: id,
				Tenant: tm.taskTenants[id],
				Status: "dispatched",
			})
		}
	}
	return out
}

// RestoreRemoteTasks restores non-terminal distributed task ownership and cancellation records
// across controller restarts independently of the 100-item UI summary cap (CT-02 / CT-05).
// Tasks that never reached broker dispatch (e.g. "queued"/"running") are never promoted to dispatched (CT-01).
func (tm *TaskManager) RestoreRemoteTasks(tasks []schema.TaskSummary) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	for _, t := range tasks {
		if t.TaskID == "" {
			continue
		}
		if t.Status != "" && !isCancellableDistributedStatus(t.Status) {
			continue
		}
		cp := t
		if cp.Status == "" {
			cp.Status = "dispatched [recovered]"
		} else if strings.HasPrefix(cp.Status, "dispatching") {
			// CT-01: A crash while "dispatching" may have occurred before the first broker Publish;
			// preserve unconfirmed "dispatching [recovered]" evidence while keeping it cancellable.
			if !strings.Contains(cp.Status, "recovered") {
				cp.Status = "dispatching [recovered]"
			}
		} else if strings.HasPrefix(cp.Status, "dispatch_uncertain") {
			if !strings.Contains(cp.Status, "recovered") {
				cp.Status = "dispatch_uncertain [recovered]"
			}
		} else if !strings.Contains(cp.Status, "recovered") {
			cp.Status = cp.Status + " [recovered]"
		}
		tm.taskTenants[cp.TaskID] = cp.Tenant
		tm.trackDistTaskLocked(&cp)
	}
}

// RestoreTasks restores the persisted task ledger after a controller restart (CT-02).
// Local tasks that were mid-flight ("running"/"queued") transition cleanly to "interrupted",
// while distributed "dispatching" / "dispatched" / "dispatch_uncertain" tasks remain visible
// and cancellable without falsely promoting unconfirmed deliveries to confirmed dispatched status (CT-01).
func (tm *TaskManager) RestoreTasks(tasks []schema.TaskSummary) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	seen := make(map[string]bool, len(tm.tasks))
	for _, existing := range tm.tasks {
		if existing != nil {
			seen[existing.TaskID] = true
		}
	}
	now := time.Now().UTC()
	for _, t := range tasks {
		if t.TaskID == "" || seen[t.TaskID] {
			continue
		}
		cp := t
		tm.taskTenants[cp.TaskID] = cp.Tenant
		if cp.Status == "running" || cp.Status == "queued" {
			cp.Status = "interrupted"
			if cp.Error == "" {
				cp.Error = "controller restarted while task was in-flight"
			}
			if cp.CompletedAt.IsZero() {
				cp.CompletedAt = now
			}
		} else if isCancellableDistributedStatus(cp.Status) {
			// CT-01 / CT-02: Preserve unconfirmed dispatching/uncertain delivery evidence across
			// restarts instead of fabricating a confirmed "dispatched" status with 0 publishes.
			if strings.HasPrefix(cp.Status, "dispatching") {
				if !strings.Contains(cp.Status, "recovered") {
					cp.Status = "dispatching [recovered]"
				}
			} else if strings.HasPrefix(cp.Status, "dispatch_uncertain") {
				if !strings.Contains(cp.Status, "recovered") {
					cp.Status = "dispatch_uncertain [recovered]"
				}
			} else if !strings.Contains(cp.Status, "recovered") {
				cp.Status = cp.Status + " [recovered]"
			}
			tm.trackDistTaskLocked(&cp)
		}
		tm.tasks = append(tm.tasks, &cp)
		seen[cp.TaskID] = true
	}
	if len(tm.tasks) > 100 {
		tm.tasks, _ = trimTaskSummaries(tm.tasks, 100)
	}
	tm.pruneTaskMapsLocked()
}

// CancelTaskForTenant aborts a running, queued, or dispatched task if tenant == "" (global scope) or task.Tenant == tenant.
// For distributed tasks, publishes a CancelBroadcast on TopicScanCancel BEFORE marking the task cancelled so a
// failed broadcast never reports success or overwrites the ledger as cancelled (CT-05 / BU-02).
// Returns (false, true) when the task exists under a different tenant so callers can return 403 Forbidden (AP-01).
func (tm *TaskManager) CancelTaskForTenant(taskID, tenant string) (cancelled, forbidden bool) {
	cancelled, forbidden, _ = tm.CancelTaskWithError(taskID, tenant)
	return cancelled, forbidden
}

// CancelTaskWithError is like CancelTaskForTenant and additionally surfaces transport publish errors
// when cancelling a distributed task so API handlers can return 502 instead of 404 or 200.
func (tm *TaskManager) CancelTaskWithError(taskID, tenant string) (cancelled, forbidden bool, err error) {
	tenant = strings.TrimSpace(tenant)
	tm.mu.Lock()
	var target *schema.TaskSummary
	for _, t := range tm.tasks {
		if t.TaskID == taskID {
			target = t
			break
		}
	}
	_, hasActiveCancel := tm.cancels[taskID]
	ownerTenant, hasOwner := tm.taskTenants[taskID]
	// AP-01: Enforce tenant ownership independent of the 100-item summary ring buffer.
	// Fail closed whenever an active or distributed task lacks verifiable ownership for the caller.
	if tenant != "" {
		if target != nil {
			if target.Tenant != tenant {
				tm.mu.Unlock()
				return false, true, nil
			}
		} else if hasOwner {
			if ownerTenant != tenant {
				tm.mu.Unlock()
				return false, true, nil
			}
		} else if hasActiveCancel || tm.distTasks[taskID] || tm.pendingCancelPersist[taskID] {
			tm.mu.Unlock()
			return false, true, nil
		}
	}
	// CT-05: If an earlier cancellation already succeeded in memory/broker but failed to write
	// the state file (502), retrying the same cancel request after disk recovery persists the
	// durable cancelled status cleanly instead of returning 404.
	if tm.pendingCancelPersist[taskID] {
		tm.mu.Unlock()
		if serr := tm.persistState(); serr != nil {
			return false, false, fmt.Errorf("retry persist cancelled state for %s failed: %w", taskID, serr)
		}
		tm.mu.Lock()
		delete(tm.pendingCancelPersist, taskID)
		tm.pruneTaskMapsLocked()
		tm.mu.Unlock()
		return true, false, nil
	}
	isDistributed := (target != nil && (isCancellableDistributedStatus(target.Status) ||
		(tm.distTasks[taskID] && (target.Status == "queued" || target.Status == "running")))) ||
		(target == nil && tm.distTasks[taskID])
	if isDistributed {
		distBus := tm.distBus
		targetTenant := tenant
		if targetTenant == "" {
			if target != nil {
				targetTenant = target.Tenant
			} else if hasOwner {
				targetTenant = ownerTenant
			}
		}
		gen := tm.generation.Add(1)
		tm.mu.Unlock()

		if distBus == nil {
			perr := fmt.Errorf("distributed cancel bus unavailable for task %s", taskID)
			fmt.Fprintf(os.Stderr, "[control] %v\n", perr)
			return false, false, perr
		}
		bctx, bcancel := context.WithTimeout(context.Background(), 3*time.Second)
		perr := distBus.Publish(bctx, transport.TopicScanCancel, &schema.CancelBroadcast{
			TaskID:      taskID,
			Generation:  gen,
			Tenant:      targetTenant,
			Reason:      "cancelled by operator",
			CancelledAt: time.Now().UTC(),
		})
		bcancel()
		if perr != nil {
			// CT-05: Do NOT mark the ledger cancelled or abort context prematurely before a cancel
			// broadcast succeeds, so operators can reliably retry cancellation after broker recovery.
			fmt.Fprintf(os.Stderr, "[control] distributed cancel broadcast failed for %s: %v\n", taskID, perr)
			return false, false, fmt.Errorf("distributed cancel broadcast failed: %w", perr)
		}

		tm.mu.Lock()
		for _, t := range tm.tasks {
			if t.TaskID == taskID && t.Status != "completed" && t.Status != "failed" {
				t.Status = "cancelled"
				t.Error = "cancelled by operator"
				t.CompletedAt = time.Now().UTC()
				break
			}
		}
		if fn, hasCancel := tm.cancels[taskID]; hasCancel {
			fn()
			delete(tm.cancels, taskID)
		}
		delete(tm.distTasks, taskID)
		delete(tm.remoteTasks, taskID)
		tm.removeDistTaskOrderLocked(taskID)
		tm.pendingCancelPersist[taskID] = true
		tm.pruneTaskMapsLocked()
		tm.mu.Unlock()
		if serr := tm.persistState(); serr != nil {
			return false, false, fmt.Errorf("cancel broadcast sent for %s but state persistence failed: %w", taskID, serr)
		}
		tm.mu.Lock()
		delete(tm.pendingCancelPersist, taskID)
		tm.pruneTaskMapsLocked()
		tm.mu.Unlock()
		return true, false, nil
	}

	cancelFn, hasCancel := tm.cancels[taskID]
	found := false
	if target != nil && (target.Status == "running" || target.Status == "queued") {
		target.Status = "cancelled"
		target.Error = "cancelled by operator"
		target.CompletedAt = time.Now().UTC()
		found = true
	}
	if hasCancel {
		cancelFn()
		delete(tm.cancels, taskID)
		found = true
	}
	if found {
		tm.pendingCancelPersist[taskID] = true
	}
	tm.mu.Unlock()

	if found {
		if serr := tm.persistState(); serr != nil {
			return false, false, fmt.Errorf("cancel applied for %s but state persistence failed: %w", taskID, serr)
		}
		tm.mu.Lock()
		delete(tm.pendingCancelPersist, taskID)
		tm.pruneTaskMapsLocked()
		tm.mu.Unlock()
	}
	return found, false, nil
}

// ListTasks returns race-free value copies of recent task summaries.
func (tm *TaskManager) ListTasks() []*schema.TaskSummary {
	return tm.ListTasksForTenant("")
}

// ListTasksForTenant returns recent task summaries scoped to tenant (or all tasks when tenant == "").
func (tm *TaskManager) ListTasksForTenant(tenant string) []*schema.TaskSummary {
	tenant = strings.TrimSpace(tenant)
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	out := make([]*schema.TaskSummary, 0, len(tm.tasks))
	for _, t := range tm.tasks {
		if tenant != "" && t.Tenant != tenant {
			continue
		}
		cp := *t
		out = append(out, &cp)
	}
	return out
}

// AddSchedule registers a new recurring periodic scan schedule (enabled by default).
func (tm *TaskManager) AddSchedule(spec schema.ScheduleSpec) *schema.ScheduleSpec {
	spec.Enabled = true
	return tm.RestoreSchedule(spec)
}

// RestoreSchedule loads a persisted schedule while preserving its Enabled flag.
func (tm *TaskManager) RestoreSchedule(spec schema.ScheduleSpec) *schema.ScheduleSpec {
	if spec.ID == "" {
		spec.ID = fmt.Sprintf("sched-%d-%d", time.Now().UnixMilli(), tm.taskSeq.Add(1))
	}
	if spec.IntervalSeconds < 60 {
		spec.IntervalSeconds = 300
	}
	if spec.Profile == "" {
		spec.Profile = schema.ProfileIntranet
	}
	stored := spec
	tm.mu.Lock()
	tm.schedules[spec.ID] = &stored
	tm.mu.Unlock()
	cp := stored
	return &cp
}

// DeleteScheduleForTenant removes a schedule only if tenant == "" or schedule.Tenant == tenant.
func (tm *TaskManager) DeleteScheduleForTenant(id, tenant string) (deleted, forbidden bool) {
	id = strings.TrimSpace(id)
	tenant = strings.TrimSpace(tenant)
	if id == "" {
		return false, false
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()
	spec, ok := tm.schedules[id]
	if !ok {
		return false, false
	}
	if tenant != "" && spec.Tenant != tenant {
		return false, true
	}
	delete(tm.schedules, id)
	return true, false
}

// ListSchedules returns race-free value copies of all configured periodic scan schedules.
func (tm *TaskManager) ListSchedules() []*schema.ScheduleSpec {
	return tm.ListSchedulesForTenant("")
}

// ListSchedulesForTenant returns periodic scan schedules scoped to tenant (AP-01).
func (tm *TaskManager) ListSchedulesForTenant(tenant string) []*schema.ScheduleSpec {
	tenant = strings.TrimSpace(tenant)
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	out := make([]*schema.ScheduleSpec, 0, len(tm.schedules))
	for _, s := range tm.schedules {
		if tenant != "" && s.Tenant != tenant {
			continue
		}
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
					Tenant:   s.Tenant,
				})
			}
		}
	}
}

type liveHookStore struct {
	mu            sync.Mutex
	backing       storage.Store
	onAsset       func(*schema.AssetRecord)
	onEvent       func(*schema.AssetEvent)
	seenKeys      map[string]bool
	assets        int
	events        int
	pendingAssets []*schema.AssetRecord
	pendingEvents []*schema.AssetEvent
}

func (h *liveHookStore) isBufferedBackend() bool {
	if h.backing == nil {
		return false
	}
	_, ok := h.backing.(storage.ContextFlusher)
	return ok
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

func (h *liveHookStore) commitAsset(rec *schema.AssetRecord) {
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
}

func (h *liveHookStore) commitEvent(ev *schema.AssetEvent) {
	h.mu.Lock()
	h.events++
	h.mu.Unlock()
	if h.onEvent != nil {
		h.onEvent(ev)
	}
}

func (h *liveHookStore) SaveAsset(ctx context.Context, rec *schema.AssetRecord) error {
	// Persist to backing store BEFORE counting or updating live Web state (CT-01).
	if h.backing != nil {
		if err := h.backing.SaveAsset(ctx, rec); err != nil {
			return err
		}
	}
	if h.isBufferedBackend() {
		h.mu.Lock()
		h.pendingAssets = append(h.pendingAssets, rec)
		h.mu.Unlock()
		return nil
	}
	h.commitAsset(rec)
	return nil
}

func (h *liveHookStore) SaveEvent(ctx context.Context, ev *schema.AssetEvent) error {
	if h.backing != nil {
		if err := h.backing.SaveEvent(ctx, ev); err != nil {
			return err
		}
	}
	if h.isBufferedBackend() {
		h.mu.Lock()
		h.pendingEvents = append(h.pendingEvents, ev)
		h.mu.Unlock()
		return nil
	}
	h.commitEvent(ev)
	return nil
}

// confirmedLiveHookStore implements storage.ConfirmedStore ONLY when the underlying backing
// store itself implements ConfirmedStore (e.g. OpenSearchStore), avoiding per-record fsync storms
// on LiteStore during local single-binary scans.
type confirmedLiveHookStore struct {
	*liveHookStore
}

func (h *confirmedLiveHookStore) SaveAssetConfirmed(ctx context.Context, rec *schema.AssetRecord) error {
	if h.backing != nil {
		if cs, ok := h.backing.(storage.ConfirmedStore); ok {
			if err := cs.SaveAssetConfirmed(ctx, rec); err != nil {
				return err
			}
		} else if err := h.backing.SaveAsset(ctx, rec); err != nil {
			return err
		}
	}
	h.commitAsset(rec)
	return nil
}

func (h *confirmedLiveHookStore) SaveEventConfirmed(ctx context.Context, ev *schema.AssetEvent) error {
	if h.backing != nil {
		if cs, ok := h.backing.(storage.ConfirmedStore); ok {
			if err := cs.SaveEventConfirmed(ctx, ev); err != nil {
				return err
			}
		} else if err := h.backing.SaveEvent(ctx, ev); err != nil {
			return err
		}
	}
	h.commitEvent(ev)
	return nil
}

// Flush flushes the backing store and commits deferred asset/event counts & callbacks only on success.
// For LiteStore (unbuffered direct os.File writes), taskmgr performs a single final fsync at scan end.
func (h *liveHookStore) Flush(ctx context.Context) error {
	var ferr error
	if cf, ok := h.backing.(storage.ContextFlusher); ok {
		ferr = cf.Flush(ctx)
	}
	if ferr != nil {
		if storage.IsPermanent(ferr) {
			h.mu.Lock()
			h.pendingAssets = nil
			h.pendingEvents = nil
			h.mu.Unlock()
		}
		return ferr
	}
	h.mu.Lock()
	pa := h.pendingAssets
	pe := h.pendingEvents
	h.pendingAssets = nil
	h.pendingEvents = nil
	h.mu.Unlock()
	for _, ev := range pe {
		h.commitEvent(ev)
	}
	for _, rec := range pa {
		h.commitAsset(rec)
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
