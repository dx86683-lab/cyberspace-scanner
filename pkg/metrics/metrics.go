// Package metrics provides lock-free atomic pipeline counters and a zero-dependency
// Prometheus text exposition (version 0.0.4) HTTP handler for discovery, prober, and enricher telemetry.
package metrics

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// TaskReconcileCounters tracks per-task pipeline accounting so operators can reconcile
// buffered, persisted, redelivered, permanent-failed, and event delivery counts per task (AP-04).
type TaskReconcileCounters struct {
	TaskID          string `json:"task_id"`
	Buffered        uint64 `json:"buffered"`
	Persisted       uint64 `json:"persisted"`
	Redelivered     uint64 `json:"redelivered"`
	PermanentFailed uint64 `json:"permanent_failed"`
	EventsPersisted uint64 `json:"events_persisted"`
	EventsPublished uint64 `json:"events_published"`
}

// Registry holds lock-free Prometheus counters and bounded per-task reconciliation ledgers.
type Registry struct {
	DiscoverySent           atomic.Uint64
	DiscoveryExcluded       atomic.Uint64
	DiscoveryHits           atomic.Uint64
	DiscoveryRefused        atomic.Uint64
	DiscoveryTimeouts       atomic.Uint64
	DiscoveryUDPICMPUnreach atomic.Uint64
	ProberCompleted         atomic.Uint64
	ProberYAMLHits          atomic.Uint64
	ProberLZRFake           atomic.Uint64
	EnricherSaved           atomic.Uint64
	EnricherDriftEvent      atomic.Uint64
	BusPublishErrors        atomic.Uint64
	BusAcked                atomic.Uint64
	BusNaked                atomic.Uint64
	BusDropped              atomic.Uint64

	taskMu    sync.Mutex
	taskOrder []string
	tasks     map[string]*TaskReconcileCounters
}

// Default is the global process-wide metrics registry.
var Default = &Registry{}

func (r *Registry) getOrCreateTaskLocked(taskID string) *TaskReconcileCounters {
	if r.tasks == nil {
		r.tasks = make(map[string]*TaskReconcileCounters)
	}
	if entry, ok := r.tasks[taskID]; ok {
		return entry
	}
	if len(r.taskOrder) >= 256 {
		evict := r.taskOrder[0]
		r.taskOrder = r.taskOrder[1:]
		delete(r.tasks, evict)
	}
	entry := &TaskReconcileCounters{TaskID: taskID}
	r.tasks[taskID] = entry
	r.taskOrder = append(r.taskOrder, taskID)
	return entry
}

func (r *Registry) RecordTaskBuffered(taskID string, n uint64) {
	if taskID == "" || n == 0 {
		return
	}
	r.taskMu.Lock()
	r.getOrCreateTaskLocked(taskID).Buffered += n
	r.taskMu.Unlock()
}

func (r *Registry) RecordTaskPersisted(taskID string, n uint64) {
	if taskID == "" || n == 0 {
		return
	}
	r.taskMu.Lock()
	r.getOrCreateTaskLocked(taskID).Persisted += n
	r.taskMu.Unlock()
}

func (r *Registry) RecordTaskRedelivered(taskID string, n uint64) {
	if taskID == "" || n == 0 {
		return
	}
	r.taskMu.Lock()
	r.getOrCreateTaskLocked(taskID).Redelivered += n
	r.taskMu.Unlock()
}

func (r *Registry) RecordTaskPermanentFailed(taskID string, n uint64) {
	if taskID == "" || n == 0 {
		return
	}
	r.taskMu.Lock()
	r.getOrCreateTaskLocked(taskID).PermanentFailed += n
	r.taskMu.Unlock()
}

func (r *Registry) RecordTaskEvents(taskID string, persisted, published uint64) {
	if taskID == "" || (persisted == 0 && published == 0) {
		return
	}
	r.taskMu.Lock()
	e := r.getOrCreateTaskLocked(taskID)
	e.EventsPersisted += persisted
	e.EventsPublished += published
	r.taskMu.Unlock()
}

// TaskSnapshot returns a copy of the reconciliation counters for taskID.
func (r *Registry) TaskSnapshot(taskID string) (TaskReconcileCounters, bool) {
	r.taskMu.Lock()
	defer r.taskMu.Unlock()
	if r.tasks == nil {
		return TaskReconcileCounters{}, false
	}
	e, ok := r.tasks[taskID]
	if !ok {
		return TaskReconcileCounters{}, false
	}
	return *e, true
}

// RenderPrometheus formats all counters and per-task reconciliation ledgers in Prometheus 0.0.4 format.
func (r *Registry) RenderPrometheus() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, `# HELP cyberspace_discovery_targets_sent_total Total L4 targets probed by discovery.
# TYPE cyberspace_discovery_targets_sent_total counter
cyberspace_discovery_targets_sent_total %d
# HELP cyberspace_discovery_excluded_total Total targets skipped by exclude CIDR list.
# TYPE cyberspace_discovery_excluded_total counter
cyberspace_discovery_excluded_total %d
# HELP cyberspace_discovery_hits_total Total open L4 endpoints discovered.
# TYPE cyberspace_discovery_hits_total counter
cyberspace_discovery_hits_total %d
# HELP cyberspace_discovery_refused_total Total TCP targets explicitly returning connection refused.
# TYPE cyberspace_discovery_refused_total counter
cyberspace_discovery_refused_total %d
# HELP cyberspace_discovery_timeouts_total Total L4 targets timing out with no response.
# TYPE cyberspace_discovery_timeouts_total counter
cyberspace_discovery_timeouts_total %d
# HELP cyberspace_discovery_udp_icmp_unreach_total Total UDP probes receiving ICMP port unreachable.
# TYPE cyberspace_discovery_udp_icmp_unreach_total counter
cyberspace_discovery_udp_icmp_unreach_total %d
# HELP cyberspace_prober_completed_total Total L7 probes completed.
# TYPE cyberspace_prober_completed_total counter
cyberspace_prober_completed_total %d
# HELP cyberspace_prober_yaml_hits_total Total matches via declarative YAML probes.
# TYPE cyberspace_prober_yaml_hits_total counter
cyberspace_prober_yaml_hits_total %d
# HELP cyberspace_prober_lzr_fake_total Total ports short-circuited by LZR fake-port breaker.
# TYPE cyberspace_prober_lzr_fake_total counter
cyberspace_prober_lzr_fake_total %d
# HELP cyberspace_enricher_assets_saved_total Total enriched assets persisted to storage.
# TYPE cyberspace_enricher_assets_saved_total counter
cyberspace_enricher_assets_saved_total %d
# HELP cyberspace_enricher_drift_events_total Total Asset Drift events emitted.
# TYPE cyberspace_enricher_drift_events_total counter
cyberspace_enricher_drift_events_total %d
# HELP cyberspace_bus_publish_errors_total Total failed message publish attempts on the transport bus.
# TYPE cyberspace_bus_publish_errors_total counter
cyberspace_bus_publish_errors_total %d
# HELP cyberspace_bus_messages_acked_total Total durable bus deliveries explicitly acknowledged.
# TYPE cyberspace_bus_messages_acked_total counter
cyberspace_bus_messages_acked_total %d
# HELP cyberspace_bus_messages_naked_total Total durable bus deliveries negatively acknowledged for redelivery.
# TYPE cyberspace_bus_messages_naked_total counter
cyberspace_bus_messages_naked_total %d
# HELP cyberspace_bus_messages_dropped_total Total non-durable bus messages dropped due to subscriber backpressure.
# TYPE cyberspace_bus_messages_dropped_total counter
cyberspace_bus_messages_dropped_total %d
`,
		r.DiscoverySent.Load(),
		r.DiscoveryExcluded.Load(),
		r.DiscoveryHits.Load(),
		r.DiscoveryRefused.Load(),
		r.DiscoveryTimeouts.Load(),
		r.DiscoveryUDPICMPUnreach.Load(),
		r.ProberCompleted.Load(),
		r.ProberYAMLHits.Load(),
		r.ProberLZRFake.Load(),
		r.EnricherSaved.Load(),
		r.EnricherDriftEvent.Load(),
		r.BusPublishErrors.Load(),
		r.BusAcked.Load(),
		r.BusNaked.Load(),
		r.BusDropped.Load(),
	)

	r.taskMu.Lock()
	var ids []string
	for id := range r.tasks {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var snaps []TaskReconcileCounters
	for _, id := range ids {
		snaps = append(snaps, *r.tasks[id])
	}
	r.taskMu.Unlock()

	if len(snaps) > 0 {
		sb.WriteString("# HELP cyberspace_task_reconcile_total Per-task pipeline reconciliation counters.\n")
		sb.WriteString("# TYPE cyberspace_task_reconcile_total counter\n")
		for _, tc := range snaps {
			tid := escapePromLabelValue(tc.TaskID)
			fmt.Fprintf(&sb, "cyberspace_task_reconcile_total{task_id=\"%s\",stage=\"buffered\"} %d\n", tid, tc.Buffered)
			fmt.Fprintf(&sb, "cyberspace_task_reconcile_total{task_id=\"%s\",stage=\"persisted\"} %d\n", tid, tc.Persisted)
			fmt.Fprintf(&sb, "cyberspace_task_reconcile_total{task_id=\"%s\",stage=\"redelivered\"} %d\n", tid, tc.Redelivered)
			fmt.Fprintf(&sb, "cyberspace_task_reconcile_total{task_id=\"%s\",stage=\"permanent_failed\"} %d\n", tid, tc.PermanentFailed)
			fmt.Fprintf(&sb, "cyberspace_task_reconcile_total{task_id=\"%s\",stage=\"events_persisted\"} %d\n", tid, tc.EventsPersisted)
			fmt.Fprintf(&sb, "cyberspace_task_reconcile_total{task_id=\"%s\",stage=\"events_published\"} %d\n", tid, tc.EventsPublished)
		}
	}
	return sb.String()
}

func escapePromLabelValue(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			sb.WriteString(`\\`)
		case '"':
			sb.WriteString(`\"`)
		case '\n':
			sb.WriteString(`\n`)
		case '\r', '\t':
			sb.WriteByte(' ')
		default:
			if c < 0x20 || c == 0x7f {
				sb.WriteByte(' ')
			} else {
				sb.WriteByte(c)
			}
		}
	}
	return sb.String()
}

// Handler returns an http.Handler serving Prometheus /metrics.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(r.RenderPrometheus()))
	})
}
