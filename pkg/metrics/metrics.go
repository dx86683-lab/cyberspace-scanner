// Package metrics provides lock-free atomic pipeline counters and a zero-dependency
// Prometheus text exposition (version 0.0.4) HTTP handler for discovery, prober, and enricher telemetry.
package metrics

import (
	"fmt"
	"net/http"
	"sync/atomic"
)

// Registry holds lock-free Prometheus counters for the scanning pipeline.
type Registry struct {
	DiscoverySent      atomic.Uint64
	DiscoveryExcluded  atomic.Uint64
	DiscoveryHits      atomic.Uint64
	ProberCompleted    atomic.Uint64
	ProberYAMLHits     atomic.Uint64
	ProberLZRFake      atomic.Uint64
	EnricherSaved      atomic.Uint64
	EnricherDriftEvent atomic.Uint64
}

// Default is the global process-wide metrics registry.
var Default = &Registry{}

// RenderPrometheus formats all counters in standard Prometheus text exposition format (0.0.4).
func (r *Registry) RenderPrometheus() string {
	return fmt.Sprintf(`# HELP cyberspace_discovery_targets_sent_total Total L4 targets probed by discovery.
# TYPE cyberspace_discovery_targets_sent_total counter
cyberspace_discovery_targets_sent_total %d
# HELP cyberspace_discovery_excluded_total Total targets skipped by exclude CIDR list.
# TYPE cyberspace_discovery_excluded_total counter
cyberspace_discovery_excluded_total %d
# HELP cyberspace_discovery_hits_total Total open L4 endpoints discovered.
# TYPE cyberspace_discovery_hits_total counter
cyberspace_discovery_hits_total %d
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
`,
		r.DiscoverySent.Load(),
		r.DiscoveryExcluded.Load(),
		r.DiscoveryHits.Load(),
		r.ProberCompleted.Load(),
		r.ProberYAMLHits.Load(),
		r.ProberLZRFake.Load(),
		r.EnricherSaved.Load(),
		r.EnricherDriftEvent.Load(),
	)
}

// Handler returns an http.Handler serving Prometheus /metrics.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(r.RenderPrometheus()))
	})
}
