package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestRegistryConcurrentUpdatesAndPrometheusFormat(t *testing.T) {
	reg := &Registry{}

	// Stress concurrent lock-free increments across all counters under -race.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				reg.DiscoverySent.Add(1)
				reg.DiscoveryExcluded.Add(2)
				reg.DiscoveryHits.Add(3)
				reg.ProberCompleted.Add(4)
				reg.ProberYAMLHits.Add(5)
				reg.ProberLZRFake.Add(6)
				reg.EnricherSaved.Add(7)
				reg.EnricherDriftEvent.Add(8)
			}
		}()
	}
	wg.Wait()

	body := reg.RenderPrometheus()
	wantLines := []string{
		"# TYPE cyberspace_discovery_targets_sent_total counter",
		"cyberspace_discovery_targets_sent_total 800",
		"cyberspace_discovery_excluded_total 1600",
		"cyberspace_discovery_hits_total 2400",
		"cyberspace_prober_completed_total 3200",
		"cyberspace_prober_yaml_hits_total 4000",
		"cyberspace_prober_lzr_fake_total 4800",
		"cyberspace_enricher_assets_saved_total 5600",
		"cyberspace_enricher_drift_events_total 6400",
	}
	for _, want := range wantLines {
		if !strings.Contains(body, want) {
			t.Errorf("RenderPrometheus missing %q\nbody:\n%s", want, body)
		}
	}

	// Verify HTTP handler serves standard Prometheus 0.0.4 Content-Type and body.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reg.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/plain; version=0.0.4") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	if rec.Body.String() != body {
		t.Fatalf("HTTP handler output diverged from RenderPrometheus")
	}
}

func TestPrometheusTaskIDLabelEscaping(t *testing.T) {
	reg := &Registry{}
	reg.RecordTaskBuffered("t\\1\"quote\nline\ttab", 10)
	body := reg.RenderPrometheus()
	wantLabel := `task_id="t\\1\"quote\nline tab"`
	if !strings.Contains(body, wantLabel) {
		t.Fatalf("expected Prometheus 0.0.4 escaped task_id %q, got:\n%s", wantLabel, body)
	}
}
