package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
)

func TestAuditRBACErrorRedaction(t *testing.T) {
	const marker = "synthetic-canary-secret-999"
	cases := []string{
		"tenant-a:invalid-role:" + marker,
		"not-a-role-no-second-colon:" + marker,
		"admn:" + marker + ":part2",
		"tenant-a:" + marker + ":part2",
		marker,
	}
	for _, spec := range cases {
		err := NewRBACManager().LoadKeySpecs(spec)
		if err == nil {
			t.Fatalf("expected configuration validation error for %q", spec)
		}
		if strings.Contains(err.Error(), marker) {
			t.Errorf("configuration error contains the synthetic credential for %q: %v", spec, err)
		}
	}
}

func TestAuditTaskRejectsInvalidTarget(t *testing.T) {
	tm := NewTaskManager("", "", nil, nil, nil, nil, nil)
	defer func() { _ = tm.Close() }()
	_, err := tm.Submit(TaskRequest{Targets: "invalid---not-an-ip", Ports: "80"})
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		x := tm.ListTasks()
		if len(x) > 0 && !x[0].CompletedAt.IsZero() {
			if x[0].Status == "completed" {
				t.Errorf("invalid target received terminal completed with %d assets", x[0].AssetsFound)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("timeout")
}

func TestAuditMultiTenantIsolation(t *testing.T) {
	srv, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	if err := srv.LoadRBACKeys("tenant-a:operator:key-a,tenant-b:operator:key-b,admin:key-global"); err != nil {
		t.Fatal(err)
	}
	// Seed assets belonging to tenant-a and tenant-b.
	srv.UpsertAsset(&schema.AssetRecord{IP: "198.51.100.10", Port: 80, Transport: "tcp", Protocol: "http", Tenant: "tenant-a", ProbedAt: time.Now().UTC()})
	srv.UpsertAsset(&schema.AssetRecord{IP: "198.51.100.20", Port: 443, Transport: "tcp", Protocol: "https", Tenant: "tenant-b", ProbedAt: time.Now().UTC()})

	h := srv.Handler()

	// 1. Search isolation: tenant-a only sees tenant-a assets.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/search?q=", nil)
	req.Header.Set("X-API-Key", "key-a")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("search status=%d body=%s", rec.Code, rec.Body.String())
	}
	var sr struct {
		Total   int                  `json:"total"`
		Results []schema.AssetRecord `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sr); err != nil {
		t.Fatal(err)
	}
	if sr.Total != 1 || len(sr.Results) != 1 || sr.Results[0].Tenant != "tenant-a" {
		t.Fatalf("tenant-a search leaked cross-tenant assets: %+v", sr)
	}

	// 2. Export isolation (JSON streaming): tenant-b only sees tenant-b assets.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/export?format=json", nil)
	req.Header.Set("X-API-Key", "key-b")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("export status=%d", rec.Code)
	}
	var exported []schema.AssetRecord
	if err := json.Unmarshal(rec.Body.Bytes(), &exported); err != nil {
		t.Fatalf("decode streamed JSON export: %v (body=%s)", err, rec.Body.String())
	}
	if len(exported) != 1 || exported[0].Tenant != "tenant-b" {
		t.Fatalf("tenant-b export leaked cross-tenant assets: %+v", exported)
	}

	// 3. Task list & cross-tenant cancel isolation.
	sumA, err := srv.tm.Submit(TaskRequest{Targets: "203.0.113.1", Ports: "80", Tenant: "tenant-a"})
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/tasks", nil)
	req.Header.Set("X-API-Key", "key-b")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var taskResp struct {
		Tasks []schema.TaskSummary `json:"tasks"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &taskResp)
	if len(taskResp.Tasks) != 0 {
		t.Fatalf("tenant-b listed tenant-a tasks: %+v", taskResp.Tasks)
	}

	// Cross-tenant cancel MUST return 403 Forbidden.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/tasks/"+sumA.TaskID+"/cancel", nil)
	req.Header.Set("X-API-Key", "key-b")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for cross-tenant task cancel, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 4. Events, Schedules, Vulns/Summary, Report, History isolation.
	srv.AppendEvent(&schema.AssetEvent{Tenant: "tenant-a", EventType: "asset_discovered", IP: "198.51.100.10", Port: 80, ObservedAt: time.Now().UTC()})
	req = httptest.NewRequest(http.MethodGet, "/api/v1/events", nil)
	req.Header.Set("X-API-Key", "key-b")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "198.51.100.10") {
		t.Fatalf("tenant-b /api/v1/events leaked tenant-a event: %s", rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/history/198.51.100.10", nil)
	req.Header.Set("X-API-Key", "key-b")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), `"port":80`) {
		t.Fatalf("tenant-b /api/v1/history leaked tenant-a history: %s", rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/report?format=json", nil)
	req.Header.Set("X-API-Key", "key-b")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "198.51.100.10") {
		t.Fatalf("tenant-b /api/v1/report leaked tenant-a host: %s", rec.Body.String())
	}
	schedA := srv.tm.AddSchedule(schema.ScheduleSpec{Tenant: "tenant-a", Name: "s-a", Targets: "198.51.100.10", Ports: "80", IntervalSeconds: 300})
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/schedules/"+schedA.ID, nil)
	req.Header.Set("X-API-Key", "key-b")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for cross-tenant schedule delete, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestAuditWebReloadMonotonic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "assets.jsonl")
	now := time.Unix(2000, 0).UTC()
	newer := schema.AssetRecord{IP: "198.51.100.5", Port: 443, Transport: "tcp", Protocol: "https", ProbedAt: now, StateHash: "good"}
	older := schema.AssetRecord{IP: "198.51.100.5", Port: 443, Transport: "tcp", Protocol: "unknown", ProbedAt: now.Add(-time.Minute), StateHash: "older"}
	b1, _ := json.Marshal(newer)
	b2, _ := json.Marshal(older)
	if err := os.WriteFile(path, append(append(b1, '\n'), append(b2, '\n')...), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := NewSearchServer(path, "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	assets := srv.snapshotAssets()
	if len(assets) != 1 || assets[0].Protocol != "https" || assets[0].StateHash != "good" {
		t.Fatalf("reload degraded monotonic asset state: %+v", assets)
	}
}

func TestAuditDisappearSkipsExcludedAssets(t *testing.T) {
	srv, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	srv.UpsertAsset(&schema.AssetRecord{IP: "198.51.100.99", Port: 80, Transport: "tcp", Protocol: "http", ProbedAt: time.Now().UTC()})
	el, err := netengine.NewExcludeList([]string{"198.51.100.99/32"})
	if err != nil {
		t.Fatal(err)
	}
	srv.dynExcludes.Store(el)
	evts := srv.reconcileDisappearedAssets(context.Background(), []string{"198.51.100.99"}, []uint16{80}, nil, map[string]bool{}, nil, "")
	if len(evts) != 0 {
		t.Fatalf("dynamically excluded asset was wrongly marked disappeared: %+v", evts)
	}
	// Also verify task-level ExcludeList prevents deletion even across multiple consecutive misses!
	srv.dynExcludes.Store(nil)
	for i := 0; i < 3; i++ {
		evts2 := srv.reconcileDisappearedAssets(context.Background(), []string{"198.51.100.99"}, []uint16{80}, nil, map[string]bool{}, el, "")
		if len(evts2) != 0 || len(srv.snapshotAssets()) != 1 {
			t.Fatalf("task-excluded asset was wrongly removed on round %d: evts=%d assets=%d", i+1, len(evts2), len(srv.snapshotAssets()))
		}
	}
}

func TestAuditTaskLedgerPersistenceAndDistributedCancelBroadcast(t *testing.T) {
	// CT-02: Task ledger survives controller restart; in-flight local tasks recover as interrupted,
	// while distributed dispatched tasks recover and remain cancellable with CancelBroadcast (CT-05).
	statePath := filepath.Join(t.TempDir(), "state.json")
	srv1, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv1.SetStateFile(statePath); err != nil {
		t.Fatal(err)
	}
	bus := transport.NewInMemBus(16)
	defer func() { _ = bus.Close() }()
	cancelCh, err := bus.Subscribe(transport.TopicScanCancel, 8)
	if err != nil {
		t.Fatal(err)
	}
	srv1.tm.RestoreTasks([]schema.TaskSummary{
		{TaskID: "local-inflight", Tenant: "alpha", Status: "running", Targets: "203.0.113.1"},
		{TaskID: "dist-1", Tenant: "alpha", Status: "dispatched (2 shards)", Targets: "203.0.113.2"},
	})
	srv1.saveState()
	_ = srv1.Close()

	// Restart fresh controller from persisted state file.
	srv2, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Close() }()
	srv2.SetDistributedBus(bus)
	if err := srv2.SetStateFile(statePath); err != nil {
		t.Fatal(err)
	}
	tasks := srv2.tm.ListTasksForTenant("alpha")
	if len(tasks) != 2 {
		t.Fatalf("expected 2 recovered tasks after restart, got %+v", tasks)
	}
	byID := map[string]string{}
	for _, tk := range tasks {
		byID[tk.TaskID] = tk.Status
	}
	if byID["local-inflight"] != "interrupted" {
		t.Fatalf("expected local-inflight recovered as interrupted, got %q", byID["local-inflight"])
	}
	if !strings.HasPrefix(byID["dist-1"], "dispatched") {
		t.Fatalf("expected dist-1 recovered as dispatched, got %q", byID["dist-1"])
	}
	// Cancel recovered distributed task -> MUST broadcast CancelBroadcast on TopicScanCancel!
	cancelled, forbidden := srv2.tm.CancelTaskForTenant("dist-1", "alpha")
	if !cancelled || forbidden {
		t.Fatalf("expected distributed task cancellation to succeed, got cancelled=%v forbidden=%v", cancelled, forbidden)
	}
	select {
	case msg := <-cancelCh:
		cb, ok := msg.(*schema.CancelBroadcast)
		if !ok || cb == nil || cb.TaskID != "dist-1" || cb.Tenant != "alpha" {
			t.Fatalf("unexpected CancelBroadcast payload: %#v", msg)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for TopicScanCancel broadcast")
	}
}
