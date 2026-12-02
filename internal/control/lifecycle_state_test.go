package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/storage"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
)

func TestControlStatePersistenceAcrossRestart(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "control_state.json")

	srv1, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatalf("NewSearchServer 1: %v", err)
	}
	srv1.SetAllowPrivate(true)
	if err := srv1.SetStateFile(statePath); err != nil {
		t.Fatalf("SetStateFile 1: %v", err)
	}
	h1 := srv1.Handler()

	// Create schedule, webhook, and dynamic opt-out exclude via HTTP API.
	r1 := httptest.NewRecorder()
	h1.ServeHTTP(r1, httptest.NewRequest(http.MethodPost, "/api/v1/schedules", bytes.NewBufferString(`{"name":"Nightly","targets":"198.51.100.0/24","ports":"80,443","profile":"internet","interval_seconds":1800}`)))
	if r1.Code != http.StatusCreated {
		t.Fatalf("create schedule: %d %s", r1.Code, r1.Body.String())
	}

	r2 := httptest.NewRecorder()
	h1.ServeHTTP(r2, httptest.NewRequest(http.MethodPost, "/api/v1/webhooks", bytes.NewBufferString(`{"name":"DingSOC","type":"dingtalk","url":"http://127.0.0.1:9999/robot?access_token=topsecret999","event_types":["high_risk_exposure","asset_disappeared"],"enabled":true}`)))
	if r2.Code != http.StatusCreated {
		t.Fatalf("create webhook: %d %s", r2.Code, r2.Body.String())
	}

	r3 := httptest.NewRecorder()
	h1.ServeHTTP(r3, httptest.NewRequest(http.MethodPost, "/api/v1/excludes", bytes.NewBufferString(`{"cidr":"198.51.100.8/32","reason":"opt-out ticket #42"}`)))
	if r3.Code != http.StatusCreated {
		t.Fatalf("create exclude: %d %s", r3.Code, r3.Body.String())
	}
	_ = srv1.Close()

	// Verify 0600 permission on disk (protects webhook tokens).
	fi, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("stat state file: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms on state file, got %o", fi.Mode().Perm())
	}

	// Simulate fresh process restart loading same state file.
	srv2, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatalf("NewSearchServer 2: %v", err)
	}
	defer func() { _ = srv2.Close() }()
	srv2.SetAllowPrivate(true)
	if err := srv2.SetStateFile(statePath); err != nil {
		t.Fatalf("SetStateFile 2: %v", err)
	}

	if got := srv2.tm.ListSchedules(); len(got) != 1 || got[0].Name != "Nightly" || got[0].Targets != "198.51.100.0/24" {
		t.Fatalf("schedules not restored: %+v", got)
	}
	if got := srv2.webhooks.List(); len(got) != 1 || got[0].Name != "DingSOC" || got[0].Type != "dingtalk" {
		t.Fatalf("webhooks not restored: %+v", got)
	}
	if exported := srv2.webhooks.ExportTargets(); len(exported) != 1 || exported[0].URL != "http://127.0.0.1:9999/robot?access_token=topsecret999" {
		t.Fatalf("unmasked webhook URL not preserved across restart: %+v", exported)
	}
	if dyn := srv2.dynExcludes.Load(); dyn == nil || !dyn.ContainsString("198.51.100.8") {
		t.Fatalf("dynamic opt-out exclude not restored atomically")
	}
}

func TestAssetDisappearanceDriftEntityMaterializationAndVantageDiff(t *testing.T) {
	srv, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatalf("NewSearchServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	t0 := time.Now().UTC().Add(-5 * time.Minute)
	t1 := time.Now().UTC()

	// Two hosts sharing an SPKI => live EntityID materialization + cached EntityGraph.
	srv.UpsertAsset(&schema.AssetRecord{
		IP: "203.0.113.10", Port: 443, Transport: "tcp", Protocol: "https",
		VantageID: "vantage-us",
		TLS:       &schema.TLSInfo{SPKISHA256: "deadbeefcafe01", CertSHA256: "cert-us-aaa"},
		HTTP:      &schema.HTTPInfo{StatusCode: 200, Title: "Portal"},
		ProbedAt:  t0,
	})
	srv.UpsertAsset(&schema.AssetRecord{
		IP: "203.0.113.10", Port: 443, Transport: "tcp", Protocol: "https",
		VantageID: "vantage-cn",
		TLS:       &schema.TLSInfo{SPKISHA256: "deadbeefcafe01", CertSHA256: "cert-cn-bbb"},
		HTTP:      &schema.HTTPInfo{StatusCode: 403, Title: "GeoBlocked"},
		ProbedAt:  t1,
	})
	srv.UpsertAsset(&schema.AssetRecord{
		IP: "203.0.113.11", Port: 443, Transport: "tcp", Protocol: "https",
		VantageID: "vantage-us",
		TLS:       &schema.TLSInfo{SPKISHA256: "deadbeefcafe01", CertSHA256: "cert-us-aaa"},
		ProbedAt:  t1,
	})
	// Extra port on 203.0.113.10 that will disappear when re-scanned.
	srv.UpsertAsset(&schema.AssetRecord{
		IP: "203.0.113.10", Port: 8080, Transport: "tcp", Protocol: "http",
		VantageID: "vantage-us",
		ProbedAt:  t0,
	})

	h := srv.Handler()

	// 1. Live EntityID is materialized and searchable via CFS query entity_id!="".
	rEnt := httptest.NewRecorder()
	h.ServeHTTP(rEnt, httptest.NewRequest(http.MethodGet, `/api/v1/search/next?q=entity_id!=""`, nil))
	if rEnt.Code != http.StatusOK {
		t.Fatalf("search entity_id: %d %s", rEnt.Code, rEnt.Body.String())
	}
	var sr struct {
		Results []schema.AssetRecord `json:"results"`
	}
	_ = json.Unmarshal(rEnt.Body.Bytes(), &sr)
	if len(sr.Results) != 2 || sr.Results[0].EntityID == "" || sr.Results[0].EntityID != sr.Results[1].EntityID {
		t.Fatalf("expected 2 assets sharing live EntityID, got %+v", sr.Results)
	}

	// 2. Multi-vantage observation diff detects TLS cert & HTTP status divergence between vantage-us and vantage-cn.
	rVD := httptest.NewRecorder()
	h.ServeHTTP(rVD, httptest.NewRequest(http.MethodGet, "/api/v1/vantages/diff?ip=203.0.113.10", nil))
	if rVD.Code != http.StatusOK {
		t.Fatalf("vantage diff: %d %s", rVD.Code, rVD.Body.String())
	}
	var vd struct {
		VantageCount  int                  `json:"vantage_count"`
		Consistent    bool                 `json:"consistent"`
		Discrepancies []VantageDiscrepancy `json:"discrepancies"`
	}
	_ = json.Unmarshal(rVD.Body.Bytes(), &vd)
	if vd.VantageCount != 2 || vd.Consistent || len(vd.Discrepancies) < 2 {
		t.Fatalf("expected cross-vantage discrepancies, got %+v", vd)
	}

	// 3. Asset disappearance drift with CT-06 consecutive-miss grace period (default threshold=2):
	// First transient miss must keep 8080 alive; 2nd consecutive miss deletes once & preserves history!
	seen := map[string]bool{
		"203.0.113.10:443/tcp/": true,
	}
	miss1 := srv.reconcileDisappearedAssets(context.Background(), []string{"203.0.113.10"}, []uint16{443, 8080}, nil, seen, nil, "")
	if len(miss1) != 0 {
		t.Fatalf("expected 0 disappearance events on 1st transient miss (grace=2), got %+v", miss1)
	}
	disappeared := srv.reconcileDisappearedAssets(context.Background(), []string{"203.0.113.10"}, []uint16{443, 8080}, nil, seen, nil, "")
	if len(disappeared) != 1 || disappeared[0].EventType != "asset_disappeared" || disappeared[0].Port != 8080 {
		t.Fatalf("expected 1 asset_disappeared event for port 8080 on 2nd consecutive miss, got %+v", disappeared)
	}
	// Subsequent reconciliation over same scope must NOT re-emit duplicate alert.
	again := srv.reconcileDisappearedAssets(context.Background(), []string{"203.0.113.10"}, []uint16{443, 8080}, nil, seen, nil, "")
	if len(again) != 0 {
		t.Fatalf("expected 0 duplicate disappearance events, got %+v", again)
	}
	// History snapshots for 203.0.113.10:8080 remain intact!
	rHist := httptest.NewRecorder()
	h.ServeHTTP(rHist, httptest.NewRequest(http.MethodGet, "/api/v1/history/203.0.113.10?port=8080", nil))
	var hr struct {
		Count int `json:"count"`
	}
	_ = json.Unmarshal(rHist.Body.Bytes(), &hr)
	if hr.Count != 1 {
		t.Fatalf("expected disappeared asset history preserved (count=1), got %d", hr.Count)
	}
}

func TestBatch5UpsertGuardTenantAuditAndExcludeDeleteAdminOnly(t *testing.T) {
	srv, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatalf("NewSearchServer: %v", err)
	}
	defer func() { _ = srv.Close() }()
	if err := srv.LoadRBACKeys("operator:global-op,admin:global-adm,acme:operator:op-secret,secops:admin:adm-secret"); err != nil {
		t.Fatalf("LoadRBACKeys: %v", err)
	}

	// 1. UpsertAsset monotonic ProbedAt & no-"unknown" degradation guard.
	now := time.Now().UTC()
	srv.UpsertAsset(&schema.AssetRecord{IP: "203.0.113.42", Port: 443, Transport: "tcp", Protocol: "https", ProbedAt: now})
	srv.UpsertAsset(&schema.AssetRecord{IP: "203.0.113.42", Port: 443, Transport: "tcp", Protocol: "http", ProbedAt: now.Add(-time.Minute)})
	srv.UpsertAsset(&schema.AssetRecord{IP: "203.0.113.42", Port: 443, Transport: "tcp", Protocol: "unknown", ProbedAt: now.Add(time.Minute)})
	assets := srv.snapshotAssets()
	if len(assets) != 1 || assets[0].Protocol != "https" {
		t.Fatalf("expected verified https preserved against stale/unknown overwrites, got %+v", assets)
	}

	h := srv.Handler()
	// 2. Cluster-global operator CAN POST /api/v1/excludes -> 201.
	reqPost := httptest.NewRequest(http.MethodPost, "/api/v1/excludes", bytes.NewBufferString(`{"cidr":"198.51.100.0/24","reason":"opt-out"}`))
	reqPost.Header.Set("X-API-Key", "global-op")
	recPost := httptest.NewRecorder()
	h.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusCreated && recPost.Code != http.StatusOK {
		t.Fatalf("expected global operator POST /api/v1/excludes 201, got %d: %s", recPost.Code, recPost.Body.String())
	}

	// 3. Global operator CANNOT DELETE /api/v1/excludes (must require RoleAdmin -> 403).
	reqDelOp := httptest.NewRequest(http.MethodDelete, "/api/v1/excludes?cidr=198.51.100.0/24", nil)
	reqDelOp.Header.Set("X-API-Key", "global-op")
	recDelOp := httptest.NewRecorder()
	h.ServeHTTP(recDelOp, reqDelOp)
	if recDelOp.Code != http.StatusForbidden {
		t.Fatalf("expected operator DELETE /api/v1/excludes 403, got %d: %s", recDelOp.Code, recDelOp.Body.String())
	}

	// 4. Tenant-scoped principals CANNOT mutate global /api/v1/excludes (AP-01 -> 403), and AuditEntry still records Tenant.
	reqTenantPost := httptest.NewRequest(http.MethodPost, "/api/v1/excludes", bytes.NewBufferString(`{"cidr":"198.51.100.0/24","reason":"tenant-attempt"}`))
	reqTenantPost.Header.Set("X-API-Key", "op-secret")
	recTenantPost := httptest.NewRecorder()
	h.ServeHTTP(recTenantPost, reqTenantPost)
	if recTenantPost.Code != http.StatusForbidden {
		t.Fatalf("expected tenant operator POST /api/v1/excludes 403, got %d: %s", recTenantPost.Code, recTenantPost.Body.String())
	}
	reqTenantDel := httptest.NewRequest(http.MethodDelete, "/api/v1/excludes?cidr=198.51.100.0/24", nil)
	reqTenantDel.Header.Set("X-API-Key", "adm-secret")
	recTenantDel := httptest.NewRecorder()
	h.ServeHTTP(recTenantDel, reqTenantDel)
	if recTenantDel.Code != http.StatusForbidden {
		t.Fatalf("expected tenant admin DELETE /api/v1/excludes 403, got %d: %s", recTenantDel.Code, recTenantDel.Body.String())
	}

	// 5. Cluster-global Admin CAN DELETE /api/v1/excludes -> 200.
	reqDelAdm := httptest.NewRequest(http.MethodDelete, "/api/v1/excludes?cidr=198.51.100.0/24", nil)
	reqDelAdm.Header.Set("X-API-Key", "global-adm")
	recDelAdm := httptest.NewRecorder()
	h.ServeHTTP(recDelAdm, reqDelAdm)
	if recDelAdm.Code != http.StatusOK {
		t.Fatalf("expected global admin DELETE /api/v1/excludes 200, got %d: %s", recDelAdm.Code, recDelAdm.Body.String())
	}

	// 6. Audit log entries MUST include Tenant metadata.
	entries := srv.rbac.RecentAudit(10)
	foundAcme := false
	foundSecops := false
	for _, e := range entries {
		if e.Tenant == "acme" && e.Path == "/api/v1/excludes" {
			foundAcme = true
		}
		if e.Tenant == "secops" && e.Method == http.MethodDelete {
			foundSecops = true
		}
	}
	if !foundAcme || !foundSecops {
		t.Fatalf("expected Tenant populated on audit entries (acme=%v secops=%v), got %+v", foundAcme, foundSecops, entries)
	}

	// 7. AP-01: /metrics MUST reject tenant-scoped viewers (403) while allowing cluster-global principals (200).
	reqTenantMetrics := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqTenantMetrics.Header.Set("X-API-Key", "op-secret")
	recTenantMetrics := httptest.NewRecorder()
	h.ServeHTTP(recTenantMetrics, reqTenantMetrics)
	if recTenantMetrics.Code != http.StatusForbidden {
		t.Fatalf("expected tenant principal GET /metrics 403, got %d: %s", recTenantMetrics.Code, recTenantMetrics.Body.String())
	}
	reqGlobalMetrics := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqGlobalMetrics.Header.Set("X-API-Key", "global-op")
	recGlobalMetrics := httptest.NewRecorder()
	h.ServeHTTP(recGlobalMetrics, reqGlobalMetrics)
	if recGlobalMetrics.Code != http.StatusOK {
		t.Fatalf("expected global principal GET /metrics 200, got %d", recGlobalMetrics.Code)
	}
}

type failingCancelBus struct {
	transport.Bus
}

func (f failingCancelBus) Publish(ctx context.Context, topic string, payload any) error {
	if topic == transport.TopicScanCancel {
		return fmt.Errorf("broker unavailable")
	}
	return f.Bus.Publish(ctx, topic, payload)
}

func TestAuditCancelPublishFailureAndExportMidStreamTrailer(t *testing.T) {
	// CT-05 / BU-02: Failed distributed cancel publish MUST NOT claim cancelled or mutate ledger.
	tm := NewTaskManager("", "", nil, nil, nil, nil, nil)
	defer func() { _ = tm.Close() }()
	tm.SetDistributedBus(failingCancelBus{Bus: transport.NewInMemBus(8)}, nil)
	tm.RestoreTasks([]schema.TaskSummary{{
		TaskID: "dist-fail-1",
		Status: "dispatched (2 shards)",
	}})
	if cancelled, forbidden, err := tm.CancelTaskWithError("dist-fail-1", ""); cancelled || forbidden || err == nil {
		t.Fatalf("expected failed cancel broadcast to return cancelled=false err!=nil, got (%v,%v,%v)", cancelled, forbidden, err)
	}
	tasks := tm.ListTasks()
	if len(tasks) != 1 || tasks[0].Status == "cancelled" {
		t.Fatalf("task ledger wrongly mutated to cancelled after failed publish: %+v", tasks)
	}

	// AP-03: Mid-stream OpenSearch 503 failure on page 2 of CSV export MUST surface X-Export-Error trailer.
	var pageCalls int
	osMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/_search") {
			pageCalls++
			if pageCalls == 1 {
				w.Header().Set("Content-Type", "application/json")
				var sb strings.Builder
				sb.WriteString(`{"hits":{"total":{"value":2001},"hits":[`)
				for i := 0; i < 2000; i++ {
					if i > 0 {
						sb.WriteByte(',')
					}
					fmt.Fprintf(&sb, `{"_source":{"ip":"192.0.2.%d","port":%d,"transport":"tcp","protocol":"http"},"sort":[1000,"192.0.2.%d",%d,"tcp",""]}`,
						(i%250)+1, 1000+i, (i%250)+1, 1000+i)
				}
				sb.WriteString(`]}}`)
				_, _ = w.Write([]byte(sb.String()))
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"page 2 backend unavailable"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer osMock.Close()
	osStore, err := storage.NewOpenSearchStore(context.Background(), storage.OpenSearchConfig{BaseURL: osMock.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = osStore.Close() }()

	srv, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.os = osStore
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/v1/export?format=csv&limit=2001")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected HTTP 502 on mid-stream CSV export failure, got %d body=%s", resp.StatusCode, string(body))
	}
	if resp.Header.Get("X-Export-Complete") == "true" {
		t.Fatalf("incomplete export must never report X-Export-Complete=true")
	}
}

type blockingDispatchBus struct {
	transport.Bus
	published chan struct{}
	release   chan struct{}
	cancels   atomic.Int32
}

func (b *blockingDispatchBus) Publish(_ context.Context, topic string, _ any) error {
	switch topic {
	case transport.TopicScanTasks:
		close(b.published)
		<-b.release
	case transport.TopicScanCancel:
		b.cancels.Add(1)
	}
	return nil
}

func TestAuditCancelDuringInFlightDispatchBroadcastsAndPreservesLedger(t *testing.T) {
	// CT-05: Cancelling while shard Publish is in-flight MUST broadcast TopicScanCancel
	// and keep final ledger status="cancelled" after Publish returns.
	tm := NewTaskManager("", "", nil, nil, nil, nil, nil)
	defer func() { _ = tm.Close() }()
	bus := &blockingDispatchBus{published: make(chan struct{}), release: make(chan struct{})}
	tm.SetDistributedBus(bus, nil)

	s, err := tm.Submit(TaskRequest{Targets: "192.0.2.1", Ports: "80"})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-bus.published:
	case <-time.After(time.Second):
		close(bus.release)
		t.Fatal("dispatch did not begin")
	}
	ok, _, err := tm.CancelTaskWithError(s.TaskID, "")
	close(bus.release)
	tm.taskWG.Wait()
	if err != nil || !ok {
		t.Fatalf("CancelTaskWithError returned ok=%v err=%v", ok, err)
	}
	tasks := tm.ListTasks()
	if len(tasks) != 1 || bus.cancels.Load() < 1 || tasks[0].Status != "cancelled" {
		t.Fatalf("expected >=1 cancel broadcast and status=cancelled, got broadcasts=%d status=%q", bus.cancels.Load(), tasks[0].Status)
	}
}

func TestAuditReview05MappedIPScopeDispatchCancelAndTenantEviction(t *testing.T) {
	// CT-06: IPv4-mapped IPv6 CIDR (::ffff:127.0.0.1/128) MUST normalize to 127.0.0.1/32 in compileIPScope.
	scope := compileIPScope([]string{"::ffff:127.0.0.1/128"})
	if !scope.contains("127.0.0.1") {
		t.Fatalf("expected 127.0.0.1 allowed by normalized ::ffff:127.0.0.1/128 scope: %+v", scope)
	}
	if scope.contains("192.0.2.1") {
		t.Fatal("expected unrelated 192.0.2.1 rejected by ::ffff:127.0.0.1/128 scope")
	}

	// CT-02: Restoring a task whose persisted state was "dispatching" retains distributed cancellability.
	tm := NewTaskManager("", "", nil, nil, nil, nil, nil)
	defer func() { _ = tm.Close() }()
	tm.SetDistributedBus(transport.NewInMemBus(16), nil)
	tm.RestoreTasks([]schema.TaskSummary{{
		TaskID: "dispatching-recovered-1",
		Tenant: "tenant-a",
		Status: "dispatching",
	}})
	if cancelled, forbidden, err := tm.CancelTaskWithError("dispatching-recovered-1", "tenant-b"); cancelled || !forbidden || err != nil {
		t.Fatalf("cross-tenant cancel of recovered dispatching task: got (%v,%v,%v), want (false,true,nil)", cancelled, forbidden, err)
	}
	if cancelled, forbidden, err := tm.CancelTaskWithError("dispatching-recovered-1", "tenant-a"); !cancelled || forbidden || err != nil {
		t.Fatalf("owner cancel of recovered dispatching task: got (%v,%v,%v), want (true,false,nil)", cancelled, forbidden, err)
	}

	// AP-01 / CT-04: Evicting >100 summaries MUST NOT drop tenant ownership of an active task.
	tm2 := NewTaskManager("", "", nil, nil, nil, nil, nil)
	defer func() { _ = tm2.Close() }()
	tm2.SetDistributedBus(transport.NewInMemBus(16), nil)
	tm2.mu.Lock()
	tm2.cancels["active-evicted"] = func() {}
	tm2.taskTenants["active-evicted"] = "tenant-owner"
	tm2.tasks = append(tm2.tasks, &schema.TaskSummary{TaskID: "active-evicted", Tenant: "tenant-owner", Status: "running"})
	for i := 0; i < 105; i++ {
		id := fmt.Sprintf("done-%03d", i)
		tm2.tasks = append(tm2.tasks, &schema.TaskSummary{TaskID: id, Tenant: "other", Status: "done"})
		tm2.taskTenants[id] = "other"
		tm2.distTasks[id] = true
	}
	if len(tm2.tasks) > 100 {
		tm2.tasks = tm2.tasks[len(tm2.tasks)-100:]
	}
	tm2.pruneTaskMapsLocked()
	tm2.mu.Unlock()

	if cancelled, forbidden, err := tm2.CancelTaskWithError("active-evicted", "tenant-attacker"); cancelled || !forbidden || err != nil {
		t.Fatalf("cross-tenant cancel after ring eviction MUST be forbidden, got (%v,%v,%v)", cancelled, forbidden, err)
	}
	if cancelled, forbidden, err := tm2.CancelTaskWithError("active-evicted", "tenant-owner"); !cancelled || forbidden || err != nil {
		t.Fatalf("owner cancel after ring eviction MUST succeed, got (%v,%v,%v)", cancelled, forbidden, err)
	}
}

type uncertainPublishBus struct {
	transport.Bus
	delivered   atomic.Int32
	cancelled   atomic.Int32
	loseReceipt bool
}

func (b *uncertainPublishBus) Publish(_ context.Context, topic string, _ any) error {
	switch topic {
	case transport.TopicScanTasks:
		b.delivered.Add(1)
		if b.loseReceipt {
			return fmt.Errorf("receipt timeout")
		}
	case transport.TopicScanCancel:
		b.cancelled.Add(1)
	}
	return nil
}

func TestAuditReview06UncertainDispatchDurableIntentEvictedCancelAndDisappearedReload(t *testing.T) {
	// 1. CT-01 / CT-05: Publish receipt timeout leaves task in cancellable dispatch_uncertain state.
	ub := &uncertainPublishBus{loseReceipt: true}
	tm := NewTaskManager("", "", nil, nil, nil, nil, nil)
	defer func() { _ = tm.Close() }()
	tm.SetDistributedBus(ub, nil)
	s, err := tm.Submit(TaskRequest{Targets: "192.0.2.1", Ports: "80"})
	if err != nil {
		t.Fatal(err)
	}
	tm.taskWG.Wait()
	if ok, _, cerr := tm.CancelTaskWithError(s.TaskID, ""); !ok || cerr != nil || ub.cancelled.Load() != 1 {
		t.Fatalf("uncertain dispatch cancel failed: ok=%v err=%v cancels=%d", ok, cerr, ub.cancelled.Load())
	}

	// 2. CT-02: Configured state-file persistence failure MUST abort dispatch before broker publish.
	srv, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	statePath := filepath.Join(t.TempDir(), "state.json")
	if err := srv.SetStateFile(statePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(statePath+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	b2 := &uncertainPublishBus{}
	srv.SetDistributedBus(b2)
	if _, serr := srv.tm.Submit(TaskRequest{Targets: "192.0.2.2", Ports: "80"}); serr == nil {
		t.Fatal("expected Submit to fail when configured state file cannot be persisted")
	}
	srv.tm.taskWG.Wait()
	if b2.delivered.Load() != 0 {
		t.Fatalf("expected 0 broker shards when state persistence failed, got %d", b2.delivered.Load())
	}

	// 3. CT-05: Distributed task evicted past the 100-item UI summary cap remains cancellable.
	b3 := &uncertainPublishBus{}
	tm3 := NewTaskManager("", "", nil, nil, nil, nil, nil)
	defer func() { _ = tm3.Close() }()
	tm3.SetDistributedBus(b3, nil)
	var firstID string
	for i := 0; i < 101; i++ {
		ts, serr := tm3.Submit(TaskRequest{Targets: "192.0.2.1", Ports: "80"})
		if serr != nil {
			t.Fatal(serr)
		}
		if i == 0 {
			firstID = ts.TaskID
		}
		tm3.taskWG.Wait()
	}
	if ok, _, cerr := tm3.CancelTaskWithError(firstID, ""); !ok || cerr != nil || b3.cancelled.Load() != 1 {
		t.Fatalf("evicted distributed task cancel failed: ok=%v err=%v cancels=%d", ok, cerr, b3.cancelled.Load())
	}

	// 4. CT-06: Persisted asset_disappeared events MUST keep disappeared assets absent after restart.
	ctx := context.Background()
	dir := t.TempDir()
	assetsPath, eventsPath := filepath.Join(dir, "assets.jsonl"), filepath.Join(dir, "events.jsonl")
	sLive, err := NewSearchServer(assetsPath, eventsPath, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := schema.AssetRecord{IP: "192.0.2.20", Port: 443, Transport: "tcp", Protocol: "https"}
	if err := sLive.tm.liteStore.SaveAsset(ctx, &rec); err != nil {
		t.Fatal(err)
	}
	sLive.UpsertAsset(&rec)
	for n := 0; n < 2; n++ {
		for _, ev := range sLive.reconcileDisappearedAssets(ctx, []string{rec.IP}, []uint16{443}, nil, nil, nil, "") {
			if err := sLive.tm.liteStore.SaveEvent(ctx, ev); err != nil {
				t.Fatal(err)
			}
			sLive.AppendEvent(ev)
		}
	}
	_ = sLive.tm.liteStore.Flush()
	_ = sLive.Close()

	reopened, err := NewSearchServer(assetsPath, eventsPath, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	if len(reopened.snapshotAssets()) != 0 {
		t.Fatalf("disappeared asset reappeared after restart: active=%d", len(reopened.snapshotAssets()))
	}
}

func TestAuditReview07RejectedSubmitHistoryRemoteRestartCancelErrAndPostDisappearReload(t *testing.T) {
	// 1. CT-02: Rejected submit under full 100-item history MUST restore the evicted tail item.
	p1 := filepath.Join(t.TempDir(), "state.json")
	s1, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s1.Close() }()
	if err := s1.SetStateFile(p1); err != nil {
		t.Fatal(err)
	}
	arch := make([]schema.TaskSummary, 100)
	for i := range arch {
		arch[i] = schema.TaskSummary{TaskID: fmt.Sprintf("arch-%03d", i), Status: "completed"}
	}
	s1.tm.RestoreTasks(arch)
	s1.saveState()
	if err := os.Mkdir(p1+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	b1 := &uncertainPublishBus{}
	s1.SetDistributedBus(b1)
	if _, err := s1.tm.Submit(TaskRequest{Targets: "192.0.2.1", Ports: "80"}); err == nil {
		t.Fatal("expected submit error when state persist fails")
	}
	if got := s1.tm.ExportTasks(); len(got) != 100 || got[99].TaskID != "arch-099" {
		t.Fatalf("rejected submit corrupted history: len=%d last=%v", len(got), got[len(got)-1].TaskID)
	}

	// 2. CT-02 / CT-05: 101 dispatched tasks persist remote_tasks across restart so task #1 stays cancellable.
	p2 := filepath.Join(t.TempDir(), "state.json")
	s2, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.SetStateFile(p2); err != nil {
		t.Fatal(err)
	}
	b2 := &uncertainPublishBus{}
	s2.SetDistributedBus(b2)
	var firstID string
	for i := 0; i < 101; i++ {
		rec, serr := s2.tm.Submit(TaskRequest{Tenant: "sample", Targets: "192.0.2.1", Ports: "80"})
		if serr != nil {
			t.Fatal(serr)
		}
		if i == 0 {
			firstID = rec.TaskID
		}
		s2.tm.taskWG.Wait()
	}
	_ = s2.Close()
	s2Reopened, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2Reopened.Close() }()
	if err := s2Reopened.SetStateFile(p2); err != nil {
		t.Fatal(err)
	}
	s2Reopened.SetDistributedBus(b2)
	if ok, denied, cerr := s2Reopened.tm.CancelTaskWithError(firstID, "sample"); !ok || denied || cerr != nil || b2.cancelled.Load() != 1 {
		t.Fatalf("restarted oldest distributed cancel failed: ok=%v denied=%v err=%v cancels=%d", ok, denied, cerr, b2.cancelled.Load())
	}

	// 3. CT-05: Cancel persistence failure MUST surface an error rather than claiming clean acknowledgement.
	p3 := filepath.Join(t.TempDir(), "state.json")
	s3, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s3.Close() }()
	if err := s3.SetStateFile(p3); err != nil {
		t.Fatal(err)
	}
	b3 := &uncertainPublishBus{}
	s3.SetDistributedBus(b3)
	rec3, err := s3.tm.Submit(TaskRequest{Tenant: "sample", Targets: "192.0.2.1", Ports: "80"})
	if err != nil {
		t.Fatal(err)
	}
	s3.tm.taskWG.Wait()
	if err := os.Mkdir(p3+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, cerr := s3.tm.CancelTaskWithError(rec3.TaskID, "sample"); cerr == nil {
		t.Fatal("expected CancelTaskWithError to return error when state persistence fails")
	}

	// 4. CT-06: Later unknown observation AFTER disappearance MUST remain active after reopen.
	ctx := context.Background()
	dir := t.TempDir()
	ap, ep := filepath.Join(dir, "assets.jsonl"), filepath.Join(dir, "events.jsonl")
	s4, err := NewSearchServer(ap, ep, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r4 := schema.AssetRecord{IP: "192.0.2.21", Port: 443, Transport: "tcp", Protocol: "https", ProbedAt: time.Now().Add(-time.Hour)}
	_ = s4.tm.liteStore.SaveAsset(ctx, &r4)
	s4.UpsertAsset(&r4)
	var goneAt time.Time
	for i := 0; i < 2; i++ {
		for _, ev := range s4.reconcileDisappearedAssets(ctx, []string{r4.IP}, []uint16{443}, nil, nil, nil, "") {
			_ = s4.tm.liteStore.SaveEvent(ctx, ev)
			s4.AppendEvent(ev)
			goneAt = ev.ObservedAt
		}
	}
	r4.ProbedAt = goneAt.Add(time.Second)
	r4.Protocol = "unknown"
	_ = s4.tm.liteStore.SaveAsset(ctx, &r4)
	s4.UpsertAsset(&r4)
	_ = s4.tm.liteStore.Flush()
	_ = s4.Close()

	s4Reopened, err := NewSearchServer(ap, ep, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s4Reopened.Close() }()
	restored := s4Reopened.snapshotAssets()
	if len(restored) != 1 || restored[0].Protocol != "unknown" {
		t.Fatalf("post-disappearance unknown lost on reopen: got %+v", restored)
	}
}

func TestAuditReview08ConcurrentSubmitQueuedRemoteCancelRetryAndLiteStoreDiff(t *testing.T) {
	// 1. CT-05: Retrying cancel after disk recovery persists durable cancelled status (HTTP 200, not 404).
	p1 := filepath.Join(t.TempDir(), "state.json")
	s1, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s1.Close() }()
	if err := s1.SetStateFile(p1); err != nil {
		t.Fatal(err)
	}
	b1 := &uncertainPublishBus{}
	s1.SetDistributedBus(b1)
	t1, err := s1.tm.Submit(TaskRequest{Targets: "192.0.2.1", Ports: "80"})
	if err != nil {
		t.Fatal(err)
	}
	s1.tm.taskWG.Wait()
	if err := os.Mkdir(p1+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	w1 := httptest.NewRecorder()
	s1.Handler().ServeHTTP(w1, httptest.NewRequest(http.MethodPost, "/api/v1/tasks/"+t1.TaskID+"/cancel", nil))
	if w1.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 when cancel persist fails, got %d", w1.Code)
	}
	if err := os.Remove(p1 + ".tmp"); err != nil {
		t.Fatal(err)
	}
	w2 := httptest.NewRecorder()
	s1.Handler().ServeHTTP(w2, httptest.NewRequest(http.MethodPost, "/api/v1/tasks/"+t1.TaskID+"/cancel", nil))
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 on cancel retry after disk recovery, got %d", w2.Code)
	}
	s1Re, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s1Re.Close() }()
	if err := s1Re.SetStateFile(p1); err != nil {
		t.Fatal(err)
	}
	if got := s1Re.tm.ExportTasks(); len(got) != 1 || got[0].Status != "cancelled" {
		t.Fatalf("expected reopened cancelled status, got %+v", got)
	}

	// 2. CT-02: Rejected concurrent submit MUST NOT leak into another concurrent accepted save.
	p2 := filepath.Join(t.TempDir(), "state.json")
	s2, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	if err := s2.SetStateFile(p2); err != nil {
		t.Fatal(err)
	}
	b2 := &uncertainPublishBus{}
	s2.SetDistributedBus(b2)
	firstSave, firstMayWrite := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	s2.tm.SetStatePersister(func() error {
		if calls.Add(1) == 1 {
			close(firstSave)
			<-firstMayWrite
		}
		return s2.saveStateErr()
	})
	rejCh := make(chan error, 1)
	go func() {
		_, serr := s2.tm.Submit(TaskRequest{Tenant: "first", Targets: "192.0.2.1", Ports: "80"})
		rejCh <- serr
	}()
	<-firstSave
	acc, err := s2.tm.Submit(TaskRequest{Tenant: "second", Targets: "192.0.2.2", Ports: "80"})
	if err != nil {
		close(firstMayWrite)
		<-rejCh
		t.Fatal(err)
	}
	s2.tm.taskWG.Wait()
	if err := os.Mkdir(p2+".tmp", 0o700); err != nil {
		close(firstMayWrite)
		<-rejCh
		t.Fatal(err)
	}
	close(firstMayWrite)
	if err := <-rejCh; err == nil {
		t.Fatal("expected first submit to fail")
	}
	_ = os.Remove(p2 + ".tmp")
	s2Re, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2Re.Close() }()
	if err := s2Re.SetStateFile(p2); err != nil {
		t.Fatal(err)
	}
	if got := s2Re.tm.ExportTasks(); len(got) != 1 || got[0].TaskID != acc.TaskID {
		t.Fatalf("reopened ledger leaked rejected task: %+v", got)
	}

	// 3. CT-01: Queued task that never acquired a slot MUST NOT restore as dispatched in remote_tasks.
	p3 := filepath.Join(t.TempDir(), "state.json")
	s3, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s3.Close() }()
	if err := s3.SetStateFile(p3); err != nil {
		t.Fatal(err)
	}
	b3 := &uncertainPublishBus{}
	s3.SetDistributedBus(b3)
	for i := 0; i < cap(s3.tm.sem); i++ {
		s3.tm.sem <- struct{}{}
	}
	t3, err := s3.tm.Submit(TaskRequest{Targets: "192.0.2.3", Ports: "80"})
	if err != nil {
		t.Fatal(err)
	}
	s3Re, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s3Re.Close() }()
	if err := s3Re.SetStateFile(p3); err != nil {
		t.Fatal(err)
	}
	if remote := s3Re.tm.ExportRemoteTasks(); len(remote) != 0 {
		t.Fatalf("queued task %s wrongly restored in remote_tasks: %+v", t3.TaskID, remote)
	}

	// 4. CT-06: LiteStore diff baseline MUST match SearchServer after disappearance + unknown re-observation.
	ctx := context.Background()
	dir := t.TempDir()
	ap, ep := filepath.Join(dir, "assets.jsonl"), filepath.Join(dir, "events.jsonl")
	s4, err := NewSearchServer(ap, ep, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r4 := schema.AssetRecord{IP: "192.0.2.40", Port: 443, Transport: "tcp", Protocol: "https", ProbedAt: time.Now().Add(-time.Hour), StateHash: "old"}
	_ = s4.tm.liteStore.SaveAsset(ctx, &r4)
	s4.UpsertAsset(&r4)
	var goneAt time.Time
	for i := 0; i < 2; i++ {
		for _, ev := range s4.reconcileDisappearedAssets(ctx, []string{r4.IP}, []uint16{443}, nil, nil, nil, "") {
			_ = s4.tm.liteStore.SaveEvent(ctx, ev)
			s4.AppendEvent(ev)
			goneAt = ev.ObservedAt
		}
	}
	r4.Protocol = "unknown"
	r4.ProbedAt = goneAt.Add(time.Second)
	r4.StateHash = "new"
	_ = s4.tm.liteStore.SaveAsset(ctx, &r4)
	s4.UpsertAsset(&r4)
	_ = s4.tm.liteStore.Flush()
	_ = s4.Close()

	s4Re, err := NewSearchServer(ap, ep, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s4Re.Close() }()
	prev, exists, err := s4Re.tm.liteStore.GetLastRecord(ctx, r4.Key())
	if err != nil || !exists || prev.Protocol != "unknown" || prev.StateHash != "new" {
		t.Fatalf("LiteStore baseline diverged from SearchServer: exists=%v err=%v prev=%+v", exists, err, prev)
	}
}

func TestAuditReview09QueuedRingCancelSlotUncertainRestartAndLateDisappear(t *testing.T) {
	// 1. CT-02: 101 accepted queued tasks while executor slots are full MUST all be persisted in state.json.
	p1 := filepath.Join(t.TempDir(), "state.json")
	s1, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s1.Close() }()
	if err := s1.SetStateFile(p1); err != nil {
		t.Fatal(err)
	}
	b1 := &uncertainPublishBus{}
	s1.SetDistributedBus(b1)
	for i := 0; i < cap(s1.tm.sem); i++ {
		s1.tm.sem <- struct{}{}
	}
	var firstID string
	for i := 0; i < 101; i++ {
		ts, serr := s1.tm.Submit(TaskRequest{Tenant: "t", Targets: "192.0.2.10", Ports: "80"})
		if serr != nil {
			t.Fatal(serr)
		}
		if i == 0 {
			firstID = ts.TaskID
		}
	}
	raw, err := os.ReadFile(p1)
	if err != nil {
		t.Fatal(err)
	}
	var snap ControlStateSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	for _, ts := range snap.Tasks {
		seen[ts.TaskID] = true
	}
	if len(seen) != 101 || !seen[firstID] || len(snap.RemoteTasks) != 0 {
		t.Fatalf("queued persistence failed: unique=%d hasFirst=%v remote=%d", len(seen), seen[firstID], len(snap.RemoteTasks))
	}

	// 2. CT-04 / CT-05: Cancelling 1 of 10,000 remote tasks MUST free its slot in distTaskOrder for a replacement.
	p2 := filepath.Join(t.TempDir(), "state.json")
	remote := make([]schema.TaskSummary, maxRetainedRemoteTasks)
	for i := range remote {
		remote[i] = schema.TaskSummary{TaskID: fmt.Sprintf("r-%05d", i), Tenant: "t", Status: "dispatched (1 shards)"}
	}
	enc, _ := json.Marshal(ControlStateSnapshot{Version: 1, RemoteTasks: remote})
	if err := os.WriteFile(p2, enc, 0o600); err != nil {
		t.Fatal(err)
	}
	s2, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.SetStateFile(p2); err != nil {
		t.Fatal(err)
	}
	b2 := &uncertainPublishBus{}
	s2.SetDistributedBus(b2)
	if ok, denied, cerr := s2.tm.CancelTaskWithError(remote[len(remote)-1].TaskID, "t"); !ok || denied || cerr != nil {
		t.Fatalf("cancel newest remote failed: ok=%v denied=%v err=%v", ok, denied, cerr)
	}
	if _, err := s2.tm.Submit(TaskRequest{Tenant: "t", Targets: "192.0.2.10", Ports: "80"}); err != nil {
		t.Fatal(err)
	}
	s2.tm.taskWG.Wait()
	_ = s2.Close()
	s2Re, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2Re.Close() }()
	if err := s2Re.SetStateFile(p2); err != nil {
		t.Fatal(err)
	}
	s2Re.SetDistributedBus(b2)
	if got := len(s2Re.tm.ExportRemoteTasks()); got != maxRetainedRemoteTasks {
		t.Fatalf("expected %d restored remote tasks, got %d", maxRetainedRemoteTasks, got)
	}
	if ok, denied, cerr := s2Re.tm.CancelTaskWithError(remote[0].TaskID, "t"); !ok || denied || cerr != nil {
		t.Fatalf("oldest remote task lost after cancel+replace: ok=%v denied=%v err=%v", ok, denied, cerr)
	}

	// 3. CT-01: Restart MUST preserve dispatch_uncertain status rather than promoting to dispatched.
	p3 := filepath.Join(t.TempDir(), "state.json")
	s3, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s3.SetStateFile(p3); err != nil {
		t.Fatal(err)
	}
	b3 := &uncertainPublishBus{loseReceipt: true}
	s3.SetDistributedBus(b3)
	if _, err := s3.tm.Submit(TaskRequest{Tenant: "t", Targets: "192.0.2.10", Ports: "80"}); err != nil {
		t.Fatal(err)
	}
	s3.tm.taskWG.Wait()
	_ = s3.Close()
	s3Re, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s3Re.Close() }()
	if err := s3Re.SetStateFile(p3); err != nil {
		t.Fatal(err)
	}
	if got := s3Re.tm.ExportTasks(); len(got) != 1 || !strings.HasPrefix(got[0].Status, "dispatch_uncertain") {
		t.Fatalf("restart fabricated confirmed dispatch from uncertain delivery: %+v", got)
	}

	// 4. CT-06: Late pre-disappearance observation MUST NOT revive live SearchServer assetMap.
	ctx := context.Background()
	dir := t.TempDir()
	ap, ep := filepath.Join(dir, "assets.jsonl"), filepath.Join(dir, "events.jsonl")
	s4, err := NewSearchServer(ap, ep, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s4.Close() }()
	rec := schema.AssetRecord{IP: "192.0.2.99", Port: 80, Transport: "tcp", Protocol: "http", ProbedAt: time.Now().Add(-time.Hour).UTC(), StateHash: "init"}
	_ = s4.tm.liteStore.SaveAsset(ctx, &rec)
	s4.UpsertAsset(&rec)
	var gone time.Time
	for i := 0; i < 2; i++ {
		for _, ev := range s4.reconcileDisappearedAssets(ctx, []string{rec.IP}, []uint16{80}, nil, nil, nil, "") {
			_ = s4.tm.liteStore.SaveEvent(ctx, ev)
			s4.AppendEvent(ev)
			gone = ev.ObservedAt
		}
	}
	rec.ProbedAt = gone.Add(-time.Second)
	rec.StateHash = "stale"
	_ = s4.tm.liteStore.SaveAsset(ctx, &rec)
	s4.UpsertAsset(&rec)
	if len(s4.snapshotAssets()) != 0 {
		t.Fatalf("late pre-disappearance observation revived live SearchServer asset: %+v", s4.snapshotAssets())
	}
}

func TestAuditReview10DispatchingCrashQueuedResaveReplayAndFullRemoteLedger(t *testing.T) {
	// 1. CT-01: Restarting from a persisted "dispatching" checkpoint (0 broker publishes) MUST NOT fabricate "dispatched".
	p1 := filepath.Join(t.TempDir(), "state.json")
	snap1, err := json.Marshal(ControlStateSnapshot{
		Version:     1,
		Tasks:       []schema.TaskSummary{{TaskID: "d-1", Tenant: "a", Status: "dispatching"}},
		RemoteTasks: []schema.TaskSummary{{TaskID: "d-1", Tenant: "a", Status: "dispatching"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p1, snap1, 0o600); err != nil {
		t.Fatal(err)
	}
	s1, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s1.Close() }()
	if err := s1.SetStateFile(p1); err != nil {
		t.Fatal(err)
	}
	t1, r1 := s1.tm.ExportTasks(), s1.tm.ExportRemoteTasks()
	if len(t1) != 1 || len(r1) != 1 || strings.HasPrefix(t1[0].Status, "dispatched") || strings.HasPrefix(r1[0].Status, "dispatched") {
		t.Fatalf("dispatching checkpoint falsely promoted to dispatched: tasks=%+v remote=%+v", t1, r1)
	}

	// 2. CT-02: 101 queued tasks -> restart (interrupted) -> resave MUST retain all 101 accepted IDs.
	p2 := filepath.Join(t.TempDir(), "state.json")
	s2, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	if err := s2.SetStateFile(p2); err != nil {
		t.Fatal(err)
	}
	b2 := &uncertainPublishBus{}
	s2.SetDistributedBus(b2)
	for i := 0; i < cap(s2.tm.sem); i++ {
		s2.tm.sem <- struct{}{}
	}
	for i := 0; i < 101; i++ {
		if _, serr := s2.tm.Submit(TaskRequest{Tenant: "a", Targets: "192.0.2.10", Ports: "80"}); serr != nil {
			t.Fatal(serr)
		}
	}
	s2Re, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2Re.Close() }()
	if err := s2Re.SetStateFile(p2); err != nil {
		t.Fatal(err)
	}
	if err := s2Re.saveStateErr(); err != nil {
		t.Fatal(err)
	}
	raw2, err := os.ReadFile(p2)
	if err != nil {
		t.Fatal(err)
	}
	var after2 ControlStateSnapshot
	if err := json.Unmarshal(raw2, &after2); err != nil {
		t.Fatal(err)
	}
	if len(after2.Tasks) != 101 {
		t.Fatalf("expected all 101 interrupted accepted IDs to survive restart+resave, got %d", len(after2.Tasks))
	}

	// 3. CT-06: Persisted JSONL replay (unknown@2000 then http@1999) MUST match live SearchServer + LiteStore ("http").
	ap := filepath.Join(t.TempDir(), "assets.jsonl")
	s3, err := NewSearchServer(ap, "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := schema.AssetRecord{IP: "192.0.2.10", Port: 80, Transport: "tcp", Protocol: "unknown", ProbedAt: time.Unix(2000, 0).UTC()}
	_ = s3.tm.liteStore.SaveAsset(context.Background(), &rec)
	s3.UpsertAsset(&rec)
	rec.Protocol = "http"
	rec.ProbedAt = time.Unix(1999, 0).UTC()
	_ = s3.tm.liteStore.SaveAsset(context.Background(), &rec)
	s3.UpsertAsset(&rec)
	_ = s3.tm.liteStore.Flush()
	_ = s3.Close()
	s3Re, err := NewSearchServer(ap, "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s3Re.Close() }()
	reAssets := s3Re.snapshotAssets()
	if len(reAssets) != 1 || reAssets[0].Protocol != "http" {
		t.Fatalf("reopened SearchServer downgraded promoted http back to unknown: %+v", reAssets)
	}

	// 4. CT-05: Full 10,000-entry remote ledger MUST refuse new distributed Submit and keep oldest task cancellable.
	p4 := filepath.Join(t.TempDir(), "state.json")
	remote := make([]schema.TaskSummary, maxRetainedRemoteTasks)
	for i := range remote {
		remote[i] = schema.TaskSummary{TaskID: fmt.Sprintf("full-%05d", i), Tenant: "a", Status: "dispatched (1 shards)"}
	}
	raw4, err := json.Marshal(ControlStateSnapshot{Version: 1, RemoteTasks: remote})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p4, raw4, 0o600); err != nil {
		t.Fatal(err)
	}
	s4, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s4.Close() }()
	if err := s4.SetStateFile(p4); err != nil {
		t.Fatal(err)
	}
	b4 := &uncertainPublishBus{}
	s4.SetDistributedBus(b4)
	if _, err := s4.tm.Submit(TaskRequest{Tenant: "a", Targets: "192.0.2.10", Ports: "80"}); err == nil {
		t.Fatal("expected distributed Submit to be refused when remote ledger is at 10,000 capacity")
	}
	ok, denied, cerr := s4.tm.CancelTaskWithError(remote[0].TaskID, "a")
	if !ok || denied || cerr != nil {
		t.Fatalf("oldest active remote task lost cancellation: ok=%v denied=%v err=%v", ok, denied, cerr)
	}
}

func TestAuditReview11ConcurrentLastSlotRejectsBeforeDiskAndConsecutiveMissesSurviveRestart(t *testing.T) {
	// 1. CT-01 / CT-02 / CT-05: Concurrent submissions racing for the last remote slot MUST reject the
	// loser BEFORE writing it to state.json so no ghost/rejected ID can ever survive a restart.
	dir1 := t.TempDir()
	state1 := filepath.Join(dir1, "state.json")
	existing := make([]schema.TaskSummary, maxRetainedRemoteTasks-1)
	for i := range existing {
		existing[i] = schema.TaskSummary{TaskID: fmt.Sprintf("prior-%d", i), Tenant: "owner", Status: "dispatched (1 shards)"}
	}
	raw1, err := json.Marshal(ControlStateSnapshot{Version: 1, RemoteTasks: existing})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state1, raw1, 0o600); err != nil {
		t.Fatal(err)
	}
	s1, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s1.Close() }()
	if err := s1.SetStateFile(state1); err != nil {
		t.Fatal(err)
	}
	b1 := &uncertainPublishBus{}
	s1.SetDistributedBus(b1)
	for i := 0; i < cap(s1.tm.sem); i++ {
		s1.tm.sem <- struct{}{}
	}
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var commitCalls atomic.Int32
	s1.tm.setDirectSubmitPersister(func(candidate schema.TaskSummary, commit func()) error {
		entered <- struct{}{}
		<-release
		return s1.saveStateWithCandidateTask(candidate, func() {
			commit()
			commitCalls.Add(1)
		})
	})
	type subRes struct {
		task *schema.TaskSummary
		err  error
	}
	resCh := make(chan subRes, 2)
	for i := 0; i < 2; i++ {
		go func() {
			ts, serr := s1.tm.Submit(TaskRequest{Tenant: "owner", Targets: "192.0.2.10", Ports: "80"})
			resCh <- subRes{ts, serr}
		}()
	}
	<-entered
	<-entered
	close(release)
	var acceptedID string
	var rejected int
	for i := 0; i < 2; i++ {
		r := <-resCh
		if r.err == nil {
			acceptedID = r.task.TaskID
		} else {
			rejected++
		}
	}
	if acceptedID == "" || rejected != 1 || commitCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 accepted and 1 pre-disk rejection, got accepted=%q rejected=%d commits=%d", acceptedID, rejected, commitCalls.Load())
	}
	s1Re, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s1Re.Close() }()
	if err := s1Re.SetStateFile(state1); err != nil {
		t.Fatal(err)
	}
	restored := s1Re.tm.ExportTasks()
	if len(restored) != 1 || restored[0].TaskID != acceptedID {
		t.Fatalf("recovered task ledger diverged from accepted submission: %+v (want only %s)", restored, acceptedID)
	}

	// 2. CT-06: Consecutive disappearance miss counters MUST persist across controller restarts.
	dir2 := t.TempDir()
	ap2, ep2, sp2 := filepath.Join(dir2, "assets.jsonl"), filepath.Join(dir2, "events.jsonl"), filepath.Join(dir2, "state.json")
	s2, err := NewSearchServer(ap2, ep2, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.SetStateFile(sp2); err != nil {
		_ = s2.Close()
		t.Fatal(err)
	}
	ctx := context.Background()
	rec := schema.AssetRecord{Tenant: "owner", IP: "192.0.2.10", Port: 80, Transport: "tcp", Protocol: "http", ProbedAt: time.Unix(1600, 0).UTC(), StateHash: "fixture"}
	if err := s2.tm.liteStore.SaveAsset(ctx, &rec); err != nil {
		t.Fatal(err)
	}
	s2.UpsertAsset(&rec)
	if evs := s2.reconcileDisappearedAssets(ctx, []string{rec.IP}, []uint16{80}, nil, nil, nil, "owner"); len(evs) != 0 {
		t.Fatalf("first miss unexpectedly emitted %d disappearance events", len(evs))
	}
	if err := s2.tm.liteStore.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := s2.saveStateErr(); err != nil {
		t.Fatal(err)
	}
	_ = s2.Close()

	s2Re, err := NewSearchServer(ap2, ep2, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2Re.Close() }()
	if err := s2Re.SetStateFile(sp2); err != nil {
		t.Fatal(err)
	}
	if evs := s2Re.reconcileDisappearedAssets(ctx, []string{rec.IP}, []uint16{80}, nil, nil, nil, "owner"); len(evs) != 1 {
		t.Fatalf("second consecutive miss after restart emitted %d events, want 1", len(evs))
	}
}

func TestReview12MissResetPersistenceWriteJSONAndHistorySort(t *testing.T) {
	// 1. Review-12 exact repro: asset misses once -> reappears (even via unchanged/unknown UpsertAsset) ->
	// controller restarts -> misses once again -> MUST emit 0 disappearance events!
	dir := t.TempDir()
	ap, ep, sp := filepath.Join(dir, "assets.jsonl"), filepath.Join(dir, "events.jsonl"), filepath.Join(dir, "state.json")
	s1, err := NewSearchServer(ap, ep, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.SetStateFile(sp); err != nil {
		_ = s1.Close()
		t.Fatal(err)
	}
	ctx := context.Background()
	base := schema.AssetRecord{Tenant: "owner", IP: "192.0.2.55", Port: 443, Transport: "tcp", Protocol: "https", ProbedAt: time.Unix(1700000000, 0).UTC(), StateHash: "v1"}
	if err := s1.tm.liteStore.SaveAsset(ctx, &base); err != nil {
		t.Fatal(err)
	}
	s1.UpsertAsset(&base)
	// First miss increments miss count to 1 and persists to state.json.
	if evs := s1.reconcileDisappearedAssets(ctx, []string{base.IP}, []uint16{443}, nil, nil, nil, "owner"); len(evs) != 0 {
		t.Fatalf("first miss emitted %d events, want 0", len(evs))
	}
	// Asset reappears (test even the transient "unknown" probe branch where shouldKeepPrevAsset is true!).
	reappeared := base
	reappeared.Protocol = "unknown"
	reappeared.ProbedAt = base.ProbedAt.Add(time.Minute)
	s1.UpsertAsset(&reappeared)
	if err := s1.tm.liteStore.Flush(); err != nil {
		t.Fatal(err)
	}
	_ = s1.Close()

	// Restart controller from persisted files and miss once -> must NOT fire disappearance.
	s2, err := NewSearchServer(ap, ep, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	if err := s2.SetStateFile(sp); err != nil {
		t.Fatal(err)
	}
	if evs := s2.reconcileDisappearedAssets(ctx, []string{base.IP}, []uint16{443}, nil, nil, nil, "owner"); len(evs) != 0 {
		t.Fatalf("single miss after reappearance+restart falsely emitted %d disappearance events (want 0)", len(evs))
	}
	if evs := s2.reconcileDisappearedAssets(ctx, []string{base.IP}, []uint16{443}, nil, nil, nil, "owner"); len(evs) != 1 {
		t.Fatalf("second consecutive miss after reappearance+restart emitted %d events, want 1", len(evs))
	}

	// 2. Review-12 HTTP 200 empty body: writeJSONStatus MUST return HTTP 500 JSON when encoding fails.
	rr := httptest.NewRecorder()
	writeJSONStatus(rr, http.StatusOK, map[string]any{"bad": math.NaN()})
	if rr.Code != http.StatusInternalServerError || !strings.Contains(rr.Body.String(), "json encoding failed") {
		t.Fatalf("expected HTTP 500 JSON error on unencodable payload, got code=%d body=%q", rr.Code, rr.Body.String())
	}

	// 3. History timezone & chronological sort: non-UTC ProbedAt formats as UTC RFC3339 in diffs, out-of-order sorted.
	locPlus8 := time.FixedZone("UTC+8", 8*3600)
	tOlder := time.Date(2025, 1, 2, 10, 0, 0, 0, locPlus8) // 02:00:00Z
	tNewer := time.Date(2025, 1, 2, 12, 0, 0, 0, locPlus8) // 04:00:00Z
	s3, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s3.Close() }()
	s3.mu.Lock()
	s3.history["192.0.2.77"] = []schema.AssetRecord{
		{IP: "192.0.2.77", Port: 80, Transport: "tcp", Protocol: "http", Banner: "v2", HTTP: &schema.HTTPInfo{Title: "v2"}, ProbedAt: tNewer},
		{IP: "192.0.2.77", Port: 80, Transport: "tcp", Protocol: "http", Banner: "v1", HTTP: &schema.HTTPInfo{Title: "v1"}, ProbedAt: tOlder},
	}
	s3.mu.Unlock()
	hReq := httptest.NewRequest(http.MethodGet, "/api/v1/history/192.0.2.77?port=80&limit=1", nil)
	hRec := httptest.NewRecorder()
	s3.Handler().ServeHTTP(hRec, hReq)
	if hRec.Code != http.StatusOK {
		t.Fatalf("history status=%d body=%s", hRec.Code, hRec.Body.String())
	}
	var hResp struct {
		Snapshots []schema.AssetRecord `json:"snapshots"`
	}
	if err := json.Unmarshal(hRec.Body.Bytes(), &hResp); err != nil {
		t.Fatalf("decode history: %v", err)
	}
	if len(hResp.Snapshots) != 1 || !hResp.Snapshots[0].ProbedAt.Equal(tNewer) || hResp.Snapshots[0].Banner != "v2" {
		t.Fatalf("expected newest sorted snapshot v2 (%v), got %+v", tNewer, hResp.Snapshots)
	}
	hReq2 := httptest.NewRequest(http.MethodGet, "/api/v1/history/192.0.2.77?port=80&limit=2", nil)
	hRec2 := httptest.NewRecorder()
	s3.Handler().ServeHTTP(hRec2, hReq2)
	var hResp2 struct {
		Diffs []struct {
			From string `json:"from"`
			To   string `json:"to"`
		} `json:"diffs"`
	}
	if err := json.Unmarshal(hRec2.Body.Bytes(), &hResp2); err != nil {
		t.Fatalf("decode history diffs: %v", err)
	}
	if len(hResp2.Diffs) != 1 || hResp2.Diffs[0].From != "2025-01-02T02:00:00Z" || hResp2.Diffs[0].To != "2025-01-02T04:00:00Z" {
		t.Fatalf("expected UTC RFC3339 diff bounds 02:00Z->04:00Z, got %+v", hResp2.Diffs)
	}

	// 4. Tenant-filtered audit log MUST NOT be truncated by other tenants' newer entries.
	rbac := NewRBACManager()
	defer func() { _ = rbac.Close() }()
	rbac.RecordAudit(AuditEntry{Timestamp: time.Now().UTC(), Tenant: "alpha", Path: "/api/v1/search"})
	for i := 0; i < 10; i++ {
		rbac.RecordAudit(AuditEntry{Timestamp: time.Now().UTC(), Tenant: "beta", Path: "/api/v1/search"})
	}
	gotAlpha := rbac.RecentAuditForTenant("alpha", 5)
	if len(gotAlpha) != 1 || gotAlpha[0].Tenant != "alpha" {
		t.Fatalf("expected 1 alpha audit entry despite 10 newer beta entries, got %+v", gotAlpha)
	}
}

func TestReview13OldObsCheckpointFailAndUnavailableStoreStartup(t *testing.T) {
	ctx := context.Background()

	// 1. Out-of-order older observation between two misses MUST NOT clear disappearMisses.
	dir1 := t.TempDir()
	ap1, ep1, sp1 := filepath.Join(dir1, "assets.jsonl"), filepath.Join(dir1, "events.jsonl"), filepath.Join(dir1, "state.json")
	s1, err := NewSearchServer(ap1, ep1, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.SetStateFile(sp1); err != nil {
		_ = s1.Close()
		t.Fatal(err)
	}
	t1 := time.Unix(1700010000, 0).UTC()
	orig := schema.AssetRecord{Tenant: "t", IP: "192.0.2.101", Port: 443, Transport: "tcp", Protocol: "https", StateHash: "orig", ProbedAt: t1}
	_ = s1.tm.liteStore.SaveAsset(ctx, &orig)
	s1.UpsertAsset(&orig)
	if evs := s1.reconcileDisappearedAssets(ctx, []string{orig.IP}, []uint16{443}, nil, nil, nil, "t"); len(evs) != 0 {
		t.Fatalf("first miss emitted %d events", len(evs))
	}
	// Replay a 1-hour-older observation: MUST NOT clear miss count!
	stale := orig
	stale.StateHash = "stale"
	stale.ProbedAt = t1.Add(-time.Hour)
	s1.UpsertAsset(&stale)
	if evs := s1.reconcileDisappearedAssets(ctx, []string{orig.IP}, []uint16{443}, nil, nil, nil, "t"); len(evs) != 1 {
		t.Fatalf("second miss after stale replay emitted %d events, want 1", len(evs))
	}
	_ = s1.Close()

	// 2. Fresh observation persisted to assets.jsonl while state.json write fails MUST NOT misreport disappearance after restart.
	dir2 := t.TempDir()
	ap2, ep2, sp2 := filepath.Join(dir2, "assets.jsonl"), filepath.Join(dir2, "events.jsonl"), filepath.Join(dir2, "state.json")
	s2, err := NewSearchServer(ap2, ep2, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.SetStateFile(sp2); err != nil {
		_ = s2.Close()
		t.Fatal(err)
	}
	a2 := schema.AssetRecord{Tenant: "t", IP: "192.0.2.102", Port: 443, Transport: "tcp", Protocol: "https", StateHash: "v1", ProbedAt: t1}
	if err := s2.tm.liteStore.SaveAsset(ctx, &a2); err != nil {
		t.Fatal(err)
	}
	s2.UpsertAsset(&a2)
	if evs := s2.reconcileDisappearedAssets(ctx, []string{a2.IP}, []uint16{443}, nil, nil, nil, "t"); len(evs) != 0 {
		t.Fatalf("first miss emitted %d events", len(evs))
	}
	// Inject checkpoint write failure by making state.json.tmp a directory.
	if err := os.Mkdir(sp2+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	fresh := a2
	fresh.StateHash = "reobserved"
	fresh.ProbedAt = t1.Add(time.Minute)
	if err := s2.tm.liteStore.SaveAsset(ctx, &fresh); err != nil {
		t.Fatal(err)
	}
	s2.UpsertAsset(&fresh)
	_ = s2.tm.liteStore.Flush()
	_ = s2.Close()
	_ = os.RemoveAll(sp2 + ".tmp")

	s2Re, err := NewSearchServer(ap2, ep2, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2Re.Close() }()
	if err := s2Re.SetStateFile(sp2); err != nil {
		t.Fatal(err)
	}
	if evs := s2Re.reconcileDisappearedAssets(ctx, []string{a2.IP}, []uint16{443}, nil, nil, nil, "t"); len(evs) != 0 {
		t.Fatalf("single miss after reobservation+failed-checkpoint+restart emitted %d events, want 0", len(evs))
	}

	// 3. Configured file backend under a non-directory path MUST fail NewSearchServer startup cleanly.
	dir3 := t.TempDir()
	blocker := filepath.Join(dir3, "regular-file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if badSrv, err := NewSearchServer(filepath.Join(blocker, "assets.jsonl"), filepath.Join(blocker, "events.jsonl"), nil, nil); err == nil {
		_ = badSrv.Close()
		t.Fatal("expected NewSearchServer to fail closed when configured LiteStore path cannot be opened")
	}
}

func TestReview14LivenessReplaySeenKeysAndDisappearancePersistence(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

	// 1. Repeated unknown liveness timestamp (delta=0) MUST NOT interrupt consecutive misses,
	// while a genuinely newer unknown (+1m) MUST clear misses consistently across live and restart.
	dir1 := t.TempDir()
	ap1, ep1, sp1 := filepath.Join(dir1, "assets.jsonl"), filepath.Join(dir1, "events.jsonl"), filepath.Join(dir1, "state.json")
	s1, err := NewSearchServer(ap1, ep1, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s1.Close() }()
	if err := s1.SetStateFile(sp1); err != nil {
		t.Fatal(err)
	}
	base := schema.AssetRecord{Tenant: "t", IP: "192.0.2.201", Port: 443, Transport: "tcp", Protocol: "https", ProbedAt: t0, StateHash: "verified"}
	h1 := &liveHookStore{backing: s1.tm.liteStore, onAsset: s1.UpsertAsset}
	_ = h1.SaveAsset(ctx, &base)
	u := base
	u.Protocol, u.StateHash, u.ProbedAt = "unknown", "uncertain", t0.Add(time.Hour)
	_ = h1.SaveAsset(ctx, &u)
	if evs := s1.reconcileDisappearedAssets(ctx, []string{base.IP}, []uint16{443}, nil, nil, nil, "t"); len(evs) != 0 {
		t.Fatalf("first miss emitted %d", len(evs))
	}
	// Replay identical unknown timestamp through liveHookStore (producing seenKeys[key]=true).
	hReplay := &liveHookStore{backing: s1.tm.liteStore, onAsset: s1.UpsertAsset}
	_ = hReplay.SaveAsset(ctx, &u)
	_ = s1.tm.liteStore.Flush()
	if evs := s1.reconcileDisappearedAssets(ctx, []string{base.IP}, []uint16{443}, nil, hReplay.SeenKeys(), nil, "t"); len(evs) != 1 {
		t.Fatalf("identical timestamp replay via seenKeys interrupted consecutive miss: got %d events, want 1", len(evs))
	}

	// 2. When disappearance event persistence fails (not committed via AppendEvent), active asset
	// and pending miss counter MUST remain intact for retry after restart.
	if len(s1.snapshotAssets()) != 1 {
		t.Fatalf("asset was removed before disappearance event was committed via AppendEvent: active=%d", len(s1.snapshotAssets()))
	}
	s1Re, err := NewSearchServer(ap1, ep1, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s1Re.Close() }()
	if err := s1Re.SetStateFile(sp1); err != nil {
		t.Fatal(err)
	}
	if len(s1Re.snapshotAssets()) != 1 {
		t.Fatalf("restarted controller dropped uncommitted disappeared asset: active=%d", len(s1Re.snapshotAssets()))
	}
	if evs := s1Re.reconcileDisappearedAssets(ctx, []string{base.IP}, []uint16{443}, nil, nil, nil, "t"); len(evs) != 1 {
		t.Fatalf("restarted controller failed to re-emit uncommitted disappearance on first recovery cycle: got %d", len(evs))
	}
}
