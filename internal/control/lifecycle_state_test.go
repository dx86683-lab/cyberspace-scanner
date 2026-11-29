package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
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

	// 3. Asset disappearance drift: rescan 203.0.113.10 ports [443, 8080], seeing only 443 -> 8080 disappears once, history preserved!
	seen := map[string]bool{
		"203.0.113.10:443/tcp/": true,
	}
	disappeared := srv.reconcileDisappearedAssets(context.Background(), []string{"203.0.113.10"}, []uint16{443, 8080}, nil, seen)
	if len(disappeared) != 1 || disappeared[0].EventType != "asset_disappeared" || disappeared[0].Port != 8080 {
		t.Fatalf("expected 1 asset_disappeared event for port 8080, got %+v", disappeared)
	}
	// Second reconciliation over same scope must NOT re-emit duplicate alert.
	again := srv.reconcileDisappearedAssets(context.Background(), []string{"203.0.113.10"}, []uint16{443, 8080}, nil, seen)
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
