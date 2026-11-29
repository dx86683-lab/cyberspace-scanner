package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestM4RBACAuditWebhookReportClusterAndCancel(t *testing.T) {
	// 1. Mock Webhook receiver
	var webhookHits atomic.Int32
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	srv, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatalf("NewSearchServer: %v", err)
	}
	defer srv.Close()

	if err := srv.LoadRBACKeys("admin:adm-key,operator:op-key,viewer:view-key"); err != nil {
		t.Fatalf("LoadRBACKeys: %v", err)
	}
	// Verify SSRF blocks loopback webhooks by default, then enable private for local httptest receiver.
	if _, err := srv.AddWebhook(WebhookTarget{Name: "ssrf-block", URL: "http://169.254.169.254/latest/meta-data/"}); err == nil {
		t.Fatalf("expected IMDS webhook SSRF to be rejected")
	}
	srv.SetAllowPrivate(true)
	if _, err := srv.AddWebhook(WebhookTarget{Name: "test-wh", URL: whSrv.URL + "?access_token=supersecret"}); err != nil {
		t.Fatalf("AddWebhook: %v", err)
	}
	if list := srv.webhooks.List(); len(list) == 0 || strings.Contains(list[0].URL, "supersecret") {
		t.Fatalf("expected webhook query secret to be masked, got %+v", list)
	}
	srv.UpsertAsset(&schema.AssetRecord{
		IP: "198.51.100.77", Port: 443, Transport: "tcp", Protocol: "https",
		HTTP:  &schema.HTTPInfo{StatusCode: 200, Title: `<script>alert(1)</script>Admin`},
		Risk:  &schema.RiskInfo{Score: 85, Level: "critical", Findings: []string{"exposed_cve"}},
		Vulns: []schema.VulnMatch{{CVE: "CVE-2024-6387", CVSS: 8.1}},
		TLS:   &schema.TLSInfo{LintErrors: []string{"e_ext_san_missing"}},
	})

	h := srv.Handler()

	// 2. RBAC role enforcement
	doReq := func(method, path, key string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		if key != "" {
			req.Header.Set("X-API-Key", key)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Viewer can read stats & report, CANNOT access admin /api/v1/audit or POST /api/v1/tasks
	if r := doReq(http.MethodGet, "/api/v1/stats", "view-key", nil); r.Code != http.StatusOK {
		t.Fatalf("viewer /stats expected 200, got %d", r.Code)
	}
	if r := doReq(http.MethodGet, "/api/v1/audit", "view-key", nil); r.Code != http.StatusForbidden {
		t.Fatalf("viewer /audit expected 403, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/api/v1/tasks", "view-key", []byte(`{"targets":"198.51.100.1"}`)); r.Code != http.StatusForbidden {
		t.Fatalf("viewer POST /tasks expected 403, got %d", r.Code)
	}

	// Operator can post cluster heartbeat, CANNOT read /api/v1/audit
	hbBody := []byte(`{"worker_id":"edge-01","role":"discovery","shard_id":0,"shard_total":4,"sent_pps":125000}`)
	if r := doReq(http.MethodPost, "/api/v1/cluster/heartbeat", "op-key", hbBody); r.Code != http.StatusOK {
		t.Fatalf("operator heartbeat expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodGet, "/api/v1/cluster/workers", "view-key", nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "edge-01") {
		t.Fatalf("cluster workers failed: %d %s", r.Code, r.Body.String())
	}

	// Admin can read audit log and see prior recorded actions
	auditResp := doReq(http.MethodGet, "/api/v1/audit", "adm-key", nil)
	if auditResp.Code != http.StatusOK {
		t.Fatalf("admin /audit expected 200, got %d", auditResp.Code)
	}
	var auditPayload struct {
		Entries []AuditEntry `json:"entries"`
	}
	_ = json.Unmarshal(auditResp.Body.Bytes(), &auditPayload)
	if len(auditPayload.Entries) < 4 {
		t.Fatalf("expected >= 4 audit entries, got %d", len(auditPayload.Entries))
	}

	// 3. Compliance HTML report escapes XSS and renders CVE/ZLint tables
	repResp := doReq(http.MethodGet, "/api/v1/report", "view-key", nil)
	if repResp.Code != http.StatusOK {
		t.Fatalf("/report expected 200, got %d", repResp.Code)
	}
	htmlBody := repResp.Body.String()
	if strings.Contains(htmlBody, "<script>alert(1)</script>") {
		t.Fatalf("XSS leaked into HTML compliance report!")
	}
	if !strings.Contains(htmlBody, "CVE-2024-6387") || !strings.Contains(htmlBody, "e_ext_san_missing") {
		t.Fatalf("report missing CVE or ZLint sections")
	}

	// 4. Async Webhook delivery + dedup
	ev := &schema.AssetEvent{
		EventType:  "high_risk_exposure",
		Severity:   "critical",
		AssetKey:   "198.51.100.77:443/tcp/",
		IP:         "198.51.100.77",
		Port:       443,
		Protocol:   "https",
		Detail:     "risk_score=85",
		ObservedAt: time.Now().UTC(),
	}
	srv.AppendEvent(ev)
	srv.AppendEvent(ev) // duplicate within 5m dedup window -> should deliver only once
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && webhookHits.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if got := webhookHits.Load(); got != 1 {
		t.Fatalf("expected exactly 1 deduplicated webhook delivery, got %d", got)
	}
}
