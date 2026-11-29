package control

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/query"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/risk"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestKEVQueryRiskBoostAndVulnSummaryAPI(t *testing.T) {
	srv, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatalf("NewSearchServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	kevRec := &schema.AssetRecord{
		IP: "203.0.113.80", Port: 7001, Transport: "tcp", Protocol: "http",
		Vulns: []schema.VulnMatch{
			{CVE: "CVE-2020-14882", CVSS: 9.8, Severity: "critical", KEV: true, RansomwareUse: true},
		},
	}
	kevRec.Risk = risk.Evaluate(kevRec)
	if kevRec.Risk.Score < 75 {
		t.Fatalf("expected CISA KEV + ransomware boost in risk score, got %+v", kevRec.Risk)
	}
	nonKEVRec := &schema.AssetRecord{
		IP: "203.0.113.81", Port: 22, Transport: "tcp", Protocol: "ssh",
		Vulns: []schema.VulnMatch{
			{CVE: "CVE-2018-15473", CVSS: 5.3, Severity: "medium", KEV: false},
		},
	}
	srv.UpsertAsset(kevRec)
	srv.UpsertAsset(nonKEVRec)

	// Verify kev="true" compiles cleanly for OpenSearch DSL too.
	expr, err := query.Parse(`kev="true"`)
	if err != nil {
		t.Fatalf("parse kev query: %v", err)
	}
	if es := expr.ToESQuery(); len(es) == 0 {
		t.Fatal("expected non-empty ToESQuery for kev=\"true\"")
	}

	h := srv.Handler()
	rSearch := httptest.NewRecorder()
	h.ServeHTTP(rSearch, httptest.NewRequest(http.MethodGet, `/api/v1/search/next?q=kev="true"`, nil))
	if rSearch.Code != http.StatusOK {
		t.Fatalf("search kev=true: %d %s", rSearch.Code, rSearch.Body.String())
	}
	var sr struct {
		Results []schema.AssetRecord `json:"results"`
	}
	_ = json.Unmarshal(rSearch.Body.Bytes(), &sr)
	if len(sr.Results) != 1 || sr.Results[0].IP != "203.0.113.80" {
		t.Fatalf("expected exactly 1 KEV asset, got %+v", sr.Results)
	}

	rSum := httptest.NewRecorder()
	h.ServeHTTP(rSum, httptest.NewRequest(http.MethodGet, "/api/v1/vulns/summary", nil))
	if rSum.Code != http.StatusOK {
		t.Fatalf("/api/v1/vulns/summary: %d %s", rSum.Code, rSum.Body.String())
	}
	var vs struct {
		TotalVulns int            `json:"total_vulns"`
		KEVAssets  int            `json:"kev_assets"`
		KEVCVEs    map[string]int `json:"kev_cves"`
	}
	_ = json.Unmarshal(rSum.Body.Bytes(), &vs)
	if vs.TotalVulns != 2 || vs.KEVAssets != 1 || vs.KEVCVEs["CVE-2020-14882"] != 1 {
		t.Fatalf("unexpected vuln summary: %+v", vs)
	}
}
