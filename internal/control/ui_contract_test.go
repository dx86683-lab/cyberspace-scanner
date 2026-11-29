package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestEmbeddedUIAssetsStrictCSPAndAPIContracts(t *testing.T) {
	srv, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatalf("NewSearchServer: %v", err)
	}
	defer func() { _ = srv.Close() }()
	srv.webhooks.SetAllowPrivate(true)

	// Populate two snapshots of the same asset to verify history count + diffs contract,
	// plus Geo/TCP fields to verify extended stats facets.
	t1 := time.Now().UTC().Add(-2 * time.Minute)
	t2 := time.Now().UTC()
	srv.UpsertAsset(&schema.AssetRecord{
		IP: "203.0.113.50", Port: 443, Transport: "tcp", Protocol: "https",
		Banner:   "nginx/1.24",
		Geo:      &schema.GeoInfo{Country: "CN", CloudProvider: "Tencent Cloud"},
		TCP:      &schema.TCPInfo{OSGuess: "Linux 5.x/6.x", TTL: 54},
		HTTP:     &schema.HTTPInfo{Title: "Portal v1", StatusCode: 200},
		ProbedAt: t1,
	})
	srv.UpsertAsset(&schema.AssetRecord{
		IP: "203.0.113.50", Port: 443, Transport: "tcp", Protocol: "https",
		Banner:   "nginx/1.26",
		Geo:      &schema.GeoInfo{Country: "CN", CloudProvider: "Tencent Cloud"},
		TCP:      &schema.TCPInfo{OSGuess: "Linux 5.x/6.x", TTL: 54},
		HTTP:     &schema.HTTPInfo{Title: "Portal v2", StatusCode: 200},
		ProbedAt: t2,
	})

	h := srv.Handler()

	// 1. Embedded index.html, styles.css, app.js & strict script-src 'self' CSP
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("GET / failed: code=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self';") {
		t.Fatalf("expected strict script-src 'self' CSP, got %q", csp)
	}
	htmlBody := rec.Body.String()
	if !strings.Contains(htmlBody, "Cyberspace Scanner") {
		t.Fatalf("UI HTML must render canonical Cyberspace Scanner branding")
	}
	if strings.Contains(htmlBody, "onclick=") {
		t.Fatalf("UI HTML must not contain inline onclick handlers under strict script-src 'self'")
	}

	for _, tc := range []struct {
		path string
		ct   string
	}{
		{"/assets/styles.css", "text/css"},
		{"/assets/app.js", "application/javascript"},
	} {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if r.Code != http.StatusOK || !strings.Contains(r.Header().Get("Content-Type"), tc.ct) || r.Body.Len() < 100 {
			t.Fatalf("GET %s failed: code=%d ct=%q len=%d", tc.path, r.Code, r.Header().Get("Content-Type"), r.Body.Len())
		}
		if strings.Contains(r.Body.String(), "innerHTML") {
			t.Fatalf("asset %s must not use innerHTML", tc.path)
		}
	}

	// Unknown asset path returns 404
	r404 := httptest.NewRecorder()
	h.ServeHTTP(r404, httptest.NewRequest(http.MethodGet, "/assets/secret.txt", nil))
	if r404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown /assets/ path, got %d", r404.Code)
	}

	// 2. Schedule CRUD contract (flat ScheduleSpec + DELETE by path and query)
	schedBody := `{"name":"Daily ASM","targets":"203.0.113.0/24","ports":"top100","udp_ports":"53,443","profile":"internet","interval_seconds":3600}`
	rSched := httptest.NewRecorder()
	h.ServeHTTP(rSched, httptest.NewRequest(http.MethodPost, "/api/v1/schedules", bytes.NewBufferString(schedBody)))
	if rSched.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/schedules failed: code=%d body=%s", rSched.Code, rSched.Body.String())
	}
	var createdSched schema.ScheduleSpec
	if err := json.Unmarshal(rSched.Body.Bytes(), &createdSched); err != nil || createdSched.ID == "" || createdSched.Targets != "203.0.113.0/24" {
		t.Fatalf("unexpected created schedule: %+v (err=%v)", createdSched, err)
	}

	rDel := httptest.NewRecorder()
	h.ServeHTTP(rDel, httptest.NewRequest(http.MethodDelete, "/api/v1/schedules/"+createdSched.ID, nil))
	if rDel.Code != http.StatusOK {
		t.Fatalf("DELETE /api/v1/schedules/{id} failed: code=%d body=%s", rDel.Code, rDel.Body.String())
	}
	rDelMissing := httptest.NewRecorder()
	h.ServeHTTP(rDelMissing, httptest.NewRequest(http.MethodDelete, "/api/v1/schedules/"+createdSched.ID, nil))
	if rDelMissing.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting already-deleted schedule, got %d", rDelMissing.Code)
	}

	// 3. History contract (count, diffs[].asset_key, diffs[].changes[])
	rHist := httptest.NewRecorder()
	h.ServeHTTP(rHist, httptest.NewRequest(http.MethodGet, "/api/v1/history/203.0.113.50?port=443", nil))
	if rHist.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/history failed: code=%d body=%s", rHist.Code, rHist.Body.String())
	}
	var histResp struct {
		Count int `json:"count"`
		Diffs []struct {
			AssetKey string `json:"asset_key"`
			Changes  []struct {
				Field string `json:"field"`
				Old   string `json:"old"`
				New   string `json:"new"`
			} `json:"changes"`
		} `json:"diffs"`
	}
	if err := json.Unmarshal(rHist.Body.Bytes(), &histResp); err != nil {
		t.Fatalf("unmarshal history: %v", err)
	}
	if histResp.Count != 2 || len(histResp.Diffs) != 1 || histResp.Diffs[0].AssetKey == "" || len(histResp.Diffs[0].Changes) == 0 {
		t.Fatalf("unexpected history response: %+v", histResp)
	}

	// 4. Webhook contract (type, event_types, enabled)
	whBody := `{"name":"Feishu SOC","type":"feishu","url":"http://127.0.0.1:9999/hook?token=secret123","event_types":["high_risk_exposure","asset_changed"],"enabled":true}`
	rWH := httptest.NewRecorder()
	h.ServeHTTP(rWH, httptest.NewRequest(http.MethodPost, "/api/v1/webhooks", bytes.NewBufferString(whBody)))
	if rWH.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/webhooks failed: code=%d body=%s", rWH.Code, rWH.Body.String())
	}
	var whResp WebhookTarget
	_ = json.Unmarshal(rWH.Body.Bytes(), &whResp)
	if whResp.Type != "feishu" || len(whResp.EventTypes) != 2 || !whResp.Enabled {
		t.Fatalf("unexpected webhook target: %+v", whResp)
	}

	// 5. Extended /api/v1/stats facets (cloud_providers, countries, tcp_os)
	rStats := httptest.NewRecorder()
	h.ServeHTTP(rStats, httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil))
	if rStats.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/stats failed: %d", rStats.Code)
	}
	var st map[string]map[string]int
	_ = json.Unmarshal(rStats.Body.Bytes(), &st)
	if st["cloud_providers"]["Tencent Cloud"] != 1 || st["countries"]["CN"] != 1 || st["tcp_os"]["Linux 5.x/6.x"] != 1 {
		t.Fatalf("unexpected extended stats facets: %s", rStats.Body.String())
	}
}
