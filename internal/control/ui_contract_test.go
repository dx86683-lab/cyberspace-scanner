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
		Geo:      &schema.GeoInfo{Country: "CN", Region: "Shanghai", City: "Shanghai", Location: &schema.GeoPoint{Lat: 31.2222, Lon: 121.4581}, AccuracyRadius: 50, ASN: "AS45090", Org: "Tencent Cloud Computing", CloudProvider: "Tencent Cloud"},
		TCP:      &schema.TCPInfo{OSGuess: "Linux 5.x/6.x", TTL: 54},
		HTTP:     &schema.HTTPInfo{Title: "Portal v1", StatusCode: 200},
		ProbedAt: t1,
	})
	srv.UpsertAsset(&schema.AssetRecord{
		IP: "203.0.113.50", Port: 443, Transport: "tcp", Protocol: "https",
		Banner:   "nginx/1.26",
		Geo:      &schema.GeoInfo{Country: "CN", Region: "Shanghai", City: "Shanghai", Location: &schema.GeoPoint{Lat: 31.2222, Lon: 121.4581}, AccuracyRadius: 50, ASN: "AS45090", Org: "Tencent Cloud Computing", CloudProvider: "Tencent Cloud"},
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

	// 5. Extended /api/v1/stats facets (cloud_providers, countries, tcp_os, ports, asns, orgs, geo_points)
	rStats := httptest.NewRecorder()
	h.ServeHTTP(rStats, httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil))
	if rStats.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/stats failed: %d", rStats.Code)
	}
	var st struct {
		CloudProviders map[string]int      `json:"cloud_providers"`
		Countries      map[string]int      `json:"countries"`
		TCPOS          map[string]int      `json:"tcp_os"`
		Ports          map[string]int      `json:"ports"`
		PortProtos     map[string]string   `json:"port_protos"`
		ASNs           map[string]int      `json:"asns"`
		ASNOrgs        map[string]string   `json:"asn_orgs"`
		Orgs           map[string]int      `json:"orgs"`
		GeoPoints      []schema.GeoCluster `json:"geo_points"`
	}
	if err := json.Unmarshal(rStats.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal stats: %v", err)
	}
	if st.CloudProviders["Tencent Cloud"] != 1 || st.Countries["CN"] != 1 || st.TCPOS["Linux 5.x/6.x"] != 1 {
		t.Fatalf("unexpected extended stats facets: %s", rStats.Body.String())
	}
	if st.Ports["443"] != 1 || st.PortProtos["443"] != "https" ||
		st.ASNs["AS45090"] != 1 || st.ASNOrgs["AS45090"] != "Tencent Cloud Computing" ||
		st.Orgs["Tencent Cloud Computing"] != 1 {
		t.Fatalf("unexpected full-corpus port/asn/org facets: %s", rStats.Body.String())
	}
	if len(st.GeoPoints) != 1 || st.GeoPoints[0].City != "Shanghai" || st.GeoPoints[0].Country != "CN" ||
		st.GeoPoints[0].Lat != 31.2222 || st.GeoPoints[0].Lon != 121.4581 || st.GeoPoints[0].Precision != "city" {
		t.Fatalf("unexpected geo_points: %+v", st.GeoPoints)
	}
}

func TestLiteStatsGeoClusteringPrivateFilterAndBackfill(t *testing.T) {
	srv, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatalf("NewSearchServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	now := time.Now().UTC()
	// Two assets in Tokyo (city precision), one grid-only asset, one private IP (must be excluded from geo_points).
	srv.UpsertAsset(&schema.AssetRecord{
		IP: "198.51.100.1", Port: 443, Transport: "tcp", Protocol: "https", ProbedAt: now,
		Geo: &schema.GeoInfo{Country: "JP", City: "Tokyo", Location: &schema.GeoPoint{Lat: 35.68, Lon: 139.76}, AccuracyRadius: 20, ASN: "AS2497", Org: "IIJ"},
	})
	srv.UpsertAsset(&schema.AssetRecord{
		IP: "198.51.100.2", Port: 22, Transport: "tcp", Protocol: "ssh", ProbedAt: now,
		Geo: &schema.GeoInfo{Country: "JP", City: "Tokyo", Location: &schema.GeoPoint{Lat: 35.70, Lon: 139.78}, AccuracyRadius: 20, ASN: "AS2497", Org: "IIJ"},
	})
	srv.UpsertAsset(&schema.AssetRecord{
		IP: "198.51.100.3", Port: 80, Transport: "tcp", Protocol: "http", ProbedAt: now,
		Geo: &schema.GeoInfo{Country: "DE", Location: &schema.GeoPoint{Lat: 50.11, Lon: 8.68}, AccuracyRadius: 100, ASN: "AS3320", Org: "DTAG"},
	})
	srv.UpsertAsset(&schema.AssetRecord{
		IP: "10.0.0.1", Port: 8080, Transport: "tcp", Protocol: "http", ProbedAt: now,
		Geo: &schema.GeoInfo{Country: "PRIVATE", Location: &schema.GeoPoint{Lat: 0, Lon: 0}, IsPrivate: true, Org: "Internal Network"},
	})

	// Verify mergeGeoLocation backfills coordinates on historical records without mutating existing org/ASN.
	hist := &schema.AssetRecord{
		IP:  "198.51.100.9",
		Geo: &schema.GeoInfo{Country: "SG", ASN: "AS132203", Org: "Custom Org"},
	}
	origGeo := hist.Geo
	changed := mergeGeoLocation(hist, &schema.GeoInfo{
		Country:        "SG",
		City:           "Singapore",
		Location:       &schema.GeoPoint{Lat: 1.3521, Lon: 103.8198},
		AccuracyRadius: 10,
	})
	if !changed || hist.Geo == origGeo || hist.Geo.Location == nil || hist.Geo.City != "Singapore" || hist.Geo.Org != "Custom Org" {
		t.Fatalf("unexpected mergeGeoLocation result: changed=%v geo=%+v orig=%+v", changed, hist.Geo, origGeo)
	}

	h := srv.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/stats failed: %d", rec.Code)
	}
	var st struct {
		Ports     map[string]int      `json:"ports"`
		ASNs      map[string]int      `json:"asns"`
		GeoPoints []schema.GeoCluster `json:"geo_points"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if st.Ports["443"] != 1 || st.Ports["22"] != 1 || st.Ports["80"] != 1 || st.Ports["8080"] != 1 {
		t.Fatalf("unexpected ports: %+v", st.Ports)
	}
	if st.ASNs["AS2497"] != 2 || st.ASNs["AS3320"] != 1 {
		t.Fatalf("unexpected asns: %+v", st.ASNs)
	}
	if len(st.GeoPoints) != 2 {
		t.Fatalf("expected 2 public geo_points (Tokyo + DE grid, excluding private), got %+v", st.GeoPoints)
	}
	if st.GeoPoints[0].City != "Tokyo" || st.GeoPoints[0].Count != 2 || st.GeoPoints[0].Precision != "city" {
		t.Fatalf("expected Tokyo cluster first, got %+v", st.GeoPoints[0])
	}
	if st.GeoPoints[1].Country != "DE" || st.GeoPoints[1].Count != 1 || st.GeoPoints[1].Precision != "grid" {
		t.Fatalf("expected DE grid cluster second, got %+v", st.GeoPoints[1])
	}

	// Verify query-scoped stats filter ports, asns, and geo_points consistently.
	recQ := httptest.NewRecorder()
	h.ServeHTTP(recQ, httptest.NewRequest(http.MethodGet, "/api/v1/stats?q=city%3D%22Tokyo%22", nil))
	if recQ.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/stats?q=... failed: %d", recQ.Code)
	}
	var stQ struct {
		TotalAssets int                 `json:"total_assets"`
		Ports       map[string]int      `json:"ports"`
		GeoPoints   []schema.GeoCluster `json:"geo_points"`
	}
	_ = json.Unmarshal(recQ.Body.Bytes(), &stQ)
	if stQ.TotalAssets != 2 || len(stQ.GeoPoints) != 1 || stQ.GeoPoints[0].City != "Tokyo" || stQ.Ports["80"] != 0 {
		t.Fatalf("unexpected query-scoped stats: %+v", stQ)
	}
}
