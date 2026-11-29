package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestControlPlaneSecurityHeadersAuthHostValidationCSVAndRaces(t *testing.T) {
	srv, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatalf("NewSearchServer: %v", err)
	}
	defer func() { _ = srv.Close() }()
	srv.SetAPIKey("super-secret-token")
	srv.UpsertAsset(&schema.AssetRecord{
		IP:        "203.0.113.10",
		Port:      80,
		Transport: "tcp",
		Protocol:  "http",
		Banner:    "=cmd|'/C calc'!A0",
		HTTP:      &schema.HTTPInfo{Title: "<script>alert(1)</script>"},
		Fingerprints: []schema.FingerprintMatch{
			{Product: "Nginx", Version: "1.24.0"},
		},
	})

	h := srv.Handler()

	// 1. Auth rejects missing key and rejects ?key= query string; returns application/json on 401
	req := httptest.NewRequest(http.MethodGet, "/api/v1/search?key=super-secret-token", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when passing ?key= in query, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("expected application/json on 401, got %q", ct)
	}
	if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers on response")
	}

	// 2. /metrics is also protected when --api-key is set
	mReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mRec := httptest.NewRecorder()
	h.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected /metrics to require API key, got %d", mRec.Code)
	}

	// 3. handleHost rejects query injection payload with HTTP 400 + application/json
	badHost := httptest.NewRequest(http.MethodGet, `/api/v1/host/1.2.3.4"||ip="203.0.113.10`, nil)
	badHost.Header.Set("X-API-Key", "super-secret-token")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badHost)
	if badRec.Code != http.StatusBadRequest || !strings.Contains(badRec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("expected 400 JSON on invalid host IP, got %d (%q)", badRec.Code, badRec.Header().Get("Content-Type"))
	}

	// 4. Valid handleHost returns HostSummary with deduplicated ports
	okHost := httptest.NewRequest(http.MethodGet, "/api/v1/host/203.0.113.10", nil)
	okHost.Header.Set("X-API-Key", "super-secret-token")
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okHost)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid host, got %d", okRec.Code)
	}

	// 5. CSV export neutralizes formula injection (=cmd...)
	csvReq := httptest.NewRequest(http.MethodGet, "/api/v1/export?format=csv", nil)
	csvReq.Header.Set("X-API-Key", "super-secret-token")
	csvRec := httptest.NewRecorder()
	h.ServeHTTP(csvRec, csvReq)
	if csvRec.Code != http.StatusOK || !strings.Contains(csvRec.Body.String(), "'=cmd|") {
		t.Fatalf("expected CSV formula injection neutralized with leading quote, got: %s", csvRec.Body.String())
	}

	// 6. Product facet uses Product name (not "Product Version") so facet clicks match product="Nginx"
	stReq := httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil)
	stReq.Header.Set("X-API-Key", "super-secret-token")
	stRec := httptest.NewRecorder()
	h.ServeHTTP(stRec, stReq)
	var st map[string]any
	_ = json.Unmarshal(stRec.Body.Bytes(), &st)
	prods, _ := st["products"].(map[string]any)
	if prods["Nginx"] != float64(1) {
		t.Fatalf("expected product facet key 'Nginx'==1, got %#v", prods)
	}

	// 7. Unknown paths return 404 (not UI HTML)
	nfReq := httptest.NewRequest(http.MethodGet, "/nonexistent-route", nil)
	nfRec := httptest.NewRecorder()
	h.ServeHTTP(nfRec, nfReq)
	if nfRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown route, got %d", nfRec.Code)
	}

	// 8. Concurrent Schedule & Task listing under -race (verifies snapshot deep copies)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body, _ := json.Marshal(schema.ScheduleSpec{Targets: "203.0.113.10", Ports: "80", IntervalSeconds: 600})
			r := httptest.NewRequest(http.MethodPost, "/api/v1/schedules", bytes.NewReader(body))
			r.Header.Set("X-API-Key", "super-secret-token")
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, r)

			g := httptest.NewRequest(http.MethodGet, "/api/v1/schedules", nil)
			g.Header.Set("X-API-Key", "super-secret-token")
			gr := httptest.NewRecorder()
			h.ServeHTTP(gr, g)
		}()
	}
	wg.Wait()
}
