package storage

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/query"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestDiffAssetsFieldLevelChanges(t *testing.T) {
	prev := &schema.AssetRecord{
		IP:       "1.2.3.4",
		Port:     443,
		Protocol: "https",
		HTTP:     &schema.HTTPInfo{StatusCode: 200, Title: "Old Title", Server: "nginx/1.24.0"},
		TLS:      &schema.TLSInfo{Version: "TLS 1.2", CertSHA256: "aaaa"},
		Fingerprints: []schema.FingerprintMatch{
			{Product: "Nginx", Version: "1.24.0"},
		},
	}
	curr := &schema.AssetRecord{
		IP:       "1.2.3.4",
		Port:     443,
		Protocol: "https",
		HTTP:     &schema.HTTPInfo{StatusCode: 200, Title: "New Title", Server: "nginx/1.26.2"},
		TLS:      &schema.TLSInfo{Version: "TLS 1.3", CertSHA256: "bbbb"},
		Fingerprints: []schema.FingerprintMatch{
			{Product: "Nginx", Version: "1.26.2"},
		},
		Vulns: []schema.VulnMatch{{CVE: "CVE-2024-9999"}},
	}
	diffs := DiffAssets(prev, curr)
	summary := FormatDiffSummary(diffs)
	for _, want := range []string{"http.title", "http.server", "tls.version", "tls.cert_sha256", "fingerprints", "vulns"} {
		if !strings.Contains(summary, want) {
			t.Errorf("expected diff summary to contain %q, got %q", want, summary)
		}
	}
}

func TestOpenSearchDualHistoryAndSearchAfter(t *testing.T) {
	var bulkPayloads []string
	var sawSearchAfter bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodHead:
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/_bulk":
			var buf [65536]byte
			n, _ := r.Body.Read(buf[:])
			payload := string(buf[:n])
			bulkPayloads = append(bulkPayloads, payload)
			lines := strings.Split(strings.TrimSpace(payload), "\n")
			nItems := len(lines) / 2
			items := make([]string, 0, nItems)
			for i := 0; i < nItems; i++ {
				items = append(items, `{"index":{"status":201}}`)
			}
			_, _ = w.Write([]byte(`{"errors":false,"items":[` + strings.Join(items, ",") + `]}`))
		case strings.Contains(r.URL.Path, "history-") && strings.HasSuffix(r.URL.Path, "/_search"):
			_, _ = w.Write([]byte(`{"hits":{"total":{"value":1},"hits":[{"_source":{"ip":"1.2.3.4","port":443,"protocol":"https"}}]}}`))
		case strings.HasSuffix(r.URL.Path, "/_search"):
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			if _, ok := req["search_after"]; ok {
				sawSearchAfter = true
				_, _ = w.Write([]byte(`{"hits":{"total":{"value":2},"hits":[{"_source":{"ip":"1.2.3.5","port":443,"protocol":"https"},"sort":[1700000001,"1.2.3.5",443,"tcp","",""]}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"hits":{"total":{"value":2},"hits":[{"_source":{"ip":"1.2.3.4","port":443,"protocol":"https"},"sort":[1700000002,"1.2.3.4",443,"tcp","",""]}]}}`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()

	store, err := NewOpenSearchStore(context.Background(), OpenSearchConfig{
		BaseURL:       srv.URL,
		EnableHistory: true,
		BulkSize:      1,
	})
	if err != nil {
		t.Fatalf("NewOpenSearchStore: %v", err)
	}
	defer store.Close()

	rec := &schema.AssetRecord{
		IP: "1.2.3.4", Port: 443, Transport: "tcp", Protocol: "https",
		ProbedAt: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC),
	}
	if err := store.SaveAsset(context.Background(), rec); err != nil {
		t.Fatalf("SaveAsset: %v", err)
	}
	if len(bulkPayloads) == 0 || !strings.Contains(bulkPayloads[0], "cyberspace_assets_history-2026.11") {
		t.Fatalf("expected dual-write to monthly history index, got %v", bulkPayloads)
	}

	expr, _ := query.Parse("port=443")
	total, page1, cursor, err := store.SearchAfter(context.Background(), expr, 1, "")
	if err != nil || total != 2 || len(page1) != 1 || cursor == "" {
		t.Fatalf("page1 failed: total=%d len=%d cursor=%q err=%v", total, len(page1), cursor, err)
	}
	_, page2, _, err := store.SearchAfter(context.Background(), expr, 1, cursor)
	if err != nil || len(page2) != 1 || !sawSearchAfter {
		t.Fatalf("page2 search_after failed: len=%d saw=%v err=%v", len(page2), sawSearchAfter, err)
	}

	hist, err := store.AssetHistory(context.Background(), "1.2.3.4", 443, 10)
	if err != nil || len(hist) != 1 {
		t.Fatalf("AssetHistory failed: len=%d err=%v", len(hist), err)
	}
}
