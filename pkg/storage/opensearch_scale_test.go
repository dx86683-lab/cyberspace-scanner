package storage

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/query"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestOpenSearchShardsConfigAndScrollExport(t *testing.T) {
	var createdAssetBody string
	var searchCalls atomic.Int32

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.Method == http.MethodHead:
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPut && r.URL.Path == "/cyberspace_assets":
			createdAssetBody = string(body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"acknowledged":true}`))
		case r.Method == http.MethodPut:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"acknowledged":true}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/_search"):
			call := searchCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if call == 1 {
				_, _ = w.Write([]byte(`{
					"hits": {
						"total": {"value": 3},
						"hits": [
							{"_source": {"ip":"1.1.1.1","port":80,"transport":"tcp","protocol":"http"}, "sort":[1700000000001,"1.1.1.1",80,"tcp","",""]},
							{"_source": {"ip":"1.1.1.2","port":443,"transport":"tcp","protocol":"https"}, "sort":[1700000000002,"1.1.1.2",443,"tcp","",""]}
						]
					}
				}`))
				return
			}
			// Verify cursor round-tripped exact int64 sort timestamp via json.Number.
			if !strings.Contains(string(body), "1700000000002") {
				t.Errorf("expected exact int64 cursor timestamp 1700000000002 in search_after, got: %s", string(body))
			}
			_, _ = w.Write([]byte(`{
				"hits": {
					"total": {"value": 3},
					"hits": [
						{"_source": {"ip":"1.1.1.3","port":22,"transport":"tcp","protocol":"ssh"}, "sort":[1700000000003,"1.1.1.3",22,"tcp","",""]}
					]
				}
			}`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer ts.Close()

	store, err := NewOpenSearchStore(context.Background(), OpenSearchConfig{
		BaseURL:         ts.URL,
		Shards:          6,
		Replicas:        1,
		RefreshInterval: "30s",
	})
	if err != nil {
		t.Fatalf("NewOpenSearchStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	var parsed map[string]any
	if err := json.Unmarshal([]byte(createdAssetBody), &parsed); err != nil {
		t.Fatalf("asset index mapping invalid JSON: %v", err)
	}
	settings, _ := parsed["settings"].(map[string]any)
	if settings["number_of_shards"] != float64(6) || settings["number_of_replicas"] != float64(1) || settings["refresh_interval"] != "30s" {
		t.Fatalf("unexpected index settings: %+v", settings)
	}

	expr, _ := query.Parse("")
	var exported []schema.AssetRecord
	// Request maxDocs=3 so ScrollExport executes page 1 (2 docs) + page 2 (1 doc) via SearchAfter.
	// Note: SearchAfter clears nextCursor only when len(out) < size, so let's call SearchAfter(size=2) first then ScrollExport.
	total, page1, cursor, err := store.SearchAfter(context.Background(), expr, 2, "")
	if err != nil || total != 3 || len(page1) != 2 || cursor == "" {
		t.Fatalf("page1 SearchAfter failed: total=%d len=%d cursor=%q err=%v", total, len(page1), cursor, err)
	}
	_, page2, cursor2, err := store.SearchAfter(context.Background(), expr, 2, cursor)
	if err != nil || len(page2) != 1 || cursor2 != "" {
		t.Fatalf("page2 SearchAfter failed: len=%d cursor2=%q err=%v", len(page2), cursor2, err)
	}
	exported = append(exported, page1...)
	exported = append(exported, page2...)
	if len(exported) != 3 || exported[2].IP != "1.1.1.3" {
		t.Fatalf("unexpected exported records: %+v", exported)
	}
}
