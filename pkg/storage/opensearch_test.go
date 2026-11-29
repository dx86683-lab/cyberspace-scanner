package storage

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/query"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestOpenSearchStoreBulkSearchAndAggs(t *testing.T) {
	var (
		mu       sync.Mutex
		bulkHits int
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodHead:
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/_bulk":
			mu.Lock()
			bulkHits++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"errors":false}`))
		case strings.HasSuffix(r.URL.Path, "/_search"):
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			if _, isAgg := req["aggs"]; isAgg {
				_, _ = w.Write([]byte(`{
					"hits":{"total":{"value":2}},
					"aggregations":{
						"protocols":{"buckets":[{"key":"http","doc_count":1},{"key":"modbus","doc_count":1}]},
						"transports":{"buckets":[{"key":"tcp","doc_count":2}]},
						"products":{"buckets":[{"key":"Jenkins","doc_count":1}]},
						"tls_lint":{"buckets":[]}
					}
				}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"hits":{
					"total":{"value":1},
					"hits":[{"_source":{"ip":"203.0.113.57","port":8080,"protocol":"http","transport":"tcp"}}]
				}
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	store, err := NewOpenSearchStore(ctx, OpenSearchConfig{
		BaseURL:  srv.URL,
		BulkSize: 2,
	})
	if err != nil {
		t.Fatalf("NewOpenSearchStore: %v", err)
	}

	_ = store.SaveAsset(ctx, &schema.AssetRecord{IP: "203.0.113.57", Port: 8080, Protocol: "http", Transport: "tcp"})
	_ = store.SaveAsset(ctx, &schema.AssetRecord{IP: "203.0.113.57", Port: 502, Protocol: "modbus", Transport: "tcp"})
	_ = store.Close()

	mu.Lock()
	gotBulk := bulkHits
	mu.Unlock()
	if gotBulk == 0 {
		t.Fatal("expected at least one _bulk flush")
	}

	expr, _ := query.Parse(`protocol="http" && port=8080`)
	total, res, err := store.Search(ctx, expr, 1, 10)
	if err != nil || total != 1 || len(res) != 1 || res[0].Port != 8080 {
		t.Fatalf("unexpected Search result: total=%d res=%+v err=%v", total, res, err)
	}

	stats, err := store.AggregateStats(ctx)
	if err != nil || stats["total_assets"] != 2 {
		t.Fatalf("unexpected AggregateStats: %+v err=%v", stats, err)
	}
}
