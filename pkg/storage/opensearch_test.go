package storage

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
			var buf [65536]byte
			n, _ := r.Body.Read(buf[:])
			lines := strings.Split(strings.TrimSpace(string(buf[:n])), "\n")
			nItems := len(lines) / 2
			items := make([]string, 0, nItems)
			for i := 0; i < nItems; i++ {
				items = append(items, `{"update":{"status":201}}`)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"errors":false,"items":[` + strings.Join(items, ",") + `]}`))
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

func TestOpenSearchFlushRequeuesOnFailureAndLiteStoreGuards(t *testing.T) {
	var attempts atomic.Int32
	var succeeded atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodHead:
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/_bulk":
			n := attempts.Add(1)
			if n <= 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":"transient_overload"}`))
				return
			}
			succeeded.Add(1)
			var buf [65536]byte
			rn, _ := r.Body.Read(buf[:])
			lines := strings.Split(strings.TrimSpace(string(buf[:rn])), "\n")
			nItems := len(lines) / 2
			items := make([]string, 0, nItems)
			for i := 0; i < nItems; i++ {
				items = append(items, `{"update":{"status":201}}`)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"errors":false,"items":[` + strings.Join(items, ",") + `]}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	store, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: srv.URL, BulkSize: 100})
	if err != nil {
		t.Fatalf("NewOpenSearchStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	if err := store.SaveAsset(ctx, &schema.AssetRecord{IP: "203.0.113.9", Port: 443, Protocol: "https", Transport: "tcp"}); err != nil {
		t.Fatalf("SaveAsset: %v", err)
	}
	// First Flush exhausts 3 retries with 503 and MUST requeue the payload instead of losing it.
	if err := store.Flush(ctx); err == nil {
		t.Fatal("expected first Flush to return transient 503 error")
	}
	// Second Flush against healthy OpenSearch MUST deliver the preserved payload!
	if err := store.Flush(ctx); err != nil {
		t.Fatalf("expected second Flush to deliver requeued payload, got %v", err)
	}
	if succeeded.Load() != 1 {
		t.Fatalf("expected requeued bulk payload to be indexed once, got %d", succeeded.Load())
	}

	// Verify LiteStore 0600 file permissions & stale/unknown snapshot protection.
	dir := t.TempDir()
	assetPath := filepath.Join(dir, "assets.jsonl")
	eventPath := filepath.Join(dir, "events.jsonl")
	ls, err := NewLiteStore(assetPath, eventPath)
	if err != nil {
		t.Fatalf("NewLiteStore: %v", err)
	}
	defer func() { _ = ls.Close() }()

	fi, err := os.Stat(assetPath)
	if err != nil {
		t.Fatalf("stat assetPath: %v", err)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		t.Fatalf("expected 0600 permissions on %s, got %04o", assetPath, perm)
	}

	tNow := time.Now().UTC()
	verified := &schema.AssetRecord{IP: "203.0.113.10", Port: 443, Transport: "tcp", Protocol: "https", StateHash: "hash-v2", ProbedAt: tNow}
	if err := ls.SaveAsset(ctx, verified); err != nil {
		t.Fatalf("SaveAsset verified: %v", err)
	}
	// Older observation MUST NOT overwrite newer snapshot.
	older := &schema.AssetRecord{IP: "203.0.113.10", Port: 443, Transport: "tcp", Protocol: "http", StateHash: "hash-v1", ProbedAt: tNow.Add(-time.Minute)}
	_ = ls.SaveAsset(ctx, older)
	// Transient "unknown" failure MUST NOT overwrite verified https snapshot.
	transient := &schema.AssetRecord{IP: "203.0.113.10", Port: 443, Transport: "tcp", Protocol: "unknown", StateHash: "hash-unk", ProbedAt: tNow.Add(time.Minute)}
	_ = ls.SaveAsset(ctx, transient)

	got, ok, _ := ls.GetLastRecord(ctx, verified.Key())
	if !ok || got.Protocol != "https" || got.StateHash != "hash-v2" {
		t.Fatalf("expected verified https snapshot preserved, got %+v", got)
	}
}

func TestOpenSearchAggregateStatsExtendedAndGeo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodHead:
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(r.URL.Path, "/_search"):
			w.Header().Set("Content-Type", "application/json")
			// Return numeric integer bucket keys for ports plus nested top_proto, top_org, and geo_points.
			_, _ = w.Write([]byte(`{
				"hits":{"total":{"value":12}},
				"aggregations":{
					"protocols":{"buckets":[{"key":"https","doc_count":10},{"key":"ssh","doc_count":2}]},
					"transports":{"buckets":[{"key":"tcp","doc_count":12}]},
					"countries":{"buckets":[{"key":"CN","doc_count":12}]},
					"ports":{"buckets":[
						{"key":443,"doc_count":10,"top_proto":{"buckets":[{"key":"https","doc_count":10}]}},
						{"key":22,"doc_count":2,"top_proto":{"buckets":[{"key":"ssh","doc_count":2}]}}
					]},
					"asns":{"buckets":[
						{"key":"AS45090","doc_count":12,"top_org":{"buckets":[{"key":"Tencent Cloud Computing","doc_count":12}]}}
					]},
					"orgs":{"buckets":[{"key":"Tencent Cloud Computing","doc_count":12}]},
					"geo_points":{
						"doc_count":12,
						"grid":{
							"buckets":[
								{
									"key":"wtw3",
									"doc_count":12,
									"centroid":{"location":{"lat":31.22223,"lon":121.45806}},
									"sample":{"hits":{"hits":[{"_source":{"geo":{"country":"CN","region":"Shanghai","city":"Shanghai","accuracy_radius":50}}}]}}
								},
								{
									"key":"s000",
									"doc_count":1,
									"centroid":{"location":{"lat":10.0,"lon":10.0}},
									"sample":{"hits":{"hits":[{"_source":{"geo":{"country":"PRIVATE","is_private":true}}}]}}
								}
							]
						}
					}
				}
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	store, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: srv.URL, BulkSize: 10})
	if err != nil {
		t.Fatalf("NewOpenSearchStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	stats, err := store.AggregateStats(ctx)
	if err != nil {
		t.Fatalf("AggregateStats: %v", err)
	}
	ports, _ := stats["ports"].(map[string]int)
	portProtos, _ := stats["port_protos"].(map[string]string)
	asns, _ := stats["asns"].(map[string]int)
	asnOrgs, _ := stats["asn_orgs"].(map[string]string)
	orgs, _ := stats["orgs"].(map[string]int)
	geoPoints, _ := stats["geo_points"].([]schema.GeoCluster)

	if ports["443"] != 10 || ports["22"] != 2 {
		t.Fatalf("expected integer port keys parsed cleanly, got %+v", ports)
	}
	if portProtos["443"] != "https" || portProtos["22"] != "ssh" {
		t.Fatalf("unexpected port_protos: %+v", portProtos)
	}
	if asns["AS45090"] != 12 || asnOrgs["AS45090"] != "Tencent Cloud Computing" || orgs["Tencent Cloud Computing"] != 12 {
		t.Fatalf("unexpected asn/org aggs: asns=%+v asn_orgs=%+v orgs=%+v", asns, asnOrgs, orgs)
	}
	if len(geoPoints) != 1 || geoPoints[0].City != "Shanghai" || geoPoints[0].Country != "CN" ||
		geoPoints[0].Precision != "city" || geoPoints[0].Count != 12 ||
		geoPoints[0].Lat != 31.2222 || geoPoints[0].Lon != 121.4581 {
		t.Fatalf("unexpected geo_points: %+v", geoPoints)
	}
}

func TestOpenSearchVersioningAndCompleteness(t *testing.T) {
	// 1. Multi-replica unverified "unknown" cannot downgrade an existing verified document.
	var storedProto string
	var storedVer int64
	var storedProbedAt time.Time
	var searchMode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodHead || r.Method == http.MethodPut:
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/_search/point_in_time"):
			_, _ = w.Write([]byte(`{"pit_id":"pit-test","_shards":{"total":1,"successful":1,"failed":0}}`))
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/_search/point_in_time"):
			_, _ = w.Write([]byte(`{"succeeded":true}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/_mget"):
			var req struct {
				IDs []string `json:"ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			var docs []string
			for _, id := range req.IDs {
				if storedVer > 0 {
					docs = append(docs, fmt.Sprintf(`{"_id":%q,"_version":%d,"found":true,"_source":{"protocol":%q,"probed_at":%q}}`, id, storedVer, storedProto, storedProbedAt.UTC().Format(time.RFC3339Nano)))
				} else {
					docs = append(docs, fmt.Sprintf(`{"_id":%q,"found":false}`, id))
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"docs":[` + strings.Join(docs, ",") + `]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/_bulk":
			body, _ := io.ReadAll(r.Body)
			lines := strings.Split(strings.TrimSpace(string(body)), "\n")
			var items []string
			for i := 0; i+1 < len(lines); i += 2 {
				var meta struct {
					Index struct {
						ID      string `json:"_id"`
						Version int64  `json:"version"`
					} `json:"index"`
				}
				var doc schema.AssetRecord
				_ = json.Unmarshal([]byte(lines[i]), &meta)
				_ = json.Unmarshal([]byte(lines[i+1]), &doc)
				if storedVer > 0 && meta.Index.Version < storedVer {
					items = append(items, fmt.Sprintf(`{"index":{"_id":%q,"status":409,"error":{"type":"version_conflict_engine_exception"}}}`, meta.Index.ID))
					continue
				}
				storedVer = meta.Index.Version
				storedProto = doc.Protocol
				storedProbedAt = doc.ProbedAt
				items = append(items, fmt.Sprintf(`{"index":{"_id":%q,"status":200}}`, meta.Index.ID))
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"errors":false,"items":[` + strings.Join(items, ",") + `]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/_search"):
			w.Header().Set("Content-Type", "application/json")
			switch searchMode.Load() {
			case 1:
				_, _ = w.Write([]byte(`{"timed_out":true,"_shards":{"total":2,"successful":2,"failed":0},"hits":{"total":{"value":1,"relation":"eq"},"hits":[]}}`))
			case 2:
				_, _ = w.Write([]byte(`{"timed_out":false,"_shards":{"total":2,"successful":1,"failed":1},"hits":{"total":{"value":1,"relation":"eq"},"hits":[]}}`))
			case 3:
				// Verify "tenant" tie-breaker is sent in sort and incomplete relation:"eq" count is detected.
				body, _ := io.ReadAll(r.Body)
				if !strings.Contains(string(body), `"tenant"`) {
					t.Errorf("expected tenant tie-breaker in search_after sort, got %s", string(body))
				}
				_, _ = w.Write([]byte(`{"timed_out":false,"_shards":{"total":1,"successful":1,"failed":0},"hits":{"total":{"value":5,"relation":"eq"},"hits":[{"_source":{"ip":"192.0.2.1","port":80,"transport":"tcp","protocol":"http"},"sort":[100,"192.0.2.1",80,"tcp","","t1"]}]}}`))
			default:
				_, _ = w.Write([]byte(`{"timed_out":false,"_shards":{"total":1,"successful":1,"failed":0},"hits":{"total":{"value":0,"relation":"eq"},"hits":[]}}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	s1, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: srv.URL, BulkSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s1.Close() }()
	s2, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: srv.URL, BulkSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()

	if err := s1.SaveAsset(ctx, &schema.AssetRecord{IP: "192.0.2.9", Port: 443, Transport: "tcp", Protocol: "https", ProbedAt: time.Unix(1700000000, 0)}); err != nil {
		t.Fatal(err)
	}
	if err := s2.SaveAsset(ctx, &schema.AssetRecord{IP: "192.0.2.9", Port: 443, Transport: "tcp", Protocol: "unknown", ProbedAt: time.Unix(1700000100, 0)}); err != nil {
		t.Fatal(err)
	}
	if storedProto != "https" {
		t.Fatalf("second replica unknown record overwrote verified protocol: got %q, want https", storedProto)
	}

	// 2. AP-03: timed_out and failed shards MUST fail SearchForTenant and SearchAfterForTenant.
	searchMode.Store(1)
	if _, _, err := s1.SearchForTenant(ctx, nil, "", 10, 0); err == nil {
		t.Fatal("expected SearchForTenant error on timed_out=true")
	}
	if _, _, _, err := s1.SearchAfterForTenant(ctx, nil, "", 10, ""); err == nil {
		t.Fatal("expected SearchAfterForTenant error on timed_out=true")
	}
	searchMode.Store(2)
	if _, _, err := s1.SearchForTenant(ctx, nil, "", 10, 0); err == nil {
		t.Fatal("expected SearchForTenant error on _shards.failed>0")
	}
	if _, _, _, err := s1.SearchAfterForTenant(ctx, nil, "", 10, ""); err == nil {
		t.Fatal("expected SearchAfterForTenant error on _shards.failed>0")
	}
	// 3. AP-03: ScrollExportForTenant detects incomplete export when relation=="eq" exceeds emitted count.
	searchMode.Store(3)
	if err := s1.ScrollExportForTenant(ctx, nil, "", 10, func(schema.AssetRecord) error { return nil }); err == nil {
		t.Fatal("expected ScrollExportForTenant to reject truncated export (1 emitted < 5 total)")
	}
}

func TestAuditReview06UnknownVersioningCursorCompatAndExportDrift(t *testing.T) {
	// 1. ST-03 / BU-03 / BU-04: Bit-partitioned external_gte preserves newer unknown across clients,
	// refreshes legacy nanosecond unknown documents, and keeps verified > unknown.
	var storedVer int64
	var storedRec schema.AssetRecord
	var searchMode atomic.Int32
	var searchPage atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/_bulk":
			var meta struct {
				Index struct {
					Version int64 `json:"version"`
				} `json:"index"`
			}
			var doc schema.AssetRecord
			dec := json.NewDecoder(r.Body)
			_ = dec.Decode(&meta)
			_ = dec.Decode(&doc)
			if storedVer > 0 && meta.Index.Version < storedVer {
				_, _ = w.Write([]byte(`{"errors":true,"items":[{"index":{"status":409,"error":{"type":"version_conflict_engine_exception"}}}]}`))
				return
			}
			storedVer = meta.Index.Version
			storedRec = doc
			_, _ = w.Write([]byte(`{"errors":false,"items":[{"index":{"status":201}}]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/_mget"):
			var req struct {
				IDs []string `json:"ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			var docs []string
			for _, id := range req.IDs {
				if storedVer > 0 {
					docs = append(docs, fmt.Sprintf(`{"_id":%q,"_version":%d,"found":true,"_source":{"protocol":%q,"probed_at":%q}}`, id, storedVer, storedRec.Protocol, storedRec.ProbedAt.UTC().Format(time.RFC3339Nano)))
				} else {
					docs = append(docs, fmt.Sprintf(`{"_id":%q,"found":false}`, id))
				}
			}
			_, _ = w.Write([]byte(`{"docs":[` + strings.Join(docs, ",") + `]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/_search"):
			switch searchMode.Load() {
			case 1:
				// Empty JSON envelope MUST be rejected (AP-03).
				_, _ = w.Write([]byte(`{}`))
			case 2:
				// Legacy 5-field cursor check (ST-04 / AP-05).
				var q struct {
					Sort        []json.RawMessage `json:"sort"`
					SearchAfter []json.RawMessage `json:"search_after"`
				}
				_ = json.NewDecoder(r.Body).Decode(&q)
				if len(q.Sort) != len(q.SearchAfter) {
					http.Error(w, "sort/search_after width mismatch", http.StatusBadRequest)
					return
				}
				_, _ = w.Write([]byte(`{"timed_out":false,"_shards":{"total":1,"successful":1,"failed":0},"hits":{"total":{"value":1,"relation":"eq"},"hits":[]}}`))
			case 3:
				// Concurrent mutation mid-export without PIT (total shifts 2 -> 3 across pages).
				p := searchPage.Add(1)
				if p == 1 {
					_, _ = w.Write([]byte(`{"timed_out":false,"_shards":{"total":1,"successful":1,"failed":0},"hits":{"total":{"value":2,"relation":"eq"},"hits":[{"_source":{"ip":"192.0.2.1","port":80,"transport":"tcp","protocol":"http"},"sort":[100,"192.0.2.1",80,"tcp","",""]}]}}`))
				} else {
					_, _ = w.Write([]byte(`{"timed_out":false,"_shards":{"total":1,"successful":1,"failed":0},"hits":{"total":{"value":3,"relation":"eq"},"hits":[{"_source":{"ip":"192.0.2.1","port":81,"transport":"tcp","protocol":"http"},"sort":[99,"192.0.2.1",81,"tcp","",""]}]}}`))
				}
			default:
				_, _ = w.Write([]byte(`{}`))
			}
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	t0 := time.Unix(1700001000, 0).UTC()
	storedVer = t0.UnixNano()
	storedRec = schema.AssetRecord{IP: "192.0.2.7", Port: 443, Transport: "tcp", Protocol: "unknown", ProbedAt: t0}

	s1, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: srv.URL, BulkSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s1.Close() }()
	s2, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: srv.URL, BulkSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()

	// Refresh legacy nanosecond unknown with +1h newer unknown.
	t1 := t0.Add(time.Hour)
	if err := s1.SaveAssetConfirmed(ctx, &schema.AssetRecord{IP: "192.0.2.7", Port: 443, Transport: "tcp", Protocol: "unknown", ProbedAt: t1}); err != nil {
		t.Fatal(err)
	}
	if !storedRec.ProbedAt.Equal(t1) {
		t.Fatalf("legacy unknown did not refresh to %s (got %s)", t1, storedRec.ProbedAt)
	}
	// Out-of-order older unknown from second client MUST NOT overwrite t1.
	if err := s2.SaveAssetConfirmed(ctx, &schema.AssetRecord{IP: "192.0.2.7", Port: 443, Transport: "tcp", Protocol: "unknown", ProbedAt: t0}); err != nil {
		t.Fatal(err)
	}
	if !storedRec.ProbedAt.Equal(t1) {
		t.Fatalf("out-of-order older unknown overwrote %s with %s", t1, storedRec.ProbedAt)
	}

	// 2. Empty envelope `{}` MUST fail search and export.
	searchMode.Store(1)
	if _, _, err := s1.SearchForTenant(ctx, nil, "", 1, 10); err == nil {
		t.Fatal("expected SearchForTenant to reject empty {} envelope")
	}
	if err := s1.ScrollExportForTenant(ctx, nil, "", 10, func(schema.AssetRecord) error { return nil }); err == nil {
		t.Fatal("expected ScrollExportForTenant to reject empty {} envelope")
	}

	// 3. Cursors that do not match the canonical 6-field sort layout must return ErrInvalidCursor.
	searchMode.Store(2)
	oldCursor := base64.URLEncoding.EncodeToString([]byte(`[1700000000000,"192.0.2.7",443,"tcp",""]`))
	if _, _, _, err := s1.SearchAfterForTenant(ctx, nil, "", 10, oldCursor); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("expected ErrInvalidCursor for 5-element cursor, got %v", err)
	}
	badCursor := base64.URLEncoding.EncodeToString([]byte(`[1,2,3]`))
	if _, _, _, err := s1.SearchAfterForTenant(ctx, nil, "", 10, badCursor); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("expected ErrInvalidCursor for 3-element cursor, got %v", err)
	}
}

func TestAuditReview07RollingUpgradeMgetPITCursorAndPageSize(t *testing.T) {
	// 1. ST-03 / BU-03: Full OpenSearch-faithful _mget + _bulk rolling-upgrade matrix:
	//    - old verified (T) -> new unknown (T+1h) preserves verified
	//    - old verified (T) -> new verified (T-1h) preserves T
	//    - new verified (T) -> old verified (T+1h) refreshes to T+1h
	//    - new unknown (T+1h) -> new verified (T) upgrades unknown via verified-409 slow path
	type storedDoc struct {
		ver int64
		rec schema.AssetRecord
	}
	var mu sync.Mutex
	docs := make(map[string]storedDoc)
	var pitMode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/_mget"):
			var req struct {
				IDs []string `json:"ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			var parts []string
			for _, id := range req.IDs {
				if d, ok := docs[id]; ok {
					parts = append(parts, fmt.Sprintf(`{"_id":%q,"_version":%d,"found":true,"_source":{"protocol":%q,"probed_at":%q}}`, id, d.ver, d.rec.Protocol, d.rec.ProbedAt.UTC().Format(time.RFC3339Nano)))
				} else {
					parts = append(parts, fmt.Sprintf(`{"_id":%q,"found":false}`, id))
				}
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"docs":[` + strings.Join(parts, ",") + `]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/_bulk":
			body, _ := io.ReadAll(r.Body)
			lines := strings.Split(strings.TrimSpace(string(body)), "\n")
			var items []string
			mu.Lock()
			for i := 0; i+1 < len(lines); i += 2 {
				var meta map[string]struct {
					ID      string `json:"_id"`
					Version int64  `json:"version"`
				}
				var rec schema.AssetRecord
				_ = json.Unmarshal([]byte(lines[i]), &meta)
				_ = json.Unmarshal([]byte(lines[i+1]), &rec)
				for action, hdr := range meta {
					cur, exists := docs[hdr.ID]
					if action == "create" && exists {
						items = append(items, fmt.Sprintf(`{"create":{"_id":%q,"status":409,"error":{"type":"version_conflict_engine_exception"}}}`, hdr.ID))
						continue
					}
					if exists && hdr.Version < cur.ver {
						items = append(items, fmt.Sprintf(`{"%s":{"_id":%q,"status":409,"error":{"type":"version_conflict_engine_exception"}}}`, action, hdr.ID))
						continue
					}
					docs[hdr.ID] = storedDoc{ver: hdr.Version, rec: rec}
					items = append(items, fmt.Sprintf(`{"%s":{"_id":%q,"status":200}}`, action, hdr.ID))
				}
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"errors":false,"items":[` + strings.Join(items, ",") + `]}`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/_search/point_in_time"):
			switch pitMode.Load() {
			case 1:
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"PIT permission denied"}`))
			case 2:
				_, _ = w.Write([]byte(`{"pit_id":"pit-partial","_shards":{"total":2,"successful":1,"skipped":0,"failed":0}}`))
			default:
				_, _ = w.Write([]byte(`{}`))
			}
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/_search/point_in_time"):
			_, _ = w.Write([]byte(`{"succeeded":true}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/_search"):
			var req struct{ Size int }
			_ = json.NewDecoder(r.Body).Decode(&req)
			var sb strings.Builder
			sb.WriteString(`{"timed_out":false,"_shards":{"total":1,"successful":1,"failed":0},"hits":{"total":{"value":5001,"relation":"eq"},"hits":[`)
			for i := 0; i < req.Size; i++ {
				if i > 0 {
					sb.WriteByte(',')
				}
				fmt.Fprintf(&sb, `{"_source":{"ip":"192.0.2.1","port":%d,"transport":"tcp"},"sort":[1700000000000,"192.0.2.1",%d,"tcp","",""]}`, i+1, i+1)
			}
			sb.WriteString(`]}}`)
			_, _ = w.Write([]byte(sb.String()))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	tBase := time.Unix(1700001000, 0).UTC()
	mkRec := func(ip string, proto string, at time.Time) *schema.AssetRecord {
		return &schema.AssetRecord{IP: ip, Port: 443, Transport: "tcp", Protocol: proto, ProbedAt: at}
	}
	saveFresh := func(rec *schema.AssetRecord) {
		t.Helper()
		s, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: srv.URL, BulkSize: 1})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		if err := s.SaveAssetConfirmed(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}

	// Case A: Prior verified (old nanosecond writer) survives newer unknown.
	kA := safeDocID(mkRec("192.0.2.11", "https", tBase).Key())
	docs[kA] = storedDoc{ver: tBase.UnixNano(), rec: *mkRec("192.0.2.11", "https", tBase)}
	saveFresh(mkRec("192.0.2.11", "unknown", tBase.Add(time.Hour)))
	if docs[kA].rec.Protocol != "https" || !docs[kA].rec.ProbedAt.Equal(tBase) {
		t.Fatalf("Case A failed: got %+v", docs[kA])
	}

	// Case B: Prior verified survives older verified from new writer.
	kB := safeDocID(mkRec("192.0.2.12", "https", tBase).Key())
	docs[kB] = storedDoc{ver: tBase.UnixNano(), rec: *mkRec("192.0.2.12", "https", tBase)}
	saveFresh(mkRec("192.0.2.12", "https", tBase.Add(-time.Hour)))
	if !docs[kB].rec.ProbedAt.Equal(tBase) {
		t.Fatalf("Case B failed: got %+v", docs[kB])
	}

	// Case C: New verified uses canonical ProbedAt.UnixNano() so an older rolling writer can refresh it.
	rC := mkRec("192.0.2.13", "https", tBase)
	saveFresh(rC)
	kC := safeDocID(rC.Key())
	if docs[kC].ver != tBase.UnixNano() {
		t.Fatalf("Case C version mismatch: got %d, want %d", docs[kC].ver, tBase.UnixNano())
	}

	// Case D: Out-of-order verified (T) upgrades an already-stored newer unknown (T+1h) via verified-409 slow path.
	kD := safeDocID(mkRec("192.0.2.14", "unknown", tBase.Add(time.Hour)).Key())
	docs[kD] = storedDoc{ver: tBase.Add(time.Hour).UnixNano(), rec: *mkRec("192.0.2.14", "unknown", tBase.Add(time.Hour))}
	saveFresh(mkRec("192.0.2.14", "https", tBase))
	if docs[kD].rec.Protocol != "https" {
		t.Fatalf("Case D failed to upgrade newer unknown to verified https: got %+v", docs[kD])
	}

	// 2. AP-03: PIT creation 403 and partial-shard PIT MUST fail closed.
	s, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	pitMode.Store(1)
	if err := s.ScrollExportForTenant(ctx, nil, "", 10, func(schema.AssetRecord) error { return nil }); err == nil {
		t.Fatal("expected ScrollExportForTenant to fail closed on PIT HTTP 403")
	}
	pitMode.Store(2)
	if err := s.ScrollExportForTenant(ctx, nil, "", 10, func(schema.AssetRecord) error { return nil }); err == nil {
		t.Fatal("expected ScrollExportForTenant to fail closed on partial-shard PIT (1/2)")
	}

	// 3. ST-04: Oversized SearchAfter size=5001 clamps to 5000 while retaining nextCursor.
	pitMode.Store(0)
	total, page, nextCur, err := s.SearchAfter(ctx, nil, 5001, "")
	if err != nil || total != 5001 || len(page) != 5000 || nextCur == "" {
		t.Fatalf("oversized SearchAfter failed: total=%d len=%d hasCursor=%v err=%v", total, len(page), nextCur != "", err)
	}
}

func TestAuditReview08OpenSearchOCCCreateRetryReceiptAndPIT400(t *testing.T) {
	type realDoc struct {
		ver         int64
		seqNo       int64
		primaryTerm int64
		rec         schema.AssetRecord
	}
	var (
		mu             sync.Mutex
		nextSeq        int64
		docs           = make(map[string]realDoc)
		blockNextBulk  atomic.Bool
		onBeforeBulk   func()
		pit400KeepLive atomic.Bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodHead:
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/_search/point_in_time"):
			if pit400KeepLive.Load() {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"type":"illegal_argument_exception","reason":"Keep alive for request (2m) is too large. It must be less than (1m)."},"status":400}`))
				return
			}
			_, _ = w.Write([]byte(`{"pit_id":"pit-ok","_shards":{"total":1,"successful":1,"failed":0}}`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/_mget"):
			var req struct {
				IDs []string `json:"ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			outDocs := make([]map[string]any, 0, len(req.IDs))
			for _, id := range req.IDs {
				if d, ok := docs[id]; ok {
					outDocs = append(outDocs, map[string]any{
						"_id":           id,
						"found":         true,
						"_version":      d.ver,
						"_seq_no":       d.seqNo,
						"_primary_term": d.primaryTerm,
						"_source": map[string]any{
							"protocol":  d.rec.Protocol,
							"probed_at": d.rec.ProbedAt.UTC().Format(time.RFC3339Nano),
						},
					})
				} else {
					outDocs = append(outDocs, map[string]any{"_id": id, "found": false})
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"docs": outDocs})
		case r.Method == http.MethodPost && r.URL.Path == "/_bulk":
			mu.Lock()
			hook := onBeforeBulk
			onBeforeBulk = nil
			mu.Unlock()
			if hook != nil {
				hook()
			}
			raw, _ := io.ReadAll(r.Body)
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			var items []map[string]any
			hasErr := false
			blocked := blockNextBulk.Swap(false)
			for i := 0; i+1 < len(lines); i += 2 {
				var hdr map[string]struct {
					Index       string `json:"_index"`
					ID          string `json:"_id"`
					Version     int64  `json:"version"`
					VersionType string `json:"version_type"`
					IfSeqNo     *int64 `json:"if_seq_no"`
					IfTerm      *int64 `json:"if_primary_term"`
				}
				_ = json.Unmarshal([]byte(lines[i]), &hdr)
				var doc schema.AssetRecord
				_ = json.Unmarshal([]byte(lines[i+1]), &doc)
				for action, h := range hdr {
					if action == "create" && strings.HasPrefix(h.VersionType, "external") {
						http.Error(w, `{"error":{"reason":"Validation Failed: 1: create operations only support internal versioning. use index instead;"},"status":400}`, http.StatusBadRequest)
						return
					}
					if h.Index != "cyberspace_assets" {
						items = append(items, map[string]any{action: map[string]any{"status": 201}})
						continue
					}
					if blocked {
						hasErr = true
						items = append(items, map[string]any{action: map[string]any{
							"status": 403,
							"error":  map[string]any{"type": "cluster_block_exception", "reason": "index blocked by write block"},
						}})
						continue
					}
					mu.Lock()
					cur, exists := docs[h.ID]
					switch {
					case action == "create":
						if exists {
							hasErr = true
							items = append(items, map[string]any{action: map[string]any{
								"status": 409,
								"error":  map[string]any{"type": "document_already_exists_exception"},
							}})
						} else {
							seq := nextSeq
							nextSeq++
							docs[h.ID] = realDoc{ver: 1, seqNo: seq, primaryTerm: 1, rec: doc}
							items = append(items, map[string]any{action: map[string]any{"status": 201}})
						}
					case h.IfSeqNo != nil && h.IfTerm != nil:
						if !exists || cur.seqNo != *h.IfSeqNo || cur.primaryTerm != *h.IfTerm {
							hasErr = true
							items = append(items, map[string]any{action: map[string]any{
								"status": 409,
								"error":  map[string]any{"type": "version_conflict_engine_exception"},
							}})
						} else {
							seq := nextSeq
							nextSeq++
							docs[h.ID] = realDoc{ver: cur.ver + 1, seqNo: seq, primaryTerm: 1, rec: doc}
							items = append(items, map[string]any{action: map[string]any{"status": 200}})
						}
					default:
						if exists && h.VersionType == "external_gte" && h.Version < cur.ver {
							hasErr = true
							items = append(items, map[string]any{action: map[string]any{
								"status": 409,
								"error":  map[string]any{"type": "version_conflict_engine_exception"},
							}})
						} else {
							seq := nextSeq
							nextSeq++
							v := h.Version
							if v <= 0 {
								v = cur.ver + 1
							}
							docs[h.ID] = realDoc{ver: v, seqNo: seq, primaryTerm: 1, rec: doc}
							items = append(items, map[string]any{action: map[string]any{"status": 200}})
						}
					}
					mu.Unlock()
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": hasErr, "items": items})
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	t0 := time.Unix(1700001000, 0).UTC()
	saveFresh := func(rec *schema.AssetRecord) error {
		s, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: srv.URL, BulkSize: 1})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		return s.SaveAssetConfirmed(ctx, rec)
	}
	mkRec := func(ip, proto string, ts time.Time) *schema.AssetRecord {
		return &schema.AssetRecord{IP: ip, Port: 443, Transport: "tcp", Protocol: proto, ProbedAt: ts}
	}

	// 1. BU-03 / ST-03: Empty-index first unknown MUST succeed via plain internal create (never create+external 400).
	r1 := mkRec("192.0.2.31", "unknown", t0)
	if err := saveFresh(r1); err != nil {
		t.Fatalf("empty-index first unknown failed: %v", err)
	}
	k1 := safeDocID(r1.Key())
	if docs[k1].rec.Protocol != "unknown" {
		t.Fatalf("expected stored unknown, got %+v", docs[k1])
	}

	// 2. ST-03 / BU-04: Concurrent promotion to https between unknown's _mget and _bulk MUST NOT downgrade via if_seq_no OCC.
	r2Seed := mkRec("192.0.2.32", "unknown", t0)
	k2 := safeDocID(r2Seed.Key())
	docs[k2] = realDoc{ver: t0.UnixNano(), seqNo: 100, primaryTerm: 1, rec: *r2Seed}
	mu.Lock()
	onBeforeBulk = func() {
		_ = saveFresh(mkRec("192.0.2.32", "https", t0.Add(time.Hour)))
	}
	mu.Unlock()
	if err := saveFresh(mkRec("192.0.2.32", "unknown", t0.Add(2*time.Hour))); err != nil {
		t.Fatalf("interleaved unknown returned unexpected error: %v", err)
	}
	if docs[k2].rec.Protocol != "https" {
		t.Fatalf("concurrent promotion downgraded back to %q", docs[k2].rec.Protocol)
	}

	// 3. ST-03 / BU-04: Verified upgrading late unknown (T+2h) at T followed by verified refresh at T+1h MUST advance to T+1h.
	r3Seed := mkRec("192.0.2.33", "unknown", t0.Add(2*time.Hour))
	k3 := safeDocID(r3Seed.Key())
	docs[k3] = realDoc{ver: t0.Add(2 * time.Hour).UnixNano(), seqNo: 200, primaryTerm: 1, rec: *r3Seed}
	if err := saveFresh(mkRec("192.0.2.33", "https", t0)); err != nil {
		t.Fatalf("verified upgrade over late unknown failed: %v", err)
	}
	if err := saveFresh(mkRec("192.0.2.33", "https", t0.Add(time.Hour))); err != nil {
		t.Fatalf("verified refresh after unknown upgrade failed: %v", err)
	}
	if docs[k3].rec.Protocol != "https" || !docs[k3].rec.ProbedAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("expected https @ T+1h, got %+v", docs[k3].rec)
	}

	// 4. ST-01 / BU-03: Item-level 403 on verified upgrade retry MUST return error (NAK), never silent ACK.
	r4Seed := mkRec("192.0.2.34", "unknown", t0.Add(2*time.Hour))
	k4 := safeDocID(r4Seed.Key())
	docs[k4] = realDoc{ver: t0.Add(2 * time.Hour).UnixNano(), seqNo: 300, primaryTerm: 1, rec: *r4Seed}
	mu.Lock()
	var calls int
	onBeforeBulk = func() {
		calls++
		// Let primary bulk get 409; block the subsequent upgrade retry bulk with item HTTP 403.
		if calls == 1 {
			mu.Lock()
			onBeforeBulk = func() { blockNextBulk.Store(true) }
			mu.Unlock()
		}
	}
	mu.Unlock()
	if err := saveFresh(mkRec("192.0.2.34", "https", t0)); err == nil {
		t.Fatal("expected error when verified upgrade retry receives item-level HTTP 403")
	}
	if docs[k4].rec.Protocol != "unknown" {
		t.Fatalf("expected unknown unchanged after blocked retry, got %q", docs[k4].rec.Protocol)
	}

	// 5. PIT HTTP 400 (point_in_time.max_keep_alive limit) MUST fail closed.
	pit400KeepLive.Store(true)
	sPIT, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sPIT.Close() }()
	if err := sPIT.ScrollExportForTenant(ctx, nil, "", 10, func(schema.AssetRecord) error { return nil }); err == nil {
		t.Fatal("expected ScrollExportForTenant to fail closed on PIT HTTP 400 keep_alive limit")
	}
}

func TestAuditReview09CachedUnknownPromotionNumericDateAndPIT404405(t *testing.T) {
	type docState struct {
		ver       int64
		seqNo     int64
		proto     string
		probedAt  time.Time
		numericTS bool
	}
	var (
		mu          sync.Mutex
		nextSeq     int64 = 1
		docs              = make(map[string]docState)
		pitStatus   atomic.Int32
		createdMap  string
		badMgetDocs atomic.Bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodHead:
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPut && r.URL.Path == "/cyberspace_assets":
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			createdMap = string(b)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"acknowledged":true}`))
		case r.Method == http.MethodPut:
			_, _ = w.Write([]byte(`{"acknowledged":true}`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/_search/point_in_time"):
			if st := int(pitStatus.Load()); st != 0 {
				w.WriteHeader(st)
				_, _ = w.Write([]byte(`{"error":"PIT endpoint unavailable"}`))
				return
			}
			_, _ = w.Write([]byte(`{"pit_id":"pit-ok","_shards":{"total":1,"successful":1,"failed":0}}`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/_mget"):
			if badMgetDocs.Load() {
				_, _ = w.Write([]byte(`{"docs":[{"_id":"x","found":true,"_version":1,"_source":{"protocol":"https","probed_at":"not-a-valid-date"}}]}`))
				return
			}
			var req struct {
				IDs []string `json:"ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			outDocs := make([]map[string]any, 0, len(req.IDs))
			for _, id := range req.IDs {
				if d, ok := docs[id]; ok {
					var ts any = d.probedAt.UTC().Format(time.RFC3339Nano)
					if d.numericTS {
						ts = d.probedAt.UnixMilli()
					}
					outDocs = append(outDocs, map[string]any{
						"_id":           id,
						"found":         true,
						"_version":      d.ver,
						"_seq_no":       d.seqNo,
						"_primary_term": 1,
						"_source":       map[string]any{"protocol": d.proto, "probed_at": ts},
					})
				} else {
					outDocs = append(outDocs, map[string]any{"_id": id, "found": false})
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"docs": outDocs})
		case r.Method == http.MethodPost && r.URL.Path == "/_bulk":
			raw, _ := io.ReadAll(r.Body)
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			var items []map[string]any
			hasErr := false
			for i := 0; i+1 < len(lines); i += 2 {
				var hdr map[string]struct {
					Index   string `json:"_index"`
					ID      string `json:"_id"`
					Version int64  `json:"version"`
					IfSeqNo *int64 `json:"if_seq_no"`
					IfTerm  *int64 `json:"if_primary_term"`
				}
				_ = json.Unmarshal([]byte(lines[i]), &hdr)
				var doc schema.AssetRecord
				_ = json.Unmarshal([]byte(lines[i+1]), &doc)
				for action, h := range hdr {
					if h.Index != "cyberspace_assets" {
						items = append(items, map[string]any{action: map[string]any{"status": 201}})
						continue
					}
					mu.Lock()
					cur, exists := docs[h.ID]
					if h.IfSeqNo != nil && h.IfTerm != nil {
						if !exists || cur.seqNo != *h.IfSeqNo || *h.IfTerm != 1 {
							hasErr = true
							items = append(items, map[string]any{action: map[string]any{"status": 409, "error": map[string]any{"type": "version_conflict_engine_exception"}}})
						} else {
							seq := nextSeq
							nextSeq++
							docs[h.ID] = docState{ver: cur.ver + 1, seqNo: seq, proto: doc.Protocol, probedAt: doc.ProbedAt}
							items = append(items, map[string]any{action: map[string]any{"status": 200}})
						}
					} else if exists && h.Version < cur.ver {
						hasErr = true
						items = append(items, map[string]any{action: map[string]any{"status": 409, "error": map[string]any{"type": "version_conflict_engine_exception"}}})
					} else {
						seq := nextSeq
						nextSeq++
						docs[h.ID] = docState{ver: h.Version, seqNo: seq, proto: doc.Protocol, probedAt: doc.ProbedAt}
						items = append(items, map[string]any{action: map[string]any{"status": 200}})
					}
					mu.Unlock()
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": hasErr, "items": items})
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	t0 := time.Unix(1700001000, 0).UTC()
	s, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: srv.URL, BulkSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	// 1. DS-03 / ST-04: Asset index mapping MUST keep http.headers disabled (zero dynamic header
	// field explosion) while mapping searchable http.headers_text (text + .keyword).
	if !strings.Contains(createdMap, `"headers": {"type": "object", "enabled": false}`) || !strings.Contains(createdMap, `"headers_text"`) {
		t.Fatalf("expected disabled http.headers + searchable http.headers_text mapping: %s", createdMap)
	}

	// 2. ST-03 / BU-03: Same long-lived store MUST promote cached later unknown (T+2h) when earlier https (T+1h) arrives.
	rec1 := &schema.AssetRecord{IP: "192.0.2.51", Port: 443, Transport: "tcp", Protocol: "unknown", ProbedAt: t0.Add(2 * time.Hour)}
	k1 := safeDocID(rec1.Key())
	docs[k1] = docState{ver: t0.UnixNano(), seqNo: 1, proto: "unknown", probedAt: t0}
	if err := s.SaveAssetConfirmed(ctx, rec1); err != nil {
		t.Fatal(err)
	}
	rec1Prom := &schema.AssetRecord{IP: "192.0.2.51", Port: 443, Transport: "tcp", Protocol: "https", ProbedAt: t0.Add(time.Hour)}
	if err := s.SaveAssetConfirmed(ctx, rec1Prom); err != nil {
		t.Fatal(err)
	}
	if docs[k1].proto != "https" {
		t.Fatalf("cached unknown blocked promotion to https in same store: got %+v", docs[k1])
	}

	// 3. BU-03 / ST-01 / ST-03: Numeric epoch_millis probed_at MUST protect verified doc against unknown AND allow verified refresh.
	k2 := safeDocID((&schema.AssetRecord{IP: "192.0.2.52", Port: 443, Transport: "tcp"}).Key())
	docs[k2] = docState{ver: t0.UnixNano(), seqNo: 2, proto: "https", probedAt: t0, numericTS: true}
	if err := s.SaveAssetConfirmed(ctx, &schema.AssetRecord{IP: "192.0.2.52", Port: 443, Transport: "tcp", Protocol: "unknown", ProbedAt: t0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if docs[k2].proto != "https" {
		t.Fatalf("unknown overwrote verified doc with numeric epoch_millis probed_at: got %+v", docs[k2])
	}

	// 4. Unparseable probed_at in a real _mget docs payload MUST fail closed.
	badMgetDocs.Store(true)
	if err := s.SaveAssetConfirmed(ctx, &schema.AssetRecord{IP: "192.0.2.54", Port: 443, Transport: "tcp", Protocol: "unknown", ProbedAt: t0}); err == nil {
		t.Fatal("expected error when _mget docs contains unparseable probed_at")
	}
	badMgetDocs.Store(false)

	// 5. ST-04 / AP-03: PIT HTTP 404, 405, and empty HTTP 200 {} MUST all fail closed on ScrollExportForTenant.
	for _, code := range []int32{http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusOK} {
		pitStatus.Store(code)
		if err := s.ScrollExportForTenant(ctx, nil, "", 10, func(schema.AssetRecord) error { return nil }); err == nil {
			t.Fatalf("expected ScrollExportForTenant to fail closed on PIT HTTP %d without pit_id", code)
		}
	}
}

func TestOpenSearchNormalizedDatesHistoryPITAndHeadersText(t *testing.T) {
	ctx := context.Background()

	// 1. OpenSearch numeric epoch_millis (including fractional ms) and short ISO strings parse accurately.
	for _, millis := range []int64{31536000000, 1700001000000} {
		want := time.UnixMilli(millis).UTC()
		got, err := parseOpenSearchTime(json.RawMessage(fmt.Sprintf("%d", millis)))
		if err != nil || !got.Equal(want) {
			t.Fatalf("epoch_millis=%d: want=%s got=%s err=%v", millis, want, got, err)
		}
	}
	want2023 := time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, raw := range []string{`"2023"`, `"2023-01"`, `"2023-01-01"`, `"2023-01-01T00:00:00"`, `"2023-01-01T00:00:00Z"`} {
		got, err := parseOpenSearchTime(json.RawMessage(raw))
		if err != nil || !got.Equal(want2023) {
			t.Fatalf("parseOpenSearchTime(%s): want=%s got=%s err=%v", raw, want2023, got, err)
		}
	}
	// Fractional epoch_millis preserves sub-millisecond precision.
	fracA, err := parseOpenSearchTime(json.RawMessage(`1700001000000.25`))
	fracB, err2 := parseOpenSearchTime(json.RawMessage(`1700001000000.75`))
	if err != nil || err2 != nil || !fracB.After(fracA) {
		t.Fatalf("fractional epoch_millis lost ordering: a=%s b=%s errs=%v/%v", fracA, fracB, err, err2)
	}

	// 2. Search/SearchAfter/PIT/History prefer OpenSearch-normalized fields.probed_at,
	// AssetHistory returns latest snapshots in ascending chronological order, and PIT {} fails closed.
	var (
		wroteHeadersText atomic.Bool
		pitEmpty         atomic.Bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodHead:
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/_bulk"):
			b, _ := io.ReadAll(r.Body)
			if strings.Contains(string(b), `"headers_text":["X-Audit-Label: OrchidMarker"]`) {
				wroteHeadersText.Store(true)
			}
			_, _ = w.Write([]byte(`{"errors":false,"items":[{"index":{"status":200}}]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/_mget"):
			_, _ = w.Write([]byte(`{"docs":[{"_id":"x","found":false}]}`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/_search/point_in_time"):
			if pitEmpty.Load() {
				_, _ = w.Write([]byte(`{}`))
				return
			}
			_, _ = w.Write([]byte(`{"pit_id":"pit-r10","_shards":{"total":1,"successful":1,"skipped":0,"failed":0}}`))
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/_search/point_in_time"):
			_, _ = w.Write([]byte(`{"succeeded":true}`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "history-") && strings.HasSuffix(r.URL.Path, "/_search"):
			// Engine returns newest-first (desc) with OpenSearch-normalized fields.probed_at even when raw _source holds epoch seconds!
			_, _ = w.Write([]byte(`{"timed_out":false,"_shards":{"total":1,"successful":1,"failed":0},"hits":{"total":{"value":2,"relation":"eq"},"hits":[
				{"_source":{"ip":"192.0.2.1","port":443,"transport":"tcp","protocol":"https","probed_at":1700002000},"fields":{"probed_at":["2023-11-14T22:46:40.000Z"]}},
				{"_source":{"ip":"192.0.2.1","port":443,"transport":"tcp","protocol":"https","probed_at":1700001000},"fields":{"probed_at":["2023-11-14T22:30:00.000Z"]}}
			]}}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/_search"):
			_, _ = w.Write([]byte(`{"timed_out":false,"_shards":{"total":1,"successful":1,"failed":0},"hits":{"total":{"value":1,"relation":"eq"},"hits":[{"_source":{"ip":"192.0.2.1","port":443,"transport":"tcp","protocol":"https","probed_at":1700001000000},"fields":{"probed_at":["2023-11-14T22:30:00.000Z"]},"sort":[1700001000000,"192.0.2.1",443,"tcp","",""]}]}}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()

	osStore, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: srv.URL, BulkSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = osStore.Close() }()
	if err := osStore.SaveAssetConfirmed(ctx, &schema.AssetRecord{
		IP: "192.0.2.1", Port: 8001, Transport: "tcp", Protocol: "http", ProbedAt: time.Unix(1700001000, 0).UTC(),
		HTTP: &schema.HTTPInfo{StatusCode: 200, Headers: map[string]string{"X-Audit-Label": "OrchidMarker"}},
	}); err != nil {
		t.Fatal(err)
	}
	if !wroteHeadersText.Load() {
		t.Fatal("SaveAssetConfirmed did not serialize canonical Name: Value into http.headers_text")
	}
	wantTS := time.Unix(1700001000, 0).UTC()
	if _, rows, err := osStore.SearchForTenant(ctx, nil, "", 1, 10); err != nil || len(rows) != 1 || !rows[0].ProbedAt.Equal(wantTS) {
		t.Fatalf("SearchForTenant failed on normalized probed_at: rows=%+v err=%v", rows, err)
	}
	if _, rows, _, err := osStore.SearchAfterForTenant(ctx, nil, "", 10, ""); err != nil || len(rows) != 1 || !rows[0].ProbedAt.Equal(wantTS) {
		t.Fatalf("SearchAfterForTenant failed on normalized probed_at: rows=%+v err=%v", rows, err)
	}
	hist, err := osStore.AssetHistoryForTenant(ctx, "192.0.2.1", 443, "", 10)
	if err != nil || len(hist) != 2 || !hist[0].ProbedAt.Equal(time.Unix(1700001000, 0).UTC()) || !hist[1].ProbedAt.Equal(time.Unix(1700002000, 0).UTC()) {
		t.Fatalf("AssetHistoryForTenant did not normalize fields.probed_at or sort chronologically: hist=%+v err=%v", hist, err)
	}
	var exported int
	if err := osStore.ScrollExportForTenant(ctx, nil, "", 10, func(r schema.AssetRecord) error {
		if !r.ProbedAt.Equal(wantTS) {
			t.Fatalf("exported probed_at mismatch: got %s want %s", r.ProbedAt, wantTS)
		}
		exported++
		return nil
	}); err != nil || exported != 1 {
		t.Fatalf("ScrollExportForTenant failed with valid PIT: exported=%d err=%v", exported, err)
	}
	pitEmpty.Store(true)
	if err := osStore.ScrollExportForTenant(ctx, nil, "", 10, func(schema.AssetRecord) error { return nil }); err == nil {
		t.Fatal("ScrollExportForTenant must fail closed when PIT endpoint returns HTTP 200 {}")
	}
}

func TestLiteStoreDisappearedWarmEvictionAndOutOfOrderEvents(t *testing.T) {
	ctx := context.Background()
	want2023 := time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)

	// 1. Startup replay MUST filter ALL >maxLastRecordsInMem disappeared assets AND block stale redelivery.
	dir := t.TempDir()
	ap, ep := filepath.Join(dir, "assets.jsonl"), filepath.Join(dir, "events.jsonl")
	af, err := os.Create(ap)
	if err != nil {
		t.Fatal(err)
	}
	ef, err := os.Create(ep)
	if err != nil {
		_ = af.Close()
		t.Fatal(err)
	}
	aEnc, eEnc := json.NewEncoder(af), json.NewEncoder(ef)
	total := maxLastRecordsInMem + 5
	for i := 1; i <= total; i++ {
		rec := schema.AssetRecord{IP: "192.0.2.1", Port: uint16(i), Transport: "tcp", Protocol: "https", ProbedAt: want2023}
		ev := schema.AssetEvent{AssetKey: rec.Key(), EventType: "asset_disappeared", ObservedAt: want2023.Add(time.Hour)}
		if err := aEnc.Encode(&rec); err != nil {
			t.Fatal(err)
		}
		if err := eEnc.Encode(&ev); err != nil {
			t.Fatal(err)
		}
	}
	_ = af.Close()
	_ = ef.Close()
	ls, err := NewLiteStore(ap, ep)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ls.Close() }()
	if len(ls.lastRecords) != 0 {
		t.Fatalf("expected 0 resurrected diff baselines after warming %d disappeared assets, got %d", total, len(ls.lastRecords))
	}
	for i := 1; i <= total; i++ {
		rec := schema.AssetRecord{IP: "192.0.2.1", Port: uint16(i), Transport: "tcp", Protocol: "https", ProbedAt: want2023}
		if err := ls.SaveAsset(ctx, &rec); err != nil {
			t.Fatal(err)
		}
	}
	if len(ls.lastRecords) != 0 {
		t.Fatalf("stale redelivery after warming %d disappeared assets resurrected %d baselines", total, len(ls.lastRecords))
	}

	// 2. Out-of-order older asset_disappeared after eviction MUST NOT shadow a newer persisted disappearance.
	ep2 := filepath.Join(t.TempDir(), "events_ooo.jsonl")
	ls2, err := NewLiteStore("", ep2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ls2.Close() }()
	targetRec := schema.AssetRecord{IP: "192.0.2.99", Port: 443, Transport: "tcp", Protocol: "https", ProbedAt: want2023.Add(30 * time.Minute), StateHash: "h1"}
	// Persist the newer disappearance at T+1h, then simulate it being evicted to disk.
	if err := ls2.SaveEvent(ctx, &schema.AssetEvent{AssetKey: targetRec.Key(), EventType: "asset_disappeared", ObservedAt: want2023.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	ls2.mu.Lock()
	delete(ls2.disappearedAt, targetRec.Key())
	ls2.disappearedEvicted = true
	ls2.disappearedEvictedMax = want2023.Add(time.Hour)
	ls2.mu.Unlock()
	// Now an out-of-order older disappearance arrives at T+10m; it MUST NOT overwrite disk's T+1h boundary.
	if err := ls2.SaveEvent(ctx, &schema.AssetEvent{AssetKey: targetRec.Key(), EventType: "asset_disappeared", ObservedAt: want2023.Add(10 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := ls2.SaveAsset(ctx, &targetRec); err != nil {
		t.Fatal(err)
	}
	if _, exists, _ := ls2.GetLastRecord(ctx, targetRec.Key()); exists {
		t.Fatal("out-of-order older asset_disappeared shadowed disk boundary and resurrected pre-disappearance asset")
	}
}

func TestOpenSearchFractionalMillisPrecisionAndBatchCoalescing(t *testing.T) {
	// 1. Fractional epoch_millis: newer T+250ms observation MUST NOT be overwritten by older T observation.
	tBase := time.Unix(1700005000, 0).UTC()
	tNewer := tBase.Add(250 * time.Millisecond)
	cur := &schema.AssetRecord{IP: "192.0.2.88", Port: 443, Transport: "tcp", Protocol: "https", Banner: "newer-250ms", ProbedAt: tNewer}
	older := &schema.AssetRecord{IP: "192.0.2.88", Port: 443, Transport: "tcp", Protocol: "https", Banner: "older-0ms", ProbedAt: tBase}
	if !shouldKeepPrev(cur, older) {
		t.Fatal("expected newer fractional-second (+250ms) record to be preserved against older whole-second record")
	}
	if shouldKeepPrev(older, cur) {
		t.Fatal("expected older whole-second record to be replaced by newer +250ms record")
	}

	// 2. coalesceAssetBatchEntries collapses duplicate doc IDs in one batch without self-409 conflicts.
	res1 := make(chan error, 1)
	res2 := make(chan error, 1)
	entries := []bulkEntry{
		{assetDocID: "doc-1", probedAt: tBase, doc: []byte(`{"banner":"older-0ms"}`), done: res1},
		{assetDocID: "doc-1", probedAt: tNewer, doc: []byte(`{"banner":"newer-250ms"}`), done: res2},
	}
	coalesced := coalesceAssetBatchEntries(entries)
	if len(coalesced) != 1 {
		t.Fatalf("expected 2 duplicate-ID batch entries to coalesce into 1, got %d", len(coalesced))
	}
	if !coalesced[0].probedAt.Equal(tNewer) || len(coalesced[0].superseded) != 1 {
		t.Fatalf("coalesced winner unexpected probedAt=%v superseded=%d (want %v, 1)", coalesced[0].probedAt, len(coalesced[0].superseded), tNewer)
	}
	coalesced[0].finish(nil)
	coalesced[0].settleSupersededOK()
	if err1 := <-res1; err1 != nil {
		t.Fatalf("expected chained loser done channel to receive nil, got %v", err1)
	}
	if err2 := <-res2; err2 != nil {
		t.Fatalf("expected winner done channel to receive nil, got %v", err2)
	}

	// 3. AssetHistoryForTenant honors OpenSearch-normalized strict_date_time fields regardless of source format.
	var gotFields bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/_search") {
			raw, _ := io.ReadAll(r.Body)
			if strings.Contains(string(raw), `"strict_date_time"`) {
				gotFields = true
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"hits":{"hits":[` +
				`{"_source":{"ip":"192.0.2.88","port":443,"transport":"tcp","protocol":"https","probed_at":1700005001},"fields":{"probed_at":["2023-11-14T23:36:41.250Z"]}},` +
				`{"_source":{"ip":"192.0.2.88","port":443,"transport":"tcp","protocol":"https","probed_at":1700005000000},"fields":{"probed_at":["2023-11-14T23:36:40.000Z"]}}` +
				`]}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	osStore, err := NewOpenSearchStore(context.Background(), OpenSearchConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = osStore.Close() }()
	hist, err := osStore.AssetHistoryForTenant(context.Background(), "192.0.2.88", 443, "", 10)
	if err != nil {
		t.Fatalf("AssetHistoryForTenant: %v", err)
	}
	if !gotFields {
		t.Fatal("expected AssetHistoryForTenant query to request OpenSearch-normalized strict_date_time fields")
	}
	if len(hist) != 2 || hist[0].ProbedAt.Year() != 2023 || hist[1].ProbedAt.Year() != 2023 || !hist[0].ProbedAt.Before(hist[1].ProbedAt) {
		t.Fatalf("expected chronological 2023 history timestamps from normalized fields, got %+v", hist)
	}
}

func TestReview13BatchFallbackConflictNormalizedDatesAndLargeLiteJSONL(t *testing.T) {
	// 1. Same-batch valid earlier sibling MUST survive when newer sibling is permanently rejected with HTTP 400.
	var storedDocs sync.Map
	var bulkCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_bulk" {
			bulkCalls.Add(1)
			raw, _ := io.ReadAll(r.Body)
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			var items []map[string]any
			hasErr := false
			for i := 0; i+1 < len(lines); i += 2 {
				var hdr map[string]struct {
					ID string `json:"_id"`
				}
				_ = json.Unmarshal([]byte(lines[i]), &hdr)
				var doc schema.AssetRecord
				_ = json.Unmarshal([]byte(lines[i+1]), &doc)
				for action, h := range hdr {
					if doc.Geo != nil && doc.Geo.Location != nil && doc.Geo.Location.Lat > 90 {
						hasErr = true
						items = append(items, map[string]any{action: map[string]any{
							"status": 400,
							"error":  map[string]any{"type": "mapper_parsing_exception", "reason": "illegal latitude"},
						}})
					} else {
						storedDocs.Store(h.ID, doc)
						items = append(items, map[string]any{action: map[string]any{"status": 201}})
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": hasErr, "items": items})
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	ctx := context.Background()
	osStore, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: srv.URL, BulkSize: 50, EnableHistory: false})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = osStore.Close() }()
	t1 := time.Unix(1700001000, 0).UTC()
	olderValid := &schema.AssetRecord{IP: "192.0.2.60", Port: 443, Transport: "tcp", Protocol: "https", StateHash: "older-valid", ProbedAt: t1}
	newerBad := &schema.AssetRecord{IP: "192.0.2.60", Port: 443, Transport: "tcp", Protocol: "https", StateHash: "newer-bad", ProbedAt: t1.Add(time.Minute), Geo: &schema.GeoInfo{Location: &schema.GeoPoint{Lat: 95, Lon: 0}}}
	if err := osStore.SaveAsset(ctx, olderValid); err != nil {
		t.Fatalf("queue olderValid: %v", err)
	}
	if err := osStore.SaveAssetConfirmed(ctx, newerBad); err == nil {
		t.Fatal("expected newerBad SaveAssetConfirmed to return 400 error")
	}
	if err := osStore.Flush(ctx); err != nil {
		t.Fatalf("subsequent Flush failed: %v", err)
	}
	if rec, ok, _ := osStore.GetLastRecord(ctx, olderValid.Key()); !ok || rec.StateHash != "older-valid" {
		t.Fatalf("expected older-valid retained in cache after sibling 400 rejection, got ok=%v rec=%+v", ok, rec)
	}
	if val, ok := storedDocs.Load(safeDocID(olderValid.Key())); !ok || val.(schema.AssetRecord).StateHash != "older-valid" {
		t.Fatalf("expected older-valid stored in OpenSearch, got ok=%v val=%+v", ok, val)
	}

	// 2. Conflict _mget with ambiguous numeric epoch_second timestamp MUST query normalized strict_date_time.
	var sawNormalizedSearch atomic.Bool
	srvDate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/_mget"):
			_, _ = w.Write([]byte(`{"docs":[{"_id":"doc-sec","_version":1,"_seq_no":1,"_primary_term":1,"found":true,"_source":{"protocol":"https","probed_at":1672531200}}]}`))
		case strings.HasSuffix(r.URL.Path, "/_refresh"):
			_, _ = w.Write([]byte(`{"_shards":{"total":1,"successful":1,"failed":0}}`))
		case strings.HasSuffix(r.URL.Path, "/_search"):
			sawNormalizedSearch.Store(true)
			_, _ = w.Write([]byte(`{"hits":{"hits":[{"_id":"doc-sec","fields":{"probed_at":["2023-01-01T00:00:00.000Z"]}}]}}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srvDate.Close()
	osDate, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: srvDate.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = osDate.Close() }()
	metas, err := osDate.mgetAssetProtocols(ctx, []string{"doc-sec"})
	if err != nil {
		t.Fatalf("mgetAssetProtocols: %v", err)
	}
	if !sawNormalizedSearch.Load() || metas["doc-sec"].ProbedAt.Year() != 2023 {
		t.Fatalf("expected normalized 2023 timestamp from engine, got sawSearch=%v meta=%+v", sawNormalizedSearch.Load(), metas["doc-sec"])
	}

	// 3. LiteStore restart MUST recover all valid records even when an intermediate JSONL record exceeds 4 MiB.
	dir := t.TempDir()
	ap := filepath.Join(dir, "large_assets.jsonl")
	ls1, err := NewLiteStore(ap, "")
	if err != nil {
		t.Fatal(err)
	}
	bigBody := strings.Repeat("A", 5*1024*1024)
	r0 := &schema.AssetRecord{IP: "192.0.2.1", Port: 80, Transport: "tcp", Protocol: "http", StateHash: "hash-0", ProbedAt: t1}
	r1 := &schema.AssetRecord{IP: "192.0.2.2", Port: 80, Transport: "tcp", Protocol: "http", StateHash: "hash-1", HTTP: &schema.HTTPInfo{BodyPreview: bigBody}, ProbedAt: t1}
	r2 := &schema.AssetRecord{IP: "192.0.2.3", Port: 80, Transport: "tcp", Protocol: "http", StateHash: "hash-2", ProbedAt: t1}
	for _, r := range []*schema.AssetRecord{r0, r1, r2} {
		if err := ls1.SaveAsset(ctx, r); err != nil {
			t.Fatalf("SaveAsset %s: %v", r.StateHash, err)
		}
	}
	if err := ls1.Close(); err != nil {
		t.Fatal(err)
	}
	ls2, err := NewLiteStore(ap, "")
	if err != nil {
		t.Fatalf("reopen LiteStore with >4MiB record: %v", err)
	}
	defer func() { _ = ls2.Close() }()
	for _, r := range []*schema.AssetRecord{r0, r1, r2} {
		got, ok, _ := ls2.GetLastStateHash(ctx, r.Key())
		if !ok || got != r.StateHash {
			t.Fatalf("reopened LiteStore missed record %s (ok=%v got=%q)", r.StateHash, ok, got)
		}
	}
}

func TestReview14OpenSearchFallbackMappingAndLiteStoreDurability(t *testing.T) {
	ctx := context.Background()

	// 1. OpenSearch bulk fallback MUST retain an older valid observation even behind >=10 newer
	// permanently rejected siblings, and ensureIndices MUST configure cs_lowercase + ignore_above 32766.
	var createdMapping string
	var acceptedValid atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead && (r.URL.Path == "/r14_assets" || r.URL.Path == "/r14_events") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodPut && r.URL.Path == "/r14_assets" {
			raw, _ := io.ReadAll(r.Body)
			createdMapping = string(raw)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"acknowledged":true}`))
			return
		}
		if r.URL.Path == "/_bulk" {
			raw, _ := io.ReadAll(r.Body)
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			var items []map[string]any
			hasErr := false
			for i := 0; i+1 < len(lines); i += 2 {
				var doc schema.AssetRecord
				if err := json.Unmarshal([]byte(lines[i+1]), &doc); err != nil {
					t.Errorf("decode bulk doc: %v", err)
					break
				}
				if doc.Geo != nil && doc.Geo.Location != nil && doc.Geo.Location.Lat > 90 {
					hasErr = true
					items = append(items, map[string]any{"index": map[string]any{"status": 400, "error": map[string]any{"type": "mapper_parsing_exception", "reason": "illegal latitude"}}})
				} else {
					acceptedValid.Add(1)
					items = append(items, map[string]any{"index": map[string]any{"status": 201}})
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": hasErr, "items": items})
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	osStore, err := NewOpenSearchStore(ctx, OpenSearchConfig{BaseURL: srv.URL, AssetIndex: "r14_assets", EventIndex: "r14_events", BulkSize: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = osStore.Close() }()
	if !strings.Contains(createdMapping, `"cs_lowercase"`) || !strings.Contains(createdMapping, `"ignore_above": 32766`) {
		t.Fatalf("expected cs_lowercase normalizer and ignore_above 32766 in asset mapping, got: %s", createdMapping)
	}

	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	valid := schema.AssetRecord{IP: "192.0.2.88", Port: 443, Transport: "tcp", Protocol: "https", StateHash: "valid-hash", ProbedAt: t0}
	if err := osStore.SaveAsset(ctx, &valid); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 10; i++ {
		bad := valid
		bad.ProbedAt = t0.Add(time.Duration(i) * time.Second)
		bad.StateHash = fmt.Sprintf("bad-%d", i)
		bad.Geo = &schema.GeoInfo{Location: &schema.GeoPoint{Lat: 100}}
		if err := osStore.SaveAsset(ctx, &bad); err != nil {
			t.Fatal(err)
		}
	}
	if err := osStore.Flush(ctx); err == nil {
		t.Fatal("expected permanent mapping rejection error from initial Flush")
	}
	if err := osStore.Flush(ctx); err != nil {
		t.Fatalf("expected clean second Flush, got %v", err)
	}
	gotHash, found, err := osStore.GetLastStateHash(ctx, valid.Key())
	if err != nil || !found || gotHash != "valid-hash" || acceptedValid.Load() != 1 {
		t.Fatalf("valid sibling dropped behind 10 invalid siblings: accepted=%d found=%v hash=%q err=%v", acceptedValid.Load(), found, gotHash, err)
	}

	// 2. LiteStore MUST isolate an unterminated torn tail line on reopen so subsequent writes survive restart.
	dir := t.TempDir()
	ap := filepath.Join(dir, "torn_assets.jsonl")
	ls1, err := NewLiteStore(ap, "")
	if err != nil {
		t.Fatal(err)
	}
	first := schema.AssetRecord{IP: "192.0.2.1", Port: 443, Transport: "tcp", Protocol: "https", StateHash: "first", ProbedAt: t0}
	if err := ls1.SaveAsset(ctx, &first); err != nil {
		t.Fatal(err)
	}
	if err := ls1.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(ap, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"ip":"192.`)
	_ = f.Close()

	ls2, err := NewLiteStore(ap, "")
	if err != nil {
		t.Fatal(err)
	}
	second := first
	second.IP = "192.0.2.2"
	second.StateHash = "second"
	if err := ls2.SaveAsset(ctx, &second); err != nil {
		t.Fatal(err)
	}
	if err := ls2.Close(); err != nil {
		t.Fatal(err)
	}
	ls3, err := NewLiteStore(ap, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ls3.Close() }()
	h1, ok1, _ := ls3.GetLastStateHash(ctx, first.Key())
	h2, ok2, _ := ls3.GetLastStateHash(ctx, second.Key())
	if !ok1 || h1 != "first" || !ok2 || h2 != "second" {
		t.Fatalf("torn tail corrupted post-restart write: first=(%v,%q) second=(%v,%q)", ok1, h1, ok2, h2)
	}

	// 3. LiteStore MUST reject single records exceeding the 64 MiB JSONL reader cap before writing.
	oversized := first
	oversized.Banner = strings.Repeat("x", maxJSONLLineBytes)
	if err := ls3.SaveAsset(ctx, &oversized); err == nil || !IsPermanent(err) {
		t.Fatalf("expected PermanentError for >64 MiB LiteStore asset, got %v", err)
	}

	// 4. LiteStore MUST deduplicate evicted event IDs via Bloom filter + exact disk verification.
	ep := filepath.Join(dir, "evicted_events.jsonl")
	els, err := NewLiteStore("", ep)
	if err != nil {
		t.Fatal(err)
	}
	ev0 := &schema.AssetEvent{Tenant: "t", IP: "192.0.2.9", Port: 443, Protocol: "https", EventType: "asset_changed", AssetKey: "t|192.0.2.9:443/tcp/", ObservedAt: t0, Detail: "first"}
	if err := els.SaveEvent(ctx, ev0); err != nil {
		t.Fatal(err)
	}
	// Simulate eviction of ev0's ID from the in-memory ring into the evicted Bloom filter.
	id0 := ev0.EnsureEventID()
	els.mu.Lock()
	els.markEvictedEventIDLocked(id0)
	delete(els.seenEventIDs, id0)
	els.mu.Unlock()
	if err := els.SaveEvent(ctx, ev0); err != nil {
		t.Fatal(err)
	}
	if err := els.Close(); err != nil {
		t.Fatal(err)
	}
	rawEv, err := os.ReadFile(ep)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSpace(string(rawEv)), "\n"); len(lines) != 1 {
		t.Fatalf("evicted event ID was duplicated on redelivery: lines=%d", len(lines))
	}
}
