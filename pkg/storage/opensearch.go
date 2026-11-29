package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/query"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// OpenSearchConfig configures the OpenSearch / Elasticsearch 8 REST backend.
type OpenSearchConfig struct {
	BaseURL            string
	Username           string
	Password           string
	AssetIndex         string
	EventIndex         string
	EnableHistory      bool   // Dual-write monthly immutable snapshots to <HistoryIndexPrefix>YYYY.MM
	HistoryIndexPrefix string // Default: "cyberspace_assets_history-"
	Shards             int    // Number of primary shards per index (default 1; set 6-32 for Internet-scale clusters)
	Replicas           int    // Number of replica shards per index (default 0; set 1 for HA)
	RefreshInterval    string // Index refresh interval (default "10s")
	BulkSize           int
	SkipTLSVerify      bool
}

// OpenSearchStore implements Store and native search/aggregations over OpenSearch / ES 8 REST API (zero CGo).
type OpenSearchStore struct {
	cfg         OpenSearchConfig
	client      *http.Client
	mu          sync.Mutex
	bulkBuf     bytes.Buffer
	bulkCount   int
	stateHashes map[string]string
	lastRecords map[string]*schema.AssetRecord
	assetCount  int
	eventCount  int

	stopOnce sync.Once
	stopCh   chan struct{}
	bgDone   chan struct{}
}

// NewOpenSearchStore initializes the client and ensures indices exist.
func NewOpenSearchStore(ctx context.Context, cfg OpenSearchConfig) (*OpenSearchStore, error) {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "http://127.0.0.1:9200"
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.AssetIndex == "" {
		cfg.AssetIndex = "cyberspace_assets"
	}
	if cfg.EventIndex == "" {
		cfg.EventIndex = "cyberspace_events"
	}
	if cfg.HistoryIndexPrefix == "" {
		cfg.HistoryIndexPrefix = "cyberspace_assets_history-"
	}
	if cfg.BulkSize <= 0 {
		cfg.BulkSize = 200
	}
	if cfg.Shards <= 0 {
		cfg.Shards = 1
	}
	if cfg.Replicas < 0 {
		cfg.Replicas = 0
	}
	if strings.TrimSpace(cfg.RefreshInterval) == "" {
		cfg.RefreshInterval = "10s"
	}

	tr := &http.Transport{
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     60 * time.Second,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: cfg.SkipTLSVerify}, //nolint:gosec
	}
	s := &OpenSearchStore{
		cfg:         cfg,
		client:      &http.Client{Transport: tr, Timeout: 15 * time.Second},
		stateHashes: make(map[string]string),
		lastRecords: make(map[string]*schema.AssetRecord),
		stopCh:      make(chan struct{}),
		bgDone:      make(chan struct{}),
	}
	if err := s.ensureIndices(ctx); err != nil {
		return nil, err
	}
	go func() {
		defer close(s.bgDone)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.stopCh:
				return
			case <-ticker.C:
				_ = s.flush(context.Background())
			}
		}
	}()
	return s, nil
}

func (s *OpenSearchStore) doReq(ctx context.Context, method, path string, body []byte, contentType string) ([]byte, int, error) {
	var r io.Reader
	if len(body) > 0 {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.cfg.BaseURL+path, r)
	if err != nil {
		return nil, 0, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if s.cfg.Username != "" {
		req.SetBasicAuth(s.cfg.Username, s.cfg.Password)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	// Bound error/response read to 32 MiB to prevent OOM on misbehaving upstream.
	respBody, rerr := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if rerr != nil {
		return nil, resp.StatusCode, rerr
	}
	return respBody, resp.StatusCode, nil
}

func (s *OpenSearchStore) ensureIndices(ctx context.Context) error {
	// Explicit mappings prevent dynamic 1000-field mapping explosion on http.headers,
	// enable CIDR range queries on ip (type: "ip"), and keep keyword fields unanalyzed for term/aggs.
	assetMapping := fmt.Sprintf(`{
		"settings": {
			"number_of_shards": %d,
			"number_of_replicas": %d,
			"refresh_interval": %q
		},`, s.cfg.Shards, s.cfg.Replicas, s.cfg.RefreshInterval) + `
		"mappings": {
			"properties": {
				"ip": {"type": "ip"},
				"port": {"type": "integer"},
				"transport": {"type": "keyword"},
				"protocol": {"type": "keyword"},
				"sni": {"type": "keyword"},
				"banner": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 512}}},
				"tags": {"type": "keyword"},
				"cpes": {"type": "keyword"},
				"state_hash": {"type": "keyword"},
				"is_honeypot": {"type": "boolean"},
				"is_junk_page": {"type": "boolean"},
				"vantage_id": {"type": "keyword"},
				"entity_id": {"type": "keyword"},
				"probed_at": {"type": "date"},
				"tcp": {
					"properties": {
						"ttl": {"type": "integer"},
						"window": {"type": "integer"},
						"mss": {"type": "integer"},
						"ja4ts": {"type": "keyword"},
						"os_guess": {"type": "keyword"},
						"is_tarpit": {"type": "boolean"}
					}
				},
				"geo": {
					"properties": {
						"country": {"type": "keyword"},
						"region": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
						"city": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
						"asn": {"type": "keyword"},
						"org": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
						"cloud_provider": {"type": "keyword"},
						"is_cdn": {"type": "boolean"},
						"is_private": {"type": "boolean"}
					}
				},
				"risk": {
					"properties": {
						"score": {"type": "integer"},
						"level": {"type": "keyword"},
						"findings": {"type": "keyword"}
					}
				},
				"vulns": {
					"properties": {
						"cve": {"type": "keyword"},
						"severity": {"type": "keyword"},
						"cvss": {"type": "float"},
						"cpe": {"type": "keyword"},
						"kev": {"type": "boolean"},
						"ransomware_use": {"type": "boolean"},
						"cwe": {"type": "keyword"}
					}
				},
				"http": {
					"properties": {
						"status_code": {"type": "integer"},
						"title": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 512}}},
						"server": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 256}}},
						"body_preview": {"type": "text"},
						"headers": {"type": "object", "enabled": false},
						"favicon_hash": {"type": "keyword"},
						"favicon_phash": {"type": "keyword"},
						"favicon_phash_bands": {"type": "keyword"},
						"body_mmh3": {"type": "keyword"},
						"header_hash": {"type": "keyword"},
						"dom_hash": {"type": "keyword"},
						"dom_simhash": {"type": "keyword"},
						"dom_simhash_bands": {"type": "keyword"},
						"icp": {"type": "keyword"},
						"waf": {"type": "keyword"},
						"cdn": {"type": "keyword"}
					}
				},
				"ssh": {
					"properties": {
						"protocol_version": {"type": "keyword"},
						"hassh": {"type": "keyword"},
						"host_key_type": {"type": "keyword"},
						"host_key_sha256": {"type": "keyword"},
						"kex_algorithms": {"type": "keyword"},
						"host_key_algorithms": {"type": "keyword"}
					}
				},
				"smb": {
					"properties": {
						"dialect": {"type": "keyword"},
						"signing_required": {"type": "boolean"},
						"netbios_domain": {"type": "keyword"},
						"netbios_computer": {"type": "keyword"},
						"dns_domain": {"type": "keyword"},
						"dns_computer": {"type": "keyword"},
						"os_version": {"type": "keyword"}
					}
				},
				"ics": {
					"properties": {
						"vendor": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
						"product_name": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
						"model": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
						"module": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
						"firmware_version": {"type": "keyword"},
						"serial_number": {"type": "keyword"}
					}
				},
				"metadata": {"type": "object", "enabled": false},
				"tls": {
					"properties": {
						"version": {"type": "keyword"},
						"ja4s": {"type": "keyword"},
						"jarm": {"type": "keyword"},
						"cert_sha256": {"type": "keyword"},
						"spki_sha256": {"type": "keyword"},
						"serial_number": {"type": "keyword"},
						"subject": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 512}}},
						"issuer": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 512}}},
						"sans": {"type": "keyword"},
						"trusted_ca": {"type": "boolean"},
						"expired": {"type": "boolean"},
						"expiring_days": {"type": "integer"},
						"lint_warnings": {"type": "keyword"},
						"lint_errors": {"type": "keyword"}
					}
				},
				"fingerprints": {
					"properties": {
						"rule_id": {"type": "keyword"},
						"product": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
						"version": {"type": "keyword"},
						"cpe": {"type": "keyword"}
					}
				}
			}
		}
	}`
	if _, status, err := s.doReq(ctx, http.MethodHead, "/"+s.cfg.AssetIndex, nil, ""); err != nil {
		return fmt.Errorf("opensearch ping failed: %w", err)
	} else if status == http.StatusNotFound {
		body, st, err := s.doReq(ctx, http.MethodPut, "/"+s.cfg.AssetIndex, []byte(assetMapping), "application/json")
		if err != nil || st >= 300 {
			return fmt.Errorf("create asset index (%d): %s %v", st, string(body), err)
		}
	} else if status >= 400 {
		return fmt.Errorf("opensearch asset index HEAD failed with status %d", status)
	}

	if _, status, err := s.doReq(ctx, http.MethodHead, "/"+s.cfg.EventIndex, nil, ""); err != nil {
		return fmt.Errorf("opensearch event index ping failed: %w", err)
	} else if status == http.StatusNotFound {
		evMapping := `{
			"settings":{"number_of_shards":1,"number_of_replicas":0},
			"mappings":{"properties":{
				"event_type":{"type":"keyword"},
				"severity":{"type":"keyword"},
				"asset_key":{"type":"keyword"},
				"ip":{"type":"ip"},
				"port":{"type":"integer"},
				"protocol":{"type":"keyword"},
				"detail":{"type":"text"},
				"observed_at":{"type":"date"}
			}}
		}`
		body, st, err := s.doReq(ctx, http.MethodPut, "/"+s.cfg.EventIndex, []byte(evMapping), "application/json")
		if err != nil || st >= 300 {
			return fmt.Errorf("create event index (%d): %s %v", st, string(body), err)
		}
	} else if status >= 400 {
		return fmt.Errorf("opensearch event index HEAD failed with status %d", status)
	}
	if s.cfg.EnableHistory {
		// Install composable index template for monthly history indices so http.headers/metadata
		// never trigger dynamic 1000-field mapping explosion and ip maps cleanly as type "ip".
		tpl := fmt.Sprintf(`{"index_patterns":[%q],"template":%s}`, s.cfg.HistoryIndexPrefix+"*", assetMapping)
		_, _, _ = s.doReq(ctx, http.MethodPut, "/_index_template/cyberspace_assets_history_tpl", []byte(tpl), "application/json")
	}
	return nil
}

func safeDocID(key string) string {
	if len(key) <= 400 {
		return key
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func (s *OpenSearchStore) SaveAsset(ctx context.Context, record *schema.AssetRecord) error {
	metaBytes, err := json.Marshal(map[string]any{
		"index": map[string]any{
			"_index": s.cfg.AssetIndex,
			"_id":    safeDocID(record.Key()),
		},
	})
	if err != nil {
		return err
	}
	doc, err := json.Marshal(record)
	if err != nil {
		return err
	}
	var histMetaBytes []byte
	if s.cfg.EnableHistory {
		ts := record.ProbedAt
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		histIndex := s.cfg.HistoryIndexPrefix + ts.Format("2006.01")
		histMetaBytes, _ = json.Marshal(map[string]any{
			"index": map[string]any{
				"_index": histIndex,
			},
		})
	}

	s.mu.Lock()
	if record.StateHash != "" {
		if len(s.stateHashes) >= maxStateHashesInMem {
			drop := maxStateHashesInMem / 5
			for k := range s.stateHashes {
				delete(s.stateHashes, k)
				drop--
				if drop <= 0 {
					break
				}
			}
		}
		s.stateHashes[record.Key()] = record.StateHash
	}
	if len(s.lastRecords) >= maxLastRecordsInMem {
		drop := maxLastRecordsInMem / 5
		for k := range s.lastRecords {
			delete(s.lastRecords, k)
			drop--
			if drop <= 0 {
				break
			}
		}
	}
	s.lastRecords[record.Key()] = compactSnapshot(record)

	s.bulkBuf.Write(metaBytes)
	s.bulkBuf.WriteByte('\n')
	s.bulkBuf.Write(doc)
	s.bulkBuf.WriteByte('\n')
	s.bulkCount++
	if len(histMetaBytes) > 0 {
		s.bulkBuf.Write(histMetaBytes)
		s.bulkBuf.WriteByte('\n')
		s.bulkBuf.Write(doc)
		s.bulkBuf.WriteByte('\n')
		s.bulkCount++
	}
	s.assetCount++
	shouldFlush := s.bulkCount >= s.cfg.BulkSize
	s.mu.Unlock()

	if shouldFlush {
		return s.flush(ctx)
	}
	return nil
}

func (s *OpenSearchStore) SaveEvent(ctx context.Context, event *schema.AssetEvent) error {
	metaBytes, err := json.Marshal(map[string]any{
		"index": map[string]any{
			"_index": s.cfg.EventIndex,
		},
	})
	if err != nil {
		return err
	}
	doc, err := json.Marshal(event)
	if err != nil {
		return err
	}

	s.mu.Lock()
	s.bulkBuf.Write(metaBytes)
	s.bulkBuf.WriteByte('\n')
	s.bulkBuf.Write(doc)
	s.bulkBuf.WriteByte('\n')
	s.bulkCount++
	s.eventCount++
	shouldFlush := s.bulkCount >= s.cfg.BulkSize
	s.mu.Unlock()

	if shouldFlush {
		return s.flush(ctx)
	}
	return nil
}

func (s *OpenSearchStore) GetLastStateHash(_ context.Context, assetKey string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.stateHashes[assetKey]
	return h, ok, nil
}

func (s *OpenSearchStore) GetLastRecord(_ context.Context, assetKey string) (*schema.AssetRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.lastRecords[assetKey]
	if !ok || r == nil {
		return nil, false, nil
	}
	cp := *r
	return &cp, true, nil
}

func (s *OpenSearchStore) Stats() (assets, events int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.assetCount, s.eventCount
}

// flush swaps out the buffered bulk payload under lock, then sends HTTP outside the lock with retry
// and checks OpenSearch's item-level "errors": true response field.
func (s *OpenSearchStore) flush(ctx context.Context) error {
	s.mu.Lock()
	if s.bulkCount == 0 {
		s.mu.Unlock()
		return nil
	}
	payload := append([]byte(nil), s.bulkBuf.Bytes()...)
	s.bulkBuf.Reset()
	s.bulkCount = 0
	s.mu.Unlock()

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*200) * time.Millisecond)
		}
		body, status, err := s.doReq(ctx, http.MethodPost, "/_bulk", payload, "application/x-ndjson")
		if err != nil {
			lastErr = err
			continue
		}
		if status == http.StatusTooManyRequests || status >= 500 {
			lastErr = fmt.Errorf("opensearch bulk transient (%d): %s", status, string(body))
			continue
		}
		if status >= 300 {
			return fmt.Errorf("opensearch bulk error (%d): %s", status, string(body))
		}
		// Inspect item-level errors (OpenSearch returns HTTP 200 even when items fail).
		var bulkResp struct {
			Errors bool `json:"errors"`
		}
		if len(body) > 0 && json.Unmarshal(body, &bulkResp) == nil && bulkResp.Errors {
			return fmt.Errorf("opensearch bulk partial item errors: %s", truncateStr(string(body), 512))
		}
		return nil
	}
	return lastErr
}

func (s *OpenSearchStore) Close() error {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
	<-s.bgDone
	err := s.flush(context.Background())
	// Trigger a single index refresh on shutdown so newly indexed records are immediately searchable.
	_, _, _ = s.doReq(context.Background(), http.MethodPost, "/"+s.cfg.AssetIndex+"/_refresh", nil, "")
	return err
}

// Search executes a parsed CFS boolean AST against OpenSearch/ES 8.
func (s *OpenSearchStore) Search(ctx context.Context, expr query.Expr, page, size int) (int, []schema.AssetRecord, error) {
	if page < 1 {
		page = 1
	}
	if size <= 0 {
		size = 50
	}
	if size > 5000 {
		size = 5000
	}
	if expr == nil {
		expr, _ = query.Parse("")
	}
	reqBody := map[string]any{
		"from":             (page - 1) * size,
		"size":             size,
		"track_total_hits": true,
		"query":            expr.ToESQuery(),
		"sort":             []map[string]any{{"probed_at": "desc"}, {"port": "asc"}},
	}
	b, _ := json.Marshal(reqBody)
	respBytes, status, err := s.doReq(ctx, http.MethodPost, "/"+s.cfg.AssetIndex+"/_search", b, "application/json")
	if err != nil || status >= 300 {
		return 0, nil, fmt.Errorf("opensearch search (%d): %s %v", status, string(respBytes), err)
	}

	var raw struct {
		Hits struct {
			Total any `json:"total"`
			Hits  []struct {
				Source schema.AssetRecord `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(respBytes, &raw); err != nil {
		return 0, nil, err
	}
	total := parseESTotal(raw.Hits.Total)
	out := make([]schema.AssetRecord, 0, len(raw.Hits.Hits))
	for _, h := range raw.Hits.Hits {
		out = append(out, h.Source)
	}
	return total, out, nil
}

// SearchAfter executes deep cursor-based pagination (bypassing ES's 10,000-doc from+size ceiling)
// using a base64-encoded JSON sort cursor for Internet-scale exports via /api/v1/search/next.
func (s *OpenSearchStore) SearchAfter(ctx context.Context, expr query.Expr, size int, cursor string) (int, []schema.AssetRecord, string, error) {
	if size <= 0 {
		size = 100
	}
	if size > 5000 {
		size = 5000
	}
	if expr == nil {
		expr, _ = query.Parse("")
	}
	// Sort strictly on mapped doc_values fields (never _id, which disables fielddata in OpenSearch/ES 7 & 8).
	reqBody := map[string]any{
		"size":             size,
		"track_total_hits": true,
		"query":            expr.ToESQuery(),
		"sort": []map[string]any{
			{"probed_at": "desc"},
			{"ip": "asc"},
			{"port": "asc"},
			{"transport": "asc"},
			{"sni": "asc"},
		},
	}
	if strings.TrimSpace(cursor) != "" {
		dec, err := base64.URLEncoding.DecodeString(strings.TrimSpace(cursor))
		if err != nil {
			return 0, nil, "", fmt.Errorf("invalid search_after cursor: %w", err)
		}
		var sortVals []any
		jd := json.NewDecoder(bytes.NewReader(dec))
		jd.UseNumber()
		if err := jd.Decode(&sortVals); err != nil || len(sortVals) == 0 {
			return 0, nil, "", fmt.Errorf("malformed search_after cursor")
		}
		reqBody["search_after"] = sortVals
	}
	b, _ := json.Marshal(reqBody)
	respBytes, status, err := s.doReq(ctx, http.MethodPost, "/"+s.cfg.AssetIndex+"/_search", b, "application/json")
	if err != nil || status >= 300 {
		return 0, nil, "", fmt.Errorf("opensearch search_after (%d): %s %v", status, string(respBytes), err)
	}
	var raw struct {
		Hits struct {
			Total any `json:"total"`
			Hits  []struct {
				Source schema.AssetRecord `json:"_source"`
				Sort   []any              `json:"sort"`
			} `json:"hits"`
		} `json:"hits"`
	}
	dec := json.NewDecoder(bytes.NewReader(respBytes))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return 0, nil, "", err
	}
	total := parseESTotal(raw.Hits.Total)
	out := make([]schema.AssetRecord, 0, len(raw.Hits.Hits))
	var nextCursor string
	for i, h := range raw.Hits.Hits {
		out = append(out, h.Source)
		if i == len(raw.Hits.Hits)-1 && len(h.Sort) > 0 {
			if sb, err := json.Marshal(h.Sort); err == nil {
				nextCursor = base64.URLEncoding.EncodeToString(sb)
			}
		}
	}
	if len(out) < size {
		nextCursor = ""
	}
	return total, out, nextCursor, nil
}

// ScrollExport iterates over up to maxDocs matching assets using SearchAfter deep pagination
// (bypassing the 10,000-doc ES from+size ceiling) and invokes fn for each record.
func (s *OpenSearchStore) ScrollExport(ctx context.Context, expr query.Expr, maxDocs int, fn func(schema.AssetRecord) error) error {
	if maxDocs <= 0 {
		maxDocs = 100000
	}
	cursor := ""
	emitted := 0
	for emitted < maxDocs {
		batch := 2000
		if maxDocs-emitted < batch {
			batch = maxDocs - emitted
		}
		_, docs, next, err := s.SearchAfter(ctx, expr, batch, cursor)
		if err != nil {
			return err
		}
		for _, d := range docs {
			if err := fn(d); err != nil {
				return err
			}
			emitted++
			if emitted >= maxDocs {
				return nil
			}
		}
		if next == "" || len(docs) == 0 {
			break
		}
		cursor = next
	}
	return nil
}

// AssetHistory returns chronological historical snapshots for an IP (and optional port) from monthly history indices.
func (s *OpenSearchStore) AssetHistory(ctx context.Context, ip string, port uint16, limit int) ([]schema.AssetRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	must := []map[string]any{
		{"term": map[string]any{"ip": ip}},
	}
	if port > 0 {
		must = append(must, map[string]any{"term": map[string]any{"port": int(port)}})
	}
	reqBody := map[string]any{
		"size":  limit,
		"query": map[string]any{"bool": map[string]any{"must": must}},
		"sort":  []map[string]any{{"probed_at": "asc"}},
	}
	b, _ := json.Marshal(reqBody)
	respBytes, status, err := s.doReq(ctx, http.MethodPost, "/"+s.cfg.HistoryIndexPrefix+"*/_search?ignore_unavailable=true", b, "application/json")
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	if status >= 300 {
		return nil, fmt.Errorf("opensearch history (%d): %s", status, string(respBytes))
	}
	var raw struct {
		Hits struct {
			Hits []struct {
				Source schema.AssetRecord `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(respBytes, &raw); err != nil {
		return nil, err
	}
	out := make([]schema.AssetRecord, 0, len(raw.Hits.Hits))
	for _, h := range raw.Hits.Hits {
		out = append(out, h.Source)
	}
	return out, nil
}

// RecentEvents queries the cyberspace_events index in OpenSearch (optionally filtered by IP).
func (s *OpenSearchStore) RecentEvents(ctx context.Context, ipFilter string, limit int) ([]schema.AssetEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := map[string]any{"match_all": map[string]any{}}
	if strings.TrimSpace(ipFilter) != "" {
		q = map[string]any{"term": map[string]any{"ip": strings.TrimSpace(ipFilter)}}
	}
	reqBody := map[string]any{
		"size":  limit,
		"query": q,
		"sort":  []map[string]any{{"observed_at": "desc"}},
	}
	b, _ := json.Marshal(reqBody)
	respBytes, status, err := s.doReq(ctx, http.MethodPost, "/"+s.cfg.EventIndex+"/_search", b, "application/json")
	if err != nil || status >= 300 {
		return nil, fmt.Errorf("opensearch events (%d): %s %v", status, string(respBytes), err)
	}
	var raw struct {
		Hits struct {
			Hits []struct {
				Source schema.AssetEvent `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(respBytes, &raw); err != nil {
		return nil, err
	}
	out := make([]schema.AssetEvent, 0, len(raw.Hits.Hits))
	for _, h := range raw.Hits.Hits {
		out = append(out, h.Source)
	}
	return out, nil
}

// AggregateStats computes native OpenSearch/ES terms aggregations over all indexed assets.
func (s *OpenSearchStore) AggregateStats(ctx context.Context) (map[string]any, error) {
	return s.AggregateStatsFiltered(ctx, nil)
}

// AggregateStatsFiltered computes native OpenSearch/ES terms aggregations scoped to expr (or all docs if nil).
func (s *OpenSearchStore) AggregateStatsFiltered(ctx context.Context, expr query.Expr) (map[string]any, error) {
	reqBody := map[string]any{
		"size":             0,
		"track_total_hits": true,
		"aggs": map[string]any{
			"protocols":       map[string]any{"terms": map[string]any{"field": "protocol", "size": 200}},
			"transports":      map[string]any{"terms": map[string]any{"field": "transport", "size": 10}},
			"products":        map[string]any{"terms": map[string]any{"field": "fingerprints.product.keyword", "size": 200}},
			"tls_lint":        map[string]any{"terms": map[string]any{"field": "tls.lint_warnings", "size": 50}},
			"tls_lint_errors": map[string]any{"terms": map[string]any{"field": "tls.lint_errors", "size": 50}},
			"risk_levels":     map[string]any{"terms": map[string]any{"field": "risk.level", "size": 10}},
			"cves":            map[string]any{"terms": map[string]any{"field": "vulns.cve", "size": 200}},
			"cloud_providers": map[string]any{"terms": map[string]any{"field": "geo.cloud_provider", "size": 50}},
			"countries":       map[string]any{"terms": map[string]any{"field": "geo.country", "size": 50}},
			"tcp_os":          map[string]any{"terms": map[string]any{"field": "tcp.os_guess", "size": 50}},
		},
	}
	if expr != nil {
		reqBody["query"] = expr.ToESQuery()
	}
	b, _ := json.Marshal(reqBody)
	respBytes, status, err := s.doReq(ctx, http.MethodPost, "/"+s.cfg.AssetIndex+"/_search", b, "application/json")
	if err != nil || status >= 300 {
		return nil, fmt.Errorf("opensearch aggs (%d): %s %v", status, string(respBytes), err)
	}
	var raw struct {
		Hits struct {
			Total any `json:"total"`
		} `json:"hits"`
		Aggregations map[string]struct {
			Buckets []struct {
				Key      string `json:"key"`
				DocCount int    `json:"doc_count"`
			} `json:"buckets"`
		} `json:"aggregations"`
	}
	if err := json.Unmarshal(respBytes, &raw); err != nil {
		return nil, err
	}
	toMap := func(name string) map[string]int {
		m := make(map[string]int)
		for _, bk := range raw.Aggregations[name].Buckets {
			m[bk.Key] = bk.DocCount
		}
		return m
	}
	tlsLint := toMap("tls_lint")
	for k, v := range toMap("tls_lint_errors") {
		tlsLint[k] += v
	}
	return map[string]any{
		"backend":         "opensearch",
		"total_assets":    parseESTotal(raw.Hits.Total),
		"protocols":       toMap("protocols"),
		"transports":      toMap("transports"),
		"products":        toMap("products"),
		"tls_lint":        tlsLint,
		"risk_levels":     toMap("risk_levels"),
		"cves":            toMap("cves"),
		"cloud_providers": toMap("cloud_providers"),
		"countries":       toMap("countries"),
		"tcp_os":          toMap("tcp_os"),
	}, nil
}

func parseESTotal(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return int(n)
		}
	case map[string]any:
		switch val := t["value"].(type) {
		case float64:
			return int(val)
		case json.Number:
			if n, err := val.Int64(); err == nil {
				return int(n)
			}
		}
	}
	return 0
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
