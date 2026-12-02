package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/query"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// maxExternalVersion is Lucene/OpenSearch's maximum external_gte version (Long.MAX_VALUE - 1).
const maxExternalVersion int64 = math.MaxInt64 - 1

// ErrInvalidCursor indicates a malformed or incompatible pagination cursor supplied by a client (ST-04 / AP-05).
var ErrInvalidCursor = errors.New("invalid or incompatible search_after cursor")

func clampNanoVersion(ts time.Time) int64 {
	if ts.IsZero() {
		return 1
	}
	ns := ts.UnixNano()
	if ns < 1 {
		return 1
	}
	if ns > maxExternalVersion {
		return maxExternalVersion
	}
	return ns
}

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

type pendingAsset struct {
	snap *schema.AssetRecord
	done chan struct{}
	once sync.Once
	err  error
}

func (p *pendingAsset) settle(err error) {
	p.once.Do(func() {
		p.err = err
		close(p.done)
	})
}

type bulkEntry struct {
	meta           []byte
	doc            []byte
	assetDocID     string    // safeDocID(key) for AssetIndex entries (enables _mget protocol/timestamp OCC guard)
	isUnverified   bool      // true for empty / "unknown" protocol AssetIndex writes
	version        int64     // external_gte ProbedAt.UnixNano() version for AssetIndex entries
	probedAt       time.Time // UTC observation timestamp for conflict & OCC timestamp comparison
	ignoreConflict bool      // true for versioned/OCC AssetIndex writes where 409 triggers conflict reconciliation
	onCommit       func()
	onDrop         func(error)
	done           chan error  // non-nil for synchronous per-item confirmed writes (ConfirmedStore)
	superseded     []bulkEntry // lower-precedence same-key siblings retained for fallback if winner is permanently rejected (ST-01)
}

func (e bulkEntry) size() int {
	return len(e.meta) + len(e.doc) + 2
}

func (e bulkEntry) finish(err error) {
	if e.done != nil {
		select {
		case e.done <- err:
		default:
		}
	}
}

func (e bulkEntry) settleSupersededOK() {
	for _, s := range e.superseded {
		if s.onDrop != nil {
			s.onDrop(nil)
		}
		s.finish(nil)
	}
}

func flattenBulkEntries(list []bulkEntry) []bulkEntry {
	out := make([]bulkEntry, 0, len(list))
	for _, e := range list {
		sup := e.superseded
		e.superseded = nil
		out = append(out, e)
		if len(sup) > 0 {
			out = append(out, flattenBulkEntries(sup)...)
		}
	}
	return out
}

// OpenSearchStore implements Store and native search/aggregations over OpenSearch / ES 8 REST API (zero CGo).
type OpenSearchStore struct {
	cfg            OpenSearchConfig
	client         *http.Client
	mu             sync.Mutex
	flushMu        sync.Mutex // Serializes HTTP /_bulk flushes so concurrent Flush() callers never ACK ahead of an in-flight request.
	bulkEntries    []bulkEntry
	bulkBytes      int
	lastBgErr      error
	stateHashes    map[string]string
	lastRecords    map[string]*schema.AssetRecord
	pendingRecords map[string]*pendingAsset
	assetCount int
	eventCount int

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
		cfg:            cfg,
		client:         &http.Client{Transport: tr, Timeout: 15 * time.Second},
		stateHashes:    make(map[string]string),
		lastRecords:    make(map[string]*schema.AssetRecord),
		pendingRecords: make(map[string]*pendingAsset),
		stopCh:         make(chan struct{}),
		bgDone:         make(chan struct{}),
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
				if unconfirmedErr, _ := s.flushInternal(context.Background()); unconfirmedErr != nil {
					s.mu.Lock()
					s.lastBgErr = unconfirmedErr
					s.mu.Unlock()
					fmt.Fprintf(os.Stderr, "[opensearch] periodic flush error: %v\n", unconfirmedErr)
				}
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
			"refresh_interval": %q,
			"analysis": {
				"normalizer": {
					"cs_lowercase": {
						"type": "custom",
						"filter": ["lowercase"]
					}
				}
			}
		},`, s.cfg.Shards, s.cfg.Replicas, s.cfg.RefreshInterval) + `
		"mappings": {
			"properties": {
				"tenant": {"type": "keyword"},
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
						"location": {"type": "geo_point"},
						"accuracy_radius": {"type": "integer"},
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
						"body_preview": {"type": "text", "fields": {"keyword": {"type": "keyword", "normalizer": "cs_lowercase", "ignore_above": 32766}}},
						"headers": {"type": "object", "enabled": false},
						"headers_text": {"type": "text", "fields": {"keyword": {"type": "keyword", "normalizer": "cs_lowercase", "ignore_above": 32766}}},
						"meta_generator": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 512}}},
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
				"tenant":{"type":"keyword"},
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
		body, st, err := s.doReq(ctx, http.MethodPut, "/_index_template/cyberspace_assets_history_tpl", []byte(tpl), "application/json")
		if err != nil {
			fmt.Fprintf(os.Stderr, "[opensearch] warning: install history index template failed: %v\n", err)
		} else if st >= 300 && st != http.StatusNotFound && st != http.StatusMethodNotAllowed {
			fmt.Fprintf(os.Stderr, "[opensearch] warning: install history index template returned %d: %s\n", st, truncateStr(string(body), 256))
		}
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
	return s.saveAsset(ctx, record, false)
}

// SaveAssetConfirmed enqueues the asset record, flushes, and waits specifically for this record's
// own OpenSearch item receipt (BU-03 / ST-01), preventing concurrent bulk workers from misattributing
// one item's rejection to another delivery's ACK.
func (s *OpenSearchStore) SaveAssetConfirmed(ctx context.Context, record *schema.AssetRecord) error {
	return s.saveAsset(ctx, record, true)
}

func (s *OpenSearchStore) saveAsset(ctx context.Context, record *schema.AssetRecord, confirmed bool) error {
	recCopy := *record
	if !recCopy.ProbedAt.IsZero() {
		recCopy.ProbedAt = recCopy.ProbedAt.UTC()
	}
	// ST-03 / BU-03 / BU-04: Keep a single canonical ProbedAt.UnixNano() external_gte version space
	// across all writers (verified and unknown) so rolling upgrades and rollbacks remain strictly
	// monotonic without unit drift. Unknown observations guard against downgrading existing verified
	// documents via a batched _mget pre-check in flushInternal (and create-only semantics on first insert).
	isUnverified := recCopy.Protocol == "" || recCopy.Protocol == "unknown"
	ver := clampNanoVersion(recCopy.ProbedAt)
	docID := safeDocID(recCopy.Key())
	metaBytes, err := json.Marshal(map[string]any{
		"index": map[string]any{
			"_index":       s.cfg.AssetIndex,
			"_id":          docID,
			"version":      ver,
			"version_type": "external_gte",
		},
	})
	if err != nil {
		return err
	}
	doc, err := marshalOpenSearchAsset(&recCopy)
	if err != nil {
		return err
	}
	var histMetaBytes []byte
	if s.cfg.EnableHistory {
		ts := recCopy.ProbedAt
		histSuffixTime := ts
		if histSuffixTime.IsZero() {
			histSuffixTime = time.Now().UTC()
		}
		histIndex := s.cfg.HistoryIndexPrefix + histSuffixTime.Format("2006.01")
		// Deterministic observation _id (BU-04): use stable record.ProbedAt (0 when zero, never wall-clock now)
		// so at-least-once bus redeliveries remain idempotent in monthly history indices.
		var tsKey int64
		if !ts.IsZero() {
			tsKey = ts.UnixNano()
		}
		histID := safeDocID(fmt.Sprintf("%s|%d|%s", recCopy.Key(), tsKey, recCopy.StateHash))
		histMetaBytes, _ = json.Marshal(map[string]any{
			"index": map[string]any{
				"_index": histIndex,
				"_id":    histID,
			},
		})
	}

	var waitChs []chan error
	var shouldFlush bool
	key := recCopy.Key()
	for {
		s.mu.Lock()
		committed := s.lastRecords[key]
		if shouldKeepPrev(committed, &recCopy) {
			// Strictly newer or verified observation is already durably committed in OpenSearch.
			if len(histMetaBytes) > 0 {
				var hDone chan error
				if confirmed {
					hDone = make(chan error, 1)
					waitChs = append(waitChs, hDone)
				}
				hEntry := bulkEntry{meta: histMetaBytes, doc: doc, done: hDone}
				s.bulkEntries = append(s.bulkEntries, hEntry)
				s.bulkBytes += hEntry.size()
			}
			s.assetCount++
			shouldFlush = len(s.bulkEntries) >= s.cfg.BulkSize
			s.mu.Unlock()
			break
		}
		if pend := s.pendingRecords[key]; pend != nil && shouldKeepPrev(pend.snap, &recCopy) {
			if confirmed {
				// BU-03 / CT-01: Never confirm an older observation solely because an uncommitted
				// newer observation is in flight. Wait for the pending observation to settle; if it
				// fails, retry persisting this observation independently so 0-stored ACKs cannot happen.
				needFlush := len(s.bulkEntries) > 0
				s.mu.Unlock()
				var flushErr error
				if needFlush {
					_, flushErr = s.flushInternal(ctx)
				}
				select {
				case <-pend.done:
				default:
					if flushErr != nil {
						return flushErr
					}
					select {
					case <-pend.done:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				if pend.err != nil {
					continue
				}
				if len(histMetaBytes) > 0 {
					hDone := make(chan error, 1)
					waitChs = append(waitChs, hDone)
					hEntry := bulkEntry{meta: histMetaBytes, doc: doc, done: hDone}
					s.mu.Lock()
					s.bulkEntries = append(s.bulkEntries, hEntry)
					s.bulkBytes += hEntry.size()
					s.assetCount++
					s.mu.Unlock()
				} else {
					s.mu.Lock()
					s.assetCount++
					s.mu.Unlock()
				}
				break
			}
			// Unconfirmed batch path: still enqueue as a coalesced fallback sibling (without
			// overwriting the higher-precedence pendingRecords[key]) so if the newer queued record
			// is permanently rejected by OpenSearch, this valid earlier observation still lands.
		}

		snap := compactSnapshot(&recCopy)
		stateHash := recCopy.StateHash
		pend := &pendingAsset{snap: snap, done: make(chan struct{})}
		if curPend := s.pendingRecords[key]; curPend == nil || !shouldKeepPrev(curPend.snap, &recCopy) {
			if len(s.pendingRecords) >= maxLastRecordsInMem {
				drop := maxLastRecordsInMem / 5
				for k := range s.pendingRecords {
					delete(s.pendingRecords, k)
					drop--
					if drop <= 0 {
						break
					}
				}
			}
			s.pendingRecords[key] = pend
		}
		// Defer mutating committed stateHashes / lastRecords until OpenSearch bulk confirms 2xx (BU-03).
		var doneCh chan error
		if confirmed {
			doneCh = make(chan error, 1)
			waitChs = append(waitChs, doneCh)
		}
		entry := bulkEntry{
			meta:           metaBytes,
			doc:            doc,
			assetDocID:     docID,
			isUnverified:   isUnverified,
			version:        ver,
			probedAt:       recCopy.ProbedAt,
			ignoreConflict: true,
			done:           doneCh,
			onCommit: func() {
				s.mu.Lock()
				if !shouldKeepPrev(s.lastRecords[key], snap) {
					if stateHash != "" {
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
						s.stateHashes[key] = stateHash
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
					s.lastRecords[key] = snap
				}
				if s.pendingRecords[key] == pend {
					delete(s.pendingRecords, key)
				}
				s.mu.Unlock()
				pend.settle(nil)
			},
			onDrop: func(dropErr error) {
				s.mu.Lock()
				if s.pendingRecords[key] == pend {
					delete(s.pendingRecords, key)
				}
				s.mu.Unlock()
				pend.settle(dropErr)
			},
		}
		s.bulkEntries = append(s.bulkEntries, entry)
		s.bulkBytes += entry.size()
		if len(histMetaBytes) > 0 {
			var hDone chan error
			if confirmed {
				hDone = make(chan error, 1)
				waitChs = append(waitChs, hDone)
			}
			hEntry := bulkEntry{meta: histMetaBytes, doc: doc, done: hDone}
			s.bulkEntries = append(s.bulkEntries, hEntry)
			s.bulkBytes += hEntry.size()
		}
		s.assetCount++
		shouldFlush = len(s.bulkEntries) >= s.cfg.BulkSize
		s.mu.Unlock()
		break
	}

	if confirmed {
		if len(waitChs) == 0 {
			return nil
		}
		_, _ = s.flushInternal(ctx)
		var firstErr error
		for _, ch := range waitChs {
			select {
			case cerr := <-ch:
				if cerr != nil && firstErr == nil {
					firstErr = cerr
				}
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return firstErr
	}
	if shouldFlush {
		return s.flush(ctx)
	}
	return nil
}

func (s *OpenSearchStore) SaveEvent(ctx context.Context, event *schema.AssetEvent) error {
	return s.saveEvent(ctx, event, false)
}

// SaveEventConfirmed enqueues the event, flushes, and waits specifically for this event's own
// OpenSearch item receipt (BU-03 / ST-01).
func (s *OpenSearchStore) SaveEventConfirmed(ctx context.Context, event *schema.AssetEvent) error {
	return s.saveEvent(ctx, event, true)
}

func (s *OpenSearchStore) saveEvent(ctx context.Context, event *schema.AssetEvent, confirmed bool) error {
	if event == nil {
		return nil
	}
	// Deterministic _id guarantees idempotent writes when an at-least-once bus (JetStream/Kafka) redelivers an event.
	eventID := event.EnsureEventID()
	metaBytes, err := json.Marshal(map[string]any{
		"index": map[string]any{
			"_index": s.cfg.EventIndex,
			"_id":    eventID,
		},
	})
	if err != nil {
		return err
	}
	doc, err := json.Marshal(event)
	if err != nil {
		return err
	}

	var doneCh chan error
	if confirmed {
		doneCh = make(chan error, 1)
	}
	var onCommit func()
	if event.EventType == "asset_disappeared" && event.AssetKey != "" {
		assetKey := event.AssetKey
		goneAt := event.ObservedAt
		onCommit = func() {
			s.mu.Lock()
			if last, ok := s.lastRecords[assetKey]; ok && (last.ProbedAt.IsZero() || !last.ProbedAt.After(goneAt)) {
				delete(s.lastRecords, assetKey)
				delete(s.stateHashes, assetKey)
			} else if !ok {
				delete(s.stateHashes, assetKey)
			}
			s.mu.Unlock()
		}
	}
	s.mu.Lock()
	entry := bulkEntry{meta: metaBytes, doc: doc, done: doneCh, onCommit: onCommit}
	s.bulkEntries = append(s.bulkEntries, entry)
	s.bulkBytes += entry.size()
	s.eventCount++
	shouldFlush := len(s.bulkEntries) >= s.cfg.BulkSize
	s.mu.Unlock()

	if confirmed {
		_, _ = s.flushInternal(ctx)
		select {
		case err := <-doneCh:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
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

// Flush forces an immediate bulk flush of buffered asset/event documents to OpenSearch.
func (s *OpenSearchStore) Flush(ctx context.Context) error {
	return s.flush(ctx)
}

const maxRequeueBulkBytes = 16 * 1024 * 1024

func (s *OpenSearchStore) popBgErr() error {
	s.mu.Lock()
	err := s.lastBgErr
	s.lastBgErr = nil
	s.mu.Unlock()
	return err
}

func (s *OpenSearchStore) flush(ctx context.Context) error {
	_, err := s.flushInternal(ctx)
	if bgErr := s.popBgErr(); err == nil && bgErr != nil {
		return bgErr
	}
	return err
}

type existingAssetMeta struct {
	Found       bool
	Version     int64
	SeqNo       int64
	PrimaryTerm int64
	HasOCC      bool // true when OpenSearch returned _primary_term > 0 (enables atomic if_seq_no/if_primary_term)
	Protocol    string
	ProbedAt    time.Time
}

// parseOpenSearchTime parses OpenSearch date field values encoded as strict_date_optional_time
// (RFC3339Nano, ISO timestamps, YYYY-MM, YYYY) or numeric epoch_millis (integer or fractional).
func parseOpenSearchTime(raw json.RawMessage) (time.Time, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed == `""` {
		return time.Time{}, nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return time.Time{}, err
		}
		return parseOpenSearchTimeString(s)
	}
	if n, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		return time.UnixMilli(n).UTC(), nil
	}
	if f, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
		msWhole := math.Floor(f)
		remNanos := math.Round((f - msWhole) * 1e6)
		return time.UnixMilli(int64(msWhole)).Add(time.Duration(remNanos)).UTC(), nil
	}
	return time.Time{}, fmt.Errorf("unsupported OpenSearch date value %q", trimmed)
}

func parseOpenSearchTimeString(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999Z0700",
		"2006-01-02T15:04:05Z0700",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02",
		"2006-01",
		"2006",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return time.UnixMilli(n).UTC(), nil
	}
	return time.Time{}, fmt.Errorf("unsupported OpenSearch date string %q", s)
}

// decodeOpenSearchAssetHit decodes an OpenSearch asset hit, preferring OpenSearch's own
// index-normalized fields["probed_at"] (strict_date_time) when present so heterogeneous active
// and history indices always decode with exact engine timestamps.
func decodeOpenSearchAssetHit(data json.RawMessage, fields map[string][]string) (schema.AssetRecord, error) {
	var rec schema.AssetRecord
	if len(bytes.TrimSpace(data)) == 0 {
		return rec, nil
	}
	type alias schema.AssetRecord
	aux := struct {
		*alias
		ProbedAt json.RawMessage `json:"probed_at"`
	}{
		alias: (*alias)(&rec),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return rec, err
	}
	if vals := fields["probed_at"]; len(vals) > 0 && strings.TrimSpace(vals[0]) != "" {
		t, err := parseOpenSearchTimeString(vals[0])
		if err != nil {
			return rec, fmt.Errorf("decode normalized probed_at: %w", err)
		}
		rec.ProbedAt = t
		return rec, nil
	}
	if len(bytes.TrimSpace(aux.ProbedAt)) > 0 {
		t, err := parseOpenSearchTime(aux.ProbedAt)
		if err != nil {
			return rec, fmt.Errorf("decode probed_at: %w", err)
		}
		rec.ProbedAt = t
	}
	return rec, nil
}

type esHTTPWriteDoc struct {
	*schema.HTTPInfo
	HeadersText []string `json:"headers_text,omitempty"`
}

type esAssetWriteDoc struct {
	*schema.AssetRecord
	HTTP *esHTTPWriteDoc `json:"http,omitempty"`
}

// marshalOpenSearchAsset serializes an AssetRecord for OpenSearch while emitting canonical
// "Name: Value" lines into http.headers_text (matching LiteStore's header representation)
// so http.headers stays enabled:false with zero dynamic field mapping growth.
func marshalOpenSearchAsset(rec *schema.AssetRecord) ([]byte, error) {
	if rec == nil || rec.HTTP == nil || len(rec.HTTP.Headers) == 0 {
		return json.Marshal(rec)
	}
	keys := make([]string, 0, len(rec.HTTP.Headers))
	for k := range rec.HTTP.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, k+": "+rec.HTTP.Headers[k])
	}
	return json.Marshal(esAssetWriteDoc{
		AssetRecord: rec,
		HTTP: &esHTTPWriteDoc{
			HTTPInfo:    rec.HTTP,
			HeadersText: lines,
		},
	})
}

// parseStrictRFC3339Time parses raw ONLY if it is empty/null or an unambiguous JSON RFC3339/RFC3339Nano
// string containing a 'T' time separator and explicit timezone. Any numeric timestamp (epoch_second /
// epoch_millis / fractional) or partial calendar string ("2023") returns ok=false so conflict
// resolution queries OpenSearch's own normalized strict_date_time field instead of guessing format order.
func parseStrictRFC3339Time(raw json.RawMessage) (time.Time, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed == `""` {
		return time.Time{}, true
	}
	if len(trimmed) < 2 || trimmed[0] != '"' || trimmed[len(trimmed)-1] != '"' {
		return time.Time{}, false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return time.Time{}, false
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, true
	}
	if !strings.ContainsAny(s, "Tt") {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// fetchNormalizedProbedAt asks OpenSearch for its own engine-indexed probed_at timestamps in
// strict_date_time format after refreshing the index, eliminating any ambiguity across custom
// date mappings (epoch_second, epoch_millis, fractional seconds, numeric strings, format order).
func (s *OpenSearchStore) fetchNormalizedProbedAt(ctx context.Context, ids []string) (map[string]time.Time, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rbody, rstatus, rerr := s.doReq(ctx, http.MethodPost, "/"+s.cfg.AssetIndex+"/_refresh", nil, "")
	if rerr != nil {
		return nil, fmt.Errorf("opensearch conflict refresh failed: %w", rerr)
	}
	if rstatus == http.StatusTooManyRequests || rstatus >= 500 {
		return nil, fmt.Errorf("opensearch conflict refresh transient (%d): %s", rstatus, truncateStr(string(rbody), 256))
	}
	searchReq, err := json.Marshal(map[string]any{
		"size":    len(ids),
		"_source": false,
		"query":   map[string]any{"ids": map[string]any{"values": ids}},
		"fields":  []map[string]any{{"field": "probed_at", "format": "strict_date_time"}},
	})
	if err != nil {
		return nil, err
	}
	sbody, sstatus, serr := s.doReq(ctx, http.MethodPost, "/"+s.cfg.AssetIndex+"/_search", searchReq, "application/json")
	if serr != nil {
		return nil, fmt.Errorf("opensearch conflict date lookup failed: %w", serr)
	}
	if sstatus == http.StatusTooManyRequests || sstatus >= 500 {
		return nil, fmt.Errorf("opensearch conflict date lookup transient (%d): %s", sstatus, truncateStr(string(sbody), 256))
	}
	if sstatus >= 300 {
		return nil, &PermanentError{Err: fmt.Errorf("opensearch conflict date lookup error (%d): %s", sstatus, truncateStr(string(sbody), 256))}
	}
	var resp struct {
		Hits struct {
			Hits []struct {
				ID     string              `json:"_id"`
				Fields map[string][]string `json:"fields"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(sbody, &resp); err != nil {
		return nil, fmt.Errorf("opensearch conflict date lookup decode failed: %w", err)
	}
	out := make(map[string]time.Time, len(resp.Hits.Hits))
	for _, h := range resp.Hits.Hits {
		if vals := h.Fields["probed_at"]; len(vals) > 0 && strings.TrimSpace(vals[0]) != "" {
			t, terr := parseOpenSearchTimeString(vals[0])
			if terr != nil {
				return nil, fmt.Errorf("opensearch conflict normalized probed_at for %q: %w", h.ID, terr)
			}
			out[h.ID] = t
		}
	}
	return out, nil
}

// mgetAssetProtocols fetches existing document presence, _version, _seq_no, _primary_term, protocol,
// and probed_at for a batch of AssetIndex IDs via OpenSearch's real-time /_mget endpoint.
// Fails closed on any non-2xx / malformed / empty response so monotonicity and verified-protocol
// guards are never silently bypassed.
func (s *OpenSearchStore) mgetAssetProtocols(ctx context.Context, ids []string) (map[string]existingAssetMeta, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	reqBody, err := json.Marshal(map[string]any{"ids": ids})
	if err != nil {
		return nil, err
	}
	respBytes, status, err := s.doReq(ctx, http.MethodPost, "/"+s.cfg.AssetIndex+"/_mget?_source_includes=protocol,probed_at", reqBody, "application/json")
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound && strings.Contains(strings.ToLower(string(respBytes)), "index_not_found") {
		out := make(map[string]existingAssetMeta, len(ids))
		for _, id := range ids {
			out[id] = existingAssetMeta{Found: false}
		}
		return out, nil
	}
	if status == http.StatusTooManyRequests || status >= 500 {
		return nil, fmt.Errorf("opensearch _mget transient (%d): %s", status, truncateStr(string(respBytes), 256))
	}
	if status >= 300 {
		return nil, &PermanentError{Err: fmt.Errorf("opensearch _mget error (%d): %s", status, truncateStr(string(respBytes), 256))}
	}
	if len(bytes.TrimSpace(respBytes)) == 0 {
		return nil, fmt.Errorf("opensearch _mget returned empty HTTP %d response", status)
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(respBytes, &envelope); err != nil {
		return nil, fmt.Errorf("opensearch _mget malformed JSON response: %w", err)
	}
	docsRaw, hasDocs := envelope["docs"]
	if !hasDocs || strings.TrimSpace(string(docsRaw)) == "null" {
		return nil, fmt.Errorf("opensearch _mget response missing docs envelope")
	}
	var docs []struct {
		ID          string `json:"_id"`
		Version     int64  `json:"_version"`
		SeqNo       int64  `json:"_seq_no"`
		PrimaryTerm int64  `json:"_primary_term"`
		Found       bool   `json:"found"`
		Source      struct {
			Protocol string          `json:"protocol"`
			ProbedAt json.RawMessage `json:"probed_at"`
		} `json:"_source"`
		Error any `json:"error"`
	}
	if err := json.Unmarshal(docsRaw, &docs); err != nil {
		return nil, fmt.Errorf("opensearch _mget decode docs failed: %w", err)
	}
	out := make(map[string]existingAssetMeta, len(docs))
	var ambiguousIDs []string
	ambiguousRaw := make(map[string]json.RawMessage)
	for _, d := range docs {
		if d.Error != nil {
			out[d.ID] = existingAssetMeta{Found: false}
			continue
		}
		meta := existingAssetMeta{
			Found:       d.Found,
			Version:     d.Version,
			SeqNo:       d.SeqNo,
			PrimaryTerm: d.PrimaryTerm,
			HasOCC:      d.Found && d.PrimaryTerm > 0,
			Protocol:    d.Source.Protocol,
		}
		if d.Found {
			if t, ok := parseStrictRFC3339Time(d.Source.ProbedAt); ok {
				meta.ProbedAt = t
			} else {
				ambiguousIDs = append(ambiguousIDs, d.ID)
				ambiguousRaw[d.ID] = d.Source.ProbedAt
			}
		}
		out[d.ID] = meta
	}
	if len(ambiguousIDs) > 0 {
		normTimes, nerr := s.fetchNormalizedProbedAt(ctx, ambiguousIDs)
		if nerr != nil {
			return nil, nerr
		}
		for _, id := range ambiguousIDs {
			meta := out[id]
			if t, ok := normTimes[id]; ok {
				meta.ProbedAt = t
			} else {
				t, terr := parseOpenSearchTime(ambiguousRaw[id])
				if terr != nil {
					return nil, fmt.Errorf("opensearch _mget decode probed_at for %q: %w", id, terr)
				}
				meta.ProbedAt = t
			}
			out[id] = meta
		}
	}
	return out, nil
}

// shouldUpdateExistingAsset decides whether incoming observation e should replace/create the
// existing OpenSearch document described by info, separating protocol trust (verified > unknown)
// from observation recency (newer ProbedAt > older ProbedAt).
func shouldUpdateExistingAsset(e bulkEntry, info existingAssetMeta) (shouldWrite bool, useCreate bool) {
	if !info.Found {
		return true, e.isUnverified
	}
	existingUnverified := info.Protocol == "" || info.Protocol == "unknown"
	if e.isUnverified {
		if !existingUnverified {
			// Never downgrade an already-verified document with an unknown observation.
			return false, false
		}
		// Existing document is also unknown: advance when incoming observation is strictly newer.
		if !info.ProbedAt.IsZero() && !e.probedAt.IsZero() {
			return e.probedAt.After(info.ProbedAt), false
		}
		if info.ProbedAt.IsZero() && !e.probedAt.IsZero() {
			return true, false
		}
		if info.Version > 0 && e.version > 0 {
			return e.version > info.Version, false
		}
		return true, false
	}
	// Incoming observation is verified: always upgrade an existing unknown document.
	if existingUnverified {
		return true, false
	}
	// Both existing and incoming are verified: advance when incoming ProbedAt is strictly newer
	// (or when the existing document had a zero timestamp).
	if info.ProbedAt.IsZero() && !e.probedAt.IsZero() {
		return true, false
	}
	if !info.ProbedAt.IsZero() && !e.probedAt.IsZero() {
		return e.probedAt.After(info.ProbedAt), false
	}
	return false, false
}

// buildOCCBulkMeta constructs the safest OpenSearch bulk action header for an AssetIndex write:
//   - Absent unknown doc: plain internal "create" (no external version_type, which OpenSearch 2.18 rejects with 400).
//   - Found doc with real OpenSearch OCC tokens (_seq_no/_primary_term): atomic if_seq_no + if_primary_term,
//     preventing TOCTOU downgrades when another worker promotes the document between _mget and _bulk.
//   - Fallback for _seq_no-less stubs or absent verified docs: external_gte with monotonic version bump.
func (s *OpenSearchStore) buildOCCBulkMeta(e bulkEntry, info existingAssetMeta, useCreate bool) ([]byte, error) {
	if useCreate {
		return json.Marshal(map[string]any{
			"create": map[string]any{
				"_index": s.cfg.AssetIndex,
				"_id":    e.assetDocID,
			},
		})
	}
	if info.Found && info.HasOCC {
		return json.Marshal(map[string]any{
			"index": map[string]any{
				"_index":          s.cfg.AssetIndex,
				"_id":             e.assetDocID,
				"if_seq_no":       info.SeqNo,
				"if_primary_term": info.PrimaryTerm,
			},
		})
	}
	ver := e.version
	if info.Found && info.Version >= ver {
		if info.Version < maxExternalVersion {
			ver = info.Version + 1
		} else {
			ver = maxExternalVersion
		}
	}
	return json.Marshal(map[string]any{
		"index": map[string]any{
			"_index":       s.cfg.AssetIndex,
			"_id":          e.assetDocID,
			"version":      ver,
			"version_type": "external_gte",
		},
	})
}

type bulkResponseParseResult struct {
	failedItems       int
	unconfirmedFailed bool
	firstReason       string
	retryEntries      []bulkEntry
	conflictEntries   []bulkEntry
	fallbackEntries   []bulkEntry
}

// parseBulkItemReceipts strictly verifies per-item OpenSearch bulk receipts for BOTH primary
// flushes and conflict-upgrade retries (ST-01 / BU-03). Never commits or ACKs an entry unless its
// own item returned HTTP 2xx.
func parseBulkItemReceipts(entries []bulkEntry, body []byte, status int) (bulkResponseParseResult, error) {
	var res bulkResponseParseResult
	if len(bytes.TrimSpace(body)) == 0 {
		return res, fmt.Errorf("opensearch bulk returned empty HTTP %d response", status)
	}
	var bulkResp struct {
		Errors bool `json:"errors"`
		Items  []map[string]struct {
			Status int `json:"status"`
			Error  struct {
				Type   string `json:"type"`
				Reason string `json:"reason"`
			} `json:"error"`
		} `json:"items"`
	}
	if uerr := json.Unmarshal(body, &bulkResp); uerr != nil {
		return res, fmt.Errorf("opensearch bulk malformed JSON response: %w", uerr)
	}

	for idx, item := range bulkResp.Items {
		if idx >= len(entries) {
			break
		}
		itemFailed := false
		itemRetryable := false
		itemPermanent := false
		itemConflict := false
		itemReason := ""
		if len(item) == 0 {
			itemFailed = true
			itemRetryable = true
			itemReason = "missing action status in bulk item"
		}
		for _, detail := range item {
			// ST-03: 409 conflict on an external_gte / create / if_seq_no AssetIndex write triggers
			// conflict reconciliation rather than a hard failure.
			if entries[idx].ignoreConflict && detail.Status == http.StatusConflict &&
				(detail.Error.Type == "" || detail.Error.Type == "version_conflict_engine_exception" || detail.Error.Type == "document_already_exists_exception") {
				itemConflict = true
				continue
			}
			if detail.Error.Type != "" || detail.Error.Reason != "" || detail.Status < 200 || detail.Status >= 300 {
				itemFailed = true
				if detail.Status == http.StatusTooManyRequests || detail.Status >= 500 || detail.Status == 0 || detail.Error.Type == "cluster_block_exception" {
					itemRetryable = true
				} else if detail.Status >= 400 && detail.Status < 500 {
					itemPermanent = true
				}
				if itemReason == "" {
					itemReason = fmt.Sprintf("status=%d %s: %s", detail.Status, detail.Error.Type, detail.Error.Reason)
				}
			}
		}
		if itemFailed {
			res.failedItems++
			if res.firstReason == "" {
				res.firstReason = itemReason
			}
			itemErr := fmt.Errorf("opensearch bulk item rejected (%s)", itemReason)
			if itemPermanent && !itemRetryable {
				itemErr = &PermanentError{Err: itemErr}
			}
			entry := entries[idx]
			sup := entry.superseded
			entry.superseded = nil
			if entry.done != nil {
				if entry.onDrop != nil {
					entry.onDrop(itemErr)
				}
				entry.finish(itemErr)
			} else {
				res.unconfirmedFailed = true
				if itemRetryable {
					res.retryEntries = append(res.retryEntries, entry)
				} else if entry.onDrop != nil {
					entry.onDrop(itemErr)
				}
			}
			if len(sup) > 0 {
				if itemPermanent && !itemRetryable {
					// Winner was permanently rejected (e.g. HTTP 400 mapper error); promote its
					// superseded same-key siblings so valid earlier observations still land (ST-01).
					res.fallbackEntries = append(res.fallbackEntries, sup...)
				} else {
					for _, s := range flattenBulkEntries(sup) {
						if s.done != nil {
							if s.onDrop != nil {
								s.onDrop(itemErr)
							}
							s.finish(itemErr)
						} else {
							res.unconfirmedFailed = true
							if itemRetryable {
								res.retryEntries = append(res.retryEntries, s)
							} else if s.onDrop != nil {
								s.onDrop(itemErr)
							}
						}
					}
				}
			}
		} else if itemConflict {
			if entries[idx].assetDocID != "" {
				res.conflictEntries = append(res.conflictEntries, entries[idx])
			} else {
				if entries[idx].onDrop != nil {
					entries[idx].onDrop(nil)
				}
				entries[idx].finish(nil)
				entries[idx].settleSupersededOK()
			}
		} else {
			if entries[idx].onCommit != nil {
				entries[idx].onCommit()
			}
			entries[idx].finish(nil)
			entries[idx].settleSupersededOK()
		}
	}
	if len(bulkResp.Items) < len(entries) {
		truncErr := fmt.Errorf("opensearch bulk truncated/missing items response (%d/%d accounted)", len(bulkResp.Items), len(entries))
		if res.firstReason == "" {
			res.firstReason = fmt.Sprintf("truncated items (%d/%d)", len(bulkResp.Items), len(entries))
		}
		for _, e := range flattenBulkEntries(entries[len(bulkResp.Items):]) {
			res.failedItems++
			if e.done != nil {
				if e.onDrop != nil {
					e.onDrop(truncErr)
				}
				e.finish(truncErr)
			} else {
				res.unconfirmedFailed = true
				res.retryEntries = append(res.retryEntries, e)
			}
		}
	}
	return res, nil
}

// coalesceAssetBatchEntries collapses duplicate AssetIndex writes targeting the same assetDocID
// within a single bulk flush so two queued observations for the same asset never self-conflict
// with 409, while retaining superseded siblings on the winning entry so valid earlier records
// can still be written if the winning entry receives a permanent 4xx rejection (ST-01).
func coalesceAssetBatchEntries(entries []bulkEntry) []bulkEntry {
	winnerIdx := make(map[string]int, len(entries))
	out := make([]bulkEntry, 0, len(entries))
	appendSuperseded := func(dst *bulkEntry, loser bulkEntry) {
		if len(loser.superseded) > 0 {
			nested := loser.superseded
			loser.superseded = nil
			dst.superseded = append(dst.superseded, loser)
			dst.superseded = append(dst.superseded, nested...)
		} else {
			dst.superseded = append(dst.superseded, loser)
		}
	}
	entrySupersedes := func(cand, cur bulkEntry) bool {
		if !cand.isUnverified && cur.isUnverified {
			return true
		}
		if cand.isUnverified && !cur.isUnverified {
			return false
		}
		if !cand.probedAt.IsZero() && !cur.probedAt.IsZero() {
			return !cand.probedAt.Before(cur.probedAt)
		}
		return !cand.probedAt.IsZero() && cur.probedAt.IsZero()
	}
	for _, e := range entries {
		if e.assetDocID == "" {
			out = append(out, e)
			continue
		}
		if idx, exists := winnerIdx[e.assetDocID]; exists {
			if entrySupersedes(e, out[idx]) {
				loser := out[idx]
				out[idx] = e
				appendSuperseded(&out[idx], loser)
			} else {
				appendSuperseded(&out[idx], e)
			}
			continue
		}
		winnerIdx[e.assetDocID] = len(out)
		out = append(out, e)
	}
	return out
}

// flushInternal swaps out buffered bulk entries under lock, sends HTTP /_bulk serialized via flushMu
// (so concurrent Flush callers wait for in-flight requests to finish before ACKing), delivers per-item
// receipts to synchronous ConfirmedStore waiters (entry.done != nil), requeues failed unconfirmed items
// up to maxRequeueBulkBytes instead of dropping them, and strictly validates the HTTP 200 JSON response body.
// Returns (unconfirmedErr, anyErr) for THIS flush batch only so periodic background flushes never
// enter a zombie error loop or lose unrelated background errors.
func (s *OpenSearchStore) flushInternal(ctx context.Context) (error, error) {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	s.mu.Lock()
	if len(s.bulkEntries) == 0 {
		s.mu.Unlock()
		return nil, nil
	}
	initialEntries := s.bulkEntries
	s.bulkEntries = nil
	s.bulkBytes = 0
	s.mu.Unlock()

	requeueEntries := func(failed []bulkEntry) {
		failed = flattenBulkEntries(failed)
		if len(failed) == 0 {
			return
		}
		var failedBytes int
		for _, e := range failed {
			failedBytes += e.size()
		}
		var dropped []bulkEntry
		var errOverflow error
		s.mu.Lock()
		if s.bulkBytes+failedBytes <= maxRequeueBulkBytes {
			// Preserve original ordering: failed entries first, then any newly arrived docs.
			combined := make([]bulkEntry, 0, len(failed)+len(s.bulkEntries))
			combined = append(combined, failed...)
			combined = append(combined, s.bulkEntries...)
			s.bulkEntries = combined
			s.bulkBytes += failedBytes
		} else {
			dropped = failed
			errOverflow = fmt.Errorf("opensearch requeue buffer exceeded %d bytes; dropped %d entries", maxRequeueBulkBytes, len(failed))
			s.lastBgErr = errOverflow
			fmt.Fprintf(os.Stderr, "[opensearch] %v\n", errOverflow)
		}
		s.mu.Unlock()
		// ST-01: Invoke onDrop callbacks AFTER releasing s.mu to prevent self-deadlock on s.mu.
		for _, e := range dropped {
			if e.onDrop != nil {
				e.onDrop(errOverflow)
			}
		}
	}

	// failBatch resolves every confirmed entry with err (calling onDrop) and requeues unconfirmed
	// entries when retryable. Returns (unconfirmedErr, err).
	failBatch := func(batch []bulkEntry, err error, retryable bool) (error, error) {
		var unconfirmed []bulkEntry
		hasUnconfirmed := false
		for _, e := range flattenBulkEntries(batch) {
			if e.done != nil {
				if e.onDrop != nil {
					e.onDrop(err)
				}
				e.finish(err)
			} else {
				hasUnconfirmed = true
				if retryable {
					unconfirmed = append(unconfirmed, e)
				} else if e.onDrop != nil {
					e.onDrop(err)
				}
			}
		}
		if len(unconfirmed) > 0 {
			requeueEntries(unconfirmed)
		}
		if hasUnconfirmed {
			return err, err
		}
		return nil, err
	}

	runSinglePass := func(entries []bulkEntry) (nextFallback []bulkEntry, unconfirmedErr error, anyErr error) {
		// Before writing unverified ("unknown"/empty) AssetIndex observations, batch-check existing
		// document protocols via _mget so unknown observations never downgrade verified documents.
		var unverifiedIDs []string
		seenUnv := make(map[string]struct{})
		for _, e := range entries {
			if e.isUnverified && e.assetDocID != "" {
				if _, ok := seenUnv[e.assetDocID]; !ok {
					seenUnv[e.assetDocID] = struct{}{}
					unverifiedIDs = append(unverifiedIDs, e.assetDocID)
				}
			}
		}
		if len(unverifiedIDs) > 0 {
			existing, merr := s.mgetAssetProtocols(ctx, unverifiedIDs)
			if merr != nil {
				uErr, aErr := failBatch(entries, merr, !IsPermanent(merr))
				return nil, uErr, aErr
			}
			filtered := make([]bulkEntry, 0, len(entries))
			for _, e := range entries {
				if e.isUnverified && e.assetDocID != "" {
					if info, ok := existing[e.assetDocID]; ok {
						shouldWrite, useCreate := shouldUpdateExistingAsset(e, info)
						if !shouldWrite {
							// Existing document is already verified or a newer/equal unknown; preserve it.
							if e.onDrop != nil {
								e.onDrop(nil)
							}
							e.finish(nil)
							e.settleSupersededOK()
							continue
						}
						// Rewrite meta with atomic OCC (plain create when absent, if_seq_no+if_primary_term when found).
						if occMeta, merr := s.buildOCCBulkMeta(e, info, useCreate); merr == nil {
							e.meta = occMeta
						}
					}
				}
				filtered = append(filtered, e)
			}
			entries = filtered
			if len(entries) == 0 {
				return nil, nil, nil
			}
		}

		var payloadBuf bytes.Buffer
		for _, e := range entries {
			payloadBuf.Write(e.meta)
			payloadBuf.WriteByte('\n')
			payloadBuf.Write(e.doc)
			payloadBuf.WriteByte('\n')
		}
		payload := payloadBuf.Bytes()

		var lastErr error
		for attempt := 0; attempt < 3; attempt++ {
			if attempt > 0 {
				select {
				case <-ctx.Done():
					uErr, aErr := failBatch(entries, ctx.Err(), true)
					return nil, uErr, aErr
				case <-time.After(time.Duration(attempt*200) * time.Millisecond):
				}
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
				berr := fmt.Errorf("opensearch bulk error (%d): %s", status, string(body))
				if status >= 400 && status < 500 && status != http.StatusTooManyRequests {
					berr = &PermanentError{Err: berr}
				}
				uErr, aErr := failBatch(entries, berr, false)
				return nil, uErr, aErr
			}
			parsed, perr := parseBulkItemReceipts(entries, body, status)
			if perr != nil {
				uErr, aErr := failBatch(entries, perr, true)
				return nil, uErr, aErr
			}

			failedItems := parsed.failedItems
			unconfirmedFailed := parsed.unconfirmedFailed
			firstReason := parsed.firstReason
			retryEntries := parsed.retryEntries
			conflictEntries := parsed.conflictEntries
			fallbackEntries := parsed.fallbackEntries

			failConflictEntries := func(list []bulkEntry, cause error, retryable bool) {
				for _, ce := range flattenBulkEntries(list) {
					failedItems++
					if firstReason == "" {
						firstReason = cause.Error()
					}
					if ce.done != nil {
						if ce.onDrop != nil {
							ce.onDrop(cause)
						}
						ce.finish(cause)
					} else {
						unconfirmedFailed = true
						if retryable {
							retryEntries = append(retryEntries, ce)
						} else if ce.onDrop != nil {
							ce.onDrop(cause)
						}
					}
				}
			}

			// ST-01 / ST-03 / BU-03 / BU-04: Bounded OCC conflict reconciliation loop.
			const maxConflictRounds = 4
			for round := 0; round < maxConflictRounds && len(conflictEntries) > 0; round++ {
				cIDs := make([]string, 0, len(conflictEntries))
				seenCID := make(map[string]struct{}, len(conflictEntries))
				for _, ce := range conflictEntries {
					if _, ok := seenCID[ce.assetDocID]; !ok {
						seenCID[ce.assetDocID] = struct{}{}
						cIDs = append(cIDs, ce.assetDocID)
					}
				}
				existing, merr := s.mgetAssetProtocols(ctx, cIDs)
				if merr != nil {
					failConflictEntries(conflictEntries, merr, !IsPermanent(merr))
					conflictEntries = nil
					break
				}
				var upgradeEntries []bulkEntry
				for _, ce := range conflictEntries {
					info := existing[ce.assetDocID]
					shouldWrite, useCreate := shouldUpdateExistingAsset(ce, info)
					if !shouldWrite {
						if ce.onDrop != nil {
							ce.onDrop(nil)
						}
						ce.finish(nil)
						ce.settleSupersededOK()
						continue
					}
					occMeta, berr := s.buildOCCBulkMeta(ce, info, useCreate)
					if berr != nil {
						failConflictEntries([]bulkEntry{ce}, berr, false)
						continue
					}
					ce.meta = occMeta
					upgradeEntries = append(upgradeEntries, ce)
				}
				if len(upgradeEntries) == 0 {
					conflictEntries = nil
					break
				}
				var upBuf bytes.Buffer
				for _, ue := range upgradeEntries {
					upBuf.Write(ue.meta)
					upBuf.WriteByte('\n')
					upBuf.Write(ue.doc)
					upBuf.WriteByte('\n')
				}
				ubody, ustatus, uerr := s.doReq(ctx, http.MethodPost, "/_bulk", upBuf.Bytes(), "application/x-ndjson")
				if uerr != nil || ustatus >= 300 {
					retryable := uerr != nil || ustatus == http.StatusTooManyRequests || ustatus >= 500
					if uerr == nil {
						uerr = fmt.Errorf("opensearch verified upgrade bulk (%d): %s", ustatus, truncateStr(string(ubody), 256))
						if !retryable && ustatus >= 400 && ustatus < 500 {
							uerr = &PermanentError{Err: uerr}
						}
					}
					failConflictEntries(upgradeEntries, uerr, retryable)
					conflictEntries = nil
					break
				}
				upParsed, uperr := parseBulkItemReceipts(upgradeEntries, ubody, ustatus)
				if uperr != nil {
					failConflictEntries(upgradeEntries, uperr, true)
					conflictEntries = nil
					break
				}
				failedItems += upParsed.failedItems
				if upParsed.unconfirmedFailed {
					unconfirmedFailed = true
				}
				if firstReason == "" && upParsed.firstReason != "" {
					firstReason = upParsed.firstReason
				}
				retryEntries = append(retryEntries, upParsed.retryEntries...)
				fallbackEntries = append(fallbackEntries, upParsed.fallbackEntries...)
				conflictEntries = upParsed.conflictEntries
			}
			if len(conflictEntries) > 0 {
				failConflictEntries(conflictEntries, fmt.Errorf("opensearch OCC conflict reconciliation exceeded %d retries", maxConflictRounds), true)
			}
			if failedItems > 0 {
				requeueEntries(retryEntries)
				batchErr := fmt.Errorf("opensearch bulk partial item errors (%d failed, %d requeued; first=%s): %s",
					failedItems, len(retryEntries), firstReason, truncateStr(string(body), 512))
				if unconfirmedFailed {
					return fallbackEntries, batchErr, batchErr
				}
				return fallbackEntries, nil, batchErr
			}
			return fallbackEntries, nil, nil
		}
		uErr, aErr := failBatch(entries, lastErr, true)
		return nil, uErr, aErr
	}

	var firstUnconfirmedErr, firstAnyErr error
	pending := initialEntries
	for len(pending) > 0 {
		if ctx.Err() != nil {
			uErr, aErr := failBatch(pending, ctx.Err(), true)
			if uErr != nil && firstUnconfirmedErr == nil {
				firstUnconfirmedErr = uErr
			}
			if aErr != nil && firstAnyErr == nil {
				firstAnyErr = aErr
			}
			break
		}
		batch := coalesceAssetBatchEntries(pending)
		nextFallback, uErr, aErr := runSinglePass(batch)
		if uErr != nil && firstUnconfirmedErr == nil {
			firstUnconfirmedErr = uErr
		}
		if aErr != nil && firstAnyErr == nil {
			firstAnyErr = aErr
		}
		if len(nextFallback) >= len(pending) {
			uErr, aErr := failBatch(nextFallback, fmt.Errorf("opensearch bulk fallback made no progress"), true)
			if uErr != nil && firstUnconfirmedErr == nil {
				firstUnconfirmedErr = uErr
			}
			if aErr != nil && firstAnyErr == nil {
				firstAnyErr = aErr
			}
			break
		}
		pending = nextFallback
	}
	return firstUnconfirmedErr, firstAnyErr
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

func wrapTenantESQuery(baseQuery map[string]any, tenant string) map[string]any {
	tenant = strings.TrimSpace(tenant)
	if tenant == "" {
		return baseQuery
	}
	if baseQuery == nil {
		return map[string]any{"term": map[string]any{"tenant": tenant}}
	}
	return map[string]any{
		"bool": map[string]any{
			"must":   []any{baseQuery},
			"filter": []any{map[string]any{"term": map[string]any{"tenant": tenant}}},
		},
	}
}

// Search executes a parsed CFS boolean AST against OpenSearch/ES 8.
func (s *OpenSearchStore) Search(ctx context.Context, expr query.Expr, page, size int) (int, []schema.AssetRecord, error) {
	return s.SearchForTenant(ctx, expr, "", page, size)
}

type esShardStats struct {
	Total      int `json:"total"`
	Successful int `json:"successful"`
	Failed     int `json:"failed"`
}

func checkSearchCompleteness(timedOut bool, shards *esShardStats) error {
	if timedOut {
		var succ, tot, fail int
		if shards != nil {
			succ, tot, fail = shards.Successful, shards.Total, shards.Failed
		}
		return fmt.Errorf("opensearch incomplete search response (timed_out=true shards=%d/%d failed=%d)", succ, tot, fail)
	}
	if shards != nil && (shards.Total <= 0 || shards.Failed > 0 || shards.Successful < shards.Total) {
		return fmt.Errorf("opensearch incomplete search response (timed_out=false shards=%d/%d failed=%d)",
			shards.Successful, shards.Total, shards.Failed)
	}
	return nil
}

// SearchForTenant executes a parsed CFS boolean AST scoped to tenant at the OpenSearch query level.
func (s *OpenSearchStore) SearchForTenant(ctx context.Context, expr query.Expr, tenant string, page, size int) (int, []schema.AssetRecord, error) {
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
		"query":            wrapTenantESQuery(expr.ToESQuery(), tenant),
		"fields":           []map[string]any{{"field": "probed_at", "format": "strict_date_time"}},
		"sort":             []map[string]any{{"probed_at": "desc"}, {"port": "asc"}},
	}
	b, _ := json.Marshal(reqBody)
	respBytes, status, err := s.doReq(ctx, http.MethodPost, "/"+s.cfg.AssetIndex+"/_search", b, "application/json")
	if err != nil || status >= 300 {
		return 0, nil, fmt.Errorf("opensearch search (%d): %s %v", status, string(respBytes), err)
	}

	var raw struct {
		TimedOut bool          `json:"timed_out"`
		Shards   *esShardStats `json:"_shards"`
		Hits     *struct {
			Total any `json:"total"`
			Hits  []struct {
				Source json.RawMessage     `json:"_source"`
				Fields map[string][]string `json:"fields"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(respBytes, &raw); err != nil {
		return 0, nil, err
	}
	if cerr := checkSearchCompleteness(raw.TimedOut, raw.Shards); cerr != nil {
		return 0, nil, cerr
	}
	if raw.Hits == nil || raw.Hits.Hits == nil {
		return 0, nil, fmt.Errorf("opensearch malformed search response: missing hits envelope")
	}
	total := parseESTotal(raw.Hits.Total)
	out := make([]schema.AssetRecord, 0, len(raw.Hits.Hits))
	for _, h := range raw.Hits.Hits {
		rec, derr := decodeOpenSearchAssetHit(h.Source, h.Fields)
		if derr != nil {
			return 0, nil, derr
		}
		out = append(out, rec)
	}
	return total, out, nil
}

// SearchAfter executes deep cursor-based pagination (bypassing ES's 10,000-doc from+size ceiling)
// using a base64-encoded JSON sort cursor for Internet-scale exports via /api/v1/search/next.
func (s *OpenSearchStore) SearchAfter(ctx context.Context, expr query.Expr, size int, cursor string) (int, []schema.AssetRecord, string, error) {
	return s.SearchAfterForTenant(ctx, expr, "", size, cursor)
}

// SearchAfterForTenant executes deep cursor pagination scoped to tenant before sort/cursor generation.
func (s *OpenSearchStore) SearchAfterForTenant(ctx context.Context, expr query.Expr, tenant string, size int, cursor string) (int, []schema.AssetRecord, string, error) {
	if size <= 0 {
		size = 100
	}
	if size > 5000 {
		size = 5000
	}
	var sortVals []any
	if strings.TrimSpace(cursor) != "" {
		dec, err := base64.URLEncoding.DecodeString(strings.TrimSpace(cursor))
		if err != nil {
			return 0, nil, "", fmt.Errorf("%w: %v", ErrInvalidCursor, err)
		}
		jd := json.NewDecoder(bytes.NewReader(dec))
		jd.UseNumber()
		if err := jd.Decode(&sortVals); err != nil || len(sortVals) != 6 {
			return 0, nil, "", fmt.Errorf("%w: expected 6 sort values, got %d; restart pagination without next", ErrInvalidCursor, len(sortVals))
		}
	}
	total, _, out, lastSort, _, err := s.searchAfterPageWithPIT(ctx, expr, tenant, size, sortVals, "")
	if err != nil {
		return 0, nil, "", err
	}
	var nextCursor string
	if len(out) >= size && len(lastSort) > 0 {
		if sb, merr := json.Marshal(lastSort); merr == nil {
			nextCursor = base64.URLEncoding.EncodeToString(sb)
		}
	}
	return total, out, nextCursor, nil
}

// openPIT creates an OpenSearch Point-In-Time read snapshot and strictly verifies shard completeness (AP-03 / ST-04).
// All non-2xx responses, empty bodies, missing pit_id (including HTTP 200 {}), and partial-shard PITs
// fail closed so cross-page exports never claim completeness without a frozen point-in-time snapshot.
func (s *OpenSearchStore) openPIT(ctx context.Context) (string, error) {
	respBytes, status, err := s.doReq(ctx, http.MethodPost, "/"+s.cfg.AssetIndex+"/_search/point_in_time?keep_alive=2m", nil, "application/json")
	if err != nil {
		return "", fmt.Errorf("opensearch PIT request failed: %w", err)
	}
	if status < 200 || status >= 300 {
		return "", fmt.Errorf("opensearch PIT creation failed (%d): %s", status, truncateStr(string(respBytes), 256))
	}
	if len(bytes.TrimSpace(respBytes)) == 0 {
		return "", fmt.Errorf("opensearch PIT response body is empty")
	}
	var out struct {
		PitID  string        `json:"pit_id"`
		ID     string        `json:"id"`
		Shards *esShardStats `json:"_shards"`
		Error  any           `json:"error"`
	}
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return "", fmt.Errorf("opensearch PIT malformed response: %w", err)
	}
	if out.Error != nil {
		return "", fmt.Errorf("opensearch PIT creation error: %s", truncateStr(string(respBytes), 256))
	}
	pitID := strings.TrimSpace(out.PitID)
	if pitID == "" {
		pitID = strings.TrimSpace(out.ID)
	}
	if pitID == "" {
		return "", fmt.Errorf("opensearch PIT response missing pit_id")
	}
	if out.Shards != nil && (out.Shards.Total <= 0 || out.Shards.Failed > 0 || out.Shards.Successful < out.Shards.Total) {
		s.closePIT(pitID)
		return "", fmt.Errorf("opensearch PIT created with incomplete shards (%d/%d successful, %d failed)",
			out.Shards.Successful, out.Shards.Total, out.Shards.Failed)
	}
	return pitID, nil
}

func (s *OpenSearchStore) closePIT(pitID string) {
	if pitID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	body, _ := json.Marshal(map[string]any{"pit_id": []string{pitID}})
	_, _, _ = s.doReq(ctx, http.MethodDelete, "/_search/point_in_time", body, "application/json")
}

func (s *OpenSearchStore) searchAfterPageWithPIT(ctx context.Context, expr query.Expr, tenant string, size int, sortVals []any, pitID string) (int, bool, []schema.AssetRecord, []any, string, error) {
	if size <= 0 {
		size = 100
	}
	if size > 5000 {
		size = 5000
	}
	if expr == nil {
		expr, _ = query.Parse("")
	}
	// Sort strictly on mapped doc_values fields covering the full canonical AssetRecord.Key()
	// (including tenant so global multi-tenant queries never drop tied rows at page boundaries, AP-03).
	sortSpec := []map[string]any{
		{"probed_at": "desc"},
		{"ip": "asc"},
		{"port": "asc"},
		{"transport": "asc"},
		{"sni": "asc"},
		{"tenant": "asc"},
	}
	var searchAfter []any
	if len(sortVals) > 0 {
		searchAfter = sortVals
	}
	path := "/" + s.cfg.AssetIndex + "/_search"
	if pitID != "" {
		path = "/_search"
	}
	reqBody := map[string]any{
		"size":             size,
		"track_total_hits": true,
		"query":            wrapTenantESQuery(expr.ToESQuery(), tenant),
		"fields":           []map[string]any{{"field": "probed_at", "format": "strict_date_time"}},
		"sort":             sortSpec,
	}
	if len(searchAfter) > 0 {
		reqBody["search_after"] = searchAfter
	}
	if pitID != "" {
		reqBody["pit"] = map[string]any{"id": pitID, "keep_alive": "2m"}
	}
	b, _ := json.Marshal(reqBody)
	respBytes, status, err := s.doReq(ctx, http.MethodPost, path, b, "application/json")
	if err != nil || status >= 300 {
		if status == http.StatusBadRequest && len(searchAfter) > 0 {
			low := strings.ToLower(string(respBytes))
			if strings.Contains(low, "search_after") || strings.Contains(low, "sort") {
				return 0, false, nil, nil, pitID, fmt.Errorf("%w: %s", ErrInvalidCursor, string(respBytes))
			}
		}
		return 0, false, nil, nil, pitID, fmt.Errorf("opensearch search_after (%d): %s %v", status, string(respBytes), err)
	}
	var raw struct {
		PitID    string        `json:"pit_id"`
		TimedOut bool          `json:"timed_out"`
		Shards   *esShardStats `json:"_shards"`
		Hits     *struct {
			Total any `json:"total"`
			Hits  []struct {
				Source json.RawMessage     `json:"_source"`
				Fields map[string][]string `json:"fields"`
				Sort   []any               `json:"sort"`
			} `json:"hits"`
		} `json:"hits"`
	}
	dec := json.NewDecoder(bytes.NewReader(respBytes))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return 0, false, nil, nil, pitID, err
	}
	if raw.PitID != "" {
		pitID = raw.PitID
	}
	if cerr := checkSearchCompleteness(raw.TimedOut, raw.Shards); cerr != nil {
		return 0, false, nil, nil, pitID, cerr
	}
	if raw.Hits == nil || raw.Hits.Hits == nil {
		return 0, false, nil, nil, pitID, fmt.Errorf("opensearch malformed search_after response: missing hits envelope")
	}
	total, exact := parseESTotalExact(raw.Hits.Total)
	out := make([]schema.AssetRecord, 0, len(raw.Hits.Hits))
	var lastSort []any
	for i, h := range raw.Hits.Hits {
		rec, derr := decodeOpenSearchAssetHit(h.Source, h.Fields)
		if derr != nil {
			return 0, false, nil, nil, pitID, derr
		}
		out = append(out, rec)
		if i == len(raw.Hits.Hits)-1 && len(h.Sort) > 0 {
			lastSort = h.Sort
		}
	}
	if len(out) < size {
		lastSort = nil
	}
	return total, exact, out, lastSort, pitID, nil
}

// ScrollExport iterates over up to maxDocs matching assets using Point-In-Time + SearchAfter
// deep pagination and invokes fn for each record.
func (s *OpenSearchStore) ScrollExport(ctx context.Context, expr query.Expr, maxDocs int, fn func(schema.AssetRecord) error) error {
	return s.ScrollExportForTenant(ctx, expr, "", maxDocs, fn)
}

// ScrollExportForTenant iterates over up to maxDocs matching assets scoped to tenant against a
// frozen OpenSearch Point-In-Time (PIT) snapshot, failing closed on incomplete shards or truncation.
func (s *OpenSearchStore) ScrollExportForTenant(ctx context.Context, expr query.Expr, tenant string, maxDocs int, fn func(schema.AssetRecord) error) error {
	if maxDocs <= 0 {
		maxDocs = 100000
	}
	pitID, pitErr := s.openPIT(ctx)
	if pitErr != nil {
		return pitErr
	}
	defer func() { s.closePIT(pitID) }()

	var cursorSort []any
	emitted := 0
	expectedTotal := -1
	for emitted < maxDocs {
		batch := 2000
		if maxDocs-emitted < batch {
			batch = maxDocs - emitted
		}
		total, exact, docs, nextSort, newPitID, err := s.searchAfterPageWithPIT(ctx, expr, tenant, batch, cursorSort, pitID)
		if err != nil {
			return err
		}
		if newPitID != "" {
			pitID = newPitID
		}
		if expectedTotal < 0 && exact {
			expectedTotal = total
			if expectedTotal > maxDocs {
				expectedTotal = maxDocs
			}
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
		if len(nextSort) == 0 || len(docs) == 0 {
			break
		}
		cursorSort = nextSort
	}
	if expectedTotal > 0 && emitted < expectedTotal {
		return fmt.Errorf("opensearch export incomplete: exported %d of %d expected assets", emitted, expectedTotal)
	}
	return nil
}

// AssetHistory returns the latest chronological historical snapshots for an IP (and optional port).
func (s *OpenSearchStore) AssetHistory(ctx context.Context, ip string, port uint16, limit int) ([]schema.AssetRecord, error) {
	return s.AssetHistoryForTenant(ctx, ip, port, "", limit)
}

// AssetHistoryForTenant returns the latest limit chronological snapshots scoped to tenant.
// Queries descending with OpenSearch-normalized probed_at fields, verifies shard completeness,
// and reverses to chronological ascending order so long-lived assets always show recent history.
func (s *OpenSearchStore) AssetHistoryForTenant(ctx context.Context, ip string, port uint16, tenant string, limit int) ([]schema.AssetRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	must := []map[string]any{
		{"term": map[string]any{"ip": ip}},
	}
	if port > 0 {
		must = append(must, map[string]any{"term": map[string]any{"port": int(port)}})
	}
	if strings.TrimSpace(tenant) != "" {
		must = append(must, map[string]any{"term": map[string]any{"tenant": strings.TrimSpace(tenant)}})
	}
	reqBody := map[string]any{
		"size":   limit,
		"query":  map[string]any{"bool": map[string]any{"must": must}},
		"fields": []map[string]any{{"field": "probed_at", "format": "strict_date_time"}},
		"sort":   []map[string]any{{"probed_at": "desc"}},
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
		TimedOut bool          `json:"timed_out"`
		Shards   *esShardStats `json:"_shards"`
		Hits     *struct {
			Hits []struct {
				Source json.RawMessage     `json:"_source"`
				Fields map[string][]string `json:"fields"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(respBytes, &raw); err != nil {
		return nil, err
	}
	if cerr := checkSearchCompleteness(raw.TimedOut, raw.Shards); cerr != nil {
		return nil, cerr
	}
	if raw.Hits == nil {
		return nil, fmt.Errorf("opensearch malformed history response: missing hits envelope")
	}
	out := make([]schema.AssetRecord, 0, len(raw.Hits.Hits))
	for _, h := range raw.Hits.Hits {
		rec, derr := decodeOpenSearchAssetHit(h.Source, h.Fields)
		if derr != nil {
			return nil, derr
		}
		out = append(out, rec)
	}
	// Reverse newest-first search hits into chronological ascending order for timeline diffs.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// RecentEvents queries the cyberspace_events index in OpenSearch (optionally filtered by IP).
func (s *OpenSearchStore) RecentEvents(ctx context.Context, ipFilter string, limit int) ([]schema.AssetEvent, error) {
	return s.RecentEventsForTenant(ctx, ipFilter, "", limit)
}

// RecentEventsForTenant queries events scoped to tenant with shard completeness verification.
func (s *OpenSearchStore) RecentEventsForTenant(ctx context.Context, ipFilter, tenant string, limit int) ([]schema.AssetEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := map[string]any{"match_all": map[string]any{}}
	if strings.TrimSpace(ipFilter) != "" {
		q = map[string]any{"term": map[string]any{"ip": strings.TrimSpace(ipFilter)}}
	}
	reqBody := map[string]any{
		"size":   limit,
		"query":  wrapTenantESQuery(q, tenant),
		"fields": []map[string]any{{"field": "observed_at", "format": "strict_date_time"}},
		"sort":   []map[string]any{{"observed_at": "desc"}},
	}
	b, _ := json.Marshal(reqBody)
	respBytes, status, err := s.doReq(ctx, http.MethodPost, "/"+s.cfg.EventIndex+"/_search", b, "application/json")
	if err != nil || status >= 300 {
		return nil, fmt.Errorf("opensearch events (%d): %s %v", status, string(respBytes), err)
	}
	var raw struct {
		TimedOut bool          `json:"timed_out"`
		Shards   *esShardStats `json:"_shards"`
		Hits     *struct {
			Hits []struct {
				Source json.RawMessage     `json:"_source"`
				Fields map[string][]string `json:"fields"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(respBytes, &raw); err != nil {
		return nil, err
	}
	if cerr := checkSearchCompleteness(raw.TimedOut, raw.Shards); cerr != nil {
		return nil, cerr
	}
	if raw.Hits == nil {
		return nil, fmt.Errorf("opensearch malformed events response: missing hits envelope")
	}
	out := make([]schema.AssetEvent, 0, len(raw.Hits.Hits))
	for _, h := range raw.Hits.Hits {
		var ev schema.AssetEvent
		type evAlias schema.AssetEvent
		aux := struct {
			*evAlias
			ObservedAt json.RawMessage `json:"observed_at"`
		}{evAlias: (*evAlias)(&ev)}
		if uerr := json.Unmarshal(h.Source, &aux); uerr != nil {
			return nil, uerr
		}
		if vals := h.Fields["observed_at"]; len(vals) > 0 && strings.TrimSpace(vals[0]) != "" {
			if t, terr := parseOpenSearchTimeString(vals[0]); terr == nil {
				ev.ObservedAt = t
			}
		} else if len(bytes.TrimSpace(aux.ObservedAt)) > 0 {
			if t, terr := parseOpenSearchTime(aux.ObservedAt); terr == nil {
				ev.ObservedAt = t
			}
		}
		out = append(out, ev)
	}
	return out, nil
}

// AggregateStats computes native OpenSearch/ES terms aggregations over all indexed assets.
func (s *OpenSearchStore) AggregateStats(ctx context.Context) (map[string]any, error) {
	return s.AggregateStatsFiltered(ctx, nil)
}

// AggregateStatsFiltered computes native OpenSearch/ES terms aggregations scoped to expr (or all docs if nil).
func (s *OpenSearchStore) AggregateStatsFiltered(ctx context.Context, expr query.Expr) (map[string]any, error) {
	return s.AggregateStatsForTenant(ctx, expr, "")
}

// AggregateStatsForTenant computes OpenSearch terms and geo aggregations scoped to expr and tenant.
func (s *OpenSearchStore) AggregateStatsForTenant(ctx context.Context, expr query.Expr, tenant string) (map[string]any, error) {
	aggs := map[string]any{
		"protocols":       map[string]any{"terms": map[string]any{"field": "protocol", "size": 200}},
		"transports":      map[string]any{"terms": map[string]any{"field": "transport", "size": 10}},
		"products":        map[string]any{"terms": map[string]any{"field": "fingerprints.product.keyword", "size": 200}},
		"tls_lint":        map[string]any{"terms": map[string]any{"field": "tls.lint_warnings", "size": 50}},
		"tls_lint_errors": map[string]any{"terms": map[string]any{"field": "tls.lint_errors", "size": 50}},
		"risk_levels":     map[string]any{"terms": map[string]any{"field": "risk.level", "size": 10}},
		"cves":            map[string]any{"terms": map[string]any{"field": "vulns.cve", "size": 200}},
		"cloud_providers": map[string]any{"terms": map[string]any{"field": "geo.cloud_provider", "size": 50}},
		"countries":       map[string]any{"terms": map[string]any{"field": "geo.country", "size": 250}},
		"tcp_os":          map[string]any{"terms": map[string]any{"field": "tcp.os_guess", "size": 50}},
		"ports": map[string]any{
			"terms": map[string]any{"field": "port", "size": 200},
			"aggs": map[string]any{
				"top_proto": map[string]any{"terms": map[string]any{"field": "protocol", "size": 1}},
			},
		},
		"asns": map[string]any{
			"terms": map[string]any{"field": "geo.asn", "size": 100},
			"aggs": map[string]any{
				"top_org": map[string]any{"terms": map[string]any{"field": "geo.org.keyword", "size": 1}},
			},
		},
		"orgs": map[string]any{"terms": map[string]any{"field": "geo.org.keyword", "size": 100}},
		"geo_points": map[string]any{
			"filter": map[string]any{
				"bool": map[string]any{
					"must_not": []map[string]any{
						{"term": map[string]any{"geo.is_private": true}},
						{"term": map[string]any{"geo.country": "PRIVATE"}},
					},
				},
			},
			"aggs": map[string]any{
				"grid": map[string]any{
					"geohash_grid": map[string]any{"field": "geo.location", "precision": 4, "size": 200},
					"aggs": map[string]any{
						"centroid": map[string]any{"geo_centroid": map[string]any{"field": "geo.location"}},
						"sample": map[string]any{
							"top_hits": map[string]any{
								"size": 1,
								"_source": map[string]any{
									"includes": []string{"geo.country", "geo.region", "geo.city", "geo.accuracy_radius", "geo.is_private"},
								},
							},
						},
					},
				},
			},
		},
	}
	reqBody := map[string]any{
		"size":             0,
		"track_total_hits": true,
		"aggs":             aggs,
	}
	var baseQ map[string]any
	if expr != nil {
		baseQ = expr.ToESQuery()
	}
	if q := wrapTenantESQuery(baseQ, tenant); q != nil {
		reqBody["query"] = q
	}
	b, _ := json.Marshal(reqBody)
	respBytes, status, err := s.doReq(ctx, http.MethodPost, "/"+s.cfg.AssetIndex+"/_search", b, "application/json")
	if err != nil || status >= 300 {
		return nil, fmt.Errorf("opensearch aggs (%d): %s %v", status, string(respBytes), err)
	}
	var raw struct {
		TimedOut bool          `json:"timed_out"`
		Shards   *esShardStats `json:"_shards"`
		Hits     *struct {
			Total any `json:"total"`
		} `json:"hits"`
		Aggregations map[string]json.RawMessage `json:"aggregations"`
	}
	if err := json.Unmarshal(respBytes, &raw); err != nil {
		return nil, err
	}
	if cerr := checkSearchCompleteness(raw.TimedOut, raw.Shards); cerr != nil {
		return nil, cerr
	}
	if raw.Hits == nil && len(raw.Aggregations) == 0 {
		return nil, fmt.Errorf("opensearch malformed aggs response: missing hits and aggregations")
	}

	type termsBucket struct {
		Key      any `json:"key"`
		DocCount int `json:"doc_count"`
	}
	type termsAgg struct {
		Buckets []termsBucket `json:"buckets"`
	}
	toMap := func(name string) map[string]int {
		m := make(map[string]int)
		rawAgg, ok := raw.Aggregations[name]
		if !ok || len(rawAgg) == 0 {
			return m
		}
		var ta termsAgg
		if err := json.Unmarshal(rawAgg, &ta); err != nil {
			return m
		}
		for _, bk := range ta.Buckets {
			if k := aggKeyString(bk.Key); k != "" {
				m[k] = bk.DocCount
			}
		}
		return m
	}

	ports := make(map[string]int)
	portProtos := make(map[string]string)
	if rawAgg, ok := raw.Aggregations["ports"]; ok && len(rawAgg) > 0 {
		var pa struct {
			Buckets []struct {
				Key      any      `json:"key"`
				DocCount int      `json:"doc_count"`
				TopProto termsAgg `json:"top_proto"`
			} `json:"buckets"`
		}
		if err := json.Unmarshal(rawAgg, &pa); err == nil {
			for _, bk := range pa.Buckets {
				k := aggKeyString(bk.Key)
				if k == "" {
					continue
				}
				ports[k] = bk.DocCount
				if len(bk.TopProto.Buckets) > 0 {
					if proto := aggKeyString(bk.TopProto.Buckets[0].Key); proto != "" {
						portProtos[k] = proto
					}
				}
			}
		}
	}

	asns := make(map[string]int)
	asnOrgs := make(map[string]string)
	if rawAgg, ok := raw.Aggregations["asns"]; ok && len(rawAgg) > 0 {
		var aa struct {
			Buckets []struct {
				Key      any      `json:"key"`
				DocCount int      `json:"doc_count"`
				TopOrg   termsAgg `json:"top_org"`
			} `json:"buckets"`
		}
		if err := json.Unmarshal(rawAgg, &aa); err == nil {
			for _, bk := range aa.Buckets {
				k := aggKeyString(bk.Key)
				if k == "" {
					continue
				}
				asns[k] = bk.DocCount
				if len(bk.TopOrg.Buckets) > 0 {
					if org := aggKeyString(bk.TopOrg.Buckets[0].Key); org != "" {
						asnOrgs[k] = org
					}
				}
			}
		}
	}

	geoPoints := make([]schema.GeoCluster, 0)
	if rawAgg, ok := raw.Aggregations["geo_points"]; ok && len(rawAgg) > 0 {
		type geoGridBucket struct {
			DocCount int `json:"doc_count"`
			Centroid struct {
				Location *schema.GeoPoint `json:"location"`
			} `json:"centroid"`
			Sample struct {
				Hits struct {
					Hits []struct {
						Source struct {
							Geo *schema.GeoInfo `json:"geo"`
						} `json:"_source"`
					} `json:"hits"`
				} `json:"hits"`
			} `json:"sample"`
		}
		var ga struct {
			Grid struct {
				Buckets []geoGridBucket `json:"buckets"`
			} `json:"grid"`
		}
		if err := json.Unmarshal(rawAgg, &ga); err == nil {
			for _, bk := range ga.Grid.Buckets {
				if bk.DocCount <= 0 || bk.Centroid.Location == nil {
					continue
				}
				lat, lon := bk.Centroid.Location.Lat, bk.Centroid.Location.Lon
				if math.IsNaN(lat) || math.IsInf(lat, 0) || math.IsNaN(lon) || math.IsInf(lon, 0) ||
					lat < -90 || lat > 90 || lon < -180 || lon > 180 {
					continue
				}
				gc := schema.GeoCluster{
					Lat:       math.Round(lat*10000) / 10000,
					Lon:       math.Round(lon*10000) / 10000,
					Count:     bk.DocCount,
					Precision: "grid",
				}
				if len(bk.Sample.Hits.Hits) > 0 && bk.Sample.Hits.Hits[0].Source.Geo != nil {
					g := bk.Sample.Hits.Hits[0].Source.Geo
					if g.IsPrivate || strings.EqualFold(strings.TrimSpace(g.Country), "PRIVATE") {
						continue
					}
					gc.Country = strings.ToUpper(g.Country)
					gc.Region = g.Region
					gc.City = g.City
					if g.City != "" && (g.AccuracyRadius == 0 || g.AccuracyRadius < 1000) {
						gc.Precision = "city"
					} else if g.AccuracyRadius >= 1000 {
						gc.Precision = "country"
					}
				}
				geoPoints = append(geoPoints, gc)
			}
			sort.Slice(geoPoints, func(i, j int) bool {
				if geoPoints[i].Count != geoPoints[j].Count {
					return geoPoints[i].Count > geoPoints[j].Count
				}
				if geoPoints[i].Country != geoPoints[j].Country {
					return geoPoints[i].Country < geoPoints[j].Country
				}
				return geoPoints[i].City < geoPoints[j].City
			})
			if len(geoPoints) > 200 {
				geoPoints = geoPoints[:200]
			}
		}
	}

	tlsLint := toMap("tls_lint")
	for k, v := range toMap("tls_lint_errors") {
		tlsLint[k] += v
	}
	totalAssets := 0
	if raw.Hits != nil {
		totalAssets = parseESTotal(raw.Hits.Total)
	}
	return map[string]any{
		"backend":         "opensearch",
		"total_assets":    totalAssets,
		"protocols":       toMap("protocols"),
		"transports":      toMap("transports"),
		"products":        toMap("products"),
		"tls_lint":        tlsLint,
		"risk_levels":     toMap("risk_levels"),
		"cves":            toMap("cves"),
		"cloud_providers": toMap("cloud_providers"),
		"countries":       toMap("countries"),
		"tcp_os":          toMap("tcp_os"),
		"ports":           ports,
		"port_protos":     portProtos,
		"asns":            asns,
		"asn_orgs":        asnOrgs,
		"orgs":            toMap("orgs"),
		"geo_points":      geoPoints,
	}, nil
}

func aggKeyString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		if math.Trunc(t) == t {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case json.Number:
		return t.String()
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	default:
		return ""
	}
}

func parseESTotal(v any) int {
	n, _ := parseESTotalExact(v)
	return n
}

func parseESTotalExact(v any) (int, bool) {
	switch t := v.(type) {
	case float64:
		return int(t), true
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return int(n), true
		}
	case map[string]any:
		rel, _ := t["relation"].(string)
		exact := rel == "" || strings.EqualFold(rel, "eq")
		switch val := t["value"].(type) {
		case float64:
			return int(val), exact
		case json.Number:
			if n, err := val.Int64(); err == nil {
				return int(n), exact
			}
		}
	}
	return 0, false
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
