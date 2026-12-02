package control

import (
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/query"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/storage"
)

const (
	maxHistoryIPsInMem       = 20000
	maxHistoryPerIPSnapshots = 2048
)

func (s *SearchServer) appendHistoryLocked(rec schema.AssetRecord) {
	if s.history == nil {
		s.history = make(map[string][]schema.AssetRecord)
	}
	if _, exists := s.history[rec.IP]; !exists && len(s.history) >= maxHistoryIPsInMem {
		return
	}
	list := s.history[rec.IP]
	list = append(list, rec)
	if len(list) > maxHistoryPerIPSnapshots {
		list = list[len(list)-maxHistoryPerIPSnapshots:]
	}
	s.history[rec.IP] = list
}

// handleSearchNext implements cursor-based deep pagination (GET /api/v1/search/next)
// supporting q/qbase64, size (up to 5000), next (cursor), and optional fields projection
// (e.g. fields=host,ip,port,protocol,title,server,domain,country,asn,org,icp,jarm,ja4s,hassh,product).
func (s *SearchServer) handleSearchNext(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": true, "errmsg": "method not allowed"})
		return
	}
	q, err := extractQueryParam(r)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": true, "errmsg": err.Error()})
		return
	}
	expr, err := query.Parse(q)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": true, "errmsg": err.Error()})
		return
	}
	size, _ := strconv.Atoi(r.URL.Query().Get("size"))
	if size <= 0 {
		size = 100
	}
	if size > 5000 {
		size = 5000
	}
	cursor := strings.TrimSpace(r.URL.Query().Get("next"))
	fieldsParam := strings.TrimSpace(r.URL.Query().Get("fields"))
	var fields []string
	if fieldsParam != "" {
		for _, f := range strings.Split(fieldsParam, ",") {
			if f = strings.ToLower(strings.TrimSpace(f)); f != "" {
				fields = append(fields, f)
			}
		}
	}

	var total int
	var pageRecs []schema.AssetRecord
	var nextCursor string

	tenant := tenantFromRequest(r)
	if s.os != nil {
		// AP-01: Filter by tenant natively inside OpenSearch BEFORE sort_values / nextCursor generation.
		total, pageRecs, nextCursor, err = s.os.SearchAfterForTenant(r.Context(), expr, tenant, size, cursor)
		if err != nil {
			status := http.StatusBadGateway
			if errors.Is(err, storage.ErrInvalidCursor) {
				status = http.StatusBadRequest
			}
			writeJSONStatus(w, status, map[string]any{"error": true, "errmsg": err.Error()})
			return
		}
	} else {
		offset := 0
		if cursor != "" {
			if dec, derr := base64.URLEncoding.DecodeString(cursor); derr == nil {
				if v, verr := strconv.Atoi(string(dec)); verr == nil && v >= 0 {
					offset = v
				} else {
					writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": true, "errmsg": "invalid next cursor"})
					return
				}
			} else {
				writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": true, "errmsg": "invalid next cursor"})
				return
			}
		}
		assets := s.snapshotAssets()
		matched := make([]schema.AssetRecord, 0, min(len(assets), size))
		for i := range assets {
			if assetVisibleToTenant(&assets[i], tenant) && expr.Eval(&assets[i]) {
				matched = append(matched, assets[i])
			}
		}
		total = len(matched)
		if offset < total {
			end := offset + size
			if end > total {
				end = total
			}
			pageRecs = matched[offset:end]
			if end < total {
				nextCursor = base64.URLEncoding.EncodeToString([]byte(strconv.Itoa(end)))
			}
		}
	}

	if len(fields) > 0 {
		rows := make([][]string, 0, len(pageRecs))
		for i := range pageRecs {
			rows = append(rows, projectAssetRow(&pageRecs[i], fields))
		}
		writeJSON(w, map[string]any{
			"error":   false,
			"query":   q,
			"size":    total,
			"next":    nextCursor,
			"fields":  fields,
			"results": rows,
		})
		return
	}

	if pageRecs == nil {
		pageRecs = make([]schema.AssetRecord, 0)
	}
	writeJSON(w, map[string]any{
		"error":   false,
		"query":   q,
		"size":    total,
		"next":    nextCursor,
		"results": pageRecs,
	})
}

func projectAssetRow(a *schema.AssetRecord, fields []string) []string {
	row := make([]string, len(fields))
	for i, f := range fields {
		switch f {
		case "host":
			if a.SNI != "" {
				row[i] = net.JoinHostPort(a.SNI, strconv.Itoa(int(a.Port)))
			} else {
				row[i] = net.JoinHostPort(a.IP, strconv.Itoa(int(a.Port)))
			}
		case "ip":
			row[i] = a.IP
		case "port":
			row[i] = strconv.Itoa(int(a.Port))
		case "protocol", "proto":
			row[i] = a.Protocol
		case "transport":
			row[i] = a.Transport
		case "domain", "sni":
			row[i] = a.SNI
		case "banner":
			row[i] = a.Banner
		case "title":
			if a.HTTP != nil {
				row[i] = a.HTTP.Title
			}
		case "server":
			if a.HTTP != nil {
				row[i] = a.HTTP.Server
			}
		case "status_code", "status":
			if a.HTTP != nil {
				row[i] = strconv.Itoa(a.HTTP.StatusCode)
			}
		case "icp":
			if a.HTTP != nil {
				row[i] = a.HTTP.ICP
			}
		case "icon_hash":
			if a.HTTP != nil {
				row[i] = a.HTTP.FaviconHash
			}
		case "icon_phash":
			if a.HTTP != nil {
				row[i] = a.HTTP.FaviconPHash
			}
		case "dom_simhash":
			if a.HTTP != nil {
				row[i] = a.HTTP.DOMSimHash
			}
		case "jarm":
			if a.TLS != nil {
				row[i] = a.TLS.JARM
			}
		case "ja4s":
			if a.TLS != nil {
				row[i] = a.TLS.JA4S
			}
		case "cert_sha256":
			if a.TLS != nil {
				row[i] = a.TLS.CertSHA256
			}
		case "hassh":
			if a.SSH != nil {
				row[i] = a.SSH.HASSH
			}
		case "country":
			if a.Geo != nil {
				row[i] = a.Geo.Country
			}
		case "city":
			if a.Geo != nil {
				row[i] = a.Geo.City
			}
		case "asn":
			if a.Geo != nil {
				row[i] = a.Geo.ASN
			}
		case "org":
			if a.Geo != nil {
				row[i] = a.Geo.Org
			}
		case "cloud":
			if a.Geo != nil {
				row[i] = a.Geo.CloudProvider
			}
		case "product", "app":
			var ps []string
			for _, fp := range a.Fingerprints {
				ps = append(ps, fp.Product)
			}
			row[i] = strings.Join(ps, ",")
		case "cve":
			var cs []string
			for _, v := range a.Vulns {
				cs = append(cs, v.CVE)
			}
			row[i] = strings.Join(cs, ",")
		case "risk":
			if a.Risk != nil {
				row[i] = a.Risk.Level
			}
		case "risk_score":
			if a.Risk != nil {
				row[i] = strconv.Itoa(a.Risk.Score)
			}
		case "lastupdatetime", "probed_at":
			if !a.ProbedAt.IsZero() {
				row[i] = a.ProbedAt.UTC().Format("2006-01-02 15:04:05")
			}
		}
	}
	return row
}

// handleHistory returns Censys/Shodan-style chronological asset snapshots and consecutive
// field-level diffs for GET /api/v1/history/{ip}[?port=443&limit=100].
func (s *SearchServer) handleHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	rawIP := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v1/history/"))
	addr, err := netip.ParseAddr(rawIP)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "invalid ip in /api/v1/history/{ip}"})
		return
	}
	ip := addr.Unmap().String()

	var portFilter uint16
	if ps := strings.TrimSpace(r.URL.Query().Get("port")); ps != "" {
		p, perr := strconv.Atoi(ps)
		if perr != nil || p < 1 || p > 65535 {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "invalid port filter"})
			return
		}
		portFilter = uint16(p)
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}

	tenant := tenantFromRequest(r)
	snapshots := make([]schema.AssetRecord, 0)
	if s.os != nil {
		snapshots, err = s.os.AssetHistoryForTenant(r.Context(), ip, portFilter, tenant, limit)
		if err != nil {
			writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		if snapshots == nil {
			snapshots = make([]schema.AssetRecord, 0)
		}
	} else {
		s.mu.RLock()
		raw := s.history[ip]
		for i := range raw {
			if (portFilter == 0 || raw[i].Port == portFilter) && assetVisibleToTenant(&raw[i], tenant) {
				snapshots = append(snapshots, raw[i])
			}
		}
		s.mu.RUnlock()
		sort.SliceStable(snapshots, func(i, j int) bool {
			return snapshots[i].ProbedAt.Before(snapshots[j].ProbedAt)
		})
		if len(snapshots) > limit {
			snapshots = snapshots[len(snapshots)-limit:]
		}
	}

	type diffEntry struct {
		AssetKey string                `json:"asset_key"`
		From     string                `json:"from"`
		To       string                `json:"to"`
		Changes  []storage.FieldChange `json:"changes"`
	}
	lastByKey := make(map[string]*schema.AssetRecord)
	diffs := make([]diffEntry, 0)
	for i := range snapshots {
		cur := &snapshots[i]
		key := cur.Key()
		if prev, ok := lastByKey[key]; ok {
			if ch := storage.DiffAssets(prev, cur); len(ch) > 0 {
				diffs = append(diffs, diffEntry{
					AssetKey: key,
					From:     prev.ProbedAt.UTC().Format(time.RFC3339),
					To:       cur.ProbedAt.UTC().Format(time.RFC3339),
					Changes:  ch,
				})
			}
		}
		lastByKey[key] = cur
	}

	writeJSON(w, map[string]any{
		"ip":        ip,
		"port":      portFilter,
		"count":     len(snapshots),
		"snapshots": snapshots,
		"diffs":     diffs,
	})
}
