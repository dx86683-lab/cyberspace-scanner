package control

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/cpegen"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/graph"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/query"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/vuln"
)

// ExcludeEntry tracks a runtime opt-out CIDR/IP added via POST /api/v1/excludes.
type ExcludeEntry struct {
	CIDR    string    `json:"cidr"`
	Reason  string    `json:"reason,omitempty"`
	AddedAt time.Time `json:"added_at"`
}

func (s *SearchServer) rebuildDynamicExcludesLocked() error {
	specs := make([]string, 0, len(s.dynExcludeList))
	for _, e := range s.dynExcludeList {
		specs = append(specs, e.CIDR)
	}
	el, err := netengine.NewExcludeList(specs)
	if err != nil {
		return err
	}
	s.dynExcludes.Store(el)
	return nil
}

// handleExcludes manages live opt-out exclusions (GET/POST/DELETE /api/v1/excludes) without restart.
func (s *SearchServer) handleExcludes(w http.ResponseWriter, r *http.Request) {
	if tenantFromRequest(r) != "" {
		writeJSONStatus(w, http.StatusForbidden, map[string]any{"error": "forbidden: global excludes are restricted to cluster-global principals"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		list := append([]ExcludeEntry(nil), s.dynExcludeList...)
		s.mu.RUnlock()
		writeJSON(w, map[string]any{"total": len(list), "excludes": list})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBodyBytes)
		var req struct {
			CIDR   string `json:"cidr"`
			Reason string `json:"reason"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		cidr := strings.TrimSpace(req.CIDR)
		if cidr == "" {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "cidr is required"})
			return
		}
		// Validate syntax before mutating state.
		if _, err := netengine.NewExcludeList([]string{cidr}); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		entry := ExcludeEntry{CIDR: cidr, Reason: strings.TrimSpace(req.Reason), AddedAt: time.Now().UTC()}
		s.mu.Lock()
		dup := false
		for i := range s.dynExcludeList {
			if s.dynExcludeList[i].CIDR == cidr {
				s.dynExcludeList[i].Reason = entry.Reason
				dup = true
				break
			}
		}
		if !dup {
			s.dynExcludeList = append(s.dynExcludeList, entry)
		}
		err := s.rebuildDynamicExcludesLocked()
		s.mu.Unlock()
		if err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		s.saveState()
		writeJSONStatus(w, http.StatusCreated, entry)
	case http.MethodDelete:
		cidr := strings.TrimSpace(r.URL.Query().Get("cidr"))
		if cidr == "" {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "query parameter cidr is required"})
			return
		}
		s.mu.Lock()
		found := false
		next := make([]ExcludeEntry, 0, len(s.dynExcludeList))
		for _, e := range s.dynExcludeList {
			if e.CIDR == cidr {
				found = true
				continue
			}
			next = append(next, e)
		}
		if found {
			s.dynExcludeList = next
			_ = s.rebuildDynamicExcludesLocked()
		}
		s.mu.Unlock()
		if !found {
			writeJSONStatus(w, http.StatusNotFound, map[string]any{"error": "exclude entry not found"})
			return
		}
		s.saveState()
		writeJSON(w, map[string]any{"deleted": cidr})
	default:
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (s *SearchServer) buildEntityGraph(r *http.Request) (*graph.EntityGraph, error) {
	tenant := tenantFromRequest(r)
	if s.os != nil {
		expr, _ := query.Parse("")
		_, res, err := s.os.SearchForTenant(r.Context(), expr, tenant, 1, 5000)
		if err != nil {
			return nil, err
		}
		return graph.BuildEntityGraph(res), nil
	}
	if tenant != "" {
		return graph.BuildEntityGraph(s.snapshotAssetsForTenant(tenant)), nil
	}
	// Reuse cached EntityGraph built alongside snapshotAssets() in O(1).
	_ = s.snapshotAssets()
	s.mu.RLock()
	g := s.entityGraph
	s.mu.RUnlock()
	if g == nil {
		return graph.BuildEntityGraph(nil), nil
	}
	return g, nil
}

// handleEntity returns an IDF-weighted multi-modal organization/entity cluster by ID (GET /api/v1/entity/{id}).
func (s *SearchServer) handleEntity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	entID := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v1/entity/"))
	if entID == "" {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "missing entity_id in /api/v1/entity/{id}"})
		return
	}
	g, err := s.buildEntityGraph(r)
	if err != nil {
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	cl, ok := g.Clusters[entID]
	if !ok {
		writeJSONStatus(w, http.StatusNotFound, map[string]any{"error": "entity cluster not found", "entity_id": entID})
		return
	}
	writeJSON(w, cl)
}

// handleGraphPivot returns IDF-weighted attribution pivots & linked entity cluster for an IP or attribute
// (GET /api/v1/graph/pivot?ip=1.2.3.4  or  ?attr=spki:<hex>  or  ?attr=icp:...).
func (s *SearchServer) handleGraphPivot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	attr := strings.TrimSpace(r.URL.Query().Get("attr"))
	if ip == "" && attr == "" {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "query parameter ip or attr is required"})
		return
	}
	g, err := s.buildEntityGraph(r)
	if err != nil {
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	if attr != "" {
		writeJSON(w, g.PivotByAttr(attr))
		return
	}
	writeJSON(w, g.PivotByIP(ip))
}

// VantageDiscrepancy reports a divergence observed for the same service across distinct scanner vantage points
// (Wan et al. IMC '20 vantage-point bias / geo-blocking / firewall asymmetry analysis).
type VantageDiscrepancy struct {
	Port      uint16            `json:"port"`
	Transport string            `json:"transport"`
	Field     string            `json:"field"`
	ByVantage map[string]string `json:"by_vantage"`
}

// handleVantageDiff compares recorded observations of an IP across distinct vantage_id nodes
// (GET /api/v1/vantages/diff?ip=1.2.3.4).
func (s *SearchServer) handleVantageDiff(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	rawIP := strings.TrimSpace(r.URL.Query().Get("ip"))
	addr, err := netip.ParseAddr(rawIP)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "valid query parameter ip is required"})
		return
	}
	ip := addr.Unmap().String()

	tenant := tenantFromRequest(r)
	var snaps []schema.AssetRecord
	if s.os != nil {
		h, herr := s.os.AssetHistoryForTenant(r.Context(), ip, 0, tenant, 500)
		if herr != nil {
			writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": herr.Error()})
			return
		}
		snaps = h
	} else {
		s.mu.RLock()
		for i := range s.history[ip] {
			if assetVisibleToTenant(&s.history[ip][i], tenant) {
				snaps = append(snaps, s.history[ip][i])
			}
		}
		s.mu.RUnlock()
	}

	// Keep the latest snapshot per (vantage_id, port, transport).
	type svcKey struct {
		port      uint16
		transport string
	}
	byVantage := make(map[string]map[svcKey]schema.AssetRecord)
	allServices := make(map[svcKey]bool)
	for i := range snaps {
		sn := snaps[i]
		vid := strings.TrimSpace(sn.VantageID)
		if vid == "" {
			vid = "default"
		}
		tr := sn.Transport
		if tr == "" {
			tr = "tcp"
		}
		sk := svcKey{port: sn.Port, transport: tr}
		allServices[sk] = true
		if byVantage[vid] == nil {
			byVantage[vid] = make(map[svcKey]schema.AssetRecord)
		}
		prev, exists := byVantage[vid][sk]
		if !exists || !sn.ProbedAt.Before(prev.ProbedAt) {
			byVantage[vid][sk] = sn
		}
	}

	vantages := make([]string, 0, len(byVantage))
	for v := range byVantage {
		vantages = append(vantages, v)
	}
	sort.Strings(vantages)

	svcList := make([]svcKey, 0, len(allServices))
	for sk := range allServices {
		svcList = append(svcList, sk)
	}
	sort.Slice(svcList, func(i, j int) bool {
		if svcList[i].port != svcList[j].port {
			return svcList[i].port < svcList[j].port
		}
		return svcList[i].transport < svcList[j].transport
	})

	var diffs []VantageDiscrepancy
	if len(vantages) >= 2 {
		checkField := func(sk svcKey, field string, extract func(schema.AssetRecord, bool) string) {
			vals := make(map[string]string, len(vantages))
			distinct := make(map[string]bool)
			for _, v := range vantages {
				rec, ok := byVantage[v][sk]
				val := extract(rec, ok)
				vals[v] = val
				distinct[val] = true
			}
			if len(distinct) > 1 {
				diffs = append(diffs, VantageDiscrepancy{
					Port:      sk.port,
					Transport: sk.transport,
					Field:     field,
					ByVantage: vals,
				})
			}
		}
		for _, sk := range svcList {
			checkField(sk, "reachability", func(_ schema.AssetRecord, ok bool) string {
				if ok {
					return "open"
				}
				return "unobserved"
			})
			checkField(sk, "protocol", func(r schema.AssetRecord, ok bool) string {
				if !ok {
					return "-"
				}
				return r.Protocol
			})
			checkField(sk, "tls_cert_sha256", func(r schema.AssetRecord, ok bool) string {
				if !ok || r.TLS == nil {
					return "-"
				}
				return r.TLS.CertSHA256
			})
			checkField(sk, "http_status", func(r schema.AssetRecord, ok bool) string {
				if !ok || r.HTTP == nil {
					return "-"
				}
				return fmt.Sprintf("%d", r.HTTP.StatusCode)
			})
		}
	}

	writeJSON(w, map[string]any{
		"ip":            ip,
		"vantages":      vantages,
		"vantage_count": len(vantages),
		"consistent":    len(diffs) == 0,
		"discrepancies": diffs,
	})
}

// handleVulnSummary summarizes CVE & CISA KEV posture across indexed assets (GET /api/v1/vulns/summary).
func (s *SearchServer) handleVulnSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	tenant := tenantFromRequest(r)
	var assets []schema.AssetRecord
	if s.os != nil {
		expr, _ := query.Parse("")
		_, res, err := s.os.SearchForTenant(r.Context(), expr, tenant, 1, 5000)
		if err != nil {
			writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		assets = res
	} else {
		assets = s.snapshotAssetsForTenant(tenant)
	}

	kevAssets := 0
	totalVulns := 0
	kevCVEs := make(map[string]int)
	allCVEs := make(map[string]int)
	for i := range assets {
		hasKEV := false
		for _, v := range assets[i].Vulns {
			totalVulns++
			allCVEs[v.CVE]++
			if v.KEV {
				hasKEV = true
				kevCVEs[v.CVE]++
			}
		}
		if hasKEV {
			kevAssets++
		}
	}
	writeJSON(w, map[string]any{
		"total_vulns":  totalVulns,
		"kev_assets":   kevAssets,
		"kev_cves":     kevCVEs,
		"all_cves":     allCVEs,
		"loaded_rules": vuln.RuleCount(),
		"kev_catalog":  vuln.KEVCount(),
	})
}

func (s *SearchServer) dslEngineRef() *dsl.Engine {
	if s.tm == nil {
		return nil
	}
	return s.tm.dslEngine
}

// handleCPELookup queries local fingerprint rules, CVE/KEV rules, indexed corpus counts,
// and optional NIST NVD API 2.0 metadata for a CPE 2.3 URI (GET /api/v1/cpe/lookup?cpe=...).
func (s *SearchServer) handleCPELookup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	rawCPE := strings.TrimSpace(r.URL.Query().Get("cpe"))
	if rawCPE == "" {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "query parameter cpe is required"})
		return
	}
	online := strings.EqualFold(r.URL.Query().Get("online"), "true")
	var corpus []schema.AssetRecord
	if s.os == nil {
		corpus = s.snapshotAssetsForTenant(tenantFromRequest(r))
	}
	res, err := cpegen.Lookup(r.Context(), rawCPE, s.dslEngineRef(), corpus, online, "")
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, res)
}

// handleCPEGenerate synthesizes and validates a CFS YAML fingerprint rule from a CPE 2.3 URI
// plus optional live sample fields or scanned corpus assets (POST /api/v1/cpe/generate).
func (s *SearchServer) handleCPEGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBodyBytes)
	var req cpegen.GenerateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if strings.TrimSpace(req.CPE) == "" {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "cpe is required"})
		return
	}
	if s.os == nil {
		req.CorpusAssets = s.snapshotAssetsForTenant(tenantFromRequest(r))
	}
	if s.tm != nil {
		s.tm.mu.RLock()
		req.AllowPrivate = s.tm.allowPrivate
		s.tm.mu.RUnlock()
	}
	res, err := cpegen.Generate(r.Context(), req, s.dslEngineRef())
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, res)
}
