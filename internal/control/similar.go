package control

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/lsh"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/query"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// SimilarAssetResult pairs a matching asset with its exact Hamming distance.
type SimilarAssetResult struct {
	Distance int                `json:"distance"`
	Field    string             `json:"field"`
	Asset    schema.AssetRecord `json:"asset"`
}

func (s *SearchServer) indexAssetLSHLocked(rec *schema.AssetRecord) {
	if rec == nil || rec.HTTP == nil {
		return
	}
	if rec.HTTP.DOMSimHash != "" {
		if len(rec.HTTP.DOMSimHashBands) == 0 {
			rec.HTTP.DOMSimHashBands = lsh.Bands64(rec.HTTP.DOMSimHash)
		}
		if s.domLSH != nil {
			s.domLSH.Upsert(rec.Key(), rec.HTTP.DOMSimHash)
		}
	}
	if rec.HTTP.FaviconPHash != "" {
		if len(rec.HTTP.FaviconPHashBands) == 0 {
			rec.HTTP.FaviconPHashBands = lsh.Bands64(rec.HTTP.FaviconPHash)
		}
		if s.iconLSH != nil {
			s.iconLSH.Upsert(rec.Key(), rec.HTTP.FaviconPHash)
		}
	}
}

// handleSimilar implements O(1) Manku multi-band LSH fuzzy similarity lookup for DOM SimHash
// and Favicon perceptual dHash:
//   GET /api/v1/similar?dom_simhash=<16hex>&max_dist=6&limit=50
//   GET /api/v1/similar?icon_phash=<16hex>&max_dist=6&limit=50
//   GET /api/v1/similar?ip=<ip>&port=<port>&field=dom|icon&max_dist=6&limit=50
func (s *SearchServer) handleSimilar(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	q := r.URL.Query()
	domHash := strings.ToLower(strings.TrimSpace(q.Get("dom_simhash")))
	iconHash := strings.ToLower(strings.TrimSpace(q.Get("icon_phash")))
	field := strings.ToLower(strings.TrimSpace(q.Get("field")))

	// Convenience pivot by ip + port to look up its stored DOMSimHash / FaviconPHash.
	if domHash == "" && iconHash == "" && q.Get("ip") != "" {
		targetIP := strings.TrimSpace(q.Get("ip"))
		targetPort, _ := strconv.Atoi(q.Get("port"))
		assets := s.snapshotAssets()
		for i := range assets {
			if assets[i].IP == targetIP && (targetPort == 0 || int(assets[i].Port) == targetPort) && assets[i].HTTP != nil {
				if field == "icon" && assets[i].HTTP.FaviconPHash != "" {
					iconHash = assets[i].HTTP.FaviconPHash
					break
				}
				if assets[i].HTTP.DOMSimHash != "" && field != "icon" {
					domHash = assets[i].HTTP.DOMSimHash
					break
				}
				if assets[i].HTTP.FaviconPHash != "" {
					iconHash = assets[i].HTTP.FaviconPHash
					break
				}
			}
		}
	}

	targetField := "dom_simhash"
	targetHash := domHash
	if targetHash == "" && iconHash != "" {
		targetField = "icon_phash"
		targetHash = iconHash
	}
	if len(lsh.Bands64(targetHash)) == 0 {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"error": "valid 16-hex dom_simhash or icon_phash (or ip/port of a crawled web asset) is required",
		})
		return
	}

	maxDist, err := strconv.Atoi(q.Get("max_dist"))
	if err != nil || maxDist < 0 {
		maxDist = 6
	}
	if maxDist > 24 {
		maxDist = 24
	}
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil || limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}

	var results []SimilarAssetResult
	if s.os != nil {
		// Query OpenSearch via Manku pigeonhole band terms, then verify exact Hamming distance.
		qField := "similar_dom"
		if targetField == "icon_phash" {
			qField = "similar_icon"
		}
		expr, perr := query.Parse(qField + `="` + targetHash + `"`)
		if perr != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": perr.Error()})
			return
		}
		_, cands, serr := s.os.Search(r.Context(), expr, 1, limit*4)
		if serr != nil {
			writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": serr.Error()})
			return
		}
		for i := range cands {
			if cands[i].HTTP == nil {
				continue
			}
			candHash := cands[i].HTTP.DOMSimHash
			if targetField == "icon_phash" {
				candHash = cands[i].HTTP.FaviconPHash
			}
			d := lsh.HammingDistanceHex(targetHash, candHash)
			if d >= 0 && d <= maxDist {
				results = append(results, SimilarAssetResult{
					Distance: d,
					Field:    targetField,
					Asset:    cands[i],
				})
			}
		}
		sort.Slice(results, func(i, j int) bool {
			if results[i].Distance != results[j].Distance {
				return results[i].Distance < results[j].Distance
			}
			return results[i].Asset.Key() < results[j].Asset.Key()
		})
		if len(results) > limit {
			results = results[:limit]
		}
	} else {
		idx := s.domLSH
		if targetField == "icon_phash" {
			idx = s.iconLSH
		}
		matches := idx.Query(targetHash, maxDist, limit)
		s.mu.RLock()
		for _, m := range matches {
			if rec, ok := s.assetMap[m.Key]; ok {
				results = append(results, SimilarAssetResult{
					Distance: m.Distance,
					Field:    targetField,
					Asset:    rec,
				})
			}
		}
		s.mu.RUnlock()
	}

	writeJSON(w, map[string]any{
		"field":    targetField,
		"hash":     targetHash,
		"bands":    lsh.Bands64(targetHash),
		"max_dist": maxDist,
		"total":    len(results),
		"results":  results,
	})
}
