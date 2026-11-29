package graph

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"net"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/lsh"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// Shared public hosting/CDN suffixes excluded from SAN eTLD+1 attribution so unrelated tenants
// behind Cloudflare, AWS, Azure, Fastly, or Akamai are never falsely merged into one entity.
var sharedInfraDomains = map[string]bool{
	"cloudflare.net": true, "cloudflare.com": true, "cloudflaressl.com": true, "workers.dev": true,
	"amazonaws.com": true, "cloudfront.net": true, "azurewebsites.net": true, "azureedge.net": true,
	"googleusercontent.com": true, "appspot.com": true, "fastly.net": true, "akamaiedge.net": true,
	"akamaihd.net": true, "edgesuite.net": true, "aliyuncs.com": true, "myqcloud.com": true,
	"github.io": true, "vercel.app": true, "netlify.app": true, "herokuapp.com": true,
	"localhost": true, "localdomain": true,
}

// AttributeWeight describes a single pivot signal linking assets inside an entity cluster.
type AttributeWeight struct {
	Attr      string  `json:"attr"`
	Kind      string  `json:"kind"`
	BaseW     float64 `json:"base_weight"`
	DF        int     `json:"df"`
	IDF       float64 `json:"idf"`
	Score     float64 `json:"score"`
	SharedBy  int     `json:"shared_by"`
}

// EntityCluster represents a group of assets attributed to the same underlying organization/operator
// via IDF-weighted multi-modal signal correlation (ICP, SPKI, SSH HostKey, SMB Domain, SAN eTLD+1,
// Favicon pHash bands, DOM SimHash bands, and rare JARM stacks).
type EntityCluster struct {
	EntityID    string               `json:"entity_id"`
	Size        int                  `json:"size"`
	UniqueIPs   []string             `json:"unique_ips"`
	TopPivots   []AttributeWeight    `json:"top_pivots"`
	Assets      []schema.AssetRecord `json:"assets"`
}

// PivotResult is returned by GET /api/v1/graph/pivot.
type PivotResult struct {
	Seed       string            `json:"seed"`
	EntityID   string            `json:"entity_id,omitempty"`
	Pivots     []AttributeWeight `json:"pivots"`
	Cluster    *EntityCluster    `json:"cluster,omitempty"`
	TotalNodes int               `json:"total_nodes"`
}

type attrSpec struct {
	attr  string
	kind  string
	baseW float64
}

// ExtractAssetAttributes extracts all candidate attribution pivot attributes from rec.
func ExtractAssetAttributes(rec *schema.AssetRecord) []attrSpec {
	if rec == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []attrSpec
	add := func(kind, val string, w float64) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		key := kind + ":" + val
		if !seen[key] {
			seen[key] = true
			out = append(out, attrSpec{attr: key, kind: kind, baseW: w})
		}
	}

	if rec.HTTP != nil {
		if rec.HTTP.ICP != "" {
			add("icp", rec.HTTP.ICP, 10.0)
		}
		if rec.HTTP.FaviconHash != "" {
			add("icon_hash", rec.HTTP.FaviconHash, 5.5)
		}
		if rec.HTTP.FaviconPHash != "" {
			bands := rec.HTTP.FaviconPHashBands
			if len(bands) == 0 {
				bands = lsh.Bands64(rec.HTTP.FaviconPHash)
			}
			for _, b := range bands {
				add("icon_band", b, 3.5)
			}
		}
		if rec.HTTP.DOMSimHash != "" {
			bands := rec.HTTP.DOMSimHashBands
			if len(bands) == 0 {
				bands = lsh.Bands64(rec.HTTP.DOMSimHash)
			}
			for _, b := range bands {
				add("dom_band", b, 3.0)
			}
		}
	}

	if rec.TLS != nil {
		if rec.TLS.SPKISHA256 != "" {
			add("spki", strings.ToLower(rec.TLS.SPKISHA256), 8.5)
		}
		if rec.TLS.JARM != "" && rec.TLS.JARM != strings.Repeat("0", 62) {
			add("jarm", strings.ToLower(rec.TLS.JARM), 2.5)
		}
		for _, san := range rec.TLS.SANs {
			h := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(san), "*."))
			if h == "" || net.ParseIP(h) != nil || !strings.Contains(h, ".") {
				continue
			}
			if etld1, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil && etld1 != "" && !sharedInfraDomains[etld1] {
				add("san_etld", etld1, 6.5)
			}
		}
	}

	if rec.SSH != nil && rec.SSH.HostKeySHA256 != "" {
		add("ssh_key", rec.SSH.HostKeySHA256, 8.5)
	}
	if rec.SMB != nil {
		if rec.SMB.DNSDomain != "" {
			add("smb_domain", strings.ToLower(rec.SMB.DNSDomain), 7.5)
		} else if rec.SMB.NetBIOSDomain != "" && !strings.EqualFold(rec.SMB.NetBIOSDomain, "WORKGROUP") {
			add("smb_domain", strings.ToLower(rec.SMB.NetBIOSDomain), 6.0)
		}
	}
	return out
}

// EntityGraph holds the computed IDF-weighted entity clusters over a corpus of AssetRecords.
type EntityGraph struct {
	Assets     []schema.AssetRecord
	Clusters   map[string]*EntityCluster // entityID -> cluster
	KeyToEnt   map[string]string         // asset.Key() -> entityID
	IPToEnts   map[string][]string       // ip -> sorted unique entityIDs
	AttrToKeys map[string][]int          // attr -> asset indices
	AttrInfo   map[string]AttributeWeight
}

// BuildEntityGraph clusters assets using IDF-weighted multi-modal signal correlation with
// super-node suppression (any attribute shared by > max(50, 5% of corpus) is suppressed so
// default templates/CDNs never collapse the graph into a giant component).
func BuildEntityGraph(assets []schema.AssetRecord) *EntityGraph {
	n := len(assets)
	g := &EntityGraph{
		Assets:     assets,
		Clusters:   make(map[string]*EntityCluster),
		KeyToEnt:   make(map[string]string, n),
		IPToEnts:   make(map[string][]string),
		AttrToKeys: make(map[string][]int),
		AttrInfo:   make(map[string]AttributeWeight),
	}
	if n == 0 {
		return g
	}

	// Pass 1: Extract attributes & compute document frequency (DF).
	assetAttrs := make([][]attrSpec, n)
	baseW := make(map[string]float64)
	kindOf := make(map[string]string)
	for i := range assets {
		specs := ExtractAssetAttributes(&assets[i])
		assetAttrs[i] = specs
		for _, sp := range specs {
			g.AttrToKeys[sp.attr] = append(g.AttrToKeys[sp.attr], i)
			baseW[sp.attr] = sp.baseW
			kindOf[sp.attr] = sp.kind
		}
	}

	// Super-node cap: suppress overly generic boilerplate attributes on large corpora.
	superNodeCap := n / 20
	if superNodeCap < 50 {
		superNodeCap = 50
	}

	// Compute IDF & effective score for each attribute.
	// Strong identity pivots (ICP, TLS SPKI, SSH HostKey, AD Domain, SAN eTLD+1) use a floor
	// corpus size of 50 so small enterprise scans (2..20 assets) still attribute shared keys/ICPs,
	// while weak/generic signals (JARM, DOM/Icon bands) require genuine corpus rarity.
	const mergeThreshold = 4.5
	for attr, idxs := range g.AttrToKeys {
		df := len(idxs)
		kind := kindOf[attr]
		effN := float64(n)
		switch kind {
		case "icp", "spki", "ssh_key", "smb_domain", "san_etld":
			if effN < 50 {
				effN = 50
			}
		}
		idf := math.Log((effN + 2.0) / float64(df+1))
		if idf < 0.1 {
			idf = 0.1
		}
		sc := baseW[attr] * idf
		if df > superNodeCap && kind != "icp" && kind != "spki" && kind != "ssh_key" {
			sc = 0 // suppress generic super-node (e.g. default Nginx icon or common Cloudflare JARM)
		}
		g.AttrInfo[attr] = AttributeWeight{
			Attr:     attr,
			Kind:     kind,
			BaseW:    baseW[attr],
			DF:       df,
			IDF:      math.Round(idf*1000) / 1000,
			Score:    math.Round(sc*100) / 100,
			SharedBy: df,
		}
	}

	// Pass 2: Disjoint Set Union (Union-Find) across all high-confidence shared pivots
	// (plus same-IP co-location when two services share an IP).
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra != rb {
			if ra < rb {
				parent[rb] = ra
			} else {
				parent[ra] = rb
			}
		}
	}

	for attr, idxs := range g.AttrToKeys {
		if len(idxs) < 2 {
			continue
		}
		info := g.AttrInfo[attr]
		if info.Score < mergeThreshold {
			continue
		}
		first := idxs[0]
		for _, other := range idxs[1:] {
			union(first, other)
		}
	}

	// Group members by DSU root and assign deterministic EntityIDs.
	compMembers := make(map[int][]int)
	for i := 0; i < n; i++ {
		r := find(i)
		compMembers[r] = append(compMembers[r], i)
	}

	for _, members := range compMembers {
		keys := make([]string, len(members))
		ipSet := make(map[string]bool)
		pivotCount := make(map[string]int)
		clusterAssets := make([]schema.AssetRecord, 0, len(members))

		for idxPos, mIdx := range members {
			a := assets[mIdx]
			keys[idxPos] = a.Key()
			ipSet[a.IP] = true
			for _, sp := range assetAttrs[mIdx] {
				pivotCount[sp.attr]++
			}
			clusterAssets = append(clusterAssets, a)
		}
		sort.Strings(keys)
		h := sha256.Sum256([]byte(strings.Join(keys, "|")))
		entID := "ent-" + hex.EncodeToString(h[:6])

		uniqueIPs := make([]string, 0, len(ipSet))
		for ip := range ipSet {
			uniqueIPs = append(uniqueIPs, ip)
		}
		sort.Strings(uniqueIPs)

		var pivots []AttributeWeight
		for attr, cnt := range pivotCount {
			aw := g.AttrInfo[attr]
			aw.SharedBy = cnt
			if cnt >= 2 || aw.BaseW >= 6.5 {
				pivots = append(pivots, aw)
			}
		}
		sort.Slice(pivots, func(i, j int) bool {
			if pivots[i].Score != pivots[j].Score {
				return pivots[i].Score > pivots[j].Score
			}
			return pivots[i].Attr < pivots[j].Attr
		})
		if len(pivots) > 20 {
			pivots = pivots[:20]
		}

		for i := range clusterAssets {
			clusterAssets[i].EntityID = entID
			g.KeyToEnt[clusterAssets[i].Key()] = entID
		}
		for _, ip := range uniqueIPs {
			g.IPToEnts[ip] = append(g.IPToEnts[ip], entID)
		}
		g.Clusters[entID] = &EntityCluster{
			EntityID:  entID,
			Size:      len(clusterAssets),
			UniqueIPs: uniqueIPs,
			TopPivots: pivots,
			Assets:    clusterAssets,
		}
	}
	for ip := range g.IPToEnts {
		sort.Strings(g.IPToEnts[ip])
	}
	return g
}

// PivotByAttr returns all assets sharing a specific attribute (e.g. "spki:<hex>", "icp:...", "ssh_key:...").
func (g *EntityGraph) PivotByAttr(attr string) PivotResult {
	res := PivotResult{Seed: attr, TotalNodes: len(g.Assets)}
	if g == nil {
		return res
	}
	idxs := g.AttrToKeys[attr]
	if len(idxs) == 0 {
		// Try case-insensitive fallback
		low := strings.ToLower(attr)
		for k, v := range g.AttrToKeys {
			if strings.ToLower(k) == low {
				attr = k
				idxs = v
				break
			}
		}
	}
	if len(idxs) == 0 {
		return res
	}
	entID := g.KeyToEnt[g.Assets[idxs[0]].Key()]
	res.EntityID = entID
	if aw, ok := g.AttrInfo[attr]; ok {
		res.Pivots = []AttributeWeight{aw}
	}
	if cl := g.Clusters[entID]; cl != nil {
		res.Cluster = cl
	}
	return res
}

// PivotByIP returns the largest attributed entity cluster containing ip.
func (g *EntityGraph) PivotByIP(ip string) PivotResult {
	res := PivotResult{Seed: ip, TotalNodes: len(g.Assets)}
	if g == nil {
		return res
	}
	ents := g.IPToEnts[ip]
	if len(ents) == 0 {
		return res
	}
	var best *EntityCluster
	for _, eid := range ents {
		if cl := g.Clusters[eid]; cl != nil {
			if best == nil || cl.Size > best.Size {
				best = cl
			}
		}
	}
	if best != nil {
		res.EntityID = best.EntityID
		res.Pivots = best.TopPivots
		res.Cluster = best
	}
	return res
}
