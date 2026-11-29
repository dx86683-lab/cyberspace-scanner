package discovery

import (
	"net/netip"
	"sort"
	"strings"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// SeedHost describes a host's observed seed ports & network context (e.g. from a Top-100 seed scan)
// used by GPS-Lite to predict which of the remaining 65,535 ports are most likely open.
type SeedHost struct {
	IP        string
	ASN       string
	OpenPorts []uint16
}

// PredictedTarget is a single ranked (IP, Port) prediction emitted by GPSPredictor.
type PredictedTarget struct {
	IP    string  `json:"ip"`
	Port  uint16  `json:"port"`
	Score float64 `json:"score"`
}

// GPSPredictor implements a pure-Go SIGCOMM '22 GPS-Lite ("Global Port Scanning") predictive
// multi-port discovery model. Given historical or seed scan AssetRecords, it builds conditional
// probability tables across /24 neighborhoods, ASNs, and seed-port co-occurrences to predict
// high-yield non-standard services across all 65,535 ports under a strict packet budget.
type GPSPredictor struct {
	slash24Counts map[uint32]map[uint16]int
	slash24Hosts  map[uint32]int
	asnCounts     map[string]map[uint16]int
	asnHosts      map[string]int
	cooccurCounts map[uint16]map[uint16]int
	seedHostCount map[uint16]int
	globalCounts  map[uint16]int
	totalHosts    int
}

// NewGPSPredictor creates an empty GPS-Lite 65K port predictor.
func NewGPSPredictor() *GPSPredictor {
	return &GPSPredictor{
		slash24Counts: make(map[uint32]map[uint16]int),
		slash24Hosts:  make(map[uint32]int),
		asnCounts:     make(map[string]map[uint16]int),
		asnHosts:      make(map[string]int),
		cooccurCounts: make(map[uint16]map[uint16]int),
		seedHostCount: make(map[uint16]int),
		globalCounts:  make(map[uint16]int),
	}
}

func ipv4Slash24Key(ipStr string) (uint32, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return 0, false
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return 0, false
	}
	b := addr.As4()
	return (uint32(b[0]) << 16) | (uint32(b[1]) << 8) | uint32(b[2]), true
}

// Train ingests observed AssetRecords (skipping SuspectFake/tarpit noise) to learn conditional
// port co-occurrence, /24 neighborhood affinity, and ASN service distributions.
func (g *GPSPredictor) Train(records []schema.AssetRecord) {
	if g == nil || len(records) == 0 {
		return
	}
	type hostObs struct {
		ip    string
		asn   string
		ports map[uint16]struct{}
	}
	byIP := make(map[string]*hostObs)
	for i := range records {
		r := &records[i]
		if r.SuspectFake || (r.TCP != nil && r.TCP.IsTarpit) || r.Port == 0 {
			continue
		}
		h := byIP[r.IP]
		if h == nil {
			h = &hostObs{ip: r.IP, ports: make(map[uint16]struct{})}
			byIP[r.IP] = h
		}
		if h.asn == "" && r.Geo != nil && r.Geo.ASN != "" {
			h.asn = strings.ToUpper(strings.TrimSpace(r.Geo.ASN))
		}
		h.ports[r.Port] = struct{}{}
	}

	for _, h := range byIP {
		g.totalHosts++
		s24, has24 := ipv4Slash24Key(h.ip)
		if has24 {
			g.slash24Hosts[s24]++
			if g.slash24Counts[s24] == nil {
				g.slash24Counts[s24] = make(map[uint16]int)
			}
		}
		if h.asn != "" {
			g.asnHosts[h.asn]++
			if g.asnCounts[h.asn] == nil {
				g.asnCounts[h.asn] = make(map[uint16]int)
			}
		}

		portList := make([]uint16, 0, len(h.ports))
		for p := range h.ports {
			portList = append(portList, p)
			g.globalCounts[p]++
			g.seedHostCount[p]++
			if has24 {
				g.slash24Counts[s24][p]++
			}
			if h.asn != "" {
				g.asnCounts[h.asn][p]++
			}
		}

		// Conditional co-occurrence P(p2 | p1) across observed services on the same host.
		for _, p1 := range portList {
			cm := g.cooccurCounts[p1]
			if cm == nil {
				cm = make(map[uint16]int)
				g.cooccurCounts[p1] = cm
			}
			for _, p2 := range portList {
				if p1 != p2 {
					cm[p2]++
				}
			}
		}
	}
}

// PredictForHost ranks the top-budget unseen candidate ports for host using a smoothed mixture
// of /24 affinity, ASN distribution, seed-port co-occurrence, and global service prior.
func (g *GPSPredictor) PredictForHost(host SeedHost, budget int) []PredictedTarget {
	if g == nil || budget <= 0 || g.totalHosts == 0 {
		return nil
	}
	alreadyOpen := make(map[uint16]bool, len(host.OpenPorts))
	for _, p := range host.OpenPorts {
		alreadyOpen[p] = true
	}

	candSet := make(map[uint16]struct{})
	s24, has24 := ipv4Slash24Key(host.IP)
	if has24 {
		for p := range g.slash24Counts[s24] {
			if !alreadyOpen[p] {
				candSet[p] = struct{}{}
			}
		}
	}
	asn := strings.ToUpper(strings.TrimSpace(host.ASN))
	if asn != "" {
		for p := range g.asnCounts[asn] {
			if !alreadyOpen[p] {
				candSet[p] = struct{}{}
			}
		}
	}
	for _, sp := range host.OpenPorts {
		for p := range g.cooccurCounts[sp] {
			if !alreadyOpen[p] {
				candSet[p] = struct{}{}
			}
		}
	}
	// Include top global candidates if local/seed signals are sparse.
	if len(candSet) < budget {
		for p := range g.globalCounts {
			if !alreadyOpen[p] {
				candSet[p] = struct{}{}
			}
		}
	}

	const (
		wSlash24 = 0.45
		wASN     = 0.20
		wCooccur = 0.30
		wGlobal  = 0.05
	)
	out := make([]PredictedTarget, 0, len(candSet))
	for p := range candSet {
		var p24, pASN, pCo, pGlob float64
		if has24 && g.slash24Hosts[s24] > 0 {
			p24 = float64(g.slash24Counts[s24][p]) / float64(g.slash24Hosts[s24]+1)
		}
		if asn != "" && g.asnHosts[asn] > 0 {
			pASN = float64(g.asnCounts[asn][p]) / float64(g.asnHosts[asn]+2)
		}
		for _, sp := range host.OpenPorts {
			if denom := g.seedHostCount[sp]; denom > 0 {
				if v := float64(g.cooccurCounts[sp][p]) / float64(denom+1); v > pCo {
					pCo = v
				}
			}
		}
		pGlob = float64(g.globalCounts[p]) / float64(g.totalHosts+2)

		score := wSlash24*p24 + wASN*pASN + wCooccur*pCo + wGlobal*pGlob
		if score > 0 {
			out = append(out, PredictedTarget{IP: host.IP, Port: p, Score: score})
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Port < out[j].Port
	})
	if len(out) > budget {
		out = out[:budget]
	}
	return out
}

// PredictBatch allocates a global packet budget across many hosts, returning the globally highest
// predicted hit-rate (IP, Port) pairs first (SIGCOMM '22 GPS global budget optimization).
func (g *GPSPredictor) PredictBatch(hosts []SeedHost, perHostCap, totalBudget int) []PredictedTarget {
	if g == nil || len(hosts) == 0 || totalBudget <= 0 {
		return nil
	}
	if perHostCap <= 0 {
		perHostCap = 64
	}
	var all []PredictedTarget
	for _, h := range hosts {
		all = append(all, g.PredictForHost(h, perHostCap)...)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Score != all[j].Score {
			return all[i].Score > all[j].Score
		}
		if all[i].IP != all[j].IP {
			return all[i].IP < all[j].IP
		}
		return all[i].Port < all[j].Port
	})
	if len(all) > totalBudget {
		all = all[:totalBudget]
	}
	return all
}
