package enricher

import (
	"net/netip"
	"sync"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

const (
	maxTrackedSubnets          = 50000
	middleboxFakeIPThreshold   = 8  // >= 8 distinct fake/tarpit IPs in a /24 flags subnet middlebox
	middleboxUniformPortThresh = 16 // >= 16 distinct IPs in a /24 answering blank on same port
)

type subnetStats struct {
	fakeIPs        map[uint8]struct{}
	blankPortIPs   map[uint16]map[uint8]struct{}
	middleboxAlert bool
}

// MiddleboxFilter performs /24 IPv4 statistical SYN-proxy, firewall-spoofing, and tarpit detection
// (IMC '21 / LZR methodology) in bounded memory so spoofed ISP/cloud middleboxes don't pollute indices.
type MiddleboxFilter struct {
	mu      sync.Mutex
	subnets map[uint32]*subnetStats // IPv4 /24 prefix key (addr >> 8) -> stats
}

// NewMiddleboxFilter creates a bounded /24 statistical middlebox detector.
func NewMiddleboxFilter() *MiddleboxFilter {
	return &MiddleboxFilter{
		subnets: make(map[uint32]*subnetStats, 1024),
	}
}

// Observe inspects rec, updates its IPv4 /24 statistics, and tags rec with "middlebox_slash24_suspect"
// (setting SuspectFake=true if empty/unknown) when the /24 displays statistically anomalous spoofing.
func (f *MiddleboxFilter) Observe(rec *schema.AssetRecord) bool {
	if f == nil || rec == nil || rec.Transport != "tcp" {
		return false
	}
	addr, err := netip.ParseAddr(rec.IP)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return false
	}
	b := addr.As4()
	slash24 := (uint32(b[0]) << 16) | (uint32(b[1]) << 8) | uint32(b[2])
	hostOctet := b[3]

	isBlankUnknown := rec.Protocol == "unknown" && rec.Banner == "" && rec.HTTP == nil && rec.TLS == nil
	isFakeOrTarpit := rec.SuspectFake || (rec.TCP != nil && rec.TCP.IsTarpit)

	f.mu.Lock()
	st := f.subnets[slash24]
	if st == nil {
		if len(f.subnets) >= maxTrackedSubnets {
			evict := maxTrackedSubnets / 4
			for k := range f.subnets {
				delete(f.subnets, k)
				evict--
				if evict <= 0 {
					break
				}
			}
		}
		st = &subnetStats{
			fakeIPs:      make(map[uint8]struct{}),
			blankPortIPs: make(map[uint16]map[uint8]struct{}),
		}
		f.subnets[slash24] = st
	}

	if isFakeOrTarpit {
		st.fakeIPs[hostOctet] = struct{}{}
		if len(st.fakeIPs) >= middleboxFakeIPThreshold {
			st.middleboxAlert = true
		}
	}
	if isBlankUnknown {
		pm := st.blankPortIPs[rec.Port]
		if pm == nil && len(st.blankPortIPs) < 64 {
			pm = make(map[uint8]struct{})
			st.blankPortIPs[rec.Port] = pm
		}
		if pm != nil {
			pm[hostOctet] = struct{}{}
			if len(pm) >= middleboxUniformPortThresh {
				st.middleboxAlert = true
			}
		}
	}
	flagged := st.middleboxAlert && (isBlankUnknown || isFakeOrTarpit)
	f.mu.Unlock()

	if flagged {
		rec.SuspectFake = true
		rec.Tags = appendUnique(rec.Tags, "middlebox_slash24_suspect")
	}
	return flagged
}
