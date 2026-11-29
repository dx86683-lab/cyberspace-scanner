package discovery

import (
	"context"
	"encoding/binary"
	"math"
	"net/netip"
	"sort"
	"sync"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
)

// ==================== 1. Gasser et al. (IMC '18) Aliased /64 Prefix Detector ====================

// OrthogonalNibbleProbes generates 16 deterministic /128 IPv6 probe addresses inside prefix64
// such that for EVERY hex nibble position j in [16..31] (the 64-bit IID), each probe k in 0..15
// uses a distinct hex nibble value (Latin-square / orthogonal coverage per Gasser et al. IMC '18).
// Any router responding to >= threshold (typically 12..16) of these 16 probes is an aliased /64.
func OrthogonalNibbleProbes(prefix64 netip.Prefix) []netip.Addr {
	if !prefix64.IsValid() {
		return nil
	}
	addr := prefix64.Addr()
	if !addr.Is6() {
		return nil
	}
	p64 := netip.PrefixFrom(addr, 64).Masked()
	base := p64.Addr().As16()
	// Deterministic prefix-dependent salt so probes are unpredictable to middleboxes.
	salt := binary.BigEndian.Uint64(base[0:8]) ^ 0x9e3779b97f4a7c15

	out := make([]netip.Addr, 16)
	for k := 0; k < 16; k++ {
		var b [16]byte
		copy(b[0:8], base[0:8])
		for nib := 0; nib < 16; nib++ {
			// Latin-square permutation: ((k + nib*3 + saltNibble) & 0x0f) visits all 16 hex digits once per nibble!
			shift := uint((nib * 4) % 60)
			saltNib := byte((salt >> shift) & 0x0f)
			val := byte((k + nib*3 + int(saltNib)) & 0x0f)
			byteIdx := 8 + nib/2
			if nib%2 == 0 {
				b[byteIdx] |= val << 4
			} else {
				b[byteIdx] |= val
			}
		}
		out[k] = netip.AddrFrom16(b)
	}
	return out
}

// AliasedPrefixDetector tests IPv6 /64 prefixes using Gasser's 16 orthogonal-nibble probes
// and records detected aliased prefixes in an O(depth) PrefixTrie for instant filtering.
type AliasedPrefixDetector struct {
	mu        sync.RWMutex
	threshold int
	aliased   *netengine.PrefixTrie
	checked   map[netip.Prefix]bool
}

// NewAliasedPrefixDetector creates an aliased /64 detector (default threshold: 12 of 16 probes alive).
func NewAliasedPrefixDetector(threshold int) *AliasedPrefixDetector {
	if threshold <= 0 || threshold > 16 {
		threshold = 12
	}
	return &AliasedPrefixDetector{
		threshold: threshold,
		aliased:   netengine.NewPrefixTrie(),
		checked:   make(map[netip.Prefix]bool),
	}
}

// CheckPrefix probes the 16 orthogonal IIDs of prefix64 using probeFn and returns true if aliased.
func (d *AliasedPrefixDetector) CheckPrefix(ctx context.Context, prefix64 netip.Prefix, probeFn func(context.Context, netip.Addr) bool) bool {
	if !prefix64.IsValid() || !prefix64.Addr().Is6() {
		return false
	}
	p64 := netip.PrefixFrom(prefix64.Addr(), 64).Masked()
	d.mu.RLock()
	if res, ok := d.checked[p64]; ok {
		d.mu.RUnlock()
		return res
	}
	d.mu.RUnlock()

	probes := OrthogonalNibbleProbes(p64)
	alive := 0
	for i, a := range probes {
		if ctx.Err() != nil {
			return false
		}
		if probeFn(ctx, a) {
			alive++
		}
		// Early exit once threshold is reached or impossible to reach.
		if alive >= d.threshold {
			break
		}
		remaining := len(probes) - 1 - i
		if alive+remaining < d.threshold {
			break
		}
	}
	isAliased := alive >= d.threshold
	d.mu.Lock()
	d.checked[p64] = isAliased
	if isAliased {
		d.aliased.Insert(p64)
	}
	d.mu.Unlock()
	return isAliased
}

// IsAliased checks in O(64) via PrefixTrie whether addr falls inside a confirmed aliased /64 prefix.
func (d *AliasedPrefixDetector) IsAliased(addr netip.Addr) bool {
	if d == nil {
		return false
	}
	d.mu.RLock()
	ok := d.aliased.Contains(addr)
	d.mu.RUnlock()
	return ok
}

// ==================== 2. XMap-Style Structured IPv6 IID Target Generator ====================

// commonStructuredIIDs encodes the highest-yield Internet IPv6 interface identifiers observed
// in XMap / IPv6 Hitlist measurements (low sequential, gateway, service-port-encoded, VIP patterns).
var commonStructuredIIDs = []uint64{
	1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 20, 25, 50, 53, 80, 100, 123, 254, 443,
	0x100, 0x101, 0x443, 0x8080, 0x8443, 0x1000, 0x2000, 0xffff,
	0x0000000100000001, 0x0000000000010001, 0x00000000deadbeef,
}

// GenerateStructuredIPv6Targets expands an IPv6 prefix (/48../128) into high-density structured
// target addresses capped at maxTargets, honoring ExcludeList via O(depth) Radix Trie.
func GenerateStructuredIPv6Targets(prefix netip.Prefix, maxTargets int, exclude *netengine.ExcludeList) []netip.Addr {
	if !prefix.IsValid() || !prefix.Addr().Is6() || maxTargets <= 0 {
		return nil
	}
	p := prefix.Masked()
	bits := p.Bits()
	if bits == 128 {
		a := p.Addr()
		if exclude != nil && exclude.Contains(a) {
			return nil
		}
		return []netip.Addr{a}
	}

	base := p.Addr().As16()
	var out []netip.Addr
	seen := make(map[netip.Addr]struct{})
	add := func(b [16]byte) bool {
		a := netip.AddrFrom16(b)
		if !p.Contains(a) {
			return false
		}
		if _, dup := seen[a]; dup {
			return false
		}
		if exclude != nil && exclude.Contains(a) {
			return false
		}
		seen[a] = struct{}{}
		out = append(out, a)
		return len(out) >= maxTargets
	}

	if bits >= 64 {
		// Emit structured IIDs directly under this /64..127 prefix.
		for _, iid := range commonStructuredIIDs {
			b := base
			curLo := binary.BigEndian.Uint64(b[8:16])
			binary.BigEndian.PutUint64(b[8:16], curLo|iid)
			if add(b) {
				return out
			}
		}
		return out
	}

	// For broader /48../63 allocations, walk low subnet IDs (0, 1, 2, ..., 0x10, 0x100) × top structured IIDs.
	subnetIDs := []uint16{0, 1, 2, 3, 4, 5, 8, 10, 16, 32, 64, 100, 255, 256}
	for _, sid := range subnetIDs {
		for _, iid := range commonStructuredIIDs {
			b := base
			curSub := binary.BigEndian.Uint16(b[6:8])
			binary.BigEndian.PutUint16(b[6:8], curSub|sid)
			binary.BigEndian.PutUint64(b[8:16], iid)
			if add(b) {
				return out
			}
		}
	}
	return out
}

// ==================== 3. 6Tree (CCS '19) + 6Hit (USENIX '21) Online IPv6 TGA ====================

type tgaRegion struct {
	id         int
	pattern    [32]int8 // 0..15 = fixed hex nibble; -1 = wildcard '*'
	wildPos    []int    // indices of wildcard nibbles
	cursor     uint64
	probes     int
	hits       int
	seedCount  int
}

func (r *tgaRegion) ucb1(totalProbes int, exploreC float64) float64 {
	mean := float64(r.hits+1) / float64(r.probes+2)
	bonus := exploreC * math.Sqrt(math.Log(float64(totalProbes+2))/float64(r.probes+1))
	return mean + bonus
}

func (r *tgaRegion) nextAddr() (netip.Addr, bool) {
	if len(r.wildPos) == 0 {
		if r.cursor > 0 {
			return netip.Addr{}, false
		}
		r.cursor++
		return nibblesToAddr(r.pattern), true
	}
	// Cap per-region enumeration cleanly at 4096 addresses if wildcards > 3 nibbles.
	maxSpace := uint64(4096)
	if len(r.wildPos) <= 3 {
		maxSpace = uint64(1) << (uint(len(r.wildPos)) * 4)
	}
	if r.cursor >= maxSpace {
		return netip.Addr{}, false
	}
	idx := r.cursor
	r.cursor++
	pat := r.pattern
	// Fill wildcard nibbles from least-significant wildcard first.
	for i := len(r.wildPos) - 1; i >= 0; i-- {
		pos := r.wildPos[i]
		pat[pos] = int8(idx & 0x0f)
		idx >>= 4
	}
	return nibblesToAddr(pat), true
}

// IPv6TGA combines 6Tree minimum-entropy nibble partitioning (CCS '19) with 6Hit UCB1
// reinforcement-learning online budget allocation (USENIX Security '21) and Gasser aliased filtering.
type IPv6TGA struct {
	mu          sync.Mutex
	regions     []*tgaRegion
	addrRegion  map[netip.Addr]int
	seen        map[netip.Addr]struct{}
	totalProbes int
	exploreC    float64
	aliased     *AliasedPrefixDetector
	exclude     *netengine.ExcludeList
}

// NewIPv6TGA builds a 6Tree entropy-split partition forest from seed IPv6 addresses and initializes
// 6Hit UCB1 bandit arms over every discovered high-density target region.
func NewIPv6TGA(seeds []netip.Addr, maxLeafSize int, exclude *netengine.ExcludeList, aliased *AliasedPrefixDetector) *IPv6TGA {
	if maxLeafSize <= 0 {
		maxLeafSize = 16
	}
	tga := &IPv6TGA{
		addrRegion: make(map[netip.Addr]int),
		seen:       make(map[netip.Addr]struct{}, len(seeds)*2),
		exploreC:   0.8,
		aliased:    aliased,
		exclude:    exclude,
	}

	var nibSeeds [][32]byte
	for _, a := range seeds {
		if !a.IsValid() || !a.Is6() {
			continue
		}
		if _, dup := tga.seen[a]; dup {
			continue
		}
		tga.seen[a] = struct{}{}
		nibSeeds = append(nibSeeds, addrToNibbles(a))
	}
	if len(nibSeeds) == 0 {
		return tga
	}

	tga.buildTree(nibSeeds, maxLeafSize, 0)
	return tga
}

func (t *IPv6TGA) buildTree(group [][32]byte, maxLeafSize, depth int) {
	if len(group) == 0 {
		return
	}
	// Compute per-nibble value histogram and Shannon entropy across group.
	bestSplitPos := -1
	bestEntropy := math.MaxFloat64
	var pat [32]int8
	var wildPos []int

	for pos := 0; pos < 32; pos++ {
		var counts [16]int
		distinct := 0
		var soleVal byte
		for _, g := range group {
			v := g[pos]
			if counts[v] == 0 {
				distinct++
				soleVal = v
			}
			counts[v]++
		}
		if distinct == 1 {
			pat[pos] = int8(soleVal)
			continue
		}
		pat[pos] = -1
		wildPos = append(wildPos, pos)
		// Shannon entropy H = -sum(p * log2(p)); 6Tree splits on LOWEST non-zero entropy nibble!
		var h float64
		invN := 1.0 / float64(len(group))
		for _, c := range counts {
			if c > 0 {
				p := float64(c) * invN
				h -= p * math.Log2(p)
			}
		}
		if h < bestEntropy {
			bestEntropy = h
			bestSplitPos = pos
		}
	}

	// Stop splitting if leaf is compact enough, <= 2 wildcard nibbles remain, or max depth reached.
	if len(group) <= maxLeafSize || len(wildPos) <= 2 || bestSplitPos < 0 || depth >= 12 {
		if len(wildPos) > 0 {
			reg := &tgaRegion{
				id:        len(t.regions),
				pattern:   pat,
				wildPos:   wildPos,
				seedCount: len(group),
			}
			t.regions = append(t.regions, reg)
		}
		return
	}

	buckets := make([][][32]byte, 16)
	for _, g := range group {
		v := g[bestSplitPos]
		buckets[v] = append(buckets[v], g)
	}
	for _, b := range buckets {
		if len(b) >= 2 {
			t.buildTree(b, maxLeafSize, depth+1)
		}
	}
}

// RegionCount returns the number of 6Tree leaf regions available for 6Hit UCB1 generation.
func (t *IPv6TGA) RegionCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.regions)
}

// NextBatch generates up to n candidate IPv6 targets using 6Hit UCB1 online reinforcement selection,
// skipping already-probed seeds, excluded prefixes, and confirmed aliased /64 prefixes.
func (t *IPv6TGA) NextBatch(n int) []netip.Addr {
	if t == nil || n <= 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.regions) == 0 {
		return nil
	}

	out := make([]netip.Addr, 0, n)
	attempts := 0
	maxAttempts := n * 16
	if maxAttempts < 64 {
		maxAttempts = 64
	}

	for len(out) < n && attempts < maxAttempts {
		attempts++
		// Pick highest-UCB1 active region.
		bestIdx := -1
		bestScore := -1.0
		for i, r := range t.regions {
			if len(r.wildPos) <= 3 && r.cursor >= (uint64(1)<<(uint(len(r.wildPos))*4)) {
				continue
			}
			if r.cursor >= 4096 {
				continue
			}
			sc := r.ucb1(t.totalProbes, t.exploreC)
			if sc > bestScore {
				bestScore = sc
				bestIdx = i
			}
		}
		if bestIdx < 0 {
			break
		}
		reg := t.regions[bestIdx]
		addr, ok := reg.nextAddr()
		if !ok {
			continue
		}
		if _, dup := t.seen[addr]; dup {
			continue
		}
		t.seen[addr] = struct{}{}
		if t.exclude != nil && t.exclude.Contains(addr) {
			continue
		}
		if t.aliased != nil && t.aliased.IsAliased(addr) {
			continue
		}
		reg.probes++
		t.totalProbes++
		t.addrRegion[addr] = reg.id
		out = append(out, addr)
	}
	return out
}

// Feedback updates the 6Hit UCB1 reward model when a generated IPv6 target responds alive (hit=true).
func (t *IPv6TGA) Feedback(addr netip.Addr, hit bool) {
	if t == nil || !hit {
		return
	}
	t.mu.Lock()
	if rid, ok := t.addrRegion[addr]; ok && rid >= 0 && rid < len(t.regions) {
		t.regions[rid].hits++
	}
	t.mu.Unlock()
}

// RegionStats returns regions sorted by empirical hit rate (for observability/debugging).
func (t *IPv6TGA) RegionStats() []struct {
	ID     int
	Probes int
	Hits   int
} {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]struct {
		ID     int
		Probes int
		Hits   int
	}, len(t.regions))
	for i, r := range t.regions {
		out[i].ID = r.id
		out[i].Probes = r.probes
		out[i].Hits = r.hits
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hits > out[j].Hits })
	return out
}

func addrToNibbles(a netip.Addr) [32]byte {
	b := a.As16()
	var nibs [32]byte
	for i := 0; i < 16; i++ {
		nibs[i*2] = b[i] >> 4
		nibs[i*2+1] = b[i] & 0x0f
	}
	return nibs
}

func nibblesToAddr(pat [32]int8) netip.Addr {
	var b [16]byte
	for i := 0; i < 16; i++ {
		hi := pat[i*2]
		if hi < 0 {
			hi = 0
		}
		lo := pat[i*2+1]
		if lo < 0 {
			lo = 0
		}
		b[i] = byte((hi << 4) | (lo & 0x0f))
	}
	return netip.AddrFrom16(b)
}
