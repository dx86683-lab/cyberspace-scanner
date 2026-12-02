package netengine

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// IPv4Interval represents an inclusive [Start, End] IPv4 address range.
type IPv4Interval struct {
	Start uint32
	End   uint32
}

// Count returns the exact number of addresses in this interval (using uint64 to avoid /0 overflow).
func (iv IPv4Interval) Count() uint64 {
	return uint64(iv.End) - uint64(iv.Start) + 1
}

// IPv4TargetSet stores arbitrary IPv4 targets (single IPs, CIDRs including 0.0.0.0/0, and ranges)
// minus excluded prefixes in O(K) memory where K is the number of coalesced intervals (~16 for /0).
// Mapping any index in [0, Total()) to an IPv4 address via At(idx) takes O(log K) time and 0 allocs.
type IPv4TargetSet struct {
	intervals []IPv4Interval
	prefixEnd []uint64 // prefixEnd[i] = cumulative count through intervals[i]
	total     uint64
	excluded  uint64
}

// DefaultBogonCIDRs lists IANA special-purpose / non-publicly-routable IPv4 prefixes excluded
// during Internet-wide scans (RFC 1918, loopback, CGNAT, link-local, documentation, multicast, reserved).
var DefaultBogonCIDRs = []string{
	"0.0.0.0/8",          // RFC 1122 "this network"
	"10.0.0.0/8",         // RFC 1918 private
	"100.64.0.0/10",      // RFC 6598 CGNAT
	"127.0.0.0/8",        // RFC 1122 loopback
	"169.254.0.0/16",     // RFC 3927 link-local / cloud IMDS
	"172.16.0.0/12",      // RFC 1918 private
	"192.0.0.0/24",       // RFC 6890 IETF protocol assignments
	"192.0.2.0/24",       // RFC 5737 TEST-NET-1
	"192.88.99.0/24",     // RFC 7526 deprecated 6to4 relay
	"192.168.0.0/16",     // RFC 1918 private
	"198.18.0.0/15",      // RFC 2544 benchmark
	"198.51.100.0/24",    // RFC 5737 TEST-NET-2
	"203.0.113.0/24",     // RFC 5737 TEST-NET-3
	"224.0.0.0/4",        // RFC 5771 multicast
	"240.0.0.0/4",        // RFC 1112 reserved + 255.255.255.255 broadcast
}

// NewBogonExcludeList returns an ExcludeList preloaded with IANA bogon/private IPv4 prefixes.
func NewBogonExcludeList() *ExcludeList {
	el, _ := NewExcludeList(DefaultBogonCIDRs)
	return el
}

// NewIPv4TargetSet compiles arbitrary IPv4 target specs (IPs, CIDRs up to /0, start-end ranges)
// and subtracts all IPv4 exclusions in exclude with O(1) memory relative to IP count.
func NewIPv4TargetSet(specs []string, exclude *ExcludeList) (*IPv4TargetSet, error) {
	var raw []IPv4Interval
	for _, s := range specs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		iv, err := parseIPv4Interval(s)
		if err != nil {
			return nil, err
		}
		raw = append(raw, iv)
	}
	merged := coalesceIntervals(raw)
	var beforeTotal uint64
	for _, iv := range merged {
		beforeTotal += iv.Count()
	}

	if exclude != nil {
		exIntervals := exclude.IPv4Intervals()
		if len(exIntervals) > 0 {
			merged = subtractIntervals(merged, exIntervals)
		}
	}

	ts := &IPv4TargetSet{
		intervals: merged,
		prefixEnd: make([]uint64, len(merged)),
	}
	var acc uint64
	for i, iv := range merged {
		acc += iv.Count()
		ts.prefixEnd[i] = acc
	}
	ts.total = acc
	if beforeTotal >= acc {
		ts.excluded = beforeTotal - acc
	}
	return ts, nil
}

// Total returns the exact number of active IPv4 targets after coalescing and exclusion subtraction.
func (ts *IPv4TargetSet) Total() uint64 {
	if ts == nil {
		return 0
	}
	return ts.total
}

// Excluded returns the exact number of IPv4 addresses removed by the ExcludeList.
func (ts *IPv4TargetSet) Excluded() uint64 {
	if ts == nil {
		return 0
	}
	return ts.excluded
}

// IntervalCount returns the number of coalesced address intervals stored in memory.
func (ts *IPv4TargetSet) IntervalCount() int {
	if ts == nil {
		return 0
	}
	return len(ts.intervals)
}

// Contains reports whether ip belongs to the active IPv4TargetSet in O(log K) time.
func (ts *IPv4TargetSet) Contains(ip uint32) bool {
	if ts == nil || len(ts.intervals) == 0 {
		return false
	}
	i := sort.Search(len(ts.intervals), func(i int) bool {
		return ts.intervals[i].End >= ip
	})
	return i < len(ts.intervals) && ts.intervals[i].Start <= ip
}

// At maps an index in [0, Total()) to its exact IPv4 uint32 address in O(log K) time, 0 allocs.
func (ts *IPv4TargetSet) At(idx uint64) uint32 {
	if ts == nil || idx >= ts.total || len(ts.intervals) == 0 {
		return 0
	}
	// Fast path for single interval (common for single IP, single CIDR, or single range).
	if len(ts.intervals) == 1 {
		return ts.intervals[0].Start + uint32(idx)
	}
	// Binary search for the first interval whose prefixEnd > idx.
	lo, hi := 0, len(ts.prefixEnd)-1
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if ts.prefixEnd[mid] <= idx {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	var base uint64
	if lo > 0 {
		base = ts.prefixEnd[lo-1]
	}
	return ts.intervals[lo].Start + uint32(idx-base)
}

// SampleIP returns the first IPv4 address in the set (used for default route resolution).
func (ts *IPv4TargetSet) SampleIP() (uint32, bool) {
	if ts == nil || ts.total == 0 {
		return 0, false
	}
	return ts.intervals[0].Start, true
}

func parseIPv4Interval(s string) (IPv4Interval, error) {
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil || !pfx.Addr().Is4() {
			return IPv4Interval{}, fmt.Errorf("invalid IPv4 CIDR %q", s)
		}
		pfx = pfx.Masked()
		b := pfx.Addr().As4()
		start := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		hostBits := uint(32 - pfx.Bits())
		var end uint32
		if hostBits == 32 {
			end = 0xffffffff
		} else {
			end = start | ((uint32(1) << hostBits) - 1)
		}
		return IPv4Interval{Start: start, End: end}, nil
	}
	if strings.Contains(s, "-") {
		parts := strings.SplitN(s, "-", 2)
		startIP := net.ParseIP(strings.TrimSpace(parts[0])).To4()
		endIP := net.ParseIP(strings.TrimSpace(parts[1])).To4()
		if startIP == nil || endIP == nil {
			return IPv4Interval{}, fmt.Errorf("invalid IPv4 range %q", s)
		}
		start := IPv4ToUint32(startIP)
		end := IPv4ToUint32(endIP)
		if end < start {
			return IPv4Interval{}, fmt.Errorf("invalid IPv4 range %q: end < start", s)
		}
		return IPv4Interval{Start: start, End: end}, nil
	}
	ip := net.ParseIP(s).To4()
	if ip == nil {
		return IPv4Interval{}, fmt.Errorf("invalid IPv4 target %q", s)
	}
	v := IPv4ToUint32(ip)
	return IPv4Interval{Start: v, End: v}, nil
}

func coalesceIntervals(in []IPv4Interval) []IPv4Interval {
	if len(in) <= 1 {
		return in
	}
	cp := make([]IPv4Interval, len(in))
	copy(cp, in)
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].Start != cp[j].Start {
			return cp[i].Start < cp[j].Start
		}
		return cp[i].End < cp[j].End
	})
	out := make([]IPv4Interval, 0, len(cp))
	cur := cp[0]
	for _, iv := range cp[1:] {
		if uint64(iv.Start) <= uint64(cur.End)+1 {
			if iv.End > cur.End {
				cur.End = iv.End
			}
		} else {
			out = append(out, cur)
			cur = iv
		}
	}
	out = append(out, cur)
	return out
}

// subtractIntervals computes (targets \ excludes) in O(N + M) time using uint64 boundary arithmetic.
func subtractIntervals(targets, excludes []IPv4Interval) []IPv4Interval {
	if len(targets) == 0 || len(excludes) == 0 {
		return targets
	}
	ex := coalesceIntervals(excludes)
	out := make([]IPv4Interval, 0, len(targets)+len(ex))
	j := 0
	for _, t := range targets {
		curStart := uint64(t.Start)
		tEnd := uint64(t.End)
		for j < len(ex) && uint64(ex[j].End) < curStart {
			j++
		}
		k := j
		for k < len(ex) && uint64(ex[k].Start) <= tEnd {
			exS := uint64(ex[k].Start)
			exE := uint64(ex[k].End)
			if exS > curStart {
				out = append(out, IPv4Interval{
					Start: uint32(curStart),
					End:   uint32(exS - 1),
				})
			}
			if exE >= tEnd {
				curStart = tEnd + 1
				break
			}
			curStart = exE + 1
			k++
		}
		if curStart <= tEnd {
			out = append(out, IPv4Interval{
				Start: uint32(curStart),
				End:   uint32(tEnd),
			})
		}
	}
	return out
}
