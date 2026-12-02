package netengine

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// NormalizePrefix unmaps IPv4-mapped IPv6 CIDRs (e.g. ::ffff:127.0.0.1/128 -> 127.0.0.1/32,
// ::ffff:10.0.0.0/120 -> 10.0.0.0/24) into canonical masked IPv4 prefixes so discovery,
// exclusions, and control-plane lifecycle checks share identical scope semantics (CT-06 / DI-08).
func NormalizePrefix(p netip.Prefix) netip.Prefix {
	if !p.IsValid() {
		return p
	}
	p = p.Masked()
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p
}

// ExcludeList filters out excluded IPv4/IPv6 addresses and CIDR prefixes in O(depth) via a dual-stack Radix Trie.
type ExcludeList struct {
	prefixes []netip.Prefix
	trie     *PrefixTrie
}

// NewExcludeList parses comma-separated IP/CIDR specs into an ExcludeList.
func NewExcludeList(specs []string) (*ExcludeList, error) {
	el := &ExcludeList{trie: NewPrefixTrie()}
	for _, raw := range specs {
		if err := el.Add(raw); err != nil {
			return nil, err
		}
	}
	return el, nil
}

// LoadExcludeFile loads one IP or CIDR per line (ignoring # comments and blank lines).
func LoadExcludeFile(path string) (*ExcludeList, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	el := &ExcludeList{trie: NewPrefixTrie()}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := el.Add(line); err != nil {
			return nil, err
		}
	}
	return el, sc.Err()
}

// Add appends a single IP or CIDR prefix (IPv4 or IPv6) to the exclusion list and O(depth) Radix Trie,
// normalizing IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) to IPv4 to prevent SSRF bypasses.
func (e *ExcludeList) Add(spec string) error {
	s := strings.TrimSpace(spec)
	if s == "" {
		return nil
	}
	if e.trie == nil {
		e.trie = NewPrefixTrie()
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("exclude: invalid CIDR %q: %w", s, err)
		}
		mp := NormalizePrefix(p)
		e.prefixes = append(e.prefixes, mp)
		e.trie.Insert(mp)
		return nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return fmt.Errorf("exclude: invalid IP %q: %w", s, err)
	}
	addr = addr.Unmap()
	mp := netip.PrefixFrom(addr, addr.BitLen())
	e.prefixes = append(e.prefixes, mp)
	e.trie.Insert(mp)
	return nil
}

// Merge combines another ExcludeList into this one.
func (e *ExcludeList) Merge(other *ExcludeList) {
	if other == nil {
		return
	}
	if e.trie == nil {
		e.trie = NewPrefixTrie()
	}
	for _, p := range other.prefixes {
		e.prefixes = append(e.prefixes, p)
		e.trie.Insert(p)
	}
}

// Contains returns true if addr (unmapped for ::ffff:a.b.c.d safety) falls within any excluded prefix
// using O(depth) dual-stack Radix Trie lookup.
func (e *ExcludeList) Contains(addr netip.Addr) bool {
	if e == nil || len(e.prefixes) == 0 || !addr.IsValid() {
		return false
	}
	if e.trie != nil {
		return e.trie.Contains(addr)
	}
	addr = addr.Unmap()
	for _, p := range e.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ContainsString parses ipStr and checks exclusion.
func (e *ExcludeList) ContainsString(ipStr string) bool {
	if e == nil || len(e.prefixes) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	return e.Contains(addr)
}

// Count returns the number of loaded exclusion rules.
func (e *ExcludeList) Count() int {
	if e == nil {
		return 0
	}
	return len(e.prefixes)
}

// Specs returns canonical CIDR string representations of all loaded exclusion prefixes
// so control-plane dispatchers can propagate opt-out/SSRF exclusions over distributed ScanTasks.
func (e *ExcludeList) Specs() []string {
	if e == nil || len(e.prefixes) == 0 {
		return nil
	}
	out := make([]string, len(e.prefixes))
	for i, p := range e.prefixes {
		out[i] = p.String()
	}
	return out
}

// IPv4Intervals converts all IPv4 exclusion prefixes into coalesced [Start, End] uint32 intervals
// for O(1)-memory subtraction against an IPv4TargetSet (including /0 Internet scans).
func (e *ExcludeList) IPv4Intervals() []IPv4Interval {
	if e == nil || len(e.prefixes) == 0 {
		return nil
	}
	var out []IPv4Interval
	for _, p := range e.prefixes {
		addr := p.Addr().Unmap()
		if !addr.Is4() {
			continue
		}
		bits := p.Bits()
		if p.Addr().Is4In6() && bits >= 96 {
			bits -= 96
		}
		if bits < 0 || bits > 32 {
			continue
		}
		b := addr.As4()
		rawStart := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		hostBits := uint(32 - bits)
		var start, end uint32
		if hostBits == 32 {
			start, end = 0, 0xffffffff
		} else {
			mask := ^((uint32(1) << hostBits) - 1)
			start = rawStart & mask
			end = start | ((uint32(1) << hostBits) - 1)
		}
		out = append(out, IPv4Interval{Start: start, End: end})
	}
	return coalesceIntervals(out)
}
