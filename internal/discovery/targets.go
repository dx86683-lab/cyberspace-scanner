package discovery

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
)

// MaxExpandedTargets guards against OOM from huge ranges or multiple concatenated CIDRs.
const MaxExpandedTargets = 1 << 20 // 1,048,576 IPs

// MaxExpandedIPv6CIDR caps in-memory IPv6 CIDR expansion (/112 = 65,536 addresses).
const MaxExpandedIPv6CIDR = 1 << 16

// CompileDualStackTargets compiles IPv4 targets into an O(1)-memory IPv4TargetSet (supporting
// up to full 0.0.0.0/0 Internet scans with interval exclusion subtraction) alongside expanded IPv6 targets.
func CompileDualStackTargets(specs []string, exclude *netengine.ExcludeList) (v4 *netengine.IPv4TargetSet, v6 []string, excludedCount uint64, err error) {
	var v4Specs []string
	seenV6 := make(map[string]struct{})
	addV6 := func(addr netip.Addr) {
		s := addr.String()
		if _, dup := seenV6[s]; dup {
			return
		}
		seenV6[s] = struct{}{}
		v6 = append(v6, s)
	}
	for _, raw := range specs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, ":") {
			if strings.Contains(s, "/") {
				pfx, perr := netip.ParsePrefix(s)
				if perr != nil || !pfx.Addr().Is6() {
					return nil, nil, 0, fmt.Errorf("invalid IPv6 CIDR %q", s)
				}
				// DI-08: Normalize IPv4-mapped IPv6 CIDRs (e.g. ::ffff:127.0.0.1/128) back to IPv4.
				pfx = netengine.NormalizePrefix(pfx)
				if pfx.Addr().Is4() {
					v4Specs = append(v4Specs, pfx.String())
					continue
				}
				hostBits := 128 - pfx.Bits()
				if hostBits > 16 {
					return nil, nil, 0, fmt.Errorf("IPv6 CIDR %q too large for expansion (max /112)", s)
				}
				count := uint64(1) << uint(hostBits)
				if uint64(len(v6))+count > MaxExpandedIPv6CIDR {
					return nil, nil, 0, fmt.Errorf("cumulative IPv6 targets exceed limit (%d)", MaxExpandedIPv6CIDR)
				}
				base := pfx.Addr().As16()
				hi := binary.BigEndian.Uint64(base[:8])
				lo := binary.BigEndian.Uint64(base[8:])
				for i := uint64(0); i < count; i++ {
					var b [16]byte
					binary.BigEndian.PutUint64(b[:8], hi)
					binary.BigEndian.PutUint64(b[8:], lo+i)
					addr := netip.AddrFrom16(b)
					if addr.Is4In6() {
						v4Specs = append(v4Specs, addr.Unmap().String())
						continue
					}
					if exclude.Contains(addr) {
						excludedCount++
						continue
					}
					addV6(addr)
				}
				continue
			}
			addr, perr := netip.ParseAddr(s)
			if perr != nil || !addr.Is6() {
				return nil, nil, 0, fmt.Errorf("invalid IPv6 target %q", s)
			}
			// Normalize IPv4-mapped IPv6 (::ffff:a.b.c.d) back to IPv4 so excludes & raw IPv4 paths apply uniformly.
			if addr.Is4In6() {
				v4Specs = append(v4Specs, addr.Unmap().String())
				continue
			}
			if exclude.Contains(addr) {
				excludedCount++
				continue
			}
			addV6(addr)
			continue
		}
		v4Specs = append(v4Specs, s)
	}
	v4, err = netengine.NewIPv4TargetSet(v4Specs, exclude)
	if err != nil {
		return nil, nil, 0, err
	}
	excludedCount += v4.Excluded()
	return v4, v6, excludedCount, nil
}

// ExpandDualStackTargets expands IPv4 single IPs/CIDRs/ranges and IPv6 addresses/CIDRs,
// automatically filtering out any address matched by exclude.
func ExpandDualStackTargets(specs []string, exclude *netengine.ExcludeList) (v4 []uint32, v6 []string, excludedCount uint64, err error) {
	var v4Specs []string
	for _, raw := range specs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, ":") {
			if strings.Contains(s, "/") {
				pfx, perr := netip.ParsePrefix(s)
				if perr != nil || !pfx.Addr().Is6() {
					return nil, nil, 0, fmt.Errorf("invalid IPv6 CIDR %q", s)
				}
				// DI-08: Normalize IPv4-mapped IPv6 CIDRs (e.g. ::ffff:127.0.0.1/128) back to IPv4.
				pfx = netengine.NormalizePrefix(pfx)
				if pfx.Addr().Is4() {
					v4Specs = append(v4Specs, pfx.String())
					continue
				}
				hostBits := 128 - pfx.Bits()
				if hostBits > 16 {
					return nil, nil, 0, fmt.Errorf("IPv6 CIDR %q too large for expansion (max /112)", s)
				}
				count := uint64(1) << uint(hostBits)
				if uint64(len(v6))+count > MaxExpandedIPv6CIDR {
					return nil, nil, 0, fmt.Errorf("cumulative IPv6 targets exceed limit (%d)", MaxExpandedIPv6CIDR)
				}
				base := pfx.Addr().As16()
				hi := binary.BigEndian.Uint64(base[:8])
				lo := binary.BigEndian.Uint64(base[8:])
				for i := uint64(0); i < count; i++ {
					var b [16]byte
					binary.BigEndian.PutUint64(b[:8], hi)
					binary.BigEndian.PutUint64(b[8:], lo+i)
					addr := netip.AddrFrom16(b)
					if addr.Is4In6() {
						v4Specs = append(v4Specs, addr.Unmap().String())
						continue
					}
					if exclude.Contains(addr) {
						excludedCount++
						continue
					}
					v6 = append(v6, addr.String())
				}
				continue
			}
			addr, perr := netip.ParseAddr(s)
			if perr != nil || !addr.Is6() {
				return nil, nil, 0, fmt.Errorf("invalid IPv6 target %q", s)
			}
			// Normalize IPv4-mapped IPv6 (::ffff:a.b.c.d) back to IPv4 so excludes & raw IPv4 paths apply uniformly.
			if addr.Is4In6() {
				v4Specs = append(v4Specs, addr.Unmap().String())
				continue
			}
			if exclude.Contains(addr) {
				excludedCount++
				continue
			}
			v6 = append(v6, addr.String())
			continue
		}
		v4Specs = append(v4Specs, s)
	}
	rawV4, err := ExpandIPv4Targets(v4Specs)
	if err != nil {
		return nil, nil, 0, err
	}
	for _, ipu := range rawV4 {
		ip4 := netengine.Uint32ToIPv4(ipu).To4()
		addr, _ := netip.AddrFromSlice(ip4)
		if exclude.Contains(addr) {
			excludedCount++
			continue
		}
		v4 = append(v4, ipu)
	}
	return v4, v6, excludedCount, nil
}

// ExpandIPv4Targets expands single IPs, CIDRs (e.g. 10.0.0.0/24), and ranges (e.g. 10.0.0.1-10.0.0.10).
func ExpandIPv4Targets(specs []string) ([]uint32, error) {
	var ips []uint32
	for _, raw := range specs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			ip, ipNet, err := net.ParseCIDR(s)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", s, err)
			}
			ip4 := ip.To4()
			if ip4 == nil {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits != 32 {
				continue
			}
			hostBits := uint(32 - ones)
			if hostBits > 20 {
				return nil, fmt.Errorf("CIDR %q too large for in-memory expansion (max /12)", s)
			}
			count := uint64(1) << hostBits
			if uint64(len(ips))+count > MaxExpandedTargets {
				return nil, fmt.Errorf("total expanded IPv4 targets exceed limit (%d)", MaxExpandedTargets)
			}
			base := netengine.IPv4ToUint32(ipNet.IP)
			for i := uint64(0); i < count; i++ {
				ips = append(ips, base+uint32(i))
			}
			continue
		}
		if strings.Contains(s, "-") {
			parts := strings.SplitN(s, "-", 2)
			startIP := net.ParseIP(strings.TrimSpace(parts[0]))
			endIP := net.ParseIP(strings.TrimSpace(parts[1]))
			if startIP == nil || endIP == nil || startIP.To4() == nil || endIP.To4() == nil {
				return nil, fmt.Errorf("invalid IP range %q", s)
			}
			start := netengine.IPv4ToUint32(startIP)
			end := netengine.IPv4ToUint32(endIP)
			if end < start {
				return nil, fmt.Errorf("invalid IP range %q: end < start", s)
			}
			count := uint64(end-start) + 1
			if count > MaxExpandedTargets || uint64(len(ips))+count > MaxExpandedTargets {
				return nil, fmt.Errorf("IP range %q exceeds maximum expansion limit (%d)", s, MaxExpandedTargets)
			}
			for cur := start; cur <= end; cur++ {
				ips = append(ips, cur)
				if cur == ^uint32(0) {
					break
				}
			}
			continue
		}
		if uint64(len(ips))+1 > MaxExpandedTargets {
			return nil, fmt.Errorf("total expanded IPv4 targets exceed limit (%d)", MaxExpandedTargets)
		}
		ip := net.ParseIP(s)
		if ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("invalid IPv4 target %q", s)
		}
		ips = append(ips, netengine.IPv4ToUint32(ip))
	}
	return ips, nil
}

// ParsePorts parses named presets ("top100", "web", "db", "ics", "udp-all") or comma-separated ports and ranges.
func ParsePorts(spec string) ([]uint16, error) {
	spec = ExpandPortPreset(spec)
	var ports []uint16
	seen := make(map[uint16]bool)
	for _, part := range strings.Split(spec, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if strings.Contains(p, "-") {
			bounds := strings.SplitN(p, "-", 2)
			start, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
				return nil, fmt.Errorf("invalid port range %q", p)
			}
			for port := start; port <= end; port++ {
				u := uint16(port)
				if !seen[u] {
					seen[u] = true
					ports = append(ports, u)
				}
			}
			continue
		}
		val, err := strconv.Atoi(p)
		if err != nil || val < 1 || val > 65535 {
			return nil, fmt.Errorf("invalid port %q", p)
		}
		u := uint16(val)
		if !seen[u] {
			seen[u] = true
			ports = append(ports, u)
		}
	}
	return ports, nil
}
