//go:build linux

package netengine

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// RouteInfo describes the egress interface, source IP/MAC, and next-hop MAC for raw L2 framing.
type RouteInfo struct {
	InterfaceName string
	SrcIP         net.IP
	SrcMAC        net.HardwareAddr
	GatewayIP     net.IP
	GatewayMAC    net.HardwareAddr
}

// parseProcRouteIPv4 parses an 8-hex-char IPv4 address from Linux /proc/net/route
// (stored in host little-endian uint32 hex on x86_64/arm64, e.g. "0101A8C0" -> 192.168.1.1).
func parseProcRouteIPv4(hexStr string) (net.IP, error) {
	b, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil || len(b) != 4 {
		return nil, fmt.Errorf("invalid /proc/net/route ipv4 hex %q", hexStr)
	}
	return net.IPv4(b[3], b[2], b[1], b[0]), nil
}

// ResolveDefaultRoute inspects Linux /proc/net/route and /proc/net/arp (zero CGo)
// to determine egress interface, source IP/MAC, and next-hop MAC.
func ResolveDefaultRoute(sampleTargetIP string) (*RouteInfo, error) {
	if sampleTargetIP == "" {
		sampleTargetIP = "1.1.1.1"
	}
	targetIP := net.ParseIP(sampleTargetIP).To4()
	if targetIP == nil {
		return nil, fmt.Errorf("route: invalid IPv4 target %q", sampleTargetIP)
	}

	// Trigger kernel route selection via an unconnected UDP dial (sends no packets).
	conn, err := net.Dial("udp4", net.JoinHostPort(sampleTargetIP, "53"))
	if err != nil {
		return nil, fmt.Errorf("route: determine source IP: %w", err)
	}
	srcIP := conn.LocalAddr().(*net.UDPAddr).IP.To4()
	_ = conn.Close()

	ifaceName, gwIP, err := findBestRouteLinux(targetIP)
	if err != nil {
		return nil, err
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("route: interface %s: %w", ifaceName, err)
	}

	nextHop := gwIP
	if nextHop == nil || nextHop.IsUnspecified() {
		// On-link LAN target: ARP directly for the target host.
		nextHop = targetIP
	}

	gwMAC, err := lookupARPMAC(nextHop.String())
	if err != nil {
		// Send a harmless UDP datagram to warm up kernel ARP for nextHop, then poll briefly.
		if c, derr := net.Dial("udp4", net.JoinHostPort(nextHop.String(), "9")); derr == nil {
			_, _ = c.Write([]byte{0})
			_ = c.Close()
		}
		for attempt := 0; attempt < 5; attempt++ {
			time.Sleep(30 * time.Millisecond)
			gwMAC, err = lookupARPMAC(nextHop.String())
			if err == nil {
				break
			}
		}
		if err != nil {
			return nil, fmt.Errorf("route: resolve MAC for next-hop %s on %s: %w", nextHop, ifaceName, err)
		}
	}

	return &RouteInfo{
		InterfaceName: ifaceName,
		SrcIP:         srcIP,
		SrcMAC:        iface.HardwareAddr,
		GatewayIP:     nextHop,
		GatewayMAC:    gwMAC,
	}, nil
}

// findBestRouteLinux selects the most-specific (longest prefix, lowest metric) UP route for targetIP.
func findBestRouteLinux(targetIP net.IP) (string, net.IP, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return "", nil, fmt.Errorf("empty /proc/net/route")
	}

	targetU32 := IPv4ToUint32(targetIP)
	bestOnes := -1
	bestMetric := int(^uint(0) >> 1)
	var bestIface string
	var bestGW net.IP

	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		flags, ferr := strconv.ParseUint(fields[3], 16, 32)
		if ferr != nil || (flags&0x1) == 0 { // RTF_UP must be set
			continue
		}
		destIP, derr := parseProcRouteIPv4(fields[1])
		gwIP, gerr := parseProcRouteIPv4(fields[2])
		maskIP, merr := parseProcRouteIPv4(fields[7])
		if derr != nil || gerr != nil || merr != nil {
			continue
		}
		destU32 := IPv4ToUint32(destIP)
		maskU32 := IPv4ToUint32(maskIP)
		if (targetU32 & maskU32) != (destU32 & maskU32) {
			continue
		}
		ones, _ := net.IPMask(maskIP.To4()).Size()
		metric, _ := strconv.Atoi(fields[6])
		if ones > bestOnes || (ones == bestOnes && metric < bestMetric) {
			bestOnes = ones
			bestMetric = metric
			bestIface = fields[0]
			if (flags & 0x2) != 0 { // RTF_GATEWAY
				bestGW = gwIP
			} else {
				bestGW = nil
			}
		}
	}
	if bestIface == "" {
		return "", nil, fmt.Errorf("no matching route found in /proc/net/route for %s", targetIP)
	}
	return bestIface, bestGW, nil
}

func lookupARPMAC(ip string) (net.HardwareAddr, error) {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return nil, fmt.Errorf("empty /proc/net/arp")
	}
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 4 && fields[0] == ip && fields[3] != "00:00:00:00:00:00" {
			return net.ParseMAC(fields[3])
		}
	}
	return nil, fmt.Errorf("arp entry not found for %s", ip)
}
