package netengine

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

const (
	EthHeaderLen    = 14
	IPv4HeaderLen   = 20
	TCPHeaderLen    = 20
	TCPSYNHeaderLen = 40 // 20B base TCP + 20B options (MSS, SACK_PERM, TS, NOP, WScale) for p0f/JA4TS
	UDPHeaderLen    = 8

	EtherTypeIPv4 = 0x0800
	IPProtoTCP    = 6
	IPProtoUDP    = 17

	TCPFlagFIN = 0x01
	TCPFlagSYN = 0x02
	TCPFlagRST = 0x04
	TCPFlagACK = 0x10
)

// PacketTemplate holds pre-populated L2/L3 headers for zero-allocation packet construction.
type PacketTemplate struct {
	SrcMAC [6]byte
	DstMAC [6]byte
	SrcIP  [4]byte
	TTL    uint8
}

// NewPacketTemplate creates a reusable template for building IPv4 TCP/UDP frames.
func NewPacketTemplate(srcMAC, dstMAC net.HardwareAddr, srcIP net.IP) *PacketTemplate {
	pt := &PacketTemplate{TTL: 64}
	copy(pt.SrcMAC[:], srcMAC)
	copy(pt.DstMAC[:], dstMAC)
	if ip4 := srcIP.To4(); ip4 != nil {
		copy(pt.SrcIP[:], ip4)
	}
	return pt
}

// IPv4ToUint32 converts a 4-byte IPv4 address to big-endian uint32.
func IPv4ToUint32(ip net.IP) uint32 {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0
	}
	return binary.BigEndian.Uint32(ip4)
}

// Uint32ToIPv4 converts a big-endian uint32 to net.IP.
func Uint32ToIPv4(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// checksum computes the RFC 1071 16-bit one's complement checksum without allocations.
func checksum(data []byte, initial uint32) uint16 {
	sum := initial
	n := len(data)
	i := 0
	for i+1 < n {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
		i += 2
	}
	if i < n {
		sum += uint32(data[i]) << 8
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func pseudoHeaderSum(srcIP [4]byte, dstIP uint32, proto uint8, length uint16) uint32 {
	var sum uint32
	sum += uint32(srcIP[0])<<8 | uint32(srcIP[1])
	sum += uint32(srcIP[2])<<8 | uint32(srcIP[3])
	sum += dstIP >> 16
	sum += dstIP & 0xffff
	sum += uint32(proto)
	sum += uint32(length)
	return sum
}

// BuildTCPSYN writes a 74-byte Ethernet+IPv4+TCP SYN frame (including standard MSS/SACK/TS/WScale
// TCP options so remote TCP stacks reply with full p0f/JA4TS OS fingerprints) with 0 heap allocations.
func (pt *PacketTemplate) BuildTCPSYN(dst []byte, dstIP uint32, srcPort, dstPort uint16, seq uint32) int {
	const totalLen = EthHeaderLen + IPv4HeaderLen + TCPSYNHeaderLen
	if len(dst) < totalLen {
		return 0
	}

	// Ethernet header (14 bytes)
	copy(dst[0:6], pt.DstMAC[:])
	copy(dst[6:12], pt.SrcMAC[:])
	binary.BigEndian.PutUint16(dst[12:14], EtherTypeIPv4)

	// IPv4 header (20 bytes)
	ip := dst[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	ip[0] = 0x45 // Version 4, IHL 5
	ip[1] = 0x00
	binary.BigEndian.PutUint16(ip[2:4], IPv4HeaderLen+TCPSYNHeaderLen)
	binary.BigEndian.PutUint16(ip[4:6], uint16(seq^uint32(dstPort))) // IP ID
	binary.BigEndian.PutUint16(ip[6:8], 0x4000)                      // Don't Fragment
	ip[8] = pt.TTL
	ip[9] = IPProtoTCP
	ip[10] = 0
	ip[11] = 0
	copy(ip[12:16], pt.SrcIP[:])
	binary.BigEndian.PutUint32(ip[16:20], dstIP)
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip, 0))

	// TCP header (40 bytes = 20B base + 20B options: MSS=1460, SACK_PERM, TS, NOP, WScale=7)
	tcp := dst[EthHeaderLen+IPv4HeaderLen : totalLen]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], 0)
	tcp[12] = 0xa0 // Data offset 10 (40 bytes)
	tcp[13] = TCPFlagSYN
	binary.BigEndian.PutUint16(tcp[14:16], 64240)
	tcp[16] = 0
	tcp[17] = 0
	tcp[18] = 0
	tcp[19] = 0
	// Options (20 bytes):
	// [20..23] MSS = 1460 (0x05b4)
	tcp[20], tcp[21], tcp[22], tcp[23] = 0x02, 0x04, 0x05, 0xb4
	// [24..25] SACK Permitted
	tcp[24], tcp[25] = 0x04, 0x02
	// [26..35] Timestamps (TSval derived from seq, TSecr=0)
	tcp[26], tcp[27] = 0x08, 0x0a
	binary.BigEndian.PutUint32(tcp[28:32], seq|1)
	tcp[32], tcp[33], tcp[34], tcp[35] = 0, 0, 0, 0
	// [36] NOP
	tcp[36] = 0x01
	// [37..39] Window Scale = 7
	tcp[37], tcp[38], tcp[39] = 0x03, 0x03, 0x07

	pseudo := pseudoHeaderSum(pt.SrcIP, dstIP, IPProtoTCP, TCPSYNHeaderLen)
	binary.BigEndian.PutUint16(tcp[16:18], checksum(tcp, pseudo))

	return totalLen
}

// BuildUDP writes an Ethernet+IPv4+UDP+payload frame into dst with 0 heap allocations.
func (pt *PacketTemplate) BuildUDP(dst []byte, dstIP uint32, srcPort, dstPort uint16, payload []byte) int {
	udpLen := UDPHeaderLen + len(payload)
	totalLen := EthHeaderLen + IPv4HeaderLen + udpLen
	if len(dst) < totalLen {
		return 0
	}

	// Ethernet header
	copy(dst[0:6], pt.DstMAC[:])
	copy(dst[6:12], pt.SrcMAC[:])
	binary.BigEndian.PutUint16(dst[12:14], EtherTypeIPv4)

	// IPv4 header
	ip := dst[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	ip[0] = 0x45
	ip[1] = 0x00
	binary.BigEndian.PutUint16(ip[2:4], uint16(IPv4HeaderLen+udpLen))
	binary.BigEndian.PutUint16(ip[4:6], dstPort^srcPort)
	binary.BigEndian.PutUint16(ip[6:8], 0x4000)
	ip[8] = pt.TTL
	ip[9] = IPProtoUDP
	ip[10] = 0
	ip[11] = 0
	copy(ip[12:16], pt.SrcIP[:])
	binary.BigEndian.PutUint32(ip[16:20], dstIP)
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip, 0))

	// UDP header + payload
	udp := dst[EthHeaderLen+IPv4HeaderLen : totalLen]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	udp[6] = 0
	udp[7] = 0
	copy(udp[UDPHeaderLen:], payload)
	pseudo := pseudoHeaderSum(pt.SrcIP, dstIP, IPProtoUDP, uint16(udpLen))
	cs := checksum(udp, pseudo)
	if cs == 0 {
		cs = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], cs)

	return totalLen
}

// ParsedSYNACK holds zero-alloc parsed fields + passive p0f/JA4TS TCP stack signals from an incoming SYN-ACK.
type ParsedSYNACK struct {
	SrcIP     uint32
	SrcPort   uint16
	DstPort   uint16
	AckNum    uint32
	Flags     uint8
	TTL       uint8
	DF        bool
	Window    uint16
	MSS       uint16
	WScale    uint8
	HasWScale bool
	OptKinds  [16]uint8
	OptCount  uint8
}

// ParseEthernetSYNACK inspects a raw Ethernet frame and extracts SYN-ACK + p0f/JA4TS TCP options with 0 allocs.
func ParseEthernetSYNACK(frame []byte, out *ParsedSYNACK) bool {
	if len(frame) < EthHeaderLen+IPv4HeaderLen+TCPHeaderLen {
		return false
	}
	if binary.BigEndian.Uint16(frame[12:14]) != EtherTypeIPv4 {
		return false
	}
	ip := frame[EthHeaderLen:]
	if ip[0]>>4 != 4 || ip[9] != IPProtoTCP {
		return false
	}
	// Reject non-initial IPv4 fragments.
	if (binary.BigEndian.Uint16(ip[6:8]) & 0x1fff) != 0 {
		return false
	}
	ihl := int(ip[0]&0x0f) * 4
	if ihl < IPv4HeaderLen || len(ip) < ihl+TCPHeaderLen {
		return false
	}
	tcp := ip[ihl:]
	flags := tcp[13]
	if flags&(TCPFlagSYN|TCPFlagACK) != (TCPFlagSYN|TCPFlagACK) || flags&TCPFlagRST != 0 {
		return false
	}
	out.SrcIP = binary.BigEndian.Uint32(ip[12:16])
	out.SrcPort = binary.BigEndian.Uint16(tcp[0:2])
	out.DstPort = binary.BigEndian.Uint16(tcp[2:4])
	out.AckNum = binary.BigEndian.Uint32(tcp[8:12])
	out.Flags = flags
	out.TTL = ip[8]
	out.DF = (ip[6] & 0x40) != 0
	out.Window = binary.BigEndian.Uint16(tcp[14:16])
	out.MSS = 0
	out.WScale = 0
	out.HasWScale = false
	out.OptCount = 0

	// Parse TCP options (bytes [20..dataOff]) with zero heap allocations.
	tcpHdrLen := int(tcp[12]>>4) * 4
	if tcpHdrLen > TCPHeaderLen && tcpHdrLen <= len(tcp) {
		opts := tcp[TCPHeaderLen:tcpHdrLen]
		for i := 0; i < len(opts); {
			kind := opts[i]
			if kind == 0 { // EOL
				if out.OptCount < uint8(len(out.OptKinds)) {
					out.OptKinds[out.OptCount] = 0
					out.OptCount++
				}
				break
			}
			if kind == 1 { // NOP
				if out.OptCount < uint8(len(out.OptKinds)) {
					out.OptKinds[out.OptCount] = 1
					out.OptCount++
				}
				i++
				continue
			}
			if i+1 >= len(opts) {
				break
			}
			optLen := int(opts[i+1])
			if optLen < 2 || i+optLen > len(opts) {
				break
			}
			if out.OptCount < uint8(len(out.OptKinds)) {
				out.OptKinds[out.OptCount] = kind
				out.OptCount++
			}
			switch kind {
			case 2: // MSS
				if optLen == 4 {
					out.MSS = binary.BigEndian.Uint16(opts[i+2 : i+4])
				}
			case 3: // Window Scale
				if optLen == 3 {
					out.WScale = opts[i+2]
					out.HasWScale = true
				}
			}
			i += optLen
		}
	}
	return true
}

// BuildTCPInfo derives passive FoxIO JA4TS, p0f-style OS inference, and LaBrea/tarpit detection
// directly from the SYN-ACK packet captured during Stage-0 Raw SYN discovery (zero extra packets!).
func BuildTCPInfo(p *ParsedSYNACK) *schema.TCPInfo {
	if p == nil {
		return nil
	}
	optStr := "00"
	if p.OptCount > 0 {
		parts := make([]string, p.OptCount)
		for i := uint8(0); i < p.OptCount; i++ {
			parts[i] = fmt.Sprintf("%d", p.OptKinds[i])
		}
		optStr = strings.Join(parts, "-")
	}
	mssStr := "00"
	if p.MSS > 0 {
		mssStr = fmt.Sprintf("%d", p.MSS)
	}
	wsStr := "00"
	if p.HasWScale {
		wsStr = fmt.Sprintf("%d", p.WScale)
	}
	ja4ts := fmt.Sprintf("%d_%s_%s_%s", p.Window, optStr, mssStr, wsStr)

	osGuess := inferPassiveOS(p, optStr)
	isTarpit := p.Window <= 16 // Tiny TCP window (0..16, e.g. LaBrea win=5) is a classic tarpit/honeypot signal.

	return &schema.TCPInfo{
		TTL:      p.TTL,
		DF:       p.DF,
		Window:   p.Window,
		MSS:      p.MSS,
		WScale:   p.WScale,
		JA4TS:    ja4ts,
		OSGuess:  osGuess,
		IsTarpit: isTarpit,
	}
}

func inferPassiveOS(p *ParsedSYNACK, optStr string) string {
	if p.Window <= 16 {
		return "TCP Tarpit / Honeypot"
	}
	switch {
	case p.TTL > 0 && p.TTL <= 64:
		switch {
		case strings.HasPrefix(optStr, "2-4-8-1-3") || strings.HasPrefix(optStr, "2-1-1-4-1-3") || strings.HasPrefix(optStr, "2-4-8-3"):
			return "Linux"
		case strings.HasPrefix(optStr, "2-1-3-1-1-8-4") || (p.Window == 65535 && p.HasWScale && p.WScale == 6):
			return "FreeBSD / macOS"
		case p.DF && p.HasWScale && (p.WScale == 7 || p.WScale == 9 || p.WScale == 10):
			return "Linux"
		case p.OptCount == 0 || !p.HasWScale:
			return "Linux / Embedded"
		default:
			return "Linux / Unix"
		}
	case p.TTL > 64 && p.TTL <= 128:
		if strings.HasPrefix(optStr, "2-1-3-1-1-4") || strings.HasPrefix(optStr, "2-1-3-4") ||
			(p.HasWScale && p.WScale == 8) || p.Window == 64240 || p.Window == 65535 || p.Window == 8192 {
			return "Windows"
		}
		return "Windows / NT"
	case p.TTL > 128:
		if !p.DF || p.Window == 4128 || p.Window == 16384 {
			return "Network Appliance / Cisco IOS"
		}
		return "Solaris / Network Appliance"
	default:
		return ""
	}
}
