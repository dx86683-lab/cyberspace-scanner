package dnsx

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// RFC 1035 / RFC 6844 DNS RR type constants.
const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypePTR   uint16 = 12
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeOPT   uint16 = 41
	TypeHTTPS uint16 = 65
	TypeCAA   uint16 = 257

	ClassIN uint16 = 1

	RCodeNoError  uint8 = 0
	RCodeServFail uint8 = 2
	RCodeNXDomain uint8 = 3
)

// ResourceRecord represents a decoded DNS answer record.
type ResourceRecord struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	Value string
}

// DNSMessage represents a decoded RFC 1035 DNS response.
type DNSMessage struct {
	TXID      uint16
	IsResp    bool
	Truncated bool
	RCode     uint8
	Answers   []ResourceRecord
}

// BuildQuery constructs a wire-format RFC 1035 DNS query with EDNS0 (4096B UDP buffer).
func BuildQuery(txID uint16, name string, qtype uint16) ([]byte, error) {
	qname, err := encodeDNSName(name)
	if err != nil {
		return nil, err
	}
	// 12B header + qname + 4B (QTYPE+QCLASS) + 11B EDNS0 OPT RR
	buf := make([]byte, 0, 12+len(qname)+4+11)
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // Standard query, RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	binary.BigEndian.PutUint16(hdr[10:12], 1)    // ARCOUNT=1 (EDNS0 OPT)
	buf = append(buf, hdr[:]...)
	buf = append(buf, qname...)
	var qtail [4]byte
	binary.BigEndian.PutUint16(qtail[0:2], qtype)
	binary.BigEndian.PutUint16(qtail[2:4], ClassIN)
	buf = append(buf, qtail[:]...)
	// EDNS0 OPT pseudo-record: root(0x00), type OPT(41), UDP size 1232 (DNS Flag Day 2020), ext RCODE/flags 0, RDLEN 0
	buf = append(buf, 0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	return buf, nil
}

func encodeDNSName(name string) ([]byte, error) {
	trimmed := strings.TrimSuffix(strings.TrimSpace(name), ".")
	if trimmed == "" {
		return []byte{0}, nil
	}
	if len(trimmed) > 253 {
		return nil, fmt.Errorf("dnsx: domain name too long (%d)", len(trimmed))
	}
	labels := strings.Split(trimmed, ".")
	out := make([]byte, 0, len(trimmed)+2)
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("dnsx: invalid DNS label %q in %q", label, name)
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	return out, nil
}

// ParseResponse safely decodes an RFC 1035 DNS packet with full bounds and compression-loop checks.
func ParseResponse(pkt []byte) (*DNSMessage, error) {
	if len(pkt) < 12 {
		return nil, fmt.Errorf("dnsx: packet too short (%d bytes)", len(pkt))
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	msg := &DNSMessage{
		TXID:      binary.BigEndian.Uint16(pkt[0:2]),
		IsResp:    (flags & 0x8000) != 0,
		Truncated: (flags & 0x0200) != 0,
		RCode:     uint8(flags & 0x000f),
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))

	off := 12
	for i := 0; i < qdCount; i++ {
		_, next, err := decodeDNSName(pkt, off)
		if err != nil {
			return nil, err
		}
		if next+4 > len(pkt) {
			return nil, fmt.Errorf("dnsx: truncated question section")
		}
		off = next + 4
	}

	if anCount > 512 {
		anCount = 512
	}
	msg.Answers = make([]ResourceRecord, 0, anCount)
	for i := 0; i < anCount; i++ {
		if off >= len(pkt) {
			break
		}
		rrName, next, err := decodeDNSName(pkt, off)
		if err != nil {
			break
		}
		if next+10 > len(pkt) {
			break
		}
		rrType := binary.BigEndian.Uint16(pkt[next : next+2])
		rrClass := binary.BigEndian.Uint16(pkt[next+2 : next+4])
		ttl := binary.BigEndian.Uint32(pkt[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdLen > len(pkt) {
			break
		}
		val := decodeRData(pkt, rrType, rdataOff, rdLen)
		if val != "" {
			msg.Answers = append(msg.Answers, ResourceRecord{
				Name:  rrName,
				Type:  rrType,
				Class: rrClass,
				TTL:   ttl,
				Value: val,
			})
		}
		off = rdataOff + rdLen
	}
	return msg, nil
}

func decodeDNSName(pkt []byte, off int) (string, int, error) {
	var labels []string
	cur := off
	endOff := -1
	jumps := 0
	const maxJumps = 32

	for {
		if cur >= len(pkt) {
			return "", 0, fmt.Errorf("dnsx: name out of bounds")
		}
		b := pkt[cur]
		if b == 0 {
			if endOff < 0 {
				endOff = cur + 1
			}
			break
		}
		if (b & 0xc0) == 0xc0 {
			if cur+1 >= len(pkt) {
				return "", 0, fmt.Errorf("dnsx: truncated compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(pkt[cur:cur+2]) & 0x3fff)
			if ptr >= len(pkt) {
				return "", 0, fmt.Errorf("dnsx: compression pointer out of bounds")
			}
			if endOff < 0 {
				endOff = cur + 2
			}
			jumps++
			if jumps > maxJumps {
				return "", 0, fmt.Errorf("dnsx: compression pointer loop")
			}
			cur = ptr
			continue
		}
		if (b & 0xc0) != 0 {
			return "", 0, fmt.Errorf("dnsx: unsupported DNS label type 0x%02x", b)
		}
		l := int(b)
		if cur+1+l > len(pkt) {
			return "", 0, fmt.Errorf("dnsx: truncated DNS label")
		}
		labels = append(labels, string(pkt[cur+1:cur+1+l]))
		cur += 1 + l
		if len(labels) > 128 {
			return "", 0, fmt.Errorf("dnsx: too many DNS labels")
		}
	}
	return strings.Join(labels, "."), endOff, nil
}

func decodeRData(pkt []byte, rrType uint16, off, length int) string {
	rd := pkt[off : off+length]
	switch rrType {
	case TypeA:
		if length == 4 {
			return net.IP(rd).String()
		}
	case TypeAAAA:
		if length == 16 {
			return net.IP(rd).String()
		}
	case TypeCNAME, TypeNS, TypePTR:
		name, _, err := decodeDNSName(pkt, off)
		if err == nil {
			return strings.TrimSuffix(name, ".")
		}
	case TypeMX:
		if length >= 3 {
			name, _, err := decodeDNSName(pkt, off+2)
			if err == nil {
				return strings.TrimSuffix(name, ".")
			}
		}
	case TypeTXT:
		var sb strings.Builder
		p := 0
		for p < length {
			l := int(rd[p])
			p++
			if p+l > length {
				break
			}
			sb.Write(rd[p : p+l])
			p += l
		}
		return sb.String()
	case TypeCAA:
		if length >= 3 {
			flags := rd[0]
			tagLen := int(rd[1])
			if 2+tagLen <= length {
				tag := string(rd[2 : 2+tagLen])
				val := string(rd[2+tagLen : length])
				return fmt.Sprintf("%d %s %q", flags, tag, val)
			}
		}
	case TypeHTTPS:
		// RFC 9460 HTTPS RR: SvcPriority(2B) + TargetName + SvcParams (extract alpn=, port=)
		if length >= 3 {
			prio := binary.BigEndian.Uint16(rd[0:2])
			targetName, next, err := decodeDNSName(pkt, off+2)
			if err != nil {
				return ""
			}
			var parts []string
			parts = append(parts, fmt.Sprintf("prio=%d", prio))
			if targetName != "" {
				parts = append(parts, "target="+targetName)
			}
			p := next - off
			for p+4 <= length {
				key := binary.BigEndian.Uint16(rd[p : p+2])
				vLen := int(binary.BigEndian.Uint16(rd[p+2 : p+4]))
				p += 4
				if p+vLen > length {
					break
				}
				val := rd[p : p+vLen]
				p += vLen
				switch key {
				case 1: // alpn: sequence of length-prefixed ALPN IDs
					var alpns []string
					ap := 0
					for ap < len(val) {
						al := int(val[ap])
						ap++
						if al == 0 || ap+al > len(val) {
							break
						}
						alpns = append(alpns, string(val[ap:ap+al]))
						ap += al
					}
					if len(alpns) > 0 {
						parts = append(parts, "alpn="+strings.Join(alpns, ","))
					}
				case 3: // port
					if len(val) == 2 {
						parts = append(parts, fmt.Sprintf("port=%d", binary.BigEndian.Uint16(val)))
					}
				}
			}
			return strings.Join(parts, " ")
		}
	case TypeSOA:
		mname, next, err := decodeDNSName(pkt, off)
		if err == nil {
			rname, _, err2 := decodeDNSName(pkt, next)
			if err2 == nil {
				return mname + " " + rname
			}
			return mname
		}
	}
	return ""
}

// ReverseIPName returns the PTR reverse lookup name (in-addr.arpa for IPv4, ip6.arpa for IPv6).
func ReverseIPName(ipStr string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return "", fmt.Errorf("dnsx: invalid IP %q: %w", ipStr, err)
	}
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0]), nil
	}
	b := addr.As16()
	const hexChars = "0123456789abcdef"
	var sb strings.Builder
	sb.Grow(72)
	for i := 15; i >= 0; i-- {
		sb.WriteByte(hexChars[b[i]&0x0f])
		sb.WriteByte('.')
		sb.WriteByte(hexChars[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("ip6.arpa")
	return sb.String(), nil
}
