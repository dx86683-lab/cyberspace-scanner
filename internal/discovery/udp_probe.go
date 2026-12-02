package discovery

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// ProbeTarget identifies a stateless UDP probe destination.
type ProbeTarget struct {
	IP   string
	Port uint16
}

// StatelessUDPProbe defines the clean-room interface for single-packet UDP discovery probes.
type StatelessUDPProbe interface {
	Name() string
	DefaultPorts() []uint16
	RequiredSrcPort() uint16 // 0 = ephemeral; non-zero = fixed source-port isolation queue
	Prepare(target ProbeTarget, cookie uint64, dst []byte) (int, error)
	Classify(target ProbeTarget, resp []byte, cookie uint64, rxTime time.Time) (*schema.DiscoveryHit, bool)
}

// DefaultUDPProbes returns all built-in clean-room UDP discovery probes (18 protocols).
func DefaultUDPProbes() []StatelessUDPProbe {
	base := []StatelessUDPProbe{
		&DNSVersionProbe{},
		&NTPProbe{},
		&SNMPv2cProbe{},
		&STUNProbe{},
		&NetBIOSProbe{},
		&BACnetProbe{},
		&TFTPProbe{},
	}
	return append(base, ExtraUDPProbes()...)
}

// DNSVersionProbe sends a CHAOS TXT version.bind query (port 53).
type DNSVersionProbe struct{}

func (p *DNSVersionProbe) Name() string            { return "dns" }
func (p *DNSVersionProbe) DefaultPorts() []uint16  { return []uint16{53} }
func (p *DNSVersionProbe) RequiredSrcPort() uint16 { return 0 }

func (p *DNSVersionProbe) Prepare(_ ProbeTarget, cookie uint64, dst []byte) (int, error) {
	query := []byte{
		0x00, 0x00, // TxID from cookie
		0x01, 0x00, // Standard query
		0x00, 0x01, // Questions: 1
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x07, 'v', 'e', 'r', 's', 'i', 'o', 'n',
		0x04, 'b', 'i', 'n', 'd', 0x00,
		0x00, 0x10, // TXT
		0x00, 0x03, // CH
	}
	if len(dst) < len(query) {
		return 0, nil
	}
	copy(dst, query)
	binary.BigEndian.PutUint16(dst[0:2], uint16(cookie&0xffff))
	return len(query), nil
}

func (p *DNSVersionProbe) Classify(target ProbeTarget, resp []byte, cookie uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 12 || binary.BigEndian.Uint16(resp[0:2]) != uint16(cookie&0xffff) || resp[2]&0x80 == 0 {
		return nil, false
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "dns",
		InitialBanner: []byte(fmt.Sprintf("DNS response (%d bytes) %s", len(resp), printableASCII(resp))),
		DiscoveredAt:  rxTime,
	}, true
}

// NTPProbe sends a standard 48-byte NTP v3 client request (port 123).
type NTPProbe struct{}

func (p *NTPProbe) Name() string            { return "ntp" }
func (p *NTPProbe) DefaultPorts() []uint16  { return []uint16{123} }
func (p *NTPProbe) RequiredSrcPort() uint16 { return 0 }

func (p *NTPProbe) Prepare(_ ProbeTarget, cookie uint64, dst []byte) (int, error) {
	if len(dst) < 48 {
		return 0, nil
	}
	for i := 0; i < 48; i++ {
		dst[i] = 0
	}
	dst[0] = 0x1b // LI=0, VN=3, Mode=3 (client)
	binary.BigEndian.PutUint64(dst[40:48], cookie)
	return 48, nil
}

func (p *NTPProbe) Classify(target ProbeTarget, resp []byte, cookie uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 48 || (resp[0]&0x07) != 4 { // Mode=4 (server)
		return nil, false
	}
	// RFC 5905: NTP server echoes client Transmit Timestamp (dst[40:48]) into Origin Timestamp (resp[24:32]).
	if cookie != 0 && binary.BigEndian.Uint64(resp[24:32]) != cookie {
		return nil, false
	}
	stratum := resp[1]
	ver := (resp[0] >> 3) & 0x07
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "ntp",
		InitialBanner: []byte(fmt.Sprintf("NTPv%d stratum=%d", ver, stratum)),
		DiscoveredAt:  rxTime,
	}, true
}

// SNMPv2cProbe sends a standard SNMPv2c GetRequest for sysDescr.0 (1.3.6.1.2.1.1.1.0, community "public").
type SNMPv2cProbe struct{}

func (p *SNMPv2cProbe) Name() string            { return "snmp" }
func (p *SNMPv2cProbe) DefaultPorts() []uint16  { return []uint16{161} }
func (p *SNMPv2cProbe) RequiredSrcPort() uint16 { return 0 }

func (p *SNMPv2cProbe) Prepare(_ ProbeTarget, cookie uint64, dst []byte) (int, error) {
	pkt := []byte{
		0x30, 0x29, 0x02, 0x01, 0x01, // SEQUENCE, version=1 (v2c)
		0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c', // community "public"
		0xa0, 0x1c, // GetRequest-PDU
		0x02, 0x04, 0x00, 0x00, 0x00, 0x00, // request-id (filled from cookie)
		0x02, 0x01, 0x00, // error-status
		0x02, 0x01, 0x00, // error-index
		0x30, 0x0e, 0x30, 0x0c,
		0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, // 1.3.6.1.2.1.1.1.0
		0x05, 0x00, // NULL
	}
	if len(dst) < len(pkt) {
		return 0, nil
	}
	copy(dst, pkt)
	binary.BigEndian.PutUint32(dst[17:21], uint32(cookie&0x7fffffff))
	return len(pkt), nil
}

// parseBERLen reads a DER/BER definite length at b[pos:], returning (length, nextPos, ok).
func parseBERLen(b []byte, pos int) (int, int, bool) {
	if pos >= len(b) {
		return 0, 0, false
	}
	l := int(b[pos])
	pos++
	if l < 0x80 {
		return l, pos, pos+l <= len(b)
	}
	numOctets := l & 0x7f
	if numOctets == 0 || numOctets > 4 || pos+numOctets > len(b) {
		return 0, 0, false
	}
	n := 0
	for i := 0; i < numOctets; i++ {
		n = (n << 8) | int(b[pos+i])
	}
	pos += numOctets
	return n, pos, pos+n <= len(b)
}

// extractSNMPRequestID parses an SNMPv1/v2c BER packet and extracts the PDU request-id integer.
func extractSNMPRequestID(resp []byte) (uint32, bool) {
	if len(resp) < 16 || resp[0] != 0x30 {
		return 0, false
	}
	_, pos, ok := parseBERLen(resp, 1)
	if !ok {
		return 0, false
	}
	// Version INTEGER (0x02)
	if pos >= len(resp) || resp[pos] != 0x02 {
		return 0, false
	}
	vLen, next, ok := parseBERLen(resp, pos+1)
	if !ok {
		return 0, false
	}
	pos = next + vLen
	// Community OCTET STRING (0x04)
	if pos >= len(resp) || resp[pos] != 0x04 {
		return 0, false
	}
	cLen, next, ok := parseBERLen(resp, pos+1)
	if !ok {
		return 0, false
	}
	pos = next + cLen
	// PDU tag: ONLY accept response PDUs (0xa2 GetResponse-PDU, 0xa8 Report-PDU),
	// rejecting echoed GetRequest-PDU (0xa0) or other request-type PDUs (DI-02).
	if pos >= len(resp) || (resp[pos] != 0xa2 && resp[pos] != 0xa8) {
		return 0, false
	}
	_, pos, ok = parseBERLen(resp, pos+1)
	if !ok {
		return 0, false
	}
	// Request-ID INTEGER (0x02)
	if pos >= len(resp) || resp[pos] != 0x02 {
		return 0, false
	}
	idLen, next, ok := parseBERLen(resp, pos+1)
	if !ok || idLen <= 0 || idLen > 5 {
		return 0, false
	}
	var reqID uint32
	for i := 0; i < idLen; i++ {
		reqID = (reqID << 8) | uint32(resp[next+i])
	}
	return reqID, true
}

func (p *SNMPv2cProbe) Classify(target ProbeTarget, resp []byte, cookie uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 16 || resp[0] != 0x30 {
		return nil, false
	}
	reqID, ok := extractSNMPRequestID(resp)
	if !ok {
		return nil, false
	}
	if cookie != 0 && reqID != uint32(cookie&0x7fffffff) {
		return nil, false
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "snmp",
		InitialBanner: []byte("SNMPv2c " + printableASCII(resp)),
		DiscoveredAt:  rxTime,
	}, true
}

// STUNProbe sends an RFC 5389 STUN Binding Request (port 3478).
type STUNProbe struct{}

func (p *STUNProbe) Name() string            { return "stun" }
func (p *STUNProbe) DefaultPorts() []uint16  { return []uint16{3478} }
func (p *STUNProbe) RequiredSrcPort() uint16 { return 0 }

func (p *STUNProbe) Prepare(_ ProbeTarget, cookie uint64, dst []byte) (int, error) {
	if len(dst) < 20 {
		return 0, nil
	}
	// Type=0x0001 (Binding Request), Len=0, MagicCookie=0x2112A442, TxID (12 bytes)
	pkt := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint64(pkt[8:16], cookie)
	copy(dst, pkt)
	return 20, nil
}

func (p *STUNProbe) Classify(target ProbeTarget, resp []byte, cookie uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 20 || resp[0] != 0x01 || resp[1] != 0x01 {
		return nil, false
	}
	if binary.BigEndian.Uint32(resp[4:8]) != 0x2112a442 || binary.BigEndian.Uint64(resp[8:16]) != cookie {
		return nil, false
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "stun",
		InitialBanner: []byte("STUN Binding Success " + hex.EncodeToString(resp)),
		DiscoveredAt:  rxTime,
	}, true
}

// NetBIOSProbe sends a NetBIOS Name Service (NBSTAT) query (port 137).
type NetBIOSProbe struct{}

func (p *NetBIOSProbe) Name() string            { return "netbios" }
func (p *NetBIOSProbe) DefaultPorts() []uint16  { return []uint16{137} }
func (p *NetBIOSProbe) RequiredSrcPort() uint16 { return 0 }

func (p *NetBIOSProbe) Prepare(_ ProbeTarget, cookie uint64, dst []byte) (int, error) {
	pkt := []byte{
		0x00, 0x00, // TxID
		0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x20, 'C', 'K', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
		'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 0x00,
		0x00, 0x21, 0x00, 0x01, // NBSTAT IN
	}
	if len(dst) < len(pkt) {
		return 0, nil
	}
	copy(dst, pkt)
	binary.BigEndian.PutUint16(dst[0:2], uint16(cookie&0xffff))
	return len(pkt), nil
}

func (p *NetBIOSProbe) Classify(target ProbeTarget, resp []byte, cookie uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 12 || binary.BigEndian.Uint16(resp[0:2]) != uint16(cookie&0xffff) || resp[2]&0x80 == 0 {
		return nil, false
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "netbios",
		InitialBanner: []byte("NetBIOS " + printableASCII(resp)),
		DiscoveredAt:  rxTime,
	}, true
}

// BACnetProbe sends a BACnet/IP ReadProperty (Object-Name) request (port 47808).
type BACnetProbe struct{}

func (p *BACnetProbe) Name() string            { return "bacnet" }
func (p *BACnetProbe) DefaultPorts() []uint16  { return []uint16{47808} }
func (p *BACnetProbe) RequiredSrcPort() uint16 { return 0 }

func (p *BACnetProbe) Prepare(_ ProbeTarget, _ uint64, dst []byte) (int, error) {
	// BVLC Unicast + NPDU + APDU Confirmed-REQ ReadProperty(Device, 0, Object-Name)
	pkt := []byte{
		0x81, 0x0a, 0x00, 0x11, // BVLC Original-Unicast-NPDU, len 17
		0x01, 0x04, // NPDU v1, expecting reply
		0x00, 0x05, 0x01, 0x0c, // APDU Confirmed-REQ, InvokeID=1, ReadProperty
		0x0c, 0x02, 0x3f, 0xff, 0xff, // Object: Device wildcard
		0x19, 0x4d, // Property: Object-Name (77)
	}
	if len(dst) < len(pkt) {
		return 0, nil
	}
	copy(dst, pkt)
	return len(pkt), nil
}

func (p *BACnetProbe) Classify(target ProbeTarget, resp []byte, _ uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 6 || resp[0] != 0x81 {
		return nil, false
	}
	// Reject echoed Original-Unicast Confirmed-REQ (APDU PDU type 0x00).
	if resp[1] == 0x0a && len(resp) >= 7 && (resp[6]&0xf0) == 0x00 {
		return nil, false
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "bacnet",
		InitialBanner: []byte("BACnet/IP " + printableASCII(resp)),
		DiscoveredAt:  rxTime,
	}, true
}

// TFTPProbe sends a TFTP RRQ for a non-existent probe file to detect TFTP error/data responses (port 69).
type TFTPProbe struct{}

func (p *TFTPProbe) Name() string            { return "tftp" }
func (p *TFTPProbe) DefaultPorts() []uint16  { return []uint16{69} }
func (p *TFTPProbe) RequiredSrcPort() uint16 { return 0 }

func (p *TFTPProbe) Prepare(_ ProbeTarget, _ uint64, dst []byte) (int, error) {
	pkt := []byte{0x00, 0x01, 'p', 'r', 'o', 'b', 'e', 0x00, 'o', 'c', 't', 'e', 't', 0x00}
	if len(dst) < len(pkt) {
		return 0, nil
	}
	copy(dst, pkt)
	return len(pkt), nil
}

func (p *TFTPProbe) Classify(target ProbeTarget, resp []byte, _ uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 4 || resp[0] != 0x00 || (resp[1] != 0x03 && resp[1] != 0x05) {
		return nil, false
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "tftp",
		InitialBanner: []byte("TFTP " + printableASCII(resp)),
		DiscoveredAt:  rxTime,
	}, true
}

func printableASCII(b []byte) string {
	var out bytes.Buffer
	for _, c := range b {
		if c >= 32 && c <= 126 {
			out.WriteByte(c)
		} else if out.Len() > 0 && out.Bytes()[out.Len()-1] != ' ' {
			out.WriteByte(' ')
		}
	}
	s := string(bytes.TrimSpace(out.Bytes()))
	if len(s) > 256 {
		return s[:256]
	}
	return s
}
