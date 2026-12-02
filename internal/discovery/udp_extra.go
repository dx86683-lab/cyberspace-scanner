package discovery

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// ExtraUDPProbes returns modern & ICS/network clean-room UDP probes (QUIC/HTTP3, CoAP, SSDP, mDNS, IPMI, ONVIF, NAT-PMP, KNX, IKEv2, RADIUS, XDMCP, OpenVPN, WireGuard).
func ExtraUDPProbes() []StatelessUDPProbe {
	return []StatelessUDPProbe{
		&QUICProbe{},
		&CoAPProbe{},
		&SSDPProbe{},
		&MDNSProbe{},
		&IPMIProbe{},
		&ONVIFProbe{},
		&NATPMPProbe{},
		&KNXProbe{},
		&IKEProbe{},
		&RADIUSProbe{},
		&XDMCPProbe{},
		&OpenVPNProbe{},
		&WireGuardProbe{},
	}
}

// QUICProbe sends an RFC 9000 QUIC Initial packet with reserved version 0x0a0a0a0a to trigger Version Negotiation (UDP 443/8443).
type QUICProbe struct{}

func (p *QUICProbe) Name() string            { return "quic" }
func (p *QUICProbe) DefaultPorts() []uint16  { return []uint16{443, 8443} }
func (p *QUICProbe) RequiredSrcPort() uint16 { return 0 }

func (p *QUICProbe) Prepare(_ ProbeTarget, cookie uint64, dst []byte) (int, error) {
	if len(dst) < 1200 {
		// QUIC Initial packets require >= 1200 bytes; send compact probe if buffer is smaller.
		n := len(dst)
		if n < 32 {
			return 0, nil
		}
		for i := 0; i < n; i++ {
			dst[i] = 0
		}
		dst[0] = 0xc0 // Long header, Initial
		binary.BigEndian.PutUint32(dst[1:5], 0x0a0a0a0a) // Grease version -> forces Version Negotiation
		dst[5] = 8                                       // DCID len
		binary.BigEndian.PutUint64(dst[6:14], cookie)
		dst[14] = 8 // SCID len
		binary.BigEndian.PutUint64(dst[15:23], cookie^0x51554943)
		return n, nil
	}
	for i := 0; i < 1200; i++ {
		dst[i] = 0
	}
	dst[0] = 0xc0
	binary.BigEndian.PutUint32(dst[1:5], 0x0a0a0a0a)
	dst[5] = 8
	binary.BigEndian.PutUint64(dst[6:14], cookie)
	dst[14] = 8
	binary.BigEndian.PutUint64(dst[15:23], cookie^0x51554943)
	return 1200, nil
}

func (p *QUICProbe) Classify(target ProbeTarget, resp []byte, cookie uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	// Strict RFC 9000 validation: Long Header bit (0x80) must be set, and either:
	// (a) Version Negotiation (version == 0x00000000) echoing our DCID/SCID cookie and listing >=1 4-byte version, OR
	// (b) QUIC v1 (0x00000001) / v2 (0x6b3343cf) / draft (0xff0000xx) Long Header packet.
	if len(resp) < 15 || (resp[0]&0x80) == 0 {
		return nil, false
	}
	ver := binary.BigEndian.Uint32(resp[1:5])
	dcidLen := int(resp[5])
	if 6+dcidLen+1 > len(resp) {
		return nil, false
	}
	scidLen := int(resp[6+dcidLen])
	hdrEnd := 7 + dcidLen + scidLen
	if hdrEnd > len(resp) {
		return nil, false
	}

	banner := ""
	if ver == 0 {
		// Version Negotiation MUST echo client's SCID as DCID (cookie^0x51554943) and DCID as SCID (cookie)
		// and contain at least one 4-byte supported version after the CIDs.
		if hdrEnd+4 > len(resp) || (len(resp)-hdrEnd)%4 != 0 {
			return nil, false
		}
		if dcidLen == 8 && cookie != 0 {
			gotDCID := binary.BigEndian.Uint64(resp[6:14])
			if gotDCID != (cookie^0x51554943) && gotDCID != cookie {
				return nil, false
			}
		}
		var vers []string
		for off := hdrEnd; off+4 <= len(resp) && len(vers) < 8; off += 4 {
			v := binary.BigEndian.Uint32(resp[off : off+4])
			if (v & 0x0f0f0f0f) == 0x0a0a0a0a {
				continue
			}
			vers = append(vers, fmt.Sprintf("0x%08x", v))
		}
		banner = fmt.Sprintf("QUIC/HTTP3 VersionNeg versions=%v", vers)
	} else if ver == 0x00000001 || ver == 0x6b3343cf || (ver&0xffffff00) == 0xff000000 {
		banner = fmt.Sprintf("QUIC/HTTP3 version=0x%08x %s", ver, hex.EncodeToString(resp[:min(len(resp), 24)]))
	} else {
		return nil, false
	}

	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "quic",
		InitialBanner: []byte(banner),
		DiscoveredAt:  rxTime,
	}, true
}

// CoAPProbe sends a CoAP Confirmable GET /.well-known/core (UDP 5683).
type CoAPProbe struct{}

func (p *CoAPProbe) Name() string            { return "coap" }
func (p *CoAPProbe) DefaultPorts() []uint16  { return []uint16{5683} }
func (p *CoAPProbe) RequiredSrcPort() uint16 { return 0 }

func (p *CoAPProbe) Prepare(_ ProbeTarget, cookie uint64, dst []byte) (int, error) {
	pkt := []byte{
		0x40, 0x01, 0x00, 0x00, // Ver=1, CON, GET, MsgID
		0xbb, '.', 'w', 'e', 'l', 'l', '-', 'k', 'n', 'o', 'w', 'n',
		0x04, 'c', 'o', 'r', 'e',
	}
	if len(dst) < len(pkt) {
		return 0, nil
	}
	copy(dst, pkt)
	binary.BigEndian.PutUint16(dst[2:4], uint16(cookie&0xffff))
	return len(pkt), nil
}

func (p *CoAPProbe) Classify(target ProbeTarget, resp []byte, cookie uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 4 || (resp[0]>>6) != 1 {
		return nil, false
	}
	if cookie != 0 && binary.BigEndian.Uint16(resp[2:4]) != uint16(cookie&0xffff) {
		return nil, false
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "coap",
		InitialBanner: []byte("CoAP " + printableASCII(resp)),
		DiscoveredAt:  rxTime,
	}, true
}

// SSDPProbe sends a UPnP SSDP M-SEARCH discovery packet (UDP 1900).
type SSDPProbe struct{}

func (p *SSDPProbe) Name() string            { return "ssdp" }
func (p *SSDPProbe) DefaultPorts() []uint16  { return []uint16{1900} }
func (p *SSDPProbe) RequiredSrcPort() uint16 { return 0 }

func (p *SSDPProbe) Prepare(_ ProbeTarget, _ uint64, dst []byte) (int, error) {
	req := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
	if len(dst) < len(req) {
		return 0, nil
	}
	copy(dst, req)
	return len(req), nil
}

func (p *SSDPProbe) Classify(target ProbeTarget, resp []byte, _ uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 12 {
		return nil, false
	}
	upper := strings.ToUpper(string(resp[:min(len(resp), 256)]))
	// Reject echoed M-SEARCH requests.
	if strings.HasPrefix(upper, "M-SEARCH ") {
		return nil, false
	}
	if !strings.HasPrefix(upper, "HTTP/1.") && !strings.HasPrefix(upper, "NOTIFY ") &&
		!strings.Contains(upper, "ST:") && !strings.Contains(upper, "USN:") && !strings.Contains(upper, "LOCATION:") {
		return nil, false
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "ssdp",
		InitialBanner: []byte(printableASCII(resp)),
		DiscoveredAt:  rxTime,
	}, true
}

// MDNSProbe sends an mDNS PTR query for _services._dns-sd._udp.local (UDP 5353).
type MDNSProbe struct{}

func (p *MDNSProbe) Name() string            { return "mdns" }
func (p *MDNSProbe) DefaultPorts() []uint16  { return []uint16{5353} }
func (p *MDNSProbe) RequiredSrcPort() uint16 { return 0 }

func (p *MDNSProbe) Prepare(_ ProbeTarget, _ uint64, dst []byte) (int, error) {
	pkt := []byte{
		0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x09, '_', 's', 'e', 'r', 'v', 'i', 'c', 'e', 's',
		0x07, '_', 'd', 'n', 's', '-', 's', 'd',
		0x04, '_', 'u', 'd', 'p',
		0x05, 'l', 'o', 'c', 'a', 'l', 0x00,
		0x00, 0x0c, 0x00, 0x01,
	}
	if len(dst) < len(pkt) {
		return 0, nil
	}
	copy(dst, pkt)
	return len(pkt), nil
}

func (p *MDNSProbe) Classify(target ProbeTarget, resp []byte, _ uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 12 || resp[2]&0x80 == 0 {
		return nil, false
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "mdns",
		InitialBanner: []byte("mDNS " + printableASCII(resp)),
		DiscoveredAt:  rxTime,
	}, true
}

// IPMIProbe sends an ASF Presence Ping over RMCP (UDP 623).
type IPMIProbe struct{}

func (p *IPMIProbe) Name() string            { return "ipmi" }
func (p *IPMIProbe) DefaultPorts() []uint16  { return []uint16{623} }
func (p *IPMIProbe) RequiredSrcPort() uint16 { return 0 }

func (p *IPMIProbe) Prepare(_ ProbeTarget, _ uint64, dst []byte) (int, error) {
	pkt := []byte{0x06, 0x00, 0xff, 0x06, 0x00, 0x00, 0x11, 0xbe, 0x80, 0x00, 0x00, 0x00}
	if len(dst) < len(pkt) {
		return 0, nil
	}
	copy(dst, pkt)
	return len(pkt), nil
}

func (p *IPMIProbe) Classify(target ProbeTarget, resp []byte, _ uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 12 || resp[0] != 0x06 {
		return nil, false
	}
	// Reject echoed ASF Presence Ping request (RMCP class 0x06, message type 0x80).
	if resp[3] == 0x06 && resp[8] == 0x80 {
		return nil, false
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "ipmi",
		InitialBanner: []byte("IPMI/RMCP " + hex.EncodeToString(resp[:min(len(resp), 28)])),
		DiscoveredAt:  rxTime,
	}, true
}

// ONVIFProbe sends a WS-Discovery SOAP Probe (UDP 3702).
type ONVIFProbe struct{}

func (p *ONVIFProbe) Name() string            { return "onvif" }
func (p *ONVIFProbe) DefaultPorts() []uint16  { return []uint16{3702} }
func (p *ONVIFProbe) RequiredSrcPort() uint16 { return 0 }

func (p *ONVIFProbe) Prepare(_ ProbeTarget, _ uint64, dst []byte) (int, error) {
	req := `<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><e:Header><w:MessageID>uuid:00000000-0000-0000-0000-000000000001</w:MessageID><w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header><e:Body><d:Probe/></e:Body></e:Envelope>`
	if len(dst) < len(req) {
		return 0, nil
	}
	copy(dst, req)
	return len(req), nil
}

func (p *ONVIFProbe) Classify(target ProbeTarget, resp []byte, _ uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 20 {
		return nil, false
	}
	// DI-02: Parse genuine XML element structure with stdlib encoding/xml so comments, HTML pages,
	// and prose text never spoof ONVIF/WS-Discovery, while default-namespace SOAP envelopes
	// (<Envelope xmlns="..."><Header/><Body>...) and MTU-truncated UDP packets classify accurately.
	dec := xml.NewDecoder(bytes.NewReader(resp))
	var (
		seenRoot          bool
		hasEnvelope       bool
		hasWSDResponseTag bool
		elementCount      int
	)
	for {
		tok, err := dec.Token()
		if err != nil {
			// Tolerate trailing truncation in MTU-limited UDP responses after valid start elements.
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		elementCount++
		if elementCount > 512 {
			break
		}
		local := strings.ToLower(se.Name.Local)
		if !seenRoot {
			seenRoot = true
			if local != "envelope" {
				return nil, false
			}
			hasEnvelope = true
		}
		// DI-02: Require a genuine WS-Discovery response element (ProbeMatches/ProbeMatch/ResolveMatches)
		// so echoed or passive Probe request envelopes (<d:Probe/>) are never classified as device responses.
		if local == "probematches" || local == "probematch" || local == "resolvematches" || local == "resolvematch" {
			hasWSDResponseTag = true
		}
	}
	if !hasEnvelope || !hasWSDResponseTag {
		return nil, false
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "onvif",
		InitialBanner: []byte(printableASCII(resp)),
		DiscoveredAt:  rxTime,
	}, true
}

// NATPMPProbe sends an RFC 6886 NAT-PMP external address request (UDP 5351).
type NATPMPProbe struct{}

func (p *NATPMPProbe) Name() string            { return "nat-pmp" }
func (p *NATPMPProbe) DefaultPorts() []uint16  { return []uint16{5351} }
func (p *NATPMPProbe) RequiredSrcPort() uint16 { return 0 }

func (p *NATPMPProbe) Prepare(_ ProbeTarget, _ uint64, dst []byte) (int, error) {
	if len(dst) < 2 {
		return 0, nil
	}
	dst[0], dst[1] = 0x00, 0x00
	return 2, nil
}

func (p *NATPMPProbe) Classify(target ProbeTarget, resp []byte, _ uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 12 || resp[0] != 0x00 || resp[1] != 0x80 {
		return nil, false
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "nat-pmp",
		InitialBanner: []byte(fmt.Sprintf("NAT-PMP external_ip=%d.%d.%d.%d", resp[8], resp[9], resp[10], resp[11])),
		DiscoveredAt:  rxTime,
	}, true
}

// KNXProbe sends a KNXnet/IP Description Request (UDP 3671).
type KNXProbe struct{}

func (p *KNXProbe) Name() string            { return "knx" }
func (p *KNXProbe) DefaultPorts() []uint16  { return []uint16{3671} }
func (p *KNXProbe) RequiredSrcPort() uint16 { return 0 }

func (p *KNXProbe) Prepare(_ ProbeTarget, _ uint64, dst []byte) (int, error) {
	pkt := []byte{0x06, 0x10, 0x02, 0x03, 0x00, 0x0e, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	if len(dst) < len(pkt) {
		return 0, nil
	}
	copy(dst, pkt)
	return len(pkt), nil
}

func (p *KNXProbe) Classify(target ProbeTarget, resp []byte, _ uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 6 || resp[0] != 0x06 || resp[1] != 0x10 {
		return nil, false
	}
	// Reject echoed KNXnet/IP Description Request (0x0203).
	if resp[2] == 0x02 && resp[3] == 0x03 {
		return nil, false
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "knx",
		InitialBanner: []byte("KNXnet/IP " + printableASCII(resp)),
		DiscoveredAt:  rxTime,
	}, true
}

// IKEProbe sends a spec-compliant RFC 7296 IKEv2 IKE_SA_INIT packet containing SA Proposal
// (AES-CBC-128 + HMAC-SHA256 + PRF-SHA256 + DH Group 14), KE (Group 14), and Nonce payloads (UDP 500).
type IKEProbe struct{}

func (p *IKEProbe) Name() string            { return "ike" }
func (p *IKEProbe) DefaultPorts() []uint16  { return []uint16{500} }
func (p *IKEProbe) RequiredSrcPort() uint16 { return 0 }

func (p *IKEProbe) Prepare(_ ProbeTarget, cookie uint64, dst []byte) (int, error) {
	// SA payload (48B): Proposal #1 IKE, 4 transforms (ENCR AES-128, PRF SHA256, INTEG SHA256, DH Grp14)
	saPayload := []byte{
		34, 0, 0, 48, // Next=KE(34), len=48
		0, 0, 0, 44, 1, 1, 0, 4, // Last proposal, len=44, prop#=1, proto=IKE(1), spiSize=0, numTransforms=4
		3, 0, 0, 12, 1, 0, 0, 12, 0x80, 0x0e, 0x00, 0x80, // Transform 1: ENCR_AES_CBC (12), KeyLen=128
		3, 0, 0, 8, 2, 0, 0, 5, // Transform 2: PRF_HMAC_SHA2_256 (5)
		3, 0, 0, 8, 3, 0, 0, 12, // Transform 3: AUTH_HMAC_SHA2_256_128 (12)
		0, 0, 0, 8, 4, 0, 0, 14, // Transform 4: DH Group 14 (2048-bit MODP)
	}
	// KE payload (8 + 256 = 264B): Next=Nonce(40), DH Group 14 (0x000e)
	kePayload := make([]byte, 8+256)
	kePayload[0] = 40 // Next=Nonce(40)
	binary.BigEndian.PutUint16(kePayload[2:4], uint16(len(kePayload)))
	binary.BigEndian.PutUint16(kePayload[4:6], 14) // DH Group 14
	binary.BigEndian.PutUint64(kePayload[8:16], cookie^0x494b457632)
	kePayload[len(kePayload)-1] = 0x03

	// Nonce payload (4 + 32 = 36B): Next=None(0)
	noncePayload := make([]byte, 4+32)
	binary.BigEndian.PutUint16(noncePayload[2:4], uint16(len(noncePayload)))
	binary.BigEndian.PutUint64(noncePayload[4:12], cookie)

	total := 28 + len(saPayload) + len(kePayload) + len(noncePayload)
	if len(dst) < total {
		return 0, nil
	}
	for i := 0; i < 28; i++ {
		dst[i] = 0
	}
	binary.BigEndian.PutUint64(dst[0:8], cookie)
	dst[16] = 33   // NextPayload = SA (33)
	dst[17] = 0x20 // IKEv2 (2.0)
	dst[18] = 0x22 // Exchange = IKE_SA_INIT (34)
	dst[19] = 0x08 // Flags = Initiator
	binary.BigEndian.PutUint32(dst[24:28], uint32(total))
	off := 28
	copy(dst[off:], saPayload)
	off += len(saPayload)
	copy(dst[off:], kePayload)
	off += len(kePayload)
	copy(dst[off:], noncePayload)
	return total, nil
}

func (p *IKEProbe) Classify(target ProbeTarget, resp []byte, cookie uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 28 {
		return nil, false
	}
	// Verify echoed Initiator SPI (first 8 bytes) when cookie is non-zero, and valid IKE version (1.0 or 2.0).
	if cookie != 0 && binary.BigEndian.Uint64(resp[0:8]) != cookie {
		return nil, false
	}
	majVer := resp[17] >> 4
	if majVer != 1 && majVer != 2 {
		return nil, false
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "ike",
		InitialBanner: []byte(fmt.Sprintf("IKEv%d.%d exch=%d flags=0x%02x %s", majVer, resp[17]&0x0f, resp[18], resp[19], hex.EncodeToString(resp[:min(len(resp), 28)]))),
		DiscoveredAt:  rxTime,
	}, true
}

// RADIUSProbe sends a RADIUS Access-Request probe (UDP 1812).
type RADIUSProbe struct{}

func (p *RADIUSProbe) Name() string            { return "radius" }
func (p *RADIUSProbe) DefaultPorts() []uint16  { return []uint16{1812} }
func (p *RADIUSProbe) RequiredSrcPort() uint16 { return 0 }

func (p *RADIUSProbe) Prepare(_ ProbeTarget, cookie uint64, dst []byte) (int, error) {
	if len(dst) < 20 {
		return 0, nil
	}
	for i := 0; i < 20; i++ {
		dst[i] = 0
	}
	dst[0] = 0x01 // Access-Request
	dst[1] = byte(cookie & 0xff)
	binary.BigEndian.PutUint16(dst[2:4], 20)
	binary.BigEndian.PutUint64(dst[4:12], cookie)
	return 20, nil
}

func (p *RADIUSProbe) Classify(target ProbeTarget, resp []byte, cookie uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 20 || (resp[0] != 2 && resp[0] != 3 && resp[0] != 11) {
		return nil, false
	}
	if cookie != 0 && resp[1] != byte(cookie&0xff) {
		return nil, false
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "radius",
		InitialBanner: []byte(fmt.Sprintf("RADIUS code=%d", resp[0])),
		DiscoveredAt:  rxTime,
	}, true
}

// XDMCPProbe sends an XDMCP Query packet (UDP 177).
type XDMCPProbe struct{}

func (p *XDMCPProbe) Name() string            { return "xdmcp" }
func (p *XDMCPProbe) DefaultPorts() []uint16  { return []uint16{177} }
func (p *XDMCPProbe) RequiredSrcPort() uint16 { return 0 }

func (p *XDMCPProbe) Prepare(_ ProbeTarget, _ uint64, dst []byte) (int, error) {
	pkt := []byte{0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00}
	if len(dst) < len(pkt) {
		return 0, nil
	}
	copy(dst, pkt)
	return len(pkt), nil
}

func (p *XDMCPProbe) Classify(target ProbeTarget, resp []byte, _ uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	if len(resp) < 6 || resp[0] != 0x00 || resp[1] != 0x01 {
		return nil, false
	}
	// Reject echoed XDMCP Query request (0x0002).
	if resp[2] == 0x00 && resp[3] == 0x02 {
		return nil, false
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "xdmcp",
		InitialBanner: []byte("XDMCP " + printableASCII(resp)),
		DiscoveredAt:  rxTime,
	}, true
}

// OpenVPNProbe sends a P_CONTROL_HARD_RESET_CLIENT_V2 (opcode 7 = 0x38) control packet (UDP 1194).
type OpenVPNProbe struct{}

func (p *OpenVPNProbe) Name() string            { return "openvpn" }
func (p *OpenVPNProbe) DefaultPorts() []uint16  { return []uint16{1194} }
func (p *OpenVPNProbe) RequiredSrcPort() uint16 { return 0 }

func (p *OpenVPNProbe) Prepare(_ ProbeTarget, cookie uint64, dst []byte) (int, error) {
	if len(dst) < 14 {
		return 0, nil
	}
	dst[0] = 0x38 // P_CONTROL_HARD_RESET_CLIENT_V2 (7 << 3 | key_id=0)
	binary.BigEndian.PutUint64(dst[1:9], cookie|1)
	dst[9] = 0x00                                  // ack_array_len = 0
	binary.BigEndian.PutUint32(dst[10:14], 0)      // message_packet_id = 0
	return 14, nil
}

func (p *OpenVPNProbe) Classify(target ProbeTarget, resp []byte, cookie uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	// P_CONTROL_HARD_RESET_SERVER_V2 (opcode 8 = 0x40) or V1 (opcode 2 = 0x10).
	if len(resp) < 14 {
		return nil, false
	}
	opcode := resp[0] >> 3
	if opcode != 8 && opcode != 2 {
		return nil, false
	}
	// Verify server ACK references our session ID if ACK count > 0.
	if resp[9] > 0 && len(resp) >= 14+int(resp[9])*4+8 && cookie != 0 {
		off := 10 + int(resp[9])*4
		if binary.BigEndian.Uint64(resp[off:off+8]) != (cookie | 1) {
			return nil, false
		}
	}
	return &schema.DiscoveryHit{
		IP:            target.IP,
		Port:          target.Port,
		Transport:     "udp",
		ProtocolHint:  "openvpn",
		InitialBanner: []byte(fmt.Sprintf("OpenVPN opcode=%d %s", opcode, hex.EncodeToString(resp[:min(len(resp), 26)]))),
		DiscoveredAt:  rxTime,
	}, true
}

// WireGuardProbe sends a 148-byte WireGuard Handshake Initiation (Type 1) frame to detect
// servers responding with Cookie Reply (Type 3) or Handshake Response (Type 2) on UDP 51820.
type WireGuardProbe struct{}

func (p *WireGuardProbe) Name() string            { return "wireguard" }
func (p *WireGuardProbe) DefaultPorts() []uint16  { return []uint16{51820} }
func (p *WireGuardProbe) RequiredSrcPort() uint16 { return 0 }

func (p *WireGuardProbe) Prepare(_ ProbeTarget, cookie uint64, dst []byte) (int, error) {
	if len(dst) < 148 {
		return 0, nil
	}
	for i := 0; i < 148; i++ {
		dst[i] = 0
	}
	dst[0] = 0x01 // Type 1: Handshake Initiation
	binary.LittleEndian.PutUint32(dst[4:8], uint32(cookie&0xffffffff))
	binary.BigEndian.PutUint64(dst[8:16], cookie^0x5769726547756172)
	return 148, nil
}

func (p *WireGuardProbe) Classify(target ProbeTarget, resp []byte, cookie uint64, rxTime time.Time) (*schema.DiscoveryHit, bool) {
	// Type 2 = Handshake Response (92 bytes), Type 3 = Cookie Reply (64 bytes).
	if (len(resp) == 92 && resp[0] == 0x02 && resp[1] == 0 && resp[2] == 0 && resp[3] == 0) ||
		(len(resp) == 64 && resp[0] == 0x03 && resp[1] == 0 && resp[2] == 0 && resp[3] == 0) {
		recvIdx := binary.LittleEndian.Uint32(resp[8:12])
		if resp[0] == 0x03 {
			recvIdx = binary.LittleEndian.Uint32(resp[4:8])
		}
		if cookie != 0 && recvIdx != uint32(cookie&0xffffffff) {
			return nil, false
		}
		return &schema.DiscoveryHit{
			IP:            target.IP,
			Port:          target.Port,
			Transport:     "udp",
			ProtocolHint:  "wireguard",
			InitialBanner: []byte(fmt.Sprintf("WireGuard msg_type=%d len=%d", resp[0], len(resp))),
			DiscoveredAt:  rxTime,
		}, true
	}
	return nil, false
}
