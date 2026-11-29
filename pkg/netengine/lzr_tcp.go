package netengine

import (
	"bytes"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

const (
	TCPFlagPSH = 0x08

	// DefaultLZRSourcePortMin and DefaultLZRSourcePortMax define the dedicated ephemeral source
	// port range for userspace stateless TCP LZR handshakes (USENIX Security '21).
	// Operators running --engine=lzr should suppress kernel auto-RST on this range:
	//   iptables -A OUTPUT -p tcp --tcp-flags RST RST --sport 50000:50255 -j DROP
	DefaultLZRSourcePortMin uint16 = 50000
	DefaultLZRSourcePortMax uint16 = 50255

	lzrMaxFlows = 65536
)

// BuildTCPData constructs a complete Ethernet + IPv4 + 20-byte TCP (+ optional payload) frame
// for userspace stateless ACK / ACK+PSH / RST transmission with zero heap allocations.
func (pt *PacketTemplate) BuildTCPData(dst []byte, dstIP uint32, srcPort, dstPort uint16, seq, ack uint32, flags uint8, payload []byte) int {
	tcpLen := TCPHeaderLen + len(payload)
	totalLen := EthHeaderLen + IPv4HeaderLen + tcpLen
	if len(dst) < totalLen || IPv4HeaderLen+tcpLen > 1500 {
		return 0
	}

	// Ethernet header (14 bytes)
	copy(dst[0:6], pt.DstMAC[:])
	copy(dst[6:12], pt.SrcMAC[:])
	binary.BigEndian.PutUint16(dst[12:14], EtherTypeIPv4)

	// IPv4 header (20 bytes)
	ip := dst[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	ip[0] = 0x45
	ip[1] = 0x00
	binary.BigEndian.PutUint16(ip[2:4], uint16(IPv4HeaderLen+tcpLen))
	binary.BigEndian.PutUint16(ip[4:6], uint16(seq^uint32(dstPort)^uint32(flags)))
	binary.BigEndian.PutUint16(ip[6:8], 0x4000) // Don't Fragment
	ip[8] = pt.TTL
	ip[9] = IPProtoTCP
	ip[10] = 0
	ip[11] = 0
	copy(ip[12:16], pt.SrcIP[:])
	binary.BigEndian.PutUint32(ip[16:20], dstIP)
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip, 0))

	// TCP header (20 bytes) + payload
	tcp := dst[EthHeaderLen+IPv4HeaderLen : totalLen]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 0x50 // Data offset 5 (20 bytes)
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 64240)
	tcp[16] = 0
	tcp[17] = 0
	tcp[18] = 0
	tcp[19] = 0
	if len(payload) > 0 {
		copy(tcp[TCPHeaderLen:], payload)
	}

	pseudo := pseudoHeaderSum(pt.SrcIP, dstIP, IPProtoTCP, uint16(tcpLen))
	binary.BigEndian.PutUint16(tcp[16:18], checksum(tcp, pseudo))
	return totalLen
}

// ParsedTCPFrame holds zero-alloc parsed IPv4/TCP metadata and accurately IP-length-clamped payload.
type ParsedTCPFrame struct {
	SrcIP   uint32
	SrcPort uint16
	DstPort uint16
	SeqNum  uint32
	AckNum  uint32
	Flags   uint8
	TTL     uint8
	DF      bool
	Window  uint16
	Payload []byte
	SYNACK  ParsedSYNACK
}

// ParseEthernetTCP parses any non-fragmented incoming IPv4 TCP frame (SYN-ACK, PSH+ACK, ACK, RST, FIN)
// clamping payload bytes strictly to the IPv4 TotalLength field to strip trailing Ethernet padding.
func ParseEthernetTCP(frame []byte, out *ParsedTCPFrame) bool {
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
	ipTotal := int(binary.BigEndian.Uint16(ip[2:4]))
	if ihl < IPv4HeaderLen || ipTotal < ihl+TCPHeaderLen {
		return false
	}
	if ipTotal > len(ip) {
		ipTotal = len(ip)
	}
	tcp := ip[ihl:ipTotal]
	if len(tcp) < TCPHeaderLen {
		return false
	}
	tcpHdrLen := int(tcp[12]>>4) * 4
	if tcpHdrLen < TCPHeaderLen || tcpHdrLen > len(tcp) {
		return false
	}

	out.SrcIP = binary.BigEndian.Uint32(ip[12:16])
	out.SrcPort = binary.BigEndian.Uint16(tcp[0:2])
	out.DstPort = binary.BigEndian.Uint16(tcp[2:4])
	out.SeqNum = binary.BigEndian.Uint32(tcp[4:8])
	out.AckNum = binary.BigEndian.Uint32(tcp[8:12])
	out.Flags = tcp[13]
	out.TTL = ip[8]
	out.DF = (ip[6] & 0x40) != 0
	out.Window = binary.BigEndian.Uint16(tcp[14:16])
	out.Payload = tcp[tcpHdrLen:]

	if out.Flags&(TCPFlagSYN|TCPFlagACK) == (TCPFlagSYN|TCPFlagACK) && out.Flags&TCPFlagRST == 0 {
		ParseEthernetSYNACK(frame[:EthHeaderLen+ipTotal], &out.SYNACK)
	}
	return true
}

// LZRFlowKey uniquely identifies an active userspace TCP LZR 4-tuple (8 bytes).
type LZRFlowKey struct {
	DstIP   uint32
	DstPort uint16
	SrcPort uint16
}

type lzrFlowState uint8

const (
	lzrStateAwaitBanner lzrFlowState = 1 // sent pure ACK (server-first protocol)
	lzrStateProbeSent   lzrFlowState = 2 // sent ACK+PSH with benign greeting probe
	lzrStateDone        lzrFlowState = 3
)

// lzrFlow tracks one in-flight userspace stateless TCP LZR handshake (~64 bytes).
type lzrFlow struct {
	ClientSeq uint32
	ServerSeq uint32
	State     lzrFlowState
	CreatedNs int64
	TCPInfo   *schema.TCPInfo
	ProbeData []byte
}

// LZRResult is emitted by LZRStateMachine once a service responds or a middlebox/tarpit is classified.
type LZRResult struct {
	DstIP             uint32
	DstPort           uint16
	InitialBanner     []byte
	TCPInfo           *schema.TCPInfo
	MiddleboxFiltered bool
	FilterReason      string
}

var (
	lzrHTTPProbe = []byte("GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: CyberspaceScanner/1.3\r\n\r\n")
)

func isServerFirstPort(port uint16) bool {
	switch port {
	case 21, 22, 25, 110, 143, 587, 2222, 3306, 4222, 5900:
		return true
	}
	return false
}

// LZRStateMachine implements a pure-Go USENIX Security '21 userspace stateless TCP LZR engine:
// upon SYN-ACK, it completes the 3-way handshake in userspace with ACK / ACK+PSH (sending a benign
// protocol-agnostic greeting), captures the first application response packet, filters SYN-proxy /
// RST-on-data / echo middleboxes, and cleanly resets the flow without creating kernel TIME_WAIT sockets.
type LZRStateMachine struct {
	tpl     *PacketTemplate
	cookies *CookieGen
	sendFn  func(frame []byte) error
	onHit   func(LZRResult)

	mu              sync.Mutex
	flows           map[LZRFlowKey]*lzrFlow
	txBuf           [1514]byte
	flowTimeout     time.Duration
	FlowsCompleted  atomic.Uint64
	MiddleboxDrops  atomic.Uint64
	TarpitDrops     atomic.Uint64
	HandshakeErrors atomic.Uint64
}

// NewLZRStateMachine constructs a bounded userspace TCP LZR state machine.
func NewLZRStateMachine(tpl *PacketTemplate, cookies *CookieGen, flowTimeout time.Duration, sendFn func([]byte) error, onHit func(LZRResult)) *LZRStateMachine {
	if flowTimeout <= 0 {
		flowTimeout = 1500 * time.Millisecond
	}
	return &LZRStateMachine{
		tpl:         tpl,
		cookies:     cookies,
		sendFn:      sendFn,
		onHit:       onHit,
		flows:       make(map[LZRFlowKey]*lzrFlow, 4096),
		flowTimeout: flowTimeout,
	}
}

// HandleFrame processes a single raw Ethernet frame received from AF_PACKET (or test transport).
func (m *LZRStateMachine) HandleFrame(frame []byte, now time.Time) {
	var parsed ParsedTCPFrame
	if !ParseEthernetTCP(frame, &parsed) {
		return
	}

	key := LZRFlowKey{
		DstIP:   parsed.SrcIP,
		DstPort: parsed.SrcPort,
		SrcPort: parsed.DstPort,
	}

	// 1. Incoming SYN-ACK: validate SipHash SYN-Cookie, extract passive p0f/JA4TS, send ACK or ACK+PSH.
	if parsed.Flags&(TCPFlagSYN|TCPFlagACK) == (TCPFlagSYN|TCPFlagACK) && parsed.Flags&TCPFlagRST == 0 {
		if !m.cookies.VerifyTCPAck(parsed.SrcIP, parsed.SrcPort, parsed.DstPort, parsed.AckNum) {
			return
		}
		tcpInfo := BuildTCPInfo(&parsed.SYNACK)
		if tcpInfo != nil && tcpInfo.IsTarpit {
			m.TarpitDrops.Add(1)
			m.sendRSTLockedFree(parsed.SrcIP, parsed.DstPort, parsed.SrcPort, parsed.AckNum, parsed.SeqNum+1)
			if m.onHit != nil {
				m.onHit(LZRResult{
					DstIP:             parsed.SrcIP,
					DstPort:           parsed.SrcPort,
					TCPInfo:           tcpInfo,
					MiddleboxFiltered: true,
					FilterReason:      "tcp_tarpit_tiny_window",
				})
			}
			return
		}

		clientSeq := parsed.AckNum
		serverAck := parsed.SeqNum + 1

		var payload []byte
		flags := uint8(TCPFlagACK)
		state := lzrStateAwaitBanner
		if !isServerFirstPort(parsed.SrcPort) {
			payload = lzrHTTPProbe
			flags = TCPFlagACK | TCPFlagPSH
			state = lzrStateProbeSent
		}

		m.mu.Lock()
		if _, dup := m.flows[key]; dup {
			m.mu.Unlock()
			return
		}
		if len(m.flows) >= lzrMaxFlows {
			m.evictExpiredLocked(now)
			if len(m.flows) >= lzrMaxFlows {
				m.mu.Unlock()
				return
			}
		}
		m.flows[key] = &lzrFlow{
			ClientSeq: clientSeq + uint32(len(payload)),
			ServerSeq: serverAck,
			State:     state,
			CreatedNs: now.UnixNano(),
			TCPInfo:   tcpInfo,
			ProbeData: payload,
		}
		n := m.tpl.BuildTCPData(m.txBuf[:], parsed.SrcIP, parsed.DstPort, parsed.SrcPort, clientSeq, serverAck, flags, payload)
		var frameCopy []byte
		if n > 0 {
			frameCopy = append([]byte(nil), m.txBuf[:n]...)
		}
		m.mu.Unlock()

		if len(frameCopy) > 0 && m.sendFn != nil {
			if err := m.sendFn(frameCopy); err != nil {
				m.HandshakeErrors.Add(1)
			}
		}
		return
	}

	// 2. Incoming RST on an active flow -> classic SYN-proxy / firewall middlebox tearing down post-handshake.
	if parsed.Flags&TCPFlagRST != 0 {
		m.mu.Lock()
		fl, exists := m.flows[key]
		if exists {
			delete(m.flows, key)
		}
		m.mu.Unlock()
		if exists && fl.State != lzrStateDone {
			m.MiddleboxDrops.Add(1)
			if m.onHit != nil {
				m.onHit(LZRResult{
					DstIP:             parsed.SrcIP,
					DstPort:           parsed.SrcPort,
					TCPInfo:           fl.TCPInfo,
					MiddleboxFiltered: true,
					FilterReason:      "rst_after_handshake_middlebox",
				})
			}
		}
		return
	}

	// 3. Incoming TCP payload (PSH+ACK or ACK with data) -> capture banner, filter echo middlebox, send RST.
	if len(parsed.Payload) > 0 {
		m.mu.Lock()
		fl, exists := m.flows[key]
		if !exists || fl.State == lzrStateDone {
			m.mu.Unlock()
			return
		}
		fl.State = lzrStateDone
		delete(m.flows, key)
		banner := append([]byte(nil), parsed.Payload...)
		if len(banner) > 1024 {
			banner = banner[:1024]
		}
		// Cleanly reset the connection in userspace so neither side leaks TIME_WAIT sockets.
		rstLen := m.tpl.BuildTCPData(
			m.txBuf[:],
			parsed.SrcIP,
			parsed.DstPort,
			parsed.SrcPort,
			fl.ClientSeq,
			parsed.SeqNum+uint32(len(parsed.Payload)),
			TCPFlagRST|TCPFlagACK,
			nil,
		)
		var rstFrame []byte
		if rstLen > 0 {
			rstFrame = append([]byte(nil), m.txBuf[:rstLen]...)
		}
		m.mu.Unlock()

		if len(rstFrame) > 0 && m.sendFn != nil {
			_ = m.sendFn(rstFrame)
		}

		// Echo middlebox detection: if remote merely echoed our exact probe bytes back, mark filtered.
		if len(fl.ProbeData) > 0 && bytes.Equal(bytes.TrimSpace(banner), bytes.TrimSpace(fl.ProbeData)) {
			m.MiddleboxDrops.Add(1)
			if m.onHit != nil {
				m.onHit(LZRResult{
					DstIP:             parsed.SrcIP,
					DstPort:           parsed.SrcPort,
					InitialBanner:     banner,
					TCPInfo:           fl.TCPInfo,
					MiddleboxFiltered: true,
					FilterReason:      "echo_middlebox",
				})
			}
			return
		}

		m.FlowsCompleted.Add(1)
		if m.onHit != nil {
			m.onHit(LZRResult{
				DstIP:         parsed.SrcIP,
				DstPort:       parsed.SrcPort,
				InitialBanner: banner,
				TCPInfo:       fl.TCPInfo,
			})
		}
	}
}

func (m *LZRStateMachine) sendRSTLockedFree(dstIP uint32, srcPort, dstPort uint16, seq, ack uint32) {
	if m.sendFn == nil {
		return
	}
	var buf [EthHeaderLen + IPv4HeaderLen + TCPHeaderLen]byte
	if n := m.tpl.BuildTCPData(buf[:], dstIP, srcPort, dstPort, seq, ack, TCPFlagRST|TCPFlagACK, nil); n > 0 {
		_ = m.sendFn(buf[:n])
	}
}

// SweepTimeouts advances server-first flows that didn't send an immediate banner by transmitting a
// benign client-first fallback probe, and expires stale flows cleanly with RST (emitting open-port
// results for silent non-middlebox services so Stage-B probers can still inspect binary protocols).
func (m *LZRStateMachine) SweepTimeouts(now time.Time) {
	nowNs := now.UnixNano()
	halfNs := (m.flowTimeout / 2).Nanoseconds()
	fullNs := m.flowTimeout.Nanoseconds()

	var toSend [][]byte
	var toEmit []LZRResult

	m.mu.Lock()
	for key, fl := range m.flows {
		age := nowNs - fl.CreatedNs
		if fl.State == lzrStateAwaitBanner && age >= halfNs {
			// Server-first port stayed silent -> send benign client-first fallback probe.
			fl.State = lzrStateProbeSent
			fl.ProbeData = lzrHTTPProbe
			seq := fl.ClientSeq
			fl.ClientSeq += uint32(len(lzrHTTPProbe))
			if n := m.tpl.BuildTCPData(m.txBuf[:], key.DstIP, key.SrcPort, key.DstPort, seq, fl.ServerSeq, TCPFlagACK|TCPFlagPSH, lzrHTTPProbe); n > 0 {
				toSend = append(toSend, append([]byte(nil), m.txBuf[:n]...))
			}
			continue
		}
		if age >= fullNs {
			delete(m.flows, key)
			if n := m.tpl.BuildTCPData(m.txBuf[:], key.DstIP, key.SrcPort, key.DstPort, fl.ClientSeq, fl.ServerSeq, TCPFlagRST|TCPFlagACK, nil); n > 0 {
				toSend = append(toSend, append([]byte(nil), m.txBuf[:n]...))
			}
			// Silent open port (e.g. binary protocol like Modbus/S7/SMB that ignores HTTP GET):
			// still emit with TCPInfo so Stage-B protocol plugin probes it cleanly.
			toEmit = append(toEmit, LZRResult{
				DstIP:   key.DstIP,
				DstPort: key.DstPort,
				TCPInfo: fl.TCPInfo,
			})
		}
	}
	m.mu.Unlock()

	if m.sendFn != nil {
		for _, f := range toSend {
			_ = m.sendFn(f)
		}
	}
	if m.onHit != nil {
		for _, res := range toEmit {
			m.FlowsCompleted.Add(1)
			m.onHit(res)
		}
	}
}

func (m *LZRStateMachine) evictExpiredLocked(now time.Time) {
	cutoff := now.UnixNano() - m.flowTimeout.Nanoseconds()
	for k, fl := range m.flows {
		if fl.CreatedNs < cutoff {
			delete(m.flows, k)
		}
	}
}

// ActiveFlows returns the number of currently tracked in-flight userspace LZR flows.
func (m *LZRStateMachine) ActiveFlows() int {
	m.mu.Lock()
	n := len(m.flows)
	m.mu.Unlock()
	return n
}
