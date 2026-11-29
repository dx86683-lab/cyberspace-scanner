//go:build linux

package netengine

import (
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// PacketEngine abstracts raw L2 packet transmission and reception (AF_PACKET / future AF_XDP).
type PacketEngine interface {
	Send(frame []byte) error
	SendBatch(frames [][]byte) (int, error)
	Recv(buf []byte) (int, error)
	RecvBatch(bufs [][]byte, lengths []int) (int, error)
	Close() error
}

// AFPacketEngine implements zero-CGo Linux AF_PACKET raw socket I/O with Classic BPF filtering,
// SYS_SENDMMSG / SYS_RECVMMSG batch syscalls, and atomic descriptor lifecycle management.
type AFPacketEngine struct {
	fd      atomic.Int64
	ifIndex int
	addr    syscall.SockaddrLinklayer
	rawAddr syscall.RawSockaddrLinklayer
}

func htons(v uint16) uint16 {
	return (v<<8)&0xff00 | (v>>8)&0x00ff
}

// attachTCPv4SYNACKBPF installs a Classic BPF filter on the AF_PACKET socket to pass only
// incoming non-fragmented IPv4 TCP SYN+ACK packets (pkt_type != PACKET_OUTGOING &&
// EtherType == 0x0800 && IP.Proto == 6 && (IP.FragOff & 0x1fff) == 0 && (TCP.Flags & 0x12) == 0x12).
func attachTCPv4SYNACKBPF(fd int) {
	filter := []syscall.SockFilter{
		// [0] Load skb->pkt_type via ancillary offset SKF_AD_OFF + SKF_AD_PKTTYPE (0xfffff004)
		{Code: 0x20, Jt: 0, Jf: 0, K: 0xfffff004},
		// [1] Drop [12] if PACKET_OUTGOING (4) so our own transmitted SYNs never wake RX
		{Code: 0x15, Jt: 10, Jf: 0, K: 4},
		// [2] Load EtherType (2 bytes at offset 12)
		{Code: 0x28, Jt: 0, Jf: 0, K: 12},
		// [3] Jump if == 0x0800 (IPv4), else drop [12]
		{Code: 0x15, Jt: 0, Jf: 8, K: 0x0800},
		// [4] Load IPv4 Protocol (1 byte at offset 14+9 = 23)
		{Code: 0x30, Jt: 0, Jf: 0, K: 23},
		// [5] Jump if == 6 (TCP), else drop [12]
		{Code: 0x15, Jt: 0, Jf: 6, K: 6},
		// [6] Load IPv4 Flags+FragOffset (2 bytes at offset 14+6 = 20)
		{Code: 0x28, Jt: 0, Jf: 0, K: 20},
		// [7] Drop [12] if fragment offset (low 13 bits) != 0 (avoids reading garbage at X+27)
		{Code: 0x45, Jt: 4, Jf: 0, K: 0x1fff},
		// [8] X = 4 * (pkt[14] & 0x0f) (IPv4 header length in bytes)
		{Code: 0xb1, Jt: 0, Jf: 0, K: 14},
		// [9] A = pkt[X + 27] (TCP flags byte: 14 Eth + X IP + 13 TCP offset)
		{Code: 0x50, Jt: 0, Jf: 0, K: 27},
		// [10] A &= 0x12 (SYN | ACK)
		{Code: 0x54, Jt: 0, Jf: 0, K: 0x12},
		// [11] Accept [13] if (flags & 0x12) == 0x12, else drop [12]
		{Code: 0x15, Jt: 1, Jf: 0, K: 0x12},
		// [12] Drop (return 0)
		{Code: 0x06, Jt: 0, Jf: 0, K: 0},
		// [13] Accept up to 160 bytes (Ethernet + up to 60B IP + up to 60B TCP options for p0f/JA4TS)
		{Code: 0x06, Jt: 0, Jf: 0, K: 160},
	}
	fprog := syscall.SockFprog{
		Len:    uint16(len(filter)),
		Filter: &filter[0],
	}
	_, _, _ = syscall.Syscall6(
		syscall.SYS_SETSOCKOPT,
		uintptr(fd),
		uintptr(syscall.SOL_SOCKET),
		uintptr(syscall.SO_ATTACH_FILTER),
		uintptr(unsafe.Pointer(&fprog)),
		unsafe.Sizeof(fprog),
		0,
	)
}

// OpenAFPacket opens a Linux AF_PACKET SOCK_RAW handle bound to ifaceName.
func OpenAFPacket(ifaceName string) (*AFPacketEngine, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("netengine: interface %q: %w", ifaceName, err)
	}
	proto := int(htons(syscall.ETH_P_IP))
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, proto)
	if err != nil {
		return nil, fmt.Errorf("netengine: AF_PACKET socket (needs CAP_NET_RAW): %w", err)
	}
	sll := syscall.SockaddrLinklayer{
		Protocol: htons(syscall.ETH_P_IP),
		Ifindex:  iface.Index,
	}
	if err := syscall.Bind(fd, &sll); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("netengine: bind %q: %w", ifaceName, err)
	}
	// Enlarge kernel ring buffers (16 MiB) to minimize packet drops under high-PPS bursts.
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 16*1024*1024)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 16*1024*1024)
	// Set 200ms receive timeout so RX goroutines wake cleanly on shutdown without blocking forever.
	tv := syscall.Timeval{Sec: 0, Usec: 200000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	attachTCPv4SYNACKBPF(fd)

	eng := &AFPacketEngine{
		ifIndex: iface.Index,
		addr:    sll,
		rawAddr: syscall.RawSockaddrLinklayer{
			Family:   syscall.AF_PACKET,
			Protocol: htons(syscall.ETH_P_IP),
			Ifindex:  int32(iface.Index),
		},
	}
	eng.fd.Store(int64(fd))
	return eng, nil
}

// attachTCPv4LZRPortRangeBPF installs a Classic BPF filter passing all incoming non-fragmented
// IPv4 TCP packets destined to local ports in [portMin, portMax] (up to 1600B snaplen) so userspace
// LZR can capture SYN-ACK, PSH+ACK banners, and post-handshake RST middleboxes.
func attachTCPv4LZRPortRangeBPF(fd int, portMin, portMax uint16) {
	filter := []syscall.SockFilter{
		// [0] Load skb->pkt_type
		{Code: 0x20, Jt: 0, Jf: 0, K: 0xfffff004},
		// [1] Drop [12] if PACKET_OUTGOING (4)
		{Code: 0x15, Jt: 10, Jf: 0, K: 4},
		// [2] Load EtherType
		{Code: 0x28, Jt: 0, Jf: 0, K: 12},
		// [3] Jump if == 0x0800 (IPv4), else drop [12]
		{Code: 0x15, Jt: 0, Jf: 8, K: 0x0800},
		// [4] Load IPv4 Protocol
		{Code: 0x30, Jt: 0, Jf: 0, K: 23},
		// [5] Jump if == 6 (TCP), else drop [12]
		{Code: 0x15, Jt: 0, Jf: 6, K: 6},
		// [6] Load IPv4 Flags+FragOffset
		{Code: 0x28, Jt: 0, Jf: 0, K: 20},
		// [7] Drop [12] if fragment offset != 0
		{Code: 0x45, Jt: 4, Jf: 0, K: 0x1fff},
		// [8] X = 4 * (pkt[14] & 0x0f) (IPv4 IHL)
		{Code: 0xb1, Jt: 0, Jf: 0, K: 14},
		// [9] A = pkt[X + 16 : X + 18] (TCP dst port: 14 Eth + X IP + 2 TCP offset)
		{Code: 0x48, Jt: 0, Jf: 0, K: 16},
		// [10] Jump if dstPort >= portMin, else drop [12]
		{Code: 0x35, Jt: 0, Jf: 1, K: uint32(portMin)},
		// [11] Jump if dstPort > portMax -> drop [12], else accept [13]
		{Code: 0x25, Jt: 0, Jf: 1, K: uint32(portMax)},
		// [12] Drop
		{Code: 0x06, Jt: 0, Jf: 0, K: 0},
		// [13] Accept up to 1600 bytes (full Ethernet frame with initial L7 banner)
		{Code: 0x06, Jt: 0, Jf: 0, K: 1600},
	}
	fprog := syscall.SockFprog{
		Len:    uint16(len(filter)),
		Filter: &filter[0],
	}
	_, _, _ = syscall.Syscall6(
		syscall.SYS_SETSOCKOPT,
		uintptr(fd),
		uintptr(syscall.SOL_SOCKET),
		uintptr(syscall.SO_ATTACH_FILTER),
		uintptr(unsafe.Pointer(&fprog)),
		unsafe.Sizeof(fprog),
		0,
	)
}

// OpenAFPacketLZR opens an AF_PACKET raw handle with a cBPF filter capturing full IPv4 TCP
// responses (SYN-ACK + data + RST) on the dedicated userspace LZR source port range.
func OpenAFPacketLZR(ifaceName string, srcPortMin, srcPortMax uint16) (*AFPacketEngine, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("netengine: interface %q: %w", ifaceName, err)
	}
	proto := int(htons(syscall.ETH_P_IP))
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, proto)
	if err != nil {
		return nil, fmt.Errorf("netengine: AF_PACKET LZR socket (needs CAP_NET_RAW): %w", err)
	}
	sll := syscall.SockaddrLinklayer{
		Protocol: htons(syscall.ETH_P_IP),
		Ifindex:  iface.Index,
	}
	if err := syscall.Bind(fd, &sll); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("netengine: bind %q: %w", ifaceName, err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 32*1024*1024)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 16*1024*1024)
	tv := syscall.Timeval{Sec: 0, Usec: 150000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	attachTCPv4LZRPortRangeBPF(fd, srcPortMin, srcPortMax)

	eng := &AFPacketEngine{
		ifIndex: iface.Index,
		addr:    sll,
		rawAddr: syscall.RawSockaddrLinklayer{
			Family:   syscall.AF_PACKET,
			Protocol: htons(syscall.ETH_P_IP),
			Ifindex:  int32(iface.Index),
		},
	}
	eng.fd.Store(int64(fd))
	return eng, nil
}

func (e *AFPacketEngine) Send(frame []byte) error {
	fd := int(e.fd.Load())
	if fd < 0 {
		return syscall.EBADF
	}
	return syscall.Sendto(fd, frame, 0, &e.addr)
}

// SendBatch transmits up to len(frames) Ethernet frames in a single Linux SYS_SENDMMSG syscall,
// falling back cleanly to per-frame Send on platforms without sendmmsg.
func (e *AFPacketEngine) SendBatch(frames [][]byte) (int, error) {
	if len(frames) == 0 {
		return 0, nil
	}
	if len(frames) == 1 {
		if err := e.Send(frames[0]); err != nil {
			return 0, err
		}
		return 1, nil
	}
	fd := int(e.fd.Load())
	if fd < 0 {
		return 0, syscall.EBADF
	}
	sent, err := sendmmsgRaw(fd, frames, unsafe.Pointer(&e.rawAddr), syscall.SizeofSockaddrLinklayer)
	if errors.Is(err, syscall.ENOSYS) {
		count := 0
		for _, f := range frames {
			if serr := e.Send(f); serr != nil {
				return count, serr
			}
			count++
		}
		return count, nil
	}
	return sent, err
}

func (e *AFPacketEngine) Recv(buf []byte) (int, error) {
	fd := int(e.fd.Load())
	if fd < 0 {
		return 0, syscall.EBADF
	}
	n, _, err := syscall.Recvfrom(fd, buf, 0)
	return n, err
}

// RecvBatch receives up to len(bufs) packets in a single SYS_RECVMMSG (MSG_WAITFORONE) syscall.
func (e *AFPacketEngine) RecvBatch(bufs [][]byte, lengths []int) (int, error) {
	if len(bufs) == 0 || len(lengths) == 0 {
		return 0, nil
	}
	fd := int(e.fd.Load())
	if fd < 0 {
		return 0, syscall.EBADF
	}
	n, err := recvmmsgRaw(fd, bufs, lengths)
	if errors.Is(err, syscall.ENOSYS) {
		l, rerr := e.Recv(bufs[0])
		if rerr != nil {
			return 0, rerr
		}
		lengths[0] = l
		return 1, nil
	}
	return n, err
}

func (e *AFPacketEngine) Close() error {
	fd := int(e.fd.Swap(-1))
	if fd >= 0 {
		return syscall.Close(fd)
	}
	return nil
}
