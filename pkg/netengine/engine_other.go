//go:build !linux

package netengine

import (
	"errors"
	"net"
)

var errUnsupportedRawSocket = errors.New("netengine: AF_PACKET raw sockets require Linux (use --engine=connect or --engine=stdin on this OS)")

// PacketEngine abstracts raw L2 packet transmission and reception.
type PacketEngine interface {
	Send(frame []byte) error
	SendBatch(frames [][]byte) (int, error)
	Recv(buf []byte) (int, error)
	RecvBatch(bufs [][]byte, lengths []int) (int, error)
	Close() error
}

// AFPacketEngine is a non-Linux compile stub.
type AFPacketEngine struct{}

func (e *AFPacketEngine) Send([]byte) error                       { return errUnsupportedRawSocket }
func (e *AFPacketEngine) SendBatch([][]byte) (int, error)         { return 0, errUnsupportedRawSocket }
func (e *AFPacketEngine) Recv([]byte) (int, error)                { return 0, errUnsupportedRawSocket }
func (e *AFPacketEngine) RecvBatch([][]byte, []int) (int, error)  { return 0, errUnsupportedRawSocket }
func (e *AFPacketEngine) Close() error                            { return nil }

// RouteInfo describes the egress interface, source IP/MAC, and next-hop MAC for raw L2 framing.
type RouteInfo struct {
	InterfaceName string
	SrcIP         net.IP
	SrcMAC        net.HardwareAddr
	GatewayIP     net.IP
	GatewayMAC    net.HardwareAddr
}

// ResolveDefaultRoute returns an unsupported-OS error on non-Linux hosts.
func ResolveDefaultRoute(string) (*RouteInfo, error) {
	return nil, errUnsupportedRawSocket
}

// OpenAFPacket returns an unsupported-OS error on non-Linux hosts.
func OpenAFPacket(string) (*AFPacketEngine, error) {
	return nil, errUnsupportedRawSocket
}

// OpenAFPacketLZR returns an unsupported-OS error on non-Linux hosts.
func OpenAFPacketLZR(string, uint16, uint16) (*AFPacketEngine, error) {
	return nil, errUnsupportedRawSocket
}
