package netengine

import (
	"crypto/rand"
	"encoding/binary"
	"math/bits"
)

// CookieGen generates stateless SipHash-2-4 cookies for TCP SYN and UDP probes with 0 allocs/op.
type CookieGen struct {
	k0 uint64
	k1 uint64
}

// NewCookieGen creates a CookieGen using a cryptographically random 128-bit secret key.
func NewCookieGen() *CookieGen {
	var key [16]byte
	_, _ = rand.Read(key[:])
	return NewCookieGenWithKey(
		binary.LittleEndian.Uint64(key[0:8]),
		binary.LittleEndian.Uint64(key[8:16]),
	)
}

// NewCookieGenWithKey creates a deterministic CookieGen (useful for testing and distributed shards).
func NewCookieGenWithKey(k0, k1 uint64) *CookieGen {
	return &CookieGen{k0: k0, k1: k1}
}

func sipRound(v0, v1, v2, v3 *uint64) {
	*v0 += *v1
	*v1 = bits.RotateLeft64(*v1, 13)
	*v1 ^= *v0
	*v0 = bits.RotateLeft64(*v0, 32)
	*v2 += *v3
	*v3 = bits.RotateLeft64(*v3, 16)
	*v3 ^= *v2
	*v0 += *v3
	*v3 = bits.RotateLeft64(*v3, 21)
	*v3 ^= *v0
	*v2 += *v1
	*v1 = bits.RotateLeft64(*v1, 17)
	*v1 ^= *v2
	*v2 = bits.RotateLeft64(*v2, 32)
}

// sipHash24TwoWords computes SipHash-2-4 over two 64-bit words with zero heap allocations.
func (c *CookieGen) sipHash24TwoWords(m0, m1 uint64) uint64 {
	v0 := c.k0 ^ 0x736f6d6570736575
	v1 := c.k1 ^ 0x646f72616e646f6d
	v2 := c.k0 ^ 0x6c7967656e657261
	v3 := c.k1 ^ 0x7465646279746573

	v3 ^= m0
	sipRound(&v0, &v1, &v2, &v3)
	sipRound(&v0, &v1, &v2, &v3)
	v0 ^= m0

	v3 ^= m1
	sipRound(&v0, &v1, &v2, &v3)
	sipRound(&v0, &v1, &v2, &v3)
	v0 ^= m1

	// Finalization block (length = 16 bytes)
	b := uint64(16) << 56
	v3 ^= b
	sipRound(&v0, &v1, &v2, &v3)
	sipRound(&v0, &v1, &v2, &v3)
	v0 ^= b

	v2 ^= 0xff
	sipRound(&v0, &v1, &v2, &v3)
	sipRound(&v0, &v1, &v2, &v3)
	sipRound(&v0, &v1, &v2, &v3)
	sipRound(&v0, &v1, &v2, &v3)

	return v0 ^ v1 ^ v2 ^ v3
}

// TCPSyncookie returns a 32-bit TCP initial sequence number bound to (dstIPv4, dstPort, srcPort).
func (c *CookieGen) TCPSyncookie(dstIP uint32, dstPort, srcPort uint16) uint32 {
	m0 := (uint64(dstIP) << 32) | (uint64(dstPort) << 16) | uint64(srcPort)
	return uint32(c.sipHash24TwoWords(m0, 0x54435053594e))
}

// VerifyTCPAck validates that ackNum == expectedSeq + 1 for a received SYN-ACK.
func (c *CookieGen) VerifyTCPAck(dstIP uint32, dstPort, srcPort uint16, ackNum uint32) bool {
	return ackNum == c.TCPSyncookie(dstIP, dstPort, srcPort)+1
}

// UDPCookie returns a 64-bit stateless cookie bound to (dstIPv4, dstPort, srcPort, timeBucket).
func (c *CookieGen) UDPCookie(dstIP uint32, dstPort, srcPort uint16, timeBucket uint32) uint64 {
	m0 := (uint64(dstIP) << 32) | (uint64(dstPort) << 16) | uint64(srcPort)
	m1 := (uint64(timeBucket) << 32) | 0x55445050
	return c.sipHash24TwoWords(m0, m1)
}
