package geoip

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"os"
)

var mmdbMetadataMarker = []byte("\xab\xcd\xefMaxMind.com")

const (
	maxMMDBMetadataScan = 128 * 1024 // MMDB spec: metadata section is <= 128 KiB at EOF
	maxMMDBDepth        = 32         // guards against pointer cycles / stack overflow
)

// MMDBReader is a clean-room, zero-dependency pure-Go MaxMind DB (v2) binary reader
// supporting both GeoLite2-City.mmdb and GeoLite2-ASN.mmdb for IPv4 & IPv6.
type MMDBReader struct {
	data         []byte
	databaseType string
	nodeCount    uint32
	recordSize   uint16
	ipVersion    uint16
	treeSize     uint64
	dataStart    uint64
	ipv4Start    uint32
}

// DatabaseType returns the MMDB metadata database_type string (e.g. "GeoLite2-City", "GeoLite2-ASN").
func (r *MMDBReader) DatabaseType() string {
	if r == nil {
		return ""
	}
	return r.databaseType
}

// OpenMMDB loads a MaxMind .mmdb file into memory and parses its binary metadata header.
func OpenMMDB(path string) (*MMDBReader, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	scanStart := 0
	if len(raw) > maxMMDBMetadataScan {
		scanStart = len(raw) - maxMMDBMetadataScan
	}
	relIdx := bytes.LastIndex(raw[scanStart:], mmdbMetadataMarker)
	if relIdx < 0 {
		return nil, fmt.Errorf("mmdb: metadata marker not found in %s", path)
	}
	metaStart := scanStart + relIdx + len(mmdbMetadataMarker)
	val, _, err := decodeMMDBValue(raw[metaStart:], 0, 0)
	if err != nil {
		return nil, fmt.Errorf("mmdb: decode metadata: %w", err)
	}
	meta, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("mmdb: metadata is not a map")
	}

	nodeCount := uint32(toUint64(meta["node_count"]))
	recordSize := uint16(toUint64(meta["record_size"]))
	ipVersion := uint16(toUint64(meta["ip_version"]))
	if nodeCount == 0 || (recordSize != 24 && recordSize != 28 && recordSize != 32) {
		return nil, fmt.Errorf("mmdb: unsupported node_count=%d record_size=%d", nodeCount, recordSize)
	}
	nodeBytes := uint64(recordSize) * 2 / 8
	treeSize := uint64(nodeCount) * nodeBytes
	// 16-byte zero separator between search tree and data section per MMDB spec.
	dataStart := treeSize + 16
	if dataStart >= uint64(len(raw)) {
		return nil, fmt.Errorf("mmdb: truncated file (dataStart=%d len=%d)", dataStart, len(raw))
	}

	dbType, _ := meta["database_type"].(string)
	r := &MMDBReader{
		data:         raw,
		databaseType: dbType,
		nodeCount:    nodeCount,
		recordSize:   recordSize,
		ipVersion:    ipVersion,
		treeSize:     treeSize,
		dataStart:    dataStart,
	}
	if ipVersion == 6 {
		// Precompute IPv4-in-IPv6 start node (96 zero bits).
		node := uint32(0)
		for i := 0; i < 96 && node < r.nodeCount; i++ {
			node = r.readNode(node, 0)
		}
		r.ipv4Start = node
	}
	return r, nil
}

// Lookup returns the decoded MMDB map record for addr, or nil if not found.
func (r *MMDBReader) Lookup(addr netip.Addr) map[string]any {
	if r == nil || !addr.IsValid() {
		return nil
	}
	addr = addr.Unmap() // normalize ::ffff:a.b.c.d to IPv4
	var bits []byte
	var node uint32
	if addr.Is4() {
		b4 := addr.As4()
		bits = b4[:]
		if r.ipVersion == 6 {
			node = r.ipv4Start
		}
	} else {
		if r.ipVersion != 6 {
			return nil
		}
		b16 := addr.As16()
		bits = b16[:]
	}

	bitCount := len(bits) * 8
	for i := 0; i < bitCount && node < r.nodeCount; i++ {
		bit := (bits[i>>3] >> (7 - uint(i&7))) & 1
		node = r.readNode(node, int(bit))
	}
	if node == r.nodeCount {
		return nil // empty record
	}
	if node > r.nodeCount {
		diff := node - r.nodeCount
		if diff < 16 {
			return nil // invalid pointer inside 16-byte separator
		}
		offset := diff - 16
		dataSection := r.data[r.dataStart:]
		val, _, err := decodeMMDBValue(dataSection, int(offset), 0)
		if err != nil {
			return nil
		}
		if m, ok := val.(map[string]any); ok {
			return m
		}
	}
	return nil
}

func (r *MMDBReader) readNode(nodeNum uint32, index int) uint32 {
	nodeBytes := uint64(r.recordSize) * 2 / 8
	base := uint64(nodeNum) * nodeBytes
	if base+nodeBytes > uint64(len(r.data)) {
		return r.nodeCount
	}
	switch r.recordSize {
	case 24:
		off := base + uint64(index)*3
		return uint32(r.data[off])<<16 | uint32(r.data[off+1])<<8 | uint32(r.data[off+2])
	case 28:
		middle := r.data[base+3]
		if index == 0 {
			return uint32(middle>>4)<<24 | uint32(r.data[base])<<16 | uint32(r.data[base+1])<<8 | uint32(r.data[base+2])
		}
		return uint32(middle&0x0f)<<24 | uint32(r.data[base+4])<<16 | uint32(r.data[base+5])<<8 | uint32(r.data[base+6])
	case 32:
		off := base + uint64(index)*4
		return binary.BigEndian.Uint32(r.data[off : off+4])
	}
	return r.nodeCount
}

func decodeMMDBValue(buf []byte, off int, depth int) (any, int, error) {
	if depth > maxMMDBDepth {
		return nil, off, fmt.Errorf("mmdb: max recursion depth exceeded")
	}
	if off < 0 || off >= len(buf) {
		return nil, off, fmt.Errorf("mmdb: out of bounds")
	}
	ctrl := buf[off]
	off++
	typ := ctrl >> 5
	if typ == 1 { // pointer
		ptrSize := (ctrl >> 3) & 0x03
		val := int(ctrl & 0x07)
		var ptr int
		switch ptrSize {
		case 0:
			if off+1 > len(buf) {
				return nil, off, fmt.Errorf("mmdb: truncated pointer0")
			}
			ptr = (val << 8) | int(buf[off])
			off++
		case 1:
			if off+2 > len(buf) {
				return nil, off, fmt.Errorf("mmdb: truncated pointer1")
			}
			ptr = ((val << 16) | int(buf[off])<<8 | int(buf[off+1])) + 2048
			off += 2
		case 2:
			if off+3 > len(buf) {
				return nil, off, fmt.Errorf("mmdb: truncated pointer2")
			}
			ptr = ((val << 24) | int(buf[off])<<16 | int(buf[off+1])<<8 | int(buf[off+2])) + 526336
			off += 3
		case 3:
			if off+4 > len(buf) {
				return nil, off, fmt.Errorf("mmdb: truncated pointer3")
			}
			ptr = int(binary.BigEndian.Uint32(buf[off : off+4]))
			off += 4
		}
		v, _, err := decodeMMDBValue(buf, ptr, depth+1)
		return v, off, err
	}

	if typ == 0 { // extended type
		if off >= len(buf) {
			return nil, off, fmt.Errorf("mmdb: truncated extended type")
		}
		typ = buf[off] + 7
		off++
	}

	size := int(ctrl & 0x1f)
	switch size {
	case 29:
		if off+1 > len(buf) {
			return nil, off, fmt.Errorf("mmdb: truncated size29")
		}
		size = 29 + int(buf[off])
		off++
	case 30:
		if off+2 > len(buf) {
			return nil, off, fmt.Errorf("mmdb: truncated size30")
		}
		size = 285 + int(binary.BigEndian.Uint16(buf[off:off+2]))
		off += 2
	case 31:
		if off+3 > len(buf) {
			return nil, off, fmt.Errorf("mmdb: truncated size31")
		}
		size = 65821 + (int(buf[off])<<16 | int(buf[off+1])<<8 | int(buf[off+2]))
		off += 3
	}

	switch typ {
	case 2: // UTF-8 string
		if off+size > len(buf) {
			return nil, off, fmt.Errorf("mmdb: truncated string")
		}
		s := string(buf[off : off+size])
		return s, off + size, nil
	case 3: // double (8 bytes IEEE 754)
		if size != 8 || off+8 > len(buf) {
			return nil, off, fmt.Errorf("mmdb: invalid double")
		}
		return math.Float64frombits(binary.BigEndian.Uint64(buf[off : off+8])), off + 8, nil
	case 4: // bytes
		if off+size > len(buf) {
			return nil, off, fmt.Errorf("mmdb: truncated bytes")
		}
		b := append([]byte(nil), buf[off:off+size]...)
		return b, off + size, nil
	case 8: // int32 (signed big-endian)
		if size > 4 || off+size > len(buf) {
			return nil, off, fmt.Errorf("mmdb: invalid int32")
		}
		var u uint32
		for i := 0; i < size; i++ {
			u = (u << 8) | uint32(buf[off+i])
		}
		return int32(u), off + size, nil
	case 5, 6, 9, 10: // uint16, uint32, uint64, uint128
		if off+size > len(buf) {
			return nil, off, fmt.Errorf("mmdb: truncated uint")
		}
		var v uint64
		start := 0
		if size > 8 {
			start = size - 8 // preserve low 64 bits for uint128
		}
		for i := start; i < size; i++ {
			v = (v << 8) | uint64(buf[off+i])
		}
		return v, off + size, nil
	case 7: // map
		if size > 65536 {
			return nil, off, fmt.Errorf("mmdb: excessive map size %d", size)
		}
		m := make(map[string]any, size)
		for i := 0; i < size; i++ {
			k, nextOff, err := decodeMMDBValue(buf, off, depth+1)
			if err != nil {
				return nil, nextOff, err
			}
			v, nextOff2, err := decodeMMDBValue(buf, nextOff, depth+1)
			if err != nil {
				return nil, nextOff2, err
			}
			if ks, ok := k.(string); ok {
				m[ks] = v
			}
			off = nextOff2
		}
		return m, off, nil
	case 11: // array
		if size > 65536 {
			return nil, off, fmt.Errorf("mmdb: excessive array size %d", size)
		}
		arr := make([]any, size)
		for i := 0; i < size; i++ {
			v, nextOff, err := decodeMMDBValue(buf, off, depth+1)
			if err != nil {
				return nil, nextOff, err
			}
			arr[i] = v
			off = nextOff
		}
		return arr, off, nil
	case 14: // boolean
		return size != 0, off, nil
	case 15: // float32 (4 bytes IEEE 754)
		if size != 4 || off+4 > len(buf) {
			return nil, off, fmt.Errorf("mmdb: invalid float32")
		}
		return math.Float32frombits(binary.BigEndian.Uint32(buf[off : off+4])), off + 4, nil
	default:
		if off+size > len(buf) {
			return nil, off, fmt.Errorf("mmdb: truncated unknown type")
		}
		return nil, off + size, nil
	}
}

func toUint64(v any) uint64 {
	if u, ok := v.(uint64); ok {
		return u
	}
	return 0
}

func toFloat64(v any) (float64, bool) {
	switch f := v.(type) {
	case float64:
		return f, true
	case float32:
		return float64(f), true
	default:
		return 0, false
	}
}

func nestedString(m map[string]any, keys ...string) string {
	cur := any(m)
	for _, k := range keys {
		mm, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = mm[k]
	}
	if s, ok := cur.(string); ok {
		return s
	}
	return ""
}
