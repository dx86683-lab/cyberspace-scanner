package netengine

import "net/netip"

type radixNode struct {
	children [2]*radixNode
	terminal bool
}

// PrefixTrie provides O(depth) (<= 32 ops IPv4, <= 128 ops IPv6) CIDR containment lookup
// independent of how many tens of thousands of exclusion/opt-out/aliased prefixes are loaded.
type PrefixTrie struct {
	v4Root *radixNode
	v6Root *radixNode
}

// NewPrefixTrie creates an empty dual-stack binary prefix radix trie.
func NewPrefixTrie() *PrefixTrie {
	return &PrefixTrie{}
}

// Insert adds a normalized CIDR prefix to the IPv4 or IPv6 binary radix trie.
func (t *PrefixTrie) Insert(p netip.Prefix) {
	if t == nil || !p.IsValid() {
		return
	}
	p = p.Masked()
	addr := p.Addr()
	bits := p.Bits()
	if addr.Is4In6() && bits >= 96 {
		addr = addr.Unmap()
		bits -= 96
	}
	if addr.Is4() {
		b := addr.As4()
		if t.v4Root == nil {
			t.v4Root = &radixNode{}
		}
		insertBits(t.v4Root, b[:], bits)
		return
	}
	b := addr.As16()
	if t.v6Root == nil {
		t.v6Root = &radixNode{}
	}
	insertBits(t.v6Root, b[:], bits)
}

func insertBits(root *radixNode, bytes []byte, prefixBits int) {
	cur := root
	for i := 0; i < prefixBits; i++ {
		if cur.terminal {
			return // already covered by a broader supernet
		}
		bit := (bytes[i>>3] >> (7 - uint(i&7))) & 1
		nxt := cur.children[bit]
		if nxt == nil {
			nxt = &radixNode{}
			cur.children[bit] = nxt
		}
		cur = nxt
	}
	cur.terminal = true
	// Prune narrower subtrees now subsumed by this broader prefix.
	cur.children[0] = nil
	cur.children[1] = nil
}

// Contains checks whether addr matches any inserted IPv4 or IPv6 prefix in O(depth) with 0 allocs.
func (t *PrefixTrie) Contains(addr netip.Addr) bool {
	if t == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		if t.v4Root == nil {
			return false
		}
		b := addr.As4()
		return containsBits(t.v4Root, b[:], 32)
	}
	if t.v6Root == nil {
		return false
	}
	b := addr.As16()
	return containsBits(t.v6Root, b[:], 128)
}

func containsBits(root *radixNode, bytes []byte, maxBits int) bool {
	cur := root
	for i := 0; i < maxBits; i++ {
		if cur.terminal {
			return true
		}
		bit := (bytes[i>>3] >> (7 - uint(i&7))) & 1
		cur = cur.children[bit]
		if cur == nil {
			return false
		}
	}
	return cur != nil && cur.terminal
}
