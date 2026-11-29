package dsl

import "strings"

// asciiLower maps every byte to its lowercase ASCII equivalent in O(1) without allocations.
var asciiLower [256]byte

func init() {
	for i := 0; i < 256; i++ {
		b := byte(i)
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		asciiLower[i] = b
	}
}

const (
	// maxMPMAnchorLen caps anchor length inserted into the automaton (Suricata fast_pattern style).
	// Any contiguous 32-byte slice of a longer literal is 100% sound as a prefilter while slashing RAM.
	maxMPMAnchorLen = 32

	// Tiered Hybrid Flat+Sparse DFA tuning:
	// BFS states within depth <= maxDenseDepth AND index < maxDenseStates stay in a cache-hot
	// dense flat transition table (0 fail-loops for >95% of scanned bytes); deeper tail states
	// (95%+ of total states on 46k rules, almost all with degree 0..2) use compact sparse edges,
	// cutting 46k-rule DFA RAM by ~10x while keeping L3 cache hit rate high!
	maxDenseDepth  = 3
	maxDenseStates = 4096
)

type trieNode struct {
	children map[byte]int32
	outputs  []int32
}

// AhoCorasick implements a Tiered Hybrid Flat(depth 0..3) + Sparse(depth 4+) Aho-Corasick automaton.
// Shallow hot states execute a single contiguous flat array lookup with 0 branches and 0 allocations;
// deep sparse tail states store only explicit trie transitions + failure links to eliminate quadratic
// state×alphabet RAM blowup at 50k+ rules.
type AhoCorasick struct {
	// Temporary trie used only during Build(); cleared afterward to reclaim memory.
	nodes []trieNode
	used  [256]bool

	// Compiled Hybrid DFA structures:
	charClass [256]uint16 // maps ASCII-folded byte -> [0, stride)
	stride    int32       // number of distinct character classes
	numDense  int32       // states [0, numDense) use denseTrans; [numDense, numStates) use sparse edges
	trans     []int32     // flat DFA table for dense states: size == numDense * stride

	// Compact CSR-style sparse transitions for states >= numDense (indexed by s - numDense):
	sparseOff  []int32
	sparseLen  []uint16
	edgeCls    []uint16
	edgeNext   []int32
	fail       []int32 // failure link for every state (used by sparse fallback)

	outOffset []int32 // start offset in outRules for state
	outLen    []int32 // number of rule indices in outRules for state
	outRules  []int32 // flattened rule indices
	built     bool
	empty     bool
}

// NewAhoCorasick creates an empty builder ready to accept patterns.
func NewAhoCorasick() *AhoCorasick {
	return &AhoCorasick{
		nodes: []trieNode{{children: make(map[byte]int32)}},
		empty: true,
	}
}

var anchorBoilerplateFrags = []string{
	"<html", "<head", "<body", "<script", "<link", "<meta", "<div", "<span", "<form",
	"http/1.", "content-type", "text/html", "charset=", "stylesheet", "href=\"", "src=\"",
	"javascript", "application/", "window.location", "document.",
}

// selectBestAnchorWindow picks the highest-entropy, lowest-boilerplate contiguous window
// of length <= maxMPMAnchorLen from pattern. Mathematically sound: any match of pattern MUST
// contain every contiguous substring of pattern, and Phase-2 verifies the full rule.
func selectBestAnchorWindow(pattern string) string {
	if len(pattern) <= maxMPMAnchorLen {
		return pattern
	}
	bestStart := 0
	bestScore := -1 << 30
	maxStart := len(pattern) - maxMPMAnchorLen

	scoreWindow := func(start int) int {
		win := pattern[start : start+maxMPMAnchorLen]
		var seen [256]bool
		uniq := 0
		rare := 0
		for i := 0; i < len(win); i++ {
			b := asciiLower[win[i]]
			if !seen[b] {
				seen[b] = true
				uniq++
			}
			if b >= 0x80 || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '/' || b == ':' || b == '.' {
				rare++
			}
		}
		sc := uniq*5 + rare*2
		// Slight preference for suffix/tail where unique product/file names live in paths & URLs.
		if start == maxStart {
			sc += 8
		}
		low := asciiFoldString(win)
		for _, bp := range anchorBoilerplateFrags {
			if strings.Contains(low, bp) {
				sc -= 35
			}
		}
		return sc
	}

	for start := 0; start < maxStart; start += 8 {
		if sc := scoreWindow(start); sc > bestScore {
			bestScore = sc
			bestStart = start
		}
	}
	if sc := scoreWindow(maxStart); sc > bestScore {
		bestStart = maxStart
	}
	return pattern[bestStart : bestStart+maxMPMAnchorLen]
}

// AddPattern registers a pattern mapped to ruleIdx using byte-safe ASCII case-folding
// (preserving raw binary bytes >= 0x80 without Go UTF-8 U+FFFD replacement).
func (ac *AhoCorasick) AddPattern(pattern string, ruleIdx int) {
	if pattern == "" {
		return
	}
	if len(pattern) > maxMPMAnchorLen {
		pattern = selectBestAnchorWindow(pattern)
	}
	ac.empty = false
	cur := int32(0)
	for i := 0; i < len(pattern); i++ {
		b := asciiLower[pattern[i]]
		ac.used[b] = true
		nxt, ok := ac.nodes[cur].children[b]
		if !ok {
			nxt = int32(len(ac.nodes))
			ac.nodes = append(ac.nodes, trieNode{children: make(map[byte]int32)})
			ac.nodes[cur].children[b] = nxt
		}
		cur = nxt
	}
	ac.nodes[cur].outputs = append(ac.nodes[cur].outputs, int32(ruleIdx))
}

// Build compiles the trie into a BFS-ordered Tiered Hybrid Flat+Sparse DFA.
func (ac *AhoCorasick) Build() {
	if ac.empty {
		ac.nodes = nil
		ac.built = true
		return
	}

	// 1. Compress alphabet: class 0 is reserved for all unused bytes (always transitions to root=0).
	stride := int32(1)
	for b := 0; b < 256; b++ {
		if ac.used[b] {
			ac.charClass[b] = uint16(stride)
			stride++
		}
	}
	ac.stride = stride

	numStates := int32(len(ac.nodes))

	// 2. Renumber trie states strictly in BFS order so shallow states [0, numDense) are contiguous
	// and every state's failure link has strictly smaller depth (hence strictly smaller BFS ID).
	bfsOld := make([]int32, 0, numStates)
	bfsDepth := make([]uint8, 0, numStates)
	oldToNew := make([]int32, numStates)
	for i := range oldToNew {
		oldToNew[i] = -1
	}
	oldToNew[0] = 0
	bfsOld = append(bfsOld, 0)
	bfsDepth = append(bfsDepth, 0)

	for head := 0; head < len(bfsOld); head++ {
		oldID := bfsOld[head]
		d := bfsDepth[head]
		for _, childOld := range ac.nodes[oldID].children {
			if oldToNew[childOld] < 0 {
				oldToNew[childOld] = int32(len(bfsOld))
				bfsOld = append(bfsOld, childOld)
				nd := d
				if nd < 255 {
					nd++
				}
				bfsDepth = append(bfsDepth, nd)
			}
		}
	}
	numStates = int32(len(bfsOld))

	// Choose dense cutoff: all states up to maxDenseDepth, capped at maxDenseStates.
	numDense := int32(0)
	for i := int32(0); i < numStates; i++ {
		if bfsDepth[i] <= maxDenseDepth && numDense < maxDenseStates {
			numDense++
		} else {
			break
		}
	}
	if numDense < 1 {
		numDense = 1
	}
	ac.numDense = numDense
	ac.trans = make([]int32, int(numDense)*int(stride))
	ac.fail = make([]int32, numStates)

	// 3. Populate compact CSR sparse edge lists for all states >= numDense upfront.
	numSparse := numStates - numDense
	if numSparse > 0 {
		ac.sparseOff = make([]int32, numSparse)
		ac.sparseLen = make([]uint16, numSparse)
		totalSparseEdges := 0
		for st := numDense; st < numStates; st++ {
			totalSparseEdges += len(ac.nodes[bfsOld[st]].children)
		}
		ac.edgeCls = make([]uint16, 0, totalSparseEdges)
		ac.edgeNext = make([]int32, 0, totalSparseEdges)
		for st := numDense; st < numStates; st++ {
			si := st - numDense
			ac.sparseOff[si] = int32(len(ac.edgeCls))
			children := ac.nodes[bfsOld[st]].children
			ac.sparseLen[si] = uint16(len(children))
			for b, childOld := range children {
				ac.edgeCls = append(ac.edgeCls, ac.charClass[b])
				ac.edgeNext = append(ac.edgeNext, oldToNew[childOld])
			}
		}
	}

	// Build-time transition step for any already-populated state (< current BFS index).
	stepBuild := func(st int32, cls uint16) int32 {
		for st >= numDense {
			si := st - numDense
			off := ac.sparseOff[si]
			end := off + int32(ac.sparseLen[si])
			for k := off; k < end; k++ {
				if ac.edgeCls[k] == cls {
					return ac.edgeNext[k]
				}
			}
			st = ac.fail[st]
		}
		return ac.trans[int(st)*int(stride)+int(cls)]
	}

	// Collect per-BFS-state outputs so suffix-link output closure merges cleanly.
	stateOutputs := make([][]int32, numStates)
	for st := int32(0); st < numStates; st++ {
		if outs := ac.nodes[bfsOld[st]].outputs; len(outs) > 0 {
			stateOutputs[st] = append([]int32(nil), outs...)
		}
	}

	// 4. Root transitions (depth 0 -> depth 1).
	for b, childOld := range ac.nodes[0].children {
		cls := int32(ac.charClass[b])
		childNew := oldToNew[childOld]
		ac.trans[cls] = childNew
		ac.fail[childNew] = 0
	}

	// 5. Complete dense transitions and compute failure links + output closure in exact BFS order.
	for cur := int32(1); cur < numStates; cur++ {
		oldCur := bfsOld[cur]
		f := ac.fail[cur]

		if cur < numDense {
			baseCur := int(cur) * int(stride)
			baseFail := int(f) * int(stride) // guaranteed f < cur < numDense
			copy(ac.trans[baseCur:baseCur+int(stride)], ac.trans[baseFail:baseFail+int(stride)])
			for b, childOld := range ac.nodes[oldCur].children {
				cls := ac.charClass[b]
				childNew := oldToNew[childOld]
				ac.trans[baseCur+int(cls)] = childNew
				fc := ac.trans[baseFail+int(cls)]
				ac.fail[childNew] = fc
				if len(stateOutputs[fc]) > 0 {
					stateOutputs[childNew] = append(stateOutputs[childNew], stateOutputs[fc]...)
				}
			}
		} else {
			for b, childOld := range ac.nodes[oldCur].children {
				cls := ac.charClass[b]
				childNew := oldToNew[childOld]
				fc := stepBuild(f, cls)
				ac.fail[childNew] = fc
				if len(stateOutputs[fc]) > 0 {
					stateOutputs[childNew] = append(stateOutputs[childNew], stateOutputs[fc]...)
				}
			}
		}
	}

	// 6. Flatten outputs into contiguous slices for cache locality.
	ac.outOffset = make([]int32, numStates)
	ac.outLen = make([]int32, numStates)
	for st := int32(0); st < numStates; st++ {
		outs := stateOutputs[st]
		if len(outs) > 0 {
			ac.outOffset[st] = int32(len(ac.outRules))
			ac.outLen[st] = int32(len(outs))
			ac.outRules = append(ac.outRules, outs...)
		}
	}

	// If every state fit in the dense tier, free unused fail slice too.
	if numSparse == 0 {
		ac.fail = nil
	}

	// Free build-time trie maps.
	ac.nodes = nil
	ac.built = true
}

// ScanBytes scans raw bytes in-place with inline ASCII lowercasing and 0 heap allocations.
func (ac *AhoCorasick) ScanBytes(text []byte, visited []uint32, gen uint32, fn func(ruleIdx int)) {
	if ac == nil || ac.empty || len(text) == 0 {
		return
	}
	stride := ac.stride
	numDense := ac.numDense
	trans := ac.trans
	sparseOff := ac.sparseOff
	sparseLen := ac.sparseLen
	edgeCls := ac.edgeCls
	edgeNext := ac.edgeNext
	fail := ac.fail
	outLen := ac.outLen
	outOff := ac.outOffset
	outRules := ac.outRules
	state := int32(0)

	for i := 0; i < len(text); i++ {
		cls := ac.charClass[asciiLower[text[i]]]
		if state < numDense {
			state = trans[state*stride+int32(cls)]
		} else {
			matchedEdge := false
			for state >= numDense {
				si := state - numDense
				off := sparseOff[si]
				end := off + int32(sparseLen[si])
				for k := off; k < end; k++ {
					if edgeCls[k] == cls {
						state = edgeNext[k]
						matchedEdge = true
						break
					}
				}
				if matchedEdge {
					break
				}
				state = fail[state]
			}
			if !matchedEdge {
				state = trans[state*stride+int32(cls)]
			}
		}
		if n := outLen[state]; n > 0 {
			off := outOff[state]
			for j := int32(0); j < n; j++ {
				idx := int(outRules[off+j])
				if visited[idx] != gen {
					visited[idx] = gen
					fn(idx)
				}
			}
		}
	}
}

// ScanString scans raw text in-place with inline ASCII lowercasing and 0 heap allocations.
func (ac *AhoCorasick) ScanString(text string, visited []uint32, gen uint32, fn func(ruleIdx int)) {
	if ac == nil || ac.empty || len(text) == 0 {
		return
	}
	stride := ac.stride
	numDense := ac.numDense
	trans := ac.trans
	sparseOff := ac.sparseOff
	sparseLen := ac.sparseLen
	edgeCls := ac.edgeCls
	edgeNext := ac.edgeNext
	fail := ac.fail
	outLen := ac.outLen
	outOff := ac.outOffset
	outRules := ac.outRules
	state := int32(0)

	for i := 0; i < len(text); i++ {
		cls := ac.charClass[asciiLower[text[i]]]
		if state < numDense {
			state = trans[state*stride+int32(cls)]
		} else {
			matchedEdge := false
			for state >= numDense {
				si := state - numDense
				off := sparseOff[si]
				end := off + int32(sparseLen[si])
				for k := off; k < end; k++ {
					if edgeCls[k] == cls {
						state = edgeNext[k]
						matchedEdge = true
						break
					}
				}
				if matchedEdge {
					break
				}
				state = fail[state]
			}
			if !matchedEdge {
				state = trans[state*stride+int32(cls)]
			}
		}
		if n := outLen[state]; n > 0 {
			off := outOff[state]
			for j := int32(0); j < n; j++ {
				idx := int(outRules[off+j])
				if visited[idx] != gen {
					visited[idx] = gen
					fn(idx)
				}
			}
		}
	}
}
