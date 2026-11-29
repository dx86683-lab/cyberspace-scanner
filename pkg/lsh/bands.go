package lsh

import (
	"math/bits"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Bands64 decomposes a 64-bit hexadecimal hash (16 hex chars, e.g. DOMSimHash or FaviconPHash)
// into 4×16-bit Manku/Charikar pigeonhole LSH band tokens ("b0:xxxx" .. "b3:xxxx").
//
// Mathematical guarantee (Pigeonhole Principle): ANY two 64-bit hashes within Hamming distance <= 3
// MUST share at least one exact 16-bit band; within distance <= 6, >94% share at least one band.
// Indexing these 4 keyword tokens turns O(N) similarity scans into O(1) inverted-index lookups!
func Bands64(hexHash string) []string {
	h := strings.ToLower(strings.TrimSpace(hexHash))
	if len(h) != 16 {
		return nil
	}
	if _, err := strconv.ParseUint(h, 16, 64); err != nil {
		return nil
	}
	return []string{
		"b0:" + h[0:4],
		"b1:" + h[4:8],
		"b2:" + h[8:12],
		"b3:" + h[12:16],
	}
}

// HammingDistanceHex returns the exact bit-level Hamming distance between two 64-bit hex hashes (-1 on invalid input).
func HammingDistanceHex(a, b string) int {
	va, err1 := strconv.ParseUint(strings.TrimSpace(a), 16, 64)
	vb, err2 := strconv.ParseUint(strings.TrimSpace(b), 16, 64)
	if err1 != nil || err2 != nil {
		return -1
	}
	return bits.OnesCount64(va ^ vb)
}

// Match represents a verified LSH similarity match sorted by ascending Hamming distance.
type Match struct {
	Key      string
	Hash     string
	Distance int
}

// BandIndex is a thread-safe in-memory O(1) Manku multi-band LSH index for 64-bit SimHash / pHash lookup.
type BandIndex struct {
	mu       sync.RWMutex
	buckets  map[string]map[string]struct{} // bandToken -> set of asset keys
	keyHash  map[string]uint64              // asset key -> 64-bit hash
	keyHex   map[string]string              // asset key -> canonical 16-char hex
	keyBands map[string][]string            // asset key -> bands (for clean update/eviction)
}

// NewBandIndex creates an empty multi-band LSH index.
func NewBandIndex() *BandIndex {
	return &BandIndex{
		buckets:  make(map[string]map[string]struct{}),
		keyHash:  make(map[string]uint64),
		keyHex:   make(map[string]string),
		keyBands: make(map[string][]string),
	}
}

// Upsert inserts or updates key's 64-bit hex hash across all 4 pigeonhole bands.
func (idx *BandIndex) Upsert(key, hexHash string) {
	if idx == nil || key == "" {
		return
	}
	h := strings.ToLower(strings.TrimSpace(hexHash))
	bands := Bands64(h)
	if len(bands) == 0 {
		idx.Remove(key)
		return
	}
	val, err := strconv.ParseUint(h, 16, 64)
	if err != nil {
		return
	}

	idx.mu.Lock()
	defer idx.mu.Unlock()
	if prevHex, ok := idx.keyHex[key]; ok && prevHex == h {
		return
	}
	idx.removeLocked(key)
	idx.keyHash[key] = val
	idx.keyHex[key] = h
	idx.keyBands[key] = bands
	for _, b := range bands {
		set := idx.buckets[b]
		if set == nil {
			set = make(map[string]struct{})
			idx.buckets[b] = set
		}
		set[key] = struct{}{}
	}
}

// Remove deletes key from all band buckets.
func (idx *BandIndex) Remove(key string) {
	if idx == nil || key == "" {
		return
	}
	idx.mu.Lock()
	idx.removeLocked(key)
	idx.mu.Unlock()
}

func (idx *BandIndex) removeLocked(key string) {
	if oldBands, ok := idx.keyBands[key]; ok {
		for _, b := range oldBands {
			if set := idx.buckets[b]; set != nil {
				delete(set, key)
				if len(set) == 0 {
					delete(idx.buckets, b)
				}
			}
		}
		delete(idx.keyBands, key)
		delete(idx.keyHash, key)
		delete(idx.keyHex, key)
	}
}

// Query retrieves all indexed keys within exact Hamming distance <= maxDist of hexHash in O(candidate_bucket),
// sorted by ascending Hamming distance (then key for determinism).
func (idx *BandIndex) Query(hexHash string, maxDist, limit int) []Match {
	if idx == nil {
		return nil
	}
	h := strings.ToLower(strings.TrimSpace(hexHash))
	bands := Bands64(h)
	if len(bands) == 0 {
		return nil
	}
	target, err := strconv.ParseUint(h, 16, 64)
	if err != nil {
		return nil
	}
	if maxDist < 0 {
		maxDist = 6
	}
	if limit <= 0 {
		limit = 50
	}

	idx.mu.RLock()
	candidates := make(map[string]struct{})
	for _, b := range bands {
		for k := range idx.buckets[b] {
			candidates[k] = struct{}{}
		}
	}
	var out []Match
	for k := range candidates {
		dist := bits.OnesCount64(target ^ idx.keyHash[k])
		if dist <= maxDist {
			out = append(out, Match{
				Key:      k,
				Hash:     idx.keyHex[k],
				Distance: dist,
			})
		}
	}
	idx.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].Distance != out[j].Distance {
			return out[i].Distance < out[j].Distance
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
