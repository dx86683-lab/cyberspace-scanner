package netengine

import (
	"math"
	"math/bits"
)

// BlackRock implements a cycle-walking Luby-Rackoff (Feistel) bijection over [0, rangeSize).
// It provides O(1) memory pseudo-random permutation for stateless target scanning and sharding.
type BlackRock struct {
	rangeSize uint64
	a         uint64
	b         uint64
	aMask     uint64
	aBits     uint
	bMask     uint64
	rounds    int
	seed      uint64
}

// NewBlackRock constructs a permutation over [0, rangeSize) with the given seed.
func NewBlackRock(rangeSize, seed uint64, rounds int) *BlackRock {
	if rounds < 3 {
		rounds = 4
	}
	if rangeSize <= 1 {
		return &BlackRock{rangeSize: rangeSize, rounds: rounds, seed: seed}
	}
	root := uint64(math.Ceil(math.Sqrt(float64(rangeSize))))
	aBits := uint(bits.Len64(root - 1))
	if aBits == 0 {
		aBits = 1
	}
	a := uint64(1) << aBits
	bBits := uint(bits.Len64((rangeSize+a-1)/a - 1))
	if bBits == 0 {
		bBits = 1
	}
	b := uint64(1) << bBits

	return &BlackRock{
		rangeSize: rangeSize,
		a:         a,
		b:         b,
		aMask:     a - 1,
		aBits:     aBits,
		bMask:     b - 1,
		rounds:    rounds,
		seed:      seed,
	}
}

func (br *BlackRock) feistelRound(r uint64, right uint64) uint64 {
	// SplitMix64-inspired mixing function for strong avalanche with zero allocations.
	x := right ^ (br.seed + r*0x9e3779b97f4a7c15)
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

func (br *BlackRock) fe(x uint64) uint64 {
	left := x & br.aMask
	right := x >> br.aBits
	for r := 0; r < br.rounds; r++ {
		if r%2 == 0 {
			tmp := (left + br.feistelRound(uint64(r), right)) & br.aMask
			left = right
			right = tmp
		} else {
			tmp := (left + br.feistelRound(uint64(r), right)) & br.bMask
			left = right
			right = tmp
		}
	}
	if br.rounds%2 == 0 {
		return (right << br.aBits) | left
	}
	return (left << br.aBits) | right
}

// Permute maps index in [0, rangeSize) bijectively to a pseudo-random index in [0, rangeSize).
func (br *BlackRock) Permute(index uint64) uint64 {
	if br.rangeSize <= 1 {
		return 0
	}
	x := br.fe(index)
	for x >= br.rangeSize {
		x = br.fe(x)
	}
	return x
}

// ShardBounds computes the non-overlapping [start, end) index range for shardID out of shardTotal.
func ShardBounds(total, shardID, shardTotal uint64) (start, end uint64) {
	if shardTotal <= 1 || total == 0 {
		return 0, total
	}
	if shardID >= shardTotal {
		return total, total
	}
	base := total / shardTotal
	rem := total % shardTotal
	if shardID < rem {
		start = shardID * (base + 1)
		end = start + base + 1
	} else {
		start = rem*(base+1) + (shardID-rem)*base
		end = start + base
	}
	return start, end
}
