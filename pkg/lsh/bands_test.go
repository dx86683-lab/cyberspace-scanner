package lsh

import "testing"

func TestMankuPigeonholeBandsAndIndex(t *testing.T) {
	base := "a1b2c3d4e5f60718"
	bands := Bands64(base)
	if len(bands) != 4 || bands[0] != "b0:a1b2" || bands[3] != "b3:0718" {
		t.Fatalf("unexpected bands: %v", bands)
	}
	if len(Bands64("not-a-hash")) != 0 {
		t.Fatalf("expected invalid hash to yield 0 bands")
	}

	idx := NewBandIndex()
	// Flip 3 bits across bands 0, 1, 2 -> band 3 MUST still match (pigeonhole principle!)
	near3 := "a1b3c3d5e5f70718" // 3 bit flips
	far := "0000000000000000"
	idx.Upsert("host1:443", base)
	idx.Upsert("host2:443", near3)
	idx.Upsert("host3:443", far)

	if d := HammingDistanceHex(base, near3); d != 3 {
		t.Fatalf("expected Hamming distance 3, got %d", d)
	}
	matches := idx.Query(base, 4, 10)
	if len(matches) != 2 || matches[0].Key != "host1:443" || matches[0].Distance != 0 || matches[1].Key != "host2:443" || matches[1].Distance != 3 {
		t.Fatalf("unexpected LSH query matches: %+v", matches)
	}

	// Update host2 to far hash and verify old bands are cleanly evicted.
	idx.Upsert("host2:443", far)
	matches = idx.Query(base, 4, 10)
	if len(matches) != 1 || matches[0].Key != "host1:443" {
		t.Fatalf("expected evicted host2 not to match, got %+v", matches)
	}
}
