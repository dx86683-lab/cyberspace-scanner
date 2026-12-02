package cpe

import "testing"

func TestAuditPrereleaseNumericOrdering(t *testing.T) {
	if got := CompareVersion("1.0.0-rc.10", "1.0.0-rc.2"); got <= 0 {
		t.Errorf("CompareVersion(1.0.0-rc.10, 1.0.0-rc.2) = %d, want > 0", got)
	}
	if got := CompareVersion("1.0.0-rc.2", "1.0.0-rc.10"); got >= 0 {
		t.Errorf("CompareVersion(1.0.0-rc.2, 1.0.0-rc.10) = %d, want < 0", got)
	}
	if got := CompareVersion("1.0.0-rc10", "1.0.0-rc2"); got <= 0 {
		t.Errorf("CompareVersion(1.0.0-rc10, 1.0.0-rc2) = %d, want > 0", got)
	}
	if got := CompareVersion("1.0.0-rc.10", "1.0.0"); got >= 0 {
		t.Errorf("CompareVersion(1.0.0-rc.10, 1.0.0) = %d, want < 0", got)
	}
	if got := CompareVersion("1.1.1k", "1.1.1w"); got >= 0 {
		t.Errorf("CompareVersion(1.1.1k, 1.1.1w) = %d, want < 0", got)
	}
	// DS-14: OpenSSH patch suffix numeric ordering & SemVer §10 +build metadata ignored.
	if got := CompareVersion("9.6p10", "9.6p2"); got <= 0 {
		t.Errorf("CompareVersion(9.6p10, 9.6p2) = %d, want > 0", got)
	}
	if got := CompareVersion("1.0.0+build.1", "1.0.0+build.2"); got != 0 {
		t.Errorf("CompareVersion(1.0.0+build.1, 1.0.0+build.2) = %d, want 0", got)
	}
	// DS-14: SemVer 2.0.0 §11.4.2 ASCII case-sensitive prerelease ordering ("BETA" < "beta").
	if got := CompareVersion("1.0.0-BETA", "1.0.0-beta"); got >= 0 {
		t.Errorf("CompareVersion(1.0.0-BETA, 1.0.0-beta) = %d, want < 0", got)
	}
	// DS-14: Arbitrary-precision numeric identifiers (>64-bit) MUST compare numerically, not lexicographically.
	if got := CompareVersion("1.0.0-99999999999999999999", "1.0.0-100000000000000000000"); got >= 0 {
		t.Errorf("CompareVersion(20-digit 9s, 21-digit 10^20) = %d, want < 0", got)
	}
	if got := CompareVersion("1.0.0-rc99999999999999999999", "1.0.0-rc100000000000000000000"); got >= 0 {
		t.Errorf("CompareVersion(rc+20-digit, rc+21-digit) = %d, want < 0", got)
	}
	// DS-14 (Review-05): Mixed alphanumeric pre-release and patch suffixes MUST satisfy strict transitivity.
	triples := [][3]string{
		{"1.0.0-rc1a", "1.0.0-rc2", "1.0.0-rc10"},
		{"9.6p1a", "9.6p2", "9.6p10"},
	}
	for _, tr := range triples {
		ab := CompareVersion(tr[0], tr[1])
		bc := CompareVersion(tr[1], tr[2])
		ac := CompareVersion(tr[0], tr[2])
		if !(ab < 0 && bc < 0 && ac < 0) {
			t.Errorf("non-transitive ordering for %v: ab=%d bc=%d ac=%d", tr, ab, bc, ac)
		}
	}
	// DS-14 (Review-06): SemVer 2.0.0 §11.4.3 pure numeric identifier ALWAYS precedes non-numeric identifier.
	if got := CompareVersion("1.0.0-9", "1.0.0-1x"); got >= 0 {
		t.Errorf("CompareVersion(1.0.0-9, 1.0.0-1x) = %d, want < 0", got)
	}
	pat := WFN{Part: "a", Vendor: "acme", Product: "example", Version: "*"}
	targ := WFN{Part: "a", Vendor: "acme", Product: "example", Version: "1.0.0-9"}
	if !MatchWithRange(pat, targ, VersionRange{EndExcluding: "1.0.0-1x"}) {
		t.Error("MatchWithRange excluded 1.0.0-9 under EndExcluding=1.0.0-1x")
	}
	// DS-14 (Review-07): MatchWithRange MUST enforce ExcludeVers even when no range endpoints are specified.
	if MatchWithRange(pat, WFN{Part: "a", Vendor: "acme", Product: "example", Version: "2.0"}, VersionRange{ExcludeVers: []string{"2.0"}}) {
		t.Error("MatchWithRange admitted explicitly excluded version 2.0 without range endpoints")
	}
	if !MatchWithRange(pat, WFN{Part: "a", Vendor: "acme", Product: "example", Version: "3.0"}, VersionRange{ExcludeVers: []string{"2.0"}}) {
		t.Error("MatchWithRange rejected non-excluded version 3.0")
	}
}
