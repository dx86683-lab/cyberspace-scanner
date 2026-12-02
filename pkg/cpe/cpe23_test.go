package cpe

import "testing"

func TestCPE23ParseFormatAndNISTIR7696Match(t *testing.T) {
	w, err := Parse(`cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*`)
	if err != nil {
		t.Fatalf("Parse CPE 2.3: %v", err)
	}
	if w.Part != "a" || w.Vendor != "apache" || w.Product != "http_server" || w.Version != "2.4.49" {
		t.Fatalf("unexpected WFN: %+v", w)
	}
	if got := w.String(); got != `cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*` {
		t.Fatalf("round-trip mismatch: %s", got)
	}

	// Legacy CPE 2.2 URI support
	w22, err := Parse(`cpe:/o:microsoft:windows_server_2019:1809`)
	if err != nil || w22.Part != "o" || w22.Vendor != "microsoft" || w22.Version != "1809" {
		t.Fatalf("Parse CPE 2.2 failed: %+v err=%v", w22, err)
	}

	// ApplyVersion handles both ${version} placeholder and wildcard :*: slot
	if got := ApplyVersion(`cpe:2.3:a:f5:nginx:${version}:*:*:*:*:*:*:*`, "1.26.2"); got != `cpe:2.3:a:f5:nginx:1.26.2:*:*:*:*:*:*:*` {
		t.Fatalf("ApplyVersion placeholder failed: %s", got)
	}
	if got := ApplyVersion(`cpe:2.3:a:caddyserver:caddy:*:*:*:*:*:*:*:*`, "v2.8.4"); got != `cpe:2.3:a:caddyserver:caddy:2.8.4:*:*:*:*:*:*:*` {
		t.Fatalf("ApplyVersion wildcard slot failed: %s", got)
	}

	// NISTIR 7696 MatchWithRange: inclusive/exclusive bounds + excluded LTS + OpenSSH patch version
	pat, _ := Parse(`cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*`)
	rng := VersionRange{
		StartIncluding: "8.5",
		EndExcluding:   "9.8",
		ExcludeVers:    []string{"9.3.2"},
	}
	tHit, _ := Parse(`cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*`)
	tPatched, _ := Parse(`cpe:2.3:a:openbsd:openssh:9.8p1:*:*:*:*:*:*:*`)
	tExcl, _ := Parse(`cpe:2.3:a:openbsd:openssh:9.3p2:*:*:*:*:*:*:*`)
	tWrongVendor, _ := Parse(`cpe:2.3:a:other:openssh:9.6p1:*:*:*:*:*:*:*`)

	if !MatchWithRange(pat, tHit, rng) {
		t.Fatal("expected 9.6p1 to match [8.5, 9.8)")
	}
	if MatchWithRange(pat, tPatched, rng) {
		t.Fatal("expected 9.8p1 NOT to match < 9.8")
	}
	if MatchWithRange(pat, tExcl, rng) {
		t.Fatal("expected excluded 9.3p2 NOT to match")
	}
	if MatchWithRange(pat, tWrongVendor, rng) {
		t.Fatal("expected mismatched vendor NOT to match")
	}
}

func TestApplyVersionEscapingAndPatchSuffixComparison(t *testing.T) {
	// Untrusted banner version containing CPE attribute delimiter ':' must be escaped, not inject extra WFN slots.
	got := ApplyVersion(`cpe:2.3:a:acme:widget:${version}:*:*:*:*:*:*:*`, `1.2:evil`)
	w, err := Parse(got)
	if err != nil {
		t.Fatalf("Parse escaped CPE %q failed: %v", got, err)
	}
	if w.Vendor != "acme" || w.Product != "widget" || w.Version != "1.2:evil" || w.Update != "*" || w.String() != got {
		t.Fatalf("ApplyVersion failed to escape delimiter: got %q parsed=%#v", got, w)
	}

	// OpenSSL-style single-letter patch suffixes and OpenSSH p-suffixes must order correctly.
	if cmp := CompareVersion("1.1.1k", "1.1.1w"); cmp >= 0 {
		t.Fatalf("expected 1.1.1k < 1.1.1w, got %d", cmp)
	}
	if cmp := CompareVersion("1.1.1w", "1.1.1k"); cmp <= 0 {
		t.Fatalf("expected 1.1.1w > 1.1.1k, got %d", cmp)
	}
	if cmp := CompareVersion("9.6p1", "9.6p2"); cmp >= 0 {
		t.Fatalf("expected 9.6p1 < 9.6p2, got %d", cmp)
	}
	if cmp := CompareVersion("1.1.1k", "1.1.1k"); cmp != 0 {
		t.Fatalf("expected 1.1.1k == 1.1.1k, got %d", cmp)
	}
}
