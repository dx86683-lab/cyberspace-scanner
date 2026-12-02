package vuln

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/cpe"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestCPEAndCVEMapping(t *testing.T) {
	rec := &schema.AssetRecord{
		Fingerprints: []schema.FingerprintMatch{
			{Product: "OpenSSH", Version: "7.4"},
			{Product: "MySQL", Version: "5.7.9"},
			{Product: "Oracle WebLogic", Version: "12.2.1.4"},
		},
	}
	cpes, vulns := Enrich(rec)
	if len(cpes) != 3 {
		t.Fatalf("expected 3 CPEs, got %v", cpes)
	}
	if len(vulns) < 4 {
		t.Fatalf("expected >= 4 matched CVEs for legacy OpenSSH/MySQL/WebLogic, got %+v", vulns)
	}
}

func TestConcreteCPEStrictMatchPreventsSubstringFalsePositive(t *testing.T) {
	// "Redis Commander" carries its own concrete CPE and must NOT inherit Redis server CVEs
	// via loose product-name substring matching.
	rec := &schema.AssetRecord{
		Fingerprints: []schema.FingerprintMatch{
			{
				Product: "Redis Commander",
				Version: "0.8.0",
				CPE:     "cpe:2.3:a:joeferner:redis-commander:0.8.0:*:*:*:*:*:*:*",
			},
		},
	}
	_, vulns := Enrich(rec)
	for _, v := range vulns {
		if v.CVE == "CVE-2022-0543" || v.Product == "redis" {
			t.Fatalf("unexpected Redis server CVE matched for Redis Commander: %+v", v)
		}
	}
}

func TestWriteRulesYAMLPreservesExcludeVersions(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "vulns.yaml")
	in := []ExternalCVERule{
		{
			Product:     "openssh",
			Vendor:      "openbsd",
			CPEProduct:  "openssh",
			CVE:         "CVE-2024-6387",
			CVSS:        8.1,
			Severity:    "high",
			MinVersion:  "8.5",
			MaxVersion:  "9.8",
			ExcludeVers: []string{"9.3.2", "9.6p1-ubuntu"},
			Summary:     "regreSSHion test",
		},
	}
	if err := WriteRulesYAML(outPath, in); err != nil {
		t.Fatalf("WriteRulesYAML: %v", err)
	}
	parsed, err := parseSimpleVulnYAML(outPath)
	if err != nil {
		t.Fatalf("parseSimpleVulnYAML: %v", err)
	}
	if len(parsed) != 1 || len(parsed[0].ExcludeVers) != 2 || parsed[0].ExcludeVers[0] != "9.3.2" || parsed[0].ExcludeVers[1] != "9.6p1-ubuntu" {
		t.Fatalf("exclude_versions round-trip mismatch: %+v", parsed)
	}
}

func TestLookupCVEsByCPEHonorsExcludeOnlyRule(t *testing.T) {
	const id = "CVE-2099-99991"
	RegisterRules([]ExternalCVERule{{
		Product:     "excl-only-app",
		Vendor:      "acme",
		CPEProduct:  "excl_only_app",
		CVE:         id,
		ExcludeVers: []string{"2.0"},
	}})
	hasID := func(ver string) bool {
		for _, m := range LookupCVEsByCPE(cpe.WFN{Part: "a", Vendor: "acme", Product: "excl_only_app", Version: ver}) {
			if m.CVE == id {
				return true
			}
		}
		return false
	}
	if hasID("2.0") {
		t.Fatal("LookupCVEsByCPE matched explicitly excluded version 2.0")
	}
	if !hasID("3.0") {
		t.Fatal("LookupCVEsByCPE missed non-excluded version 3.0")
	}
}

func TestLookupCVEsByCPEMissingVendorPreservesPart(t *testing.T) {
	const id = "CVE-2099-99992"
	RegisterRules([]ExternalCVERule{{
		Product:    "r8partwidget",
		Vendor:     "acme",
		CPEProduct: "r8partwidget",
		Part:       "h",
		CVE:        id,
	}})
	has := func(part, vendor string) bool {
		for _, m := range LookupCVEsByCPE(cpe.WFN{Part: part, Vendor: vendor, Product: "r8partwidget", Version: "1.0"}) {
			if m.CVE == id {
				return true
			}
		}
		return false
	}
	if !has("h", "acme") || has("a", "acme") || has("a", "*") {
		t.Fatalf("hardware-only advisory leaked across CPE part: hw=%v appKnown=%v appWild=%v",
			has("h", "acme"), has("a", "acme"), has("a", "*"))
	}
}

func TestLookupCVEsByCPEVendorUnspecifiedRequiresExactProduct(t *testing.T) {
	const id = "CVE-2099-99993"
	RegisterRules([]ExternalCVERule{{
		Product:    "r9widgetplus",
		Vendor:     "fixture",
		CPEProduct: "r9widgetplus",
		Part:       "a",
		CVE:        id,
	}})
	has := func(vendor, product string) bool {
		for _, m := range LookupCVEsByCPE(cpe.WFN{Part: "a", Vendor: vendor, Product: product, Version: "1.0"}) {
			if m.CVE == id {
				return true
			}
		}
		return false
	}
	if !has("fixture", "r9widgetplus") || has("fixture", "r9widget") || has("*", "r9widget") {
		t.Fatalf("distinct shorter product falsely matched r9widgetplus CVE: exact=%v knownDiff=%v wildDiff=%v",
			has("fixture", "r9widgetplus"), has("fixture", "r9widget"), has("*", "r9widget"))
	}
}

func TestAuditReview10EnrichmentExactProductIdentity(t *testing.T) {
	const id = "CVE-2099-99994"
	RegisterRules([]ExternalCVERule{{
		Product:    "r10widget",
		Vendor:     "fixture",
		CPEProduct: "r10widget",
		Part:       "a",
		CVE:        id,
	}})
	hasID := func(matches []schema.VulnMatch) bool {
		for _, m := range matches {
			if m.CVE == id {
				return true
			}
		}
		return false
	}
	_, exactMatches := Enrich(&schema.AssetRecord{Fingerprints: []schema.FingerprintMatch{{Product: "r10widget", Version: "1.0"}}})
	_, distinctMatches := Enrich(&schema.AssetRecord{Fingerprints: []schema.FingerprintMatch{{Product: "r10widget studio", Version: "1.0"}}})
	if !hasID(exactMatches) || hasID(distinctMatches) {
		t.Fatalf("Enrich product identity mismatch: exact=%v distinct=%v", hasID(exactMatches), hasID(distinctMatches))
	}
}

func TestAuditReview11NamedVendorPreventsConflictingCPEDerivation(t *testing.T) {
	const id = "CVE-2099-99995"
	RegisterRules([]ExternalCVERule{{
		Product:    "grafana",
		Vendor:     "grafana",
		CPEProduct: "grafana",
		Part:       "a",
		CVE:        id,
	}})
	hasAdvisory := func(vulns []schema.VulnMatch) bool {
		for _, v := range vulns {
			if v.CVE == id {
				return true
			}
		}
		return false
	}
	cpesMatch, vulnsMatch := Enrich(&schema.AssetRecord{Fingerprints: []schema.FingerprintMatch{{Product: "grafana", Vendor: "grafana", Version: "1.0"}}})
	cpesOther, vulnsOther := Enrich(&schema.AssetRecord{Fingerprints: []schema.FingerprintMatch{{Product: "grafana", Vendor: "other-fixture", Version: "1.0"}}})
	if len(cpesMatch) == 0 || !hasAdvisory(vulnsMatch) {
		t.Fatalf("matching declared vendor missed expected CPE/advisory: cpes=%v vulns=%+v", cpesMatch, vulnsMatch)
	}
	if len(cpesOther) != 0 || hasAdvisory(vulnsOther) {
		t.Fatalf("conflicting declared vendor received grafana CPE or advisory: cpes=%v vulns=%+v", cpesOther, vulnsOther)
	}
}

func TestEnrichMatchesVersionEmbeddedInCPEAndYAMLRoundTrip(t *testing.T) {
	const id = "CVE-2099-99996"
	RegisterRules([]ExternalCVERule{{
		Product:    "cpeverwidget",
		Vendor:     "acme",
		CPEProduct: "cpeverwidget",
		Part:       "a",
		MinVersion: "1.0.0",
		MaxVersion: "2.0.0",
		CVE:        id,
		Severity:   "HIGH",
		CVSS:       8.1,
		Summary:    "Special chars: #hash \"quoted\" & colon: test",
	}})
	// Fingerprint carries version ONLY inside fp.CPE (fp.Version is empty).
	_, vulns := Enrich(&schema.AssetRecord{
		Fingerprints: []schema.FingerprintMatch{{
			Product: "cpeverwidget",
			Vendor:  "acme",
			CPE:     "cpe:2.3:a:acme:cpeverwidget:1.5.2:*:*:*:*:*:*:*",
		}},
	})
	found := false
	for _, v := range vulns {
		if v.CVE == id {
			found = true
			if v.Version != "1.5.2" {
				t.Fatalf("expected VulnMatch.Version=1.5.2 from CPE fallback, got %q", v.Version)
			}
		}
	}
	if !found {
		t.Fatalf("expected Enrich to match %s using version from fp.CPE, got %+v", id, vulns)
	}

	// Verify WriteRulesYAML + LoadDir round-trip via gopkg.in/yaml.v3 preserves special YAML chars.
	dir := t.TempDir()
	out := dir + "/roundtrip.yaml"
	inRules := []ExternalCVERule{{
		Product:    "rtwidget",
		Vendor:     "acme",
		CPEProduct: "rtwidget",
		Part:       "a",
		MinVersion: "1.0",
		MaxVersion: "2.0",
		CVE:        "CVE-2099-99997",
		Severity:   "CRITICAL",
		CVSS:       9.8,
		Summary:    "Line1: #comment \"quotes\" 'single'",
		KEV:        true,
	}}
	if err := WriteRulesYAML(out, inRules); err != nil {
		t.Fatalf("WriteRulesYAML: %v", err)
	}
	loaded, err := LoadDir(dir)
	if err != nil || loaded != 1 {
		t.Fatalf("LoadDir after WriteRulesYAML: loaded=%d err=%v", loaded, err)
	}

	// Review-13: Mixed-case YAML keys (Max_Version) MUST preserve version bounds, while unknown typos MUST error.
	dirCase := t.TempDir()
	caseYAML := "- product: casewidget\n  vendor: acme\n  cpe_product: casewidget\n  cve: CVE-2099-99998\n  cvss: 8.5\n  severity: high\n  Min_Version: \"1.0\"\n  Max_Version: \"2.0\"\n  summary: Mixed case bound test\n"
	if err := os.WriteFile(dirCase+"/mixed.yaml", []byte(caseYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := LoadDir(dirCase); err != nil || n != 1 {
		t.Fatalf("LoadDir mixed-case YAML: n=%d err=%v", n, err)
	}
	has99998 := func(ver string) bool {
		_, vs := Enrich(&schema.AssetRecord{Fingerprints: []schema.FingerprintMatch{{Product: "casewidget", Vendor: "acme", Version: ver}}})
		for _, v := range vs {
			if v.CVE == "CVE-2099-99998" {
				return true
			}
		}
		return false
	}
	if !has99998("1.5") || has99998("3.0") {
		t.Fatalf("mixed-case Max_Version bound failed: v1.5=%v v3.0=%v", has99998("1.5"), has99998("3.0"))
	}
	dirTypo := t.TempDir()
	typoYAML := "- product: typowidget\n  cve: CVE-2099-99999\n  max_versoin: \"2.0\"\n"
	if err := os.WriteFile(dirTypo+"/typo.yaml", []byte(typoYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(dirTypo); err == nil {
		t.Fatal("expected unknown YAML typo key max_versoin to return a strict decode error")
	}

	// Review-14: Streaming JSONL loader MUST accept valid >64 KiB records and MUST NOT register
	// partial rules when a JSONL file or directory fails partway through.
	dirBig := t.TempDir()
	rFirst := ExternalCVERule{Product: "r14first", Vendor: "acme", CPEProduct: "r14first", CVE: "CVE-2099-14001", MaxVersion: "2.0"}
	rBig := ExternalCVERule{Product: "r14middle", Vendor: "acme", CPEProduct: "r14middle", CVE: "CVE-2099-14002", MaxVersion: "2.0", Summary: strings.Repeat("a", 80<<10)}
	rLast := ExternalCVERule{Product: "r14last", Vendor: "acme", CPEProduct: "r14last", CVE: "CVE-2099-14003", MaxVersion: "2.0"}
	var bigBuf bytes.Buffer
	for _, r := range []ExternalCVERule{rFirst, rBig, rLast} {
		if err := json.NewEncoder(&bigBuf).Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(dirBig+"/big.jsonl", bigBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := LoadDir(dirBig); err != nil || n != 3 {
		t.Fatalf("LoadDir >64KiB JSONL: n=%d err=%v (want 3, nil)", n, err)
	}

	dirAtomic := t.TempDir()
	rGhost := ExternalCVERule{Product: "r14atomicghost", Vendor: "acme", CPEProduct: "r14atomicghost", CVE: "CVE-2099-14004", MaxVersion: "2.0"}
	var badBuf bytes.Buffer
	_ = json.NewEncoder(&badBuf).Encode(rGhost)
	badBuf.WriteString("{corrupt-json\n")
	if err := os.WriteFile(dirAtomic+"/partial.jsonl", badBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := LoadDir(dirAtomic); err == nil || n != 0 {
		t.Fatalf("expected corrupt JSONL to fail with n=0, got n=%d err=%v", n, err)
	}
	if matches := LookupCVEsByCPE(cpe.WFN{Part: "a", Vendor: "acme", Product: "r14atomicghost", Version: "1.0"}); len(matches) != 0 {
		t.Fatalf("failed LoadDir leaked partial rule into active registry: %+v", matches)
	}
}
