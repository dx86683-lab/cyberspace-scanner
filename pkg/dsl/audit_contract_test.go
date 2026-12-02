package dsl

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/query"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestAuditDSLIndexEvaluatorParityAndIdentity(t *testing.T) {
	binary := strings.Repeat("ab", 20) + "\x00\xfe"
	tests := []struct {
		name    string
		matcher Matcher
		rec     schema.AssetRecord
	}{
		{"ordinary-boundary", Matcher{Field: "cert", Contains: []string{"alpha beta"}}, schema.AssetRecord{TLS: &schema.TLSInfo{Subject: "alpha", Issuer: "beta"}}},
		{"any-boundary", Matcher{Field: "any", Contains: []string{"WebSrv\nInventory"}}, schema.AssetRecord{HTTP: &schema.HTTPInfo{Server: "WebSrv", Title: "Inventory"}}},
		{"unicode-re2", Matcher{Field: "title", Regex: "(?i)desk"}, schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: "deſk"}}},
		{"unicode-equals-longs", Matcher{Field: "title", Equals: []string{"desk"}}, schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: "deſk"}}},
		{"unicode-equals-kelvin", Matcher{Field: "title", Equals: []string{"desk"}}, schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: "des\u212a"}}},
		{"trim-exact", Matcher{Field: "icon_hash", Equals: []string{"123"}}, schema.AssetRecord{HTTP: &schema.HTTPInfo{FaviconHash: " 123 "}}},
		{"binary-long", Matcher{Field: "banner", Hex: []string{hex.EncodeToString([]byte(binary))}}, schema.AssetRecord{Banner: "1" + binary + "2"}},
	}
	for _, tc := range tests {
		e, err := NewEngine([]Rule{{ID: "rule", Product: "example", Matchers: []Matcher{tc.matcher}}})
		if err != nil {
			t.Fatal(err)
		}
		want, got := len(naiveMatch(e, &tc.rec)), len(e.Match(&tc.rec))
		if want != got || got != 1 {
			t.Errorf("%s linear=%d optimized=%d (want both 1)", tc.name, want, got)
		}
	}
	// DS-10: Rule.Expr must also preserve Unicode case-folding parity (Kelvin sign U+212A & long s U+017F).
	exprReEng, err := NewEngine([]Rule{{ID: "expr-unicode-re", Product: "example", Expr: `title~="(?i)desk"`}})
	if err != nil {
		t.Fatal(err)
	}
	for _, title := range []string{"deſk", "des\u212a"} {
		recU := &schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: title}}
		if want, got := len(naiveMatch(exprReEng, recU)), len(exprReEng.Match(recU)); want != got || got != 1 {
			t.Errorf("Rule.Expr regex unicode title=%q linear=%d optimized=%d (want both 1)", title, want, got)
		}
	}
	exprSNIEng, err := NewEngine([]Rule{{ID: "expr-unicode-sni", Product: "example", Expr: `sni="desk"`}})
	if err != nil {
		t.Fatal(err)
	}
	for _, sni := range []string{"deſk", "des\u212a"} {
		recU := &schema.AssetRecord{SNI: sni}
		if want, got := len(naiveMatch(exprSNIEng, recU)), len(exprSNIEng.Match(recU)); want != got || got != 1 {
			t.Errorf("Rule.Expr EqualFold unicode sni=%q linear=%d optimized=%d (want both 1)", sni, want, got)
		}
	}

	// DS-05: Same product name under two distinct vendors MUST NOT merge version 4.2 into vendor a's CPE.
	rec := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{Title: "SharedTitle", BodyPreview: "version 4.2"}}
	rule := func(id, vendor string) Rule {
		return Rule{
			ID:         id,
			Product:    "Workbench",
			Vendor:     vendor,
			Confidence: 80,
			CPE:        fmt.Sprintf("cpe:2.3:a:%s:workbench:${version}:*:*:*:*:*:*:*", vendor),
			Matchers:   []Matcher{{Field: "title", Contains: []string{"SharedTitle"}}},
		}
	}
	a, b := rule("one", "a"), rule("two", "b")
	a.Confidence = 90
	b.VersionRegex = "version ([0-9.]+)"
	e, err := NewEngine([]Rule{a, b})
	if err != nil {
		t.Fatal(err)
	}
	matches := e.Match(rec)
	if len(matches) != 2 {
		t.Fatalf("expected 2 separate vendor matches, got %+v", matches)
	}
	for _, m := range matches {
		if m.Vendor == "a" && m.Version != "" {
			t.Fatalf("vendor b's version leaked into vendor a: %+v", m)
		}
		if m.Vendor == "a" && strings.Contains(m.CPE, ":4.2:") {
			t.Fatalf("vendor b's version leaked into vendor a's CPE: %+v", m)
		}
		if m.Vendor == "b" && m.Version != "4.2" {
			t.Fatalf("expected vendor b version 4.2, got %+v", m)
		}
	}

	// DS-11: Malformed JSONL rule file MUST return an error rather than 0 rules + nil.
	d := t.TempDir()
	fp := filepath.Join(d, "rules.jsonl")
	if err := os.WriteFile(fp, []byte("{typo}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRulesPaths(fp); err == nil {
		t.Fatal("malformed JSONL rule file returned nil error (expected parse failure)")
	}

	// Verify bundled templates directory loads cleanly under strict JSONL parsing.
	bundled, err := LoadDir("../../templates/fingerprints")
	if err != nil {
		t.Fatalf("strict LoadDir on templates/fingerprints failed: %v", err)
	}
	if bundled.RuleCount() == 0 {
		t.Fatal("expected bundled fingerprint rules > 0")
	}

	// PR-07: YAML probe with zero match conditions MUST fail compilation; bundled 67 probes MUST compile cleanly.
	if _, err := NewProbeEngine([]ProbeTemplate{{ID: "empty-matcher-probe", Protocol: "fake", Transport: "tcp"}}); err == nil {
		t.Fatal("expected YAML probe with zero match conditions to fail compilation")
	}
	pe, err := LoadProbesDir("../../templates/probes")
	if err != nil || pe.Count() == 0 {
		t.Fatalf("LoadProbesDir on bundled templates/probes failed: count=%d err=%v", pe.Count(), err)
	}

	// CG-04 / CG-01 / CG-08: Bundled Gold pack must NOT explode on bare HP family headers (with or without /1.0),
	// every bundled Gold/Silver rule must carry evidence_tier & provenance, and rule-level Silver/LLM filter must exclude them.
	goldEng, err := LoadRulesPaths("../../templates/fingerprints/cpe_auto_gold.jsonl")
	if err != nil {
		t.Fatalf("load cpe_auto_gold.jsonl: %v", err)
	}
	for _, hdr := range []string{"HP-ChaiSOE", "HP-ChaiSOE/1.0", "HP HTTP Server"} {
		hp := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{Server: hdr, Headers: map[string]string{"Server": hdr}}}
		if hpHits := goldEng.Match(hp); len(hpHits) > 1 {
			t.Fatalf("bare %q family header exploded to %d models in Gold pack (want <=1): %+v", hdr, len(hpHits), hpHits[:min(5, len(hpHits))])
		}
	}
	// DS-11: Invalid VersionRegex and invalid Rule.Expr MUST fail engine compilation.
	if _, err := NewEngine([]Rule{{ID: "bad-vr", Product: "X", VersionRegex: "[unclosed", Matchers: []Matcher{{Field: "title", Contains: []string{"abc"}}}}}); err == nil {
		t.Fatal("expected invalid VersionRegex to return error")
	}
	if _, err := NewEngine([]Rule{{ID: "bad-expr", Product: "X", Expr: `title="unterminated`}}); err == nil {
		t.Fatal("expected invalid Rule.Expr to return error")
	}
	for _, packPath := range []string{"../../templates/fingerprints/cpe_auto_gold.jsonl", "../../templates/fingerprints/cpe_auto_silver.jsonl"} {
		rules, lerr := loadJSONLFile(packPath)
		if lerr != nil {
			t.Fatalf("loadJSONLFile(%s): %v", packPath, lerr)
		}
		for _, r := range rules {
			if strings.TrimSpace(r.EvidenceTier) == "" || strings.TrimSpace(r.Provenance) == "" {
				t.Fatalf("%s rule %s missing evidence_tier (%q) or provenance (%q)", packPath, r.ID, r.EvidenceTier, r.Provenance)
			}
		}
	}
	// DS-02 / CG-04 / CG-08: Gold pack MUST contain 0 silver/LLM rules and 0 single-icon-only rules
	// (e.g. bare icon_hash 371470607 must not match Gold); silver pack is excluded by rule/file filter.
	if iconHits := goldEng.Match(&schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{FaviconHash: "371470607"}}); len(iconHits) != 0 {
		t.Fatalf("expected 0 single-icon hits in Gold pack, got %+v", iconHits)
	}
	goldRules, gerr := loadJSONLFile("../../templates/fingerprints/cpe_auto_gold.jsonl")
	if gerr != nil {
		t.Fatalf("loadJSONLFile(gold): %v", gerr)
	}
	for _, r := range goldRules {
		tier := strings.ToLower(r.EvidenceTier)
		if strings.Contains(tier, "silver") || strings.Contains(tier, "llm") {
			t.Fatalf("Gold pack must not contain Silver/LLM rule %s (tier=%q)", r.ID, r.EvidenceTier)
		}
	}
	filteredAll, err := LoadRulesPathsWithFilters(nil, func(r Rule) bool {
		return strings.Contains(strings.ToLower(r.EvidenceTier), "silver") || strings.Contains(strings.ToLower(r.EvidenceTier), "llm")
	}, "../../templates/fingerprints")
	if err != nil {
		t.Fatal(err)
	}
	if filteredAll.RuleCount() >= bundled.RuleCount() {
		t.Fatalf("expected silver/LLM filter to exclude Silver pack rules: all=%d filtered=%d", bundled.RuleCount(), filteredAll.RuleCount())
	}

	// DS-01 / DS-03 / DS-10: Binary banner containing invalid UTF-8 byte 0xff decoded by RE2 as U+FFFD
	// MUST maintain exact parity between naive evaluation and AC-indexed evaluation.
	binEng, err := NewEngine([]Rule{{ID: "bin-ufffd", Product: "product", Matchers: []Matcher{{Field: "banner", Regex: "\uFFFDedge"}}}})
	if err != nil {
		t.Fatal(err)
	}
	binRec := &schema.AssetRecord{Banner: string([]byte{0xff}) + "edge"}
	if want, got := len(naiveMatch(binEng, binRec)), len(binEng.Match(binRec)); want != got || got != 1 {
		t.Fatalf("binary banner RE2 U+FFFD parity mismatch: naive=%d optimized=%d", want, got)
	}

	// DeduplicateMatches must be order-independent when generic part-less evidence accompanies both app & os parts.
	generic := schema.FingerprintMatch{Product: "workbench", Vendor: "vendor", Version: "4.2"}
	appMatch := schema.FingerprintMatch{Product: "workbench", Vendor: "vendor", CPE: "cpe:2.3:a:vendor:workbench:*:*:*:*:*:*:*:*"}
	osMatch := schema.FingerprintMatch{Product: "workbench", Vendor: "vendor", CPE: "cpe:2.3:o:vendor:workbench:*:*:*:*:*:*:*:*"}
	d1 := DeduplicateMatches([]schema.FingerprintMatch{generic, appMatch, osMatch})
	d2 := DeduplicateMatches([]schema.FingerprintMatch{appMatch, osMatch, generic})
	if len(d1) != 3 || len(d2) != 3 {
		t.Fatalf("expected order-independent 3 matches when a/o both present, got d1=%d d2=%d", len(d1), len(d2))
	}

	// DS-11: YAML rule missing required product MUST return an error from LoadDir.
	yamlDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(yamlDir, "incomplete.yaml"), []byte("- id: incomplete\n  field: title\n  contains: [example]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(yamlDir); err == nil {
		t.Fatal("expected LoadDir to reject YAML rule missing required product")
	}

	// DS-01 / DS-10 (Review-05): Unsafe FastPattern covering only one branch of an alternation MUST NOT miss other branches.
	altEng, err := NewEngine([]Rule{{
		ID:      "alt-fp",
		Product: "Synthetic",
		Matchers: []Matcher{{
			Field:         "title",
			CaseSensitive: true,
			Regex:         "^(alpha|omega)$",
			FastPattern:   "alpha",
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	altRec := &schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: "omega"}}
	if want, got := len(naiveMatch(altEng, altRec)), len(altEng.Match(altRec)); want != got || got != 1 {
		t.Fatalf("alternation FastPattern parity mismatch: naive=%d indexed=%d", want, got)
	}

	// DS-11 (Review-05): Indented top-level YAML sequence MUST load rules accurately.
	indentedDir := t.TempDir()
	indentedYAML := "  - id: indented-rule\n    product: Synthetic Reader\n    field: title\n    contains: [marker]\n"
	if err := os.WriteFile(filepath.Join(indentedDir, "indented.yaml"), []byte(indentedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	indEng, err := LoadDir(indentedDir)
	if err != nil || indEng.RuleCount() != 1 {
		t.Fatalf("expected indented YAML sequence to load 1 rule, got count=%d err=%v", func() int {
			if indEng == nil {
				return 0
			}
			return indEng.RuleCount()
		}(), err)
	}

	// DS-03 (Review-06): Case-insensitive Equals/Prefix/Suffix MUST agree on cross-byte-length Unicode folds (K <-> K).
	foldEng, err := NewEngine([]Rule{
		{ID: "eq-k", Product: "whole", Matchers: []Matcher{{Field: "title", Equals: []string{"\u212a"}}}},
		{ID: "pre-k", Product: "start", Matchers: []Matcher{{Field: "title", Prefix: []string{"\u212a"}}}},
		{ID: "suf-k", Product: "end", Matchers: []Matcher{{Field: "title", Suffix: []string{"\u212a"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if hits := foldEng.Match(&schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: "K"}}); len(hits) != 3 {
		t.Fatalf("expected 3 folded K/K matches (eq/pre/suf), got %d: %+v", len(hits), hits)
	}

	// DS-01 (Review-06): Whitespace around matcher field name MUST yield identical naive and indexed evaluation.
	spEng, err := NewEngine([]Rule{{ID: "spaced", Product: "Synthetic", Matchers: []Matcher{{Field: " title ", Contains: []string{"amber"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	spRec := &schema.AssetRecord{Banner: "amber", HTTP: &schema.HTTPInfo{Title: "other"}}
	if want, got := len(naiveMatch(spEng, spRec)), len(spEng.Match(spRec)); want != got || got != 0 {
		t.Fatalf("spaced field parity mismatch: naive=%d indexed=%d", want, got)
	}

	// DS-11 (Review-06): Multi-document YAML streams with distinct per-document indentation MUST load all rules.
	multiDocDir := t.TempDir()
	multiDocYAML := "---\n- id: doc-one\n  product: One\n  field: title\n  contains: [first]\n---\n  - id: doc-two\n    product: Two\n    field: title\n    contains: [second]\n"
	if err := os.WriteFile(filepath.Join(multiDocDir, "multi.yaml"), []byte(multiDocYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	mdEng, err := LoadDir(multiDocDir)
	if err != nil || mdEng.RuleCount() != 2 {
		t.Fatalf("expected multi-document YAML stream to load 2 rules, got err=%v", err)
	}

	// DS-11 (Review-07): Commented YAML document delimiters ("--- # comment") MUST reset document boundaries.
	commentedDir := t.TempDir()
	commentedYAML := "---\n- id: first\n  product: Alpha\n  field: title\n  contains: [alpha]\n--- # exported separately\n  - id: second\n    product: Beta\n    field: title\n    contains: [beta]\n"
	if err := os.WriteFile(filepath.Join(commentedDir, "commented.yaml"), []byte(commentedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cmEng, err := LoadDir(commentedDir)
	if err != nil || cmEng.RuleCount() != 2 {
		t.Fatalf("expected commented YAML document delimiter stream to load 2 rules, got err=%v", err)
	}

	// DS-03 (Review-07): Unknown matcher field MUST be rejected at compile time and never fall back to banner/any.
	if _, err := NewEngine([]Rule{{ID: "bad-field", Product: "X", Matchers: []Matcher{{Field: "absent_field", Equals: []string{"sample"}}}}}); err == nil {
		t.Fatal("expected NewEngine to reject unknown matcher field")
	}
	if got := extractField(&schema.AssetRecord{Banner: "sample"}, "absent_field"); got != "" {
		t.Fatalf("unknown field leaked banner content: %q", got)
	}

	// DS-05 (Review-08): Single-hit and multi-hit paths MUST produce the exact same synchronized CPE version.
	rProd := Rule{ID: "asset-ver", Vendor: "acme", Product: "widget", CPE: "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*", Field: "server", Contains: []string{"Widget/"}, VersionRegex: `Widget/([0-9.]+)`}
	rOther := Rule{ID: "other", Product: "Other", Field: "title", Contains: []string{"Independent"}}
	recSync := &schema.AssetRecord{HTTP: &schema.HTTPInfo{Server: "Widget/2.0", Title: "Independent"}}
	eng1, err := NewEngine([]Rule{rProd})
	if err != nil {
		t.Fatal(err)
	}
	eng2, err := NewEngine([]Rule{rProd, rOther})
	if err != nil {
		t.Fatal(err)
	}
	m1 := eng1.Match(recSync)
	m2 := eng2.Match(recSync)
	if len(m1) != 1 || m1[0].CPE != "cpe:2.3:a:acme:widget:2.0:*:*:*:*:*:*:*" || len(m2) != 2 || m2[0].CPE != m1[0].CPE {
		t.Fatalf("single-hit vs multi-hit CPE mismatch: m1=%+v m2=%+v", m1, m2)
	}

	// DS-03 (Review-08): Unknown named field in Rule.Expr MUST be rejected and never match banner.
	if _, err := NewEngine([]Rule{{ID: "bad-expr-field", Product: "Offline", Expr: `absent_field="sample"`}}); err == nil {
		t.Fatal("expected NewEngine to reject unknown named field in Rule.Expr")
	}

	// DS-11 (Review-08): Valid UTF-8 BOM at the start of a YAML rules file MUST load all rules.
	bomDir := t.TempDir()
	bomYAML := "\ufeff- id: bom-first\n  product: First\n  field: server\n  contains: [first]\n- id: bom-second\n  product: Second\n  field: server\n  contains: [second]\n"
	if err := os.WriteFile(filepath.Join(bomDir, "bom.yaml"), []byte(bomYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	bomEng, err := LoadDir(bomDir)
	if err != nil || bomEng.RuleCount() != 2 {
		t.Fatalf("expected UTF-8 BOM YAML to load 2 rules, got err=%v", err)
	}

	// DS-05 (Review-09): Multi-stage DeduplicateMatches MUST be associative and preserve part ambiguity when hw joins app+generic.
	appFP := schema.FingerprintMatch{RuleID: "app", Product: "widget", Vendor: "fixture", Confidence: 70, CPE: "cpe:2.3:a:fixture:widget:*:*:*:*:*:*:*:*"}
	hwFP := schema.FingerprintMatch{RuleID: "hw", Product: "widget", Vendor: "fixture", Confidence: 70, CPE: "cpe:2.3:h:fixture:widget:*:*:*:*:*:*:*:*"}
	genFP := schema.FingerprintMatch{RuleID: "ver", Product: "widget", Vendor: "fixture", Confidence: 70, Version: "9.0"}
	allStages := DeduplicateMatches([]schema.FingerprintMatch{genFP, appFP, hwFP})
	twoStages := DeduplicateMatches(append(DeduplicateMatches([]schema.FingerprintMatch{genFP, appFP}), hwFP))
	if len(allStages) != 3 || len(twoStages) != 3 {
		t.Fatalf("multi-stage dedup broke part ambiguity associativity: all=%+v staged=%+v", allStages, twoStages)
	}
	for _, m := range twoStages {
		if m.CPE != "" && m.Version != "" {
			t.Fatalf("staged merge leaked generic version %q onto typed CPE %q", m.Version, m.CPE)
		}
	}

	// DS-11 (Review-09): Valid YAML sequence with standalone "-" on its own line MUST load all rules.
	ownDashDir := t.TempDir()
	ownDashYAML := "- id: first\n  product: First\n  field: title\n  contains: [FirstTitle]\n-\n  id: second\n  product: Second\n  field: title\n  contains: [SecondTitle]\n"
	if err := os.WriteFile(filepath.Join(ownDashDir, "owndash.yaml"), []byte(ownDashYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	odEng, err := LoadDir(ownDashDir)
	if err != nil || odEng.RuleCount() != 2 {
		t.Fatalf("expected standalone '-' YAML sequence to load 2 rules, got err=%v", err)
	}
	if len(odEng.Match(&schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: "FirstTitle"}})) != 1 ||
		len(odEng.Match(&schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: "SecondTitle"}})) != 1 {
		t.Fatal("standalone '-' YAML sequence rules failed to match expected assets")
	}

	// DS-01 (Review-09): Exact SAN cert== expression MUST agree across direct, cached, and DSL engine paths.
	certExprStr := `cert=="fixture.example"`
	parsedCert, err := query.Parse(certExprStr)
	if err != nil {
		t.Fatal(err)
	}
	certEng, err := NewEngine([]Rule{{ID: "cert-san", Product: "Example", Expr: certExprStr}})
	if err != nil {
		t.Fatal(err)
	}
	certRec := &schema.AssetRecord{TLS: &schema.TLSInfo{Subject: "Example Inc", Issuer: "Offline CA", SANs: []string{"fixture.example"}}}
	if !parsedCert.Eval(certRec) || !parsedCert.EvalWithContext(&query.EvalContext{Asset: certRec}) || len(certEng.Match(certRec)) != 1 {
		t.Fatal("exact certificate SAN match disagreed between query and DSL engine")
	}

	// DS-05 (Review-10): Multi-stage DeduplicateMatches MUST preserve part ambiguity even across JSON round-trip.
	stagedBase := DeduplicateMatches([]schema.FingerprintMatch{appFP, genFP})
	wireBytes, err := json.Marshal(stagedBase)
	if err != nil {
		t.Fatal(err)
	}
	var wireDecoded []schema.FingerprintMatch
	if err := json.Unmarshal(wireBytes, &wireDecoded); err != nil {
		t.Fatal(err)
	}
	wireMerged := DeduplicateMatches(append(wireDecoded, hwFP))
	if len(wireMerged) != 3 {
		t.Fatalf("JSON round-trip broke staged part ambiguity: %+v", wireMerged)
	}
	for _, m := range wireMerged {
		if m.CPE != "" && m.Version != "" {
			t.Fatalf("JSON round-trip leaked untyped version %q onto typed CPE %q", m.Version, m.CPE)
		}
	}

	// DS-11 (Review-10): YAML block-sequence not_contains MUST exclude documentation pages identically to inline lists.
	blockDir := t.TempDir()
	blockYAML := "- id: block-neg\n  product: FixtureProduct\n  field: title\n  contains: [FixtureProduct]\n  not_contains:\n    - Manual\n"
	if err := os.WriteFile(filepath.Join(blockDir, "block.yaml"), []byte(blockYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	bEng, err := LoadDir(blockDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(bEng.Match(&schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: "FixtureProduct"}})) != 1 ||
		len(bEng.Match(&schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: "FixtureProduct Manual"}})) != 0 {
		t.Fatal("YAML block-sequence not_contains failed to exclude documentation page")
	}

	// DS-01 (Review-10): Header predicate with trailing newline MUST NOT falsely match via cached/DSL entry points.
	nlEng, err := NewEngine([]Rule{{ID: "hdr-nl", Product: "Example", Expr: `headers="fixture\n"`}})
	if err != nil {
		t.Fatal(err)
	}
	nlRec := &schema.AssetRecord{HTTP: &schema.HTTPInfo{Headers: map[string]string{"X-Trace": "fixture"}}}
	if len(nlEng.Match(nlRec)) != 0 {
		t.Fatal("DSL engine falsely matched synthetic newline in HTTP headers")
	}

	// DS-05 (Review-11): Distinct canonical CPE vendors sharing a display Vendor ("Group") MUST NOT merge.
	vAlpha := schema.FingerprintMatch{RuleID: "alpha", Confidence: 80, Vendor: "Group", Product: "suite", Version: "1.0", CPE: "cpe:2.3:a:alpha:suite:1.0:*:*:*:*:*:*:*"}
	vBravo := schema.FingerprintMatch{RuleID: "bravo", Confidence: 80, Vendor: "Group", Product: "suite", Version: "2.0", CPE: "cpe:2.3:a:bravo:suite:2.0:*:*:*:*:*:*:*"}
	vMerged := DeduplicateMatches([]schema.FingerprintMatch{vAlpha, vBravo})
	if len(vMerged) != 2 || vMerged[0].CPE != vAlpha.CPE || vMerged[1].CPE != vBravo.CPE {
		t.Fatalf("distinct canonical CPE vendors merged under shared display vendor: %+v", vMerged)
	}

	// DS-11 (Review-11): Multi-line YAML flow lists ("not_contains: [\n Manual,\n Reference\n]") MUST be enforced.
	mlDir := t.TempDir()
	mlYAML := "- id: ml-flow\n  product: FixtureApp\n  field: title\n  contains: [FixtureApp]\n  not_contains: [\n    Manual,\n    Reference\n  ]\n"
	if err := os.WriteFile(filepath.Join(mlDir, "ml.yaml"), []byte(mlYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	mlEng, err := LoadDir(mlDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(mlEng.Match(&schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: "FixtureApp"}})) != 1 ||
		len(mlEng.Match(&schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: "FixtureApp Manual"}})) != 0 ||
		len(mlEng.Match(&schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: "FixtureApp Reference"}})) != 0 {
		t.Fatal("multi-line YAML flow not_contains list failed to enforce exclusions")
	}

	// DS-11 (Review-12 / yaml.v3): Multi-line double-quoted YAML strings containing '#' continuations
	// MUST parse cleanly under standard YAML 1.2 without truncating at '#'.
	qDir := t.TempDir()
	qYAML := "- id: multiline-hash\n  product: \"Fixture\n    #Portal\"\n  field: title\n  contains:\n    - \"Fixture\n      #Portal\"\n"
	if err := os.WriteFile(filepath.Join(qDir, "quoted.yaml"), []byte(qYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	qEng, err := LoadDir(qDir)
	if err != nil || qEng.RuleCount() != 1 {
		t.Fatalf("yaml.v3 failed to parse multiline quoted YAML with '#': err=%v", err)
	}
	if hits := qEng.Match(&schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: "Welcome to Fixture #Portal"}}); len(hits) != 1 || hits[0].Product != "Fixture #Portal" {
		t.Fatalf("unexpected match for multiline quoted YAML rule: %+v", hits)
	}

	// DS-01 (Anchor Shredding Regression): Case-insensitive Contains rules with 'i'/'s'/'k'
	// MUST retain intact ASCII-folded Aho-Corasick anchors instead of shredding into tiny fragments.
	anchorEng, err := NewEngine([]Rule{
		{ID: "ac-nginx", Product: "nginx", Matchers: []Matcher{{Field: "server", Contains: []string{"nginx/"}}}},
		{ID: "ac-ssh", Product: "OpenSSH", Matchers: []Matcher{{Field: "banner", Contains: []string{"OpenSSH_"}}}},
		{ID: "ac-minio", Product: "MinIO", Matchers: []Matcher{{Field: "server", Contains: []string{"MinIO"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(anchorEng.unanchored) != 0 {
		t.Fatalf("expected all 3 ASCII Contains rules to be AC-indexed (0 unanchored), got unanchored=%d", len(anchorEng.unanchored))
	}
	scanCount := func(ac *AhoCorasick, s string) int {
		vis := make([]uint32, len(anchorEng.rules))
		hits := 0
		ac.ScanString(s, vis, 1, func(int) { hits++ })
		return hits
	}
	if scanCount(anchorEng.serverAC, "ng") != 0 || scanCount(anchorEng.serverAC, "nginx/") != 1 {
		t.Fatal("expected intact AC anchor 'nginx/' (not shredded around 'i')")
	}
	if scanCount(anchorEng.bannerAC, "open") != 0 || scanCount(anchorEng.bannerAC, "OpenSSH_") != 1 {
		t.Fatal("expected intact AC anchor 'openssh_' (not shredded around 's')")
	}
	if scanCount(anchorEng.serverAC, "mi") != 0 || scanCount(anchorEng.serverAC, "MinIO") != 1 {
		t.Fatal("expected intact AC anchor 'minio' (not shredded around 'i')")
	}

	// DS-05 (Order-Independence): DeduplicateMatches MUST produce identical Vendor/Product/Category
	// regardless of input order when two rules share the same canonical CPE & confidence.
	mA := schema.FingerprintMatch{RuleID: "r-a", Confidence: 90, Vendor: "Zeta", Product: "Widget", Category: "web", CPE: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"}
	mB := schema.FingerprintMatch{RuleID: "r-b", Confidence: 90, Vendor: "Acme", Product: "Widget Pro", Category: "app", CPE: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"}
	ab := DeduplicateMatches([]schema.FingerprintMatch{mA, mB})
	ba := DeduplicateMatches([]schema.FingerprintMatch{mB, mA})
	if len(ab) != 1 || len(ba) != 1 || ab[0].Vendor != ba[0].Vendor || ab[0].Product != ba[0].Product || ab[0].Category != ba[0].Category {
		t.Fatalf("DeduplicateMatches was order-dependent: ab=%+v ba=%+v", ab, ba)
	}

	// DS-05 (Review-13): Display field (Vendor/Category) provenance confidence MUST survive JSON handoff.
	lowDisp := schema.FingerprintMatch{RuleID: "low", Confidence: 30, Vendor: "Preliminary", Product: "app", Category: "Draft", CPE: "cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*"}
	highBlank := schema.FingerprintMatch{RuleID: "high", Confidence: 95, Product: "app", CPE: "cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*"}
	midCurated := schema.FingerprintMatch{RuleID: "mid", Confidence: 70, Vendor: "Curated", Product: "app", Category: "Verified", CPE: "cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*"}
	onePass := DeduplicateMatches([]schema.FingerprintMatch{lowDisp, highBlank, midCurated})
	stage1 := DeduplicateMatches([]schema.FingerprintMatch{lowDisp, highBlank})
	wire, err := json.Marshal(stage1)
	if err != nil {
		t.Fatal(err)
	}
	var stage1RT []schema.FingerprintMatch
	if err := json.Unmarshal(wire, &stage1RT); err != nil {
		t.Fatal(err)
	}
	twoPass := DeduplicateMatches(append(stage1RT, midCurated))
	if len(onePass) != 1 || len(twoPass) != 1 ||
		onePass[0].Vendor != "Curated" || twoPass[0].Vendor != "Curated" ||
		onePass[0].Category != "Verified" || twoPass[0].Category != "Verified" ||
		twoPass[0].RuleID != "high" || twoPass[0].Confidence != 95 {
		t.Fatalf("JSON handoff display confidence mismatch: onePass=%+v twoPass=%+v", onePass, twoPass)
	}

	// DS-11 (Review-13): YAML scalar contains/not_contains MUST load and match cleanly alongside sequences.
	scDir := t.TempDir()
	scYAML := "- id: scalar-contains\n  product: OrchidFixture\n  field: title\n  contains: OrchidFixture\n"
	if err := os.WriteFile(filepath.Join(scDir, "scalar.yaml"), []byte(scYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	scEng, err := LoadDir(scDir)
	if err != nil || scEng.RuleCount() != 1 {
		t.Fatalf("expected scalar YAML contains to load 1 rule, got err=%v", err)
	}
	if hits := scEng.Match(&schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: "OrchidFixture"}}); len(hits) != 1 {
		t.Fatalf("expected scalar YAML rule to match, got %+v", hits)
	}

	// DS-05 (Review-14): CPE tie-breaking across same-confidence candidates MUST remain associative
	// after version replacement and JSON handoff (version-neutral tie-breaker).
	p1 := schema.FingerprintMatch{Product: "Fixture", Vendor: "Fixture", RuleID: "one", Confidence: 90, CPE: "cpe:2.3:a:fixture:fixture:1.0:blue:*:*:*:*:*:*"}
	pVer := schema.FingerprintMatch{Product: "Fixture", Vendor: "Fixture", RuleID: "ver", Confidence: 30, CPE: "cpe:2.3:a:fixture:fixture:9.0:*:*:*:*:*:*:*", Version: "9.0"}
	p2 := schema.FingerprintMatch{Product: "Fixture", Vendor: "Fixture", RuleID: "two", Confidence: 90, CPE: "cpe:2.3:a:fixture:fixture:2.0:green:*:*:*:*:*:*"}
	directCPE := DeduplicateMatches([]schema.FingerprintMatch{p1, pVer, p2})
	s1Bytes, err := json.Marshal(DeduplicateMatches([]schema.FingerprintMatch{p1, pVer}))
	if err != nil {
		t.Fatal(err)
	}
	var s1Decoded []schema.FingerprintMatch
	if err := json.Unmarshal(s1Bytes, &s1Decoded); err != nil {
		t.Fatal(err)
	}
	stagedCPE := DeduplicateMatches(append(s1Decoded, p2))
	if len(directCPE) != 1 || len(stagedCPE) != 1 || directCPE[0].CPE != stagedCPE[0].CPE ||
		directCPE[0].CPE != "cpe:2.3:a:fixture:fixture:9.0:blue:*:*:*:*:*:*" {
		t.Fatalf("CPE tie-breaker diverged across JSON handoff: direct=%+v staged=%+v", directCPE, stagedCPE)
	}
}
