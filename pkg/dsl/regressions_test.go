package dsl

import (
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestP0RegressionsHexHighBytesMultiEqualsORAndYAMLIndent(t *testing.T) {
	// 1. Binary Hex with bytes >= 0x80 (PE header 0x90, SMB 0xfe, Telnet 0xff 0xfd) must match via Flat-DFA
	rules := []Rule{
		{
			ID:       "hex-high-byte-smb",
			Product:  "SMB2-HighByte",
			Protocol: "smb",
			Matchers: []Matcher{{Field: "banner", Hex: []string{"fe 53 4d 42 40 00"}}},
		},
		{
			ID:       "hex-high-byte-pe",
			Product:  "PE-Binary",
			Protocol: "http",
			Matchers: []Matcher{{Field: "body", Hex: []string{"4d 5a 90 00"}}},
		},
		{
			ID:       "multi-equals-or",
			Product:  "MultiTitleApp",
			Protocol: "http",
			Matchers: []Matcher{{Field: "title", Equals: []string{"RouterOS", "MikroTik WebFig"}}},
		},
		{
			ID:        "or-with-regex-and-literal",
			Product:   "OrNoDropApp",
			Protocol:  "http",
			Condition: "or",
			Matchers: []Matcher{
				{Field: "title", Regex: `^ImpossibleRegex123$`},
				{Field: "body", Contains: []string{"second_or_branch_token"}},
			},
		},
		{
			ID:       "case-sensitive-with-empty",
			Product:  "CaseAlignedApp",
			Protocol: "http",
			Matchers: []Matcher{{Field: "server", Contains: []string{"", "ExactCaseSrv"}, CaseSensitive: true}},
		},
	}

	eng, err := NewEngine(rules)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Verify SMB \xfeSMB high-byte hex match
	if m := eng.Match(&schema.AssetRecord{Protocol: "smb", Banner: "\x00\x00\x00\x40\xfeSMB\x40\x00"}); len(m) != 1 || m[0].Product != "SMB2-HighByte" {
		t.Fatalf("expected SMB2-HighByte match for >=0x80 hex, got %+v", m)
	}
	// Verify PE 4d 5a 90 00 match
	if m := eng.Match(&schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{BodyPreview: "MZ\x90\x00payload"}}); len(m) != 1 || m[0].Product != "PE-Binary" {
		t.Fatalf("expected PE-Binary match for 0x90 hex, got %+v", m)
	}
	// Verify BOTH alternatives in Equals slice trigger DFA
	if m := eng.Match(&schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{Title: "RouterOS"}}); len(m) != 1 || m[0].Product != "MultiTitleApp" {
		t.Fatalf("expected MultiTitleApp on 1st equals alt, got %+v", m)
	}
	if m := eng.Match(&schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{Title: "MikroTik WebFig"}}); len(m) != 1 || m[0].Product != "MultiTitleApp" {
		t.Fatalf("expected MultiTitleApp on 2nd equals alt, got %+v", m)
	}
	// Verify condition: or did NOT drop 2nd matcher after regex-only 1st matcher
	if m := eng.Match(&schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{BodyPreview: "hello second_or_branch_token world"}}); len(m) != 1 || m[0].Product != "OrNoDropApp" {
		t.Fatalf("expected OrNoDropApp on 2nd OR branch, got %+v", m)
	}
	// Verify CaseSensitive slice alignment with empty string
	if m := eng.Match(&schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{Server: "ExactCaseSrv/2.0"}}); len(m) != 1 || m[0].Product != "CaseAlignedApp" {
		t.Fatalf("expected CaseAlignedApp, got %+v", m)
	}

	// 2. Verify shipped cfs_v2_samples.yaml preserves version_regex & tags at indent==2 after matchers:
	v2Rules, err := parseSimpleYAMLFile("../../templates/fingerprints/cfs_v2_samples.yaml")
	if err != nil {
		t.Fatalf("parseSimpleYAMLFile cfs_v2_samples.yaml: %v", err)
	}
	if len(v2Rules) == 0 {
		t.Fatalf("expected rules in cfs_v2_samples.yaml")
	}
	for _, r := range v2Rules {
		if len(r.Tags) == 0 {
			t.Errorf("rule %q lost tags after matchers: block (indent==2 YAML parser regression)", r.ID)
		}
		if r.ID == "fp-v2-jenkins-crossfield" && r.VersionRegex == "" {
			t.Errorf("rule %q lost version_regex after matchers: block", r.ID)
		}
	}

	// 3. Verify YAML 1.2 binary escapes in bundled probes decode to exact raw wire bytes
	pe, err := LoadProbesDir("../../templates/probes")
	if err != nil {
		t.Fatalf("LoadProbesDir templates/probes: %v", err)
	}
	if pe.Count() < 60 {
		t.Fatalf("expected >= 60 bundled probes, got %d", pe.Count())
	}
	var ipfsPayload []byte
	for _, cp := range pe.probes {
		if cp.tpl.ID == "probe-ipfs" {
			ipfsPayload = cp.payload
			break
		}
	}
	if string(ipfsPayload) != "\x13/multistream/1.0.0\n" {
		t.Fatalf("probe-ipfs payload mismatch: got %x", ipfsPayload)
	}
}
