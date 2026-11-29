package vuln

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestAllThreeCPEPartsNVD20AndBackfill(t *testing.T) {
	// 1. Auto-derive part "a", "o", and "h" CPE 2.3 on a single AssetRecord
	rec := &schema.AssetRecord{
		TCP: &schema.TCPInfo{OSGuess: "Linux"},
		SMB: &schema.SMBInfo{OSVersion: "10.0.17763"},
		ICS: &schema.ICSInfo{Vendor: "Siemens", Model: "S7-1200", FirmwareVersion: "4.5.1"},
		Fingerprints: []schema.FingerprintMatch{
			{Product: "Caddy", Version: "2.8.4", CPE: "cpe:2.3:a:caddyserver:caddy:*:*:*:*:*:*:*:*"},
		},
	}
	cpes, _ := Enrich(rec)
	joined := strings.Join(cpes, " | ")
	for _, want := range []string{
		"cpe:2.3:a:caddyserver:caddy:2.8.4:",
		"cpe:2.3:o:linux:linux_kernel:*:",
		"cpe:2.3:o:microsoft:windows:10.0.17763:",
		"cpe:2.3:h:siemens:s7-1200:4.5.1:",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected CPE containing %q, got: %s", want, joined)
		}
	}

	// 2. Parse NVD API 2.0 JSON with versionStartIncluding / versionEndExcluding
	nvdJSON := `{
		"totalResults": 1,
		"vulnerabilities": [{
			"cve": {
				"id": "CVE-2025-88888",
				"descriptions": [{"lang": "en", "value": "Example NVD 2.0 vulnerability in FooServer"}],
				"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.1, "baseSeverity": "CRITICAL"}}]},
				"weaknesses": [{"description": [{"lang": "en", "value": "CWE-78"}]}],
				"configurations": [{
					"nodes": [{
						"cpeMatch": [{
							"vulnerable": true,
							"criteria": "cpe:2.3:a:foocorp:fooserver:*:*:*:*:*:*:*:*",
							"versionStartIncluding": "2.0.0",
							"versionEndExcluding": "2.4.5"
						}]
					}]
				}]
			}
		}]
	}`
	rules, err := ParseNVDCVE20([]byte(nvdJSON))
	if err != nil || len(rules) != 1 {
		t.Fatalf("ParseNVDCVE20 failed: rules=%+v err=%v", rules, err)
	}
	if rules[0].CVE != "CVE-2025-88888" || rules[0].MinVersion != "2.0.0" || rules[0].MaxVersion != "2.4.5" || rules[0].CWE != "CWE-78" {
		t.Fatalf("unexpected NVD rule: %+v", rules[0])
	}
	RegisterRules(rules)
	_, hits := Enrich(&schema.AssetRecord{
		Fingerprints: []schema.FingerprintMatch{{Product: "FooServer", Version: "2.3.1", CPE: "cpe:2.3:a:foocorp:fooserver:2.3.1:*:*:*:*:*:*:*"}},
	})
	if len(hits) != 1 || hits[0].CVE != "CVE-2025-88888" {
		t.Fatalf("expected NVD 2.0 rule to match FooServer 2.3.1, got %+v", hits)
	}

	// 3. Parse NIST CPE 2.0 dict + Backfill JSONL fingerprint file
	dictJSON := `{
		"products": [{
			"cpe": {
				"deprecated": false,
				"cpeName": "cpe:2.3:a:foocorp:fooserver:2.0.0:*:*:*:*:*:*:*",
				"titles": [{"title": "FooServer", "lang": "en"}]
			}
		}]
	}`
	dict, err := ParseNISTCPEDict([]byte(dictJSON))
	if err != nil || dict["fooserver"] != "cpe:2.3:a:foocorp:fooserver:*:*:*:*:*:*:*:*" {
		t.Fatalf("ParseNISTCPEDict failed: %+v err=%v", dict, err)
	}
	fpPath := filepath.Join(t.TempDir(), "fp.jsonl")
	_ = os.WriteFile(fpPath, []byte(`{"id":"r1","product":"FooServer","protocol":"http"}`+"\n"), 0o644)
	tot, enr, err := BackfillFingerprintsWithCPE(fpPath, fpPath, dict)
	if err != nil || tot != 1 || enr != 1 {
		t.Fatalf("BackfillFingerprintsWithCPE failed: tot=%d enr=%d err=%v", tot, enr, err)
	}
	rawOut, _ := os.ReadFile(fpPath)
	if !strings.Contains(string(rawOut), "cpe:2.3:a:foocorp:fooserver") {
		t.Fatalf("backfilled file missing CPE: %s", string(rawOut))
	}
}
