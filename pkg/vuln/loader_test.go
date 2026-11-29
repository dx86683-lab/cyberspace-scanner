package vuln

import (
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestExternalCVEFeedLoader(t *testing.T) {
	added, err := LoadDir("../../templates/vulns")
	if err != nil {
		t.Fatalf("LoadDir templates/vulns: %v", err)
	}
	if added < 15 {
		t.Fatalf("expected >= 15 external CVE rules loaded from templates/vulns/core_cves.yaml, got %d", added)
	}
	rec := &schema.AssetRecord{
		Fingerprints: []schema.FingerprintMatch{
			{Product: "Apache ActiveMQ", Version: "5.18.2"},
			{Product: "GeoServer", Version: "2.25.1"},
		},
	}
	_, vulns := Enrich(rec)
	foundAMQ, foundGeo := false, false
	for _, v := range vulns {
		if v.CVE == "CVE-2023-46604" {
			foundAMQ = true
		}
		if v.CVE == "CVE-2024-36401" {
			foundGeo = true
		}
	}
	if !foundAMQ || !foundGeo {
		t.Fatalf("expected external feed CVEs (CVE-2023-46604 & CVE-2024-36401), got %+v", vulns)
	}
}
