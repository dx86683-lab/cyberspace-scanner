package vuln

import (
	"testing"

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
