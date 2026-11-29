package query

import (
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestM3ExtendedOperatorsAndM2Fields(t *testing.T) {
	rec := &schema.AssetRecord{
		IP:       "203.0.113.57",
		Port:     8443,
		Protocol: "https",
		Banner:   "OpenSSH_9.6p1 Ubuntu",
		HTTP: &schema.HTTPInfo{
			StatusCode:   200,
			Title:        "政务安全运维管理平台",
			Server:       "nginx/1.26.2",
			ICP:          "京ICP备2024012345号-1",
			DOMSimHash:   "a1b2c3d4e5f60708",
			FaviconPHash: "0102030405060708",
		},
		SSH: &schema.SSHInfo{HASSH: "e42184b06d45385a906f0803d04c83da"},
		SMB: &schema.SMBInfo{DNSDomain: "corp.local", OSVersion: "10.0.20348"},
		ICS: &schema.ICSInfo{Vendor: "Schneider Electric", Model: "ATV630D22N4"},
		Risk: &schema.RiskInfo{
			Score: 85,
			Level: "critical",
		},
		Vulns: []schema.VulnMatch{{CVE: "CVE-2024-6387", CVSS: 8.1}},
	}

	mustMatch := []string{
		`port>8000 && port<=9000`,
		`risk_score>=80 && cvss>=8.0`,
		`status_code=200 && NOT (port=80 || port=22)`,
		`!(protocol="http") && title*="政务*平台"`,
		`banner~="OpenSSH_[89]\\.[0-9]"`,
		`icp="京ICP备2024012345号-1" && dom_simhash="a1b2c3d4e5f60708" && icon_phash="0102030405060708"`,
		`hassh="e42184b06d45385a906f0803d04c83da" && smb_domain="corp.local" && smb_os="10.0.20348"`,
		`ics_vendor="Schneider" && ics_model*="ATV630*"`,
	}
	for _, q := range mustMatch {
		expr, err := Parse(q)
		if err != nil {
			t.Fatalf("Parse(%q) failed: %v", q, err)
		}
		if !expr.Eval(rec) {
			t.Errorf("expected %q to match rec", q)
		}
		if es := expr.ToESQuery(); len(es) == 0 {
			t.Errorf("empty ToESQuery for %q", q)
		}
	}

	mustNotMatch := []string{
		`NOT port=8443`,
		`risk_score<50`,
		`cvss>9.5`,
		`title*="unrelated*portal"`,
		`banner~="^Apache/[0-9]"`,
	}
	for _, q := range mustNotMatch {
		expr, err := Parse(q)
		if err != nil {
			t.Fatalf("Parse(%q) failed: %v", q, err)
		}
		if expr.Eval(rec) {
			t.Errorf("expected %q NOT to match rec", q)
		}
	}
}
