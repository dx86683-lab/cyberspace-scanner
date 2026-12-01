package risk

import (
	"slices"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestRiskScoring(t *testing.T) {
	redis := &schema.AssetRecord{
		Protocol: "redis",
		Banner:   "# Server\nredis_version:7.2.4",
	}
	r := Evaluate(redis)
	if r.Level != "critical" || r.Score < 80 {
		t.Fatalf("expected critical risk for unauth redis, got %+v", r)
	}

	modbus := &schema.AssetRecord{Protocol: "modbus"}
	m := Evaluate(modbus)
	if m.Level != "critical" || m.Score < 80 {
		t.Fatalf("expected critical risk for exposed modbus, got %+v", m)
	}

	ssh := &schema.AssetRecord{Protocol: "ssh", Banner: "SSH-2.0-OpenSSH_9.6p1"}
	s := Evaluate(ssh)
	if s.Level != "info" || s.Score != 0 {
		t.Fatalf("expected info risk for standard ssh, got %+v", s)
	}
}

func TestRiskScoringAttenuationAndNilSafety(t *testing.T) {
	for _, rec := range []*schema.AssetRecord{
		nil,
		{Protocol: "jdwp", SuspectFake: true},
		{Protocol: "redis", Banner: "redis_version:7.0", IsHoneypot: true},
	} {
		got := Evaluate(rec)
		if got.Score != 0 || got.Level != "info" {
			t.Fatalf("expected score=0/info for nil/fake/honeypot, got %+v", got)
		}
	}
}

func TestRiskScoringProtocolsCloudCVEsAndVerifiedChecks(t *testing.T) {
	cases := []struct {
		name        string
		rec         *schema.AssetRecord
		wantMin     int
		wantLevel   string
		wantFinding string
	}{
		{"jdwp", &schema.AssetRecord{Protocol: "jdwp"}, 85, "critical", "rce_surface_jdwp_exposed"},
		{"fastcgi", &schema.AssetRecord{Protocol: "fastcgi"}, 75, "high", "rce_surface_fastcgi_exposed"},
		{"distcc", &schema.AssetRecord{Protocol: "distcc"}, 85, "critical", "rce_surface_distcc_exposed"},
		{"auth_redis", &schema.AssetRecord{Protocol: "redis", Banner: "-NOAUTH"}, 45, "medium", "database_exposed_redis"},
		{"memcached", &schema.AssetRecord{Protocol: "memcached", Banner: "VERSION 1.6.22"}, 70, "high", "unauth_memcached_exposed"},
		{"zookeeper", &schema.AssetRecord{Protocol: "zookeeper", Banner: "imok"}, 70, "high", "unauth_zookeeper_exposed"},
		{"telnet", &schema.AssetRecord{Protocol: "telnet"}, 75, "high", "plaintext_remote_access:telnet"},
		{"vnc", &schema.AssetRecord{Protocol: "vnc"}, 65, "high", "remote_desktop_vnc_exposed"},
		{"rdp", &schema.AssetRecord{Protocol: "rdp"}, 55, "medium", "windows_attack_surface:rdp"},
		{"snmp_public", &schema.AssetRecord{Protocol: "snmp", Banner: "sysDescr public"}, 60, "high", "snmp_default_public_community"},
		{"socks5", &schema.AssetRecord{Protocol: "socks5"}, 65, "high", "open_proxy_surface:socks5"},
		{"ftp", &schema.AssetRecord{Protocol: "ftp"}, 40, "medium", "plaintext_file_transfer:ftp"},
		{"postgres", &schema.AssetRecord{Protocol: "postgres"}, 50, "medium", "database_port_exposed:postgres"},
		{
			"unauth_docker_api",
			&schema.AssetRecord{
				Protocol: "http", Port: 2375,
				HTTP:         &schema.HTTPInfo{StatusCode: 200},
				Fingerprints: []schema.FingerprintMatch{{Product: "Docker Engine"}},
			},
			85, "critical", "unauth_docker_api_exposed",
		},
		{
			"unauth_es_k8s_etcd_couch_weblogic",
			&schema.AssetRecord{
				Protocol: "http", Port: 7001,
				HTTP: &schema.HTTPInfo{StatusCode: 200},
				Fingerprints: []schema.FingerprintMatch{
					{Product: "Elasticsearch"},
					{Product: "CouchDB"},
					{Product: "etcd"},
					{Product: "Kubernetes"},
					{Product: "Oracle WebLogic"},
				},
			},
			100, "critical", "weblogic_t3_exposed",
		},
		{
			"cve_kev_ransomware_and_tls_errors",
			&schema.AssetRecord{
				Protocol: "https",
				Vulns: []schema.VulnMatch{
					{CVE: "CVE-2024-1111", Severity: "critical", KEV: true, RansomwareUse: true},
					{CVE: "CVE-2024-2222", Severity: "high"},
					{CVE: "CVE-2024-3333", Severity: "medium"},
				},
				TLS: &schema.TLSInfo{LintErrors: []string{"e_cert_expired"}},
			},
			100, "critical", "ransomware_campaign_cve:CVE-2024-1111",
		},
		{
			"verified_readonly_checks_and_tls_warning",
			&schema.AssetRecord{
				Protocol: "https",
				Metadata: map[string]string{"verified_checks": "git_head_exposed, prometheus_metrics_open, missing_hsts"},
				TLS:      &schema.TLSInfo{LintWarnings: []string{"w_validity_gt_398d"}},
			},
			100, "critical", "verified_exposure:git_head_exposed",
		},
		{
			"low_only_tls_warning",
			&schema.AssetRecord{
				Protocol: "https",
				TLS:      &schema.TLSInfo{LintWarnings: []string{"w_weak_sig"}},
			},
			15, "low", "tls_compliance_warnings",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Evaluate(tc.rec)
			if got.Score < tc.wantMin || got.Score > 100 {
				t.Errorf("score = %d, want >= %d and <= 100 (findings=%v)", got.Score, tc.wantMin, got.Findings)
			}
			if got.Level != tc.wantLevel {
				t.Errorf("level = %q, want %q (score=%d)", got.Level, tc.wantLevel, got.Score)
			}
			if !slices.Contains(got.Findings, tc.wantFinding) {
				t.Errorf("expected finding %q in %v", tc.wantFinding, got.Findings)
			}
		})
	}
}
