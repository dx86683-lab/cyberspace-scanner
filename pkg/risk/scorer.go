// Package risk evaluates security exposure scores (0-100) and machine-readable finding codes
// for enriched AssetRecords across unauthenticated services, ICS/OT exposure, cloud-native APIs,
// CPE/SemVer CVEs with CISA KEV / ransomware boosts, verified posture checks, and TLS compliance.
//
// Score thresholds map deterministically to severity levels:
//   - >= 80: critical
//   - >= 60: high
//   - >= 35: medium
//   - >  0:  low
//   - == 0:  info (including nil, suspect_fake, or honeypot-flagged assets)
package risk

import (
	"strings"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

var icsProtocols = map[string]bool{
	"modbus": true, "s7": true, "iec104": true, "dnp3": true, "opcua": true,
	"bacnet": true, "codesys": true, "eip": true, "fox": true, "omron": true,
	"ge-srtp": true, "pcworx": true, "redlion-crimson3": true, "proconos": true,
	"hart-ip": true, "knx": true, "melsecq-discover": true,
}

var exposedDBProtocols = map[string]bool{
	"mysql": true, "postgres": true, "mssql": true, "mongodb": true,
	"oracle": true, "cassandra": true, "db2": true, "firebird": true,
	"informix": true, "sybase": true, "neo4j-bolt": true,
}

// Evaluate computes an automated security exposure score (0-100) and deduplicated machine-readable findings.
func Evaluate(rec *schema.AssetRecord) *schema.RiskInfo {
	if rec == nil || rec.SuspectFake || rec.IsHoneypot {
		return &schema.RiskInfo{Score: 0, Level: "info"}
	}
	score := 0
	seen := make(map[string]bool)
	var findings []string
	add := func(pts int, code string) {
		if seen[code] {
			return
		}
		seen[code] = true
		score += pts
		findings = append(findings, code)
	}

	proto := strings.ToLower(rec.Protocol)
	bannerLower := strings.ToLower(rec.Banner)

	// 1. Critical/High: Unauthenticated high-impact services & remote code execution vectors
	switch proto {
	case "jdwp":
		add(85, "rce_surface_jdwp_exposed")
	case "fastcgi":
		add(75, "rce_surface_fastcgi_exposed")
	case "distcc":
		add(85, "rce_surface_distcc_exposed")
	case "redis":
		if strings.Contains(bannerLower, "redis_version") {
			add(80, "unauth_redis_exposed")
		} else {
			add(45, "database_exposed_redis")
		}
	case "memcached":
		if strings.Contains(bannerLower, "version ") {
			add(70, "unauth_memcached_exposed")
		}
	case "zookeeper":
		if strings.Contains(bannerLower, "imok") {
			add(70, "unauth_zookeeper_exposed")
		}
	case "telnet", "rsh", "rlogin", "rexec":
		add(75, "plaintext_remote_access:"+proto)
	case "vnc":
		add(65, "remote_desktop_vnc_exposed")
	case "rdp", "smb":
		add(55, "windows_attack_surface:"+proto)
	case "snmp":
		if strings.Contains(bannerLower, "public") || strings.Contains(bannerLower, "sysdescr") || strings.Contains(bannerLower, "snmp") {
			add(60, "snmp_default_public_community")
		}
	case "socks4", "socks5":
		add(65, "open_proxy_surface:"+proto)
	case "ftp", "tftp":
		add(40, "plaintext_file_transfer:"+proto)
	}

	// 2. ICS / OT exposure
	if icsProtocols[proto] {
		add(80, "ics_ot_protocol_exposed:"+proto)
	}

	// 3. Exposed database protocols
	if exposedDBProtocols[proto] {
		add(50, "database_port_exposed:"+proto)
	}

	// 4. Unauthenticated cloud-native / HTTP APIs
	isHTTP200 := rec.HTTP != nil && rec.HTTP.StatusCode == 200
	for _, fp := range rec.Fingerprints {
		lp := strings.ToLower(fp.Product)
		switch {
		case strings.Contains(lp, "docker engine") && (isHTTP200 || rec.Port == 2375):
			add(85, "unauth_docker_api_exposed")
		case strings.Contains(lp, "elasticsearch") && isHTTP200:
			add(75, "unauth_elasticsearch_exposed")
		case strings.Contains(lp, "couchdb") && isHTTP200:
			add(65, "unauth_couchdb_exposed")
		case strings.Contains(lp, "etcd") && isHTTP200:
			add(75, "unauth_etcd_exposed")
		case strings.Contains(lp, "kubernetes") && isHTTP200:
			add(75, "k8s_api_exposed")
		case strings.Contains(lp, "weblogic") && (rec.Port == 7001 || strings.Contains(bannerLower, "weblogic")):
			add(55, "weblogic_t3_exposed")
		}
	}

	// 5. Known CVE exposure from CPE/SemVer matching + CISA KEV prioritization boost
	for _, v := range rec.Vulns {
		switch v.Severity {
		case "critical":
			add(45, "known_cve:"+v.CVE)
		case "high":
			add(30, "known_cve:"+v.CVE)
		case "medium":
			add(15, "known_cve:"+v.CVE)
		}
		if v.KEV {
			add(20, "cisa_kev_confirmed:"+v.CVE)
		}
		if v.RansomwareUse {
			add(10, "ransomware_campaign_cve:"+v.CVE)
		}
	}

	// 5.5 Read-only verified exposure checks (opt-in --safe-verify posture checks)
	if rec.Metadata != nil && rec.Metadata["verified_checks"] != "" {
		for _, chk := range strings.Split(rec.Metadata["verified_checks"], ",") {
			chk = strings.TrimSpace(chk)
			if chk == "" {
				continue
			}
			switch {
			case strings.Contains(chk, "git_head"), strings.Contains(chk, "actuator_env"):
				add(45, "verified_exposure:"+chk)
			case strings.Contains(chk, "prometheus_metrics"), strings.Contains(chk, "apache_server_status"):
				add(30, "verified_exposure:"+chk)
			default:
				add(15, "verified_exposure:"+chk)
			}
		}
	}

	// 6. TLS / Certificate compliance errors
	if rec.TLS != nil {
		if len(rec.TLS.LintErrors) > 0 {
			add(35, "tls_compliance_errors")
		} else if len(rec.TLS.LintWarnings) > 0 {
			add(15, "tls_compliance_warnings")
		}
	}

	if score > 100 {
		score = 100
	}
	level := "info"
	switch {
	case score >= 80:
		level = "critical"
	case score >= 60:
		level = "high"
	case score >= 35:
		level = "medium"
	case score > 0:
		level = "low"
	}
	return &schema.RiskInfo{
		Score:    score,
		Level:    level,
		Findings: findings,
	}
}
