package vuln

import (
	"strings"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/cpe"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

type cveRule struct {
	productKey    string // lowercase substring of Product
	cpePart       string // "a" | "o" | "h" (default "a")
	cpeVendor     string
	cpeProduct    string
	cve           string
	cvss          float64
	severity      string
	minVer        string   // inclusive (optional)
	minExcl       bool     // true if minVer is exclusive
	maxVer        string   // exclusive "< maxVer" by default
	maxIncl       bool     // true if maxVer is inclusive
	excludeVers   []string // patched LTS/backport versions excluded from range
	summary       string
	kev           bool
	ransomwareUse bool
	cwe           string
}

type productCPEEntry struct {
	key     string
	vendor  string
	product string
}

// Deterministic ordered slice (longer/more specific keys first) to avoid Go random map iteration.
var productCPEList = []productCPEEntry{
	{"apache http server", "apache", "http_server"},
	{"apache activemq", "apache", "activemq"},
	{"apache couchdb", "apache", "couchdb"},
	{"docker engine api", "docker", "docker"},
	{"oracle weblogic", "oracle", "weblogic_server"},
	{"eclipse jetty", "eclipse", "jetty"},
	{"openssh", "openbsd", "openssh"},
	{"nginx", "f5", "nginx"},
	{"elasticsearch", "elastic", "elasticsearch"},
	{"kibana", "elastic", "kibana"},
	{"redis", "redis", "redis"},
	{"mysql", "oracle", "mysql"},
	{"postgresql", "postgresql", "postgresql"},
	{"postgres", "postgresql", "postgresql"},
	{"mongodb", "mongodb", "mongodb"},
	{"memcached", "memcached", "memcached"},
	{"jenkins", "jenkins", "jenkins"},
	{"weblogic", "oracle", "weblogic_server"},
	{"couchdb", "apache", "couchdb"},
	{"grafana", "grafana", "grafana"},
	{"prometheus", "prometheus", "prometheus"},
	{"influxdb", "influxdata", "influxdb"},
	{"docker", "docker", "docker"},
	{"jetty", "eclipse", "jetty"},
	{"nats", "nats", "nats_server"},
	{"neo4j", "neo4j", "neo4j"},
	{"rsyncd", "samba", "rsync"},
}

var builtInCVERules = []cveRule{
	{"openssh", "a", "openbsd", "openssh", "CVE-2018-15473", 5.3, "medium", "", false, "7.8", false, nil, "OpenSSH username enumeration vulnerability", false, false, "CWE-200"},
	{"openssh", "a", "openbsd", "openssh", "CVE-2023-38408", 9.8, "critical", "", false, "9.3.2", false, nil, "OpenSSH ssh-agent remote code execution via PKCS#11", false, false, "CWE-427"},
	{"openssh", "a", "openbsd", "openssh", "CVE-2024-6387", 8.1, "high", "8.5", false, "9.8", false, nil, "OpenSSH regreSSHion unauthenticated signal handler race RCE", false, false, "CWE-362"},
	{"elasticsearch", "a", "elastic", "elasticsearch", "CVE-2015-1427", 9.8, "critical", "", false, "2.5", false, nil, "Elasticsearch legacy Groovy/script sandbox escape & EOL exposure", true, false, "CWE-94"},
	{"redis", "a", "redis", "redis", "CVE-2022-0543", 10.0, "critical", "", false, "6.2.7", false, nil, "Redis Lua sandbox escape (Debian/Ubuntu builds) / legacy unauthenticated surface", true, true, "CWE-862"},
	{"mysql", "a", "oracle", "mysql", "CVE-2016-6662", 9.8, "critical", "", false, "5.7.15", false, nil, "MySQL remote root code execution / privilege escalation", false, false, "CWE-284"},
	{"memcached", "a", "memcached", "memcached", "CVE-2018-1000115", 7.5, "high", "", false, "1.5.6", false, nil, "Memcached UDP amplification & unauthenticated exposure", false, false, "CWE-400"},
	{"memcached", "a", "memcached", "memcached", "CVE-2023-27478", 7.5, "high", "", false, "1.6.19", false, nil, "Memcached proxy / legacy memory safety exposure", false, false, "CWE-416"},
	{"jenkins", "a", "jenkins", "jenkins", "CVE-2024-23897", 9.8, "critical", "", false, "2.442", false, []string{"2.426.3", "2.440.1", "2.440.2", "2.440.3"}, "Jenkins CLI arbitrary file read leading to RCE", true, true, "CWE-22"},
	{"weblogic", "a", "oracle", "weblogic_server", "CVE-2020-14882", 9.8, "critical", "10.3.6", false, "14.1.2", false, nil, "Oracle WebLogic Server unauthenticated RCE / T3 exposure", true, true, "CWE-287"},
	{"weblogic", "a", "oracle", "weblogic_server", "CVE-2023-21839", 7.5, "high", "12.2.1.3", false, "14.1.2", false, nil, "Oracle WebLogic IIOP/T3 JNDI lookup exposure", true, false, "CWE-502"},
	{"couchdb", "a", "apache", "couchdb", "CVE-2022-24706", 9.8, "critical", "", false, "3.2.2", false, nil, "Apache CouchDB default Erlang cookie RCE", true, false, "CWE-1188"},
	{"grafana", "a", "grafana", "grafana", "CVE-2021-43798", 7.5, "high", "8.0.0", false, "8.3.1", false, nil, "Grafana arbitrary file read via plugin path traversal", true, false, "CWE-22"},
	{"kibana", "a", "elastic", "kibana", "CVE-2019-7609", 9.8, "critical", "", false, "6.6.1", false, nil, "Kibana Timelion prototype pollution RCE", true, false, "CWE-1321"},
	{"jetty", "a", "eclipse", "jetty", "CVE-2023-36478", 7.5, "high", "10.0.0", false, "10.0.16", false, nil, "Eclipse Jetty HTTP/2 HPACK integer overflow DoS", false, false, "CWE-190"},
	{"nginx", "a", "f5", "nginx", "CVE-2021-23017", 7.7, "high", "0.6.18", false, "1.20.1", false, nil, "Nginx DNS resolver off-by-one heap write", false, false, "CWE-193"},
	{"nginx", "a", "f5", "nginx", "CVE-2021-23017", 7.7, "high", "1.21.0", false, "1.21.1", false, nil, "Nginx DNS resolver off-by-one heap write", false, false, "CWE-193"},
	{"apache http server", "a", "apache", "http_server", "CVE-2021-41773", 9.8, "critical", "2.4.49", false, "2.4.50", false, nil, "Apache HTTP Server 2.4.49 path traversal and RCE", true, false, "CWE-22"},
	{"apache http server", "a", "apache", "http_server", "CVE-2021-42013", 9.8, "critical", "2.4.50", false, "2.4.51", false, nil, "Apache HTTP Server 2.4.50 incomplete path traversal fix RCE", true, false, "CWE-22"},
}

func init() {
	for _, r := range builtInCVERules {
		if r.kev {
			RegisterKEV(KEVEntry{
				CVE:           r.cve,
				Vendor:        r.cpeVendor,
				Product:       r.cpeProduct,
				RansomwareUse: r.ransomwareUse,
				CWE:           r.cwe,
			})
		}
	}
}

// normalizeProductIdentity canonicalizes product/vendor identifiers for exact identity matching
// across both CPE-backed and name-only enrichment paths (DS-14), preventing loose substring
// collisions between distinct products (e.g. "fixturewidget" vs "fixturewidget studio").
func normalizeProductIdentity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	var sb strings.Builder
	sb.Grow(len(s))
	prevSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '_' || c == '-' || c == ' ' || c == '\t' {
			if sb.Len() > 0 && !prevSpace {
				sb.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		sb.WriteByte(c)
		prevSpace = false
	}
	return strings.TrimSpace(sb.String())
}

func matchesRuleProductByName(fpProduct, fpVendor string, r cveRule) bool {
	wantProd := normalizeProductIdentity(fpProduct)
	if wantProd == "" {
		return false
	}
	wantVend := normalizeProductIdentity(fpVendor)
	ruleVend := normalizeProductIdentity(r.cpeVendor)
	if wantVend != "" && ruleVend != "" && ruleVend != "*" && wantVend != ruleVend {
		return false
	}
	ruleKey := normalizeProductIdentity(r.productKey)
	ruleCPEProd := normalizeProductIdentity(r.cpeProduct)
	if ruleKey != "" && wantProd == ruleKey {
		return true
	}
	if ruleCPEProd != "" && wantProd == ruleCPEProd {
		return true
	}
	if ruleVend != "" && ruleVend != "*" && ruleCPEProd != "" && wantProd == ruleVend+" "+ruleCPEProd {
		return true
	}
	return false
}

// Enrich generates standard CPE 2.3 identifiers across all 3 parts (a=application, o=OS, h=hardware)
// and matches known CVEs via NISTIR 7696 CPE 2.3 + SemVer range matching.
func Enrich(rec *schema.AssetRecord) ([]string, []schema.VulnMatch) {
	if rec == nil {
		return nil, nil
	}
	cpeSeen := make(map[string]bool)
	cveSeen := make(map[string]bool)
	var cpes []string
	var vulns []schema.VulnMatch
	addCPE := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !cpeSeen[s] {
			cpeSeen[s] = true
			cpes = append(cpes, s)
		}
	}

	// 0. Derive OS (part "o") and Hardware/OT (part "h") CPE 2.3 identifiers from TCP/SMB/ICS telemetry.
	for _, oh := range deriveOSAndHardwareCPEs(rec) {
		addCPE(oh)
	}

	for _, fp := range rec.Fingerprints {
		normProd := normalizeProductIdentity(fp.Product)
		normVend := normalizeProductIdentity(fp.Vendor)
		rawVer := strings.TrimSpace(strings.TrimLeft(fp.Version, "vV"))

		// 1. Prefer CPE already supplied by the CFS fingerprint rule (with version applied), otherwise derive deterministically.
		// When the fingerprint declares an explicit vendor, never override it with a conflicting built-in vendor CPE.
		cpeStr := cpe.SetVersion(fp.CPE, rawVer)
		var targetWFN cpe.WFN
		hasWFN := false
		if cpeStr != "" {
			if parsed, err := cpe.Parse(cpeStr); err == nil {
				targetWFN = parsed
				hasWFN = true
				// Fall back to a concrete version already embedded in the canonical CPE when fp.Version is empty.
				if rawVer == "" && parsed.Version != "" && parsed.Version != "*" && parsed.Version != "-" {
					rawVer = strings.TrimSpace(strings.TrimLeft(parsed.Version, "vV"))
				}
			}
		}
		if cpeStr == "" && normProd != "" {
			for _, ent := range productCPEList {
				if normProd == normalizeProductIdentity(ent.key) &&
					(normVend == "" || normVend == "*" || normVend == normalizeProductIdentity(ent.vendor)) {
					cpeStr = cpe.Build("a", ent.vendor, ent.product, rawVer)
					if parsed, err := cpe.Parse(cpeStr); err == nil {
						targetWFN = parsed
						hasWFN = true
					}
					break
				}
			}
		}
		addCPE(cpeStr)

		// 2. Match CPE 2.3 + SemVer CVE rules when a concrete version was extracted (from fp.Version or fp.CPE).
		cmpVer := cpe.NormalizeVersion(rawVer)
		if cmpVer == "" {
			continue
		}
		for _, r := range activeCVERules() {
			var matchedProduct bool
			if hasWFN && r.cpeVendor != "" && r.cpeProduct != "" {
				// Strict CPE matching when both asset fingerprint and CVE rule have concrete CPEs;
				// prevents cross-product substring FPs (e.g., "Redis Commander" matching Redis Server CVEs).
				part := r.cpePart
				if part == "" {
					part = "a"
				}
				pat := cpe.WFN{Part: part, Vendor: r.cpeVendor, Product: r.cpeProduct, Version: "*"}
				matchedProduct = pat.Match(targetWFN)
			} else {
				matchedProduct = matchesRuleProductByName(fp.Product, fp.Vendor, r)
			}
			if !matchedProduct {
				continue
			}
			rng := cpe.VersionRange{ExcludeVers: r.excludeVers}
			if r.minVer != "" {
				if r.minExcl {
					rng.StartExcluding = r.minVer
				} else {
					rng.StartIncluding = r.minVer
				}
			}
			if r.maxVer != "" {
				if r.maxIncl {
					rng.EndIncluding = r.maxVer
				} else {
					rng.EndExcluding = r.maxVer
				}
			}
			verTarget := cpe.WFN{Part: "*", Vendor: "*", Product: "*", Version: cmpVer}
			verPat := cpe.WFN{Part: "*", Vendor: "*", Product: "*", Version: "*"}
			if !cpe.MatchWithRange(verPat, verTarget, rng) {
				continue
			}
			if cveSeen[r.cve] {
				continue
			}
			cveSeen[r.cve] = true
			matchCPE := cpeStr
			if matchCPE == "" {
				part := r.cpePart
				if part == "" {
					part = "a"
				}
				matchCPE = cpe.Build(part, r.cpeVendor, r.cpeProduct, rawVer)
			}
			isKEV := r.kev
			ransom := r.ransomwareUse
			cwe := r.cwe
			if kEntry, ok := LookupKEV(r.cve); ok {
				isKEV = true
				if kEntry.RansomwareUse {
					ransom = true
				}
				if cwe == "" && kEntry.CWE != "" {
					cwe = kEntry.CWE
				}
			}
			matchedVer := fp.Version
			if strings.TrimSpace(matchedVer) == "" {
				matchedVer = rawVer
			}
			vulns = append(vulns, schema.VulnMatch{
				CVE:           r.cve,
				CVSS:          r.cvss,
				Severity:      r.severity,
				CPE:           matchCPE,
				Product:       fp.Product,
				Version:       matchedVer,
				Summary:       r.summary,
				KEV:           isKEV,
				RansomwareUse: ransom,
				CWE:           cwe,
			})
		}
	}
	return cpes, vulns
}

// LookupCVEsByCPE queries all loaded built-in + external CVE rules matching the given CPE 2.3 WFN.
func LookupCVEsByCPE(target cpe.WFN) []schema.VulnMatch {
	var out []schema.VulnMatch
	seen := make(map[string]bool)
	wantProd := strings.ReplaceAll(strings.ToLower(target.Product), "_", " ")
	for _, r := range activeCVERules() {
		part := r.cpePart
		if part == "" {
			part = "a"
		}
		// DS-14: Enforce CPE part compatibility (a/h/o) BEFORE any product-key fallback so a
		// hardware-only advisory never matches an application CPE when vendor is wildcarded/unknown.
		if target.Part != "" && target.Part != "*" && target.Part != "-" &&
			part != "*" && part != "-" && !strings.EqualFold(part, target.Part) {
			continue
		}
		pat := cpe.WFN{Part: part, Vendor: r.cpeVendor, Product: r.cpeProduct, Version: "*"}
		tgt := cpe.WFN{Part: target.Part, Vendor: target.Vendor, Product: target.Product, Version: "*"}
		// DS-14: Require exact NISTIR 7696 CPE match whenever the rule specifies a concrete CPE product
		// (tgt.Match(pat) naturally honors wildcard vendor "*" while still requiring exact product equality).
		// Only fall back to exact normalized productKey equality for legacy rules lacking cpeProduct;
		// never use loose substring containment that conflates distinct products (e.g. r9widget vs r9widgetplus).
		matchedCPE := pat.Match(tgt) || tgt.Match(pat)
		if !matchedCPE {
			if r.cpeProduct != "" || wantProd == "" || wantProd == "*" || !strings.EqualFold(strings.ReplaceAll(r.productKey, "_", " "), wantProd) {
				continue
			}
		}
		if target.Version != "" && target.Version != "*" && target.Version != "-" {
			rng := cpe.VersionRange{ExcludeVers: r.excludeVers}
			if r.minVer != "" {
				if r.minExcl {
					rng.StartExcluding = r.minVer
				} else {
					rng.StartIncluding = r.minVer
				}
			}
			if r.maxVer != "" {
				if r.maxIncl {
					rng.EndIncluding = r.maxVer
				} else {
					rng.EndExcluding = r.maxVer
				}
			}
			if !cpe.MatchWithRange(cpe.WFN{Part: "*", Vendor: "*", Product: "*", Version: "*"}, cpe.WFN{Part: "*", Vendor: "*", Product: "*", Version: target.Version}, rng) {
				continue
			}
		}
		if seen[r.cve] {
			continue
		}
		seen[r.cve] = true
		isKEV := r.kev
		ransom := r.ransomwareUse
		cwe := r.cwe
		if ke, ok := LookupKEV(r.cve); ok {
			isKEV = true
			if ke.RansomwareUse {
				ransom = true
			}
			if cwe == "" && ke.CWE != "" {
				cwe = ke.CWE
			}
		}
		out = append(out, schema.VulnMatch{
			CVE:           r.cve,
			CVSS:          r.cvss,
			Severity:      r.severity,
			CPE:           cpe.Build(part, r.cpeVendor, r.cpeProduct, "*"),
			Product:       r.productKey,
			Summary:       r.summary,
			KEV:           isKEV,
			RansomwareUse: ransom,
			CWE:           cwe,
		})
	}
	return out
}

func deriveOSAndHardwareCPEs(rec *schema.AssetRecord) []string {
	var out []string
	// Passive TCP p0f/JA4TS OS -> CPE 2.3 part "o"
	if rec.TCP != nil && rec.TCP.OSGuess != "" && !rec.TCP.IsTarpit {
		osLow := strings.ToLower(rec.TCP.OSGuess)
		switch {
		case strings.Contains(osLow, "linux"):
			out = append(out, cpe.Build("o", "linux", "linux_kernel", "*"))
		case strings.Contains(osLow, "windows"):
			out = append(out, cpe.Build("o", "microsoft", "windows", "*"))
		case strings.Contains(osLow, "freebsd"):
			out = append(out, cpe.Build("o", "freebsd", "freebsd", "*"))
		case strings.Contains(osLow, "cisco"):
			out = append(out, cpe.Build("o", "cisco", "ios", "*"))
		case strings.Contains(osLow, "solaris"):
			out = append(out, cpe.Build("o", "oracle", "solaris", "*"))
		}
	}
	// SMB2 NTLM OSVersion -> CPE 2.3 part "o"
	if rec.SMB != nil && rec.SMB.OSVersion != "" {
		ver := strings.TrimSpace(rec.SMB.OSVersion)
		if strings.Contains(strings.ToLower(ver), "windows") || strings.Contains(ver, "10.0.") || strings.Contains(ver, "6.") {
			out = append(out, cpe.Build("o", "microsoft", "windows", ver))
		}
	}
	// ICS/OT Hardware device identity -> CPE 2.3 part "h"
	if rec.ICS != nil && (rec.ICS.Vendor != "" || rec.ICS.Model != "" || rec.ICS.ProductName != "") {
		vend := rec.ICS.Vendor
		if vend == "" {
			vend = "generic"
		}
		prod := rec.ICS.Model
		if prod == "" {
			prod = rec.ICS.ProductName
		}
		if prod != "" {
			out = append(out, cpe.Build("h", vend, prod, rec.ICS.FirmwareVersion))
		}
	}
	return out
}
