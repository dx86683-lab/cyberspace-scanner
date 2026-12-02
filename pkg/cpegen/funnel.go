package cpegen

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/cpe"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/vuln"
)

// CPEProduct represents a deduplicated, network-exposable CPE 2.3 product candidate
// prioritized for automated fingerprint synthesis.
type CPEProduct struct {
	Key           string   `json:"key"`            // canonical "part:vendor:product"
	CPE           string   `json:"cpe"`            // canonical wildcard CPE 2.3
	WFN           cpe.WFN  `json:"wfn"`
	Title         string   `json:"title"`
	Category      string   `json:"category"`
	Protocol      string   `json:"protocol"`
	Refs          []string `json:"refs,omitempty"`
	GitHubRepo    string   `json:"github_repo,omitempty"` // "owner/repo" if discovered
	DockerImage   string   `json:"docker_image,omitempty"`
	CVEs          []string `json:"cves,omitempty"`
	KEVCount      int      `json:"kev_count,omitempty"`
	NetworkCVEs   int      `json:"network_cves,omitempty"`
	MaxCVSS       float64  `json:"max_cvss,omitempty"`
	SampleSummary string   `json:"sample_summary,omitempty"`
	Score         int      `json:"score"`
}

// FunnelConfig configures Stage 1 candidate collection and filtering from NIST/CISA feeds.
type FunnelConfig struct {
	NVDAPIKey       string
	KEVURL          string // defaults to vuln.DefaultCISAKEVURL when empty and KEVFile == ""
	KEVFile         string
	NVDFile         string   // optional local NVD 2.0 CVE JSON file (or comma-separated)
	CPEFile         string   // optional local NIST CPE 2.0 JSON or line-delimited CPE 2.3 list
	SeedCPEs        []string // optional explicit CPE 2.3 targets
	FetchNVDNetwork bool     // paginate NVD API 2.0 CVEs to harvest AV:N products + GitHub refs
	NVDMaxPages     int      // max 2000-result pages from NVD CVE API (default 10 => up to 20,000 CVEs)
	NVDSeverities   []string // e.g. ["CRITICAL", "HIGH"]
	FetchCPEDict    bool     // optionally paginate NVD CPE 2.0 API
	CPEMaxPages     int
	CacheDir        string
	MaxProducts     int
	IncludeExisting bool // keep products already matched by loaded DSL engine
	SkipKEV         bool
	HTTPClient      *http.Client
	Logf            func(format string, args ...any)
}

// nonNetworkProductTokens filters out local desktop/mobile/kernel/driver software that cannot be
// reliably fingerprinted over a network socket.
var nonNetworkProductTokens = []string{
	"android", "ios", "iphone_os", "ipados", "macos", "mac_os_x", "watchos", "tvos",
	"windows_10", "windows_11", "windows_7", "windows_8", "linux_kernel", "kernel",
	"chrome", "firefox", "safari", "edge", "opera", "thunderbird", "vlc_media_player",
	"acrobat", "acrobat_reader", "photoshop", "illustrator", "premiere", "indesign",
	"office", "word", "excel", "powerpoint", "outlook", "onenote", "teams", "zoom_client",
	"whatsapp", "telegram_desktop", "discord", "spotify", "itunes", "quicktime",
	"bios", "uefi", "microcode", "graphics_driver", "display_driver", "audio_driver",
	"gpu_driver", "chipset", "snapdragon", "mediatek", "exynos", "geforce", "radeon",
	"7-zip", "winrar", "winzip", "notepad++", "sublime_text", "visual_studio_code",
	"wireshark", "virtualbox", "vmware_workstation", "vmware_fusion", "parallels",
	"libreoffice", "openoffice", "gimp", "blender", "audacity", "ffmpeg", "imagemagick",
	"libpng", "libjpeg", "libtiff", "libxml2", "zlib", "glibc", "musl", "sqlite",
	"openssl", "mbed_tls", "wolfssl", "curl", "wget", "tar", "gzip", "bzip2", "xz",
	"python", "perl", "ruby", "openjdk", "jdk", "jre", "gcc", "llvm", "clang", "rustc",
	"dompurify", "underscore", "lodash", "jquery", "webpack", "babel", "eslint", "prettier",
	"react-dev-utils", "storybook", "moment", "axios", "handlebars", "marked", "rollup",
	"vite", "postcss", "tailwindcss", "swfupload",
}

// networkPositiveTokens strongly indicate remotely observable network software/appliances.
var networkPositiveTokens = []string{
	"server", "http", "web", "cms", "panel", "admin", "portal", "gateway", "proxy",
	"vpn", "firewall", "router", "switch", "modem", "camera", "nvr", "dvr", "ipcam",
	"nas", "plc", "scada", "hmi", "rtu", "modbus", "bacnet", "simatic", "s7",
	"wiki", "forum", "blog", "shop", "cart", "erp", "crm", "oa", "hr", "lms", "mail",
	"smtp", "imap", "pop3", "dns", "dhcp", "ldap", "radius", "ssh", "ftp", "sftp",
	"smb", "rdp", "vnc", "db", "sql", "mysql", "mariadb", "postgres", "redis", "mongo",
	"elastic", "opensearch", "kafka", "rabbit", "mqtt", "consul", "etcd", "vault",
	"grafana", "prometheus", "kibana", "jenkins", "gitlab", "gitea", "gogs", "harbor",
	"nexus", "artifactory", "sonarqube", "jira", "confluence", "bitbucket", "bamboo",
	"kubernetes", "rancher", "portainer", "traefik", "envoy", "haproxy", "nginx",
	"apache", "tomcat", "jetty", "weblogic", "websphere", "jboss", "wildfly", "glassfish",
	"iis", "caddy", "openresty", "tengine", "varnish", "squid", "minio", "nextcloud",
	"owncloud", "wordpress", "drupal", "joomla", "magento", "prestashop", "moodle",
	"keycloak", "authentik", "cas", "zabbix", "nagios", "cacti", "observium", "prtg",
	"fortios", "fortigate", "fortimanager", "pan-os", "big-ip", "netscaler", "citrix",
	"ivanti", "pulse_connect", "connect_secure", "globalprotect", "anyconnect", "asa",
	"ios_xe", "nx-os", "junos", "routeros", "openwrt", "dd-wrt", "pfsense", "opnsense",
	"unifi", "edgeos", "synology", "qnap", "hikvision", "dahua", "axis", "vmware_vcenter",
	"esxi", "proxmox", "splunk", "graylog", "wazuh", "airflow", "mlflow", "jupyter",
	"superset", "metabase", "n8n", "dify", "ollama", "vllm", "open_webui", "ghost",
	"strapi", "directus", "odoo", "roundcube", "zimbra", "exchange", "sharepoint",
	"coldfusion", "typo3", "mediawiki", "redmine", "mantis", "otrs", "glpi",
	"jumpserver", "ruoyi", "jeecg", "nacos", "xxl-job", "sentinel", "seata", "dubbo",
	"apisix", "kong", "emqx", "clickhouse", "couchdb", "influxdb", "neo4j", "cassandra",
	"solr", "druid", "flink", "spark", "hadoop", "zookeeper", "ceph",
	"wp_", "plugin", "manager", "controller", "monitor", "dashboard", "api",
}

// IsNetworkExposable classifies whether a CPE product is likely observable remotely via
// HTTP/TLS/TCP/UDP probing, filtering out local desktop apps, drivers, and raw libraries.
func IsNetworkExposable(w cpe.WFN, hasNetworkCVE bool, kevCount int) bool {
	if w.Product == "" || w.Product == "*" || w.Vendor == "" || w.Vendor == "*" {
		return false
	}
	prod := strings.ToLower(w.Product)
	vend := strings.ToLower(w.Vendor)
	combined := vend + "_" + prod

	// Always allow known exploited network vulnerabilities unless strictly a desktop browser/OS kernel.
	for _, bad := range nonNetworkProductTokens {
		if prod == bad || strings.HasPrefix(prod, bad+"_") || strings.HasSuffix(prod, "_"+bad) {
			return false
		}
	}
	// Reject firmware/driver/library noise.
	if strings.HasSuffix(prod, "_firmware") && w.Part == "o" && !hasNetworkCVE && kevCount == 0 {
		// Keep network appliance OS firmware when KEV/AV:N, skip obscure local peripherals.
		if !containsAnyToken(combined, networkPositiveTokens) {
			return false
		}
	}
	if strings.HasPrefix(prod, "lib") && !strings.Contains(prod, "libre") && !hasNetworkCVE {
		return false
	}
	if strings.Contains(prod, "_driver") || strings.Contains(prod, "_sdk") || strings.Contains(prod, "_cli") {
		return false
	}
	if strings.Contains(prod, "desktop") && !strings.Contains(prod, "remote_desktop") {
		return false
	}

	// Hardware appliances (part="h") with network indicators or AV:N CVEs are great targets.
	if w.Part == "h" {
		return hasNetworkCVE || kevCount > 0 || containsAnyToken(combined, networkPositiveTokens)
	}
	// Operating systems (part="o") only if network-appliance OS (FortiOS, PAN-OS, IOS XE, RouterOS, etc.).
	if w.Part == "o" {
		return containsAnyToken(combined, networkPositiveTokens)
	}
	// Applications (part="a"): keep if KEV, AV:N network CVE, or strong network service token.
	if kevCount > 0 || hasNetworkCVE {
		return true
	}
	return containsAnyToken(combined, networkPositiveTokens)
}

func containsAnyToken(s string, tokens []string) bool {
	for _, t := range tokens {
		if strings.Contains(s, t) {
			return true
		}
	}
	return false
}

var githubRepoURLRe = regexp.MustCompile(`(?i)https?://(?:www\.)?github\.com/([a-z0-9_.-]+)/([a-z0-9_.-]+)`)
var dockerImageURLRe = regexp.MustCompile(`(?i)https?://(?:hub\.docker\.com/(?:r|_)/|ghcr\.io/|quay\.io/)([a-z0-9_./-]+)`)

// nonProductRepoPatterns identifies exploit, PoC, advisory, fuzzing, and pentest aggregator
// GitHub repositories that frequently appear in NVD CVE references but do not represent the
// product's own web UI or static assets.
var nonProductRepoPatterns = []string{
	"metasploit", "nuclei-templates", "nuclei", "exploit", "cve-", "cve_",
	"pentest", "poc", "advisories", "advisory-database", "vulhub", "dirtycow",
	"cvelist", "ghsa", "oss-fuzz", "syzkaller", "security-advisories",
}

var repoMatchStopWords = map[string]bool{
	"project": true, "software": true, "server": true, "firmware": true,
	"web": true, "app": true, "cms": true, "plugin": true, "module": true,
	"client": true, "system": true, "enterprise": true, "community": true,
	"edition": true, "open": true, "source": true, "core": true, "cloud": true,
	"platform": true, "service": true, "services": true, "manager": true,
	"management": true, "portal": true, "framework": true, "suite": true,
	"online": true, "official": true, "website": true, "docs": true,
}

var nonAlphaNumRe = regexp.MustCompile(`[^a-z0-9]+`)

func normalizedIdentifierTokens(s string) map[string]bool {
	out := make(map[string]bool)
	for _, tok := range nonAlphaNumRe.Split(strings.ToLower(s), -1) {
		if len(tok) >= 3 && !repoMatchStopWords[tok] {
			out[tok] = true
		}
	}
	return out
}

// IsNonProductGitHubRepo reports whether an "owner/repo" slug belongs to an exploit, PoC,
// advisory, or fuzzing repository rather than an official product codebase.
func IsNonProductGitHubRepo(ownerRepo string) bool {
	slug := strings.ToLower(strings.TrimSpace(ownerRepo))
	parts := strings.Split(slug, "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return true
	}
	owner := parts[0]
	if owner == "advisories" || owner == "cveproject" || owner == "nist" ||
		owner == "github" || owner == "cna" || owner == "mitre" {
		return true
	}
	for _, pat := range nonProductRepoPatterns {
		if strings.Contains(slug, pat) {
			return true
		}
	}
	return false
}

// IsRelevantGitHubRepo verifies that an "owner/repo" GitHub slug genuinely belongs to the
// target CPE product (preventing NVD CVE references to upstream dependencies like log4j2/jetty
// or exploit repos like metasploit-framework from hijacking unrelated product fingerprints).
func IsRelevantGitHubRepo(ownerRepo string, wfn cpe.WFN, title string) bool {
	if IsNonProductGitHubRepo(ownerRepo) {
		return false
	}
	parts := strings.Split(strings.ToLower(strings.TrimSpace(ownerRepo)), "/")
	if len(parts) < 2 {
		return false
	}
	owner, repo := parts[0], parts[1]
	repoCompact := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(repo, "-", ""), "_", ""), ".", "")
	ownerCompact := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(owner, "-", ""), "_", ""), ".", "")
	vendCompact := nonAlphaNumRe.ReplaceAllString(strings.ToLower(wfn.Vendor), "")
	prodCompact := nonAlphaNumRe.ReplaceAllString(strings.ToLower(wfn.Product), "")

	// CG-05: Require strict repository owner attribution to either the CPE vendor or the dedicated project org.
	// Multi-token owners (e.g. "acme-community") are rejected unless every non-vendor token is an explicit
	// official org qualifier (hq, io, inc, org, corp, labs, dev, official, etc.).
	officialOrgQualifiers := map[string]bool{
		"hq": true, "io": true, "inc": true, "org": true, "corp": true, "labs": true,
		"dev": true, "cloud": true, "sec": true, "security": true, "official": true,
		"project": true, "projects": true, "team": true, "platform": true,
		"systems": true, "software": true, "tech": true, "technologies": true,
	}
	ownerToks := normalizedIdentifierTokens(owner)
	rawOwnerToks := make([]string, 0, 4)
	for _, rt := range nonAlphaNumRe.Split(strings.ToLower(owner), -1) {
		if rt != "" {
			rawOwnerToks = append(rawOwnerToks, rt)
		}
	}
	vendToks := normalizedIdentifierTokens(wfn.Vendor)
	prodToks := normalizedIdentifierTokens(wfn.Product)
	ownerMatchesVendor := false
	if vendCompact != "" && vendCompact != "*" {
		if ownerCompact == vendCompact {
			ownerMatchesVendor = true
		} else if len(vendToks) > 0 && len(rawOwnerToks) > 0 {
			hasVendorTok := false
			allTokensAllowed := true
			for _, ot := range rawOwnerToks {
				if vendToks[ot] {
					hasVendorTok = true
				} else if !officialOrgQualifiers[ot] {
					allTokensAllowed = false
					break
				}
			}
			if hasVendorTok && allTokensAllowed {
				ownerMatchesVendor = true
			}
		}
	}
	ownerMatchesProduct := false
	if prodCompact != "" && prodCompact != "*" {
		if ownerCompact == prodCompact {
			ownerMatchesProduct = true
		}
		// Only allow product-token owner match when owner has a single identifier matching the product (e.g. backstage/backstage),
		// never an attacker prefix like evil-workbench/workbench.
		if len(ownerToks) == 1 {
			for t := range prodToks {
				if ownerToks[t] {
					ownerMatchesProduct = true
					break
				}
			}
		}
	}
	if !ownerMatchesVendor && !ownerMatchesProduct {
		return false
	}

	for t := range normalizedIdentifierTokens(title) {
		prodToks[t] = true
	}
	repoToks := normalizedIdentifierTokens(repo)
	for t := range prodToks {
		if repoToks[t] {
			return true
		}
		if len(t) >= 4 && strings.Contains(repoCompact, t) {
			return true
		}
	}
	// Also match compact product slug directly against compact repo or owner (for single-word repos like "sa-token" or "goharbor/harbor").
	if len(prodCompact) >= 4 && (strings.Contains(repoCompact, prodCompact) || (len(repoCompact) >= 4 && strings.Contains(prodCompact, repoCompact))) {
		return true
	}
	// When vendor == product (e.g. grafana:grafana, ruoyi:ruoyi), owner matching product is also strong evidence.
	if len(prodCompact) >= 4 && vendCompact == prodCompact && strings.Contains(ownerCompact, prodCompact) {
		return true
	}
	return false
}

// ExtractGitHubRepo pulls a canonical "owner/repo" slug from reference URLs, skipping
// advisory, PoC, exploit, and fuzzing repositories.
func ExtractGitHubRepo(refs []string) string {
	for _, r := range refs {
		m := githubRepoURLRe.FindStringSubmatch(r)
		if len(m) < 3 {
			continue
		}
		owner := strings.ToLower(strings.TrimSuffix(m[1], ".git"))
		repo := strings.ToLower(strings.TrimSuffix(m[2], ".git"))
		if owner == "" || repo == "" {
			continue
		}
		slug := owner + "/" + repo
		if IsNonProductGitHubRepo(slug) {
			continue
		}
		return slug
	}
	return ""
}

// ExtractDockerImage pulls an official ghcr.io / quay.io / Docker Hub image name from reference URLs.
func ExtractDockerImage(refs []string) string {
	for _, r := range refs {
		lr := strings.ToLower(r)
		if m := dockerImageURLRe.FindStringSubmatch(lr); len(m) >= 2 {
			slug := strings.Trim(m[1], "/")
			parts := strings.Split(slug, "/")
			switch {
			case strings.Contains(lr, "ghcr.io/") && len(parts) >= 2:
				return "ghcr.io/" + parts[0] + "/" + parts[1]
			case strings.Contains(lr, "quay.io/") && len(parts) >= 2:
				return "quay.io/" + parts[0] + "/" + parts[1]
			case strings.Contains(lr, "hub.docker.com/_/") && len(parts) >= 1:
				return parts[0]
			case strings.Contains(lr, "hub.docker.com/r/") && len(parts) >= 2:
				return parts[0] + "/" + parts[1]
			}
		}
	}
	return ""
}

type nvdCVE20RichResponse struct {
	TotalResults    int `json:"totalResults"`
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			References []struct {
				URL  string   `json:"url"`
				Tags []string `json:"tags"`
			} `json:"references"`
			Metrics struct {
				CVSSMetricV31 []struct {
					CVSSData struct {
						BaseScore    float64 `json:"baseScore"`
						AttackVector string  `json:"attackVector"`
					} `json:"cvssData"`
				} `json:"cvssMetricV31"`
				CVSSMetricV30 []struct {
					CVSSData struct {
						BaseScore    float64 `json:"baseScore"`
						AttackVector string  `json:"attackVector"`
					} `json:"cvssData"`
				} `json:"cvssMetricV30"`
				CVSSMetricV2 []struct {
					CVSSData struct {
						BaseScore    float64 `json:"baseScore"`
						AccessVector string  `json:"accessVector"`
					} `json:"cvssData"`
				} `json:"cvssMetricV2"`
			} `json:"metrics"`
			Configurations []struct {
				Nodes []struct {
					CPEMatch []struct {
						Vulnerable bool   `json:"vulnerable"`
						Criteria   string `json:"criteria"`
					} `json:"cpeMatch"`
				} `json:"nodes"`
			} `json:"configurations"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

// ParseNVDCVE20Products extracts deduplicated network-exposable CPEProduct candidates
// (with AV:N attack-vector filtering, CVSS scores, KEV boosts, and GitHub/Docker refs)
// from an official NIST NVD API 2.0 CVE JSON payload.
func ParseNVDCVE20Products(data []byte, agg map[string]*CPEProduct) (parsedCVEs int, totalResults int, err error) {
	var resp nvdCVE20RichResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return 0, 0, fmt.Errorf("parse NVD 2.0 CVE JSON: %w", err)
	}
	for _, item := range resp.Vulnerabilities {
		c := item.CVE
		cveID := strings.ToUpper(strings.TrimSpace(c.ID))
		if cveID == "" {
			continue
		}
		parsedCVEs++

		var cvss float64
		isNet := false
		switch {
		case len(c.Metrics.CVSSMetricV31) > 0:
			cvss = c.Metrics.CVSSMetricV31[0].CVSSData.BaseScore
			isNet = strings.EqualFold(c.Metrics.CVSSMetricV31[0].CVSSData.AttackVector, "NETWORK")
		case len(c.Metrics.CVSSMetricV30) > 0:
			cvss = c.Metrics.CVSSMetricV30[0].CVSSData.BaseScore
			isNet = strings.EqualFold(c.Metrics.CVSSMetricV30[0].CVSSData.AttackVector, "NETWORK")
		case len(c.Metrics.CVSSMetricV2) > 0:
			cvss = c.Metrics.CVSSMetricV2[0].CVSSData.BaseScore
			isNet = strings.EqualFold(c.Metrics.CVSSMetricV2[0].CVSSData.AccessVector, "NETWORK")
		}
		_, isKEV := vuln.LookupKEV(cveID)
		if !isNet && !isKEV {
			continue
		}

		summary := ""
		for _, d := range c.Descriptions {
			if strings.EqualFold(d.Lang, "en") {
				summary = strings.TrimSpace(d.Value)
				break
			}
		}
		if len(summary) > 360 {
			summary = summary[:360]
		}
		refs := make([]string, 0, len(c.References))
		for _, r := range c.References {
			if strings.TrimSpace(r.URL) != "" {
				refs = append(refs, strings.TrimSpace(r.URL))
			}
		}
		ghRepo := ExtractGitHubRepo(refs)
		dockerImg := ExtractDockerImage(refs)

		seenProd := make(map[string]bool)
		for _, cfg := range c.Configurations {
			for _, node := range cfg.Nodes {
				for _, cm := range node.CPEMatch {
					if !cm.Vulnerable {
						continue
					}
					wfn, perr := cpe.Parse(cm.Criteria)
					if perr != nil || wfn.Product == "" || wfn.Product == "*" {
						continue
					}
					k := wfn.VendorProductKey()
					if seenProd[k] {
						continue
					}
					seenProd[k] = true
					p := upsertProduct(agg, wfn, "")
					if isNet {
						p.NetworkCVEs++
					}
					if isKEV {
						p.KEVCount++
					}
					if cvss > p.MaxCVSS {
						p.MaxCVSS = cvss
					}
					if len(p.CVEs) < 8 && !sliceContains(p.CVEs, cveID) {
						p.CVEs = append(p.CVEs, cveID)
					}
					if p.SampleSummary == "" && summary != "" {
						p.SampleSummary = summary
					}
					if p.GitHubRepo == "" && ghRepo != "" {
						p.GitHubRepo = ghRepo
					}
					if p.DockerImage == "" && dockerImg != "" {
						p.DockerImage = dockerImg
					}
					for _, u := range refs {
						if len(p.Refs) >= 8 {
							break
						}
						if !sliceContains(p.Refs, u) {
							p.Refs = append(p.Refs, u)
						}
					}
				}
			}
		}
	}
	return parsedCVEs, resp.TotalResults, nil
}

// ParseCPEListProducts ingests either an official NVD CPE 2.0 JSON payload or line-delimited
// CPE 2.3 strings into agg, preserving titles and references.
func ParseCPEListProducts(data []byte, agg map[string]*CPEProduct) (int, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return 0, nil
	}
	count := 0
	if strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed[:minInt(len(trimmed), 512)], `"products"`) {
		var resp struct {
			Products []struct {
				CPE struct {
					Deprecated bool   `json:"deprecated"`
					CPEName    string `json:"cpeName"`
					Titles     []struct {
						Title string `json:"title"`
						Lang  string `json:"lang"`
					} `json:"titles"`
					Refs []struct {
						Ref string `json:"ref"`
					} `json:"refs"`
				} `json:"cpe"`
			} `json:"products"`
		}
		if err := json.Unmarshal([]byte(trimmed), &resp); err != nil {
			return 0, fmt.Errorf("parse CPE 2.0 JSON: %w", err)
		}
		for _, item := range resp.Products {
			if item.CPE.Deprecated {
				continue
			}
			wfn, err := cpe.Parse(item.CPE.CPEName)
			if err != nil || wfn.Product == "" || wfn.Product == "*" {
				continue
			}
			title := ""
			for _, t := range item.CPE.Titles {
				if strings.EqualFold(t.Lang, "en") && strings.TrimSpace(t.Title) != "" {
					title = trimVersionFromTitle(strings.TrimSpace(t.Title))
					break
				}
			}
			p := upsertProduct(agg, wfn, title)
			var refs []string
			for _, r := range item.CPE.Refs {
				if strings.TrimSpace(r.Ref) != "" {
					refs = append(refs, strings.TrimSpace(r.Ref))
					if len(p.Refs) < 8 && !sliceContains(p.Refs, strings.TrimSpace(r.Ref)) {
						p.Refs = append(p.Refs, strings.TrimSpace(r.Ref))
					}
				}
			}
			if p.GitHubRepo == "" {
				p.GitHubRepo = ExtractGitHubRepo(refs)
			}
			if p.DockerImage == "" {
				p.DockerImage = ExtractDockerImage(refs)
			}
			count++
		}
		return count, nil
	}

	sc := bufio.NewScanner(strings.NewReader(trimmed))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Allow JSONL CPEProduct cache files as well as raw "cpe:2.3:..." lines.
		if strings.HasPrefix(line, "{") {
			var cp CPEProduct
			if err := json.Unmarshal([]byte(line), &cp); err == nil && cp.CPE != "" {
				wfn, perr := cpe.Parse(cp.CPE)
				if perr == nil && wfn.Product != "" && wfn.Product != "*" {
					p := upsertProduct(agg, wfn, cp.Title)
					if p.GitHubRepo == "" {
						p.GitHubRepo = cp.GitHubRepo
					}
					if p.DockerImage == "" {
						p.DockerImage = cp.DockerImage
					}
					if p.SampleSummary == "" {
						p.SampleSummary = cp.SampleSummary
					}
					p.KEVCount += cp.KEVCount
					p.NetworkCVEs += cp.NetworkCVEs
					if cp.MaxCVSS > p.MaxCVSS {
						p.MaxCVSS = cp.MaxCVSS
					}
					count++
				}
				continue
			}
		}
		wfn, err := cpe.Parse(line)
		if err != nil || wfn.Product == "" || wfn.Product == "*" {
			continue
		}
		upsertProduct(agg, wfn, "")
		count++
	}
	return count, sc.Err()
}

func upsertProduct(agg map[string]*CPEProduct, wfn cpe.WFN, title string) *CPEProduct {
	canonWFN := cpe.WFN{
		Part:    wfn.Part,
		Vendor:  wfn.Vendor,
		Product: wfn.Product,
		Version: "*",
	}
	k := canonWFN.VendorProductKey()
	p, ok := agg[k]
	if !ok {
		if title == "" {
			title = humanizeName(wfn.Vendor, wfn.Product)
		}
		p = &CPEProduct{
			Key:      k,
			CPE:      canonWFN.String(),
			WFN:      canonWFN,
			Title:    title,
			Category: inferCategory(canonWFN),
			Protocol: inferProtocol(canonWFN),
		}
		agg[k] = p
	} else if title != "" && (p.Title == "" || p.Title == humanizeName(wfn.Vendor, wfn.Product)) {
		p.Title = title
	}
	return p
}

// CollectCandidates executes Stage 1 of the CPE Fingerprint Factory:
// loading KEV + NVD AV:N CVEs + optional CPE dictionary, deduplicating by (part,vendor,product),
// filtering non-network software, skipping products already covered by loaded DSL rules,
// and returning a priority-ranked slice of CPEProducts.
func CollectCandidates(ctx context.Context, cfg FunnelConfig, existingEng *dsl.Engine) ([]CPEProduct, map[string]string, error) {
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if cfg.CacheDir != "" {
		_ = os.MkdirAll(cfg.CacheDir, 0o755)
	}
	agg := make(map[string]*CPEProduct, 4096)
	cpeDict := make(map[string]string, 4096)

	// 1. Explicit seed CPEs (highest priority for targeted batches/tests).
	for _, raw := range cfg.SeedCPEs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if wfn, err := cpe.Parse(raw); err == nil {
			p := upsertProduct(agg, wfn, "")
			p.NetworkCVEs++
			p.Score += 500
		}
	}

	// 2. Load CISA KEV catalog so KEV products get top priority.
	if !cfg.SkipKEV {
		var kevRaw []byte
		var err error
		if cfg.KEVFile != "" {
			kevRaw, err = os.ReadFile(cfg.KEVFile)
		} else {
			kevURL := cfg.KEVURL
			if kevURL == "" {
				kevURL = vuln.DefaultCISAKEVURL
			}
			kevRaw, err = fetchCachedHTTP(ctx, cfg.HTTPClient, kevURL, "", cacheFilePath(cfg.CacheDir, "cisa_kev.json"), 24*time.Hour, 20*time.Second)
		}
		if err != nil {
			logf("[funnel] warn: CISA KEV fetch skipped: %v", err)
		} else if entries, _, perr := vuln.ParseCISAKEV(kevRaw); perr == nil {
			for _, ke := range entries {
				vuln.RegisterKEV(ke)
				if ke.Vendor != "" && ke.Product != "" {
					wfn := cpe.WFN{
						Part:    "a",
						Vendor:  cpe.FormatSlug(ke.Vendor),
						Product: cpe.FormatSlug(ke.Product),
						Version: "*",
					}
					if wfn.Vendor != "*" && wfn.Product != "*" {
						p := upsertProduct(agg, wfn, strings.TrimSpace(ke.Vendor+" "+ke.Product))
						p.KEVCount++
						p.NetworkCVEs++
						if len(p.CVEs) < 8 && !sliceContains(p.CVEs, ke.CVE) {
							p.CVEs = append(p.CVEs, ke.CVE)
						}
						if p.SampleSummary == "" && ke.Name != "" {
							p.SampleSummary = ke.Name
						}
					}
				}
			}
			logf("[funnel] loaded %d CISA KEV advisories (%d unique vendor/product seeds)", len(entries), len(agg))
		}
	}

	// 3. Load local NVD 2.0 CVE files if supplied.
	if strings.TrimSpace(cfg.NVDFile) != "" {
		for _, path := range strings.Split(cfg.NVDFile, ",") {
			path = strings.TrimSpace(path)
			if path == "" {
				continue
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return nil, nil, fmt.Errorf("read --nvd-file %s: %w", path, err)
			}
			n, _, perr := ParseNVDCVE20Products(raw, agg)
			if perr != nil {
				return nil, nil, perr
			}
			logf("[funnel] parsed %d CVEs from %s -> %d unique CPE products so far", n, path, len(agg))
		}
	}

	// 4. Load local CPE 2.0 JSON or line-delimited CPE list if supplied.
	if strings.TrimSpace(cfg.CPEFile) != "" {
		raw, err := os.ReadFile(cfg.CPEFile)
		if err != nil {
			return nil, nil, fmt.Errorf("read --cpe-file %s: %w", cfg.CPEFile, err)
		}
		if dm, derr := vuln.ParseNISTCPEDict(raw); derr == nil {
			for k, v := range dm {
				cpeDict[k] = v
			}
		}
		n, perr := ParseCPEListProducts(raw, agg)
		if perr != nil {
			return nil, nil, perr
		}
		logf("[funnel] parsed %d CPE entries from %s -> %d unique CPE products so far", n, cfg.CPEFile, len(agg))
	}

	// 5. Online NVD API 2.0 CVE pagination (harvests AV:N products + CVSS + GitHub refs).
	if cfg.FetchNVDNetwork {
		sevs := cfg.NVDSeverities
		if len(sevs) == 0 {
			sevs = []string{"CRITICAL", "HIGH"}
		}
		maxPages := cfg.NVDMaxPages
		if maxPages <= 0 {
			maxPages = 10
		}
		pace := 6200 * time.Millisecond
		if strings.TrimSpace(cfg.NVDAPIKey) != "" {
			pace = 700 * time.Millisecond
		}
		pagesFetched := 0
		for _, sev := range sevs {
			for startIdx := 0; pagesFetched < maxPages; startIdx += 2000 {
				if ctx.Err() != nil {
					break
				}
				endpoint := fmt.Sprintf("%s?cvssV3Severity=%s&resultsPerPage=2000&startIndex=%d",
					vuln.DefaultNVDCVEAPIURL, url.QueryEscape(sev), startIdx)
				cacheName := fmt.Sprintf("nvd_cve_%s_%d.json", strings.ToLower(sev), startIdx)
				raw, cached, err := fetchNVDWithRetry(ctx, cfg.HTTPClient, endpoint, cfg.NVDAPIKey, cacheFilePath(cfg.CacheDir, cacheName), 24*time.Hour)
				if err != nil {
					logf("[funnel] warn: NVD %s page start=%d failed: %v", sev, startIdx, err)
					break
				}
				pagesFetched++
				n, total, perr := ParseNVDCVE20Products(raw, agg)
				if perr != nil {
					logf("[funnel] warn: parse NVD %s page start=%d: %v", sev, startIdx, perr)
					break
				}
				logf("[funnel] NVD %s page %d (start=%d/%d, cached=%v): +%d CVEs -> %d unique products",
					sev, pagesFetched, startIdx, total, cached, n, len(agg))
				if startIdx+2000 >= total || n == 0 {
					break
				}
				if !cached {
					select {
					case <-ctx.Done():
					case <-time.After(pace):
					}
				}
			}
		}
	}

	// 6. Optional NVD CPE 2.0 Dictionary pagination for broader coverage + backfill dictionary.
	if cfg.FetchCPEDict {
		maxPages := cfg.CPEMaxPages
		if maxPages <= 0 {
			maxPages = 5
		}
		pace := 6200 * time.Millisecond
		if strings.TrimSpace(cfg.NVDAPIKey) != "" {
			pace = 700 * time.Millisecond
		}
		for page := 0; page < maxPages; page++ {
			if ctx.Err() != nil {
				break
			}
			startIdx := page * 10000
			endpoint := fmt.Sprintf("%s?resultsPerPage=10000&startIndex=%d", vuln.DefaultNVDCPEAPIURL, startIdx)
			cacheName := fmt.Sprintf("nvd_cpe_dict_%d.json", startIdx)
			raw, cached, err := fetchNVDWithRetry(ctx, cfg.HTTPClient, endpoint, cfg.NVDAPIKey, cacheFilePath(cfg.CacheDir, cacheName), 7*24*time.Hour)
			if err != nil {
				logf("[funnel] warn: NVD CPE dict start=%d failed: %v", startIdx, err)
				break
			}
			if dm, derr := vuln.ParseNISTCPEDict(raw); derr == nil {
				for k, v := range dm {
					cpeDict[k] = v
				}
			}
			n, _ := ParseCPEListProducts(raw, agg)
			logf("[funnel] NVD CPE dict page %d (start=%d, cached=%v): parsed %d rows -> %d unique products",
				page+1, startIdx, cached, n, len(agg))
			if n == 0 {
				break
			}
			if !cached {
				select {
				case <-ctx.Done():
				case <-time.After(pace):
				}
			}
		}
	}

	// Populate backfill CPE dictionary from all collected candidates as well.
	for _, p := range agg {
		prodKey := strings.ReplaceAll(strings.ToLower(p.WFN.Product), "_", " ")
		if _, ok := cpeDict[prodKey]; !ok {
			cpeDict[prodKey] = p.CPE
		}
		vpKey := strings.ReplaceAll(strings.ToLower(p.WFN.Vendor+" "+p.WFN.Product), "_", " ")
		cpeDict[vpKey] = p.CPE
		if p.Title != "" {
			cpeDict[strings.ToLower(strings.TrimSpace(p.Title))] = p.CPE
		}
	}

	// Filter, score, and deduplicate against already-loaded rules.
	candidates := make([]CPEProduct, 0, len(agg))
	filteredNonNet := 0
	skippedExisting := 0
	for _, p := range agg {
		if !IsNetworkExposable(p.WFN, p.NetworkCVEs > 0, p.KEVCount) {
			filteredNonNet++
			continue
		}
		if !cfg.IncludeExisting && existingEng != nil {
			if existingEng.HasRuleForCPE(p.WFN) {
				skippedExisting++
				continue
			}
		}
		score := p.Score
		score += p.KEVCount * 1000
		if p.NetworkCVEs > 0 {
			score += 120 + minInt(p.NetworkCVEs*20, 400)
		}
		score += int(p.MaxCVSS * 15)
		if p.GitHubRepo != "" {
			score += 180
		}
		if p.DockerImage != "" {
			score += 120
		}
		if p.WFN.Part == "h" {
			score += 40
		}
		if containsAnyToken(p.WFN.Vendor+"_"+p.WFN.Product, networkPositiveTokens) {
			score += 60
		}
		p.Score = score
		candidates = append(candidates, *p)
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		return candidates[i].Key < candidates[j].Key
	})

	if cfg.MaxProducts > 0 && len(candidates) > cfg.MaxProducts {
		candidates = candidates[:cfg.MaxProducts]
	}

	logf("[funnel] funnel result: raw_unique=%d | filtered_non_network=%d | skipped_existing=%d | selected=%d",
		len(agg), filteredNonNet, skippedExisting, len(candidates))
	return candidates, cpeDict, nil
}

func fetchNVDWithRetry(ctx context.Context, client *http.Client, endpoint, apiKey, cachePath string, ttl time.Duration) ([]byte, bool, error) {
	if cachePath != "" {
		if st, err := os.Stat(cachePath); err == nil && time.Since(st.ModTime()) < ttl && st.Size() > 2 {
			if b, rerr := os.ReadFile(cachePath); rerr == nil {
				return b, true, nil
			}
		}
	}
	if client == nil {
		client = &http.Client{Timeout: 35 * time.Second}
	}
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, false, err
		}
		req.Header.Set("User-Agent", "CyberspaceScanner-CPECrawl/1.4")
		if strings.TrimSpace(apiKey) != "" {
			req.Header.Set("apiKey", strings.TrimSpace(apiKey))
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
		} else {
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, 64*1024*1024))
			_ = resp.Body.Close()
			if rerr == nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
				if cachePath != "" {
					_ = os.WriteFile(cachePath, body, 0o644)
				}
				return body, false, nil
			}
			lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, endpoint)
			if resp.StatusCode != 429 && resp.StatusCode < 500 {
				return nil, false, lastErr
			}
		}
		backoff := time.Duration(attempt+1) * 4 * time.Second
		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-time.After(backoff):
		}
	}
	return nil, false, lastErr
}

func fetchCachedHTTP(ctx context.Context, client *http.Client, endpoint, apiKey, cachePath string, ttl, timeout time.Duration) ([]byte, error) {
	if cachePath != "" {
		if st, err := os.Stat(cachePath); err == nil && time.Since(st.ModTime()) < ttl && st.Size() > 2 {
			if b, err := os.ReadFile(cachePath); err == nil {
				return b, nil
			}
		}
	}
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "CyberspaceScanner-CPECrawl/1.4")
	if apiKey != "" {
		req.Header.Set("apiKey", apiKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, endpoint)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return nil, err
	}
	if cachePath != "" {
		_ = os.WriteFile(cachePath, body, 0o644)
	}
	return body, nil
}

func cacheFilePath(dir, name string) string {
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	return strings.TrimRight(dir, "/") + "/" + name
}

func sliceContains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
