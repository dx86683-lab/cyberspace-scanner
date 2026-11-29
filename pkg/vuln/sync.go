package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultCISAKEVURL is the official CISA Known Exploited Vulnerabilities JSON catalog endpoint.
const DefaultCISAKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// KEVEntry records CISA KEV priority metadata for a CVE ID.
type KEVEntry struct {
	CVE           string `json:"cve"`
	Vendor        string `json:"vendor,omitempty"`
	Product       string `json:"product,omitempty"`
	Name          string `json:"name,omitempty"`
	DateAdded     string `json:"date_added,omitempty"`
	DueDate       string `json:"due_date,omitempty"`
	RansomwareUse bool   `json:"ransomware_use,omitempty"`
	CWE           string `json:"cwe,omitempty"`
}

var (
	kevMu       sync.RWMutex
	kevRegistry = make(map[string]KEVEntry)
)

// RegisterKEV records or merges a CVE in the runtime CISA KEV overlay map so any built-in or external
// CVE rule matching that CVE ID is automatically prioritized with KEV=true without losing rich fields.
func RegisterKEV(entry KEVEntry) {
	cve := strings.ToUpper(strings.TrimSpace(entry.CVE))
	if cve == "" {
		return
	}
	entry.CVE = cve
	kevMu.Lock()
	if prev, ok := kevRegistry[cve]; ok {
		if entry.Vendor == "" {
			entry.Vendor = prev.Vendor
		}
		if entry.Product == "" {
			entry.Product = prev.Product
		}
		if entry.Name == "" {
			entry.Name = prev.Name
		}
		if entry.DateAdded == "" {
			entry.DateAdded = prev.DateAdded
		}
		if entry.DueDate == "" {
			entry.DueDate = prev.DueDate
		}
		if !entry.RansomwareUse {
			entry.RansomwareUse = prev.RansomwareUse
		}
		if entry.CWE == "" {
			entry.CWE = prev.CWE
		}
	}
	kevRegistry[cve] = entry
	kevMu.Unlock()
}

// LookupKEV checks whether cveID is present in the runtime CISA KEV overlay registry.
func LookupKEV(cveID string) (KEVEntry, bool) {
	kevMu.RLock()
	e, ok := kevRegistry[strings.ToUpper(strings.TrimSpace(cveID))]
	kevMu.RUnlock()
	return e, ok
}

// KEVCount returns the number of CISA KEV entries currently loaded in the overlay registry.
func KEVCount() int {
	kevMu.RLock()
	n := len(kevRegistry)
	kevMu.RUnlock()
	return n
}

type cisaKEVCatalog struct {
	CatalogVersion  string `json:"catalogVersion"`
	DateReleased    string `json:"dateReleased"`
	Count           int    `json:"count"`
	Vulnerabilities []struct {
		CVEID                      string   `json:"cveID"`
		VendorProject              string   `json:"vendorProject"`
		Product                    string   `json:"product"`
		VulnerabilityName          string   `json:"vulnerabilityName"`
		DateAdded                  string   `json:"dateAdded"`
		ShortDescription           string   `json:"shortDescription"`
		DueDate                    string   `json:"dueDate"`
		KnownRansomwareCampaignUse string   `json:"knownRansomwareCampaignUse"`
		CWEs                       []string `json:"cwes"`
	} `json:"vulnerabilities"`
}

// ParseCISAKEV parses an official CISA Known Exploited Vulnerabilities JSON catalog into
// runtime KEVEntry records and normalized ExternalCVERule entries (for products with CPE mappings).
func ParseCISAKEV(data []byte) ([]KEVEntry, []ExternalCVERule, error) {
	var cat cisaKEVCatalog
	if err := json.Unmarshal(data, &cat); err != nil {
		return nil, nil, fmt.Errorf("parse CISA KEV JSON: %w", err)
	}
	entries := make([]KEVEntry, 0, len(cat.Vulnerabilities))
	var rules []ExternalCVERule
	for _, v := range cat.Vulnerabilities {
		cve := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if cve == "" {
			continue
		}
		ransom := strings.EqualFold(strings.TrimSpace(v.KnownRansomwareCampaignUse), "Known")
		cwe := ""
		if len(v.CWEs) > 0 {
			cwe = strings.TrimSpace(v.CWEs[0])
		}
		ent := KEVEntry{
			CVE:           cve,
			Vendor:        strings.TrimSpace(v.VendorProject),
			Product:       strings.TrimSpace(v.Product),
			Name:          strings.TrimSpace(v.VulnerabilityName),
			DateAdded:     strings.TrimSpace(v.DateAdded),
			DueDate:       strings.TrimSpace(v.DueDate),
			RansomwareUse: ransom,
			CWE:           cwe,
		}
		entries = append(entries, ent)
		RegisterKEV(ent)

		// Also emit an enriched overlay rule if this CVE matches a known software product key.
		summary := strings.TrimSpace(v.VulnerabilityName)
		if summary == "" {
			summary = strings.TrimSpace(v.ShortDescription)
		}
		if len(summary) > 180 {
			summary = summary[:180]
		}
		if prod := strings.ToLower(strings.TrimSpace(v.Product)); prod != "" {
			rules = append(rules, ExternalCVERule{
				Product:       prod,
				Vendor:        strings.ToLower(strings.TrimSpace(v.VendorProject)),
				CPEProduct:    strings.ReplaceAll(prod, " ", "_"),
				CVE:           cve,
				CVSS:          9.0,
				Severity:      "critical",
				Summary:       summary,
				KEV:           true,
				RansomwareUse: ransom,
				CWE:           cwe,
			})
		}
	}
	return entries, rules, nil
}

type osvAdvisory struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Summary  string   `json:"summary"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced string `json:"introduced,omitempty"`
				Fixed      string `json:"fixed,omitempty"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// ParseOSVAdvisories parses a single OSV JSON object or a JSON array of OSV advisories into
// SemVer-ranged ExternalCVERules compatible with templates/vulns/*.yaml.
func ParseOSVAdvisories(data []byte) ([]ExternalCVERule, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, nil
	}
	var list []osvAdvisory
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
			return nil, fmt.Errorf("parse OSV JSON array: %w", err)
		}
	} else {
		var single osvAdvisory
		if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
			return nil, fmt.Errorf("parse OSV JSON object: %w", err)
		}
		list = append(list, single)
	}

	var out []ExternalCVERule
	for _, adv := range list {
		cve := ""
		if strings.HasPrefix(strings.ToUpper(adv.ID), "CVE-") {
			cve = strings.ToUpper(adv.ID)
		} else {
			for _, al := range adv.Aliases {
				if strings.HasPrefix(strings.ToUpper(al), "CVE-") {
					cve = strings.ToUpper(al)
					break
				}
			}
		}
		if cve == "" {
			cve = strings.ToUpper(strings.TrimSpace(adv.ID))
		}
		if cve == "" {
			continue
		}
		ke, isKEV := LookupKEV(cve)
		for _, aff := range adv.Affected {
			prod := strings.ToLower(strings.TrimSpace(aff.Package.Name))
			if prod == "" {
				continue
			}
			for _, rg := range aff.Ranges {
				var curMin string
				for _, ev := range rg.Events {
					if ev.Introduced != "" {
						if ev.Introduced == "0" {
							curMin = ""
						} else {
							curMin = ev.Introduced
						}
					}
					if ev.Fixed != "" {
						out = append(out, ExternalCVERule{
							Product:       prod,
							Vendor:        strings.ToLower(strings.TrimSpace(aff.Package.Ecosystem)),
							CPEProduct:    strings.ReplaceAll(prod, "/", "_"),
							CVE:           cve,
							CVSS:          7.5,
							Severity:      "high",
							MinVersion:    curMin,
							MaxVersion:    ev.Fixed,
							Summary:       strings.TrimSpace(adv.Summary),
							KEV:           isKEV,
							RansomwareUse: ke.RansomwareUse,
							CWE:           ke.CWE,
						})
						curMin = ""
					}
				}
			}
		}
	}
	return out, nil
}

// SyncConfig controls pure-Go defensive vulnerability intelligence synchronization (CISA KEV / OSV / NVD 2.0).
type SyncConfig struct {
	KEVURL    string
	KEVFile   string
	OSVFile   string
	NVDURL    string
	NVDFile   string
	NVDAPIKey string
	OutPath   string
	Timeout   time.Duration
}

// SyncReport summarizes synced KEV/OSV/NVD intelligence records.
type SyncReport struct {
	KEVEntries   int
	OSVRules     int
	NVDRules     int
	WrittenRules int
	OutPath      string
}

// SyncFeeds fetches (or reads offline for air-gapped intranets) CISA KEV and OSV JSON feeds,
// registers KEV metadata, and writes normalized SemVer-ready YAML to OutPath.
func SyncFeeds(ctx context.Context, cfg SyncConfig) (*SyncReport, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 20 * time.Second
	}
	rep := &SyncReport{OutPath: cfg.OutPath}
	var allRules []ExternalCVERule

	// 1. Load CISA KEV from offline file or official HTTPS endpoint.
	var kevBytes []byte
	var err error
	if strings.TrimSpace(cfg.KEVFile) != "" {
		kevBytes, err = os.ReadFile(cfg.KEVFile)
		if err != nil {
			return nil, fmt.Errorf("read --kev-file %s: %w", cfg.KEVFile, err)
		}
	} else if strings.TrimSpace(cfg.KEVURL) != "" {
		kevBytes, err = fetchFeedBytes(ctx, cfg.KEVURL, cfg.Timeout)
		if err != nil {
			return nil, fmt.Errorf("fetch KEV %s: %w", cfg.KEVURL, err)
		}
	}
	if len(kevBytes) > 0 {
		ents, _, perr := ParseCISAKEV(kevBytes)
		if perr != nil {
			return nil, perr
		}
		rep.KEVEntries = len(ents)
		// Emit KEV-tagged overlay entries for all CVEs matching active rules so KEV flags persist across restarts.
		for _, r := range activeCVERules() {
			if ke, ok := LookupKEV(r.cve); ok {
				allRules = append(allRules, ExternalCVERule{
					Product:       r.productKey,
					Vendor:        r.cpeVendor,
					CPEProduct:    r.cpeProduct,
					CVE:           r.cve,
					CVSS:          r.cvss,
					Severity:      r.severity,
					MinVersion:    r.minVer,
					MaxVersion:    r.maxVer,
					ExcludeVers:   r.excludeVers,
					Summary:       r.summary,
					KEV:           true,
					RansomwareUse: ke.RansomwareUse,
					CWE:           ke.CWE,
				})
			}
		}
	}

	// 2. Load OSV JSON advisory feed (exact SemVer introduced..fixed ranges).
	if strings.TrimSpace(cfg.OSVFile) != "" {
		raw, rerr := os.ReadFile(cfg.OSVFile)
		if rerr != nil {
			return nil, fmt.Errorf("read --osv-file %s: %w", cfg.OSVFile, rerr)
		}
		osvRules, perr := ParseOSVAdvisories(raw)
		if perr != nil {
			return nil, perr
		}
		rep.OSVRules = len(osvRules)
		allRules = append(allRules, osvRules...)
	}

	// 3. Load NIST NVD API 2.0 CVE+CPE feed (offline file or live NVD 2.0 HTTPS query).
	var nvdBytes []byte
	if strings.TrimSpace(cfg.NVDFile) != "" {
		nvdBytes, err = os.ReadFile(cfg.NVDFile)
		if err != nil {
			return nil, fmt.Errorf("read --nvd-file %s: %w", cfg.NVDFile, err)
		}
	} else if strings.TrimSpace(cfg.NVDURL) != "" {
		nvdBytes, err = FetchNVDCVE20(ctx, cfg.NVDURL, cfg.NVDAPIKey, cfg.Timeout)
		if err != nil {
			return nil, fmt.Errorf("fetch NVD 2.0 %s: %w", cfg.NVDURL, err)
		}
	}
	if len(nvdBytes) > 0 {
		nvdRules, perr := ParseNVDCVE20(nvdBytes)
		if perr != nil {
			return nil, perr
		}
		rep.NVDRules = len(nvdRules)
		allRules = append(allRules, nvdRules...)
	}

	// Deduplicate deterministically and write clean YAML.
	deduped := dedupExternalRules(allRules)
	rep.WrittenRules = len(deduped)
	if strings.TrimSpace(cfg.OutPath) != "" {
		if err := WriteRulesYAML(cfg.OutPath, deduped); err != nil {
			return nil, err
		}
	}
	RegisterRules(deduped)
	return rep, nil
}

func fetchFeedBytes(ctx context.Context, rawURL string, timeout time.Duration) ([]byte, error) {
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "CyberspaceScanner-VulnSync/1.3")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	// Cap download at 32 MiB to prevent unbounded memory consumption.
	return io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
}

func dedupExternalRules(in []ExternalCVERule) []ExternalCVERule {
	seen := make(map[string]bool, len(in))
	out := make([]ExternalCVERule, 0, len(in))
	for _, r := range in {
		k := strings.ToLower(r.Product) + "|" + strings.ToUpper(r.CVE) + "|" + r.MinVersion + "|" + r.MaxVersion
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CVE != out[j].CVE {
			return out[i].CVE < out[j].CVE
		}
		return out[i].Product < out[j].Product
	})
	return out
}

// WriteRulesYAML serializes ExternalCVERules atomically into templates/vulns/-compatible YAML.
func WriteRulesYAML(outPath string, rules []ExternalCVERule) error {
	var sb strings.Builder
	sb.WriteString("# Auto-synced CISA KEV / OSV Vulnerability Intelligence Feed\n")
	sb.WriteString("# Generated at: " + time.Now().UTC().Format(time.RFC3339) + "\n\n")
	for _, r := range rules {
		fmt.Fprintf(&sb, "- product: %s\n", yamlClean(r.Product))
		if r.Part != "" && r.Part != "a" {
			fmt.Fprintf(&sb, "  part: %s\n", yamlClean(r.Part))
		}
		if r.Vendor != "" {
			fmt.Fprintf(&sb, "  vendor: %s\n", yamlClean(r.Vendor))
		}
		if r.CPEProduct != "" {
			fmt.Fprintf(&sb, "  cpe_product: %s\n", yamlClean(r.CPEProduct))
		}
		fmt.Fprintf(&sb, "  cve: %s\n", yamlClean(r.CVE))
		fmt.Fprintf(&sb, "  cvss: %.1f\n", r.CVSS)
		if r.Severity != "" {
			fmt.Fprintf(&sb, "  severity: %s\n", yamlClean(r.Severity))
		}
		if r.MinVersion != "" {
			fmt.Fprintf(&sb, "  min_version: %q\n", r.MinVersion)
			if r.MinExclusive {
				sb.WriteString("  min_exclusive: true\n")
			}
		}
		if r.MaxVersion != "" {
			fmt.Fprintf(&sb, "  max_version: %q\n", r.MaxVersion)
			if r.MaxInclusive {
				sb.WriteString("  max_inclusive: true\n")
			}
		}
		if r.KEV {
			sb.WriteString("  kev: true\n")
		}
		if r.RansomwareUse {
			sb.WriteString("  ransomware_use: true\n")
		}
		if r.CWE != "" {
			fmt.Fprintf(&sb, "  cwe: %s\n", yamlClean(r.CWE))
		}
		if r.Summary != "" {
			fmt.Fprintf(&sb, "  summary: %q\n", strings.ReplaceAll(r.Summary, "\n", " "))
		}
		sb.WriteByte('\n')
	}
	dir := filepath.Dir(outPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	tmp := outPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(sb.String()), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, outPath)
}

func yamlClean(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(s), "\r", ""), "\n", " ")
	if strings.ContainsAny(s, ":#\"'") {
		return fmt.Sprintf("%q", s)
	}
	return s
}
