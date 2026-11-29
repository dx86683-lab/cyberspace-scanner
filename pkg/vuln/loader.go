package vuln

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// ExternalCVERule is the JSON/YAML schema for external CVE feeds (NVD 2.0 / OSV / CISA KEV / custom rules).
type ExternalCVERule struct {
	Product       string   `json:"product"`
	Part          string   `json:"part,omitempty"` // "a" | "o" | "h" (default "a")
	Vendor        string   `json:"vendor"`
	CPEProduct    string   `json:"cpe_product"`
	CVE           string   `json:"cve"`
	CVSS          float64  `json:"cvss"`
	Severity      string   `json:"severity"`
	MinVersion    string   `json:"min_version,omitempty"`
	MinExclusive  bool     `json:"min_exclusive,omitempty"`
	MaxVersion    string   `json:"max_version,omitempty"`
	MaxInclusive  bool     `json:"max_inclusive,omitempty"`
	ExcludeVers   []string `json:"exclude_versions,omitempty"`
	Summary       string   `json:"summary"`
	KEV           bool     `json:"kev,omitempty"`
	RansomwareUse bool     `json:"ransomware_use,omitempty"`
	CWE           string   `json:"cwe,omitempty"`
}

var (
	rulesMu      sync.RWMutex
	dynamicRules []cveRule
)

func activeCVERules() []cveRule {
	rulesMu.RLock()
	defer rulesMu.RUnlock()
	if len(dynamicRules) == 0 {
		return builtInCVERules
	}
	out := make([]cveRule, 0, len(builtInCVERules)+len(dynamicRules))
	out = append(out, builtInCVERules...)
	out = append(out, dynamicRules...)
	return out
}

// RegisterRules appends external CVE rules (deduplicated) to the runtime CVE matcher thread-safely.
func RegisterRules(rules []ExternalCVERule) int {
	if len(rules) == 0 {
		return 0
	}
	rulesMu.Lock()
	defer rulesMu.Unlock()

	existing := make(map[string]bool, len(builtInCVERules)+len(dynamicRules))
	for _, r := range builtInCVERules {
		existing[ruleDedupKey(r)] = true
	}
	for _, r := range dynamicRules {
		existing[ruleDedupKey(r)] = true
	}
	added := 0
	for _, er := range rules {
		pk := strings.ToLower(strings.TrimSpace(er.Product))
		cve := strings.ToUpper(strings.TrimSpace(er.CVE))
		if pk == "" || cve == "" {
			continue
		}
		sev := strings.ToLower(strings.TrimSpace(er.Severity))
		if sev == "" {
			switch {
			case er.CVSS >= 9.0:
				sev = "critical"
			case er.CVSS >= 7.0:
				sev = "high"
			case er.CVSS >= 4.0:
				sev = "medium"
			default:
				sev = "low"
			}
		}
		part := strings.ToLower(strings.TrimSpace(er.Part))
		if part != "a" && part != "o" && part != "h" {
			part = "a"
		}
		r := cveRule{
			productKey:    pk,
			cpePart:       part,
			cpeVendor:     strings.ToLower(strings.TrimSpace(er.Vendor)),
			cpeProduct:    strings.ToLower(strings.TrimSpace(er.CPEProduct)),
			cve:           cve,
			cvss:          er.CVSS,
			severity:      sev,
			minVer:        strings.TrimSpace(er.MinVersion),
			minExcl:       er.MinExclusive,
			maxVer:        strings.TrimSpace(er.MaxVersion),
			maxIncl:       er.MaxInclusive,
			excludeVers:   er.ExcludeVers,
			summary:       strings.TrimSpace(er.Summary),
			kev:           er.KEV,
			ransomwareUse: er.RansomwareUse,
			cwe:           strings.TrimSpace(er.CWE),
		}
		if er.KEV {
			RegisterKEV(KEVEntry{CVE: cve, RansomwareUse: er.RansomwareUse, CWE: r.cwe})
		}
		if r.cpeProduct == "" {
			r.cpeProduct = strings.ReplaceAll(pk, " ", "_")
		}
		if r.cpeVendor == "" {
			r.cpeVendor = r.cpeProduct
		}
		k := ruleDedupKey(r)
		if existing[k] {
			continue
		}
		existing[k] = true
		dynamicRules = append(dynamicRules, r)
		added++
	}
	return added
}

func ruleDedupKey(r cveRule) string {
	return r.productKey + "|" + r.cve + "|" + r.minVer + "|" + r.maxVer
}

// RuleCount returns the total number of built-in + loaded external CVE rules.
func RuleCount() int {
	rulesMu.RLock()
	n := len(builtInCVERules) + len(dynamicRules)
	rulesMu.RUnlock()
	return n
}

// LoadDir loads all .yaml, .yml, .json, and .jsonl CVE rule feeds from dirPath.
func LoadDir(dirPath string) (int, error) {
	info, err := os.Stat(dirPath)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	if !info.IsDir() {
		return LoadFile(dirPath)
	}
	total := 0
	err = filepath.Walk(dirPath, func(p string, fi os.FileInfo, werr error) error {
		if werr != nil || fi.IsDir() {
			return werr
		}
		switch strings.ToLower(filepath.Ext(p)) {
		case ".yaml", ".yml", ".json", ".jsonl":
			n, lerr := LoadFile(p)
			if lerr != nil {
				return lerr
			}
			total += n
		}
		return nil
	})
	return total, err
}

// LoadFile loads external CVE rules from a .yaml, .yml, .json, or .jsonl file.
func LoadFile(path string) (int, error) {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".json":
		raw, err := os.ReadFile(path)
		if err != nil {
			return 0, err
		}
		var list []ExternalCVERule
		if err := json.Unmarshal(raw, &list); err != nil {
			return 0, fmt.Errorf("vuln: parse %s: %w", path, err)
		}
		return RegisterRules(list), nil
	case ".jsonl":
		f, err := os.Open(path)
		if err != nil {
			return 0, err
		}
		defer func() { _ = f.Close() }()
		var list []ExternalCVERule
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var r ExternalCVERule
			if err := json.Unmarshal([]byte(line), &r); err == nil {
				list = append(list, r)
			}
		}
		return RegisterRules(list), sc.Err()
	case ".yaml", ".yml":
		list, err := parseSimpleVulnYAML(path)
		if err != nil {
			return 0, err
		}
		return RegisterRules(list), nil
	default:
		return 0, nil
	}
}

func parseSimpleVulnYAML(path string) ([]ExternalCVERule, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []ExternalCVERule
	var cur *ExternalCVERule
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "- ") {
			if cur != nil {
				out = append(out, *cur)
			}
			cur = &ExternalCVERule{}
			line = strings.TrimSpace(strings.TrimPrefix(line, "- "))
		}
		if cur == nil {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		switch k {
		case "product":
			cur.Product = v
		case "part":
			cur.Part = v
		case "vendor":
			cur.Vendor = v
		case "cpe_product":
			cur.CPEProduct = v
		case "cve":
			cur.CVE = v
		case "cvss":
			if fval, ferr := strconv.ParseFloat(v, 64); ferr == nil {
				cur.CVSS = fval
			}
		case "severity":
			cur.Severity = v
		case "min_version":
			cur.MinVersion = v
		case "min_exclusive":
			cur.MinExclusive = strings.EqualFold(v, "true")
		case "max_version":
			cur.MaxVersion = v
		case "max_inclusive":
			cur.MaxInclusive = strings.EqualFold(v, "true")
		case "exclude_versions":
			trimmed := strings.Trim(v, "[]")
			for _, part := range strings.Split(trimmed, ",") {
				if p := strings.Trim(strings.TrimSpace(part), `"'`); p != "" {
					cur.ExcludeVers = append(cur.ExcludeVers, p)
				}
			}
		case "summary":
			cur.Summary = v
		case "kev":
			cur.KEV = strings.EqualFold(v, "true")
		case "ransomware_use":
			cur.RansomwareUse = strings.EqualFold(v, "true")
		case "cwe":
			cur.CWE = v
		}
	}
	if cur != nil {
		out = append(out, *cur)
	}
	return out, sc.Err()
}
