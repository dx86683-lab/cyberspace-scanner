package vuln

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// ExternalCVERule is the JSON/YAML schema for external CVE feeds (NVD 2.0 / OSV / CISA KEV / custom rules).
type ExternalCVERule struct {
	Product       string   `json:"product" yaml:"product"`
	Part          string   `json:"part,omitempty" yaml:"part,omitempty"` // "a" | "o" | "h" (default "a")
	Vendor        string   `json:"vendor" yaml:"vendor,omitempty"`
	CPEProduct    string   `json:"cpe_product" yaml:"cpe_product,omitempty"`
	CVE           string   `json:"cve" yaml:"cve"`
	CVSS          float64  `json:"cvss" yaml:"cvss"`
	Severity      string   `json:"severity" yaml:"severity,omitempty"`
	MinVersion    string   `json:"min_version,omitempty" yaml:"min_version,omitempty"`
	MinExclusive  bool     `json:"min_exclusive,omitempty" yaml:"min_exclusive,omitempty"`
	MaxVersion    string   `json:"max_version,omitempty" yaml:"max_version,omitempty"`
	MaxInclusive  bool     `json:"max_inclusive,omitempty" yaml:"max_inclusive,omitempty"`
	ExcludeVers   []string `json:"exclude_versions,omitempty" yaml:"exclude_versions,omitempty"`
	Summary       string   `json:"summary" yaml:"summary,omitempty"`
	KEV           bool     `json:"kev,omitempty" yaml:"kev,omitempty"`
	RansomwareUse bool     `json:"ransomware_use,omitempty" yaml:"ransomware_use,omitempty"`
	CWE           string   `json:"cwe,omitempty" yaml:"cwe,omitempty"`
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
	return fmt.Sprintf("%s|%s|%s|%s|%s|%s|%t|%s|%t|%s",
		r.cpePart, r.cpeVendor, r.cpeProduct, r.productKey, r.cve,
		r.minVer, r.minExcl, r.maxVer, r.maxIncl, strings.Join(r.excludeVers, ","))
}

// RuleCount returns the total number of built-in + loaded external CVE rules.
func RuleCount() int {
	rulesMu.RLock()
	n := len(builtInCVERules) + len(dynamicRules)
	rulesMu.RUnlock()
	return n
}

// LoadDir loads all .yaml, .yml, .json, and .jsonl CVE rule feeds from dirPath atomically:
// if any file fails to parse or read, zero rules from the directory are registered.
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
	var all []ExternalCVERule
	err = filepath.Walk(dirPath, func(p string, fi os.FileInfo, werr error) error {
		if werr != nil || fi.IsDir() {
			return werr
		}
		switch strings.ToLower(filepath.Ext(p)) {
		case ".yaml", ".yml", ".json", ".jsonl":
			list, lerr := parseRuleFile(p)
			if lerr != nil {
				return lerr
			}
			all = append(all, list...)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return RegisterRules(all), nil
}

const maxVulnJSONLLineBytes = 64 * 1024 * 1024 // 64 MiB cap per JSONL advisory record

// LoadFile loads external CVE rules from a .yaml, .yml, .json, or .jsonl file atomically:
// if parsing or reading fails, zero rules from the file are registered.
func LoadFile(path string) (int, error) {
	list, err := parseRuleFile(path)
	if err != nil {
		return 0, err
	}
	return RegisterRules(list), nil
}

func parseRuleFile(path string) ([]ExternalCVERule, error) {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".json":
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var list []ExternalCVERule
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("vuln: parse %s: %w", path, err)
		}
		return list, nil
	case ".jsonl":
		return parseJSONLRules(path)
	case ".yaml", ".yml":
		return parseSimpleVulnYAML(path)
	default:
		return nil, nil
	}
}

func parseJSONLRules(path string) ([]ExternalCVERule, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	br := bufio.NewReaderSize(f, 64*1024)
	var list []ExternalCVERule
	var acc []byte
	lineNo := 0
	for {
		frag, rerr := br.ReadSlice('\n')
		if errors.Is(rerr, bufio.ErrBufferFull) {
			if len(acc)+len(frag) > maxVulnJSONLLineBytes {
				return nil, fmt.Errorf("vuln: parse %s:%d: JSONL record exceeds 64 MiB limit", path, lineNo+1)
			}
			acc = append(acc, frag...)
			continue
		}
		var rawLine []byte
		if len(acc) > 0 {
			if len(acc)+len(frag) > maxVulnJSONLLineBytes {
				return nil, fmt.Errorf("vuln: parse %s:%d: JSONL record exceeds 64 MiB limit", path, lineNo+1)
			}
			acc = append(acc, frag...)
			rawLine = acc
		} else {
			rawLine = frag
		}
		if len(rawLine) > 0 {
			lineNo++
			trimmed := bytes.TrimSpace(rawLine)
			if len(trimmed) > 0 {
				var r ExternalCVERule
				if err := json.Unmarshal(trimmed, &r); err != nil {
					return nil, fmt.Errorf("vuln: parse %s:%d: %w", path, lineNo, err)
				}
				list = append(list, r)
			}
		}
		acc = acc[:0]
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return list, nil
			}
			return nil, fmt.Errorf("vuln: read %s:%d: %w", path, lineNo+1, rerr)
		}
	}
}

func lowercaseVulnYAMLKeys(n *yaml.Node) {
	if n == nil {
		return
	}
	switch n.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, c := range n.Content {
			lowercaseVulnYAMLKeys(c)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Kind == yaml.ScalarNode {
				n.Content[i].Value = strings.ToLower(strings.TrimSpace(n.Content[i].Value))
			}
			lowercaseVulnYAMLKeys(n.Content[i+1])
		}
	}
}

func parseSimpleVulnYAML(path string) ([]ExternalCVERule, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))

	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var out []ExternalCVERule
	for {
		var node yaml.Node
		if err := dec.Decode(&node); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("vuln: decode %s: %w", path, err)
		}
		if node.Kind == 0 || (node.Kind == yaml.DocumentNode && len(node.Content) == 1 && node.Content[0].Tag == "!!null") {
			continue
		}
		lowercaseVulnYAMLKeys(&node)
		normBytes, err := yaml.Marshal(&node)
		if err != nil {
			return nil, fmt.Errorf("vuln: normalize %s: %w", path, err)
		}
		strictDec := yaml.NewDecoder(bytes.NewReader(normBytes))
		strictDec.KnownFields(true)
		var docRules []ExternalCVERule
		if err := strictDec.Decode(&docRules); err != nil {
			return nil, fmt.Errorf("vuln: decode rules in %s: %w", path, err)
		}
		out = append(out, docRules...)
	}
	return out, nil
}
