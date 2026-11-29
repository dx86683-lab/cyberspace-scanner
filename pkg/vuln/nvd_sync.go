package vuln

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/cpe"
)

// DefaultNVDCVEAPIURL is the official NIST NVD API 2.0 CVE endpoint.
const DefaultNVDCVEAPIURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

// DefaultNVDCPEAPIURL is the official NIST NVD API 2.0 CPE Dictionary endpoint.
const DefaultNVDCPEAPIURL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"

type nvdCVE20Response struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				CVSSMetricV31 []struct {
					CVSSData struct {
						BaseScore    float64 `json:"baseScore"`
						BaseSeverity string  `json:"baseSeverity"`
					} `json:"cvssData"`
				} `json:"cvssMetricV31"`
				CVSSMetricV30 []struct {
					CVSSData struct {
						BaseScore    float64 `json:"baseScore"`
						BaseSeverity string  `json:"baseSeverity"`
					} `json:"cvssData"`
				} `json:"cvssMetricV30"`
				CVSSMetricV2 []struct {
					BaseSeverity string `json:"baseSeverity"`
					CVSSData     struct {
						BaseScore float64 `json:"baseScore"`
					} `json:"cvssData"`
				} `json:"cvssMetricV2"`
			} `json:"metrics"`
			Weaknesses []struct {
				Description []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"description"`
			} `json:"weaknesses"`
			Configurations []struct {
				Nodes []struct {
					CPEMatch []struct {
						Vulnerable            bool   `json:"vulnerable"`
						Criteria              string `json:"criteria"`
						VersionStartIncluding string `json:"versionStartIncluding,omitempty"`
						VersionStartExcluding string `json:"versionStartExcluding,omitempty"`
						VersionEndIncluding   string `json:"versionEndIncluding,omitempty"`
						VersionEndExcluding   string `json:"versionEndExcluding,omitempty"`
					} `json:"cpeMatch"`
				} `json:"nodes"`
			} `json:"configurations"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

// ParseNVDCVE20 converts an official NIST NVD API 2.0 JSON payload into ExternalCVERules
// preserving exact CPE 2.3 part/vendor/product, versionStart/End boundaries, CVSS v3.1/v3.0/v2,
// CWE, and automatic CISA KEV overlay prioritization.
func ParseNVDCVE20(data []byte) ([]ExternalCVERule, error) {
	var resp nvdCVE20Response
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parse NVD 2.0 CVE JSON: %w", err)
	}
	var out []ExternalCVERule
	for _, item := range resp.Vulnerabilities {
		c := item.CVE
		cveID := strings.ToUpper(strings.TrimSpace(c.ID))
		if cveID == "" {
			continue
		}
		summary := ""
		for _, d := range c.Descriptions {
			if strings.EqualFold(d.Lang, "en") {
				summary = strings.TrimSpace(d.Value)
				break
			}
		}
		if len(summary) > 220 {
			summary = summary[:220]
		}
		var cvss float64
		var sev string
		switch {
		case len(c.Metrics.CVSSMetricV31) > 0:
			cvss = c.Metrics.CVSSMetricV31[0].CVSSData.BaseScore
			sev = strings.ToLower(c.Metrics.CVSSMetricV31[0].CVSSData.BaseSeverity)
		case len(c.Metrics.CVSSMetricV30) > 0:
			cvss = c.Metrics.CVSSMetricV30[0].CVSSData.BaseScore
			sev = strings.ToLower(c.Metrics.CVSSMetricV30[0].CVSSData.BaseSeverity)
		case len(c.Metrics.CVSSMetricV2) > 0:
			cvss = c.Metrics.CVSSMetricV2[0].CVSSData.BaseScore
			sev = strings.ToLower(c.Metrics.CVSSMetricV2[0].BaseSeverity)
		}
		cwe := ""
		for _, w := range c.Weaknesses {
			for _, desc := range w.Description {
				if strings.HasPrefix(desc.Value, "CWE-") {
					cwe = desc.Value
					break
				}
			}
			if cwe != "" {
				break
			}
		}
		ke, isKEV := LookupKEV(cveID)
		if cwe == "" && ke.CWE != "" {
			cwe = ke.CWE
		}

		for _, cfg := range c.Configurations {
			for _, node := range cfg.Nodes {
				for _, cm := range node.CPEMatch {
					if !cm.Vulnerable {
						continue
					}
					wfn, err := cpe.Parse(cm.Criteria)
					if err != nil || wfn.Product == "" || wfn.Product == "*" {
						continue
					}
					minV, minEx := cm.VersionStartIncluding, false
					if minV == "" && cm.VersionStartExcluding != "" {
						minV, minEx = cm.VersionStartExcluding, true
					}
					maxV, maxIn := cm.VersionEndExcluding, false
					if maxV == "" && cm.VersionEndIncluding != "" {
						maxV, maxIn = cm.VersionEndIncluding, true
					}
					// If an exact single version is pinned in criteria with no range, bind [ver, ver] inclusive.
					if minV == "" && maxV == "" && wfn.Version != "" && wfn.Version != "*" && wfn.Version != "-" {
						minV = wfn.Version
						maxV = wfn.Version
						maxIn = true
					}
					out = append(out, ExternalCVERule{
						Product:       strings.ReplaceAll(wfn.Product, "_", " "),
						Part:          wfn.Part,
						Vendor:        wfn.Vendor,
						CPEProduct:    wfn.Product,
						CVE:           cveID,
						CVSS:          cvss,
						Severity:      sev,
						MinVersion:    minV,
						MinExclusive:  minEx,
						MaxVersion:    maxV,
						MaxInclusive:  maxIn,
						Summary:       summary,
						KEV:           isKEV,
						RansomwareUse: ke.RansomwareUse,
						CWE:           cwe,
					})
				}
			}
		}
	}
	return out, nil
}

// FetchNVDCVE20 fetches NVD API 2.0 JSON with optional NIST apiKey header.
func FetchNVDCVE20(ctx context.Context, rawURL, apiKey string, timeout time.Duration) ([]byte, error) {
	if timeout <= 0 {
		timeout = 25 * time.Second
	}
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "CyberspaceScanner-NVDSync/1.3")
	if strings.TrimSpace(apiKey) != "" {
		req.Header.Set("apiKey", strings.TrimSpace(apiKey))
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("NVD API HTTP %d from %s", resp.StatusCode, rawURL)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64*1024*1024))
}

type nvdCPE20Response struct {
	Products []struct {
		CPE struct {
			Deprecated bool   `json:"deprecated"`
			CPEName    string `json:"cpeName"`
			Titles     []struct {
				Title string `json:"title"`
				Lang  string `json:"lang"`
			} `json:"titles"`
		} `json:"cpe"`
	} `json:"products"`
}

// ParseNISTCPEDict parses an official NVD CPE 2.0 JSON payload (or newline-delimited CPE 2.3 URIs)
// into a normalized lookup map: lowercase product/title -> canonical wildcard CPE 2.3 template.
func ParseNISTCPEDict(data []byte) (map[string]string, error) {
	out := make(map[string]string)
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return out, nil
	}
	if strings.HasPrefix(trimmed, "{") {
		var resp nvdCPE20Response
		if err := json.Unmarshal([]byte(trimmed), &resp); err != nil {
			return nil, fmt.Errorf("parse NVD CPE 2.0 JSON: %w", err)
		}
		for _, p := range resp.Products {
			if p.CPE.Deprecated {
				continue
			}
			w, err := cpe.Parse(p.CPE.CPEName)
			if err != nil || w.Product == "" || w.Product == "*" {
				continue
			}
			tpl := cpe.Build(w.Part, w.Vendor, w.Product, "*")
			prodKey := strings.ReplaceAll(strings.ToLower(w.Product), "_", " ")
			if _, exists := out[prodKey]; !exists {
				out[prodKey] = tpl
			}
			if w.Vendor != "" && w.Vendor != "*" {
				vpKey := strings.ReplaceAll(strings.ToLower(w.Vendor+" "+w.Product), "_", " ")
				out[vpKey] = tpl
			}
			for _, t := range p.CPE.Titles {
				if strings.EqualFold(t.Lang, "en") {
					tk := strings.ToLower(strings.TrimSpace(t.Title))
					if tk != "" {
						out[tk] = tpl
					}
				}
			}
		}
		return out, nil
	}

	// Plain-text / JSONL fallback: one cpe:2.3:... URI per line
	sc := bufio.NewScanner(strings.NewReader(trimmed))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		w, err := cpe.Parse(line)
		if err != nil || w.Product == "" || w.Product == "*" {
			continue
		}
		tpl := cpe.Build(w.Part, w.Vendor, w.Product, "*")
		prodKey := strings.ReplaceAll(strings.ToLower(w.Product), "_", " ")
		if _, exists := out[prodKey]; !exists {
			out[prodKey] = tpl
		}
		if w.Vendor != "" && w.Vendor != "*" {
			vpKey := strings.ReplaceAll(strings.ToLower(w.Vendor+" "+w.Product), "_", " ")
			out[vpKey] = tpl
		}
	}
	return out, sc.Err()
}

// BackfillFingerprintsWithCPE enriches a JSONL fingerprint rule file (e.g. oss_community.jsonl)
// with canonical CPE 2.3 templates from cpeDict using exact normalized product / vendor+product lookup.
func BackfillFingerprintsWithCPE(inPath, outPath string, cpeDict map[string]string) (total int, enriched int, err error) {
	if len(cpeDict) == 0 {
		return 0, 0, fmt.Errorf("empty CPE dictionary")
	}
	in, err := os.Open(inPath)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = in.Close() }()

	tmp := outPath + ".tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return 0, 0, err
	}
	bw := bufio.NewWriter(out)

	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		total++
		var obj map[string]any
		if uerr := json.Unmarshal([]byte(line), &obj); uerr != nil {
			_, _ = bw.WriteString(line + "\n")
			continue
		}
		if curCPE, _ := obj["cpe"].(string); strings.TrimSpace(curCPE) == "" {
			prod, _ := obj["product"].(string)
			vend, _ := obj["vendor"].(string)
			lp := strings.ToLower(strings.TrimSpace(prod))
			lv := strings.ToLower(strings.TrimSpace(vend))
			var found string
			if lv != "" && lp != "" {
				found = cpeDict[lv+" "+lp]
			}
			if found == "" && lp != "" {
				found = cpeDict[lp]
			}
			if found != "" {
				obj["cpe"] = found
				enriched++
				if b, merr := json.Marshal(obj); merr == nil {
					_, _ = bw.Write(b)
					_ = bw.WriteByte('\n')
					continue
				}
			}
		}
		_, _ = bw.WriteString(line + "\n")
	}
	if serr := sc.Err(); serr != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return total, enriched, serr
	}
	if ferr := bw.Flush(); ferr != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return total, enriched, ferr
	}
	_ = out.Close()
	if rerr := os.Rename(tmp, outPath); rerr != nil {
		return total, enriched, rerr
	}
	return total, enriched, nil
}
