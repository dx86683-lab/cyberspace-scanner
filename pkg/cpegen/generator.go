// Package cpegen implements both interactive single-CPE fingerprint synthesis (Lookup/Generate)
// and the automated batch CPE Fingerprint Factory (RunCrawlPipeline):
//   - Stage 1 (funnel.go): CISA KEV + NVD API 2.0 AV:N filtering & priority ranking
//   - Stage 2 (miners.go): Cascading GitHub/Raw static mining (2A), loopback Docker sandbox (2B),
//     and dual-protocol Vertex AI Express / OpenAI / DeepSeek extraction with prefix caching & circuit breaker (2C)
//   - Stage 3 (fp_gate.go): Negative Corpus False-Positive Gate enforcing RE2 safety and <=0.1% FP rate.
package cpegen

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/cpe"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/vuln"
)

// LookupResult aggregates everything known about a CPE 2.3 across local rules, CVE/KEV feeds,
// live scanned corpus assets, and optional NIST NVD API 2.0 metadata.
type LookupResult struct {
	CPE            string               `json:"cpe"`
	WFN            cpe.WFN              `json:"wfn"`
	DisplayName    string               `json:"display_name"`
	OfficialTitles []string             `json:"official_titles,omitempty"`
	References     []string             `json:"references,omitempty"`
	ExistingRules  []dsl.Rule           `json:"existing_rules,omitempty"`
	KnownCVEs      []schema.VulnMatch   `json:"known_cves,omitempty"`
	KEVCount       int                  `json:"kev_count"`
	MatchedAssets  int                  `json:"matched_assets"`
	NVDFetched     bool                 `json:"nvd_fetched,omitempty"`
}

// GenerateRequest describes inputs for synthesizing a CFS YAML fingerprint rule from a CPE 2.3.
type GenerateRequest struct {
	CPE           string               `json:"cpe"`
	Protocol      string               `json:"protocol,omitempty"`       // optional override ("http"|"ssh"|"mysql"|...)
	SampleURL     string               `json:"sample_url,omitempty"`     // optional read-only HTTP target to mine live headers/title/cookies
	SampleServer  string               `json:"sample_server,omitempty"`  // optional observed HTTP Server header
	SampleTitle   string               `json:"sample_title,omitempty"`   // optional observed HTML <title>
	SampleHeaders map[string]string    `json:"sample_headers,omitempty"` // optional observed HTTP headers
	SampleBody    string               `json:"sample_body,omitempty"`    // optional observed HTML snippet
	SampleBanner  string               `json:"sample_banner,omitempty"`  // optional observed raw TCP/UDP banner
	CorpusAssets  []schema.AssetRecord `json:"-"`                        // optional live corpus assets matching this CPE
	OnlineNVD     bool                 `json:"online_nvd,omitempty"`     // optionally query NIST NVD API 2.0
	NVDAPIKey     string               `json:"-"`
	AllowPrivate  bool                 `json:"-"` // allow sample_url on loopback/private (for intranet / tests)
}

// GenerateResult returns the full CPE lookup intelligence, synthesized CFS rule, validation result,
// and drop-in YAML ready for templates/fingerprints/.
type GenerateResult struct {
	Lookup       LookupResult `json:"lookup"`
	Rule         dsl.Rule     `json:"rule"`
	YAML         string       `json:"yaml"`
	EvidenceMode string       `json:"evidence_mode"` // "live_sample" | "corpus_mined" | "existing_rule" | "heuristic_draft"
	Draft        bool         `json:"draft"`
	Validated    bool         `json:"validated"`
	SampleHit    bool         `json:"sample_hit,omitempty"`
	ReviewNotes  []string     `json:"review_notes,omitempty"`
}

// Lookup gathers local DSL rules, CVE/KEV intelligence, matched corpus count, and optional NVD API 2.0 metadata.
func Lookup(ctx context.Context, rawCPE string, eng *dsl.Engine, corpus []schema.AssetRecord, onlineNVD bool, nvdAPIKey string) (*LookupResult, error) {
	wfn, err := cpe.Parse(rawCPE)
	if err != nil {
		return nil, err
	}
	res := &LookupResult{
		CPE:           wfn.String(),
		WFN:           wfn,
		DisplayName:   humanizeName(wfn.Vendor, wfn.Product),
		ExistingRules: eng.FindRulesByCPE(wfn, 25),
		KnownCVEs:     vuln.LookupCVEsByCPE(wfn),
	}

	if onlineNVD {
		if titles, refs, err := fetchNVDCPEInfo(ctx, wfn, nvdAPIKey); err == nil {
			res.OfficialTitles = titles
			res.References = refs
			res.NVDFetched = true
			if len(titles) > 0 && res.DisplayName == "" {
				res.DisplayName = titles[0]
			}
		}
		if nvdCVEs, err := fetchNVDCVEsForCPE(ctx, wfn, nvdAPIKey); err == nil && len(nvdCVEs) > 0 {
			seen := make(map[string]bool, len(res.KnownCVEs))
			for _, v := range res.KnownCVEs {
				seen[v.CVE] = true
			}
			for _, er := range nvdCVEs {
				if seen[er.CVE] {
					continue
				}
				seen[er.CVE] = true
				res.KnownCVEs = append(res.KnownCVEs, schema.VulnMatch{
					CVE:           er.CVE,
					CVSS:          er.CVSS,
					Severity:      er.Severity,
					CPE:           wfn.String(),
					Product:       er.Product,
					Summary:       er.Summary,
					KEV:           er.KEV,
					RansomwareUse: er.RansomwareUse,
					CWE:           er.CWE,
				})
			}
			res.NVDFetched = true
		}
	}
	for _, v := range res.KnownCVEs {
		if v.KEV {
			res.KEVCount++
		}
	}

	// Count matching assets in scanned corpus.
	pat := cpe.WFN{Part: wfn.Part, Vendor: wfn.Vendor, Product: wfn.Product, Version: "*"}
	for i := range corpus {
		if assetMatchesCPE(&corpus[i], pat) {
			res.MatchedAssets++
		}
	}
	return res, nil
}

// Generate synthesizes and self-validates a CFS YAML fingerprint rule for the requested CPE 2.3,
// automatically mining live/sample/corpus evidence when available or generating a reviewable draft otherwise.
func Generate(ctx context.Context, req GenerateRequest, eng *dsl.Engine) (*GenerateResult, error) {
	lookup, err := Lookup(ctx, req.CPE, eng, req.CorpusAssets, req.OnlineNVD, req.NVDAPIKey)
	if err != nil {
		return nil, err
	}
	wfn := lookup.WFN

	// Optional read-only HTTP sample fetch (SSRF-safe).
	if strings.TrimSpace(req.SampleURL) != "" {
		if sSrv, sTitle, sHdrs, sBody, ferr := fetchSampleHTTP(ctx, req.SampleURL, req.AllowPrivate); ferr == nil {
			if req.SampleServer == "" {
				req.SampleServer = sSrv
			}
			if req.SampleTitle == "" {
				req.SampleTitle = sTitle
			}
			if len(req.SampleHeaders) == 0 {
				req.SampleHeaders = sHdrs
			}
			if req.SampleBody == "" {
				req.SampleBody = sBody
			}
		}
	}

	// Collect sample AssetRecords from explicit sample fields OR matching corpus records.
	var sampleRec *schema.AssetRecord
	hasExplicitSample := req.SampleServer != "" || req.SampleTitle != "" || len(req.SampleHeaders) > 0 || req.SampleBody != "" || req.SampleBanner != ""
	if hasExplicitSample {
		proto := req.Protocol
		if proto == "" {
			if req.SampleBanner != "" && req.SampleServer == "" && req.SampleTitle == "" && len(req.SampleHeaders) == 0 {
				proto = inferProtocol(wfn)
			} else {
				proto = "http"
			}
		}
		sampleRec = &schema.AssetRecord{
			Protocol: proto,
			Banner:   req.SampleBanner,
		}
		if proto == "http" || proto == "https" || req.SampleServer != "" || req.SampleTitle != "" || len(req.SampleHeaders) > 0 || req.SampleBody != "" {
			sampleRec.HTTP = &schema.HTTPInfo{
				StatusCode:    200,
				Server:        req.SampleServer,
				Title:         req.SampleTitle,
				Headers:       req.SampleHeaders,
				BodyPreview:   req.SampleBody,
				MetaGenerator: extractMetaGenerator(req.SampleBody),
			}
		}
	}

	var matchedCorpus []schema.AssetRecord
	pat := cpe.WFN{Part: wfn.Part, Vendor: wfn.Vendor, Product: wfn.Product, Version: "*"}
	for i := range req.CorpusAssets {
		if assetMatchesCPE(&req.CorpusAssets[i], pat) {
			matchedCorpus = append(matchedCorpus, req.CorpusAssets[i])
		}
	}

	displayName := lookup.DisplayName
	if len(lookup.OfficialTitles) > 0 {
		displayName = trimVersionFromTitle(lookup.OfficialTitles[0])
	}
	category := inferCategory(wfn)
	proto := req.Protocol
	if proto == "" {
		proto = inferProtocol(wfn)
	}
	cpeTpl := cpe.WFN{Part: wfn.Part, Vendor: wfn.Vendor, Product: wfn.Product, Version: "*"}.String()
	cpeTpl = strings.Replace(cpeTpl, ":*:", ":${version}:", 1)

	rule := dsl.Rule{
		ID:       "fp-cpe-" + cpe.FormatSlug(wfn.Vendor) + "-" + cpe.FormatSlug(wfn.Product),
		Product:  displayName,
		Vendor:   humanizeSingle(wfn.Vendor),
		Category: category,
		Protocol: proto,
		CPE:      cpeTpl,
		Tags:     buildTags(wfn, category, proto),
	}

	out := &GenerateResult{
		Lookup: *lookup,
	}

	// Tier 1: Mine live explicit sample evidence
	if sampleRec != nil {
		matchers, verRe, notes := mineEvidenceFromRecord(wfn, sampleRec)
		if len(matchers) > 0 {
			rule.Matchers = matchers
			rule.Condition = "or"
			rule.Confidence = 88
			rule.VersionRegex = verRe
			out.EvidenceMode = "live_sample"
			out.Draft = false
			out.ReviewNotes = notes
		}
	}

	// Tier 2: Mine scanned corpus evidence if no explicit sample produced matchers
	if len(rule.Matchers) == 0 && len(matchedCorpus) > 0 {
		matchers, verRe, notes := mineEvidenceFromRecord(wfn, &matchedCorpus[0])
		if len(matchers) > 0 {
			rule.Matchers = matchers
			rule.Condition = "or"
			rule.Confidence = 85
			rule.VersionRegex = verRe
			if matchedCorpus[0].Protocol != "" {
				rule.Protocol = matchedCorpus[0].Protocol
			}
			out.EvidenceMode = "corpus_mined"
			out.Draft = false
			out.ReviewNotes = notes
		}
	}

	// Tier 3: Reuse/normalize existing loaded rule if present
	if len(rule.Matchers) == 0 && len(lookup.ExistingRules) > 0 {
		ex := lookup.ExistingRules[0]
		ex.CPE = cpeTpl
		if ex.Vendor == "" {
			ex.Vendor = rule.Vendor
		}
		rule = ex
		out.EvidenceMode = "existing_rule"
		out.Draft = false
		out.ReviewNotes = append(out.ReviewNotes, "Matched existing loaded rule "+ex.ID+" and bound canonical CPE 2.3 template.")
	}

	// Tier 4: Offline deterministic heuristic draft from CPE WFN alone
	if len(rule.Matchers) == 0 && len(rule.Contains) == 0 && rule.Expr == "" {
		prodTok := strings.ReplaceAll(strings.ToLower(wfn.Product), "_", " ")
		if prodTok == "" || prodTok == "*" {
			prodTok = strings.ToLower(wfn.Vendor)
		}
		escapedTok := regexp.QuoteMeta(strings.ReplaceAll(wfn.Product, "_", "[-_ ]?"))
		rule.VersionRegex = `(?i)` + escapedTok + `[/\s_-]+v?([0-9]+\.[0-9]+(?:\.[0-9]+(?:p[0-9]+)?)?)`
		rule.Confidence = 60
		rule.Condition = "or"
		if proto == "http" || proto == "https" {
			rule.Matchers = []dsl.Matcher{
				{Field: "server", Contains: []string{prodTok}},
				{Field: "meta_generator", Contains: []string{prodTok}},
				{Field: "title", Contains: []string{prodTok}},
			}
		} else {
			rule.Matchers = []dsl.Matcher{
				{Field: "banner", Contains: []string{prodTok}},
			}
		}
		out.EvidenceMode = "heuristic_draft"
		out.Draft = true
		out.ReviewNotes = []string{
			"Synthesized from CPE 2.3 metadata without a live target sample (confidence=60).",
			"Provide --sample-url, --sample-banner, or scan a known instance to mine exact Favicon MMH3 / Cookie / Header signatures.",
		}
	}

	// Self-validate compiled rule through real pkg/dsl.Engine!
	if testEng, cerr := dsl.NewEngine([]dsl.Rule{rule}); cerr == nil {
		out.Validated = true
		if sampleRec != nil {
			matches := testEng.Match(sampleRec)
			out.SampleHit = len(matches) > 0
		} else if len(matchedCorpus) > 0 {
			matches := testEng.Match(&matchedCorpus[0])
			out.SampleHit = len(matches) > 0
		}
	} else {
		out.ReviewNotes = append(out.ReviewNotes, "DSL validation error: "+cerr.Error())
	}

	out.Rule = rule
	out.YAML = FormatRuleYAML(rule)
	return out, nil
}

func mineEvidenceFromRecord(wfn cpe.WFN, rec *schema.AssetRecord) ([]dsl.Matcher, string, []string) {
	var matchers []dsl.Matcher
	var verRe string
	var notes []string

	prodTok := strings.ToLower(strings.ReplaceAll(wfn.Product, "_", " "))
	prodCompact := strings.ReplaceAll(prodTok, " ", "")

	if rec.HTTP != nil {
		h := rec.HTTP
		if h.Server != "" {
			srv := strings.TrimSpace(h.Server)
			tok := strings.ToLower(strings.SplitN(srv, "/", 2)[0])
			if tok != "" {
				matchers = append(matchers, dsl.Matcher{Field: "server", Contains: []string{tok}})
				verRe = `(?i)` + regexp.QuoteMeta(strings.SplitN(srv, "/", 2)[0]) + `/([0-9]+\.[0-9]+(?:\.[0-9]+)?)`
				notes = append(notes, "Mined Server header token: "+tok)
			}
		}
		if h.MetaGenerator != "" {
			mg := strings.ToLower(strings.TrimSpace(h.MetaGenerator))
			tok := strings.Fields(mg)[0]
			if len(tok) >= 3 {
				matchers = append(matchers, dsl.Matcher{Field: "meta_generator", Contains: []string{tok}})
				if verRe == "" {
					verRe = `(?i)` + regexp.QuoteMeta(tok) + `[\s/]+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)`
				}
				notes = append(notes, "Mined HTML meta generator: "+h.MetaGenerator)
			}
		}
		if h.Title != "" {
			lt := strings.ToLower(strings.TrimSpace(h.Title))
			if len(lt) >= 3 && len(lt) <= 80 {
				matchers = append(matchers, dsl.Matcher{Field: "title", Contains: []string{lt}})
				notes = append(notes, "Mined HTML <title>: "+h.Title)
			}
		}
		// Mine vendor-specific response headers (X-Jenkins, Kbn-Version, X-Powered-By, custom Set-Cookie).
		hdrKeys := make([]string, 0, len(h.Headers))
		for k := range h.Headers {
			hdrKeys = append(hdrKeys, k)
		}
		sort.Strings(hdrKeys)
		for _, k := range hdrKeys {
			lk := strings.ToLower(k)
			lv := strings.ToLower(h.Headers[k])
			if strings.HasPrefix(lk, "x-") && lk != "x-frame-options" && lk != "x-content-type-options" && lk != "x-xss-protection" && lk != "x-request-id" {
				if strings.Contains(lk, prodTok) || strings.Contains(lk, prodCompact) || strings.Contains(lv, prodTok) || lk == "x-powered-by" {
					tok := lk + ":"
					if lk == "x-powered-by" && lv != "" {
						tok = strings.SplitN(lv, "/", 2)[0]
					}
					matchers = append(matchers, dsl.Matcher{Field: "headers", Contains: []string{tok}})
					if verRe == "" {
						verRe = `(?i)` + regexp.QuoteMeta(k) + `:\s*[^0-9\r\n]*([0-9]+\.[0-9]+(?:\.[0-9]+)?)`
					}
					notes = append(notes, "Mined vendor header: "+k)
				}
			}
		}
		if h.FaviconHash != "" {
			matchers = append(matchers, dsl.Matcher{Field: "icon_hash", Equals: []string{h.FaviconHash}})
			notes = append(notes, "Mined MurmurHash3 favicon_hash: "+h.FaviconHash)
		}
	}

	if rec.Banner != "" && len(matchers) == 0 {
		line := strings.TrimSpace(strings.SplitN(rec.Banner, "\n", 2)[0])
		if len(line) > 40 {
			line = line[:40]
		}
		tok := line
		if fields := strings.Fields(line); len(fields) > 0 {
			tok = fields[0]
		}
		if len(tok) >= 3 {
			matchers = append(matchers, dsl.Matcher{Field: "banner", Contains: []string{tok}})
			verRe = `(?i)` + regexp.QuoteMeta(strings.SplitN(tok, "_", 2)[0]) + `[_/\s-]+v?([0-9]+\.[0-9]+(?:\.[0-9]+(?:p[0-9]+)?)?)`
			notes = append(notes, "Mined protocol banner prefix: "+tok)
		}
	}

	return matchers, verRe, notes
}

// FormatRuleYAML renders a dsl.Rule cleanly into templates/fingerprints/-compatible CFS YAML.
func FormatRuleYAML(r dsl.Rule) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "- id: %s\n", r.ID)
	fmt.Fprintf(&sb, "  product: %q\n", r.Product)
	if r.Vendor != "" {
		fmt.Fprintf(&sb, "  vendor: %q\n", r.Vendor)
	}
	fmt.Fprintf(&sb, "  category: %s\n", r.Category)
	fmt.Fprintf(&sb, "  protocol: %s\n", r.Protocol)
	if r.CPE != "" {
		fmt.Fprintf(&sb, "  cpe: %q\n", r.CPE)
	}
	if r.Confidence > 0 {
		fmt.Fprintf(&sb, "  confidence: %d\n", r.Confidence)
	}
	if r.Condition != "" {
		fmt.Fprintf(&sb, "  condition: %s\n", r.Condition)
	}
	if len(r.Matchers) > 0 {
		sb.WriteString("  matchers:\n")
		for _, m := range r.Matchers {
			fmt.Fprintf(&sb, "    - field: %s\n", m.Field)
			if len(m.Contains) > 0 {
				sb.WriteString("      contains: [" + joinQuoted(m.Contains) + "]\n")
			}
			if len(m.Equals) > 0 {
				sb.WriteString("      equals: [" + joinQuoted(m.Equals) + "]\n")
			}
			if m.Regex != "" {
				fmt.Fprintf(&sb, "      regex: %q\n", m.Regex)
			}
		}
	} else {
		if r.Field != "" {
			fmt.Fprintf(&sb, "  field: %s\n", r.Field)
		}
		if len(r.Contains) > 0 {
			sb.WriteString("  contains: [" + joinQuoted(r.Contains) + "]\n")
		}
	}
	if r.VersionRegex != "" {
		fmt.Fprintf(&sb, "  version_regex: '%s'\n", strings.ReplaceAll(r.VersionRegex, "'", "''"))
	}
	if len(r.Tags) > 0 {
		sb.WriteString("  tags: [" + joinQuoted(r.Tags) + "]\n")
	}
	return sb.String()
}

func joinQuoted(items []string) string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = fmt.Sprintf("%q", s)
	}
	return strings.Join(out, ", ")
}

func assetMatchesCPE(a *schema.AssetRecord, pat cpe.WFN) bool {
	for _, cs := range a.CPEs {
		if w, err := cpe.Parse(cs); err == nil && pat.Match(w) {
			return true
		}
	}
	for _, fp := range a.Fingerprints {
		if fp.CPE != "" {
			if w, err := cpe.Parse(fp.CPE); err == nil && pat.Match(w) {
				return true
			}
		}
	}
	return false
}

func humanizeSingle(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "_", " "))
	if s == "" || s == "*" {
		return ""
	}
	words := strings.Fields(s)
	for i, w := range words {
		if len(w) > 0 {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}

func humanizeName(vendor, product string) string {
	v := humanizeSingle(vendor)
	p := humanizeSingle(product)
	if p == "" {
		return v
	}
	if v == "" || strings.EqualFold(v, p) || strings.HasPrefix(strings.ToLower(p), strings.ToLower(v)) {
		return p
	}
	return v + " " + p
}

func trimVersionFromTitle(title string) string {
	// Strip trailing version number like "Apache Tomcat 9.0.30" -> "Apache Tomcat".
	parts := strings.Fields(title)
	if len(parts) >= 2 && len(parts[len(parts)-1]) > 0 && parts[len(parts)-1][0] >= '0' && parts[len(parts)-1][0] <= '9' {
		return strings.Join(parts[:len(parts)-1], " ")
	}
	return title
}

func inferCategory(w cpe.WFN) string {
	if w.Part == "o" {
		return "os"
	}
	if w.Part == "h" {
		return "hardware"
	}
	p := strings.ToLower(w.Product + " " + w.Vendor)
	switch {
	case strings.Contains(p, "nginx") || strings.Contains(p, "http_server") || strings.Contains(p, "tomcat") || strings.Contains(p, "jetty") || strings.Contains(p, "iis") || strings.Contains(p, "caddy"):
		return "web-server"
	case strings.Contains(p, "mysql") || strings.Contains(p, "postgres") || strings.Contains(p, "redis") || strings.Contains(p, "mongo") || strings.Contains(p, "elastic") || strings.Contains(p, "couchdb") || strings.Contains(p, "clickhouse"):
		return "database"
	case strings.Contains(p, "ssh") || strings.Contains(p, "rdp") || strings.Contains(p, "vnc"):
		return "remote-access"
	case strings.Contains(p, "s7") || strings.Contains(p, "modbus") || strings.Contains(p, "plc") || strings.Contains(p, "siemens") || strings.Contains(p, "schneider"):
		return "ics"
	case strings.Contains(p, "jenkins") || strings.Contains(p, "gitlab") || strings.Contains(p, "harbor") || strings.Contains(p, "kubernetes") || strings.Contains(p, "docker"):
		return "devops"
	case strings.Contains(p, "wordpress") || strings.Contains(p, "drupal") || strings.Contains(p, "confluence") || strings.Contains(p, "joomla"):
		return "cms"
	case strings.Contains(p, "fortios") || strings.Contains(p, "pan-os") || strings.Contains(p, "big-ip") || strings.Contains(p, "vpn") || strings.Contains(p, "firewall"):
		return "security"
	default:
		return "web-app"
	}
}

func inferProtocol(w cpe.WFN) string {
	p := strings.ToLower(w.Product)
	switch {
	case strings.Contains(p, "ssh"):
		return "ssh"
	case strings.Contains(p, "mysql") || strings.Contains(p, "mariadb"):
		return "mysql"
	case strings.Contains(p, "postgres"):
		return "postgres"
	case strings.Contains(p, "redis"):
		return "redis"
	case strings.Contains(p, "mongo"):
		return "mongodb"
	case strings.Contains(p, "memcached"):
		return "memcached"
	case strings.Contains(p, "s7") || strings.Contains(p, "simatic"):
		return "s7"
	case strings.Contains(p, "modbus"):
		return "modbus"
	case strings.Contains(p, "ftp"):
		return "ftp"
	case strings.Contains(p, "postfix") || strings.Contains(p, "exim") || strings.Contains(p, "smtp"):
		return "smtp"
	default:
		return "http"
	}
}

func buildTags(w cpe.WFN, cat, proto string) []string {
	tags := []string{"cpe-generated", cat}
	if proto != "" && proto != cat {
		tags = append(tags, proto)
	}
	if w.Part == "h" {
		tags = append(tags, "hardware")
	} else if w.Part == "o" {
		tags = append(tags, "os")
	}
	return tags
}

var metaGenRe = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']`)
var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func extractMetaGenerator(body string) string {
	if m := metaGenRe.FindStringSubmatch(body); len(m) > 1 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func fetchSampleHTTP(ctx context.Context, rawURL string, allowPrivate bool) (server, title string, headers map[string]string, body string, err error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", nil, "", fmt.Errorf("invalid sample_url")
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
			DialContext: func(dctx context.Context, network, address string) (net.Conn, error) {
				host, port, derr := net.SplitHostPort(address)
				if derr != nil {
					return nil, derr
				}
				d := &net.Dialer{Timeout: 4 * time.Second}
				if ip, perr := netip.ParseAddr(host); perr == nil {
					un := ip.Unmap()
					if !allowPrivate && (un.IsLoopback() || un.IsPrivate() || un.IsLinkLocalUnicast() || un.IsUnspecified()) {
						return nil, fmt.Errorf("sample_url blocked private/loopback IP %s", un)
					}
					return d.DialContext(dctx, network, net.JoinHostPort(un.String(), port))
				}
				addrs, lerr := net.DefaultResolver.LookupNetIP(dctx, "ip", host)
				if lerr != nil || len(addrs) == 0 {
					return nil, fmt.Errorf("resolve %s: %w", host, lerr)
				}
				for _, a := range addrs {
					un := a.Unmap()
					if !allowPrivate && (un.IsLoopback() || un.IsPrivate() || un.IsLinkLocalUnicast() || un.IsUnspecified()) {
						return nil, fmt.Errorf("sample_url resolved disallowed IP %s", un)
					}
				}
				return d.DialContext(dctx, network, net.JoinHostPort(addrs[0].Unmap().String(), port))
			},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", "", nil, "", err
	}
	req.Header.Set("User-Agent", "CyberspaceScanner-CPEGen/1.3")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	body = string(rawBody)
	server = resp.Header.Get("Server")
	headers = make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		if len(vals) > 0 {
			headers[k] = vals[0]
		}
	}
	if m := titleRe.FindStringSubmatch(body); len(m) > 1 {
		title = strings.TrimSpace(m[1])
	}
	return server, title, headers, body, nil
}

func fetchNVDCPEInfo(ctx context.Context, wfn cpe.WFN, apiKey string) ([]string, []string, error) {
	matchStr := cpe.Build(wfn.Part, wfn.Vendor, wfn.Product, "*")
	endpoint := vuln.DefaultNVDCPEAPIURL + "?cpeMatchString=" + url.QueryEscape(matchStr) + "&resultsPerPage=5"
	data, err := vuln.FetchNVDCVE20(ctx, endpoint, apiKey, 10*time.Second)
	if err != nil {
		return nil, nil, err
	}
	var resp struct {
		Products []struct {
			CPE struct {
				Titles []struct {
					Title string `json:"title"`
					Lang  string `json:"lang"`
				} `json:"titles"`
				Refs []struct {
					Ref string `json:"ref"`
				} `json:"refs"`
			} `json:"cpe"`
		} `json:"products"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, nil, err
	}
	var titles, refs []string
	seenT := make(map[string]bool)
	seenR := make(map[string]bool)
	for _, p := range resp.Products {
		for _, t := range p.CPE.Titles {
			if strings.EqualFold(t.Lang, "en") && t.Title != "" && !seenT[t.Title] {
				seenT[t.Title] = true
				titles = append(titles, t.Title)
			}
		}
		for _, r := range p.CPE.Refs {
			if r.Ref != "" && !seenR[r.Ref] && len(refs) < 10 {
				seenR[r.Ref] = true
				refs = append(refs, r.Ref)
			}
		}
	}
	return titles, refs, nil
}

func fetchNVDCVEsForCPE(ctx context.Context, wfn cpe.WFN, apiKey string) ([]vuln.ExternalCVERule, error) {
	cpeName := wfn.String()
	endpoint := vuln.DefaultNVDCVEAPIURL + "?cpeName=" + url.QueryEscape(cpeName) + "&resultsPerPage=20"
	data, err := vuln.FetchNVDCVE20(ctx, endpoint, apiKey, 12*time.Second)
	if err != nil {
		return nil, err
	}
	return vuln.ParseNVDCVE20(data)
}
