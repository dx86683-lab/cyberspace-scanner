package cpegen

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/cpe"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// GateVerdict reports the outcome of Stage 3 automated rule quality & false-positive verification.
type GateVerdict struct {
	Passed             bool     `json:"passed"`
	QualityScore       int      `json:"quality_score"`
	FPHits             int      `json:"fp_hits"`
	CheckedNeg         int      `json:"checked_neg"`
	FPRate             float64  `json:"fp_rate"`
	FPUpperBound95     float64  `json:"fp_upper_bound_95"`            // Wilson 95% upper confidence bound on FP rate (CG-03)
	PositiveHit        bool     `json:"positive_hit,omitempty"`       // true only for real observed positive evidence (GitHub/Docker), never LLM self-samples
	SelfCheckHit       bool     `json:"self_check_hit,omitempty"`     // true when an LLM self-synthesized sample matched its own rule (consistency only, no score boost)
	SampleSource       string   `json:"sample_source,omitempty"`      // "independent_holdout" | "self_derived_github" | "self_derived_docker" | "llm_self_synthesized" (CG-13)
	IndependentHoldout bool     `json:"independent_holdout,omitempty"` // true only when positive sample came from an independent holdout set, not rule extraction itself (CG-13)
	RejectionNote      []string `json:"rejection_notes,omitempty"`
}

// NegativeCorpusGate enforces precision, anti-weak-token, and false-positive checks
// before any auto-synthesized fingerprint rule is admitted into fingerprint packs.
type NegativeCorpusGate struct {
	negatives    []schema.AssetRecord
	builtinCount int
	maxFPRate    float64
	minNegatives int // optional minimum negative specimen requirement before admission
}

// SetMinNegatives configures a hard minimum negative specimen count required for admission (CG-03).
func (g *NegativeCorpusGate) SetMinNegatives(n int) {
	if g != nil {
		g.minNegatives = n
	}
}

func wilsonUpper95(hits, total int) float64 {
	if total <= 0 {
		return 1.0
	}
	const z = 1.959963984540054
	n := float64(total)
	p := float64(hits) / n
	z2 := z * z
	denom := 1.0 + z2/n
	center := p + z2/(2.0*n)
	half := z * math.Sqrt((p*(1.0-p)+z2/(4.0*n))/n)
	u := (center + half) / denom
	if u > 1.0 {
		return 1.0
	}
	return u
}

// NewNegativeCorpusGate builds a gate seeded with DefaultNegativeCorpus plus optional real
// scanned negative assets loaded from negCorpusJSONL (up to 10,000 specimens).
func NewNegativeCorpusGate(negCorpusJSONL string, maxFPRate float64) (*NegativeCorpusGate, error) {
	if maxFPRate <= 0 {
		maxFPRate = 0.001 // 0.1% max FP rate when backed by >=3,000 external negative specimens
	}
	negs := DefaultNegativeCorpus()
	builtinCount := len(negs)
	if strings.TrimSpace(negCorpusJSONL) != "" {
		extra, err := loadNegativeCorpusJSONL(negCorpusJSONL, 10000)
		if err != nil {
			return nil, err
		}
		negs = append(negs, extra...)
	}
	return &NegativeCorpusGate{
		negatives:    negs,
		builtinCount: builtinCount,
		maxFPRate:    maxFPRate,
	}, nil
}

// Size returns the number of negative corpus specimens evaluated per candidate rule.
func (g *NegativeCorpusGate) Size() int {
	if g == nil {
		return 0
	}
	return len(g.negatives)
}

// genericWeakTokens are low-entropy English/Chinese web words that cause massive false positives
// if used alone in a contains matcher.
var genericWeakTokens = map[string]bool{
	"admin": true, "administrator": true, "login": true, "sign in": true, "signin": true,
	"logout": true, "server": true, "http": true, "https": true, "html": true, "web": true,
	"portal": true, "cloud": true, "app": true, "api": true, "index": true, "default": true,
	"panel": true, "system": true, "router": true, "device": true, "network": true,
	"linux": true, "windows": true, "home": true, "dashboard": true, "service": true,
	"client": true, "manager": true, "console": true, "error": true, "welcome": true,
	"status": true, "page": true, "site": true, "auth": true, "user": true, "users": true,
	"test": true, "demo": true, "docs": true, "documentation": true, "help": true,
	"support": true, "management": true, "monitor": true, "monitoring": true, "platform": true,
	"security": true, "gateway": true, "proxy": true, "firewall": true, "vpn": true,
	"database": true, "storage": true, "backup": true, "cluster": true, "node": true,
	"nginx": true, "apache": true, "cloudflare": true, "openresty": true, "iis": true,
	"404": true, "403": true, "500": true, "502": true, "200": true, "ok": true,
	"not found": true, "forbidden": true, "unauthorized": true, "bad gateway": true,
	"管理系统": true, "登录": true, "首页": true, "后台管理": true, "管理平台": true, "欢迎": true,
}

// genericFrameworkFaviconHashes blocks default framework scaffolding favicons (Spring, React,
// Vite, ASP.NET Core, Next.js, Vue CLI, DataTables, ThinkPHP) and known NVD CVE reference-hijack
// favicons (Azure AKS docs, Metasploit, Log4j2 Antora, Jetty demo, DirtyCOW) so they never
// create cross-vendor false-positive product rules.
var genericFrameworkFaviconHashes = map[string]bool{
	"0":           true,
	"-1":          true,
	"116323821":   true, // Spring Boot default green leaf (handled explicitly in core.yaml)
	"-1588080585": true, // Default Apache/generic blank
	"708578229":   true, // Generic React favicon
	"-247388890":  true, // Generic Vite logo
	"81586312":    true, // Generic empty favicon
	"1772087922":  true, // ASP.NET Core default favicon
	"-2070047203": true, // Next.js / Vercel default favicon
	"-1252041730": true, // Vue CLI default favicon
	"-1734818020": true, // DataTables / Dashio embedded library favicon
	"1165838194":  true, // ThinkPHP default favicon
	"-1508987379": true, // Azure AKS docs website favicon (frequent NVD reference hijack)
	"-1913056903": true, // Metasploit Framework web_services favicon (frequent NVD PoC ref)
	"-292856615":  true, // Apache Log4j2 Antora docs favicon (frequent Log4Shell ref)
	"-629047854":  true, // Eclipse Jetty demo root favicon (frequent upstream CVE ref)
	"-442497861":  true, // DirtyCOW advisory site favicon (frequent Linux/OS CVE ref)
}

var allowedDSLFields = map[string]bool{
	"server": true, "title": true, "header": true, "headers": true, "body": true, "meta_generator": true,
	"icon_hash": true, "dom_hash": true, "body_hash": true, "header_hash": true,
	"banner": true, "cert": true, "jarm": true, "ja4s": true, "any": true,
}

// EvaluateCandidate validates a MinedCandidate while enforcing fail-closed independent holdout
// verification: only candidates explicitly corroborated by an independent holdout sample
// (IndependentHoldout=true or SampleSource="independent_holdout", with SelfSynthesized=false)
// can pass production promotion. Self-derived or unspecified-source samples run as self-checks
// only (SelfCheckHit=true, Passed=false).
func (g *NegativeCorpusGate) EvaluateCandidate(cand *MinedCandidate, targetCPE cpe.WFN) GateVerdict {
	if cand == nil {
		return GateVerdict{Passed: false, RejectionNote: []string{"nil candidate"}}
	}
	src := strings.TrimSpace(cand.SampleSource)
	if src == "" {
		switch {
		case cand.SelfSynthesized:
			src = "llm_self_synthesized"
		case cand.Stage == "github":
			src = "self_derived_github"
		case cand.Stage == "docker":
			src = "self_derived_docker"
		}
	}
	srcLower := strings.ToLower(src)
	nonIndependentSrc := srcLower != "" && srcLower != "independent_holdout"
	independent := !cand.SelfSynthesized && !nonIndependentSrc && (cand.IndependentHoldout || srcLower == "independent_holdout")
	if independent && src == "" {
		src = "independent_holdout"
	}
	v := g.evaluate(cand.Rule, targetCPE, cand.PositiveSample, !independent, src)
	v.SampleSource = src
	v.IndependentHoldout = independent
	return v
}

// Evaluate validates a synthesized dsl.Rule against:
//  1. Structural hygiene (valid CPE 2.3, valid DSL fields, RE2 compilation, capture-group version_regex, no weak tokens),
//  2. Observed positive sample hit verification, and
//  3. Evaluation against the heterogeneous negative corpus.
func (g *NegativeCorpusGate) Evaluate(rule dsl.Rule, targetCPE cpe.WFN, positiveSample *schema.AssetRecord) GateVerdict {
	return g.evaluate(rule, targetCPE, positiveSample, false, "independent_holdout")
}

func (g *NegativeCorpusGate) evaluate(rule dsl.Rule, targetCPE cpe.WFN, positiveSample *schema.AssetRecord, requireHoldout bool, sampleSource string) GateVerdict {
	v := GateVerdict{
		Passed:       true,
		QualityScore: 70,
	}

	if strings.TrimSpace(rule.ID) == "" || strings.TrimSpace(rule.Product) == "" {
		v.Passed = false
		v.RejectionNote = append(v.RejectionNote, "missing rule id or product")
		return v
	}
	if _, err := cpe.Parse(strings.ReplaceAll(rule.CPE, "${version}", "*")); err != nil {
		v.Passed = false
		v.RejectionNote = append(v.RejectionNote, "invalid CPE 2.3 template: "+err.Error())
		return v
	}
	if len(rule.Matchers) == 0 && len(rule.Contains) == 0 && strings.TrimSpace(rule.Expr) == "" {
		v.Passed = false
		v.RejectionNote = append(v.RejectionNote, "rule has zero matchers")
		return v
	}

	// Validate each matcher for field legality, entropy, and safe regexes.
	strongMatchers := 0
	nonIconMatchers := 0
	hasIconHash := false
	isAndLogic := !strings.EqualFold(rule.Condition, "or")
	targetProdLower := strings.ToLower(strings.ReplaceAll(targetCPE.Product, "_", " "))
	targetVendLower := strings.ToLower(strings.ReplaceAll(targetCPE.Vendor, "_", " "))

	for idx, m := range rule.Matchers {
		f := strings.ToLower(strings.TrimSpace(m.Field))
		if !allowedDSLFields[f] {
			v.Passed = false
			v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: unsupported field %q", idx, m.Field))
			continue
		}
		if f == "icon_hash" {
			if len(m.Equals) == 0 {
				v.Passed = false
				v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: icon_hash requires equals[]", idx))
				continue
			}
			for _, ih := range m.Equals {
				if _, err := strconv.ParseInt(strings.TrimSpace(ih), 10, 32); err != nil {
					v.Passed = false
					v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: non-int32 icon_hash %q", idx, ih))
				} else if genericFrameworkFaviconHashes[strings.TrimSpace(ih)] {
					v.Passed = false
					v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: generic boilerplate icon_hash %q", idx, ih))
				} else {
					hasIconHash = true
					strongMatchers++
					v.QualityScore += 18
				}
			}
			continue
		}

		// Check contains / equals / prefix / suffix tokens.
		matcherHasValidToken := false
		positiveTokens := append(append(append(append([]string{}, m.Contains...), m.Equals...), m.Prefix...), m.Suffix...)
		for _, tok := range positiveTokens {
			lt := strings.ToLower(strings.TrimSpace(tok))
			if len(lt) < 3 {
				v.Passed = false
				v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: token %q too short (<3 chars)", idx, tok))
				continue
			}
			// Allow generic server token ONLY if the target CPE itself IS that product (e.g. nginx/apache).
			// DS-02 / CG-04: Reject both standalone generic tokens and multi-word phrases composed
			// exclusively of generic UI/login/boilerplate words (e.g. "Admin Login", "Dashboard Portal").
			if !m.Negate && isGenericWeakPhrase(lt, targetProdLower, targetVendLower) {
				v.Passed = false
				v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: generic low-entropy token/phrase %q", idx, tok))
				continue
			}
			if !m.Negate && f == "body" && (!isAndLogic || len(rule.Matchers) < 2) {
				unstructured := !strings.ContainsAny(lt, "<>=/._-: ")
				if (len(lt) < 12 && unstructured) || (unstructured && lt == targetVendLower) {
					v.Passed = false
					v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: body token %q too short/unstructured for standalone OR match (use structured path/DOM marker or AND condition)", idx, tok))
					continue
				}
			}
			matcherHasValidToken = true
			if !m.Negate && (len(lt) >= 6 || f == "server" || f == "headers" || f == "meta_generator" || f == "banner" || f == "cert") {
				strongMatchers++
			}
		}

		if strings.TrimSpace(m.Regex) != "" {
			trimmedRe := strings.TrimSpace(m.Regex)
			if _, err := regexp.Compile(trimmedRe); err != nil {
				v.Passed = false
				v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: invalid RE2 regex: %v", idx, err))
			} else if m.Negate {
				// DS-02 / CG-04: Negated regex exclusions (e.g. title !~ ^(?:Login|Home)$) narrow
				// matches rather than broaden them; only reject universal catch-alls that negate everything.
				if isUniversalCatchAllRegex(trimmedRe) {
					v.Passed = false
					v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: negated catch-all regex %q", idx, m.Regex))
				} else {
					matcherHasValidToken = true
				}
			} else if isOverbroadRegex(trimmedRe, targetProdLower, targetVendLower) {
				v.Passed = false
				v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: overbroad regex %q", idx, m.Regex))
			} else {
				matcherHasValidToken = true
				strongMatchers++
			}
		}

		for _, hx := range m.Hex {
			trimmedHex := strings.ReplaceAll(strings.TrimSpace(hx), " ", "")
			if len(trimmedHex) >= 6 && len(trimmedHex)%2 == 0 {
				matcherHasValidToken = true
				if !m.Negate {
					strongMatchers++
				}
			}
		}

		// Negative-only exclusions (m.Negate or NotContains without positive tokens) are valid
		// secondary constraints when paired with real positive evidence, but must never count as
		// positive corroborating product evidence.
		isPositiveEvidence := !m.Negate && (len(positiveTokens) > 0 || len(m.Hex) > 0 || strings.TrimSpace(m.Regex) != "")
		if !matcherHasValidToken && len(m.NotContains) > 0 {
			for _, nt := range m.NotContains {
				if len(strings.TrimSpace(nt)) >= 2 {
					matcherHasValidToken = true
					break
				}
			}
		}
		if !matcherHasValidToken {
			v.Passed = false
			v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: no usable pattern", idx))
		} else if isPositiveEvidence {
			nonIconMatchers++
		}
	}

	if rule.VersionRegex != "" {
		if re, err := regexp.Compile(rule.VersionRegex); err != nil {
			v.Passed = false
			v.RejectionNote = append(v.RejectionNote, "invalid version_regex: "+err.Error())
		} else if re.NumSubexp() < 1 {
			v.Passed = false
			v.RejectionNote = append(v.RejectionNote, "version_regex must define at least one capture group (...)")
		}
	}

	if len(rule.Matchers) > 0 && strongMatchers == 0 && !hasIconHash && !(isAndLogic && len(rule.Matchers) >= 2) {
		v.Passed = false
		v.RejectionNote = append(v.RejectionNote, "insufficient specificity: need >=1 high-entropy matcher or >=2 AND matchers")
	}
	// Reject icon_hash rules that can match on icon_hash alone (OR logic or duplicate icon_hash matchers
	// without at least one independent non-icon corroborating product matcher).
	if hasIconHash && (!isAndLogic || nonIconMatchers < 1) {
		v.Passed = false
		v.RejectionNote = append(v.RejectionNote, "icon_hash rule requires AND condition with at least one corroborating non-icon product matcher")
	}

	// Compile with real pkg/dsl.Engine.
	eng, err := dsl.NewEngine([]dsl.Rule{rule})
	if err != nil {
		v.Passed = false
		v.RejectionNote = append(v.RejectionNote, "DSL compile error: "+err.Error())
		return v
	}

	// Production gate promotion strictly requires an independent holdout positive sample.
	// Self-derived or unspecified-source samples populate SelfCheckHit only and do not pass.
	if positiveSample == nil {
		v.Passed = false
		v.RejectionNote = append(v.RejectionNote, "missing independent positive sample required for production promotion")
	} else {
		hits := eng.Match(positiveSample)
		matched := len(hits) > 0
		if !matched {
			v.Passed = false
			v.RejectionNote = append(v.RejectionNote, "failed positive sample verification")
		} else if requireHoldout {
			v.SelfCheckHit = true
			v.Passed = false
			if sampleSource == "" {
				v.RejectionNote = append(v.RejectionNote, "missing independent holdout sample_source required before production promotion")
			} else {
				v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("non-independent sample (%s) requires independent holdout evidence before production promotion", sampleSource))
			}
		} else {
			v.PositiveHit = true
			v.QualityScore += 10
		}
	}

	// Run negative corpus false-positive check.
	if g != nil && len(g.negatives) > 0 {
		builtinCount := g.builtinCount
		if builtinCount <= 0 {
			builtinCount = len(g.negatives)
		}
		targetPat := cpe.WFN{Part: targetCPE.Part, Vendor: targetCPE.Vendor, Product: targetCPE.Product, Version: "*"}
		for idx := range g.negatives {
			neg := &g.negatives[idx]
			// Never penalize a rule for matching an asset that genuinely IS the target product.
			if assetMatchesCPE(neg, targetPat) || assetHasProductName(neg, targetProdLower) {
				continue
			}
			v.CheckedNeg++
			if len(eng.Match(neg)) > 0 {
				v.FPHits++
				if idx < builtinCount {
					v.Passed = false
					v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("false positive on built-in negative specimen #%d (%s)", idx, describeSpecimen(neg)))
				}
			}
		}
		if v.CheckedNeg > 0 {
			v.FPRate = float64(v.FPHits) / float64(v.CheckedNeg)
			v.FPUpperBound95 = wilsonUpper95(v.FPHits, v.CheckedNeg)
			if v.FPRate > g.maxFPRate {
				v.Passed = false
				v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("negative corpus FP rate %.4f (%d/%d, Wilson95<=%.4f) exceeds limit %.4f", v.FPRate, v.FPHits, v.CheckedNeg, v.FPUpperBound95, g.maxFPRate))
			}
		} else {
			v.FPUpperBound95 = 1.0
		}
		if g.minNegatives > 0 && v.CheckedNeg < g.minNegatives {
			v.Passed = false
			v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("negative corpus checked=%d below required min_negatives=%d", v.CheckedNeg, g.minNegatives))
		}
	}

	if v.QualityScore > 98 {
		v.QualityScore = 98
	}
	return v
}

var genericRegexProbes = []string{
	"",
	"a",
	"test",
	"example",
	"123456",
	"Any title",
	"Home",
	"Login",
	"Sign in",
	"Welcome",
	"Index",
	"Dashboard",
	"404 Not Found",
	"Index of /",
	"Untitled Document",
}

func isUniversalCatchAllRegex(re string) bool {
	switch strings.TrimSpace(re) {
	case ".*", ".+", "^.*$", "^.+$":
		return true
	default:
		return false
	}
}

func isOverbroadRegex(re, targetProdLower, targetVendLower string) bool {
	s := strings.TrimSpace(re)
	switch s {
	case ".*", ".+", "^.*$", "^.+$", "^$", "[a-z]+", "\\w+", "\\d+":
		return true
	}
	if len(s) < 4 {
		return true
	}
	// DS-02 / CG-04: Reject regexes that match empty or arbitrary generic web titles/text
	// (e.g. ^.{0,80}$, ^.{1,80}$, ^[A-Za-z0-9 ]+$) or weak generic tokens (e.g. (?i)^admin$)
	// so regex matchers obey the same specificity gate as literal tokens.
	compiled, err := regexp.Compile(s)
	if err != nil {
		return true
	}
	ast, err := syntax.Parse(s, syntax.Perl)
	if err != nil {
		return true
	}
	// Build an AST-level case-insensitive variant that overrides scoped RE2 flags (e.g. ^(?-i:Admin)$)
	// so weak generic tokens cannot bypass the gate under any casing or flag combination (CG-04 / DS-02).
	var ciCompiled *regexp.Regexp
	if ciAST, cerr := syntax.Parse(s, syntax.Perl); cerr == nil {
		forceFoldCaseAST(ciAST)
		ciCompiled, _ = regexp.Compile(ciAST.String())
	}
	for _, probe := range genericRegexProbes {
		if compiled.MatchString(probe) {
			return true
		}
	}
	for tok := range genericWeakTokens {
		if tok == targetProdLower || tok == targetVendLower {
			continue
		}
		if compiled.MatchString(tok) || compiled.MatchString(strings.ToUpper(tok)) || (ciCompiled != nil && ciCompiled.MatchString(tok)) {
			return true
		}
	}
	// DS-02 / CG-04: Evaluate exact or separator-normalized representative branches extracted
	// from the regex AST through the exact same isGenericWeakPhrase check used for literal matchers
	// so equivalent literal and regex rules (e.g. "Management Dashboard Portal" vs
	// "^Management\s+Dashboard\s+Portal$") always receive identical verdicts.
	if regexASTHasGenericWeakBranch(ast.Simplify(), compiled, ciCompiled, targetProdLower, targetVendLower) {
		return true
	}
	for _, w1 := range coreGenericTitleWords {
		if w1 == targetProdLower || w1 == targetVendLower {
			continue
		}
		for _, w2 := range coreGenericTitleWords {
			if w2 == targetProdLower || w2 == targetVendLower {
				continue
			}
			phrase := w1 + " " + w2
			if phrase == targetProdLower || phrase == targetVendLower {
				continue
			}
			if compiled.MatchString(phrase) || (ciCompiled != nil && ciCompiled.MatchString(phrase)) {
				return true
			}
		}
	}
	// Require a concrete non-trivial literal anchor (>= 3 bytes) across all top-level branches
	// so pure wildcard/length patterns without product-specific tokens are rejected.
	return !regexASTHasLiteralAnchor(ast.Simplify(), 3)
}

var genericWeakStopWords = map[string]bool{
	"a": true, "an": true, "the": true, "to": true, "of": true, "in": true,
	"on": true, "at": true, "by": true, "for": true, "and": true, "or": true,
	"my": true, "go": true, "up": true, "out": true, "v1": true, "v2": true,
}

var coreGenericTitleWords = []string{
	"admin", "administrator", "login", "signin", "sign in", "portal", "panel",
	"dashboard", "console", "management", "manager", "system", "web", "home",
	"welcome", "user", "users", "auth", "page", "status", "monitor", "monitoring",
	"service", "app", "server", "default", "index", "client", "cloud", "platform",
}

// regexASTHasGenericWeakBranch checks whether a regex AST resolves to any finite concrete or
// separator-normalized string branch (e.g. ^Dashboard Portal$, ^Management\s+Dashboard\s+Portal$,
// ^(?-i:Admin Login)$, ^(?:User|Admin) Portal$) matched by the regex that consists solely of
// generic weak tokens/phrases (DS-02 / CG-04).
func regexASTHasGenericWeakBranch(n *syntax.Regexp, compiled, ciCompiled *regexp.Regexp, targetProdLower, targetVendLower string) bool {
	branches, ok := extractFiniteASTStrings(n, 32)
	if !ok || len(branches) == 0 {
		return false
	}
	for _, b := range branches {
		matched := compiled == nil || compiled.MatchString(b) || (ciCompiled != nil && ciCompiled.MatchString(b))
		if matched && isGenericWeakPhrase(strings.ToLower(strings.TrimSpace(b)), targetProdLower, targetVendLower) {
			return true
		}
	}
	return false
}

func isSeparatorCharClass(runes []rune) bool {
	if len(runes) < 2 {
		return false
	}
	hasSpace := false
	for i := 0; i+1 < len(runes); i += 2 {
		lo, hi := runes[i], runes[i+1]
		if lo <= ' ' && ' ' <= hi {
			hasSpace = true
		}
		for r := lo; r <= hi; r++ {
			switch r {
			case ' ', '\t', '\n', '\r', '\f', '\v', '-', '_', '/', ':', '|', '.':
			default:
				return false
			}
		}
	}
	return hasSpace
}

func isSeparatorAST(n *syntax.Regexp) bool {
	if n == nil {
		return false
	}
	switch n.Op {
	case syntax.OpLiteral:
		if len(n.Rune) == 0 {
			return false
		}
		for _, r := range n.Rune {
			switch r {
			case ' ', '\t', '\n', '\r', '\f', '\v', '-', '_', '/', ':', '|', '.':
			default:
				return false
			}
		}
		return true
	case syntax.OpCharClass:
		return isSeparatorCharClass(n.Rune)
	case syntax.OpCapture:
		return len(n.Sub) == 1 && isSeparatorAST(n.Sub[0])
	default:
		return false
	}
}

func extractFiniteASTStrings(n *syntax.Regexp, maxBranches int) ([]string, bool) {
	if n == nil || maxBranches <= 0 {
		return nil, false
	}
	switch n.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return []string{""}, true
	case syntax.OpLiteral:
		return []string{string(n.Rune)}, true
	case syntax.OpCharClass:
		if isSeparatorCharClass(n.Rune) {
			return []string{" "}, true
		}
		// Support case-folded single-letter classes such as [Dd] emitted by Simplify() on (?i) literals.
		var chars []string
		for i := 0; i+1 < len(n.Rune); i += 2 {
			lo, hi := n.Rune[i], n.Rune[i+1]
			if hi-lo > 4 {
				return nil, false
			}
			for r := lo; r <= hi; r++ {
				chars = append(chars, string(r))
				if len(chars) > maxBranches {
					return nil, false
				}
			}
		}
		if len(chars) == 0 {
			return nil, false
		}
		// Deduplicate case-insensitively so (?i) literal sequences don't explode 2^N branches.
		seen := make(map[string]bool, len(chars))
		uniq := make([]string, 0, len(chars))
		for _, c := range chars {
			lc := strings.ToLower(c)
			if !seen[lc] {
				seen[lc] = true
				uniq = append(uniq, lc)
			}
		}
		return uniq, true
	case syntax.OpPlus:
		if len(n.Sub) == 1 && isSeparatorAST(n.Sub[0]) {
			return []string{" "}, true
		}
		return nil, false
	case syntax.OpStar:
		if len(n.Sub) == 1 && isSeparatorAST(n.Sub[0]) {
			return []string{" ", ""}, true
		}
		return nil, false
	case syntax.OpQuest:
		if len(n.Sub) != 1 {
			return nil, false
		}
		sub, ok := extractFiniteASTStrings(n.Sub[0], maxBranches-1)
		if !ok {
			return nil, false
		}
		out := make([]string, 0, len(sub)+1)
		out = append(out, "")
		out = append(out, sub...)
		if len(out) > maxBranches {
			return nil, false
		}
		return out, true
	case syntax.OpRepeat:
		if len(n.Sub) == 1 && isSeparatorAST(n.Sub[0]) {
			if n.Min == 0 {
				return []string{" ", ""}, true
			}
			return []string{" "}, true
		}
		return nil, false
	case syntax.OpCapture:
		if len(n.Sub) != 1 {
			return nil, false
		}
		return extractFiniteASTStrings(n.Sub[0], maxBranches)
	case syntax.OpAlternate:
		var out []string
		for _, sub := range n.Sub {
			parts, ok := extractFiniteASTStrings(sub, maxBranches)
			if !ok {
				return nil, false
			}
			out = append(out, parts...)
			if len(out) > maxBranches {
				return nil, false
			}
		}
		return out, true
	case syntax.OpConcat:
		acc := []string{""}
		for _, sub := range n.Sub {
			parts, ok := extractFiniteASTStrings(sub, maxBranches)
			if !ok {
				return nil, false
			}
			next := make([]string, 0, len(acc)*len(parts))
			for _, a := range acc {
				for _, p := range parts {
					next = append(next, a+p)
					if len(next) > maxBranches {
						return nil, false
					}
				}
			}
			acc = next
		}
		return acc, true
	default:
		return nil, false
	}
}

// isGenericWeakPhrase reports whether a lowercased token is either a single generic weak token
// or a multi-word UI phrase composed exclusively of generic weak tokens and stop-words without
// any product- or vendor-identifying term (DS-02 / CG-04).
func isGenericWeakPhrase(lt, targetProdLower, targetVendLower string) bool {
	if lt == "" {
		return true
	}
	if lt == targetProdLower || lt == targetVendLower {
		return false
	}
	if genericWeakTokens[lt] {
		return true
	}
	words := strings.FieldsFunc(lt, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '-' || r == '_' || r == '/' || r == '\\' ||
			r == '|' || r == ':' || r == '.' || r == ',' || r == '!' || r == '?' ||
			r == '(' || r == ')' || r == '[' || r == ']'
	})
	if len(words) == 0 {
		return true
	}
	genericHits := 0
	for _, w := range words {
		if w == "" {
			continue
		}
		if (targetProdLower != "" && w == targetProdLower) || (targetVendLower != "" && w == targetVendLower) {
			return false
		}
		if genericWeakTokens[w] {
			genericHits++
			continue
		}
		if genericWeakStopWords[w] {
			continue
		}
		return false
	}
	return genericHits > 0
}

func forceFoldCaseAST(n *syntax.Regexp) {
	if n == nil {
		return
	}
	n.Flags |= syntax.FoldCase
	for _, sub := range n.Sub {
		forceFoldCaseAST(sub)
	}
}

func regexASTHasLiteralAnchor(n *syntax.Regexp, minLen int) bool {
	if n == nil {
		return false
	}
	switch n.Op {
	case syntax.OpLiteral:
		return len(string(n.Rune)) >= minLen
	case syntax.OpConcat:
		run := 0
		for _, sub := range n.Sub {
			if sub.Op == syntax.OpLiteral {
				run += len(string(sub.Rune))
				if run >= minLen {
					return true
				}
			} else {
				run = 0
				if regexASTHasLiteralAnchor(sub, minLen) {
					return true
				}
			}
		}
		return false
	case syntax.OpCapture, syntax.OpPlus:
		return len(n.Sub) == 1 && regexASTHasLiteralAnchor(n.Sub[0], minLen)
	case syntax.OpRepeat:
		return n.Min >= 1 && len(n.Sub) == 1 && regexASTHasLiteralAnchor(n.Sub[0], minLen)
	case syntax.OpAlternate:
		if len(n.Sub) == 0 {
			return false
		}
		for _, sub := range n.Sub {
			if !regexASTHasLiteralAnchor(sub, minLen) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func assetHasProductName(a *schema.AssetRecord, prodLower string) bool {
	if prodLower == "" {
		return false
	}
	for _, fp := range a.Fingerprints {
		if strings.EqualFold(fp.Product, prodLower) {
			return true
		}
	}
	return false
}

func describeSpecimen(a *schema.AssetRecord) string {
	if a.HTTP != nil {
		if a.HTTP.Title != "" {
			return a.HTTP.Title
		}
		if a.HTTP.Server != "" {
			return "Server:" + a.HTTP.Server
		}
	}
	if a.Banner != "" {
		line := strings.SplitN(a.Banner, "\n", 2)[0]
		if len(line) > 40 {
			line = line[:40]
		}
		return line
	}
	return a.Protocol
}

func loadNegativeCorpusJSONL(path string, maxRecords int) ([]schema.AssetRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []schema.AssetRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec schema.AssetRecord
		if err := json.Unmarshal([]byte(line), &rec); err == nil {
			out = append(out, rec)
			if maxRecords > 0 && len(out) >= maxRecords {
				break
			}
		}
	}
	return out, sc.Err()
}

// DefaultNegativeCorpus provides 36 heterogeneous real-world boilerplate HTTP/TLS/TCP/SSH/DB
// responses that no product-specific fingerprint (other than the product itself) may match.
func DefaultNegativeCorpus() []schema.AssetRecord {
	mkHTTP := func(srv, title, gen, body string, hdrs map[string]string, cpeStr string) schema.AssetRecord {
		rec := schema.AssetRecord{
			Protocol: "http",
			HTTP: &schema.HTTPInfo{
				StatusCode:    200,
				Server:        srv,
				Title:         title,
				MetaGenerator: gen,
				BodyPreview:   body,
				Headers:       hdrs,
			},
		}
		if cpeStr != "" {
			rec.CPEs = []string{cpeStr}
		}
		return rec
	}
	return []schema.AssetRecord{
		mkHTTP("nginx/1.24.0", "Welcome to nginx!", "", "<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>", map[string]string{"Server": "nginx/1.24.0", "Content-Type": "text/html"}, "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"),
		mkHTTP("Apache/2.4.58 (Ubuntu)", "Apache2 Ubuntu Default Page: It works", "", "<html><body><h1>It works!</h1><p>This is the default web page for this server.</p></body></html>", map[string]string{"Server": "Apache/2.4.58 (Ubuntu)"}, "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"),
		mkHTTP("Microsoft-IIS/10.0", "IIS Windows Server", "", "<html><head><title>IIS Windows Server</title></head><body><img src='iisstart.png'/></body></html>", map[string]string{"Server": "Microsoft-IIS/10.0", "X-Powered-By": "ASP.NET"}, "cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*"),
		mkHTTP("cloudflare", "403 Forbidden", "", "<html><head><title>403 Forbidden</title></head><body><center><h1>403 Forbidden</h1></center><hr><center>cloudflare</center></body></html>", map[string]string{"Server": "cloudflare", "CF-RAY": "8a1b2c3d4e5f-SJC"}, "cpe:2.3:a:cloudflare:cloudflare:*:*:*:*:*:*:*:*"),
		mkHTTP("CloudFront", "ERROR: The request could not be satisfied", "", "<html><body><h1>403 ERROR</h1><p>Generated by cloudfront (CloudFront)</p></body></html>", map[string]string{"Server": "CloudFront", "X-Cache": "Error from cloudfront"}, ""),
		mkHTTP("AkamaiGHost", "Access Denied", "", "<html><head><title>Access Denied</title></head><body><h1>Access Denied</h1>Reference #18.a1b2c3</body></html>", map[string]string{"Server": "AkamaiGHost"}, ""),
		mkHTTP("Caddy", "404 page not found", "", "404 page not found", map[string]string{"Server": "Caddy"}, "cpe:2.3:a:caddyserver:caddy:*:*:*:*:*:*:*:*"),
		mkHTTP("openresty", "502 Bad Gateway", "", "<html><head><title>502 Bad Gateway</title></head><body><h1>502 Bad Gateway</h1><hr>openresty</body></html>", map[string]string{"Server": "openresty"}, "cpe:2.3:a:openresty:openresty:*:*:*:*:*:*:*:*"),
		mkHTTP("Tengine", "404 Not Found", "", "<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>", map[string]string{"Server": "Tengine"}, ""),
		mkHTTP("LiteSpeed", "Home - Example Site", "", "<html><head><title>Home - Example Site</title></head><body><nav>Home About Contact</nav></body></html>", map[string]string{"Server": "LiteSpeed"}, ""),
		mkHTTP("Werkzeug/3.0.1 Python/3.11", "Not Found", "", "<!doctype html><title>404 Not Found</title><h1>Not Found</h1>", map[string]string{"Server": "Werkzeug/3.0.1 Python/3.11"}, ""),
		mkHTTP("gunicorn", "API Gateway", "", `{"status":"ok","service":"api","version":"1.0"}`, map[string]string{"Server": "gunicorn", "Content-Type": "application/json"}, ""),
		mkHTTP("envoy", "upstream connect error", "", "upstream connect error or disconnect/reset before headers", map[string]string{"Server": "envoy"}, ""),
		mkHTTP("", "Whitelabel Error Page", "", "<html><body><h1>Whitelabel Error Page</h1><p>This application has no explicit mapping for /error</p></body></html>", map[string]string{"Content-Type": "text/html"}, ""),
		mkHTTP("", "Index of /", "", "<html><head><title>Index of /</title></head><body><h1>Index of /</h1><pre><a href='../'>../</a></pre></body></html>", map[string]string{"Content-Type": "text/html"}, ""),
		mkHTTP("", "Login - Admin Portal", "", "<html><head><title>Login - Admin Portal</title></head><body><form method='post'><input name='username'/><input type='password' name='password'/><button>Sign In</button></form></body></html>", map[string]string{"Set-Cookie": "SESSIONID=abc123; HttpOnly"}, ""),
		mkHTTP("", "Dashboard", "", "<!DOCTYPE html><html><head><title>Dashboard</title></head><body><div id='root'></div><script src='/static/js/main.chunk.js'></script></body></html>", map[string]string{"X-Frame-Options": "SAMEORIGIN"}, ""),
		mkHTTP("", "Enterprise Management System", "", "<html><head><title>Enterprise Management System</title></head><body><div id='app'>Loading management console...</div></body></html>", map[string]string{"Content-Type": "text/html"}, ""),
		mkHTTP("", "系统登录 - 统一管理平台", "", "<!DOCTYPE html><html><head><title>系统登录 - 统一管理平台</title></head><body><div class='login-box'><h2>欢迎登录后台管理系统</h2><input placeholder='用户名'/><input placeholder='密码'/></div></body></html>", map[string]string{"Content-Type": "text/html; charset=utf-8"}, ""),
		mkHTTP("", "企业门户首页", "", "<html><head><title>企业门户首页</title></head><body><header>公司简介 产品中心 联系我们</header><footer>京ICP备12345678号</footer></body></html>", map[string]string{"Content-Type": "text/html"}, ""),
		mkHTTP("", "React App", "", "<!doctype html><html lang='en'><head><title>React App</title></head><body><noscript>You need to enable JavaScript to run this app.</noscript><div id='root'></div></body></html>", map[string]string{"Content-Type": "text/html"}, ""),
		mkHTTP("", "Vite + Vue", "", "<!DOCTYPE html><html><head><title>Vite + Vue</title></head><body><div id='app'></div><script type='module' src='/src/main.ts'></script></body></html>", map[string]string{"Content-Type": "text/html"}, ""),
		mkHTTP("", "Create Next App", "", "<!DOCTYPE html><html><head><title>Create Next App</title></head><body><div id='__next'></div></body></html>", map[string]string{"X-Powered-By": "Next.js"}, ""),
		mkHTTP("", "503 Service Temporarily Unavailable", "", "<html><head><title>503 Service Temporarily Unavailable</title></head><body><h1>Service Unavailable</h1></body></html>", map[string]string{"Retry-After": "60"}, ""),
		mkHTTP("", "401 Authorization Required", "", "<html><head><title>401 Authorization Required</title></head><body><h1>401 Unauthorized</h1></body></html>", map[string]string{"WWW-Authenticate": `Basic realm="Restricted"`}, ""),
		mkHTTP("", "Health Check OK", "", `{"healthy":true,"uptime":12345,"status":"running"}`, map[string]string{"Content-Type": "application/json"}, ""),
		mkHTTP("", "Swagger UI", "", "<html><head><title>Swagger UI</title></head><body><div id='swagger-ui'></div></body></html>", map[string]string{"Content-Type": "text/html"}, ""),
		mkHTTP("", "Webmail Login", "", "<html><head><title>Webmail Login</title></head><body><form><input name='email'/><input type='password'/></form></body></html>", map[string]string{"Content-Type": "text/html"}, ""),
		mkHTTP("", "Router Configuration", "", "<html><head><title>Router Configuration</title></head><body><h1>Network Device Status</h1></body></html>", map[string]string{"Content-Type": "text/html"}, ""),
		mkHTTP("Jetty(9.4.53.v20231009)", "Error 404 - Not Found", "", "<html><head><title>Error 404 - Not Found</title></head><body><h2>HTTP ERROR 404 Not Found</h2></body></html>", map[string]string{"Server": "Jetty(9.4.53.v20231009)"}, "cpe:2.3:a:eclipse:jetty:9.4.53:*:*:*:*:*:*:*"),
		{Protocol: "ssh", Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6", CPEs: []string{"cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"}},
		{Protocol: "smtp", Banner: "220 mail.example.com ESMTP Postfix (Ubuntu)", CPEs: []string{"cpe:2.3:a:postfix:postfix:*:*:*:*:*:*:*:*"}},
		{Protocol: "ftp", Banner: "220 (vsFTPd 3.0.5)", CPEs: []string{"cpe:2.3:a:vsftpd_project:vsftpd:3.0.5:*:*:*:*:*:*:*"}},
		{Protocol: "redis", Banner: "-NOAUTH Authentication required.\r\n", CPEs: []string{"cpe:2.3:a:redis:redis:*:*:*:*:*:*:*:*"}},
		{Protocol: "mysql", Banner: "8.0.36-0ubuntu0.22.04.1\x00mysql_native_password", CPEs: []string{"cpe:2.3:a:oracle:mysql:8.0.36:*:*:*:*:*:*:*"}},
		{Protocol: "https", TLS: &schema.TLSInfo{Subject: "CN=example.com", Issuer: "CN=R3, O=Let's Encrypt, C=US", SANs: []string{"example.com", "www.example.com"}}, HTTP: &schema.HTTPInfo{StatusCode: 200, Title: "Example Domain", BodyPreview: "<html><body><h1>Example Domain</h1></body></html>"}},
		// Expanded heterogeneous negative baselines (CG-03: cloud/LB/proxy/IoT/printer/DB/mail/ICS/framework pages -> 72 specimens).
		mkHTTP("AmazonS3", "AccessDenied", "", `<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code></Error>`, map[string]string{"Server": "AmazonS3", "x-amz-request-id": "ABC123"}, ""),
		mkHTTP("awselb/2.0", "502 Bad Gateway", "", "<html><head><title>502 Bad Gateway</title></head><body><h1>502 Bad Gateway</h1></body></html>", map[string]string{"Server": "awselb/2.0"}, ""),
		mkHTTP("Google Frontend", "Error 404 (Not Found)!!1", "", "<p><b>404.</b> That's an error.</p>", map[string]string{"Server": "Google Frontend"}, ""),
		mkHTTP("ECS (dcb/7F83)", "404 - Not Found", "", "404 Not Found", map[string]string{"Server": "ECS (dcb/7F83)"}, ""),
		mkHTTP("Varnish", "503 Backend fetch failed", "", "<h1>Error 503 Backend fetch failed</h1><p>Guru Meditation:</p>", map[string]string{"Server": "Varnish", "Via": "1.1 varnish"}, "cpe:2.3:a:varnish_cache_project:varnish_cache:*:*:*:*:*:*:*:*"),
		mkHTTP("HAProxy", "503 Service Unavailable", "", "<html><body><h1>503 Service Unavailable</h1>No server is available to handle this request.</body></html>", map[string]string{"Server": "HAProxy"}, "cpe:2.3:a:haproxy:haproxy:*:*:*:*:*:*:*:*"),
		mkHTTP("Traefik", "404 page not found", "", "404 page not found\n", map[string]string{"Server": "Traefik"}, "cpe:2.3:a:traefik:traefik:*:*:*:*:*:*:*:*"),
		mkHTTP("Apache-Coyote/1.1", "HTTP Status 404 – Not Found", "", "<h1>HTTP Status 404 – Not Found</h1><hr/><p><b>Type</b> Status Report</p>", map[string]string{"Server": "Apache-Coyote/1.1"}, "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*"),
		mkHTTP("Undertow", "Not Found", "", "Not Found", map[string]string{"Server": "Undertow"}, ""),
		mkHTTP("Kestrel", "Error", "", "An unhandled exception occurred while processing the request.", map[string]string{"Server": "Kestrel"}, ""),
		mkHTTP("uvicorn", "Not Found", "", `{"detail":"Not Found"}`, map[string]string{"Server": "uvicorn", "Content-Type": "application/json"}, ""),
		mkHTTP("TwistedWeb/23.10.0", "No Such Resource", "", "<html><head><title>404 - No Such Resource</title></head><body>No such child resource.</body></html>", map[string]string{"Server": "TwistedWeb/23.10.0"}, ""),
		mkHTTP("TornadoServer/6.4", "404: Not Found", "", "<html><title>404: Not Found</title><body>404: Not Found</body></html>", map[string]string{"Server": "TornadoServer/6.4"}, ""),
		mkHTTP("Cowboy", "Not Found", "", "Not Found", map[string]string{"Server": "Cowboy"}, ""),
		mkHTTP("Waitress", "Not Found", "", "404 Not Found", map[string]string{"Server": "Waitress"}, ""),
		mkHTTP("lighttpd/1.4.73", "404 Not Found", "", "<?xml version=\"1.0\"?><title>404 - Not Found</title>", map[string]string{"Server": "lighttpd/1.4.73"}, "cpe:2.3:a:lighttpd:lighttpd:1.4.73:*:*:*:*:*:*:*"),
		mkHTTP("Boa/0.94.14rc21", "401 Unauthorized", "", "<html><head><title>401 Unauthorized</title></head><body>Unauthorized</body></html>", map[string]string{"Server": "Boa/0.94.14rc21"}, ""),
		mkHTTP("GoAhead-Webs", "Login", "", "<html><head><title>Login</title></head><body><form action='/goform/login'></form></body></html>", map[string]string{"Server": "GoAhead-Webs"}, ""),
		mkHTTP("mini_httpd/1.30", "403 Forbidden", "", "<html><head><title>403 Forbidden</title></head><body>Forbidden</body></html>", map[string]string{"Server": "mini_httpd/1.30"}, ""),
		mkHTTP("HP-ChaiSOE/1.0", "HP Embedded Web Server", "", "<html><head><title>HP Embedded Web Server</title></head><body>/hp/device/this.LCDispatcher</body></html>", map[string]string{"Server": "HP-ChaiSOE/1.0"}, ""),
		mkHTTP("BigIP", "BIG-IP", "", "<html><head><title>BIG-IP</title></head><body><a href='/tmui/login.jsp'>Login</a></body></html>", map[string]string{"Server": "BigIP"}, ""),
		mkHTTP("cisco-IOS", "401 Unauthorized", "", "<html><head><title>401 Unauthorized</title></head><body>Authorization Required</body></html>", map[string]string{"Server": "cisco-IOS"}, ""),
		mkHTTP("Virata-EmWeb/R6_2_1", "Device Management", "", "<html><head><title>Device Management</title></head><body>System Summary</body></html>", map[string]string{"Server": "Virata-EmWeb/R6_2_1"}, ""),
		mkHTTP("Microsoft-HTTPAPI/2.0", "Not Found", "", "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN\"><h2>Not Found</h2><p>HTTP Error 404. The requested resource is not found.</p>", map[string]string{"Server": "Microsoft-HTTPAPI/2.0"}, ""),
		mkHTTP("squid/5.7", "ERROR: The requested URL could not be retrieved", "", "<h1>ERROR</h1><p>The requested URL could not be retrieved</p>", map[string]string{"Server": "squid/5.7"}, "cpe:2.3:a:squid-cache:squid:5.7:*:*:*:*:*:*:*"),
		mkHTTP("", "Just a moment...", "", "<html><head><title>Just a moment...</title></head><body>Checking your browser before accessing...</body></html>", map[string]string{"Content-Type": "text/html"}, ""),
		mkHTTP("", "Under Construction", "", "<html><head><title>Under Construction</title></head><body><h1>Coming Soon</h1></body></html>", map[string]string{"Content-Type": "text/html"}, ""),
		mkHTTP("", "Parking Page", "", "<html><head><title>Parking Page</title></head><body>This domain is parked.</body></html>", map[string]string{"Content-Type": "text/html"}, ""),
		mkHTTP("", "GraphQL Playground", "", "<html><head><title>GraphQL Playground</title></head><body><div id='root'></div></body></html>", map[string]string{"Content-Type": "text/html"}, ""),
		mkHTTP("", "Sign in · Single Sign-On", "", "<html><head><title>Sign in · Single Sign-On</title></head><body><form><input name='login'/></form></body></html>", map[string]string{"Content-Type": "text/html"}, ""),
		{Protocol: "ssh", Banner: "SSH-2.0-dropbear_2022.83", CPEs: []string{"cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2022.83:*:*:*:*:*:*:*"}},
		{Protocol: "postgres", Banner: "PostgreSQL SSL supported", CPEs: []string{"cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*"}},
		{Protocol: "imap", Banner: "* OK [CAPABILITY IMAP4rev1] Dovecot ready.", CPEs: []string{"cpe:2.3:a:dovecot:dovecot:*:*:*:*:*:*:*:*"}},
		{Protocol: "pop3", Banner: "+OK Dovecot ready.", CPEs: []string{"cpe:2.3:a:dovecot:dovecot:*:*:*:*:*:*:*:*"}},
		{Protocol: "vnc", Banner: "RFB 003.008", CPEs: []string{}},
		{Protocol: "snmp", Transport: "udp", Banner: "SNMPv2c Linux router 5.15.0"},
	}
}
