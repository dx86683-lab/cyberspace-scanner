package dsl

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/cpe"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/query"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"gopkg.in/yaml.v3"
)

// Matcher defines a single field condition inside a CFS v1.1 cross-field fingerprint rule.
type Matcher struct {
	Field         string   `json:"field" yaml:"field"`
	Contains      []string `json:"contains,omitempty" yaml:"contains,omitempty"`
	NotContains   []string `json:"not_contains,omitempty" yaml:"not_contains,omitempty"`
	Equals        []string `json:"equals,omitempty" yaml:"equals,omitempty"`                   // Exact full-field equality (==)
	Prefix        []string `json:"prefix,omitempty" yaml:"prefix,omitempty"`                   // Suricata startswith
	Suffix        []string `json:"suffix,omitempty" yaml:"suffix,omitempty"`                   // Suricata endswith
	Hex           []string `json:"hex,omitempty" yaml:"hex,omitempty"`                         // YARA/Nuclei binary hex pattern (e.g. "4d 5a 90 00")
	Regex         string   `json:"regex,omitempty" yaml:"regex,omitempty"`                     // Go RE2 linear-time regex
	FastPattern   string   `json:"fast_pattern,omitempty" yaml:"fast_pattern,omitempty"`       // Suricata explicit MPM anchor override
	CaseSensitive bool     `json:"case_sensitive,omitempty" yaml:"case_sensitive,omitempty"`   // Disable ASCII case-folding when true
	Negate        bool     `json:"negate,omitempty" yaml:"negate,omitempty"`                   // Coraza/Sigma-style matcher negation
	StatusCode    int      `json:"status_code,omitempty" yaml:"status_code,omitempty"`
}

type compiledMatcher struct {
	m                Matcher
	rawContains      []string
	lowerContains    []string
	rawNotContains   []string
	lowerNotContains []string
	rawEquals        []string
	lowerEquals      []string
	rawPrefix        []string
	lowerPrefix      []string
	rawSuffix        []string
	lowerSuffix      []string
	hexBytes         []string // decoded raw binary substrings
	re               *regexp.Regexp
}

// Rule defines a CFS v1.1 declarative fingerprint and version extraction template.
type Rule struct {
	ID           string    `json:"id" yaml:"id"`
	Product      string    `json:"product" yaml:"product"`
	Vendor       string    `json:"vendor,omitempty" yaml:"vendor,omitempty"`
	Category     string    `json:"category" yaml:"category"`
	Protocol     string    `json:"protocol" yaml:"protocol"`
	CPE          string    `json:"cpe,omitempty" yaml:"cpe,omitempty"`
	Confidence   int       `json:"confidence,omitempty" yaml:"confidence,omitempty"`
	Implies      []string  `json:"implies,omitempty" yaml:"implies,omitempty"`
	Excludes     []string  `json:"excludes,omitempty" yaml:"excludes,omitempty"` // Wappalyzer-style mutual exclusion disambiguation
	Field        string    `json:"field,omitempty" yaml:"field,omitempty"`
	Contains     []string  `json:"contains,omitempty" yaml:"contains,omitempty"`
	NotContains  []string  `json:"not_contains,omitempty" yaml:"not_contains,omitempty"`
	Regex        string    `json:"regex,omitempty" yaml:"regex,omitempty"`
	VersionRegex string    `json:"version_regex,omitempty" yaml:"version_regex,omitempty"`
	Condition    string    `json:"condition,omitempty" yaml:"condition,omitempty"` // "and" (default) | "or"
	Matchers     []Matcher `json:"matchers,omitempty" yaml:"matchers,omitempty"`   // CFS v1.1 cross-field matchers
	Expr         string    `json:"expr,omitempty" yaml:"expr,omitempty"`           // Optional boolean expression AST (CFS v1.1)
	Tags         []string  `json:"tags,omitempty" yaml:"tags,omitempty"`
	EvidenceTier string    `json:"evidence_tier,omitempty" yaml:"evidence_tier,omitempty"` // "docker-verified" | "repo-static" | "llm-candidate" | "curated"
	Provenance   string    `json:"provenance,omitempty" yaml:"provenance,omitempty"`       // e.g. "github:org/repo", "docker:img", "llm:openai/model"
}

type yamlStringList []string

func (l *yamlStringList) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		if value.Tag == "!!null" {
			*l = nil
			return nil
		}
		var s string
		if err := value.Decode(&s); err != nil {
			return err
		}
		if s != "" {
			*l = []string{s}
		}
		return nil
	case yaml.SequenceNode:
		var seq []string
		if err := value.Decode(&seq); err != nil {
			return err
		}
		*l = seq
		return nil
	default:
		return fmt.Errorf("yaml: expected string or sequence at line %d", value.Line)
	}
}

func (m *Matcher) UnmarshalYAML(value *yaml.Node) error {
	var raw struct {
		Field         string         `yaml:"field"`
		Contains      yamlStringList `yaml:"contains"`
		NotContains   yamlStringList `yaml:"not_contains"`
		Equals        yamlStringList `yaml:"equals"`
		Prefix        yamlStringList `yaml:"prefix"`
		Suffix        yamlStringList `yaml:"suffix"`
		Hex           yamlStringList `yaml:"hex"`
		Regex         string         `yaml:"regex"`
		FastPattern   string         `yaml:"fast_pattern"`
		CaseSensitive bool           `yaml:"case_sensitive"`
		Negate        bool           `yaml:"negate"`
		StatusCode    int            `yaml:"status_code"`
	}
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*m = Matcher{
		Field:         raw.Field,
		Contains:      []string(raw.Contains),
		NotContains:   []string(raw.NotContains),
		Equals:        []string(raw.Equals),
		Prefix:        []string(raw.Prefix),
		Suffix:        []string(raw.Suffix),
		Hex:           []string(raw.Hex),
		Regex:         raw.Regex,
		FastPattern:   raw.FastPattern,
		CaseSensitive: raw.CaseSensitive,
		Negate:        raw.Negate,
		StatusCode:    raw.StatusCode,
	}
	return nil
}

func (r *Rule) UnmarshalYAML(value *yaml.Node) error {
	var raw struct {
		ID           string         `yaml:"id"`
		Product      string         `yaml:"product"`
		Vendor       string         `yaml:"vendor"`
		Category     string         `yaml:"category"`
		Protocol     string         `yaml:"protocol"`
		CPE          string         `yaml:"cpe"`
		Confidence   int            `yaml:"confidence"`
		Implies      yamlStringList `yaml:"implies"`
		Excludes     yamlStringList `yaml:"excludes"`
		Field        string         `yaml:"field"`
		Contains     yamlStringList `yaml:"contains"`
		NotContains  yamlStringList `yaml:"not_contains"`
		Regex        string         `yaml:"regex"`
		VersionRegex string         `yaml:"version_regex"`
		Condition    string         `yaml:"condition"`
		Matchers     []Matcher      `yaml:"matchers"`
		Expr         string         `yaml:"expr"`
		Tags         yamlStringList `yaml:"tags"`
		EvidenceTier string         `yaml:"evidence_tier"`
		Provenance   string         `yaml:"provenance"`
	}
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*r = Rule{
		ID:           raw.ID,
		Product:      raw.Product,
		Vendor:       raw.Vendor,
		Category:     raw.Category,
		Protocol:     raw.Protocol,
		CPE:          raw.CPE,
		Confidence:   raw.Confidence,
		Implies:      []string(raw.Implies),
		Excludes:     []string(raw.Excludes),
		Field:        raw.Field,
		Contains:     []string(raw.Contains),
		NotContains:  []string(raw.NotContains),
		Regex:        raw.Regex,
		VersionRegex: raw.VersionRegex,
		Condition:    raw.Condition,
		Matchers:     raw.Matchers,
		Expr:         raw.Expr,
		Tags:         []string(raw.Tags),
		EvidenceTier: raw.EvidenceTier,
		Provenance:   raw.Provenance,
	}
	return nil
}

type compiledRule struct {
	rule      Rule
	matchers  []compiledMatcher
	astExpr   query.Expr
	versionRe *regexp.Regexp
	orLogic   bool
}

// matchScratch is pooled per goroutine (Coraza-style) using a monotonic generation counter
// so visited tracking is O(1) without clearing large slices on every asset.
type matchScratch struct {
	visited []uint32
	gen     uint32
	hdrBuf  []byte
	certBuf []byte
	anyBuf  []byte
}

// Engine executes CFS v1.0 rules using Suricata-style sticky-buffer flat DFAs,
// fast_pattern rarity selection, Phase-0 O(1) exact hash maps, and Coraza-style zero-clear scratch pooling.
type Engine struct {
	rules []compiledRule

	// Phase 0: O(1) exact hash maps (icon_hash, dom_hash, body_hash, header_hash, jarm, ja4s)
	exactIconHash   map[string][]int
	exactDOMHash    map[string][]int
	exactBodyHash   map[string][]int
	exactHeaderHash map[string][]int
	exactJARM       map[string][]int
	exactJA4S       map[string][]int

	// Phase 1: Suricata Sticky-Buffer Flat DFAs (zero string concatenation!)
	serverAC  *AhoCorasick
	titleAC   *AhoCorasick
	headersAC *AhoCorasick
	bodyAC    *AhoCorasick
	metaAC    *AhoCorasick
	bannerAC  *AhoCorasick
	certAC    *AhoCorasick
	anyAC     *AhoCorasick

	unanchored    []int
	cpeVPIndex    map[string][]int // "part:vendor:product" & "*:vendor:product" -> rule indices
	prodNameIndex map[string][]int // normalized lowercase product name -> rule indices
	scratchPool   sync.Pool
}

// commonBoilerplate penalizes low-entropy HTTP/protocol tokens during fast_pattern selection.
var commonBoilerplate = map[string]bool{
	"http": true, "https": true, "html": true, "server": true, "content": true,
	"type": true, "text": true, "200": true, "ok": true, "index": true, "login": true,
}

// NewEngine compiles Rules into Sticky-Buffer Flat DFAs + O(1) Exact Hash Maps.
func NewEngine(rules []Rule) (*Engine, error) {
	eng := &Engine{
		rules:           make([]compiledRule, 0, len(rules)),
		exactIconHash:   make(map[string][]int),
		exactDOMHash:    make(map[string][]int),
		exactBodyHash:   make(map[string][]int),
		exactHeaderHash: make(map[string][]int),
		exactJARM:       make(map[string][]int),
		exactJA4S:       make(map[string][]int),
		serverAC:        NewAhoCorasick(),
		titleAC:         NewAhoCorasick(),
		headersAC:       NewAhoCorasick(),
		bodyAC:          NewAhoCorasick(),
		metaAC:          NewAhoCorasick(),
		bannerAC:        NewAhoCorasick(),
		certAC:          NewAhoCorasick(),
		anyAC:           NewAhoCorasick(),
		cpeVPIndex:      make(map[string][]int, len(rules)/2),
		prodNameIndex:   make(map[string][]int, len(rules)),
	}

	// Pass 1: parse Rule.Expr ASTs once and count corpus-wide literal document frequency (DF)
	// across BOTH structured Matchers and all declarative Rule.Expr rules using ASCII-folded keys.
	freq := make(map[string]int, len(rules)*2)
	parsedExprs := make([]query.Expr, len(rules))
	for i, r := range rules {
		if r.ID == "" || r.Product == "" {
			continue
		}
		if exprStr := strings.TrimSpace(r.Expr); exprStr != "" {
			ast, err := query.Parse(exprStr)
			if err != nil {
				return nil, fmt.Errorf("rule %q invalid expr %q: %w", r.ID, exprStr, err)
			}
			// DS-03: Reject unknown named fields in Rule.Expr at compile time so expressions never
			// silently match unrelated banner content.
			if err := query.ValidateFields(ast); err != nil {
				return nil, fmt.Errorf("rule %q invalid expr %q: %w", r.ID, exprStr, err)
			}
			parsedExprs[i] = ast
			for _, pred := range query.ExtractAllPositivePreds(ast) {
				if safe := toLowerSafeAnchor(pred.Value); safe != "" {
					freq[safe]++
				}
			}
			continue
		}
		for _, c := range r.Contains {
			if folded := asciiFoldString(c); folded != "" {
				freq[folded]++
			}
		}
		for _, m := range r.Matchers {
			for _, c := range m.Contains {
				if folded := asciiFoldString(c); folded != "" {
					freq[folded]++
				}
			}
			for _, eq := range m.Equals {
				if safe := simpleFoldSafeAnchor(eq); safe != "" {
					freq[safe]++
				}
			}
		}
	}

	exprScorer := func(field, val string) int {
		safe := toLowerSafeAnchor(val)
		if safe == "" {
			return -1 << 29
		}
		return scoreFieldAnchor(field, safe, freq[safe])
	}

	// Pass 2: compile rules and route anchors into sticky buffers or O(1) exact hash maps.
	for i, r := range rules {
		if r.ID == "" || r.Product == "" {
			continue
		}
		cr := compiledRule{
			rule:    r,
			orLogic: strings.EqualFold(r.Condition, "or"),
		}
		if r.VersionRegex != "" {
			vre, err := regexp.Compile(r.VersionRegex)
			if err != nil {
				return nil, fmt.Errorf("rule %q invalid version_regex %q: %w", r.ID, r.VersionRegex, err)
			}
			cr.versionRe = vre
		}

		ruleIdx := len(eng.rules)
		anchored := false

		// Fast path for CFS boolean expression rules (Rule.Expr) with unified DF-rarity & field scoring.
		if strings.TrimSpace(r.Expr) != "" {
			ast := parsedExprs[i]
			cr.astExpr = ast
			if anchors, ok := query.ExtractAnchorGroupsWithScorer(ast, exprScorer); ok && len(anchors) > 0 {
				allSafe := true
				safeAnchors := make([]query.PositivePred, 0, len(anchors))
				for _, anc := range anchors {
					fld := normalizeFieldName(anc.Field)
					if isExactHashField(fld) {
						safeAnchors = append(safeAnchors, query.PositivePred{Field: fld, Value: strings.ToLower(anc.Value)})
						continue
					}
					safe := toLowerSafeAnchor(anc.Value)
					if safe == "" {
						allSafe = false
						break
					}
					safeAnchors = append(safeAnchors, query.PositivePred{Field: fld, Value: safe})
				}
				if allSafe {
					for _, anc := range safeAnchors {
						eng.registerAnchor(anc.Field, anc.Value, ruleIdx)
					}
					anchored = true
				}
			}
			eng.rules = append(eng.rules, cr)
			if !anchored {
				eng.unanchored = append(eng.unanchored, ruleIdx)
			}
			eng.indexRuleCPEAndName(r, ruleIdx)
			continue
		}

		rawMatchers := r.Matchers
		if len(rawMatchers) == 0 {
			rawMatchers = []Matcher{{
				Field:       r.Field,
				Contains:    r.Contains,
				NotContains: r.NotContains,
				Regex:       r.Regex,
			}}
		}
		for _, m := range rawMatchers {
			// DS-01 / DS-03: Validate and canonicalize matcher field names at compile time so
			// unknown fields never silently fall back to "any" / banner matching.
			if !isKnownMatcherField(m.Field) {
				return nil, fmt.Errorf("dsl: rule %q unknown matcher field %q", r.ID, m.Field)
			}
			m.Field = normalizeFieldName(m.Field)
			cm := compiledMatcher{m: m}
			for _, c := range m.Contains {
				if c != "" {
					cm.rawContains = append(cm.rawContains, c)
					cm.lowerContains = append(cm.lowerContains, asciiFoldString(c))
				}
			}
			for _, nc := range m.NotContains {
				if nc != "" {
					cm.rawNotContains = append(cm.rawNotContains, nc)
					cm.lowerNotContains = append(cm.lowerNotContains, asciiFoldString(nc))
				}
			}
			for _, eq := range m.Equals {
				if eq != "" {
					cm.rawEquals = append(cm.rawEquals, eq)
					cm.lowerEquals = append(cm.lowerEquals, asciiFoldString(eq))
				}
			}
			for _, pf := range m.Prefix {
				if pf != "" {
					cm.rawPrefix = append(cm.rawPrefix, pf)
					cm.lowerPrefix = append(cm.lowerPrefix, asciiFoldString(pf))
				}
			}
			for _, sf := range m.Suffix {
				if sf != "" {
					cm.rawSuffix = append(cm.rawSuffix, sf)
					cm.lowerSuffix = append(cm.lowerSuffix, asciiFoldString(sf))
				}
			}
			for _, hx := range m.Hex {
				cleanHex := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(hx), " ", ""), "\\x", "")
				if cleanHex == "" {
					continue
				}
				decoded, err := hex.DecodeString(cleanHex)
				if err != nil {
					return nil, fmt.Errorf("dsl: rule %q invalid hex %q: %w", r.ID, hx, err)
				}
				if len(decoded) > 0 {
					cm.hexBytes = append(cm.hexBytes, string(decoded))
				}
			}
			if m.Regex != "" {
				re, err := regexp.Compile(m.Regex)
				if err != nil {
					return nil, fmt.Errorf("dsl: rule %q invalid regex: %w", r.ID, err)
				}
				cm.re = re
			}
			cr.matchers = append(cr.matchers, cm)
		}

		// Suricata-style anchor selection across all compiled matchers:
		// - For OR rules, EVERY matcher must be anchorable; if any branch cannot be anchored, fall back to unanchored without dropping matchers.
		// - For AND rules, pick the single rarest anchorable matcher (and register all OR-alternatives inside Equals/Prefix/Suffix/exact-hash).
		matcherAnchors := func(cm *compiledMatcher) ([]string, bool) {
			if cm.m.Negate {
				return nil, false
			}
			fld := normalizeFieldName(cm.m.Field)
			if fp := strings.TrimSpace(cm.m.FastPattern); fp != "" && !isExactHashField(fld) {
				// Only accept FastPattern as an Aho-Corasick pre-filter when it is fold-safe for the
				// guaranteeing predicate and mathematically guaranteed to appear in every matching input.
				var safeAnchor string
				if cm.m.Regex != "" {
					if !cm.m.CaseSensitive || regexUsesFoldCase(cm.m.Regex) {
						safeAnchor = regexFoldSafeAnchor(fp)
					} else if s, _ := regexLiteralSafeAnchor(fp, false); s != "" {
						safeAnchor = s
					}
				} else if cm.m.CaseSensitive {
					safeAnchor = asciiFoldString(fp)
				} else {
					foldedFP := asciiFoldString(fp)
					// Contains/Hex use pure ASCII folding (containsFoldASCII), matching the DFA 1:1.
					guaranteedByASCII := false
					for _, c := range cm.rawContains {
						if strings.Contains(asciiFoldString(c), foldedFP) {
							guaranteedByASCII = true
							break
						}
					}
					if !guaranteedByASCII {
						for _, h := range cm.hexBytes {
							if strings.Contains(asciiFoldString(h), foldedFP) {
								guaranteedByASCII = true
								break
							}
						}
					}
					if guaranteedByASCII {
						safeAnchor = foldedFP
					} else {
						safeAnchor = simpleFoldSafeAnchor(fp)
					}
				}
				if safeAnchor != "" && matcherGuaranteesAnchor(cm, safeAnchor) {
					return []string{safeAnchor}, true
				}
				// Fall through to safe anchor extraction / unanchored evaluation.
			}
			// Exact hash fields only route Equals into Phase-0 exact-equality maps;
			// partial substring Contains falls back cleanly so substring hash rules are never missed.
			if isExactHashField(fld) {
				if len(cm.lowerEquals) > 0 {
					return cm.lowerEquals, true
				}
				return nil, false
			}
			// Contains and Hex are logical AND within a matcher -> pick the single rarest literal.
			// evalMatcher evaluates Contains with pure-ASCII containsFoldASCII, matching the DFA 1:1.
			var andCandidates []string
			for _, c := range cm.rawContains {
				if folded := asciiFoldString(c); folded != "" {
					andCandidates = append(andCandidates, folded)
				}
			}
			andCandidates = append(andCandidates, cm.hexBytes...)
			if cm.m.Regex != "" {
				if lit := extractRegexRequiredLiteral(cm.m.Regex); lit != "" {
					andCandidates = append(andCandidates, lit)
				}
			}
			if len(andCandidates) > 0 {
				return []string{pickFastPattern(andCandidates, freq)}, true
			}
			// Equals / Prefix / Suffix are logical OR within a matcher -> MUST register every alternative so none are missed!
			if len(cm.lowerEquals) > 0 {
				return safeAnchorSlice(cm.rawEquals, cm.m.CaseSensitive)
			}
			if len(cm.lowerPrefix) > 0 {
				return safeAnchorSlice(cm.rawPrefix, cm.m.CaseSensitive)
			}
			if len(cm.lowerSuffix) > 0 {
				return safeAnchorSlice(cm.rawSuffix, cm.m.CaseSensitive)
			}
			return nil, false
		}

		if cr.orLogic {
			allAnchored := len(cr.matchers) > 0
			type pendingAnchor struct {
				fld  string
				lits []string
			}
			var pending []pendingAnchor
			for i := range cr.matchers {
				lits, ok := matcherAnchors(&cr.matchers[i])
				if !ok {
					allAnchored = false
					break
				}
				pending = append(pending, pendingAnchor{fld: normalizeFieldName(cr.matchers[i].m.Field), lits: lits})
			}
			if allAnchored {
				for _, pa := range pending {
					for _, lit := range pa.lits {
						eng.registerAnchor(pa.fld, lit, ruleIdx)
					}
				}
				anchored = true
			}
		} else {
			bestScore := -1 << 30
			var bestField string
			var bestLits []string
			for i := range cr.matchers {
				lits, ok := matcherAnchors(&cr.matchers[i])
				if !ok {
					continue
				}
				fld := normalizeFieldName(cr.matchers[i].m.Field)
				sc := scoreFieldAnchor(fld, lits[0], freq[lits[0]]) - (len(lits)-1)*45
				if sc > bestScore {
					bestScore = sc
					bestField = fld
					bestLits = lits
				}
			}
			if len(bestLits) > 0 {
				for _, lit := range bestLits {
					eng.registerAnchor(bestField, lit, ruleIdx)
				}
				anchored = true
			}
		}

		eng.rules = append(eng.rules, cr)
		if !anchored {
			eng.unanchored = append(eng.unanchored, ruleIdx)
		}
		eng.indexRuleCPEAndName(r, ruleIdx)
	}

	// Build all sticky-buffer flat DFAs.
	eng.serverAC.Build()
	eng.titleAC.Build()
	eng.headersAC.Build()
	eng.bodyAC.Build()
	eng.metaAC.Build()
	eng.bannerAC.Build()
	eng.certAC.Build()
	eng.anyAC.Build()

	nRules := len(eng.rules)
	eng.scratchPool = sync.Pool{
		New: func() any {
			return &matchScratch{
				visited: make([]uint32, nRules),
				gen:     0,
			}
		},
	}
	return eng, nil
}

func (e *Engine) indexRuleCPEAndName(r Rule, ruleIdx int) {
	if r.CPE != "" {
		if rw, perr := cpe.Parse(strings.ReplaceAll(r.CPE, "${version}", "*")); perr == nil && rw.Product != "" && rw.Product != "*" {
			kExact := rw.Part + ":" + rw.Vendor + ":" + rw.Product
			e.cpeVPIndex[kExact] = append(e.cpeVPIndex[kExact], ruleIdx)
			kAnyPart := "*:" + rw.Vendor + ":" + rw.Product
			e.cpeVPIndex[kAnyPart] = append(e.cpeVPIndex[kAnyPart], ruleIdx)
		}
	}
	if lp := strings.ToLower(strings.TrimSpace(r.Product)); lp != "" {
		e.prodNameIndex[lp] = append(e.prodNameIndex[lp], ruleIdx)
		if norm := strings.ReplaceAll(strings.ReplaceAll(lp, "-", " "), "_", " "); norm != lp {
			e.prodNameIndex[norm] = append(e.prodNameIndex[norm], ruleIdx)
		}
	}
}

func asciiFoldString(s string) string {
	b := []byte(s)
	for i := range b {
		b[i] = asciiLower[b[i]]
	}
	return string(b)
}

func isExactHashField(field string) bool {
	switch field {
	case "icon_hash", "dom_hash", "body_hash", "header_hash", "jarm", "ja4s":
		return true
	}
	return false
}

// pickFastPattern selects the rarest, highest-entropy literal (Suricata fast_pattern heuristic).
func pickFastPattern(literals []string, freq map[string]int) string {
	best := literals[0]
	bestScore := scoreAnchor(best, freq[best])
	for _, lit := range literals[1:] {
		sc := scoreAnchor(lit, freq[lit])
		if sc > bestScore {
			best = lit
			bestScore = sc
		}
	}
	return best
}

func scoreAnchor(lit string, df int) int {
	n := len(lit)
	if n > maxMPMAnchorLen {
		n = maxMPMAnchorLen
	}
	score := n * 10
	if commonBoilerplate[lit] {
		score -= 200
	}
	if df > 1 {
		score -= df * 6
	}
	return score
}

func scoreFieldAnchor(field, lit string, df int) int {
	sc := scoreAnchor(lit, df)
	switch field {
	case "icon_hash", "dom_hash", "body_hash", "header_hash", "jarm", "ja4s":
		sc += 500
	case "server", "title", "cert", "meta_generator":
		sc += 60
	case "header", "headers":
		sc += 30
	case "banner":
		sc += 10
	}
	return sc
}

// extractSafeAnchorSegment extracts the longest contiguous UTF-8 byte segment of s whose runes
// all pass unsafeFn == false, returning the ASCII-folded anchor (or "" if < 2 bytes when split).
func extractSafeAnchorSegment(s string, unsafeFn func(rune) bool) string {
	if s == "" {
		return ""
	}
	hasUnsafe := false
	for _, r := range s {
		if unsafeFn(r) {
			hasUnsafe = true
			break
		}
	}
	if !hasUnsafe {
		return asciiFoldString(s)
	}
	best := ""
	segStart := 0
	for i, r := range s {
		if unsafeFn(r) {
			if i-segStart > len(best) {
				best = s[segStart:i]
			}
			segStart = i + utf8.RuneLen(r)
		}
	}
	if len(s)-segStart > len(best) {
		best = s[segStart:]
	}
	if len(best) < 2 {
		return ""
	}
	return asciiFoldString(best)
}

// simpleFoldSafeAnchor guards Equals/Prefix/Suffix/RE2 (unicode.SimpleFold / strings.EqualFold)
// against non-ASCII SimpleFold partners ('s'/'S' <-> 'ſ', 'k'/'K' <-> 'K', non-ASCII cased runes).
// ASCII 'i'/'I' has no non-ASCII SimpleFold partner and remains intact.
func simpleFoldSafeAnchor(s string) string {
	return extractSafeAnchorSegment(s, hasSimpleFoldNonASCIIPartner)
}

// toLowerSafeAnchor guards Rule.Expr (pkg/query strings.ToLower), where U+0130 ('İ') also lowers to 'i'.
func toLowerSafeAnchor(s string) string {
	return extractSafeAnchorSegment(s, hasToLowerNonASCIIPartner)
}

func safeAnchorSlice(raws []string, caseSensitive bool) ([]string, bool) {
	out := make([]string, 0, len(raws))
	for _, r := range raws {
		if caseSensitive {
			out = append(out, asciiFoldString(r))
		} else {
			safe := simpleFoldSafeAnchor(r)
			if safe == "" {
				return nil, false
			}
			out = append(out, safe)
		}
	}
	return out, len(out) > 0
}

// hasSimpleFoldNonASCIIPartner reports whether unicode.SimpleFold / RE2 FoldCase can map any
// non-ASCII rune onto r ('s'/'S' <-> 'ſ', 'k'/'K' <-> 'K', or non-ASCII cased runes).
func hasSimpleFoldNonASCIIPartner(r rune) bool {
	if r == utf8.RuneError {
		return true
	}
	if r >= utf8.RuneSelf {
		return unicode.ToLower(r) != unicode.ToUpper(r) || unicode.SimpleFold(r) != r
	}
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if f >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

// hasToLowerNonASCIIPartner additionally treats 'i'/'I' as unsafe for strings.ToLower ('İ' -> 'i').
func hasToLowerNonASCIIPartner(r rune) bool {
	if r == 'i' || r == 'I' {
		return true
	}
	return hasSimpleFoldNonASCIIPartner(r)
}

// regexLiteralSafeAnchor extracts the longest contiguous byte-safe anchor from a RE2 literal.
// Go RE2 decodes any invalid UTF-8 input byte as utf8.RuneError (U+FFFD), so U+FFFD must never
// appear in an Aho-Corasick byte anchor. When foldCase is true, runes with non-ASCII SimpleFold
// partners are also excluded.
func regexLiteralSafeAnchor(s string, foldCase bool) (string, bool) {
	if s == "" {
		return "", true
	}
	best := ""
	segStart := 0
	fullSafe := true
	for i, r := range s {
		unsafe := r == utf8.RuneError || (foldCase && hasSimpleFoldNonASCIIPartner(r))
		if unsafe {
			fullSafe = false
			if i-segStart > len(best) {
				best = s[segStart:i]
			}
			segStart = i + utf8.RuneLen(r)
		}
	}
	if len(s)-segStart > len(best) {
		best = s[segStart:]
	}
	if len(best) < 3 {
		return "", fullSafe
	}
	return asciiFoldString(best), fullSafe
}

// regexFoldSafeAnchor returns the longest contiguous substring of s whose case-insensitive
// RE2 matches are guaranteed to be pure ASCII-foldable (DS-10).
func regexFoldSafeAnchor(s string) string {
	best, _ := regexLiteralSafeAnchor(s, true)
	return best
}

// regexUsesFoldCase reports whether any node in pattern's parsed RE2 AST enables case folding
// (e.g. top-level (?i) or scoped (?i:...)), even when the enclosing matcher sets CaseSensitive=true.
func regexUsesFoldCase(pattern string) bool {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return true
	}
	var walk func(n *syntax.Regexp) bool
	walk = func(n *syntax.Regexp) bool {
		if n == nil {
			return false
		}
		if n.Flags&syntax.FoldCase != 0 {
			return true
		}
		for _, sub := range n.Sub {
			if walk(sub) {
				return true
			}
		}
		return false
	}
	return walk(re)
}

// extractRegexRequiredLiteral parses a Go RE2 regex AST via stdlib regexp/syntax and returns
// the longest mathematically required ASCII-safe literal substring (>= 3 bytes), or "" if none.
func extractRegexRequiredLiteral(pattern string) string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return ""
	}
	re = re.Simplify()
	var best string
	var walk func(n *syntax.Regexp)
	walk = func(n *syntax.Regexp) {
		if n == nil {
			return
		}
		switch n.Op {
		case syntax.OpLiteral:
			s := string(n.Rune)
			cand, _ := regexLiteralSafeAnchor(s, (n.Flags&syntax.FoldCase) != 0)
			if len(cand) >= 3 && len(cand) > len(best) {
				best = cand
			}
		case syntax.OpConcat:
			// Merge adjacent OpLiteral nodes so e.g. `Apache/` is captured intact,
			// splitting at any U+FFFD or non-ASCII fold boundary (DS-01 / DS-10).
			var cur strings.Builder
			flush := func() {
				if cur.Len() >= 3 && cur.Len() > len(best) {
					best = cur.String()
				}
				cur.Reset()
			}
			for _, sub := range n.Sub {
				if sub.Op == syntax.OpLiteral {
					s := string(sub.Rune)
					fold := (sub.Flags & syntax.FoldCase) != 0
					if _, fullSafe := regexLiteralSafeAnchor(s, fold); fullSafe {
						cur.WriteString(asciiFoldString(s))
						continue
					}
					// Split piece-by-piece around unsafe runes so prefix/suffix runs still concatenate safely.
					for _, r := range s {
						if r == utf8.RuneError || (fold && hasSimpleFoldNonASCIIPartner(r)) {
							flush()
							continue
						}
						cur.WriteString(asciiFoldString(string(r)))
					}
				} else {
					flush()
					walk(sub)
				}
			}
			flush()
		case syntax.OpCapture, syntax.OpPlus:
			if len(n.Sub) == 1 {
				walk(n.Sub[0])
			}
		case syntax.OpRepeat:
			if n.Min >= 1 && len(n.Sub) == 1 {
				walk(n.Sub[0])
			}
		}
	}
	walk(re)
	return best
}

// matcherGuaranteesAnchor returns true iff at least one positive predicate on cm mathematically
// guarantees that foldedAnchor appears in asciiFoldString(input) for every matching input (DS-01 / DS-10).
func matcherGuaranteesAnchor(cm *compiledMatcher, foldedAnchor string) bool {
	if foldedAnchor == "" {
		return false
	}
	for _, c := range cm.rawContains {
		if strings.Contains(asciiFoldString(c), foldedAnchor) {
			return true
		}
	}
	for _, h := range cm.hexBytes {
		if strings.Contains(asciiFoldString(h), foldedAnchor) {
			return true
		}
	}
	if len(cm.rawEquals) > 0 {
		allMatch := true
		for _, eq := range cm.rawEquals {
			if !strings.Contains(asciiFoldString(eq), foldedAnchor) {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	if len(cm.rawPrefix) > 0 {
		allMatch := true
		for _, px := range cm.rawPrefix {
			if !strings.Contains(asciiFoldString(px), foldedAnchor) {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	if len(cm.rawSuffix) > 0 {
		allMatch := true
		for _, sx := range cm.rawSuffix {
			if !strings.Contains(asciiFoldString(sx), foldedAnchor) {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	if cm.m.Regex != "" && regexRequiresSubstring(cm.m.Regex, foldedAnchor) {
		return true
	}
	return false
}

// regexRequiresSubstring conservatively verifies via regexp/syntax AST that every string matched
// by pattern must contain foldedNeedle after ASCII folding (e.g. rejects "alpha" for "^(alpha|omega)$").
func regexRequiresSubstring(pattern, foldedNeedle string) bool {
	if foldedNeedle == "" {
		return false
	}
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return false
	}
	return regexASTRequiresSubstring(re.Simplify(), foldedNeedle)
}

func regexASTRequiresSubstring(n *syntax.Regexp, foldedNeedle string) bool {
	if n == nil {
		return false
	}
	switch n.Op {
	case syntax.OpLiteral:
		return strings.Contains(asciiFoldString(string(n.Rune)), foldedNeedle)
	case syntax.OpConcat:
		var litBuf strings.Builder
		for _, sub := range n.Sub {
			if sub.Op == syntax.OpLiteral {
				litBuf.WriteString(asciiFoldString(string(sub.Rune)))
				if strings.Contains(litBuf.String(), foldedNeedle) {
					return true
				}
				continue
			}
			litBuf.Reset()
			if regexASTRequiresSubstring(sub, foldedNeedle) {
				return true
			}
		}
		return false
	case syntax.OpAlternate:
		if len(n.Sub) == 0 {
			return false
		}
		for _, branch := range n.Sub {
			if !regexASTRequiresSubstring(branch, foldedNeedle) {
				return false
			}
		}
		return true
	case syntax.OpCapture, syntax.OpPlus:
		return len(n.Sub) == 1 && regexASTRequiresSubstring(n.Sub[0], foldedNeedle)
	case syntax.OpRepeat:
		return n.Min >= 1 && len(n.Sub) == 1 && regexASTRequiresSubstring(n.Sub[0], foldedNeedle)
	default:
		return false
	}
}

func (e *Engine) registerAnchor(field, anchor string, ruleIdx int) {
	switch field {
	case "icon_hash":
		k := strings.TrimSpace(anchor)
		e.exactIconHash[k] = append(e.exactIconHash[k], ruleIdx)
	case "dom_hash":
		k := strings.TrimSpace(anchor)
		e.exactDOMHash[k] = append(e.exactDOMHash[k], ruleIdx)
	case "body_hash":
		k := strings.TrimSpace(anchor)
		e.exactBodyHash[k] = append(e.exactBodyHash[k], ruleIdx)
	case "header_hash":
		k := strings.TrimSpace(anchor)
		e.exactHeaderHash[k] = append(e.exactHeaderHash[k], ruleIdx)
	case "jarm":
		k := strings.TrimSpace(anchor)
		e.exactJARM[k] = append(e.exactJARM[k], ruleIdx)
	case "ja4s":
		k := strings.TrimSpace(anchor)
		e.exactJA4S[k] = append(e.exactJA4S[k], ruleIdx)
	case "server":
		e.serverAC.AddPattern(anchor, ruleIdx)
	case "title":
		e.titleAC.AddPattern(anchor, ruleIdx)
	case "headers":
		e.headersAC.AddPattern(anchor, ruleIdx)
	case "body":
		e.bodyAC.AddPattern(anchor, ruleIdx)
	case "meta_generator":
		e.metaAC.AddPattern(anchor, ruleIdx)
	case "banner":
		e.bannerAC.AddPattern(anchor, ruleIdx)
	case "cert":
		e.certAC.AddPattern(anchor, ruleIdx)
	case "", "any":
		e.anyAC.AddPattern(anchor, ruleIdx)
	}
}

// LoadDir recursively loads all .yaml, .yml, .json, and .jsonl rule files from rootDir,
// enforcing single-file size caps and required field validation consistently.
func LoadDir(rootDir string) (*Engine, error) {
	return LoadRulesPaths(rootDir)
}

// LoadRulesPaths loads rules from any combination of directories and .yaml/.json/.jsonl files.
func LoadRulesPaths(paths ...string) (*Engine, error) {
	return LoadRulesPathsFiltered(nil, paths...)
}

// LoadRulesPathsFiltered loads rules from directories and files while skipping any file
// for which skipFile(path) returns true (e.g. --exclude-silver skipping cpe_auto_silver.jsonl).
func LoadRulesPathsFiltered(skipFile func(path string) bool, paths ...string) (*Engine, error) {
	return LoadRulesPathsWithFilters(skipFile, nil, paths...)
}

// LoadRulesPathsWithFilters loads rules while supporting both file-level and rule-level filtering
// (e.g. --exclude-silver excluding both silver files and LLM-synthesized rules embedded in gold packs, CG-08).
func LoadRulesPathsWithFilters(skipFile func(path string) bool, skipRule func(Rule) bool, paths ...string) (*Engine, error) {
	var allRules []Rule
	appendFiltered := func(loaded []Rule) {
		if skipRule == nil {
			allRules = append(allRules, loaded...)
			return
		}
		for _, r := range loaded {
			if !skipRule(r) {
				allRules = append(allRules, r)
			}
		}
	}
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("stat rule path %q: %w", p, err)
		}
		if info.IsDir() {
			err = filepath.Walk(p, func(fp string, fi os.FileInfo, werr error) error {
				if werr != nil || fi.IsDir() {
					return werr
				}
				if skipFile != nil && skipFile(fp) {
					return nil
				}
				loaded, lerr := loadSingleRuleFile(fp)
				if lerr != nil {
					return lerr
				}
				appendFiltered(loaded)
				return nil
			})
			if err != nil {
				return nil, err
			}
		} else {
			if skipFile != nil && skipFile(p) {
				continue
			}
			loaded, err := loadSingleRuleFile(p)
			if err != nil {
				return nil, err
			}
			appendFiltered(loaded)
		}
	}
	return NewEngine(allRules)
}

const maxRuleFileBytes = 64 << 20 // 64 MiB safety cap for single rule file ingestion (DS-11)

func loadSingleRuleFile(path string) ([]Rule, error) {
	if fi, err := os.Stat(path); err == nil && fi.Size() > maxRuleFileBytes {
		return nil, fmt.Errorf("%s: rule file size %d exceeds limit %d bytes", path, fi.Size(), maxRuleFileBytes)
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml":
		rules, err := parseSimpleYAMLFile(path)
		if err != nil {
			return nil, err
		}
		for i, r := range rules {
			if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.Product) == "" {
				return nil, fmt.Errorf("%s[%d]: YAML rule missing required id or product", path, i)
			}
		}
		return rules, nil
	case ".json":
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var rules []Rule
		if err := json.Unmarshal(data, &rules); err != nil {
			return nil, err
		}
		for i, r := range rules {
			if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.Product) == "" {
				return nil, fmt.Errorf("%s[%d]: JSON rule missing required id or product", path, i)
			}
		}
		return rules, nil
	case ".jsonl":
		return loadJSONLFile(path)
	}
	return nil, nil
}

func loadJSONLFile(path string) ([]Rule, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var rules []Rule
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	lineNum := 0
	for sc.Scan() {
		lineNum++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var r Rule
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return nil, fmt.Errorf("%s:%d: malformed JSONL rule: %w", path, lineNum, err)
		}
		if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.Product) == "" {
			return nil, fmt.Errorf("%s:%d: JSONL rule missing required id or product", path, lineNum)
		}
		rules = append(rules, r)
	}
	return rules, sc.Err()
}

// RuleCount returns the number of compiled rules.
func (e *Engine) RuleCount() int {
	if e == nil {
		return 0
	}
	return len(e.rules)
}

// HasRuleForCPE checks in O(1) time whether the loaded Engine already has a rule covering
// target's canonical (part, vendor, product) or normalized product name.
func (e *Engine) HasRuleForCPE(target cpe.WFN) bool {
	if e == nil {
		return false
	}
	if target.Vendor != "" && target.Vendor != "*" && target.Product != "" && target.Product != "*" {
		if len(e.cpeVPIndex[target.Part+":"+target.Vendor+":"+target.Product]) > 0 {
			return true
		}
		if len(e.cpeVPIndex["*:"+target.Vendor+":"+target.Product]) > 0 {
			return true
		}
	}
	wantProd := strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(target.Product), "_", " "), "-", " ")
	if wantProd != "" && wantProd != "*" {
		if len(e.prodNameIndex[wantProd]) > 0 {
			return true
		}
		wantVend := strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(target.Vendor), "_", " "), "-", " ")
		if wantVend != "" && wantVend != "*" && len(e.prodNameIndex[wantVend+" "+wantProd]) > 0 {
			return true
		}
	}
	return false
}

// FindRulesByCPE returns loaded rules matching target CPE 2.3 (O(1) exact index first, then fuzzy product match).
func (e *Engine) FindRulesByCPE(target cpe.WFN, limit int) []Rule {
	if e == nil {
		return nil
	}
	if limit <= 0 {
		limit = 50
	}
	seen := make(map[int]bool, 8)
	var exact []Rule
	addIdx := func(dst *[]Rule, idxs []int) {
		for _, idx := range idxs {
			if !seen[idx] {
				seen[idx] = true
				*dst = append(*dst, e.rules[idx].rule)
			}
		}
	}
	if target.Vendor != "" && target.Vendor != "*" && target.Product != "" && target.Product != "*" {
		addIdx(&exact, e.cpeVPIndex[target.Part+":"+target.Vendor+":"+target.Product])
		if target.Part == "*" {
			addIdx(&exact, e.cpeVPIndex["*:"+target.Vendor+":"+target.Product])
		}
	}
	wantProd := strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(target.Product), "_", " "), "-", " ")
	wantVend := strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(target.Vendor), "_", " "), "-", " ")
	var fuzzy []Rule
	if wantProd != "" && wantProd != "*" {
		addIdx(&fuzzy, e.prodNameIndex[wantProd])
		if wantVend != "" && wantVend != "*" {
			addIdx(&fuzzy, e.prodNameIndex[wantVend+" "+wantProd])
		}
	}
	out := append(exact, fuzzy...)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// Match evaluates all compiled rules using Phase-0 O(1) hash lookup + Phase-1 Sticky-Buffer Flat DFAs
// with zero string concatenation and O(1) generation-counter deduplication.
func (e *Engine) Match(rec *schema.AssetRecord) []schema.FingerprintMatch {
	if e == nil || rec == nil || len(e.rules) == 0 {
		return nil
	}

	sc := e.scratchPool.Get().(*matchScratch)
	sc.gen++
	if sc.gen == 0 {
		clear(sc.visited)
		sc.gen = 1
	}
	visited := sc.visited
	gen := sc.gen
	defer func() {
		if cap(sc.hdrBuf) > 64*1024 {
			sc.hdrBuf = nil
		}
		if cap(sc.certBuf) > 64*1024 {
			sc.certBuf = nil
		}
		if cap(sc.anyBuf) > 64*1024 {
			sc.anyBuf = nil
		}
		e.scratchPool.Put(sc)
	}()

	qctx := query.EvalContext{Asset: rec}
	type candidateMatch struct {
		match    schema.FingerprintMatch
		excludes []string
	}
	var rawMatches []candidateMatch
	evalCandidate := func(idx int) {
		cr := &e.rules[idx]
		if cr.rule.Protocol != "" && !protocolMatches(cr.rule.Protocol, rec.Protocol) {
			return
		}
		matched, versionSrc := evaluateRule(cr, rec, &qctx)
		if !matched {
			return
		}
		version := ""
		if cr.versionRe != nil {
			if m := cr.versionRe.FindStringSubmatch(versionSrc); len(m) > 1 {
				version = m[1]
			} else if full := extractField(rec, "any"); full != versionSrc {
				if m := cr.versionRe.FindStringSubmatch(full); len(m) > 1 {
					version = m[1]
				}
			}
		}
		cpeStr := ""
		if cr.rule.CPE != "" {
			// DS-05: Use SetVersion identically across single-hit and multi-hit paths so an extracted
			// version and its emitted CPE version always agree regardless of other matched products.
			cpeStr = cpe.SetVersion(cr.rule.CPE, version)
		}
		conf := cr.rule.Confidence
		if conf <= 0 {
			conf = 85
		}
		rawMatches = append(rawMatches, candidateMatch{
			match: schema.FingerprintMatch{
				RuleID:     cr.rule.ID,
				Product:    cr.rule.Product,
				Vendor:     cr.rule.Vendor,
				Category:   cr.rule.Category,
				Version:    version,
				CPE:        cpeStr,
				Confidence: conf,
				Implies:    append([]string(nil), cr.rule.Implies...),
				Tags:       append([]string(nil), cr.rule.Tags...),
			},
			excludes: cr.rule.Excludes,
		})
	}

	checkExact := func(m map[string][]int, val string) {
		val = strings.TrimSpace(val)
		if len(m) == 0 || val == "" {
			return
		}
		if idxs, ok := m[strings.ToLower(val)]; ok {
			for _, idx := range idxs {
				if visited[idx] != gen {
					visited[idx] = gen
					evalCandidate(idx)
				}
			}
		}
	}

	// Phase 0: O(1) exact hash lookups (icon_hash, dom_hash, body_hash, header_hash, jarm, ja4s)
	if rec.HTTP != nil {
		checkExact(e.exactIconHash, rec.HTTP.FaviconHash)
		checkExact(e.exactDOMHash, rec.HTTP.DOMHash)
		checkExact(e.exactBodyHash, rec.HTTP.BodyMMH3)
		checkExact(e.exactHeaderHash, rec.HTTP.HeaderHash)
	}
	if rec.TLS != nil {
		checkExact(e.exactJARM, rec.TLS.JARM)
		checkExact(e.exactJA4S, rec.TLS.JA4S)
	}

	// Phase 1: Suricata Sticky-Buffer Flat DFA scans aligned with exact field boundaries (DS-01).
	hdrPrepared := false
	if rec.Banner != "" && !e.bannerAC.empty {
		e.bannerAC.ScanString(rec.Banner, visited, gen, evalCandidate)
	}
	if rec.HTTP != nil {
		if rec.HTTP.Server != "" && !e.serverAC.empty {
			e.serverAC.ScanString(rec.HTTP.Server, visited, gen, evalCandidate)
		}
		if rec.HTTP.Title != "" && !e.titleAC.empty {
			e.titleAC.ScanString(rec.HTTP.Title, visited, gen, evalCandidate)
		}
		if rec.HTTP.MetaGenerator != "" && !e.metaAC.empty {
			e.metaAC.ScanString(rec.HTTP.MetaGenerator, visited, gen, evalCandidate)
		}
		if (!e.headersAC.empty || !e.anyAC.empty) && len(rec.HTTP.Headers) > 0 {
			sc.hdrBuf = appendSortedHeaders(sc.hdrBuf[:0], rec.HTTP.Headers)
			hdrPrepared = true
			if !e.headersAC.empty {
				e.headersAC.ScanBytes(sc.hdrBuf, visited, gen, evalCandidate)
			}
		}
		if rec.HTTP.BodyPreview != "" && !e.bodyAC.empty {
			e.bodyAC.ScanString(rec.HTTP.BodyPreview, visited, gen, evalCandidate)
		}
	}
	if rec.TLS != nil && !e.certAC.empty {
		// Build exact same space-delimited cert representation as extractField(rec, "cert").
		cb := sc.certBuf[:0]
		cb = append(cb, rec.TLS.Subject...)
		cb = append(cb, ' ')
		cb = append(cb, rec.TLS.Issuer...)
		cb = append(cb, ' ')
		for i, san := range rec.TLS.SANs {
			if i > 0 {
				cb = append(cb, ' ')
			}
			cb = append(cb, san...)
		}
		sc.certBuf = cb
		e.certAC.ScanBytes(sc.certBuf, visited, gen, evalCandidate)
	}
	if !e.anyAC.empty {
		// Build exact same newline-delimited "any" representation as extractField(rec, "any").
		ab := sc.anyBuf[:0]
		ab = append(ab, rec.Banner...)
		if rec.HTTP != nil {
			ab = append(ab, '\n')
			ab = append(ab, rec.HTTP.Server...)
			ab = append(ab, '\n')
			ab = append(ab, rec.HTTP.Title...)
			ab = append(ab, '\n')
			ab = append(ab, rec.HTTP.MetaGenerator...)
			if len(rec.HTTP.Headers) > 0 {
				ab = append(ab, '\n')
				if !hdrPrepared {
					sc.hdrBuf = appendSortedHeaders(sc.hdrBuf[:0], rec.HTTP.Headers)
				}
				ab = append(ab, sc.hdrBuf...)
			}
			ab = append(ab, '\n')
			ab = append(ab, rec.HTTP.BodyPreview...)
		}
		if rec.TLS != nil {
			ab = append(ab, '\n')
			ab = append(ab, rec.TLS.Subject...)
			ab = append(ab, '\n')
			ab = append(ab, rec.TLS.Issuer...)
		}
		sc.anyBuf = ab
		e.anyAC.ScanBytes(sc.anyBuf, visited, gen, evalCandidate)
	}

	// Phase 2: Unanchored rules (if any)
	for _, idx := range e.unanchored {
		if visited[idx] != gen {
			visited[idx] = gen
			evalCandidate(idx)
		}
	}
	if len(rawMatches) == 0 {
		return nil
	}
	// Sort deterministically by Confidence DESC, RuleID ASC so Excludes resolution is order-independent.
	if len(rawMatches) > 1 {
		sort.SliceStable(rawMatches, func(i, j int) bool {
			if rawMatches[i].match.Confidence != rawMatches[j].match.Confidence {
				return rawMatches[i].match.Confidence > rawMatches[j].match.Confidence
			}
			return rawMatches[i].match.RuleID < rawMatches[j].match.RuleID
		})
	}
	// Apply Wappalyzer-style Excludes respecting confidence priority (prevents mutual annihilation
	// and prevents an already-suppressed match from transitively excluding a third product).
	suppressed := make([]bool, len(rawMatches))
	for i := range rawMatches {
		if suppressed[i] || len(rawMatches[i].excludes) == 0 {
			continue
		}
		for _, ex := range rawMatches[i].excludes {
			exKey := strings.ToLower(strings.TrimSpace(ex))
			for j := range rawMatches {
				if i == j || suppressed[j] {
					continue
				}
				if strings.ToLower(strings.TrimSpace(rawMatches[j].match.Product)) == exKey {
					// Because rawMatches is sorted by Confidence DESC and suppressed[i] is checked above,
					// mutual excludes keep the higher-confidence (or deterministically earlier) winner without annihilating both.
					jExcludesI := false
					iKey := strings.ToLower(strings.TrimSpace(rawMatches[i].match.Product))
					for _, jex := range rawMatches[j].excludes {
						if strings.ToLower(strings.TrimSpace(jex)) == iKey {
							jExcludesI = true
							break
						}
					}
					if !jExcludesI || rawMatches[i].match.Confidence >= rawMatches[j].match.Confidence {
						suppressed[j] = true
					}
				}
			}
		}
	}
	matches := make([]schema.FingerprintMatch, 0, len(rawMatches))
	for i := range rawMatches {
		if !suppressed[i] {
			matches = append(matches, rawMatches[i].match)
		}
	}
	if len(matches) > 1 {
		matches = DeduplicateMatches(matches)
	}
	return matches
}

func matchIdentityParts(m schema.FingerprintMatch) (part, baseKey string) {
	vend := strings.ToLower(strings.TrimSpace(m.Vendor))
	cpeProd := ""
	if m.CPE != "" {
		if w, err := cpe.Parse(m.CPE); err == nil {
			p := strings.ToLower(strings.TrimSpace(w.Part))
			if p != "" && p != "*" && p != "-" {
				part = p
			}
			// Always prefer canonical CPE vendor over free-text display Vendor so two
			// distinct canonical vendors sharing a display name never collide.
			if w.Vendor != "" && w.Vendor != "*" && w.Vendor != "-" {
				vend = strings.ToLower(w.Vendor)
			}
			if w.Product != "" && w.Product != "*" && w.Product != "-" {
				cpeProd = strings.ToLower(w.Product)
			}
		}
	}
	prod := strings.ToLower(strings.TrimSpace(m.Product))
	if cpeProd != "" {
		return part, vend + "|" + cpeProd
	}
	return part, vend + "|" + prod
}

// DeduplicateMatches merges fingerprint matches deterministically and order-independently across
// DSL and enricher stages while preserving distinct CPE parts (a/o/h) so part-less generic evidence
// never leaks versions or collapses across ambiguous parts.
func DeduplicateMatches(in []schema.FingerprintMatch) []schema.FingerprintMatch {
	if len(in) == 0 {
		return in
	}
	if len(in) == 1 && len(in[0].MergedPartless) == 0 {
		m := in[0]
		if m.CPE != "" && m.Version != "" {
			m.CPE = cpe.SetVersion(m.CPE, m.Version)
		}
		return []schema.FingerprintMatch{m}
	}
	// Unpack any previously absorbed part-less evidence before recomputing partsByBase so
	// multi-stage merges are associative with a single-stage merge if another CPE part arrives.
	hasMergedProvenance := false
	for i := range in {
		if in[i].TypedBase != nil && len(in[i].MergedPartless) > 0 {
			hasMergedProvenance = true
			break
		}
	}
	if hasMergedProvenance {
		expanded := make([]schema.FingerprintMatch, 0, len(in)+2)
		for _, m := range in {
			if m.TypedBase != nil && len(m.MergedPartless) > 0 {
				tb := *m.TypedBase
				tb.TypedBase = nil
				tb.MergedPartless = nil
				expanded = append(expanded, tb)
				for _, pm := range m.MergedPartless {
					pm.TypedBase = nil
					pm.MergedPartless = nil
					expanded = append(expanded, pm)
				}
				continue
			}
			cp := m
			cp.TypedBase = nil
			cp.MergedPartless = nil
			expanded = append(expanded, cp)
		}
		in = expanded
	}
	if len(in) == 1 {
		m := in[0]
		if m.CPE != "" && m.Version != "" {
			m.CPE = cpe.SetVersion(m.CPE, m.Version)
		}
		return []schema.FingerprintMatch{m}
	}
	// Pre-scan all distinct non-empty CPE parts per vendor|product baseKey so merging
	// part-less generic evidence is strictly order-independent across the entire match set.
	partsByBase := make(map[string]map[string]struct{}, len(in))
	for _, m := range in {
		part, baseKey := matchIdentityParts(m)
		if part != "" {
			if partsByBase[baseKey] == nil {
				partsByBase[baseKey] = make(map[string]struct{}, 2)
			}
			partsByBase[baseKey][part] = struct{}{}
		}
	}

	effectiveVersionConf := func(m schema.FingerprintMatch) int {
		if m.VersionConfidence > 0 {
			return m.VersionConfidence
		}
		return m.Confidence
	}
	effectiveCPEConf := func(m schema.FingerprintMatch) int {
		if m.CPEConfidence > 0 {
			return m.CPEConfidence
		}
		return m.Confidence
	}
	effectiveVendorConf := func(m schema.FingerprintMatch) int {
		if m.VendorConfidence > 0 {
			return m.VendorConfidence
		}
		return m.Confidence
	}
	effectiveProductConf := func(m schema.FingerprintMatch) int {
		if m.ProductConfidence > 0 {
			return m.ProductConfidence
		}
		return m.Confidence
	}
	effectiveCategoryConf := func(m schema.FingerprintMatch) int {
		if m.CategoryConfidence > 0 {
			return m.CategoryConfidence
		}
		return m.Confidence
	}

	type mergedSlot struct {
		match         schema.FingerprintMatch
		versionConf   int
		cpeConf       int
		rawCPE        string // un-version-mutated winning CPE for order-independent tie-breaking
		vendorConf    int
		productConf   int
		categoryConf  int
		hasTyped      bool
		firstTyped    schema.FingerprintMatch
		extraTyped    []schema.FingerprintMatch
		hasPartless   bool
		firstPartless schema.FingerprintMatch
		extraPartless []schema.FingerprintMatch
	}
	recordEvidence := func(s *mergedSlot, m schema.FingerprintMatch, part string) {
		if part != "" {
			if !s.hasTyped {
				s.hasTyped = true
				s.firstTyped = m
			} else {
				s.extraTyped = append(s.extraTyped, m)
			}
		} else {
			if !s.hasPartless {
				s.hasPartless = true
				s.firstPartless = m
			} else {
				s.extraPartless = append(s.extraPartless, m)
			}
		}
	}
	newSlot := func(m schema.FingerprintMatch, part string) mergedSlot {
		s := mergedSlot{
			match:        m,
			versionConf:  -1,
			cpeConf:      -1,
			vendorConf:   -1,
			productConf:  -1,
			categoryConf: -1,
		}
		recordEvidence(&s, m, part)
		if m.Version != "" {
			s.versionConf = effectiveVersionConf(m)
		}
		if m.CPE != "" {
			s.cpeConf = effectiveCPEConf(m)
			s.rawCPE = m.CPE
		}
		if m.Vendor != "" {
			s.vendorConf = effectiveVendorConf(m)
		}
		if m.Product != "" {
			s.productConf = effectiveProductConf(m)
		}
		if m.Category != "" {
			s.categoryConf = effectiveCategoryConf(m)
		}
		if s.match.CPE != "" && s.match.Version != "" {
			s.match.CPE = cpe.SetVersion(s.match.CPE, s.match.Version)
		}
		return s
	}

	seenFull := make(map[string]int, len(in))
	seenNoPart := make(map[string]int, len(in))
	partIdxByBase := make(map[string]int, len(in))
	slots := make([]mergedSlot, 0, len(in))

	// Resolve every field (confidence, rule ID, version, CPE, display vendor/product/category)
	// strictly by commutative (confidence desc, lexicographic asc) rules so output never depends
	// on input slice ordering.
	mergeInto := func(slot *mergedSlot, m schema.FingerprintMatch, part string) {
		recordEvidence(slot, m, part)
		prev := &slot.match
		if m.Confidence > prev.Confidence {
			prev.Confidence = m.Confidence
			if m.RuleID != "" {
				prev.RuleID = m.RuleID
			}
		} else if m.Confidence == prev.Confidence && m.RuleID != "" && (prev.RuleID == "" || m.RuleID < prev.RuleID) {
			prev.RuleID = m.RuleID
		}
		if m.Version != "" {
			mVerConf := effectiveVersionConf(m)
			takeVersion := false
			if prev.Version == "" || mVerConf > slot.versionConf {
				takeVersion = true
			} else if mVerConf == slot.versionConf && m.Version != prev.Version {
				cmp := cpe.CompareVersion(m.Version, prev.Version)
				if cmp > 0 || (cmp == 0 && m.Version > prev.Version) {
					takeVersion = true
				}
			}
			if takeVersion {
				prev.Version = m.Version
				slot.versionConf = mVerConf
			}
		}
		if m.CPE != "" {
			mCPEConf := effectiveCPEConf(m)
			candKey := cpe.SetVersion(m.CPE, "*")
			curKey := cpe.SetVersion(slot.rawCPE, "*")
			if slot.rawCPE == "" || mCPEConf > slot.cpeConf ||
				(mCPEConf == slot.cpeConf && (candKey < curKey || (candKey == curKey && m.CPE < slot.rawCPE))) {
				slot.rawCPE = m.CPE
				prev.CPE = m.CPE
				slot.cpeConf = mCPEConf
			}
		}
		if prev.CPE != "" && prev.Version != "" {
			prev.CPE = cpe.SetVersion(slot.rawCPE, prev.Version)
		}
		if m.Vendor != "" {
			mVendorConf := effectiveVendorConf(m)
			if prev.Vendor == "" || mVendorConf > slot.vendorConf || (mVendorConf == slot.vendorConf && m.Vendor < prev.Vendor) {
				prev.Vendor = m.Vendor
				slot.vendorConf = mVendorConf
			}
		}
		if m.Product != "" {
			mProductConf := effectiveProductConf(m)
			if prev.Product == "" || mProductConf > slot.productConf || (mProductConf == slot.productConf && m.Product < prev.Product) {
				prev.Product = m.Product
				slot.productConf = mProductConf
			}
		}
		if m.Category != "" {
			mCategoryConf := effectiveCategoryConf(m)
			if prev.Category == "" || mCategoryConf > slot.categoryConf || (mCategoryConf == slot.categoryConf && m.Category < prev.Category) {
				prev.Category = m.Category
				slot.categoryConf = mCategoryConf
			}
		}
		if len(m.Tags) > 0 {
			tagSet := make(map[string]bool, len(prev.Tags))
			for _, t := range prev.Tags {
				tagSet[t] = true
			}
			for _, t := range m.Tags {
				if !tagSet[t] {
					tagSet[t] = true
					prev.Tags = append(prev.Tags, t)
				}
			}
		}
		if len(m.Implies) > 0 {
			impSet := make(map[string]bool, len(prev.Implies))
			for _, imp := range prev.Implies {
				impSet[imp] = true
			}
			for _, imp := range m.Implies {
				if !impSet[imp] {
					impSet[imp] = true
					prev.Implies = append(prev.Implies, imp)
				}
			}
		}
	}

	for _, m := range in {
		part, baseKey := matchIdentityParts(m)
		unambiguousSinglePart := len(partsByBase[baseKey]) == 1
		if part != "" {
			fullKey := part + "|" + baseKey
			if prevIdx, ok := seenFull[fullKey]; ok {
				mergeInto(&slots[prevIdx], m, part)
				continue
			}
			// Merge into an existing CPE-less match ONLY when exactly one CPE part exists for baseKey globally.
			if prevIdx, ok := seenNoPart[baseKey]; ok && unambiguousSinglePart {
				mergeInto(&slots[prevIdx], m, part)
				delete(seenNoPart, baseKey)
				seenFull[fullKey] = prevIdx
				partIdxByBase[baseKey] = prevIdx
				continue
			}
			idx := len(slots)
			slots = append(slots, newSlot(m, part))
			seenFull[fullKey] = idx
			if unambiguousSinglePart {
				partIdxByBase[baseKey] = idx
			}
			continue
		}
		if prevIdx, ok := seenNoPart[baseKey]; ok {
			mergeInto(&slots[prevIdx], m, "")
			continue
		}
		if unambiguousSinglePart {
			if prevIdx, ok := partIdxByBase[baseKey]; ok {
				mergeInto(&slots[prevIdx], m, "")
				continue
			}
		}
		idx := len(slots)
		slots = append(slots, newSlot(m, ""))
		seenNoPart[baseKey] = idx
	}
	out := make([]schema.FingerprintMatch, len(slots))
	for i := range slots {
		m := slots[i].match
		if len(m.Tags) > 1 {
			m.Tags = append([]string(nil), m.Tags...)
			sort.Strings(m.Tags)
		}
		if len(m.Implies) > 1 {
			m.Implies = append([]string(nil), m.Implies...)
			sort.Strings(m.Implies)
		}
		if m.Version != "" && slots[i].versionConf > 0 && slots[i].versionConf != m.Confidence {
			m.VersionConfidence = slots[i].versionConf
		} else {
			m.VersionConfidence = 0
		}
		if m.CPE != "" && slots[i].cpeConf > 0 && slots[i].cpeConf != m.Confidence {
			m.CPEConfidence = slots[i].cpeConf
		} else {
			m.CPEConfidence = 0
		}
		if m.Vendor != "" && slots[i].vendorConf > 0 && slots[i].vendorConf != m.Confidence {
			m.VendorConfidence = slots[i].vendorConf
		} else {
			m.VendorConfidence = 0
		}
		if m.Product != "" && slots[i].productConf > 0 && slots[i].productConf != m.Confidence {
			m.ProductConfidence = slots[i].productConf
		} else {
			m.ProductConfidence = 0
		}
		if m.Category != "" && slots[i].categoryConf > 0 && slots[i].categoryConf != m.Confidence {
			m.CategoryConfidence = slots[i].categoryConf
		} else {
			m.CategoryConfidence = 0
		}
		// If this slot combined typed CPE evidence with part-less evidence under a temporary
		// single-part assumption, retain the reduced typed base + absorbed part-less evidence
		// so a later stage introducing another CPE part restores full part ambiguity cleanly.
		if slots[i].hasTyped && slots[i].hasPartless {
			typedAll := make([]schema.FingerprintMatch, 0, 1+len(slots[i].extraTyped))
			typedAll = append(typedAll, slots[i].firstTyped)
			typedAll = append(typedAll, slots[i].extraTyped...)
			typedReduced := DeduplicateMatches(typedAll)
			if len(typedReduced) == 1 {
				tb := typedReduced[0]
				m.TypedBase = &tb
				partlessAll := make([]schema.FingerprintMatch, 0, 1+len(slots[i].extraPartless))
				partlessAll = append(partlessAll, slots[i].firstPartless)
				partlessAll = append(partlessAll, slots[i].extraPartless...)
				m.MergedPartless = DeduplicateMatches(partlessAll)
			}
		}
		out[i] = m
	}
	return out
}

func evaluateRule(cr *compiledRule, rec *schema.AssetRecord, qctx *query.EvalContext) (bool, string) {
	if cr.astExpr != nil {
		if !cr.astExpr.EvalWithContext(qctx) {
			return false, ""
		}
		if cr.versionRe != nil {
			return true, extractField(rec, "any")
		}
		return true, ""
	}
	lastHaystack := ""
	if cr.orLogic {
		for i := range cr.matchers {
			ok, hs := evalMatcher(&cr.matchers[i], rec)
			if ok {
				return true, hs
			}
		}
		return false, ""
	}
	for i := range cr.matchers {
		ok, hs := evalMatcher(&cr.matchers[i], rec)
		if !ok {
			return false, ""
		}
		if hs != "" {
			lastHaystack = hs
		}
	}
	return len(cr.matchers) > 0, lastHaystack
}

func evalMatcher(cm *compiledMatcher, rec *schema.AssetRecord) (bool, string) {
	needsHaystack := len(cm.lowerContains) > 0 || len(cm.lowerEquals) > 0 ||
		len(cm.lowerPrefix) > 0 || len(cm.lowerSuffix) > 0 ||
		len(cm.hexBytes) > 0 || cm.re != nil
	if !needsHaystack && cm.m.StatusCode <= 0 && len(cm.lowerNotContains) == 0 {
		// Reject empty matchers so they cannot vacuously match every asset.
		return false, ""
	}
	if cm.m.StatusCode > 0 {
		if rec.HTTP == nil || rec.HTTP.StatusCode != cm.m.StatusCode {
			if cm.m.Negate {
				return true, ""
			}
			return false, ""
		}
	}
	matched := true
	haystack := extractField(rec, cm.m.Field)
	if haystack == "" && needsHaystack {
		matched = false
	}
	if matched && len(cm.lowerEquals) > 0 {
		trimmed := strings.TrimSpace(haystack)
		eqOK := false
		for i, eq := range cm.lowerEquals {
			if cm.m.CaseSensitive {
				if trimmed == cm.rawEquals[i] {
					eqOK = true
					break
				}
			} else if strings.EqualFold(trimmed, eq) {
				eqOK = true
				break
			}
		}
		if !eqOK {
			matched = false
		}
	}
	if matched {
		for i, needle := range cm.lowerContains {
			if cm.m.CaseSensitive {
				if !strings.Contains(haystack, cm.rawContains[i]) {
					matched = false
					break
				}
			} else if !containsFoldASCII(haystack, needle) {
				matched = false
				break
			}
		}
	}
	if matched {
		for i, neg := range cm.lowerNotContains {
			if cm.m.CaseSensitive {
				if strings.Contains(haystack, cm.rawNotContains[i]) {
					matched = false
					break
				}
			} else if containsFoldASCII(haystack, neg) {
				matched = false
				break
			}
		}
	}
	if matched && len(cm.lowerPrefix) > 0 {
		pfOK := false
		for _, pf := range cm.rawPrefix {
			if cm.m.CaseSensitive {
				if strings.HasPrefix(haystack, pf) {
					pfOK = true
					break
				}
			} else if hasPrefixFold(haystack, pf) {
				pfOK = true
				break
			}
		}
		if !pfOK {
			matched = false
		}
	}
	if matched && len(cm.lowerSuffix) > 0 {
		sfOK := false
		for _, sf := range cm.rawSuffix {
			if cm.m.CaseSensitive {
				if strings.HasSuffix(haystack, sf) {
					sfOK = true
					break
				}
			} else if hasSuffixFold(haystack, sf) {
				sfOK = true
				break
			}
		}
		if !sfOK {
			matched = false
		}
	}
	if matched {
		for _, hx := range cm.hexBytes {
			if !strings.Contains(haystack, hx) {
				matched = false
				break
			}
		}
	}
	if matched && cm.re != nil && !cm.re.MatchString(haystack) {
		matched = false
	}
	if cm.m.Negate {
		matched = !matched
	}
	if !matched {
		return false, ""
	}
	return true, haystack
}

// containsFoldASCII checks whether lowerNeedle occurs in haystack ignoring ASCII case, with 0 heap allocations.
func containsFoldASCII(haystack, lowerNeedle string) bool {
	nLen := len(lowerNeedle)
	if nLen == 0 {
		return true
	}
	hLen := len(haystack)
	if nLen > hLen {
		return false
	}
	first := lowerNeedle[0]
	limit := hLen - nLen
	for i := 0; i <= limit; i++ {
		if asciiLower[haystack[i]] != first {
			continue
		}
		matched := true
		for j := 1; j < nLen; j++ {
			if asciiLower[haystack[i+j]] != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func protocolMatches(ruleProto, recProto string) bool {
	if ruleProto == recProto {
		return true
	}
	if ruleProto == "http" && recProto == "https" {
		return true
	}
	return false
}

// equalFoldRune matches Go's strings.EqualFold Unicode simple case-folding rune-by-rune (DS-03).
func equalFoldRune(a, b rune) bool {
	if a == b {
		return true
	}
	if a < b {
		a, b = b, a
	}
	if a < utf8.RuneSelf {
		return 'A' <= b && b <= 'Z' && a == b+'a'-'A'
	}
	r := unicode.SimpleFold(b)
	for r != b && r < a {
		r = unicode.SimpleFold(r)
	}
	return r == a
}

// hasPrefixFold reports whether s begins with prefix under Unicode simple case-folding,
// handling differing UTF-8 byte lengths across equivalent runes (e.g. 'K' vs 'K') (DS-03).
func hasPrefixFold(s, prefix string) bool {
	for len(prefix) > 0 {
		if len(s) == 0 {
			return false
		}
		sr, sw := utf8.DecodeRuneInString(s)
		pr, pw := utf8.DecodeRuneInString(prefix)
		if !equalFoldRune(sr, pr) {
			return false
		}
		s = s[sw:]
		prefix = prefix[pw:]
	}
	return true
}

// hasSuffixFold reports whether s ends with suffix under Unicode simple case-folding,
// handling differing UTF-8 byte lengths across equivalent runes (e.g. 'K' vs 'K') (DS-03).
func hasSuffixFold(s, suffix string) bool {
	for len(suffix) > 0 {
		if len(s) == 0 {
			return false
		}
		sr, sw := utf8.DecodeLastRuneInString(s)
		pr, pw := utf8.DecodeLastRuneInString(suffix)
		if !equalFoldRune(sr, pr) {
			return false
		}
		s = s[:len(s)-sw]
		suffix = suffix[:len(suffix)-pw]
	}
	return true
}

// normalizeFieldName canonicalizes DSL matcher field names consistently across anchor indexing
// and direct evaluation (DS-01).
func normalizeFieldName(f string) string {
	lf := strings.ToLower(strings.TrimSpace(f))
	if lf == "header" {
		return "headers"
	}
	return lf
}

func isKnownMatcherField(f string) bool {
	switch normalizeFieldName(f) {
	case "", "any", "banner", "server", "title", "icon_hash", "dom_hash", "body_hash",
		"header_hash", "jarm", "ja4s", "meta_generator", "body", "headers", "cert":
		return true
	default:
		return false
	}
}

func extractField(rec *schema.AssetRecord, field string) string {
	switch normalizeFieldName(field) {
	case "banner":
		return rec.Banner
	case "server":
		if rec.HTTP != nil {
			return rec.HTTP.Server
		}
		return ""
	case "title":
		if rec.HTTP != nil {
			return rec.HTTP.Title
		}
		return ""
	case "icon_hash":
		if rec.HTTP != nil {
			return rec.HTTP.FaviconHash
		}
		return ""
	case "dom_hash":
		if rec.HTTP != nil {
			return rec.HTTP.DOMHash
		}
		return ""
	case "body_hash":
		if rec.HTTP != nil {
			return rec.HTTP.BodyMMH3
		}
		return ""
	case "header_hash":
		if rec.HTTP != nil {
			return rec.HTTP.HeaderHash
		}
		return ""
	case "jarm":
		if rec.TLS != nil {
			return rec.TLS.JARM
		}
		return ""
	case "ja4s":
		if rec.TLS != nil {
			return rec.TLS.JA4S
		}
		return ""
	case "meta_generator":
		if rec.HTTP != nil {
			return rec.HTTP.MetaGenerator
		}
		return ""
	case "body":
		if rec.HTTP != nil {
			return rec.HTTP.BodyPreview
		}
		return ""
	case "headers", "header":
		if rec.HTTP != nil && len(rec.HTTP.Headers) > 0 {
			return string(appendSortedHeaders(nil, rec.HTTP.Headers))
		}
		return ""
	case "cert":
		if rec.TLS != nil {
			return rec.TLS.Subject + " " + rec.TLS.Issuer + " " + strings.Join(rec.TLS.SANs, " ")
		}
		return ""
	case "", "any":
		var b strings.Builder
		b.WriteString(rec.Banner)
		if rec.HTTP != nil {
			b.WriteByte('\n')
			b.WriteString(rec.HTTP.Server)
			b.WriteByte('\n')
			b.WriteString(rec.HTTP.Title)
			b.WriteByte('\n')
			b.WriteString(rec.HTTP.MetaGenerator)
			if len(rec.HTTP.Headers) > 0 {
				b.WriteByte('\n')
				b.Write(appendSortedHeaders(nil, rec.HTTP.Headers))
			}
			b.WriteByte('\n')
			b.WriteString(rec.HTTP.BodyPreview)
		}
		if rec.TLS != nil {
			b.WriteByte('\n')
			b.WriteString(rec.TLS.Subject)
			b.WriteByte('\n')
			b.WriteString(rec.TLS.Issuer)
		}
		return b.String()
	default:
		// DS-03: Unknown field names are isolated and never fall back to "any"/banner.
		return ""
	}
}

func appendSortedHeaders(dst []byte, hdrs map[string]string) []byte {
	keys := make([]string, 0, len(hdrs))
	for k := range hdrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		dst = append(dst, k...)
		dst = append(dst, ':', ' ')
		dst = append(dst, hdrs[k]...)
		dst = append(dst, '\n')
	}
	return dst
}

func lowercaseYAMLMappingKeys(n *yaml.Node) {
	if n == nil {
		return
	}
	switch n.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, c := range n.Content {
			lowercaseYAMLMappingKeys(c)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Kind == yaml.ScalarNode {
				n.Content[i].Value = strings.ToLower(strings.TrimSpace(n.Content[i].Value))
			}
			lowercaseYAMLMappingKeys(n.Content[i+1])
		}
	}
}

// parseSimpleYAMLFile parses CFS V1/V2 YAML rule files (including multi-document streams and UTF-8 BOM)
// using the standard YAML 1.2 parser gopkg.in/yaml.v3.
func parseSimpleYAMLFile(path string) ([]Rule, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))

	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var rules []Rule
	sawDoc := false
	for {
		var node yaml.Node
		if err := dec.Decode(&node); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("yaml: decode %s: %w", path, err)
		}
		if node.Kind == 0 || (node.Kind == yaml.DocumentNode && len(node.Content) == 1 && node.Content[0].Tag == "!!null") {
			continue
		}
		sawDoc = true
		lowercaseYAMLMappingKeys(&node)
		var docRules []Rule
		if err := node.Decode(&docRules); err != nil {
			return nil, fmt.Errorf("yaml: decode rules in %s: %w", path, err)
		}
		rules = append(rules, docRules...)
	}
	if sawDoc && len(rules) == 0 {
		return nil, fmt.Errorf("yaml: no rule entries found in %s", path)
	}
	return rules, nil
}
