package dsl

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/cpe"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/query"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// Matcher defines a single field condition inside a CFS v1.1 cross-field fingerprint rule.
type Matcher struct {
	Field         string   `json:"field"`
	Contains      []string `json:"contains,omitempty"`
	NotContains   []string `json:"not_contains,omitempty"`
	Equals        []string `json:"equals,omitempty"`         // Exact full-field equality (==)
	Prefix        []string `json:"prefix,omitempty"`         // Suricata startswith
	Suffix        []string `json:"suffix,omitempty"`         // Suricata endswith
	Hex           []string `json:"hex,omitempty"`            // YARA/Nuclei binary hex pattern (e.g. "4d 5a 90 00")
	Regex         string   `json:"regex,omitempty"`          // Go RE2 linear-time regex
	FastPattern   string   `json:"fast_pattern,omitempty"`   // Suricata explicit MPM anchor override
	CaseSensitive bool     `json:"case_sensitive,omitempty"` // Disable ASCII case-folding when true
	Negate        bool     `json:"negate,omitempty"`         // Coraza/Sigma-style matcher negation
	StatusCode    int      `json:"status_code,omitempty"`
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
	ID           string    `json:"id"`
	Product      string    `json:"product"`
	Vendor       string    `json:"vendor,omitempty"`
	Category     string    `json:"category"`
	Protocol     string    `json:"protocol"`
	CPE          string    `json:"cpe,omitempty"`
	Confidence   int       `json:"confidence,omitempty"`
	Implies      []string  `json:"implies,omitempty"`
	Excludes     []string  `json:"excludes,omitempty"` // Wappalyzer-style mutual exclusion disambiguation
	Field        string    `json:"field,omitempty"`
	Contains     []string  `json:"contains,omitempty"`
	NotContains  []string  `json:"not_contains,omitempty"`
	Regex        string    `json:"regex,omitempty"`
	VersionRegex string    `json:"version_regex,omitempty"`
	Condition    string    `json:"condition,omitempty"` // "and" (default) | "or"
	Matchers     []Matcher `json:"matchers,omitempty"`  // CFS v1.1 cross-field matchers
	Expr         string    `json:"expr,omitempty"`      // Optional boolean expression AST (CFS v1.1)
	Tags         []string  `json:"tags,omitempty"`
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
			if ast, err := query.Parse(exprStr); err == nil {
				parsedExprs[i] = ast
				for _, pred := range query.ExtractAllPositivePreds(ast) {
					if safe := asciiSafeAnchor(pred.Value); safe != "" {
						freq[safe]++
					}
				}
			}
			continue
		}
		for _, c := range r.Contains {
			if safe := asciiSafeAnchor(c); safe != "" {
				freq[safe]++
			}
		}
		for _, m := range r.Matchers {
			for _, c := range m.Contains {
				if safe := asciiSafeAnchor(c); safe != "" {
					freq[safe]++
				}
			}
			for _, eq := range m.Equals {
				if safe := asciiSafeAnchor(eq); safe != "" {
					freq[safe]++
				}
			}
		}
	}

	exprScorer := func(field, val string) int {
		safe := asciiSafeAnchor(val)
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
			if vre, err := regexp.Compile(r.VersionRegex); err == nil {
				cr.versionRe = vre
			}
		}

		ruleIdx := len(eng.rules)
		anchored := false

		// Fast path for CFS boolean expression rules (Rule.Expr) with unified DF-rarity & field scoring.
		if strings.TrimSpace(r.Expr) != "" {
			ast := parsedExprs[i]
			if ast == nil {
				continue
			}
			cr.astExpr = ast
			if anchors, ok := query.ExtractAnchorGroupsWithScorer(ast, exprScorer); ok && len(anchors) > 0 {
				allSafe := true
				safeAnchors := make([]query.PositivePred, 0, len(anchors))
				for _, anc := range anchors {
					fld := anc.Field
					if fld == "header" {
						fld = "headers"
					}
					if isExactHashField(fld) {
						safeAnchors = append(safeAnchors, query.PositivePred{Field: fld, Value: strings.ToLower(anc.Value)})
						continue
					}
					safe := asciiSafeAnchor(anc.Value)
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
		fieldName := func(f string) string { return strings.ToLower(strings.TrimSpace(f)) }
		matcherAnchors := func(cm *compiledMatcher) ([]string, bool) {
			if cm.m.Negate {
				return nil, false
			}
			fld := fieldName(cm.m.Field)
			if fp := strings.TrimSpace(cm.m.FastPattern); fp != "" {
				return []string{asciiFoldString(fp)}, true
			}
			// Exact hash fields require registering every value in the slice.
			if isExactHashField(fld) {
				var vals []string
				vals = append(vals, cm.lowerEquals...)
				vals = append(vals, cm.lowerContains...)
				if len(vals) > 0 {
					return vals, true
				}
				return nil, false
			}
			// Contains and Hex are logical AND within a matcher -> pick the single rarest literal.
			var andCandidates []string
			for _, c := range cm.rawContains {
				if cm.m.CaseSensitive {
					andCandidates = append(andCandidates, asciiFoldString(c))
				} else if safe := asciiSafeAnchor(c); safe != "" {
					andCandidates = append(andCandidates, safe)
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
				pending = append(pending, pendingAnchor{fld: fieldName(cr.matchers[i].m.Field), lits: lits})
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
				fld := fieldName(cr.matchers[i].m.Field)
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
		if r.CPE != "" {
			if rw, perr := cpe.Parse(strings.ReplaceAll(r.CPE, "${version}", "*")); perr == nil && rw.Product != "" && rw.Product != "*" {
				kExact := rw.Part + ":" + rw.Vendor + ":" + rw.Product
				eng.cpeVPIndex[kExact] = append(eng.cpeVPIndex[kExact], ruleIdx)
				kAnyPart := "*:" + rw.Vendor + ":" + rw.Product
				eng.cpeVPIndex[kAnyPart] = append(eng.cpeVPIndex[kAnyPart], ruleIdx)
			}
		}
		if lp := strings.ToLower(strings.TrimSpace(r.Product)); lp != "" {
			eng.prodNameIndex[lp] = append(eng.prodNameIndex[lp], ruleIdx)
			if norm := strings.ReplaceAll(strings.ReplaceAll(lp, "-", " "), "_", " "); norm != lp {
				eng.prodNameIndex[norm] = append(eng.prodNameIndex[norm], ruleIdx)
			}
		}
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

// asciiSafeAnchor ensures Unicode vs ASCII case-folding consistency between Rule.Expr/Matchers
// and the ASCII-folding AhoCorasick DFA. If s contains a non-ASCII cased rune (e.g. 'É', 'Ж'),
// we extract the longest contiguous substring free of non-ASCII cased runes (100% sound because
// CJK/UTF-8 uncased runes have identical byte representation in both cases). Returns "" if none >= 2B.
func asciiSafeAnchor(s string) string {
	if s == "" {
		return ""
	}
	hasNonASCIICased := false
	for _, r := range s {
		if r >= utf8.RuneSelf && unicode.ToLower(r) != unicode.ToUpper(r) {
			hasNonASCIICased = true
			break
		}
	}
	if !hasNonASCIICased {
		return asciiFoldString(s)
	}
	// Extract longest safe contiguous UTF-8 byte segment without non-ASCII cased runes.
	best := ""
	segStart := 0
	for i, r := range s {
		if r >= utf8.RuneSelf && unicode.ToLower(r) != unicode.ToUpper(r) {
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

func safeAnchorSlice(raws []string, caseSensitive bool) ([]string, bool) {
	out := make([]string, 0, len(raws))
	for _, r := range raws {
		if caseSensitive {
			out = append(out, asciiFoldString(r))
		} else {
			safe := asciiSafeAnchor(r)
			if safe == "" {
				return nil, false
			}
			out = append(out, safe)
		}
	}
	return out, len(out) > 0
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
			var cand string
			if (n.Flags & syntax.FoldCase) != 0 {
				cand = asciiSafeAnchor(s)
			} else {
				cand = asciiFoldString(s)
			}
			if len(cand) >= 3 && len(cand) > len(best) {
				best = cand
			}
		case syntax.OpConcat:
			// Merge adjacent OpLiteral nodes so e.g. `Apache/` is captured intact.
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
					if (sub.Flags & syntax.FoldCase) != 0 {
						if safe := asciiSafeAnchor(s); len(safe) == len(s) {
							cur.WriteString(safe)
							continue
						}
						flush()
						walk(sub)
						continue
					}
					cur.WriteString(asciiFoldString(s))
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

func (e *Engine) registerAnchor(field, anchor string, ruleIdx int) {
	switch field {
	case "icon_hash":
		e.exactIconHash[anchor] = append(e.exactIconHash[anchor], ruleIdx)
	case "dom_hash":
		e.exactDOMHash[anchor] = append(e.exactDOMHash[anchor], ruleIdx)
	case "body_hash":
		e.exactBodyHash[anchor] = append(e.exactBodyHash[anchor], ruleIdx)
	case "header_hash":
		e.exactHeaderHash[anchor] = append(e.exactHeaderHash[anchor], ruleIdx)
	case "jarm":
		e.exactJARM[anchor] = append(e.exactJARM[anchor], ruleIdx)
	case "ja4s":
		e.exactJA4S[anchor] = append(e.exactJA4S[anchor], ruleIdx)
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
	default:
		e.anyAC.AddPattern(anchor, ruleIdx)
	}
}

// LoadDir recursively loads all .yaml, .yml, and .json rule files from rootDir.
func LoadDir(rootDir string) (*Engine, error) {
	var allRules []Rule
	err := filepath.Walk(rootDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		switch ext {
		case ".yaml", ".yml":
			rules, err := parseSimpleYAMLFile(path)
			if err != nil {
				return fmt.Errorf("parse %s: %w", path, err)
			}
			allRules = append(allRules, rules...)
		case ".json":
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var rules []Rule
			if err := json.Unmarshal(data, &rules); err != nil {
				return fmt.Errorf("parse %s: %w", path, err)
			}
			allRules = append(allRules, rules...)
		case ".jsonl":
			rules, err := loadJSONLFile(path)
			if err != nil {
				return fmt.Errorf("parse %s: %w", path, err)
			}
			allRules = append(allRules, rules...)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return NewEngine(allRules)
}

// LoadRulesPaths loads rules from any combination of directories and .yaml/.json/.jsonl files.
func LoadRulesPaths(paths ...string) (*Engine, error) {
	var allRules []Rule
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		if info.IsDir() {
			err = filepath.Walk(p, func(fp string, fi os.FileInfo, werr error) error {
				if werr != nil || fi.IsDir() {
					return werr
				}
				loaded, lerr := loadSingleRuleFile(fp)
				if lerr != nil {
					return lerr
				}
				allRules = append(allRules, loaded...)
				return nil
			})
			if err != nil {
				return nil, err
			}
		} else {
			loaded, err := loadSingleRuleFile(p)
			if err != nil {
				return nil, err
			}
			allRules = append(allRules, loaded...)
		}
	}
	return NewEngine(allRules)
}

func loadSingleRuleFile(path string) ([]Rule, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml":
		return parseSimpleYAMLFile(path)
	case ".json":
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var rules []Rule
		if err := json.Unmarshal(data, &rules); err != nil {
			return nil, err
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
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var r Rule
		if err := json.Unmarshal([]byte(line), &r); err == nil && r.ID != "" && r.Product != "" {
			rules = append(rules, r)
		}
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

// FindRulesByCPE returns loaded fingerprint rules matching the given CPE 2.3 WFN
// (via exact CPE 2.3 attribute match or normalized vendor/product lookup).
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
	defer e.scratchPool.Put(sc)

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
			cpeStr = cpe.ApplyVersion(cr.rule.CPE, version)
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

	// Phase 1: Suricata Sticky-Buffer in-place Flat DFA scans (zero string concat / zero lower copy!)
	if rec.Banner != "" {
		e.bannerAC.ScanString(rec.Banner, visited, gen, evalCandidate)
		e.anyAC.ScanString(rec.Banner, visited, gen, evalCandidate)
	}
	if rec.HTTP != nil {
		if rec.HTTP.Server != "" {
			e.serverAC.ScanString(rec.HTTP.Server, visited, gen, evalCandidate)
			e.anyAC.ScanString(rec.HTTP.Server, visited, gen, evalCandidate)
		}
		if rec.HTTP.Title != "" {
			e.titleAC.ScanString(rec.HTTP.Title, visited, gen, evalCandidate)
			e.anyAC.ScanString(rec.HTTP.Title, visited, gen, evalCandidate)
		}
		if rec.HTTP.MetaGenerator != "" {
			e.metaAC.ScanString(rec.HTTP.MetaGenerator, visited, gen, evalCandidate)
		}
		if !e.headersAC.empty && len(rec.HTTP.Headers) > 0 {
			sc.hdrBuf = sc.hdrBuf[:0]
			for k, v := range rec.HTTP.Headers {
				sc.hdrBuf = append(sc.hdrBuf, k...)
				sc.hdrBuf = append(sc.hdrBuf, ':', ' ')
				sc.hdrBuf = append(sc.hdrBuf, v...)
				sc.hdrBuf = append(sc.hdrBuf, '\n')
			}
			e.headersAC.ScanBytes(sc.hdrBuf, visited, gen, evalCandidate)
		}
		if rec.HTTP.BodyPreview != "" {
			e.bodyAC.ScanString(rec.HTTP.BodyPreview, visited, gen, evalCandidate)
			e.anyAC.ScanString(rec.HTTP.BodyPreview, visited, gen, evalCandidate)
		}
	}
	if rec.TLS != nil && !e.certAC.empty {
		e.certAC.ScanString(rec.TLS.Subject, visited, gen, evalCandidate)
		e.certAC.ScanString(rec.TLS.Issuer, visited, gen, evalCandidate)
		for _, san := range rec.TLS.SANs {
			e.certAC.ScanString(san, visited, gen, evalCandidate)
		}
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
	// Apply Wappalyzer-style Excludes respecting confidence priority (prevents mutual annihilation
	// and prevents an excluded match from transitively excluding a third product).
	suppressed := make([]bool, len(rawMatches))
	for i := range rawMatches {
		if len(rawMatches[i].excludes) == 0 {
			continue
		}
		for _, ex := range rawMatches[i].excludes {
			exKey := strings.ToLower(strings.TrimSpace(ex))
			for j := range rawMatches {
				if i == j || suppressed[j] {
					continue
				}
				if strings.ToLower(strings.TrimSpace(rawMatches[j].match.Product)) == exKey {
					// If j also excludes i, only suppress j if i has >= confidence (tie: keep earlier).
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
		matches = deduplicateMatches(matches)
	}
	return matches
}

func deduplicateMatches(in []schema.FingerprintMatch) []schema.FingerprintMatch {
	seen := make(map[string]int, len(in))
	out := make([]schema.FingerprintMatch, 0, len(in))
	for _, m := range in {
		key := strings.ToLower(strings.TrimSpace(m.Product))
		if prevIdx, ok := seen[key]; ok {
			prev := &out[prevIdx]
			if prev.Version == "" && m.Version != "" {
				prev.Version = m.Version
				if strings.Contains(prev.CPE, ":*:") {
					prev.CPE = strings.Replace(prev.CPE, ":*:", ":"+m.Version+":", 1)
				}
			}
			if prev.CPE == "" && m.CPE != "" {
				prev.CPE = m.CPE
			}
			if m.Confidence > prev.Confidence {
				prev.Confidence = m.Confidence
				prev.RuleID = m.RuleID
			}
			if prev.Vendor == "" && m.Vendor != "" {
				prev.Vendor = m.Vendor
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
			continue
		}
		seen[key] = len(out)
		out = append(out, m)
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
	matched := true
	if cm.m.StatusCode > 0 {
		if rec.HTTP == nil || rec.HTTP.StatusCode != cm.m.StatusCode {
			matched = false
		}
	}
	haystack := extractField(rec, cm.m.Field)
	if matched {
		needsHaystack := len(cm.lowerContains) > 0 || len(cm.lowerEquals) > 0 ||
			len(cm.lowerPrefix) > 0 || len(cm.lowerSuffix) > 0 ||
			len(cm.hexBytes) > 0 || cm.re != nil
		if haystack == "" && needsHaystack {
			matched = false
		}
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
		for i, pf := range cm.lowerPrefix {
			if cm.m.CaseSensitive {
				if strings.HasPrefix(haystack, cm.rawPrefix[i]) {
					pfOK = true
					break
				}
			} else if len(haystack) >= len(pf) && strings.EqualFold(haystack[:len(pf)], pf) {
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
		for i, sf := range cm.lowerSuffix {
			if cm.m.CaseSensitive {
				if strings.HasSuffix(haystack, cm.rawSuffix[i]) {
					sfOK = true
					break
				}
			} else if len(haystack) >= len(sf) && strings.EqualFold(haystack[len(haystack)-len(sf):], sf) {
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

func extractField(rec *schema.AssetRecord, field string) string {
	switch strings.ToLower(field) {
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
	case "headers":
		if rec.HTTP != nil {
			var b strings.Builder
			for k, v := range rec.HTTP.Headers {
				b.WriteString(k)
				b.WriteString(": ")
				b.WriteString(v)
				b.WriteByte('\n')
			}
			return b.String()
		}
		return ""
	case "cert":
		if rec.TLS != nil {
			return rec.TLS.Subject + " " + rec.TLS.Issuer + " " + strings.Join(rec.TLS.SANs, " ")
		}
		return ""
	default: // "any"
		var b strings.Builder
		b.WriteString(rec.Banner)
		if rec.HTTP != nil {
			b.WriteByte('\n')
			b.WriteString(rec.HTTP.Server)
			b.WriteByte('\n')
			b.WriteString(rec.HTTP.Title)
			b.WriteByte('\n')
			b.WriteString(rec.HTTP.MetaGenerator)
			for k, v := range rec.HTTP.Headers {
				b.WriteByte('\n')
				b.WriteString(k)
				b.WriteString(": ")
				b.WriteString(v)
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
	}
}

// parseSimpleYAMLFile parses clean-room V1 and V2 (nested matchers) YAML rule files without external deps.
func parseSimpleYAMLFile(path string) ([]Rule, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var rules []Rule
	var cur *Rule
	var inMatchers bool
	var curMatcher *Matcher

	flushMatcher := func() {
		if cur != nil && curMatcher != nil {
			cur.Matchers = append(cur.Matchers, *curMatcher)
			curMatcher = nil
		}
	}

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		rawLine := scanner.Text()
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " "))

		if indent == 0 && strings.HasPrefix(trimmed, "- ") {
			flushMatcher()
			if cur != nil {
				rules = append(rules, *cur)
			}
			cur = &Rule{}
			inMatchers = false
			trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
		}
		if cur == nil {
			continue
		}

		// Matcher items live indented under "matchers:" (indent >= 4, or "- field:" at indent >= 2).
		// Rule-level keys after matchers: sit at indent == 2 without "- " and must exit inMatchers!
		if inMatchers && (indent >= 4 || (indent >= 2 && strings.HasPrefix(trimmed, "- "))) {
			if strings.HasPrefix(trimmed, "- ") {
				flushMatcher()
				curMatcher = &Matcher{}
				trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
			}
			if curMatcher == nil {
				continue
			}
			colon := strings.IndexByte(trimmed, ':')
			if colon <= 0 {
				continue
			}
			key := strings.TrimSpace(trimmed[:colon])
			val := unquoteYAML(stripYAMLComment(strings.TrimSpace(trimmed[colon+1:])))
			switch key {
			case "field":
				curMatcher.Field = val
			case "contains":
				curMatcher.Contains = parseInlineList(val)
			case "not_contains":
				curMatcher.NotContains = parseInlineList(val)
			case "equals":
				curMatcher.Equals = parseInlineList(val)
			case "prefix":
				curMatcher.Prefix = parseInlineList(val)
			case "suffix":
				curMatcher.Suffix = parseInlineList(val)
			case "hex":
				curMatcher.Hex = parseInlineList(val)
			case "fast_pattern":
				curMatcher.FastPattern = val
			case "case_sensitive":
				curMatcher.CaseSensitive = strings.EqualFold(val, "true")
			case "negate":
				curMatcher.Negate = strings.EqualFold(val, "true")
			case "regex":
				curMatcher.Regex = val
			case "status_code":
				if sc, err := strconv.Atoi(val); err == nil {
					curMatcher.StatusCode = sc
				}
			}
			continue
		}

		if indent <= 2 && inMatchers {
			flushMatcher()
			inMatchers = false
		}

		colon := strings.IndexByte(trimmed, ':')
		if colon <= 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:colon])
		val := unquoteYAML(stripYAMLComment(strings.TrimSpace(trimmed[colon+1:])))

		switch key {
		case "id":
			cur.ID = val
		case "product":
			cur.Product = val
		case "vendor":
			cur.Vendor = val
		case "category":
			cur.Category = val
		case "protocol":
			cur.Protocol = val
		case "cpe":
			cur.CPE = val
		case "confidence":
			if c, err := strconv.Atoi(val); err == nil {
				cur.Confidence = c
			}
		case "implies":
			cur.Implies = parseInlineList(val)
		case "excludes":
			cur.Excludes = parseInlineList(val)
		case "expr":
			cur.Expr = val
		case "field":
			cur.Field = val
		case "regex":
			cur.Regex = val
		case "version_regex":
			cur.VersionRegex = val
		case "condition":
			cur.Condition = val
		case "contains":
			cur.Contains = parseInlineList(val)
		case "not_contains":
			cur.NotContains = parseInlineList(val)
		case "tags":
			cur.Tags = parseInlineList(val)
		case "matchers":
			inMatchers = true
		}
	}
	flushMatcher()
	if cur != nil {
		rules = append(rules, *cur)
	}
	return rules, scanner.Err()
}

func stripYAMLComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

func unquoteYAML(s string) string {
	if len(s) >= 2 {
		if s[0] == '"' && s[len(s)-1] == '"' {
			inner := s[1 : len(s)-1]
			inner = strings.ReplaceAll(inner, `\"`, `"`)
			inner = strings.ReplaceAll(inner, `\\`, `\`)
			return inner
		}
		if s[0] == '\'' && s[len(s)-1] == '\'' {
			return strings.ReplaceAll(s[1:len(s)-1], `''`, `'`)
		}
	}
	return s
}

func parseInlineList(s string) []string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(s) {
				cur.WriteByte(c)
				cur.WriteByte(s[i+1])
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			cur.WriteByte(c)
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == ',' {
			item := unquoteYAML(strings.TrimSpace(cur.String()))
			if item != "" {
				out = append(out, item)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if item := unquoteYAML(strings.TrimSpace(cur.String())); item != "" {
		out = append(out, item)
	}
	return out
}
