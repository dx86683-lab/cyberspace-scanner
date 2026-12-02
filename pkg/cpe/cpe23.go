// Package cpe implements NISTIR 7695 CPE 2.3 Well-Formed Name (WFN) parsing, formatting,
// version substitution, and NISTIR 7696 name/version-range matching across application (a),
// operating system (o), and hardware (h) assets.
package cpe

import (
	"fmt"
	"strings"
)

// WFN represents a NISTIR 7695 CPE 2.3 Well-Formed Name across all 11 standard attributes.
// Empty string or "*" denotes ANY; "-" denotes NA (not applicable).
type WFN struct {
	Part      string `json:"part"`       // "a" (application) | "o" (os) | "h" (hardware) | "*"
	Vendor    string `json:"vendor"`
	Product   string `json:"product"`
	Version   string `json:"version"`
	Update    string `json:"update"`
	Edition   string `json:"edition"`
	Language  string `json:"language"`
	SWEdition string `json:"sw_edition"`
	TargetSW  string `json:"target_sw"`
	TargetHW  string `json:"target_hw"`
	Other     string `json:"other"`
}

// VersionRange captures NVD API 2.0 CPE match criteria version boundaries.
type VersionRange struct {
	StartIncluding string `json:"version_start_including,omitempty"`
	StartExcluding string `json:"version_start_excluding,omitempty"`
	EndIncluding   string `json:"version_end_including,omitempty"`
	EndExcluding   string `json:"version_end_excluding,omitempty"`
	ExcludeVers    []string `json:"exclude_versions,omitempty"`
}

// Parse decodes a CPE 2.3 formatted string ("cpe:2.3:a:vendor:product:ver:...") or a legacy
// CPE 2.2 URI ("cpe:/a:vendor:product:ver") into a normalized WFN per NISTIR 7695.
func Parse(raw string) (WFN, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return WFN{}, fmt.Errorf("empty CPE string")
	}
	ls := strings.ToLower(s)
	if strings.HasPrefix(ls, "cpe:2.3:") {
		parts := splitCPE23(s[8:])
		if len(parts) < 3 {
			return WFN{}, fmt.Errorf("malformed CPE 2.3 %q: need at least part:vendor:product", raw)
		}
		get := func(idx int) string {
			if idx >= len(parts) || parts[idx] == "" {
				return "*"
			}
			return unescapeAttr(strings.ToLower(parts[idx]))
		}
		part := get(0)
		if part != "a" && part != "o" && part != "h" && part != "*" {
			return WFN{}, fmt.Errorf("invalid CPE 2.3 part %q (want a|o|h|*)", part)
		}
		return WFN{
			Part:      part,
			Vendor:    get(1),
			Product:   get(2),
			Version:   get(3),
			Update:    get(4),
			Edition:   get(5),
			Language:  get(6),
			SWEdition: get(7),
			TargetSW:  get(8),
			TargetHW:  get(9),
			Other:     get(10),
		}, nil
	}
	if strings.HasPrefix(ls, "cpe:/") {
		parts := strings.Split(s[5:], ":")
		if len(parts) < 3 {
			return WFN{}, fmt.Errorf("malformed CPE 2.2 URI %q", raw)
		}
		get := func(idx int) string {
			if idx >= len(parts) || parts[idx] == "" {
				return "*"
			}
			return strings.ToLower(parts[idx])
		}
		part := get(0)
		if part != "a" && part != "o" && part != "h" && part != "*" {
			return WFN{}, fmt.Errorf("invalid CPE 2.2 part %q", part)
		}
		return WFN{
			Part:      part,
			Vendor:    get(1),
			Product:   get(2),
			Version:   get(3),
			Update:    get(4),
			Edition:   get(5),
			Language:  get(6),
			SWEdition: "*",
			TargetSW:  "*",
			TargetHW:  "*",
			Other:     "*",
		}, nil
	}
	return WFN{}, fmt.Errorf("unsupported CPE format %q (expected cpe:2.3:... or cpe:/...)", raw)
}

// splitCPE23 splits colon-delimited CPE 2.3 fields while preserving backslash-escaped colons (\:).
func splitCPE23(s string) []string {
	var out []string
	var cur strings.Builder
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			cur.WriteByte('\\')
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == ':' {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if escaped {
		cur.WriteByte('\\')
	}
	out = append(out, cur.String())
	return out
}

func unescapeAttr(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			sb.WriteByte(s[i])
			continue
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func escapeAttr(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" || s == "*" {
		return "*"
	}
	if s == "-" {
		return "-"
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.':
			sb.WriteByte(c)
		case c == ' ':
			sb.WriteByte('_')
		case c == ':' || c == '\\' || c == '*' || c == '?' || c == '/' || c == '~':
			sb.WriteByte('\\')
			sb.WriteByte(c)
		default:
			sb.WriteByte('_')
		}
	}
	return sb.String()
}

// FormatSlug normalizes a free-form vendor or product name into a clean CPE 2.3 token.
func FormatSlug(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return "*"
	}
	var sb strings.Builder
	prevUnderscore := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' {
			sb.WriteByte(c)
			prevUnderscore = false
		} else if !prevUnderscore && sb.Len() > 0 {
			sb.WriteByte('_')
			prevUnderscore = true
		}
	}
	res := strings.Trim(sb.String(), "_")
	if res == "" {
		return "*"
	}
	return res
}

// String renders the canonical 13-component CPE 2.3 Formatted String per NISTIR 7695 §6.2.
func (w WFN) String() string {
	part := w.Part
	if part == "" {
		part = "a"
	}
	return fmt.Sprintf("cpe:2.3:%s:%s:%s:%s:%s:%s:%s:%s:%s:%s:%s",
		part,
		escapeAttr(w.Vendor),
		escapeAttr(w.Product),
		escapeAttr(w.Version),
		escapeAttr(w.Update),
		escapeAttr(w.Edition),
		escapeAttr(w.Language),
		escapeAttr(w.SWEdition),
		escapeAttr(w.TargetSW),
		escapeAttr(w.TargetHW),
		escapeAttr(w.Other),
	)
}

// VendorProductKey returns the canonical "<part>:<vendor>:<product>" deduplication key.
func (w WFN) VendorProductKey() string {
	p := w.Part
	if p == "" {
		p = "a"
	}
	return p + ":" + strings.ToLower(w.Vendor) + ":" + strings.ToLower(w.Product)
}

// Build constructs a canonical CPE 2.3 Formatted String for part ("a"|"o"|"h"), vendor, product, and version.
func Build(part, vendor, product, version string) string {
	if part != "a" && part != "o" && part != "h" {
		part = "a"
	}
	v := strings.TrimSpace(strings.TrimLeft(version, "vV"))
	if v == "" {
		v = "*"
	}
	return WFN{
		Part:    part,
		Vendor:  FormatSlug(vendor),
		Product: FormatSlug(product),
		Version: v,
	}.String()
}

// WithVersion returns a copy of w with Version populated if version is non-empty.
func (w WFN) WithVersion(version string) WFN {
	v := strings.TrimSpace(strings.TrimLeft(version, "vV"))
	if v == "" {
		return w
	}
	w.Version = v
	return w
}

// ApplyVersion injects version into a CPE 2.3 template string (supporting both "${version}"
// placeholders and wildcard version slots ":*:").
func ApplyVersion(cpeTemplate, version string) string {
	cpeTemplate = strings.TrimSpace(cpeTemplate)
	if cpeTemplate == "" {
		return ""
	}
	v := strings.TrimSpace(strings.TrimLeft(version, "vV"))
	if strings.Contains(cpeTemplate, "${version}") {
		if v == "" {
			return strings.ReplaceAll(cpeTemplate, "${version}", "*")
		}
		return strings.ReplaceAll(cpeTemplate, "${version}", escapeAttr(strings.ToLower(v)))
	}
	w, err := Parse(cpeTemplate)
	if err != nil {
		return cpeTemplate
	}
	if v != "" && (w.Version == "" || w.Version == "*") {
		w.Version = v
	}
	return w.String()
}

// SetVersion unconditionally sets or replaces the version attribute of a CPE 2.3 URI so
// merged fingerprint evidence never emits a concrete CPE contradicting the winning Version (DS-05).
func SetVersion(cpeURI, version string) string {
	cpeURI = strings.TrimSpace(cpeURI)
	if cpeURI == "" {
		return ""
	}
	v := strings.TrimSpace(strings.TrimLeft(version, "vV"))
	if strings.Contains(cpeURI, "${version}") {
		if v == "" {
			return strings.ReplaceAll(cpeURI, "${version}", "*")
		}
		return strings.ReplaceAll(cpeURI, "${version}", escapeAttr(strings.ToLower(v)))
	}
	w, err := Parse(cpeURI)
	if err != nil {
		return cpeURI
	}
	if v != "" {
		w.Version = v
	}
	return w.String()
}

// Match evaluates NISTIR 7696 CPE 2.3 Name Matching: does target satisfy pattern?
func (pattern WFN) Match(target WFN) bool {
	if !matchAttr(pattern.Part, target.Part) ||
		!matchAttr(pattern.Vendor, target.Vendor) ||
		!matchAttr(pattern.Product, target.Product) ||
		!matchAttr(pattern.Version, target.Version) ||
		!matchAttr(pattern.Update, target.Update) ||
		!matchAttr(pattern.Edition, target.Edition) ||
		!matchAttr(pattern.Language, target.Language) ||
		!matchAttr(pattern.SWEdition, target.SWEdition) ||
		!matchAttr(pattern.TargetSW, target.TargetSW) ||
		!matchAttr(pattern.TargetHW, target.TargetHW) ||
		!matchAttr(pattern.Other, target.Other) {
		return false
	}
	return true
}

// MatchWithRange evaluates whether target matches pattern AND satisfies NVD 2.0 version range bounds
// and explicit ExcludeVers exclusions (DS-14).
func MatchWithRange(pattern, target WFN, rng VersionRange) bool {
	// If range bounds or exclusions are provided and pattern.Version is "*", match non-version attributes
	// first then evaluate version strictly against exclusions and range boundaries.
	hasRange := rng.StartIncluding != "" || rng.StartExcluding != "" || rng.EndIncluding != "" || rng.EndExcluding != ""
	hasExcl := len(rng.ExcludeVers) > 0
	p := pattern
	if (hasRange || hasExcl) && (p.Version == "" || p.Version == "*") {
		p.Version = "*"
	}
	if !p.Match(target) {
		return false
	}
	if !hasRange && !hasExcl {
		return true
	}
	tv := NormalizeVersion(target.Version)
	if hasExcl && tv != "" && tv != "*" && tv != "-" {
		for _, ex := range rng.ExcludeVers {
			if CompareVersion(tv, NormalizeVersion(ex)) == 0 {
				return false
			}
		}
	}
	if !hasRange {
		return true
	}
	if tv == "" || tv == "*" || tv == "-" {
		return false
	}
	if rng.StartIncluding != "" && CompareVersion(tv, NormalizeVersion(rng.StartIncluding)) < 0 {
		return false
	}
	if rng.StartExcluding != "" && CompareVersion(tv, NormalizeVersion(rng.StartExcluding)) <= 0 {
		return false
	}
	if rng.EndIncluding != "" && CompareVersion(tv, NormalizeVersion(rng.EndIncluding)) > 0 {
		return false
	}
	if rng.EndExcluding != "" && CompareVersion(tv, NormalizeVersion(rng.EndExcluding)) >= 0 {
		return false
	}
	return true
}

func matchAttr(pat, val string) bool {
	pat = strings.ToLower(strings.TrimSpace(pat))
	val = strings.ToLower(strings.TrimSpace(val))
	if pat == "" || pat == "*" {
		return true
	}
	if pat == "-" {
		return val == "-" || val == ""
	}
	if val == "" || val == "*" {
		return false
	}
	if !strings.ContainsAny(pat, "*?") {
		return pat == val
	}
	return globMatch(pat, val)
}

func globMatch(pat, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pat) && (pat[pi] == '?' || pat[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(pat) && pat[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pat) && pat[pi] == '*' {
		pi++
	}
	return pi == len(pat)
}

// NormalizeVersion strips leading "v"/"V" and converts OpenSSH patch syntax ("9.3p1" -> "9.3.1").
func NormalizeVersion(v string) string {
	v = strings.TrimSpace(strings.TrimLeft(v, "vV"))
	if v == "" || v == "*" || v == "-" {
		return v
	}
	for i := 1; i < len(v)-1; i++ {
		if v[i] == 'p' && v[i-1] >= '0' && v[i-1] <= '9' && v[i+1] >= '0' && v[i+1] <= '9' {
			return v[:i] + "." + v[i+1:]
		}
	}
	return v
}

// CompareVersion compares SemVer/numeric versions, ordering pre-release tags ("1.0.0-rc1" < "1.0.0"),
// ignoring SemVer §10 "+build" metadata, and numerically ordering OpenSSH/patch suffixes ("9.6p2" < "9.6p10").
func CompareVersion(a, b string) int {
	// SemVer 2.0.0 §10: Build metadata (+...) MUST be ignored when determining version precedence.
	a, _, _ = strings.Cut(strings.TrimSpace(a), "+")
	b, _, _ = strings.Cut(strings.TrimSpace(b), "+")
	aCore, aPre, aHasPre := strings.Cut(a, "-")
	bCore, bPre, bHasPre := strings.Cut(b, "-")
	pa := strings.Split(aCore, ".")
	pb := strings.Split(bCore, ".")
	maxLen := len(pa)
	if len(pb) > maxLen {
		maxLen = len(pb)
	}
	for i := 0; i < maxLen; i++ {
		var sa, sb string
		if i < len(pa) {
			sa = pa[i]
		}
		if i < len(pb) {
			sb = pb[i]
		}
		va, ta := splitLeadingDecimal(sa)
		vb, tb := splitLeadingDecimal(sb)
		if cmp := compareDecimalStrings(va, vb); cmp != 0 {
			return cmp
		}
		if ta != tb {
			// Compare OpenSSL/OpenSSH patch suffixes via a strict weak natural order
			// (e.g., 9.6p1a < 9.6p2 < 9.6p10, 1.1.1k < 1.1.1w) without comparison cycles (DS-14).
			if cmp := compareNaturalIdentifier(ta, tb); cmp != 0 {
				return cmp
			}
		}
	}
	if aHasPre && !bHasPre {
		return -1
	}
	if !aHasPre && bHasPre {
		return 1
	}
	if aHasPre && bHasPre {
		return comparePrerelease(aPre, bPre)
	}
	return 0
}

// comparePrerelease implements SemVer 2.0.0 §11.4 dot-separated pre-release comparison using
// a strictly transitive natural alphanumeric order per identifier so numeric tokens and embedded
// numbers compare numerically without overflow or comparison cycles (e.g. rc1a < rc2 < rc10,
// rc.2 < rc.10, 1.0.0-1 < 1.0.0-alpha, 1.0.0-BETA < 1.0.0-beta) (DS-14).
func comparePrerelease(aPre, bPre string) int {
	aParts := strings.Split(aPre, ".")
	bParts := strings.Split(bPre, ".")
	minLen := len(aParts)
	if len(bParts) < minLen {
		minLen = len(bParts)
	}
	for i := 0; i < minLen; i++ {
		if aParts[i] == bParts[i] {
			continue
		}
		// SemVer 2.0.0 §11.4.3: Pure numeric identifiers ALWAYS have strictly lower precedence than
		// non-numeric identifiers (e.g. 1.0.0-9 < 1.0.0-1x), forming a strict 2-tier weak order:
		// Tier 0 (pure numeric, ordered by compareDecimalStrings) < Tier 1 (non-numeric, ordered by
		// compareNaturalIdentifier). This preserves transitivity and eliminates comparison cycles (DS-14).
		aIsNum := isPureDecimal(aParts[i])
		bIsNum := isPureDecimal(bParts[i])
		if aIsNum && bIsNum {
			if cmp := compareDecimalStrings(aParts[i], bParts[i]); cmp != 0 {
				return cmp
			}
			continue
		}
		if aIsNum != bIsNum {
			if aIsNum {
				return -1
			}
			return 1
		}
		if cmp := compareNaturalIdentifier(aParts[i], bParts[i]); cmp != 0 {
			return cmp
		}
	}
	if len(aParts) < len(bParts) {
		return -1
	}
	if len(aParts) > len(bParts) {
		return 1
	}
	return 0
}

// compareNaturalIdentifier defines a strict weak order over identifiers by decomposing each string
// into alternating runs of ASCII digits (compared numerically via compareDecimalStrings) and
// non-digits (compared in case-sensitive ASCII order), with numeric runs sorting before non-numeric
// runs (consistent with SemVer §11.4.3). Because it is lexicographic order over canonical typed
// tuples, transitivity holds unconditionally and cycles like rc2 < rc10 < rc1a < rc2 are impossible.
func compareNaturalIdentifier(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) && ib < len(b) {
		aDig := a[ia] >= '0' && a[ia] <= '9'
		bDig := b[ib] >= '0' && b[ib] <= '9'
		if aDig != bDig {
			if aDig {
				return -1
			}
			return 1
		}
		ja, jb := ia+1, ib+1
		if aDig {
			for ja < len(a) && a[ja] >= '0' && a[ja] <= '9' {
				ja++
			}
			for jb < len(b) && b[jb] >= '0' && b[jb] <= '9' {
				jb++
			}
			if cmp := compareDecimalStrings(a[ia:ja], b[ib:jb]); cmp != 0 {
				return cmp
			}
		} else {
			for ja < len(a) && !(a[ja] >= '0' && a[ja] <= '9') {
				ja++
			}
			for jb < len(b) && !(b[jb] >= '0' && b[jb] <= '9') {
				jb++
			}
			if a[ia:ja] < b[ib:jb] {
				return -1
			}
			if a[ia:ja] > b[ib:jb] {
				return 1
			}
		}
		ia, ib = ja, jb
	}
	if ia < len(a) {
		return 1
	}
	if ib < len(b) {
		return -1
	}
	return 0
}

func isPureDecimal(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// compareDecimalStrings compares two arbitrary-length decimal digit strings numerically without overflow (DS-14).
func compareDecimalStrings(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func splitLeadingDecimal(s string) (string, string) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return "0", strings.ToLower(s)
	}
	return s[:i], strings.ToLower(s[i:])
}
