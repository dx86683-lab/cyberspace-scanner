package query

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/lsh"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// Expr is a parsed boolean query AST node.
type Expr interface {
	Eval(a *schema.AssetRecord) bool
	EvalWithContext(ctx *EvalContext) bool
	ToESQuery() map[string]any
}

// EvalContext caches lowercased asset fields across multiple AST evaluations for the same AssetRecord,
// avoiding repeated strings.ToLower allocations when verifying hundreds of candidate fingerprint rules.
type EvalContext struct {
	Asset *schema.AssetRecord

	hasBanner   bool
	lowerBanner string

	hasTitle   bool
	lowerTitle string

	hasServer   bool
	lowerServer string

	hasBody   bool
	lowerBody string

	hasHeaders   bool
	lowerHeaders string

	hasProto   bool
	lowerProto string

	hasPort bool
	portStr string

	hasCert      bool
	lowerSubject string
	lowerIssuer  string
}

func (c *EvalContext) banner() string {
	if !c.hasBanner {
		c.lowerBanner = strings.ToLower(c.Asset.Banner)
		c.hasBanner = true
	}
	return c.lowerBanner
}

func (c *EvalContext) title() string {
	if !c.hasTitle {
		if c.Asset.HTTP != nil {
			c.lowerTitle = strings.ToLower(c.Asset.HTTP.Title)
		}
		c.hasTitle = true
	}
	return c.lowerTitle
}

func (c *EvalContext) server() string {
	if !c.hasServer {
		if c.Asset.HTTP != nil {
			c.lowerServer = strings.ToLower(c.Asset.HTTP.Server)
		}
		c.hasServer = true
	}
	return c.lowerServer
}

func (c *EvalContext) body() string {
	if !c.hasBody {
		if c.Asset.HTTP != nil {
			c.lowerBody = strings.ToLower(c.Asset.HTTP.BodyPreview)
		}
		c.hasBody = true
	}
	return c.lowerBody
}

func (c *EvalContext) headers() string {
	if !c.hasHeaders {
		if c.Asset.HTTP != nil && len(c.Asset.HTTP.Headers) > 0 {
			var sb strings.Builder
			for k, v := range c.Asset.HTTP.Headers {
				sb.WriteString(strings.ToLower(k))
				sb.WriteString(": ")
				sb.WriteString(strings.ToLower(v))
				sb.WriteByte('\n')
			}
			c.lowerHeaders = sb.String()
		}
		c.hasHeaders = true
	}
	return c.lowerHeaders
}

func (c *EvalContext) proto() string {
	if !c.hasProto {
		c.lowerProto = strings.ToLower(c.Asset.Protocol)
		c.hasProto = true
	}
	return c.lowerProto
}

func (c *EvalContext) port() string {
	if !c.hasPort {
		c.portStr = strconv.Itoa(int(c.Asset.Port))
		c.hasPort = true
	}
	return c.portStr
}

func (c *EvalContext) cert() (string, string) {
	if !c.hasCert {
		if c.Asset.TLS != nil {
			c.lowerSubject = strings.ToLower(c.Asset.TLS.Subject)
			c.lowerIssuer = strings.ToLower(c.Asset.TLS.Issuer)
		}
		c.hasCert = true
	}
	return c.lowerSubject, c.lowerIssuer
}

// PositivePred represents a positive equality predicate extracted from an AST for MPM anchoring.
type PositivePred struct {
	Field string
	Value string
}

func isAnchorableField(field string) bool {
	switch field {
	case "banner", "body", "title", "header", "server", "cert",
		"icon_hash", "dom_hash", "body_hash", "header_hash", "jarm", "ja4s":
		return true
	}
	return false
}

// ExtractAllPositivePreds collects every positive = / == anchorable predicate inside expr
// (ignoring negated branches) so the DSL engine can compute corpus-wide document frequency (DF)
// across all Rule.Expr rules before selecting the rarest fast_pattern anchors.
func ExtractAllPositivePreds(expr Expr) []PositivePred {
	var out []PositivePred
	var walk func(e Expr)
	walk = func(e Expr) {
		switch n := e.(type) {
		case *predExpr:
			if !n.negate && n.value != "" && (n.op == "" || n.op == "=" || n.op == "==") && isAnchorableField(n.field) {
				out = append(out, PositivePred{Field: n.field, Value: n.value})
			}
		case *binaryExpr:
			walk(n.left)
			walk(n.right)
		case *notExpr:
			// Negated predicates cannot serve as positive MPM anchors.
		}
	}
	walk(expr)
	return out
}

// ExtractAnchorGroups returns a list of anchor groups from expr such that matching expr requires
// matching at least one predicate from EVERY returned group, using literal length as default score.
func ExtractAnchorGroups(expr Expr) (anchors []PositivePred, ok bool) {
	return ExtractAnchorGroupsWithScorer(expr, func(_, val string) int { return len(val) * 10 })
}

// ExtractAnchorGroupsWithScorer selects the highest-scoring anchor branch across AND trees
// (combining document rarity, boilerplate penalty, and field selectivity) while requiring ALL
// branches across OR trees so no true match is ever missed.
func ExtractAnchorGroupsWithScorer(expr Expr, scoreFn func(field, value string) int) (anchors []PositivePred, ok bool) {
	if scoreFn == nil {
		scoreFn = func(_, val string) int { return len(val) * 10 }
	}
	scoreGroup := func(g []PositivePred) int {
		if len(g) == 0 {
			return -1 << 30
		}
		// An OR group's worst-case cost is governed by its weakest anchor plus branching fan-out.
		minSc := scoreFn(g[0].Field, g[0].Value)
		for _, p := range g[1:] {
			if sc := scoreFn(p.Field, p.Value); sc < minSc {
				minSc = sc
			}
		}
		return minSc - (len(g)-1)*45
	}

	var extract func(e Expr) ([]PositivePred, bool)
	extract = func(e Expr) ([]PositivePred, bool) {
		switch n := e.(type) {
		case *predExpr:
			if n.negate || n.value == "" || (n.op != "" && n.op != "=" && n.op != "==") {
				return nil, false
			}
			if !isAnchorableField(n.field) {
				return nil, false
			}
			return []PositivePred{{Field: n.field, Value: n.value}}, true
		case *binaryExpr:
			if n.op == "&&" {
				la, lok := extract(n.left)
				ra, rok := extract(n.right)
				if lok && rok {
					if scoreGroup(ra) > scoreGroup(la) {
						return ra, true
					}
					return la, true
				}
				if lok {
					return la, true
				}
				if rok {
					return ra, true
				}
				return nil, false
			}
			// OR: every branch must be anchored so no true match is ever missed.
			la, lok := extract(n.left)
			ra, rok := extract(n.right)
			if !lok || !rok {
				return nil, false
			}
			return append(la, ra...), true
		default:
			return nil, false
		}
	}
	return extract(expr)
}

type binaryExpr struct {
	op    string // "&&" | "||"
	left  Expr
	right Expr
}

type notExpr struct {
	inner Expr
}

func (n *notExpr) Eval(a *schema.AssetRecord) bool {
	return !n.inner.Eval(a)
}

func (n *notExpr) EvalWithContext(ctx *EvalContext) bool {
	return !n.inner.EvalWithContext(ctx)
}

func (n *notExpr) ToESQuery() map[string]any {
	return map[string]any{
		"bool": map[string]any{
			"must_not": []map[string]any{n.inner.ToESQuery()},
		},
	}
}

type predExpr struct {
	field    string
	op       string // "=" | "==" | "!=" | "*=" | "~=" | ">" | ">=" | "<" | "<="
	negate   bool   // true for !=
	exact    bool   // true for == (full-field equality vs = substring)
	value    string
	lowerVal string
	re       *regexp.Regexp
}

type matchAllExpr struct{}

func (matchAllExpr) Eval(_ *schema.AssetRecord) bool             { return true }
func (matchAllExpr) EvalWithContext(_ *EvalContext) bool         { return true }
func (matchAllExpr) ToESQuery() map[string]any {
	return map[string]any{"match_all": map[string]any{}}
}

func (b *binaryExpr) Eval(a *schema.AssetRecord) bool {
	if b.op == "&&" {
		return b.left.Eval(a) && b.right.Eval(a)
	}
	return b.left.Eval(a) || b.right.Eval(a)
}

func (b *binaryExpr) EvalWithContext(ctx *EvalContext) bool {
	if b.op == "&&" {
		return b.left.EvalWithContext(ctx) && b.right.EvalWithContext(ctx)
	}
	return b.left.EvalWithContext(ctx) || b.right.EvalWithContext(ctx)
}

func (b *binaryExpr) ToESQuery() map[string]any {
	if b.op == "&&" {
		return map[string]any{
			"bool": map[string]any{
				"must": []map[string]any{b.left.ToESQuery(), b.right.ToESQuery()},
			},
		}
	}
	return map[string]any{
		"bool": map[string]any{
			"should":               []map[string]any{b.left.ToESQuery(), b.right.ToESQuery()},
			"minimum_should_match": 1,
		},
	}
}

func (p *predExpr) Eval(a *schema.AssetRecord) bool {
	if p.op != "" && p.op != "=" && p.op != "==" && p.op != "!=" {
		return evalExtendedOp(a, p)
	}
	matched := evalPositive(a, p.field, p.value, p.exact)
	if p.negate {
		return !matched
	}
	return matched
}

func (p *predExpr) EvalWithContext(ctx *EvalContext) bool {
	if p.op != "" && p.op != "=" && p.op != "==" && p.op != "!=" {
		return evalExtendedOp(ctx.Asset, p)
	}
	matched := evalPositiveCached(ctx, p.field, p.value, p.lowerVal, p.exact)
	if p.negate {
		return !matched
	}
	return matched
}

func evalPositiveCached(ctx *EvalContext, field, val, lv string, exact bool) bool {
	a := ctx.Asset
	switch field {
	case "banner":
		if exact {
			return strings.TrimSpace(ctx.banner()) == lv
		}
		return strings.Contains(ctx.banner(), lv)
	case "body":
		if a.HTTP == nil {
			return false
		}
		if exact {
			return strings.TrimSpace(ctx.body()) == lv
		}
		return strings.Contains(ctx.body(), lv)
	case "title":
		if a.HTTP == nil {
			return false
		}
		if exact {
			return strings.TrimSpace(ctx.title()) == lv
		}
		return strings.Contains(ctx.title(), lv)
	case "server":
		if a.HTTP == nil {
			return false
		}
		if exact {
			return strings.TrimSpace(ctx.server()) == lv
		}
		return strings.Contains(ctx.server(), lv)
	case "header":
		if a.HTTP == nil {
			return false
		}
		if exact {
			for k, v := range a.HTTP.Headers {
				if strings.TrimSpace(strings.ToLower(k+": "+v)) == lv {
					return true
				}
			}
			return false
		}
		return strings.Contains(ctx.headers(), lv)
	case "protocol", "proto":
		return ctx.proto() == lv
	case "port":
		return ctx.port() == val
	case "cert":
		if a.TLS == nil {
			return false
		}
		subj, iss := ctx.cert()
		if exact {
			return subj == lv || iss == lv
		}
		if strings.Contains(subj, lv) || strings.Contains(iss, lv) {
			return true
		}
		for _, san := range a.TLS.SANs {
			if strings.Contains(strings.ToLower(san), lv) {
				return true
			}
		}
		return false
	default:
		return evalPositive(a, field, val, exact)
	}
}

func (p *predExpr) ToESQuery() map[string]any {
	if p.op == ">" || p.op == ">=" || p.op == "<" || p.op == "<=" {
		return rangeToESQuery(p.field, p.op, p.value)
	}
	if p.op == "*=" {
		return wildcardToESQuery(p.field, p.value)
	}
	if p.op == "~=" {
		return regexToESQuery(p.field, p.value)
	}
	pos := predToESPositive(p.field, p.value, p.exact)
	if p.negate {
		return map[string]any{
			"bool": map[string]any{
				"must_not": []map[string]any{pos},
			},
		}
	}
	return pos
}

func esFieldForOp(field string) string {
	switch field {
	case "port":
		return "port"
	case "status", "status_code":
		return "http.status_code"
	case "risk_score":
		return "risk.score"
	case "cvss":
		return "vulns.cvss"
	case "cert_expiring_days":
		return "tls.expiring_days"
	case "title":
		return "http.title.keyword"
	case "server":
		return "http.server.keyword"
	case "banner", "header":
		return "banner.keyword"
	case "body":
		return "http.body_preview"
	case "product", "app":
		return "fingerprints.product.keyword"
	case "sni":
		return "sni"
	case "icp":
		return "http.icp"
	case "dom_simhash":
		return "http.dom_simhash"
	case "icon_phash":
		return "http.favicon_phash"
	case "hassh":
		return "ssh.hassh"
	case "smb_domain":
		return "smb.dns_domain"
	case "smb_os":
		return "smb.os_version"
	case "ics_vendor":
		return "ics.vendor"
	case "ics_model":
		return "ics.model"
	case "ja4ts":
		return "tcp.ja4ts"
	case "tcp_os", "os":
		return "tcp.os_guess"
	case "ttl":
		return "tcp.ttl"
	case "ssh_host_key":
		return "ssh.host_key_sha256"
	case "vantage", "vantage_id":
		return "vantage_id"
	case "entity_id":
		return "entity_id"
	default:
		return field
	}
}

func rangeToESQuery(field, op, val string) map[string]any {
	esOp := "gt"
	switch op {
	case ">=":
		esOp = "gte"
	case "<":
		esOp = "lt"
	case "<=":
		esOp = "lte"
	}
	esField := esFieldForOp(field)
	if n, err := strconv.ParseFloat(val, 64); err == nil {
		return map[string]any{"range": map[string]any{esField: map[string]any{esOp: n}}}
	}
	return map[string]any{"range": map[string]any{esField: map[string]any{esOp: val}}}
}

func wildcardToESQuery(field, val string) map[string]any {
	return map[string]any{"wildcard": map[string]any{esFieldForOp(field): map[string]any{"value": val, "case_insensitive": true}}}
}

func regexToESQuery(field, val string) map[string]any {
	// Translate RE2 syntax to Lucene regexp (implicitly full-term anchored, no \d/\w/\s shortcuts).
	p := val
	anchoredStart := strings.HasPrefix(p, "^")
	if anchoredStart {
		p = p[1:]
	}
	anchoredEnd := strings.HasSuffix(p, "$")
	if anchoredEnd {
		p = p[:len(p)-1]
	}
	p = strings.ReplaceAll(p, `\d`, `[0-9]`)
	p = strings.ReplaceAll(p, `\w`, `[A-Za-z0-9_]`)
	p = strings.ReplaceAll(p, `\s`, `[ \t\r\n]`)
	if !anchoredStart {
		p = ".*" + p
	}
	if !anchoredEnd {
		p = p + ".*"
	}
	return map[string]any{
		"regexp": map[string]any{
			esFieldForOp(field): map[string]any{
				"value":                   p,
				"case_insensitive":        true,
				"max_determinized_states": 10000,
			},
		},
	}
}

func predToESPositive(field, val string, exact bool) map[string]any {
	textOrExact := func(esField string) map[string]any {
		if exact {
			return map[string]any{"term": map[string]any{esField + ".keyword": val}}
		}
		return map[string]any{"match_phrase": map[string]any{esField: val}}
	}
	switch field {
	case "ip", "cidr":
		return map[string]any{"term": map[string]any{"ip": val}}
	case "port":
		if n, err := strconv.Atoi(val); err == nil {
			return map[string]any{"term": map[string]any{"port": n}}
		}
		return map[string]any{"term": map[string]any{"port": val}}
	case "transport":
		return map[string]any{"term": map[string]any{"transport": strings.ToLower(val)}}
	case "protocol", "proto":
		return map[string]any{"term": map[string]any{"protocol": strings.ToLower(val)}}
	case "tag":
		return map[string]any{"term": map[string]any{"tags": strings.ToLower(val)}}
	case "icon_hash":
		return map[string]any{"term": map[string]any{"http.favicon_hash": val}}
	case "icon_phash":
		return map[string]any{"term": map[string]any{"http.favicon_phash": strings.ToLower(val)}}
	case "dom_hash":
		return map[string]any{"term": map[string]any{"http.dom_hash": val}}
	case "dom_simhash":
		return map[string]any{"term": map[string]any{"http.dom_simhash": strings.ToLower(val)}}
	case "similar_dom":
		if bands := lsh.Bands64(val); len(bands) > 0 {
			return map[string]any{"terms": map[string]any{"http.dom_simhash_bands": bands}}
		}
		return map[string]any{"term": map[string]any{"http.dom_simhash": strings.ToLower(val)}}
	case "similar_icon":
		if bands := lsh.Bands64(val); len(bands) > 0 {
			return map[string]any{"terms": map[string]any{"http.favicon_phash_bands": bands}}
		}
		return map[string]any{"term": map[string]any{"http.favicon_phash": strings.ToLower(val)}}
	case "ja4ts":
		return map[string]any{"term": map[string]any{"tcp.ja4ts": val}}
	case "tcp_os", "os":
		return map[string]any{"match_phrase": map[string]any{"tcp.os_guess": val}}
	case "ttl":
		if n, err := strconv.Atoi(val); err == nil {
			return map[string]any{"term": map[string]any{"tcp.ttl": n}}
		}
		return map[string]any{"term": map[string]any{"tcp.ttl": val}}
	case "is_tarpit":
		return map[string]any{"term": map[string]any{"tcp.is_tarpit": strings.EqualFold(val, "true")}}
	case "ssh_host_key":
		return map[string]any{"term": map[string]any{"ssh.host_key_sha256": val}}
	case "vantage", "vantage_id":
		return map[string]any{"term": map[string]any{"vantage_id": val}}
	case "entity_id":
		return map[string]any{"term": map[string]any{"entity_id": val}}
	case "icp":
		return map[string]any{"term": map[string]any{"http.icp": val}}
	case "status", "status_code":
		if n, err := strconv.Atoi(val); err == nil {
			return map[string]any{"term": map[string]any{"http.status_code": n}}
		}
		return map[string]any{"term": map[string]any{"http.status_code": val}}
	case "risk_score":
		if n, err := strconv.Atoi(val); err == nil {
			return map[string]any{"term": map[string]any{"risk.score": n}}
		}
		return map[string]any{"term": map[string]any{"risk.score": val}}
	case "hassh":
		return map[string]any{"term": map[string]any{"ssh.hassh": strings.ToLower(val)}}
	case "smb_domain":
		return map[string]any{
			"bool": map[string]any{
				"should": []map[string]any{
					{"term": map[string]any{"smb.dns_domain": val}},
					{"term": map[string]any{"smb.netbios_domain": val}},
				},
				"minimum_should_match": 1,
			},
		}
	case "smb_os":
		return map[string]any{"term": map[string]any{"smb.os_version": val}}
	case "ics_vendor":
		return map[string]any{"match_phrase": map[string]any{"ics.vendor": val}}
	case "ics_model":
		return map[string]any{"match_phrase": map[string]any{"ics.model": val}}
	case "ja4s":
		return map[string]any{"term": map[string]any{"tls.ja4s": val}}
	case "jarm":
		return map[string]any{"term": map[string]any{"tls.jarm": val}}
	case "cert":
		return map[string]any{
			"bool": map[string]any{
				"should": []map[string]any{
					{"match_phrase": map[string]any{"tls.subject": val}},
					{"match_phrase": map[string]any{"tls.issuer": val}},
					{"term": map[string]any{"tls.sans": val}},
				},
				"minimum_should_match": 1,
			},
		}
	case "risk":
		return map[string]any{"term": map[string]any{"risk.level": strings.ToLower(val)}}
	case "cloud":
		return map[string]any{"match_phrase": map[string]any{"geo.cloud_provider": val}}
	case "country":
		return map[string]any{"term": map[string]any{"geo.country": strings.ToUpper(val)}}
	case "asn":
		return map[string]any{"term": map[string]any{"geo.asn": strings.ToUpper(val)}}
	case "private":
		return map[string]any{"term": map[string]any{"geo.is_private": strings.EqualFold(val, "true")}}
	case "is_ipv6":
		// In Lucene InetAddressPoint, "::/0" matches BOTH IPv4 and IPv6; negate 0.0.0.0/0 for true IPv6-only match.
		if strings.EqualFold(val, "true") {
			return map[string]any{"bool": map[string]any{"must_not": []map[string]any{{"term": map[string]any{"ip": "0.0.0.0/0"}}}}}
		}
		return map[string]any{"term": map[string]any{"ip": "0.0.0.0/0"}}
	case "is_domain":
		if strings.EqualFold(val, "true") {
			return map[string]any{"exists": map[string]any{"field": "sni"}}
		}
		return map[string]any{"bool": map[string]any{"must_not": []map[string]any{{"exists": map[string]any{"field": "sni"}}}}}
	case "waf":
		return map[string]any{"match_phrase": map[string]any{"http.waf": val}}
	case "cdn":
		return map[string]any{"match_phrase": map[string]any{"http.cdn": val}}
	case "cve":
		return map[string]any{"term": map[string]any{"vulns.cve": strings.ToUpper(val)}}
	case "kev":
		if strings.EqualFold(val, "true") {
			return map[string]any{"term": map[string]any{"vulns.kev": true}}
		}
		return map[string]any{"bool": map[string]any{"must_not": []map[string]any{{"term": map[string]any{"vulns.kev": true}}}}}
	case "cpe":
		return map[string]any{"match_phrase": map[string]any{"cpes": val}}
	case "body_hash":
		return map[string]any{"term": map[string]any{"http.body_mmh3": val}}
	case "header_hash":
		return map[string]any{"term": map[string]any{"http.header_hash": val}}
	case "cert_sha256":
		return map[string]any{"term": map[string]any{"tls.cert_sha256": strings.ToLower(val)}}
	case "serial":
		return map[string]any{"term": map[string]any{"tls.serial_number": strings.ToLower(val)}}
	case "host":
		return map[string]any{
			"bool": map[string]any{
				"should": []map[string]any{
					{"term": map[string]any{"ip": val}},
					{"term": map[string]any{"sni": val}},
				},
				"minimum_should_match": 1,
			},
		}
	case "after":
		if t, ok := parseQueryTime(val); ok {
			val = t.Format(time.RFC3339)
		}
		return map[string]any{"range": map[string]any{"probed_at": map[string]any{"gte": val}}}
	case "before":
		if t, ok := parseQueryTime(val); ok {
			val = t.Format(time.RFC3339)
		}
		return map[string]any{"range": map[string]any{"probed_at": map[string]any{"lte": val}}}
	case "is_honeypot":
		return map[string]any{"term": map[string]any{"is_honeypot": strings.EqualFold(val, "true")}}
	case "is_junk":
		return map[string]any{"term": map[string]any{"is_junk_page": strings.EqualFold(val, "true")}}
	case "trusted_ca":
		return map[string]any{"term": map[string]any{"tls.trusted_ca": strings.EqualFold(val, "true")}}
	case "city":
		return map[string]any{"match_phrase": map[string]any{"geo.city": val}}
	case "region":
		return map[string]any{"match_phrase": map[string]any{"geo.region": val}}
	case "org":
		return map[string]any{"match_phrase": map[string]any{"geo.org": val}}
	case "fid":
		return map[string]any{
			"bool": map[string]any{
				"should": []map[string]any{
					{"term": map[string]any{"state_hash": val}},
					{"term": map[string]any{"http.dom_hash": val}},
				},
				"minimum_should_match": 1,
			},
		}
	case "sni":
		return map[string]any{"term": map[string]any{"sni": val}}
	case "banner", "header":
		return textOrExact("banner")
	case "title":
		return textOrExact("http.title")
	case "server":
		return textOrExact("http.server")
	case "body":
		return textOrExact("http.body_preview")
	case "product", "app":
		return textOrExact("fingerprints.product")
	case "version":
		return map[string]any{"term": map[string]any{"fingerprints.version": val}}
	case "cert_lint":
		return map[string]any{
			"bool": map[string]any{
				"should": []map[string]any{
					{"term": map[string]any{"tls.lint_warnings": val}},
					{"term": map[string]any{"tls.lint_errors": val}},
				},
				"minimum_should_match": 1,
			},
		}
	default:
		return map[string]any{
			"simple_query_string": map[string]any{
				"query":  val,
				"fields": []string{"protocol", "banner", "http.title", "http.server", "fingerprints.product"},
			},
		}
	}
}

func evalPositive(a *schema.AssetRecord, field, val string, exact bool) bool {
	lv := strings.ToLower(val)
	matchText := func(s string) bool {
		if exact {
			return strings.TrimSpace(strings.ToLower(s)) == lv
		}
		return strings.Contains(strings.ToLower(s), lv)
	}
	switch field {
	case "ip":
		if strings.Contains(val, "/") {
			if p, err := netip.ParsePrefix(val); err == nil {
				if addr, aerr := netip.ParseAddr(a.IP); aerr == nil {
					return p.Contains(addr)
				}
			}
			return false
		}
		return a.IP == val
	case "host":
		return strings.Contains(strings.ToLower(a.IP), lv) || strings.Contains(strings.ToLower(a.SNI), lv)
	case "cve":
		for _, v := range a.Vulns {
			if strings.EqualFold(v.CVE, val) {
				return true
			}
		}
		return false
	case "cpe":
		for _, c := range a.CPEs {
			if strings.Contains(strings.ToLower(c), lv) {
				return true
			}
		}
		return false
	case "body_hash":
		return a.HTTP != nil && a.HTTP.BodyMMH3 == val
	case "header_hash":
		return a.HTTP != nil && a.HTTP.HeaderHash == val
	case "cert_sha256":
		return a.TLS != nil && strings.EqualFold(a.TLS.CertSHA256, val)
	case "serial":
		return a.TLS != nil && strings.EqualFold(a.TLS.SerialNumber, val)
	case "cidr":
		if p, err := netip.ParsePrefix(val); err == nil {
			if addr, aerr := netip.ParseAddr(a.IP); aerr == nil {
				return p.Contains(addr)
			}
		}
		return false
	case "port":
		return fmt.Sprintf("%d", a.Port) == val
	case "transport":
		return strings.ToLower(a.Transport) == lv
	case "protocol", "proto":
		return strings.ToLower(a.Protocol) == lv
	case "sni":
		return strings.EqualFold(a.SNI, val)
	case "banner":
		return matchText(a.Banner)
	case "title":
		return a.HTTP != nil && matchText(a.HTTP.Title)
	case "server":
		return a.HTTP != nil && matchText(a.HTTP.Server)
	case "header":
		if a.HTTP == nil {
			return false
		}
		for k, v := range a.HTTP.Headers {
			if matchText(k + ": " + v) {
				return true
			}
		}
		return false
	case "body":
		return a.HTTP != nil && matchText(a.HTTP.BodyPreview)
	case "icon_hash":
		return a.HTTP != nil && a.HTTP.FaviconHash == val
	case "icon_phash":
		return a.HTTP != nil && strings.EqualFold(a.HTTP.FaviconPHash, val)
	case "dom_hash":
		return a.HTTP != nil && a.HTTP.DOMHash == val
	case "dom_simhash":
		return a.HTTP != nil && strings.EqualFold(a.HTTP.DOMSimHash, val)
	case "similar_dom":
		if a.HTTP == nil || a.HTTP.DOMSimHash == "" {
			return false
		}
		d := lsh.HammingDistanceHex(a.HTTP.DOMSimHash, val)
		return d >= 0 && d <= 6
	case "similar_icon":
		if a.HTTP == nil || a.HTTP.FaviconPHash == "" {
			return false
		}
		d := lsh.HammingDistanceHex(a.HTTP.FaviconPHash, val)
		return d >= 0 && d <= 6
	case "ja4ts":
		return a.TCP != nil && strings.EqualFold(a.TCP.JA4TS, val)
	case "tcp_os", "os":
		return a.TCP != nil && matchText(a.TCP.OSGuess)
	case "ttl":
		return a.TCP != nil && strconv.Itoa(int(a.TCP.TTL)) == val
	case "is_tarpit":
		tp := a.TCP != nil && a.TCP.IsTarpit
		return (lv == "true" && tp) || (lv == "false" && !tp)
	case "ssh_host_key":
		return a.SSH != nil && (strings.EqualFold(a.SSH.HostKeySHA256, val) || strings.Contains(strings.ToLower(a.SSH.HostKeySHA256), lv))
	case "vantage", "vantage_id":
		return strings.EqualFold(a.VantageID, val)
	case "entity_id":
		return strings.EqualFold(a.EntityID, val)
	case "icp":
		return a.HTTP != nil && matchText(a.HTTP.ICP)
	case "status", "status_code":
		return a.HTTP != nil && strconv.Itoa(a.HTTP.StatusCode) == val
	case "risk_score":
		return a.Risk != nil && strconv.Itoa(a.Risk.Score) == val
	case "cvss":
		if target, err := strconv.ParseFloat(val, 64); err == nil {
			for _, v := range a.Vulns {
				if v.CVSS == target {
					return true
				}
			}
		}
		return false
	case "cert_expiring_days":
		return a.TLS != nil && strconv.Itoa(a.TLS.ExpiringDays) == val
	case "hassh":
		return a.SSH != nil && strings.EqualFold(a.SSH.HASSH, val)
	case "smb_domain":
		return a.SMB != nil && (matchText(a.SMB.DNSDomain) || matchText(a.SMB.NetBIOSDomain))
	case "smb_os":
		return a.SMB != nil && matchText(a.SMB.OSVersion)
	case "ics_vendor":
		return a.ICS != nil && matchText(a.ICS.Vendor)
	case "ics_model":
		return a.ICS != nil && (matchText(a.ICS.Model) || matchText(a.ICS.ProductName) || matchText(a.ICS.Module))
	case "waf":
		return a.HTTP != nil && strings.Contains(strings.ToLower(a.HTTP.WAF), lv)
	case "cdn":
		return (a.HTTP != nil && strings.Contains(strings.ToLower(a.HTTP.CDN), lv)) || (a.Geo != nil && a.Geo.IsCDN && strings.Contains(strings.ToLower(a.Geo.CloudProvider), lv))
	case "ja4s":
		return a.TLS != nil && a.TLS.JA4S == val
	case "jarm":
		return a.TLS != nil && strings.EqualFold(a.TLS.JARM, val)
	case "cert":
		if a.TLS == nil {
			return false
		}
		if strings.Contains(strings.ToLower(a.TLS.Subject), lv) || strings.Contains(strings.ToLower(a.TLS.Issuer), lv) {
			return true
		}
		for _, san := range a.TLS.SANs {
			if strings.Contains(strings.ToLower(san), lv) {
				return true
			}
		}
		return false
	case "risk":
		return a.Risk != nil && strings.ToLower(a.Risk.Level) == lv
	case "cloud":
		return a.Geo != nil && strings.Contains(strings.ToLower(a.Geo.CloudProvider), lv)
	case "country":
		return a.Geo != nil && strings.EqualFold(a.Geo.Country, val)
	case "asn":
		return a.Geo != nil && strings.EqualFold(a.Geo.ASN, val)
	case "private":
		return a.Geo != nil && ((lv == "true" && a.Geo.IsPrivate) || (lv == "false" && !a.Geo.IsPrivate))
	case "city":
		return a.Geo != nil && strings.Contains(strings.ToLower(a.Geo.City), lv)
	case "region":
		return a.Geo != nil && strings.Contains(strings.ToLower(a.Geo.Region), lv)
	case "org":
		return a.Geo != nil && strings.Contains(strings.ToLower(a.Geo.Org), lv)
	case "is_ipv6":
		is6 := strings.Contains(a.IP, ":")
		return (lv == "true" && is6) || (lv == "false" && !is6)
	case "is_domain":
		hasDom := a.SNI != ""
		return (lv == "true" && hasDom) || (lv == "false" && !hasDom)
	case "is_honeypot":
		return (lv == "true" && a.IsHoneypot) || (lv == "false" && !a.IsHoneypot)
	case "is_junk":
		return (lv == "true" && a.IsJunkPage) || (lv == "false" && !a.IsJunkPage)
	case "trusted_ca":
		trusted := a.TLS != nil && a.TLS.TrustedCA
		return (lv == "true" && trusted) || (lv == "false" && !trusted)
	case "fid":
		return a.StateHash == val || (a.HTTP != nil && a.HTTP.DOMHash == val)
	case "after":
		if t, ok := parseQueryTime(val); ok {
			return !a.ProbedAt.Before(t)
		}
		return false
	case "before":
		if t, ok := parseQueryTime(val); ok {
			return !a.ProbedAt.After(t)
		}
		return false
	case "product", "app":
		for _, fp := range a.Fingerprints {
			if strings.Contains(strings.ToLower(fp.Product), lv) {
				return true
			}
		}
		return false
	case "version":
		for _, fp := range a.Fingerprints {
			if strings.Contains(strings.ToLower(fp.Version), lv) {
				return true
			}
		}
		return false
	case "tag":
		for _, t := range a.Tags {
			if strings.ToLower(t) == lv {
				return true
			}
		}
		return false
	case "kev":
		hasKEV := false
		for _, v := range a.Vulns {
			if v.KEV {
				hasKEV = true
				break
			}
		}
		return (lv == "true" && hasKEV) || (lv == "false" && !hasKEV)
	case "cert_lint":
		if a.TLS == nil {
			return false
		}
		for _, w := range a.TLS.LintWarnings {
			if strings.Contains(strings.ToLower(w), lv) {
				return true
			}
		}
		for _, e := range a.TLS.LintErrors {
			if strings.Contains(strings.ToLower(e), lv) {
				return true
			}
		}
		return false
	default:
		// Free-text search
		if strings.Contains(strings.ToLower(a.IP), lv) ||
			strings.Contains(strings.ToLower(a.Protocol), lv) ||
			strings.Contains(strings.ToLower(a.Banner), lv) {
			return true
		}
		if a.HTTP != nil && (strings.Contains(strings.ToLower(a.HTTP.Title), lv) || strings.Contains(strings.ToLower(a.HTTP.Server), lv)) {
			return true
		}
		for _, fp := range a.Fingerprints {
			if strings.Contains(strings.ToLower(fp.Product), lv) || strings.Contains(strings.ToLower(fp.Version), lv) {
				return true
			}
		}
		return false
	}
}

// evalExtendedOp evaluates *= (wildcard), ~= (regex), and >, >=, <, <= (numeric range) operators.
func evalExtendedOp(a *schema.AssetRecord, p *predExpr) bool {
	switch p.op {
	case ">", ">=", "<", "<=":
		target, err := strconv.ParseFloat(p.value, 64)
		if err != nil {
			return false
		}
		actual, ok := extractNumericField(a, p.field)
		if !ok {
			return false
		}
		switch p.op {
		case ">":
			return actual > target
		case ">=":
			return actual >= target
		case "<":
			return actual < target
		case "<=":
			return actual <= target
		}
		return false
	case "*=":
		for _, cand := range extractStringFieldValues(a, p.field) {
			if matchGlobFold(p.lowerVal, strings.ToLower(cand)) {
				return true
			}
		}
		return false
	case "~=":
		if p.re == nil {
			return false
		}
		for _, cand := range extractStringFieldValues(a, p.field) {
			if p.re.MatchString(cand) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func extractNumericField(a *schema.AssetRecord, field string) (float64, bool) {
	switch field {
	case "port":
		return float64(a.Port), true
	case "status", "status_code":
		if a.HTTP == nil {
			return 0, false
		}
		return float64(a.HTTP.StatusCode), true
	case "risk_score":
		if a.Risk == nil {
			return 0, false
		}
		return float64(a.Risk.Score), true
	case "cvss":
		if len(a.Vulns) == 0 {
			return 0, false
		}
		maxCVSS := 0.0
		for _, v := range a.Vulns {
			if v.CVSS > maxCVSS {
				maxCVSS = v.CVSS
			}
		}
		return maxCVSS, true
	case "cert_expiring_days":
		if a.TLS == nil || a.TLS.NotAfter.IsZero() {
			return 0, false
		}
		return float64(a.TLS.ExpiringDays), true
	case "ttl":
		if a.TCP == nil {
			return 0, false
		}
		return float64(a.TCP.TTL), true
	default:
		return 0, false
	}
}

func extractStringFieldValues(a *schema.AssetRecord, field string) []string {
	switch field {
	case "ip":
		return []string{a.IP}
	case "sni":
		return []string{a.SNI}
	case "protocol", "proto":
		return []string{a.Protocol}
	case "banner":
		return []string{a.Banner}
	case "title":
		if a.HTTP != nil {
			return []string{a.HTTP.Title}
		}
	case "server":
		if a.HTTP != nil {
			return []string{a.HTTP.Server}
		}
	case "body":
		if a.HTTP != nil {
			return []string{a.HTTP.BodyPreview}
		}
	case "header":
		if a.HTTP != nil {
			out := make([]string, 0, len(a.HTTP.Headers))
			for k, v := range a.HTTP.Headers {
				out = append(out, k+": "+v)
			}
			return out
		}
	case "icp":
		if a.HTTP != nil {
			return []string{a.HTTP.ICP}
		}
	case "product", "app":
		out := make([]string, 0, len(a.Fingerprints))
		for _, f := range a.Fingerprints {
			out = append(out, f.Product)
		}
		return out
	case "cert":
		if a.TLS != nil {
			out := []string{a.TLS.Subject, a.TLS.Issuer}
			return append(out, a.TLS.SANs...)
		}
	case "hassh":
		if a.SSH != nil {
			return []string{a.SSH.HASSH}
		}
	case "smb_domain":
		if a.SMB != nil {
			return []string{a.SMB.DNSDomain, a.SMB.NetBIOSDomain}
		}
	case "smb_os":
		if a.SMB != nil {
			return []string{a.SMB.OSVersion}
		}
	case "ics_vendor":
		if a.ICS != nil {
			return []string{a.ICS.Vendor}
		}
	case "ics_model":
		if a.ICS != nil {
			return []string{a.ICS.Model, a.ICS.ProductName, a.ICS.Module}
		}
	}
	return nil
}

// matchGlobFold matches '*' (any 0+ runes) and '?' (single UTF-8 rune) in O(N*M) linear backtracking.
func matchGlobFold(pattern, s string) bool {
	pr := []rune(pattern)
	sr := []rune(s)
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(sr) {
		if pi < len(pr) && (pr[pi] == '?' || pr[pi] == sr[si]) {
			pi++
			si++
		} else if pi < len(pr) && pr[pi] == '*' {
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
	for pi < len(pr) && pr[pi] == '*' {
		pi++
	}
	return pi == len(pr)
}

// --- Lexer & Recursive Descent Parser ---

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokLParen
	tokRParen
	tokAnd
	tokOr
	tokNot
	tokEq
	tokExactEq
	tokNeq
	tokWildEq
	tokRegexEq
	tokGT
	tokGTE
	tokLT
	tokLTE
	tokIdent
	tokString
)

type token struct {
	kind tokenKind
	val  string
}

func tokenize(input string) ([]token, error) {
	var toks []token
	i := 0
	n := len(input)
	for i < n {
		r, sz := utf8.DecodeRuneInString(input[i:])
		if unicode.IsSpace(r) {
			i += sz
			continue
		}
		ch := input[i]
		switch ch {
		case '(':
			toks = append(toks, token{kind: tokLParen, val: "("})
			i++
		case ')':
			toks = append(toks, token{kind: tokRParen, val: ")"})
			i++
		case '&':
			if i+1 < n && input[i+1] == '&' {
				toks = append(toks, token{kind: tokAnd, val: "&&"})
				i += 2
			} else {
				return nil, fmt.Errorf("unexpected '&' at pos %d", i)
			}
		case '|':
			if i+1 < n && input[i+1] == '|' {
				toks = append(toks, token{kind: tokOr, val: "||"})
				i += 2
			} else {
				return nil, fmt.Errorf("unexpected '|' at pos %d", i)
			}
		case '!':
			if i+1 < n && input[i+1] == '=' {
				toks = append(toks, token{kind: tokNeq, val: "!="})
				i += 2
			} else {
				toks = append(toks, token{kind: tokNot, val: "!"})
				i++
			}
		case '*':
			if i+1 < n && input[i+1] == '=' {
				toks = append(toks, token{kind: tokWildEq, val: "*="})
				i += 2
			} else {
				return nil, fmt.Errorf("unexpected '*' at pos %d", i)
			}
		case '~':
			if i+1 < n && input[i+1] == '=' {
				toks = append(toks, token{kind: tokRegexEq, val: "~="})
				i += 2
			} else {
				return nil, fmt.Errorf("unexpected '~' at pos %d", i)
			}
		case '>':
			if i+1 < n && input[i+1] == '=' {
				toks = append(toks, token{kind: tokGTE, val: ">="})
				i += 2
			} else {
				toks = append(toks, token{kind: tokGT, val: ">"})
				i++
			}
		case '<':
			if i+1 < n && input[i+1] == '=' {
				toks = append(toks, token{kind: tokLTE, val: "<="})
				i += 2
			} else {
				toks = append(toks, token{kind: tokLT, val: "<"})
				i++
			}
		case '=':
			if i+1 < n && input[i+1] == '=' {
				toks = append(toks, token{kind: tokExactEq, val: "=="})
				i += 2
			} else {
				toks = append(toks, token{kind: tokEq, val: "="})
				i++
			}
		case '"', '\'':
			quote := ch
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				if input[i] == quote {
					closed = true
					i++
					break
				}
				if input[i] == '\\' && i+1 < n {
					nxt := input[i+1]
					switch nxt {
					case '"', '\'', '\\':
						sb.WriteByte(nxt)
						i += 2
						continue
					case 'r':
						sb.WriteByte('\r')
						i += 2
						continue
					case 'n':
						sb.WriteByte('\n')
						i += 2
						continue
					case 't':
						sb.WriteByte('\t')
						i += 2
						continue
					case 'x', 'X':
						if i+3 < n {
							if v, err := strconv.ParseUint(input[i+2:i+4], 16, 8); err == nil {
								sb.WriteByte(byte(v))
								i += 4
								continue
							}
						}
					}
				}
				sb.WriteByte(input[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated string literal")
			}
			toks = append(toks, token{kind: tokString, val: sb.String()})
		default:
			start := i
			for i < n {
				rn, rsz := utf8.DecodeRuneInString(input[i:])
				if unicode.IsSpace(rn) {
					break
				}
				b := input[i]
				if b == '(' || b == ')' || b == '=' || b == '!' || b == '&' || b == '|' || b == '>' || b == '<' || b == '~' || (b == '*' && i+1 < n && input[i+1] == '=') {
					break
				}
				i += rsz
			}
			word := input[start:i]
			if strings.EqualFold(word, "NOT") {
				toks = append(toks, token{kind: tokNot, val: "NOT"})
			} else {
				toks = append(toks, token{kind: tokIdent, val: word})
			}
		}
	}
	toks = append(toks, token{kind: tokEOF})
	return toks, nil
}

const maxParseDepth = 64

type parser struct {
	toks  []token
	pos   int
	depth int
}

func (p *parser) peek() token { return p.toks[p.pos] }
func (p *parser) next() token {
	t := p.toks[p.pos]
	if p.pos < len(p.toks)-1 {
		p.pos++
	}
	return t
}

// Parse compiles a CFS boolean query string into an executable Expr AST.
func Parse(input string) (Expr, error) {
	if strings.TrimSpace(input) == "" {
		return matchAllExpr{}, nil
	}
	toks, err := tokenize(input)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	expr, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tokEOF {
		return nil, fmt.Errorf("unexpected token %q", p.peek().val)
	}
	return expr, nil
}

func (p *parser) parseOr() (Expr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokOr {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &binaryExpr{op: "||", left: left, right: right}
	}
	return left, nil
}

func (p *parser) parseAnd() (Expr, error) {
	left, err := p.parsePrimary()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokAnd {
		p.next()
		right, err := p.parsePrimary()
		if err != nil {
			return nil, err
		}
		left = &binaryExpr{op: "&&", left: left, right: right}
	}
	return left, nil
}

func isComparisonOp(k tokenKind) bool {
	switch k {
	case tokEq, tokExactEq, tokNeq, tokWildEq, tokRegexEq, tokGT, tokGTE, tokLT, tokLTE:
		return true
	}
	return false
}

func (p *parser) parsePrimary() (Expr, error) {
	t := p.peek()
	if t.kind == tokNot {
		p.depth++
		if p.depth > maxParseDepth {
			return nil, fmt.Errorf("query nesting depth exceeds limit (%d)", maxParseDepth)
		}
		p.next()
		inner, err := p.parsePrimary()
		p.depth--
		if err != nil {
			return nil, err
		}
		return &notExpr{inner: inner}, nil
	}
	if t.kind == tokLParen {
		p.depth++
		if p.depth > maxParseDepth {
			return nil, fmt.Errorf("query nesting depth exceeds limit (%d)", maxParseDepth)
		}
		p.next()
		expr, err := p.parseOr()
		p.depth--
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tokRParen {
			return nil, fmt.Errorf("expected ')'")
		}
		p.next()
		return expr, nil
	}
	if t.kind == tokIdent || t.kind == tokString {
		first := p.next()
		if isComparisonOp(p.peek().kind) {
			op := p.next()
			valTok := p.next()
			if valTok.kind != tokString && valTok.kind != tokIdent && valTok.kind != tokNot {
				return nil, fmt.Errorf("expected value after %s", op.val)
			}
			pe := &predExpr{
				field:    strings.ToLower(first.val),
				op:       op.val,
				negate:   op.kind == tokNeq,
				exact:    op.kind == tokExactEq,
				value:    valTok.val,
				lowerVal: strings.ToLower(valTok.val),
			}
			if op.kind == tokRegexEq {
				if len(valTok.val) > 256 {
					return nil, fmt.Errorf("regex pattern exceeds 256-char safety limit")
				}
				re, err := regexp.Compile("(?i)" + valTok.val)
				if err != nil {
					return nil, fmt.Errorf("invalid regex %q: %w", valTok.val, err)
				}
				pe.re = re
			}
			return pe, nil
		}
		return &predExpr{field: "", op: "=", value: first.val, lowerVal: strings.ToLower(first.val)}, nil
	}
	return nil, fmt.Errorf("unexpected token %q", t.val)
}

func parseQueryTime(val string) (time.Time, bool) {
	layouts := []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02"}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, val); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}
