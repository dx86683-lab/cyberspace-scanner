package cpegen

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/cpe"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// GateVerdict reports the outcome of Stage 3 automated rule quality & false-positive verification.
type GateVerdict struct {
	Passed        bool     `json:"passed"`
	QualityScore  int      `json:"quality_score"`
	FPHits        int      `json:"fp_hits"`
	CheckedNeg    int      `json:"checked_neg"`
	FPRate        float64  `json:"fp_rate"`
	PositiveHit   bool     `json:"positive_hit,omitempty"`
	RejectionNote []string `json:"rejection_notes,omitempty"`
}

// NegativeCorpusGate enforces precision, anti-weak-token, and zero-false-positive guarantees
// before any auto-synthesized fingerprint rule is admitted into production fingerprint packs.
type NegativeCorpusGate struct {
	negatives []schema.AssetRecord
	maxFPRate float64
}

// NewNegativeCorpusGate builds a gate seeded with DefaultNegativeCorpus plus optional real
// scanned negative assets loaded from negCorpusJSONL.
func NewNegativeCorpusGate(negCorpusJSONL string, maxFPRate float64) (*NegativeCorpusGate, error) {
	if maxFPRate <= 0 {
		maxFPRate = 0.001 // 0.1% max FP rate on large external negative corpora
	}
	negs := DefaultNegativeCorpus()
	if strings.TrimSpace(negCorpusJSONL) != "" {
		extra, err := loadNegativeCorpusJSONL(negCorpusJSONL, 2000)
		if err != nil {
			return nil, err
		}
		negs = append(negs, extra...)
	}
	return &NegativeCorpusGate{
		negatives: negs,
		maxFPRate: maxFPRate,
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
	"server": true, "title": true, "headers": true, "body": true, "meta_generator": true,
	"icon_hash": true, "dom_hash": true, "body_hash": true, "header_hash": true,
	"banner": true, "cert": true, "jarm": true, "ja4s": true, "any": true,
}

// Evaluate validates a synthesized dsl.Rule against:
//  1. Structural hygiene (valid CPE 2.3, valid DSL fields, RE2 compilation, no weak/generic tokens),
//  2. Optional positive sample hit verification, and
//  3. Full evaluation against the heterogeneous negative corpus (0 hits on built-in generic pages,
//     <= maxFPRate on extended scanned corpus).
func (g *NegativeCorpusGate) Evaluate(rule dsl.Rule, targetCPE cpe.WFN, positiveSample *schema.AssetRecord) GateVerdict {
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
		for _, tok := range append(append(append([]string{}, m.Contains...), m.Equals...), m.Prefix...) {
			lt := strings.ToLower(strings.TrimSpace(tok))
			if len(lt) < 3 {
				v.Passed = false
				v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: token %q too short (<3 chars)", idx, tok))
				continue
			}
			// Allow generic server token ONLY if the target CPE itself IS that product (e.g. nginx/apache).
			if genericWeakTokens[lt] && lt != targetProdLower && lt != targetVendLower {
				v.Passed = false
				v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: generic low-entropy token %q", idx, tok))
				continue
			}
			if f == "body" && (!isAndLogic || len(rule.Matchers) < 2) {
				unstructured := !strings.ContainsAny(lt, "<>=/._-: ")
				if (len(lt) < 12 && unstructured) || (unstructured && lt == targetVendLower) {
					v.Passed = false
					v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: body token %q too short/unstructured for standalone OR match (use structured path/DOM marker or AND condition)", idx, tok))
					continue
				}
			}
			matcherHasValidToken = true
			if len(lt) >= 6 || f == "server" || f == "headers" || f == "meta_generator" || f == "banner" || f == "cert" {
				strongMatchers++
			}
		}

		if strings.TrimSpace(m.Regex) != "" {
			if _, err := regexp.Compile(m.Regex); err != nil {
				v.Passed = false
				v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: invalid RE2 regex: %v", idx, err))
			} else if isOverbroadRegex(m.Regex) {
				v.Passed = false
				v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: overbroad regex %q", idx, m.Regex))
			} else {
				matcherHasValidToken = true
				strongMatchers++
			}
		}

		if !matcherHasValidToken {
			v.Passed = false
			v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("matcher[%d]: no usable pattern", idx))
		}
	}

	if rule.VersionRegex != "" {
		if _, err := regexp.Compile(rule.VersionRegex); err != nil {
			v.Passed = false
			v.RejectionNote = append(v.RejectionNote, "invalid version_regex: "+err.Error())
		}
	}

	if strongMatchers == 0 && !hasIconHash && !(isAndLogic && len(rule.Matchers) >= 2) {
		v.Passed = false
		v.RejectionNote = append(v.RejectionNote, "insufficient specificity: need >=1 high-entropy matcher or >=2 AND matchers")
	}

	// Compile with real pkg/dsl.Engine.
	eng, err := dsl.NewEngine([]dsl.Rule{rule})
	if err != nil {
		v.Passed = false
		v.RejectionNote = append(v.RejectionNote, "DSL compile error: "+err.Error())
		return v
	}

	// Verify positive sample if provided.
	if positiveSample != nil {
		hits := eng.Match(positiveSample)
		v.PositiveHit = len(hits) > 0
		if !v.PositiveHit {
			v.Passed = false
			v.RejectionNote = append(v.RejectionNote, "failed positive sample verification")
		} else {
			v.QualityScore += 10
		}
	}

	// Run negative corpus false-positive check.
	if g != nil && len(g.negatives) > 0 {
		builtinCount := len(DefaultNegativeCorpus())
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
			if v.FPRate > g.maxFPRate {
				v.Passed = false
				v.RejectionNote = append(v.RejectionNote, fmt.Sprintf("negative corpus FP rate %.4f (%d/%d) exceeds limit %.4f", v.FPRate, v.FPHits, v.CheckedNeg, g.maxFPRate))
			}
		}
	}

	if v.QualityScore > 98 {
		v.QualityScore = 98
	}
	return v
}

func isOverbroadRegex(re string) bool {
	s := strings.TrimSpace(re)
	switch s {
	case ".*", ".+", "^.*$", "^.+$", "^$", "[a-z]+", "\\w+", "\\d+":
		return true
	}
	return len(s) < 4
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
	}
}
