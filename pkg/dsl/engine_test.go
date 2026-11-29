package dsl

import (
	"fmt"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestLoadCoreTemplatesAndMatch(t *testing.T) {
	eng, err := LoadDir("../../templates/fingerprints")
	if err != nil {
		t.Fatalf("LoadDir failed: %v", err)
	}
	if eng.RuleCount() < 5 {
		t.Fatalf("expected >= 5 core rules, got %d", eng.RuleCount())
	}

	rec := &schema.AssetRecord{
		Protocol: "https",
		HTTP: &schema.HTTPInfo{
			Server: "nginx/1.26.2",
		},
	}
	matches := eng.Match(rec)
	if len(matches) != 1 || matches[0].Product != "Nginx" || matches[0].Version != "1.26.2" {
		t.Fatalf("unexpected nginx match: %+v", matches)
	}

	sshRec := &schema.AssetRecord{
		Protocol: "ssh",
		Banner:   "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
	}
	sshMatches := eng.Match(sshRec)
	if len(sshMatches) != 1 || sshMatches[0].Product != "OpenSSH" || sshMatches[0].Version != "9.6p1" {
		t.Fatalf("unexpected ssh match: %+v", sshMatches)
	}
}

func TestV2CrossFieldMatchersAndNotContains(t *testing.T) {
	rules := []Rule{
		{
			ID:        "v2-and-test",
			Product:   "Enterprise Portal",
			Protocol:  "http",
			Condition: "and",
			Matchers: []Matcher{
				{Field: "title", Contains: []string{"Admin Portal"}, NotContains: []string{"Error"}},
				{Field: "headers", Contains: []string{"x-portal-ver"}, StatusCode: 200},
			},
			VersionRegex: `x-portal-ver:\s*([0-9]+\.[0-9]+)`,
		},
		{
			ID:        "v2-or-test",
			Product:   "Fallback App",
			Protocol:  "http",
			Condition: "or",
			Matchers: []Matcher{
				{Field: "icon_hash", Contains: []string{"-123456"}},
				{Field: "body", Contains: []string{"unique_app_sig"}},
			},
		},
	}

	eng, err := NewEngine(rules)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	good := &schema.AssetRecord{
		Protocol: "http",
		HTTP: &schema.HTTPInfo{
			StatusCode: 200,
			Title:      "Admin Portal",
			Headers:    map[string]string{"x-portal-ver": "4.2"},
		},
	}
	m := eng.Match(good)
	if len(m) != 1 || m[0].Product != "Enterprise Portal" || m[0].Version != "4.2" {
		t.Fatalf("expected Enterprise Portal 4.2, got %+v", m)
	}

	// NotContains should block match
	bad := &schema.AssetRecord{
		Protocol: "http",
		HTTP: &schema.HTTPInfo{
			StatusCode: 200,
			Title:      "Admin Portal Error",
			Headers:    map[string]string{"x-portal-ver": "4.2"},
		},
	}
	if got := eng.Match(bad); len(got) != 0 {
		t.Fatalf("expected NotContains to reject match, got %+v", got)
	}

	// OR logic via icon_hash
	orRec := &schema.AssetRecord{
		Protocol: "http",
		HTTP:     &schema.HTTPInfo{FaviconHash: "-123456"},
	}
	if got := eng.Match(orRec); len(got) != 1 || got[0].Product != "Fallback App" {
		t.Fatalf("expected Fallback App via OR icon_hash, got %+v", got)
	}
}

func TestCFSv11OperatorsExcludesHexAndExactExpr(t *testing.T) {
	rules := []Rule{
		{
			ID:       "v11-nginx-generic",
			Product:  "Nginx",
			Protocol: "http",
			Matchers: []Matcher{{Field: "headers", Contains: []string{"x-proxy: nginx"}}},
		},
		{
			ID:       "v11-tengine-excludes-nginx",
			Product:  "Tengine",
			Protocol: "http",
			Excludes: []string{"Nginx"},
			Matchers: []Matcher{
				{Field: "server", Prefix: []string{"Tengine/"}, FastPattern: "tengine/"},
			},
			VersionRegex: `(?i)Tengine/([0-9]+\.[0-9]+\.[0-9]+)`,
		},
		{
			ID:       "v11-binary-hex",
			Product:  "MySQL-Binary",
			Protocol: "mysql",
			Matchers: []Matcher{
				{Field: "banner", Hex: []string{"00 00 00 0a 38 2e"}},
			},
		},
		{
			ID:       "v11-exact-expr",
			Product:  "ExactTitleApp",
			Protocol: "http",
			Expr:     `title=="RouterOS"`,
		},
		{
			ID:       "v11-case-sensitive-and-negate",
			Product:  "StrictCaseApp",
			Protocol: "http",
			Condition: "and",
			Matchers: []Matcher{
				{Field: "server", Contains: []string{"StrictSRV"}, CaseSensitive: true},
				{Field: "title", Suffix: []string{"Maintenance"}, Negate: true},
			},
		},
	}

	eng, err := NewEngine(rules)
	if err != nil {
		t.Fatalf("NewEngine v1.1: %v", err)
	}
	if len(eng.unanchored) != 0 {
		t.Fatalf("expected all v1.1 rules anchored in Flat-DFA, got %d unanchored", len(eng.unanchored))
	}

	// 1. Excludes: Tengine should suppress Nginx
	tengineRec := &schema.AssetRecord{
		Protocol: "http",
		HTTP: &schema.HTTPInfo{
			Server:  "Tengine/2.3.3",
			Headers: map[string]string{"X-Proxy": "nginx"},
		},
	}
	m := eng.Match(tengineRec)
	if len(m) != 1 || m[0].Product != "Tengine" || m[0].Version != "2.3.3" {
		t.Fatalf("expected only Tengine@2.3.3 (excluding Nginx), got %+v", m)
	}

	// 2. Binary Hex matching (YARA/Nuclei style)
	mysqlRec := &schema.AssetRecord{
		Protocol: "mysql",
		Banner:   "\x4a\x00\x00\x00\x0a8.0.36-0ubuntu0",
	}
	m = eng.Match(mysqlRec)
	if len(m) != 1 || m[0].Product != "MySQL-Binary" {
		t.Fatalf("expected MySQL-Binary via hex matcher, got %+v", m)
	}

	// 3. Exact == vs substring = in Expr
	exactOK := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{Title: "RouterOS"}}
	exactBad := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{Title: "RouterOS Admin"}}
	if got := eng.Match(exactOK); len(got) != 1 || got[0].Product != "ExactTitleApp" {
		t.Fatalf("expected ExactTitleApp on exact title, got %+v", got)
	}
	if got := eng.Match(exactBad); len(got) != 0 {
		t.Fatalf("expected 0 matches on non-exact title for ==, got %+v", got)
	}

	// 4. CaseSensitive + Suffix + Negate
	strictOK := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{Server: "StrictSRV/1.0", Title: "Home"}}
	strictBadCase := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{Server: "strictsrv/1.0", Title: "Home"}}
	strictBadNeg := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{Server: "StrictSRV/1.0", Title: "Site Maintenance"}}
	if got := eng.Match(strictOK); len(got) != 1 || got[0].Product != "StrictCaseApp" {
		t.Fatalf("expected StrictCaseApp, got %+v", got)
	}
	if got := eng.Match(strictBadCase); len(got) != 0 {
		t.Fatalf("expected case_sensitive to reject lowercase, got %+v", got)
	}
	if got := eng.Match(strictBadNeg); len(got) != 0 {
		t.Fatalf("expected negate+suffix to reject Maintenance title, got %+v", got)
	}
}

func BenchmarkDSLMatch10000Rules(b *testing.B) {
	rules := make([]Rule, 0, 10000)
	for i := 0; i < 9999; i++ {
		rules = append(rules, Rule{
			ID:       fmt.Sprintf("rule-%d", i),
			Product:  fmt.Sprintf("SyntheticProduct%d", i),
			Protocol: "http",
			Field:    "body",
			Contains: []string{fmt.Sprintf("unique_signature_token_%06d", i)},
		})
	}
	rules = append(rules, Rule{
		ID:           "fp-nginx",
		Product:      "Nginx",
		Protocol:     "http",
		Field:        "server",
		Contains:     []string{"nginx"},
		VersionRegex: `nginx/([0-9]+\.[0-9]+\.[0-9]+)`,
	})

	eng, err := NewEngine(rules)
	if err != nil {
		b.Fatal(err)
	}
	rec := &schema.AssetRecord{
		Protocol: "http",
		HTTP: &schema.HTTPInfo{
			Server:      "nginx/1.26.2",
			Title:       "Welcome to nginx",
			BodyPreview: "<html><body>Hello World</body></html>",
		},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := eng.Match(rec)
		if len(res) != 1 {
			b.Fatalf("expected 1 match, got %d", len(res))
		}
	}
}
