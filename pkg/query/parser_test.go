package query

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestBooleanQueryParseEvalAndESDSL(t *testing.T) {
	q := `(protocol="http" || protocol="https") && product="Jenkins" && port!=80`
	expr, err := Parse(q)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	matchRec := &schema.AssetRecord{
		IP:       "203.0.113.57",
		Port:     8080,
		Protocol: "http",
		Fingerprints: []schema.FingerprintMatch{
			{Product: "Jenkins", Version: "2.452.1"},
		},
	}
	if !expr.Eval(matchRec) {
		t.Fatal("expected matchRec to match boolean query")
	}

	nonMatchPort := *matchRec
	nonMatchPort.Port = 80
	if expr.Eval(&nonMatchPort) {
		t.Fatal("expected port=80 to fail port!=80 predicate")
	}

	nonMatchProto := *matchRec
	nonMatchProto.Protocol = "ssh"
	if expr.Eval(&nonMatchProto) {
		t.Fatal("expected protocol=ssh to fail OR group")
	}

	dslBytes, err := json.Marshal(expr.ToESQuery())
	if err != nil {
		t.Fatalf("marshal ES DSL: %v", err)
	}
	dslStr := string(dslBytes)
	if !strings.Contains(dslStr, `"should"`) || !strings.Contains(dslStr, `"must_not"`) {
		t.Fatalf("unexpected ES DSL: %s", dslStr)
	}
}

func TestAuditReview09HeaderAliasESMappingAndExactCertSAN(t *testing.T) {
	rec := &schema.AssetRecord{
		Banner: "unrelated",
		HTTP:   &schema.HTTPInfo{Headers: map[string]string{"X-Fixture": "header-sentinel"}},
		TLS:    &schema.TLSInfo{Subject: "Example Inc", Issuer: "Offline CA", SANs: []string{"fixture.example"}},
	}
	for _, form := range []string{`header="header-sentinel"`, `headers="header-sentinel"`, `header*="*header-sentinel*"`, `headers*="*header-sentinel*"`} {
		e, err := Parse(form)
		if err != nil {
			t.Fatalf("Parse(%s): %v", form, err)
		}
		if !e.Eval(rec) || !e.EvalWithContext(&EvalContext{Asset: rec}) {
			t.Fatalf("query %s failed local/cached evaluation", form)
		}
		esBytes, _ := json.Marshal(e.ToESQuery())
		esStr := string(esBytes)
		if !strings.Contains(esStr, "http.headers_text") || strings.Contains(esStr, `"banner"`) {
			t.Fatalf("query %s mapped to wrong ES field: %s", form, esStr)
		}
	}
	certExpr, err := Parse(`cert=="fixture.example"`)
	if err != nil {
		t.Fatal(err)
	}
	if !certExpr.Eval(rec) || !certExpr.EvalWithContext(&EvalContext{Asset: rec}) {
		t.Fatal("exact SAN cert== match disagreed between direct and cached evaluation")
	}
	partialExpr, err := Parse(`cert=="fixture"`)
	if err != nil {
		t.Fatal(err)
	}
	if partialExpr.Eval(rec) || partialExpr.EvalWithContext(&EvalContext{Asset: rec}) {
		t.Fatal("exact cert== erroneously matched substring of SAN")
	}

	// Review-10 (DS-01 / DS-03): Cached header evaluation MUST NOT match synthetic trailing '\n',
	// cert== MUST serialize exact case-insensitive .keyword/sans terms (never match_phrase), and
	// cert*= MUST cover subject, issuer, and sans.
	nlExpr, err := Parse(`headers="header-sentinel\n"`)
	if err != nil {
		t.Fatal(err)
	}
	if nlExpr.Eval(rec) || nlExpr.EvalWithContext(&EvalContext{Asset: rec}) {
		t.Fatal("headers query with trailing newline falsely matched synthetic EvalContext delimiter")
	}
	certES, _ := json.Marshal(certExpr.ToESQuery())
	if strings.Contains(string(certES), "match_phrase") || !strings.Contains(string(certES), `"tls.subject.keyword"`) || !strings.Contains(string(certES), `"tls.sans"`) {
		t.Fatalf("exact cert== produced non-exact ES query: %s", string(certES))
	}
	certWild, err := Parse(`cert*="*fixture.example"`)
	if err != nil {
		t.Fatal(err)
	}
	wildES, _ := json.Marshal(certWild.ToESQuery())
	if !strings.Contains(string(wildES), `"tls.sans"`) || !strings.Contains(string(wildES), `"tls.subject.keyword"`) {
		t.Fatalf("cert*= wildcard missed tls.sans/subject in ES query: %s", string(wildES))
	}

	// Host domain queries must not emit type:"ip" clauses (which OpenSearch rejects with HTTP 400).
	hostDom, err := Parse(`host="example.com"`)
	if err != nil {
		t.Fatal(err)
	}
	hostDomES, _ := json.Marshal(hostDom.ToESQuery())
	if strings.Contains(string(hostDomES), `"ip"`) || !strings.Contains(string(hostDomES), `"sni"`) {
		t.Fatalf("host domain query emitted invalid ip clause: %s", string(hostDomES))
	}
	// Regex alternation must stay grouped when auto-wrapped in .* ... .*
	reAlt, err := Parse(`title~="foo|bar"`)
	if err != nil {
		t.Fatal(err)
	}
	reAltES, _ := json.Marshal(reAlt.ToESQuery())
	if !strings.Contains(string(reAltES), `".*(foo|bar).*"`) {
		t.Fatalf("regex alternation was not grouped: %s", string(reAltES))
	}
	// Unknown fields fail closed for pattern and range operators.
	unkWild, err := Parse(`unknown_field*="*abc*"`)
	if err != nil {
		t.Fatal(err)
	}
	unkES, _ := json.Marshal(unkWild.ToESQuery())
	if !strings.Contains(string(unkES), `"must_not"`) || strings.Contains(string(unkES), `"unknown_field"`) {
		t.Fatalf("unknown field wildcard leaked raw field name: %s", string(unkES))
	}

	// Review-13 & Review-14 Lucene regex translation: char-class shorthands (\d/\D/\w/\W/\s/\S),
	// full Go RE2 whitespace including form-feed (\f), and escaped trailing \$.
	reCases := []struct {
		pattern string
		wantVal string
	}{
		{`^A[\dX]$`, `A[0-9X]`},
		{`^A\s$`, "A[\t\n\f\r ]"},
		{`^A\S$`, "A[^\t\n\f\r ]"},
		{`^A[\D_]$`, `A[^0-9]`},
		{`^A[\W_]$`, `A[^0-9A-Za-z]`},
		{`^A[\S_]$`, "A[^\t\n\f\r ]"},
		{`^A\$`, `(A\$).*`},
		{`^A[$]`, `(A[$]).*`},
		{`^A\\$`, `A\\`},
	}
	for _, tc := range reCases {
		clause := regexClauseForField("http.title.keyword", tc.pattern)
		got := clause["regexp"].(map[string]any)["http.title.keyword"].(map[string]any)["value"].(string)
		if got != tc.wantVal {
			t.Fatalf("regexClauseForField(%q) = %q, want %q", tc.pattern, got, tc.wantVal)
		}
	}

	// Review-14: Long exact header queries (2049 chars) MUST emit a plain lowercased term query
	// against cs_lowercase-normalized http.headers_text.keyword (avoiding Lucene's 1000-char
	// case_insensitive AutomatonQuery limit).
	longHeader := "X-Size: OverBoundary" + strings.Repeat("x", 2029)
	hdrExpr, err := Parse(`headers=="` + longHeader + `"`)
	if err != nil {
		t.Fatal(err)
	}
	hdrES := hdrExpr.ToESQuery()
	termMap, ok := hdrES["term"].(map[string]any)
	if !ok {
		t.Fatalf("expected term query for headers==, got %#v", hdrES)
	}
	gotTermVal, ok := termMap["http.headers_text.keyword"].(string)
	if !ok || gotTermVal != strings.ToLower(longHeader) {
		t.Fatalf("expected plain lowercased term string on http.headers_text.keyword, got %#v", termMap)
	}
}
