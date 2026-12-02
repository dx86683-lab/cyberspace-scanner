package query

import (
	"strings"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestUTF8ChineseTokensEscapesExactAndDepthLimit(t *testing.T) {
	// Characters 安全, 公安, 网关, 内网 contain UTF-8 continuation bytes 0x85 / 0xA0 which previously broke byte-wise unicode.IsSpace.
	expr, err := Parse(`title=安全 && body=网关 || title="公安内网"`)
	if err != nil {
		t.Fatalf("Parse Chinese query failed: %v", err)
	}
	rec := &schema.AssetRecord{
		HTTP: &schema.HTTPInfo{
			Title:       "企业安全管理平台",
			BodyPreview: "智能网关登录入口",
		},
	}
	if !expr.Eval(rec) {
		t.Fatalf("expected Chinese query to match")
	}

	// Test hex & quote escapes in string literals
	escExpr, err := Parse(`banner="\xff\xfd\x18"`)
	if err != nil {
		t.Fatalf("Parse hex escape failed: %v", err)
	}
	if !escExpr.Eval(&schema.AssetRecord{Banner: "\xff\xfd\x18telnet"}) {
		t.Fatalf("expected hex escape banner match")
	}

	// Test exact == in Eval and ToESQuery
	eqExpr, err := Parse(`title=="Welcome"`)
	if err != nil {
		t.Fatalf("Parse exact == failed: %v", err)
	}
	if !eqExpr.Eval(&schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: "Welcome"}}) {
		t.Fatalf("expected exact title match")
	}
	if eqExpr.Eval(&schema.AssetRecord{HTTP: &schema.HTTPInfo{Title: "Welcome Admin"}}) {
		t.Fatalf("expected non-exact title to fail ==")
	}
	es := eqExpr.ToESQuery()
	termMap, ok := es["term"].(map[string]any)
	kwSpec, kwOK := termMap["http.title.keyword"].(map[string]any)
	if !ok || !kwOK || kwSpec["value"] != "Welcome" || kwSpec["case_insensitive"] != true {
		t.Fatalf("expected case-insensitive term on http.title.keyword for ==, got %#v", es)
	}

	// Test recursion depth DoS limit
	deep := strings.Repeat("(", 80) + `port="80"` + strings.Repeat(")", 80)
	if _, err := Parse(deep); err == nil {
		t.Fatalf("expected deep parenthesis nesting to fail with depth limit error")
	}
}
