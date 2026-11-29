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
