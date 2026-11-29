package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
)

func TestCPELookupAndGenerateRESTEndpoints(t *testing.T) {
	eng, err := dsl.NewEngine([]dsl.Rule{
		{ID: "fp-tomcat", Product: "Apache Tomcat", Category: "web-server", Protocol: "http", Field: "any", Contains: []string{"apache tomcat"}, CPE: "cpe:2.3:a:apache:tomcat:${version}:*:*:*:*:*:*:*"},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	srv, err := NewSearchServer("", "", eng, nil)
	if err != nil {
		t.Fatalf("NewSearchServer: %v", err)
	}
	defer func() { _ = srv.Close() }()
	h := srv.Handler()

	// 1. GET /api/v1/cpe/lookup
	rLk := httptest.NewRecorder()
	h.ServeHTTP(rLk, httptest.NewRequest(http.MethodGet, "/api/v1/cpe/lookup?cpe=cpe:2.3:a:apache:tomcat:*", nil))
	if rLk.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/cpe/lookup: %d %s", rLk.Code, rLk.Body.String())
	}
	var lk struct {
		ExistingRules []dsl.Rule `json:"existing_rules"`
	}
	_ = json.Unmarshal(rLk.Body.Bytes(), &lk)
	if len(lk.ExistingRules) != 1 || lk.ExistingRules[0].ID != "fp-tomcat" {
		t.Fatalf("expected fp-tomcat in lookup, got %+v", lk)
	}

	// 2. POST /api/v1/cpe/generate with live sample server + title
	rGen := httptest.NewRecorder()
	h.ServeHTTP(rGen, httptest.NewRequest(http.MethodPost, "/api/v1/cpe/generate", bytes.NewBufferString(`{
		"cpe": "cpe:2.3:a:examplecorp:gateway_pro:*",
		"sample_server": "GatewayPro/5.1.0",
		"sample_title": "GatewayPro Portal"
	}`)))
	if rGen.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/cpe/generate: %d %s", rGen.Code, rGen.Body.String())
	}
	var gr struct {
		EvidenceMode string `json:"evidence_mode"`
		Validated    bool   `json:"validated"`
		SampleHit    bool   `json:"sample_hit"`
		YAML         string `json:"yaml"`
	}
	_ = json.Unmarshal(rGen.Body.Bytes(), &gr)
	if gr.EvidenceMode != "live_sample" || !gr.Validated || !gr.SampleHit || gr.YAML == "" {
		t.Fatalf("unexpected generate response: %+v", gr)
	}
}
