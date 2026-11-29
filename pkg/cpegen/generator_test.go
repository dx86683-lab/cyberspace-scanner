package cpegen

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestCPEGeneratorLiveSampleCorpusExistingAndDraft(t *testing.T) {
	// 1. Live sample HTTP mining
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "AcmePortal/3.4.2")
		w.Header().Set("X-AcmePortal-Build", "202611")
		_, _ = w.Write([]byte(`<html><head><title>AcmePortal Admin</title><meta name="generator" content="AcmePortal 3.4.2"></head><body>OK</body></html>`))
	}))
	defer ts.Close()

	res1, err := Generate(context.Background(), GenerateRequest{
		CPE:          "cpe:2.3:a:acme:acmeportal:*",
		SampleURL:    ts.URL,
		AllowPrivate: true,
	}, nil)
	if err != nil {
		t.Fatalf("Generate live_sample: %v", err)
	}
	if res1.EvidenceMode != "live_sample" || res1.Draft || !res1.Validated || !res1.SampleHit {
		t.Fatalf("unexpected live_sample result: mode=%s draft=%v validated=%v hit=%v", res1.EvidenceMode, res1.Draft, res1.Validated, res1.SampleHit)
	}
	if !strings.Contains(res1.YAML, "cpe: \"cpe:2.3:a:acme:acmeportal:${version}:*:*:*:*:*:*:*\"") {
		t.Fatalf("YAML missing canonical CPE template:\n%s", res1.YAML)
	}

	// 2. Corpus-mined synthesis
	corpus := []schema.AssetRecord{
		{
			IP: "203.0.113.99", Port: 443, Protocol: "https",
			CPEs: []string{"cpe:2.3:a:grafana:grafana:10.4.1:*:*:*:*:*:*:*"},
			HTTP: &schema.HTTPInfo{Title: "Grafana", FaviconHash: "-123456789"},
		},
	}
	res2, err := Generate(context.Background(), GenerateRequest{
		CPE:          "cpe:2.3:a:grafana:grafana:*",
		CorpusAssets: corpus,
	}, nil)
	if err != nil {
		t.Fatalf("Generate corpus_mined: %v", err)
	}
	if res2.EvidenceMode != "corpus_mined" || !res2.Validated || !res2.SampleHit || len(res2.Lookup.KnownCVEs) == 0 {
		t.Fatalf("unexpected corpus_mined result: mode=%s validated=%v hit=%v cves=%d", res2.EvidenceMode, res2.Validated, res2.SampleHit, len(res2.Lookup.KnownCVEs))
	}

	// 3. Existing rule reuse
	eng, err := dsl.NewEngine([]dsl.Rule{
		{ID: "fp-openssh", Product: "OpenSSH", Category: "remote-access", Protocol: "ssh", Field: "banner", Contains: []string{"OpenSSH"}, CPE: "cpe:2.3:a:openbsd:openssh:${version}:*:*:*:*:*:*:*"},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	res3, err := Generate(context.Background(), GenerateRequest{CPE: "cpe:2.3:a:openbsd:openssh:*"}, eng)
	if err != nil || res3.EvidenceMode != "existing_rule" || len(res3.Lookup.ExistingRules) != 1 || len(res3.Lookup.KnownCVEs) < 2 {
		t.Fatalf("unexpected existing_rule result: %+v err=%v", res3, err)
	}

	// 4. Offline deterministic heuristic draft for Hardware CPE (part "h")
	res4, err := Generate(context.Background(), GenerateRequest{CPE: "cpe:2.3:h:siemens:simatic_s7-1200:*"}, nil)
	if err != nil {
		t.Fatalf("Generate heuristic_draft: %v", err)
	}
	if res4.EvidenceMode != "heuristic_draft" || !res4.Draft || !res4.Validated || res4.Rule.Protocol != "s7" {
		t.Fatalf("unexpected heuristic_draft: mode=%s draft=%v validated=%v proto=%s", res4.EvidenceMode, res4.Draft, res4.Validated, res4.Rule.Protocol)
	}
}
