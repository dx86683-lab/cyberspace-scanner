package cpegen

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/cpe"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestAuditCPEGenGateOwnerAttributionAndDockerHardening(t *testing.T) {
	gate, err := NewNegativeCorpusGate("", 0.001)
	if err != nil {
		t.Fatal(err)
	}
	targ := cpe.WFN{Part: "a", Vendor: "acme", Product: "workbench", Version: "*"}

	// DS-02 / CG-04: Standalone single icon_hash AND OR-condition [icon_hash, title] MUST fail gate.
	iconRule := dsl.Rule{
		ID:       "a",
		Product:  "Workbench",
		Protocol: "http",
		CPE:      targ.String(),
		Matchers: []dsl.Matcher{{Field: "icon_hash", Equals: []string{"123452345"}}},
	}
	if v := gate.EvaluateCandidate(&MinedCandidate{Rule: iconRule, Stage: "github"}, targ); v.Passed {
		t.Fatalf("unverified single icon_hash passed gate: %+v", v)
	}
	orIconRule := iconRule
	orIconRule.Condition = "or"
	orIconRule.Matchers = append(orIconRule.Matchers, dsl.Matcher{Field: "title", Contains: []string{"Acme Workbench"}})
	if v := gate.EvaluateCandidate(&MinedCandidate{Rule: orIconRule, Stage: "github"}, targ); v.Passed {
		t.Fatalf("OR-condition icon_hash rule passed gate: %+v", v)
	}
	// DS-02: Duplicating the same icon_hash matcher twice with AND MUST still fail (requires >=1 non-icon matcher).
	dupIconRule := iconRule
	dupIconRule.Condition = "and"
	dupIconRule.Matchers = append(dupIconRule.Matchers, dsl.Matcher{Field: "icon_hash", Equals: []string{"123452345"}})
	if v := gate.EvaluateCandidate(&MinedCandidate{Rule: dupIconRule, Stage: "github"}, targ); v.Passed {
		t.Fatalf("duplicate icon_hash AND rule passed gate without non-icon corroboration: %+v", v)
	}
	// CG-03: Expanded negative corpus (>=70) + Wilson 95% upper confidence bound populated.
	if gate.Size() < 70 {
		t.Fatalf("expected expanded DefaultNegativeCorpus >= 70 specimens, got %d", gate.Size())
	}

	// CG-02: Missing independent positive sample for LLM rule MUST fail gate.
	hdrRule := iconRule
	hdrRule.Matchers = []dsl.Matcher{{Field: "headers", Contains: []string{"X-Acme-Workbench"}}}
	if v := gate.EvaluateCandidate(&MinedCandidate{Rule: hdrRule, SelfSynthesized: true, Stage: "llm"}, targ); v.Passed || v.FPUpperBound95 <= 0 {
		t.Fatalf("LLM rule with no independent positive sample passed gate or missed Wilson95: %+v", v)
	}

	// CG-05: Unrelated, substring-spoofed, or unofficial community GitHub owners MUST be rejected.
	for _, bad := range []string{"unrelatedowner/workbench", "evil-workbench/workbench", "acme-community/workbench"} {
		if IsRelevantGitHubRepo(bad, targ, "Workbench") {
			t.Fatalf("%s was wrongly treated as relevant for acme:workbench", bad)
		}
	}
	msWFN := cpe.WFN{Part: "a", Vendor: "microsoft", Product: "workbench", Version: "*"}
	if IsRelevantGitHubRepo("micro/workbench", msWFN, "Workbench") {
		t.Fatal("micro/workbench was wrongly treated as relevant for microsoft:workbench")
	}
	if !IsRelevantGitHubRepo("acme/workbench", targ, "Workbench") {
		t.Fatal("acme/workbench should be relevant for acme:workbench")
	}

	// CG-06: DockerMiner MUST reject mutable :latest, untagged, and malformed @sha256: refs.
	dm := NewDockerMiner()
	for _, badImg := range []string{"ghcr.io/acme/workbench:latest", "nginx", "ghcr.io/acme/workbench@sha256:"} {
		if _, err := dm.Mine(context.Background(), CPEProduct{DockerImage: badImg}); err == nil {
			t.Fatalf("expected DockerMiner to reject unpinned/malformed image ref %q", badImg)
		}
	}
	validDigest := "ghcr.io/acme/workbench@sha256:" + strings.Repeat("a", 64)
	if !isPinnedDockerImage("ghcr.io/acme/workbench:v1.2.3") || !isPinnedDockerImage(validDigest) {
		t.Fatal("expected pinned version tag and 64-hex sha256 digest to be accepted")
	}
	args := dm.buildRunArgs([]int{8080}, "ghcr.io/acme/workbench:v1.2.3", "cs-cpegen-internal")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--network=") || !strings.Contains(joined, "--cap-drop=ALL") || !strings.Contains(joined, "--read-only") {
		t.Fatalf("DockerMiner run args missing network/cap/ro isolation: %s", joined)
	}

	// DS-02 / CG-04: icon_hash + negated title matcher MUST NOT pass as independent non-icon positive evidence.
	negIconRule := dsl.Rule{
		ID:        "icon-neg-only",
		Product:   "Workbench",
		Protocol:  "http",
		CPE:       targ.String(),
		Condition: "and",
		Matchers: []dsl.Matcher{
			{Field: "icon_hash", Equals: []string{"123452345"}},
			{Field: "title", Contains: []string{"OtherProduct"}, Negate: true},
		},
	}
	iconOnlySample := &schema.AssetRecord{
		Protocol: "http",
		HTTP:     &schema.HTTPInfo{StatusCode: 200, FaviconHash: "123452345"},
	}
	if v := gate.EvaluateCandidate(&MinedCandidate{Rule: negIconRule, PositiveSample: iconOnlySample, Stage: "github"}, targ); v.Passed {
		t.Fatalf("icon_hash + negated matcher passed gate without positive non-icon corroboration: %+v", v)
	}
	// DS-02 / CG-04: icon_hash + overbroad length/wildcard regex (^.{0,80}$) MUST NOT pass gate.
	genericRegexIconRule := dsl.Rule{
		ID:        "icon-generic-regex",
		Product:   "Workbench",
		Protocol:  "http",
		CPE:       targ.String(),
		Condition: "and",
		Matchers: []dsl.Matcher{
			{Field: "icon_hash", Equals: []string{"123452345"}},
			{Field: "title", Regex: "^.{0,80}$"},
		},
	}
	genericTitleSample := &schema.AssetRecord{
		Protocol: "http",
		HTTP:     &schema.HTTPInfo{StatusCode: 200, FaviconHash: "123452345", Title: "Any title"},
	}
	if v := gate.EvaluateCandidate(&MinedCandidate{Rule: genericRegexIconRule, PositiveSample: genericTitleSample, Stage: "github"}, targ); v.Passed {
		t.Fatalf("icon_hash + overbroad title regex passed gate: %+v", v)
	}
}

func TestAuditLLMMinerPopulatesTokenUsageAndCost(t *testing.T) {
	// CG-12: LLMMiner.Mine MUST populate per-candidate InputTokens, OutputTokens, and EstimatedCostUSD.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"choices": [{"message": {"content": "{\"fingerprintable\":true,\"product_name\":\"AcmeApp\",\"category\":\"web-app\",\"protocol\":\"http\",\"condition\":\"and\",\"confidence\":85,\"matchers\":[{\"field\":\"headers\",\"contains\":[\"X-Acme-Workbench\"]}]}"}}],
			"usage": {"prompt_tokens": 800, "completion_tokens": 120, "prompt_tokens_details": {"cached_tokens": 400}}
		}`))
	}))
	defer srv.Close()

	miner := NewLLMMiner(LLMConfig{
		Provider: "openai",
		BaseURL:  srv.URL,
		APIKey:   "test-key",
		Model:    "gpt-4o-mini",
	})
	prod := CPEProduct{
		CPE:      "cpe:2.3:a:acme:workbench:*:*:*:*:*:*:*:*",
		Title:    "Acme Workbench",
		WFN:      cpe.WFN{Part: "a", Vendor: "acme", Product: "workbench", Version: "*"},
		Protocol: "http",
		Category: "web-app",
	}
	cand, err := miner.Mine(context.Background(), prod, "", nil)
	if err != nil || cand == nil {
		t.Fatalf("LLMMiner.Mine failed: cand=%v err=%v", cand, err)
	}
	if cand.InputTokens != 800 || cand.OutputTokens != 120 || cand.EstimatedCostUSD <= 0 {
		t.Fatalf("expected InputTokens=800 OutputTokens=120 EstimatedCostUSD>0, got in=%d out=%d cost=%f",
			cand.InputTokens, cand.OutputTokens, cand.EstimatedCostUSD)
	}
}

func TestAuditReview05NegatedGenericAndRegexWeakTokenParity(t *testing.T) {
	target := cpe.WFN{Part: "a", Vendor: "acme", Product: "workbench", Version: "*"}
	gate, err := NewNegativeCorpusGate("", 0.001)
	if err != nil {
		t.Fatal(err)
	}
	// 1. Positive regex matching a genericWeakToken ("admin") MUST be rejected just like literal "admin".
	weakRegexRule := dsl.Rule{
		ID:        "weak-admin-re",
		Product:   "Workbench",
		Protocol:  "http",
		CPE:       target.String(),
		Condition: "and",
		Matchers: []dsl.Matcher{
			{Field: "icon_hash", Equals: []string{"123452345"}},
			{Field: "title", Regex: "(?i)^admin$"},
		},
	}
	weakSample := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{FaviconHash: "123452345", Title: "admin"}}
	if v := gate.EvaluateCandidate(&MinedCandidate{Rule: weakRegexRule, Stage: "github", PositiveSample: weakSample}, target); v.Passed {
		t.Fatalf("positive regex matching weak token 'admin' passed gate: %+v", v)
	}

	// 2. Negated generic exclusion regex paired with a strong positive product marker MUST pass.
	negatedRule := dsl.Rule{
		ID:        "negated-generic-title",
		Product:   "Workbench",
		Protocol:  "http",
		CPE:       target.String(),
		Condition: "and",
		Matchers: []dsl.Matcher{
			{Field: "meta_generator", Equals: []string{"Acme Workbench Fixture"}},
			{Field: "title", Regex: "^(?:Login|Home)$", Negate: true},
		},
	}
	goodSample := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{MetaGenerator: "Acme Workbench Fixture", Title: "Workbench Settings"}}
	if v := gate.EvaluateCandidate(&MinedCandidate{Rule: negatedRule, SampleSource: "independent_holdout", IndependentHoldout: true, PositiveSample: goodSample}, target); !v.Passed {
		t.Fatalf("negated generic exclusion with strong positive marker rejected: %v", v.RejectionNote)
	}

	// 3. CG-04 / DS-02 (Review-06): Case-sensitive uppercase weak token regex (^ADMIN$) MUST be rejected consistently with literal "ADMIN".
	upperRule := dsl.Rule{
		ID:        "weak-upper-admin-re",
		Product:   "Workbench",
		Protocol:  "http",
		CPE:       target.String(),
		Condition: "and",
		Matchers: []dsl.Matcher{
			{Field: "icon_hash", Equals: []string{"123452345"}},
			{Field: "title", CaseSensitive: true, Regex: "^ADMIN$"},
		},
	}
	upperSample := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{FaviconHash: "123452345", Title: "ADMIN"}}
	if v := gate.EvaluateCandidate(&MinedCandidate{Rule: upperRule, Stage: "github", PositiveSample: upperSample}, target); v.Passed {
		t.Fatalf("case-sensitive uppercase weak token regex ^ADMIN$ passed gate: %+v", v)
	}

	// 4. CG-04 / DS-02 (Review-07): Scoped case-flag weak token regex ^(?-i:Admin)$ MUST be rejected consistently.
	scopedRule := dsl.Rule{
		ID:        "weak-scoped-admin-re",
		Product:   "Workbench",
		Protocol:  "http",
		CPE:       target.String(),
		Condition: "and",
		Matchers: []dsl.Matcher{
			{Field: "icon_hash", Equals: []string{"123452345"}},
			{Field: "title", CaseSensitive: true, Regex: "^(?-i:Admin)$"},
		},
	}
	scopedSample := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{FaviconHash: "123452345", Title: "Admin"}}
	if v := gate.EvaluateCandidate(&MinedCandidate{Rule: scopedRule, Stage: "github", PositiveSample: scopedSample}, target); v.Passed {
		t.Fatalf("scoped case-flag weak token regex ^(?-i:Admin)$ passed gate: %+v", v)
	}

	// 5. CG-04 / DS-02 (Review-08): Shared generic multi-word title ("Admin Login") + icon_hash MUST be rejected.
	sharedTemplateRule := dsl.Rule{
		ID:        "shared-admin-login",
		Product:   "workbench",
		Protocol:  "http",
		CPE:       target.String(),
		Condition: "and",
		Matchers: []dsl.Matcher{
			{Field: "icon_hash", Equals: []string{"123452345"}},
			{Field: "title", Equals: []string{"Admin Login"}},
		},
	}
	sharedSample := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{FaviconHash: "123452345", Title: "Admin Login"}}
	if v := gate.EvaluateCandidate(&MinedCandidate{Rule: sharedTemplateRule, Stage: "github", PositiveSample: sharedSample}, target); v.Passed {
		t.Fatalf("shared generic multi-word title 'Admin Login' + icon_hash passed gate: %+v", v)
	}

	// 6. CG-04 / DS-02 (Review-09): Equivalent literal and regex shared generic titles ("Dashboard Portal" vs "^Dashboard Portal$") MUST both be rejected.
	dpSample := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{FaviconHash: "123452345", Title: "Dashboard Portal"}}
	for _, tm := range []dsl.Matcher{
		{Field: "title", Equals: []string{"Dashboard Portal"}},
		{Field: "title", Regex: "^Dashboard Portal$"},
	} {
		dpRule := dsl.Rule{
			ID:        "shared-dashboard-portal",
			Product:   "workbench",
			Protocol:  "http",
			CPE:       target.String(),
			Condition: "and",
			Matchers:  []dsl.Matcher{{Field: "icon_hash", Equals: []string{"123452345"}}, tm},
		}
		if v := gate.EvaluateCandidate(&MinedCandidate{Rule: dpRule, Stage: "github", PositiveSample: dpSample}, target); v.Passed {
			t.Fatalf("shared generic title (regex=%v) passed gate: %+v", tm.Regex != "", v)
		}
	}

	// 7. CG-04 / DS-02 (Review-10): Multi-word generic title regex with whitespace quantifiers
	// (^Management\s+Dashboard\s+Portal$) + shared icon MUST be rejected identically to its literal form.
	mdpSample := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{FaviconHash: "123452345", Title: "Management Dashboard Portal"}}
	for _, tm := range []dsl.Matcher{
		{Field: "title", Equals: []string{"Management Dashboard Portal"}},
		{Field: "title", Regex: `^Management\s+Dashboard\s+Portal$`},
	} {
		mdpRule := dsl.Rule{
			ID:        "shared-3word-portal",
			Product:   "workbench",
			Protocol:  "http",
			CPE:       target.String(),
			Condition: "and",
			Matchers:  []dsl.Matcher{{Field: "icon_hash", Equals: []string{"123452345"}}, tm},
		}
		if v := gate.EvaluateCandidate(&MinedCandidate{Rule: mdpRule, Stage: "github", PositiveSample: mdpSample}, target); v.Passed {
			t.Fatalf("shared 3-word generic title (regex=%v) passed gate: %+v", tm.Regex != "", v)
		}
	}

	// 8. CG-02 / CG-04 / CG-13 (Review-11): Self-derived GitHub brand+icon candidate without
	// independent holdout verification MUST NOT be directly admitted into production.
	orchidTarget := cpe.WFN{Part: "a", Vendor: "orchid", Product: "workbench", Version: "*"}
	brandRule := dsl.Rule{
		ID:        "shared-brand-docs",
		Product:   "workbench",
		Protocol:  "http",
		CPE:       orchidTarget.String(),
		Condition: "and",
		Matchers: []dsl.Matcher{
			{Field: "icon_hash", Equals: []string{"123452345"}},
			{Field: "title", Equals: []string{"Orchid Workbench"}},
		},
	}
	brandApp := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{Title: "Orchid Workbench", Server: "Workbench", FaviconHash: "123452345"}}
	if v := gate.EvaluateCandidate(&MinedCandidate{Stage: "github", Rule: brandRule, PositiveSample: brandApp}, orchidTarget); v.Passed || !v.SelfCheckHit || v.IndependentHoldout {
		t.Fatalf("self-derived github brand+icon rule without independent holdout should stage as self-check only: %+v", v)
	}
	// 9. CG-02 (Review-13): Contradictory SampleSource="self_derived_github" + IndependentHoldout=true MUST be rejected.
	if v := gate.EvaluateCandidate(&MinedCandidate{Stage: "github", SampleSource: "self_derived_github", IndependentHoldout: true, Rule: brandRule, PositiveSample: brandApp}, orchidTarget); v.Passed || v.IndependentHoldout {
		t.Fatalf("contradictory self_derived_github + IndependentHoldout=true passed gate: %+v", v)
	}
}
