package cpegen

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/internal/prober/crawler"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/cpe"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestComputeFaviconMMH3Parity(t *testing.T) {
	// Minimal valid 22-byte ICO header + payload
	ico := []byte{
		0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10,
		0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x68, 0x04,
		0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF,
	}
	if !IsValidIconBytes(ico) {
		t.Fatal("expected ICO magic header to validate")
	}
	if IsValidIconBytes([]byte("<html><body>404 Not Found</body></html>")) {
		t.Fatal("HTML 404 page must NOT validate as icon bytes")
	}
	got := ComputeFaviconMMH3(ico)
	want := crawler.ComputeFaviconHash(ico)
	if got != want || got == "" {
		t.Fatalf("ComputeFaviconMMH3=%q != crawler.ComputeFaviconHash=%q", got, want)
	}
}

func TestIsNetworkExposableFunnel(t *testing.T) {
	cases := []struct {
		cpeStr string
		avNet  bool
		kev    int
		want   bool
	}{
		{"cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*", true, 0, true},
		{"cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", true, 1, true},
		{"cpe:2.3:h:siemens:simatic_s7-1200:*:*:*:*:*:*:*:*", true, 0, true},
		{"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", true, 1, false},
		{"cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", true, 0, false},
		{"cpe:2.3:a:videolan:vlc_media_player:*:*:*:*:*:*:*:*", true, 0, false},
		{"cpe:2.3:a:libpng:libpng:*:*:*:*:*:*:*:*", false, 0, false},
		{"cpe:2.3:a:vendor:gpu_driver:*:*:*:*:*:*:*:*", true, 0, false},
	}
	for _, tc := range cases {
		w, err := cpe.Parse(tc.cpeStr)
		if err != nil {
			t.Fatalf("parse %s: %v", tc.cpeStr, err)
		}
		if got := IsNetworkExposable(w, tc.avNet, tc.kev); got != tc.want {
			t.Errorf("IsNetworkExposable(%s) = %v, want %v", tc.cpeStr, got, tc.want)
		}
	}
}

func TestParseNVDCVE20ProductsAndRefs(t *testing.T) {
	payload := `{
		"totalResults": 2,
		"vulnerabilities": [
			{
				"cve": {
					"id": "CVE-2025-99991",
					"descriptions": [{"lang": "en", "value": "Remote auth bypass in ExamplePanel web server."}],
					"references": [{"url": "https://github.com/exampleorg/examplepanel/security/advisories/1"}],
					"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "attackVector": "NETWORK"}}]},
					"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:exampleorg:examplepanel:2.1:*:*:*:*:*:*:*"}]}]}]
				}
			},
			{
				"cve": {
					"id": "CVE-2025-99992",
					"descriptions": [{"lang": "en", "value": "Local privilege escalation in LocalTool."}],
					"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.8, "attackVector": "LOCAL"}}]},
					"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:localorg:localtool:1.0:*:*:*:*:*:*:*"}]}]}]
				}
			}
		]
	}`
	agg := make(map[string]*CPEProduct)
	n, total, err := ParseNVDCVE20Products([]byte(payload), agg)
	if err != nil || n != 2 || total != 2 {
		t.Fatalf("ParseNVDCVE20Products got n=%d total=%d err=%v", n, total, err)
	}
	p, ok := agg["a:exampleorg:examplepanel"]
	if !ok {
		t.Fatalf("expected AV:N examplepanel to be extracted, got keys: %v", agg)
	}
	if p.GitHubRepo != "exampleorg/examplepanel" {
		t.Errorf("expected github repo exampleorg/examplepanel, got %q", p.GitHubRepo)
	}
	if _, hasLocal := agg["a:localorg:localtool"]; hasLocal {
		t.Errorf("expected AV:L non-KEV localtool to be skipped")
	}
}

func TestNegativeCorpusGatePrecision(t *testing.T) {
	gate, err := NewNegativeCorpusGate("", 0.001)
	if err != nil {
		t.Fatalf("NewNegativeCorpusGate: %v", err)
	}
	if gate.Size() < 30 {
		t.Fatalf("expected >=30 built-in negative specimens, got %d", gate.Size())
	}
	target, _ := cpe.Parse("cpe:2.3:a:acme:superpanel:*")

	// 1. Weak generic token ("login") MUST be rejected.
	weak := dsl.Rule{
		ID: "fp-weak", Product: "Acme SuperPanel", Category: "web-app", Protocol: "http",
		CPE: "cpe:2.3:a:acme:superpanel:${version}:*:*:*:*:*:*:*",
		Matchers: []dsl.Matcher{{Field: "title", Contains: []string{"login"}}},
	}
	if v := gate.Evaluate(weak, target, nil); v.Passed {
		t.Fatalf("weak rule unexpectedly passed gate: %+v", v)
	}

	// 2. Rule matching Nginx default page MUST be rejected via negative corpus FP hit.
	fpRule := dsl.Rule{
		ID: "fp-nginx-fp", Product: "Acme SuperPanel", Category: "web-app", Protocol: "http",
		CPE: "cpe:2.3:a:acme:superpanel:${version}:*:*:*:*:*:*:*",
		Matchers: []dsl.Matcher{{Field: "title", Contains: []string{"welcome to nginx!"}}},
	}
	if v := gate.Evaluate(fpRule, target, nil); v.Passed || v.FPHits == 0 {
		t.Fatalf("false-positive rule should fail with FPHits>0, got %+v", v)
	}

	// 3. Strong unique vendor header + positive sample MUST pass with 0 FP hits.
	strong := dsl.Rule{
		ID: "fp-acme-strong", Product: "Acme SuperPanel", Category: "web-app", Protocol: "http",
		CPE: "cpe:2.3:a:acme:superpanel:${version}:*:*:*:*:*:*:*",
		Matchers: []dsl.Matcher{{Field: "headers", Contains: []string{"x-acme-superpanel-version:"}}},
	}
	pos := &schema.AssetRecord{
		Protocol: "http",
		HTTP:     &schema.HTTPInfo{StatusCode: 200, Headers: map[string]string{"X-Acme-SuperPanel-Version": "3.4.1"}},
	}
	v := gate.Evaluate(strong, target, pos)
	if !v.Passed || !v.PositiveHit || v.FPHits != 0 {
		t.Fatalf("strong rule should pass cleanly, got %+v", v)
	}
}

func TestGitHubMinerRawFaviconAndTitle(t *testing.T) {
	ico := []byte{
		0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10,
		0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x68, 0x04,
		0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44,
	}
	rawSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exampleorg/coolapp/HEAD/public/favicon.ico":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(ico)
		case "/exampleorg/coolapp/HEAD/public/index.html":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><head><title>CoolApp Control Console</title></head><body></body></html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer rawSrv.Close()

	miner := NewGitHubMiner(nil, false)
	miner.RawBaseURL = rawSrv.URL
	wfn, _ := cpe.Parse("cpe:2.3:a:exampleorg:coolapp:*")
	prod := CPEProduct{
		Key:        wfn.VendorProductKey(),
		CPE:        wfn.String(),
		WFN:        wfn,
		Title:      "CoolApp",
		Category:   "web-app",
		Protocol:   "http",
		GitHubRepo: "exampleorg/coolapp",
	}
	cand, err := miner.Mine(context.Background(), prod)
	if err != nil || cand == nil {
		t.Fatalf("GitHubMiner.Mine failed: cand=%v err=%v", cand, err)
	}
	gate, _ := NewNegativeCorpusGate("", 0.001)
	verdict := gate.Evaluate(cand.Rule, wfn, cand.PositiveSample)
	if !verdict.Passed || !verdict.PositiveHit {
		t.Fatalf("GitHub mined rule failed gate: %+v", verdict)
	}
}

func TestLLMMinerVertexAutoGlobalAndTieredUpgrade(t *testing.T) {
	var vertexCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "AQ.fakevertexkey" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		vertexCalls.Add(1)
		// 1. Primary model (gemini-3.8-flash) returns a weak rule that fails NegativeCorpusGate,
		//    and also tries to smuggle an icon_hash which LLMMiner MUST strip.
		if strings.Contains(r.URL.Path, "gemini-3.8-flash") {
			resp := map[string]any{
				"candidates": []map[string]any{{
					"content": map[string]any{
						"parts": []map[string]string{{
							"text": `{"fingerprintable":true,"product_name":"NetGuard Appliance","category":"security","protocol":"http","condition":"or","confidence":80,"matchers":[{"field":"icon_hash","equals":["12345"]},{"field":"title","contains":["login"]}],"positive_sample":{"title":"Login"}}`,
						}},
					},
				}},
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		// 2. Upgrade model (gemini-4-argon): simulate 404 on regional path -> auto project discovery -> 200 on locations/global!
		if strings.Contains(r.URL.Path, "gemini-4-argon") && !strings.Contains(r.URL.Path, "/projects/999000111/locations/global/") {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Publisher model projects/999000111/locations/us-central1/publishers/google/models/gemini-4-argon was not found"}}`))
			return
		}
		if strings.Contains(r.URL.Path, "/projects/999000111/locations/global/publishers/google/models/gemini-4-argon") {
			resp := map[string]any{
				"candidates": []map[string]any{{
					"content": map[string]any{
						"parts": []map[string]string{{
							"text": `{"fingerprintable":true,"product_name":"NetGuard Appliance","category":"security","protocol":"http","condition":"or","confidence":88,"matchers":[{"field":"headers","contains":["x-netguard-appliance:"]},{"field":"title","contains":["netguard security gateway"]}],"positive_sample":{"title":"NetGuard Security Gateway","headers":{"X-NetGuard-Appliance":"7.2.1"}}}`,
						}},
					},
				}},
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	outPath := filepath.Join(tmpDir, "cpe_auto.jsonl")
	draftsPath := filepath.Join(tmpDir, "cpe_drafts.jsonl")
	statePath := filepath.Join(tmpDir, "state.jsonl")

	rep, err := RunCrawlPipeline(context.Background(), CrawlConfig{
		Funnel: FunnelConfig{
			SeedCPEs:        []string{"cpe:2.3:a:netguard:netguard_appliance:*"},
			SkipKEV:         true,
			FetchNVDNetwork: false,
			MaxProducts:     5,
		},
		LLM: LLMConfig{
			Provider:     "auto", // MUST auto-detect "vertex" from AQ. prefix
			BaseURL:      srv.URL,
			APIKey:       "AQ.fakevertexkey",
			Model:        "gemini-3.8-flash",
			UpgradeModel: "gemini-4-argon",
		},
		OutPath:    outPath,
		DraftsPath: draftsPath,
		StatePath:  statePath,
		Workers:    2,
	}, nil)
	if err != nil {
		t.Fatalf("RunCrawlPipeline failed: %v", err)
	}
	// SeedCPE has KEVCount=0 and MaxCVSS=0 so let's also verify upgrade escalation when KEVCount > 0 below!
	if rep.Drafts != 1 || rep.Passed != 0 {
		t.Fatalf("expected weak primary draft to be rejected when non-KEV, got %+v", rep)
	}

	// Now test with a KEV-tagged CPE via NVD/JSONL cache so escalation to gemini-4-argon fires!
	cpeCache := filepath.Join(tmpDir, "seeds.jsonl")
	_ = os.WriteFile(cpeCache, []byte(`{"cpe":"cpe:2.3:a:netguard:netguard_gateway:*","title":"NetGuard Gateway","kev_count":1,"network_cves":1,"max_cvss":9.8}`+"\n"), 0o644)
	rep2, err := RunCrawlPipeline(context.Background(), CrawlConfig{
		Funnel: FunnelConfig{
			CPEFile:         cpeCache,
			SkipKEV:         true,
			FetchNVDNetwork: false,
			MaxProducts:     5,
		},
		LLM: LLMConfig{
			Provider:     "auto",
			BaseURL:      srv.URL,
			APIKey:       "AQ.fakevertexkey",
			Model:        "gemini-3.8-flash",
			UpgradeModel: "gemini-4-argon",
		},
		OutPath:    outPath,
		DraftsPath: draftsPath,
		StatePath:  statePath,
		Workers:    2,
	}, nil)
	if err != nil {
		t.Fatalf("RunCrawlPipeline KEV escalation failed: %v", err)
	}
	// CG-02: LLM-only self-synthesized rules MUST stage to Drafts (SelfCheckHit=true, Passed=false)
	// rather than silently promoting to formal outPath without an independent positive sample!
	if rep2.Passed != 0 || rep2.Drafts != 1 {
		t.Fatalf("expected LLM-only KEV upgrade rule to stage in drafts awaiting independent positive evidence, got %+v", rep2)
	}
	draftBytes, derr := os.ReadFile(draftsPath)
	if derr != nil || !strings.Contains(string(draftBytes), `"self_check_hit":true`) || !strings.Contains(string(draftBytes), "netguard_gateway") {
		t.Fatalf("expected upgraded Vertex LLM candidate with self_check_hit=true in %s: err=%v body=%s", draftsPath, derr, string(draftBytes))
	}

	// Verify checkpoint resume skips already-completed products on second run.
	rep3, err := RunCrawlPipeline(context.Background(), CrawlConfig{
		Funnel: FunnelConfig{
			CPEFile:         cpeCache,
			SkipKEV:         true,
			FetchNVDNetwork: false,
			MaxProducts:     5,
		},
		OutPath:   outPath,
		StatePath: statePath,
		Workers:   2,
	}, nil)
	if err != nil || rep3.ResumedSkipped != 1 || rep3.Processed != 0 {
		t.Fatalf("expected resume to skip completed product, got %+v err=%v", rep3, err)
	}
}

func TestLLMMinerCleanPromptAndFatalCircuitBreaker(t *testing.T) {
	// 1. Verify buildLLMUserPrompt strips CVE IDs and vulnerability descriptions completely.
	wfn, _ := cpe.Parse("cpe:2.3:a:acme:portal:*")
	prod := CPEProduct{
		Key:           wfn.VendorProductKey(),
		CPE:           wfn.String(),
		WFN:           wfn,
		Title:         "Acme Portal",
		Category:      "web-app",
		Protocol:      "http",
		CVEs:          []string{"CVE-2025-99999"},
		SampleSummary: "Critical RCE authentication bypass exploit allows remote attacker execution.",
	}
	up := buildLLMUserPrompt(prod, nil)
	if strings.Contains(up, "CVE-2025-99999") || strings.Contains(strings.ToLower(up), "exploit") || strings.Contains(strings.ToLower(up), "rce") {
		t.Fatalf("LLM user prompt leaked CVE/vulnerability terms: %s", up)
	}

	// 2. Verify deepseek preset and fatal 402/401 circuit breaker stops after 1st fatal HTTP call.
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = w.Write([]byte(`{"error":{"message":"Insufficient Balance"}}`))
	}))
	defer srv.Close()

	miner := NewLLMMiner(LLMConfig{
		Provider: "deepseek",
		BaseURL:  srv.URL,
		APIKey:   "sk-test-deepseek",
	})
	if miner.PrimaryModel() != "deepseek-flash" || miner.Provider() != "openai" {
		t.Fatalf("unexpected deepseek preset: provider=%s model=%s", miner.Provider(), miner.PrimaryModel())
	}

	_, err := miner.Mine(context.Background(), prod, "", nil)
	if !errors.Is(err, ErrLLMFatal) {
		t.Fatalf("expected ErrLLMFatal on HTTP 402, got %v", err)
	}
	if miner.Enabled() {
		t.Fatal("expected circuit breaker to disable miner after HTTP 402")
	}
	if tripped, _ := miner.IsTripped(); !tripped {
		t.Fatal("expected IsTripped() == true after HTTP 402")
	}
	// Subsequent calls MUST NOT hit the HTTP server.
	_, _ = miner.Mine(context.Background(), prod, "", nil)
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 HTTP call before circuit breaker stopped traffic, got %d", got)
	}
}

func TestGitHubRepoRelevanceAndFrameworkIconGuard(t *testing.T) {
	cases := []struct {
		repo  string
		cpe   string
		title string
		want  bool
	}{
		{"grafana/grafana", "cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*", "Grafana", true},
		{"goharbor/harbor", "cpe:2.3:a:goharbor:harbor:*:*:*:*:*:*:*:*", "Harbor", true},
		{"apache/airflow", "cpe:2.3:a:apache:airflow:*:*:*:*:*:*:*:*", "Apache Airflow", true},
		{"mattermost/mattermost-server", "cpe:2.3:a:mattermost:mattermost:*:*:*:*:*:*:*:*", "Mattermost", true},
		{"backstage/backstage", "cpe:2.3:a:linuxfoundation:backstage:*:*:*:*:*:*:*:*", "Backstage", true},
		// Mismatched / hijacked upstream or PoC repos must be rejected:
		{"azure/aks", "cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:*:*", "Microsoft Windows Server 2016", false},
		{"rapid7/metasploit-framework", "cpe:2.3:a:papercut:papercut_mf:*:*:*:*:*:*:*:*", "PaperCut MF", false},
		{"apache/logging-log4j2", "cpe:2.3:a:oracle:business_intelligence:*:*:*:*:*:*:*:*", "Oracle Business Intelligence", false},
		{"apache/logging-log4j2", "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*", "Apache Tomcat", false},
		{"eclipse/jetty.project", "cpe:2.3:a:oracle:hospitality_guest_access:*:*:*:*:*:*:*:*", "Oracle Hospitality Guest Access", false},
		{"dirtycow/dirtycow.github.io", "cpe:2.3:a:netapp:snapprotect:*:*:*:*:*:*:*:*", "NetApp SnapProtect", false},
		{"drun1baby/cve_pentest", "cpe:2.3:a:ruoyi:ruoyi:*:*:*:*:*:*:*:*", "RuoYi", false},
	}
	for _, tc := range cases {
		wfn, err := cpe.Parse(tc.cpe)
		if err != nil {
			t.Fatalf("parse %s: %v", tc.cpe, err)
		}
		if got := IsRelevantGitHubRepo(tc.repo, wfn, tc.title); got != tc.want {
			t.Errorf("IsRelevantGitHubRepo(%q, %s) = %v, want %v", tc.repo, tc.cpe, got, tc.want)
		}
	}

	gate, err := NewNegativeCorpusGate("", 0.001)
	if err != nil {
		t.Fatalf("NewNegativeCorpusGate: %v", err)
	}
	wfn, _ := cpe.Parse("cpe:2.3:a:acme:portal:*:*:*:*:*:*:*:*")
	for _, badHash := range []string{"1772087922", "-2070047203", "-1252041730", "-1508987379", "-1913056903"} {
		rule := dsl.Rule{
			ID:       "fp-test-bad-icon",
			Product:  "Acme Portal",
			Category: "web-app",
			Protocol: "http",
			CPE:      "cpe:2.3:a:acme:portal:${version}:*:*:*:*:*:*:*",
			Matchers: []dsl.Matcher{{Field: "icon_hash", Equals: []string{badHash}}},
		}
		v := gate.Evaluate(rule, wfn, nil)
		if v.Passed {
			t.Errorf("expected generic/hijack icon_hash %s to be rejected by FP gate", badHash)
		}
	}
}

func TestCPEGenProvenanceSelfSampleNoBoostSearchRepoForksVersionRegexAndUsage(t *testing.T) {
	// 1. VersionRegex without capture group must be rejected; with capture group passes.
	gate, err := NewNegativeCorpusGate("", 0.001)
	if err != nil {
		t.Fatalf("NewNegativeCorpusGate: %v", err)
	}
	wfn, _ := cpe.Parse("cpe:2.3:a:acme:superapp:*:*:*:*:*:*:*:*")
	baseRule := dsl.Rule{
		ID:           "fp-acme-superapp",
		Product:      "Acme SuperApp",
		Category:     "web-app",
		Protocol:     "http",
		CPE:          "cpe:2.3:a:acme:superapp:${version}:*:*:*:*:*:*:*",
		Matchers:     []dsl.Matcher{{Field: "headers", Contains: []string{"x-acme-superapp:"}}},
		VersionRegex: `[0-9]+\.[0-9]+`, // missing capture group!
	}
	if v := gate.Evaluate(baseRule, wfn, nil); v.Passed {
		t.Fatalf("expected VersionRegex without capture group to fail gate, got %+v", v)
	}
	baseRule.VersionRegex = `X-Acme-SuperApp:\s*([0-9]+\.[0-9]+)`

	// 2. LLM self-synthesized PositiveSample must NOT earn +10 QualityScore or PositiveHit=true.
	pos := &schema.AssetRecord{
		Protocol: "http",
		HTTP:     &schema.HTTPInfo{StatusCode: 200, Headers: map[string]string{"X-Acme-SuperApp": "2.4"}},
	}
	vReal := gate.EvaluateCandidate(&MinedCandidate{Rule: baseRule, PositiveSample: pos, SampleSource: "independent_holdout", IndependentHoldout: true}, wfn)
	vUnverified := gate.EvaluateCandidate(&MinedCandidate{Rule: baseRule, PositiveSample: pos}, wfn)
	vSelf := gate.EvaluateCandidate(&MinedCandidate{Rule: baseRule, PositiveSample: pos, SelfSynthesized: true}, wfn)
	if !vReal.Passed || !vReal.PositiveHit || !vReal.IndependentHoldout || vReal.QualityScore != 80 {
		t.Fatalf("independent holdout candidate verdict unexpected: %+v", vReal)
	}
	if vUnverified.Passed || vUnverified.PositiveHit || !vUnverified.SelfCheckHit || vUnverified.IndependentHoldout {
		t.Fatalf("candidate with empty sample_source must fail closed on production gate: %+v", vUnverified)
	}
	if vSelf.Passed || vSelf.PositiveHit || !vSelf.SelfCheckHit || vSelf.QualityScore != 70 {
		t.Fatalf("self-synthesized LLM candidate must NOT pass production gate or receive +10 boost: %+v", vSelf)
	}

	// 3. GitHubMiner.searchRepo must skip forks, archived repos, and unrelated owners.
	ghAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{"full_name": "acme/superapp-fork", "name": "superapp", "stargazers_count": 500, "fork": true, "archived": false},
				{"full_name": "acme/superapp-old", "name": "superapp", "stargazers_count": 400, "fork": false, "archived": true},
				{"full_name": "randomuser/superapp", "name": "superapp", "stargazers_count": 300, "fork": false, "archived": false},
				{"full_name": "acme/superapp", "name": "superapp", "stargazers_count": 120, "fork": false, "archived": false},
			},
		})
	}))
	defer ghAPI.Close()
	gm := NewGitHubMiner(nil, true)
	gm.APIBaseURL = ghAPI.URL
	gotRepo, err := gm.searchRepo(context.Background(), CPEProduct{WFN: wfn, Title: "Acme SuperApp"})
	if err != nil || gotRepo != "acme/superapp" {
		t.Fatalf("searchRepo expected acme/superapp (skipping fork/archived/unrelated), got %q err=%v", gotRepo, err)
	}

	// 4. LLMMiner populates EvidenceTier/Provenance and accumulates token usage metrics.
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"message": map[string]string{
					"content": `{"fingerprintable":true,"product_name":"Acme SuperApp","category":"web-app","protocol":"http","condition":"or","confidence":84,"version_regex":"X-Acme-SuperApp:\\s*([0-9]+\\.[0-9]+)","matchers":[{"field":"headers","contains":["x-acme-superapp:"]}],"positive_sample":{"headers":{"X-Acme-SuperApp":"2.4"}}}`,
				},
			}},
			"usage": map[string]any{
				"prompt_tokens":           420,
				"completion_tokens":       115,
				"prompt_cache_hit_tokens": 300,
			},
		})
	}))
	defer llmSrv.Close()
	lm := NewLLMMiner(LLMConfig{Provider: "openai", BaseURL: llmSrv.URL, APIKey: "sk-test", Model: "test-model"})
	cand, err := lm.Mine(context.Background(), CPEProduct{
		Key: wfn.VendorProductKey(), CPE: wfn.String(), WFN: wfn, Title: "Acme SuperApp", Category: "web-app", Protocol: "http",
	}, "", nil)
	if err != nil || cand == nil {
		t.Fatalf("LLMMiner.Mine: cand=%v err=%v", cand, err)
	}
	if !cand.SelfSynthesized || cand.Rule.EvidenceTier != "llm-candidate" || cand.Rule.Provenance != "llm:openai/test-model" {
		t.Fatalf("unexpected LLM candidate provenance: self=%v tier=%q prov=%q", cand.SelfSynthesized, cand.Rule.EvidenceTier, cand.Rule.Provenance)
	}
	pt, ct, cached := lm.Usage()
	if pt != 420 || ct != 115 || cached != 300 {
		t.Fatalf("unexpected LLM token usage: prompt=%d completion=%d cached=%d", pt, ct, cached)
	}
}
