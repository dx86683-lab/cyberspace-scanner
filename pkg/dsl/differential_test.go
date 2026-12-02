package dsl

import (
	"math"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/cpe"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/query"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// naiveMatch evaluates every compiledRule linearly with zero Phase-0/Phase-1 prefiltering,
// serving as a reference oracle for differential testing of Engine.Match().
func naiveMatch(e *Engine, rec *schema.AssetRecord) []string {
	qctx := query.EvalContext{Asset: rec}
	var ids []string
	for i := range e.rules {
		cr := &e.rules[i]
		if cr.rule.Protocol != "" && !protocolMatches(cr.rule.Protocol, rec.Protocol) {
			continue
		}
		if ok, _ := evaluateRule(cr, rec, &qctx); ok {
			ids = append(ids, cr.rule.ID)
		}
	}
	sort.Strings(ids)
	return ids
}

func TestDifferentialEngineVsNaiveInterpreter(t *testing.T) {
	rules := []Rule{
		{ID: "r-any-header", Product: "AnyHdrProd", Protocol: "http", Field: "any", Contains: []string{"X-Unique-Any-Header"}},
		{ID: "r-any-meta", Product: "AnyMetaProd", Protocol: "http", Field: "any", Contains: []string{"SpecialMetaGen"}},
		{ID: "r-any-tls-subj", Product: "AnySubjProd", Protocol: "https", Field: "any", Contains: []string{"CN=unique-device.corp"}},
		{ID: "r-any-tls-iss", Product: "AnyIssProd", Protocol: "https", Field: "any", Contains: []string{"O=Acme Hardware CA"}},
		{ID: "r-singular-header", Product: "SingHdrProd", Protocol: "http", Matchers: []Matcher{{Field: "header", Contains: []string{"X-Singular-Hdr: yes"}}}},
		{ID: "r-hash-contains", Product: "HashSubProd", Protocol: "http", Matchers: []Matcher{{Field: "icon_hash", Contains: []string{"98765"}}}},
		{ID: "r-hash-equals", Product: "HashEqProd", Protocol: "http", Matchers: []Matcher{{Field: "icon_hash", Equals: []string{"-12398765"}}}},
		{ID: "r-and-status-body", Product: "StatusBodyProd", Protocol: "http", Condition: "and", Matchers: []Matcher{
			{Field: "body", StatusCode: 200, Contains: []string{"dashboard-root"}},
			{Field: "server", Contains: []string{"CustomSrv"}},
		}},
		{ID: "r-or-branch", Product: "OrBranchProd", Protocol: "http", Condition: "or", Matchers: []Matcher{
			{Field: "title", Contains: []string{"Alpha Portal"}},
			{Field: "body", Regex: `(?i)beta_v([0-9]+\.[0-9]+)`},
		}},
		{ID: "r-negate", Product: "NegateProd", Protocol: "http", Condition: "and", Matchers: []Matcher{
			{Field: "server", Contains: []string{"CustomSrv"}},
			{Field: "body", Contains: []string{"forbidden-marker"}, Negate: true},
		}},
		{ID: "r-expr", Product: "ExprProd", Protocol: "http", Expr: `server="CustomSrv" && title="Alpha Portal" && !body="blocked"`, CPE: "cpe:2.3:a:acme:expr_prod:${version}:*:*:*:*:*:*:*"},
		{ID: "r-empty-matcher", Product: "EmptyShouldNotMatch", Protocol: "http", Matchers: []Matcher{{Field: "body"}}},
	}

	eng, err := NewEngine(rules)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Verify Rule.Expr is indexed in O(1) cpeVPIndex as well.
	exprWFN, err := cpe.Parse("cpe:2.3:a:acme:expr_prod:*:*:*:*:*:*:*:*")
	if err != nil {
		t.Fatalf("cpe.Parse: %v", err)
	}
	if !eng.HasRuleForCPE(exprWFN) {
		t.Fatal("expected Rule.Expr rule to be indexed in cpeVPIndex")
	}

	assets := []*schema.AssetRecord{
		{
			Protocol: "http",
			HTTP: &schema.HTTPInfo{
				StatusCode:    200,
				Server:        "CustomSrv/2.0",
				Title:         "Alpha Portal",
				MetaGenerator: "SpecialMetaGen 4.2",
				FaviconHash:   "-12398765",
				Headers:       map[string]string{"X-Unique-Any-Header": "1", "X-Singular-Hdr": "yes"},
				BodyPreview:   "<div id='dashboard-root'>ok</div>",
			},
		},
		{
			Protocol: "https",
			HTTP:     &schema.HTTPInfo{StatusCode: 403, BodyPreview: "beta_v3.4 forbidden-marker blocked"},
			TLS:      &schema.TLSInfo{Subject: "CN=unique-device.corp", Issuer: "O=Acme Hardware CA"},
		},
		{
			Protocol: "http",
			HTTP:     &schema.HTTPInfo{StatusCode: 404, BodyPreview: "nothing special"},
		},
	}

	for i, rec := range assets {
		want := naiveMatch(eng, rec)
		gotMatches := eng.Match(rec)
		var got []string
		for _, m := range gotMatches {
			got = append(got, m.RuleID)
		}
		sort.Strings(got)
		if len(got) != len(want) {
			t.Fatalf("asset[%d] differential mismatch:\n  engine=%v\n  naive =%v", i, got, want)
		}
		for k := range want {
			if got[k] != want[k] {
				t.Fatalf("asset[%d] differential mismatch at %d: engine=%v naive=%v", i, k, got, want)
			}
		}
		for _, id := range got {
			if id == "r-empty-matcher" {
				t.Fatalf("asset[%d] matched empty matcher rule", i)
			}
		}
	}
}

func TestExcludesNoMutualAnnihilationAndNoTransitiveKillBySuppressed(t *testing.T) {
	rules := []Rule{
		// Mutual exclusion at identical confidence (85 vs 85): deterministically keep winner (a-rule), NOT empty!
		{ID: "a-rule", Product: "ProdA", Protocol: "http", Confidence: 85, Field: "title", Contains: []string{"Shared"}, Excludes: []string{"ProdB"}},
		{ID: "b-rule", Product: "ProdB", Protocol: "http", Confidence: 85, Field: "title", Contains: []string{"Shared"}, Excludes: []string{"ProdA", "ProdC"}},
		// Transitive chain: ProdA excludes ProdB, ProdB excludes ProdC -> since ProdB is suppressed, ProdC MUST survive!
		{ID: "c-rule", Product: "ProdC", Protocol: "http", Confidence: 80, Field: "title", Contains: []string{"Shared"}},
	}
	eng, err := NewEngine(rules)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	rec := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{Title: "Shared Portal"}}
	matches := eng.Match(rec)
	got := map[string]bool{}
	for _, m := range matches {
		got[m.Product] = true
	}
	if !got["ProdA"] || got["ProdB"] || !got["ProdC"] {
		t.Fatalf("expected ProdA=true ProdB=false ProdC=true, got %+v", got)
	}
}

func TestMatchScratchGenWraparoundAndConcurrency(t *testing.T) {
	eng, err := NewEngine([]Rule{
		{ID: "r1", Product: "P1", Protocol: "http", Field: "title", Contains: []string{"WrapTest"}},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	rec := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{Title: "WrapTest"}}

	// Force gen == math.MaxUint32 wraparound to 0 -> clear(visited) -> 1.
	sc := eng.scratchPool.Get().(*matchScratch)
	sc.gen = math.MaxUint32
	sc.visited[0] = 1
	eng.scratchPool.Put(sc)

	if ms := eng.Match(rec); len(ms) != 1 || ms[0].RuleID != "r1" {
		t.Fatalf("expected match across gen uint32 wraparound, got %+v", ms)
	}

	// Concurrent -race safety stress check.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				if ms := eng.Match(rec); len(ms) != 1 {
					t.Errorf("concurrent match failed: %+v", ms)
				}
			}
		}()
	}
	wg.Wait()
}

func TestAuditDSLScopedFoldPartIdentityAndLoadDir(t *testing.T) {
	// DS-01 / DS-03 / DS-10: CaseSensitive=true + FastPattern + inline (?i) regex MUST preserve
	// exact parity between Match() and MatchBruteForce() on Unicode-folded input ("deſk").
	eng, err := NewEngine([]Rule{{
		ID:       "scoped-fold",
		Product:  "Desk",
		Protocol: "http",
		Matchers: []Matcher{{
			Field:         "body",
			CaseSensitive: true,
			FastPattern:   "desk",
			Regex:         "(?i)desk",
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	rec := &schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{BodyPreview: "welcome to deſk portal"}}
	if opt, naive := len(eng.Match(rec)), len(naiveMatch(eng, rec)); opt != 1 || naive != 1 {
		t.Fatalf("expected Match=%d and naiveMatch=%d to both equal 1", opt, naive)
	}

	// DS-05: Same vendor/product with distinct CPE parts (o vs a) MUST remain separate matches.
	partEng, err := NewEngine([]Rule{
		{ID: "os-part", Product: "Workbench", Vendor: "acme", Protocol: "http", CPE: "cpe:2.3:o:acme:workbench:*:*:*:*:*:*:*:*", Field: "title", Contains: []string{"Workbench"}},
		{ID: "app-part", Product: "Workbench", Vendor: "acme", Protocol: "http", CPE: "cpe:2.3:a:acme:workbench:4.2:*:*:*:*:*:*:*", Field: "title", Contains: []string{"Workbench"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	partMatches := partEng.Match(&schema.AssetRecord{Protocol: "http", HTTP: &schema.HTTPInfo{Title: "Acme Workbench"}})
	if len(partMatches) != 2 {
		t.Fatalf("expected 2 distinct matches for o: vs a: CPE parts, got %+v", partMatches)
	}

	// DS-11: LoadDir MUST reject JSON rules missing required id/product just like LoadRulesPaths.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte(`[{"id":"","product":"NoID","field":"title","contains":["x"]}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(dir); err == nil {
		t.Fatal("expected LoadDir to reject JSON rule missing required id")
	}
}
