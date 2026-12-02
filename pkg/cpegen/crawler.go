package cpegen

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/vuln"
)

// CrawlConfig orchestrates the complete Scheme B automated CPE fingerprint factory:
// Stage 1 (Funnel + optional existing rule backfill) -> Stage 2A (GitHub/Raw) ->
// Stage 2B (Docker loopback sandbox) -> Stage 2C (Vertex/OpenAI tiered LLM) ->
// Stage 3 (Negative Corpus Gate) -> Resumable atomic JSONL output.
type CrawlConfig struct {
	Funnel         FunnelConfig
	GitHubTokens   []string
	GitHubSearch   bool
	EnableDocker   bool
	DockerWorkers  int
	LLM            LLMConfig
	NegCorpusPath  string
	MaxFPRate      float64
	OutPath        string // passed rules appended as CFS JSONL (e.g. templates/fingerprints/cpe_auto.jsonl)
	DraftsPath     string // rejected/low-confidence drafts isolated here
	StatePath      string // JSONL checkpoint for seamless resume after Ctrl+C / network drops
	BackfillFPPath string // optional existing JSONL pack (e.g. templates/fingerprints/oss_community.jsonl) to enrich with CPE
	Workers        int
	DryRun         bool
	Logf           func(format string, args ...any)
}

// CheckpointEntry records the final disposition of a single CPEProduct key in StatePath.
type CheckpointEntry struct {
	Key       string   `json:"key"`
	CPE              string   `json:"cpe"`
	Status           string   `json:"status"` // "passed" | "draft" | "none" | "error"
	Stage            string   `json:"stage,omitempty"`
	Model            string   `json:"model,omitempty"`
	PromptVersion    string   `json:"prompt_version,omitempty"` // CG-12
	InputTokens      int64    `json:"input_tokens,omitempty"`   // CG-12
	OutputTokens     int64    `json:"output_tokens,omitempty"`  // CG-12
	EstimatedCostUSD float64  `json:"estimated_cost_usd,omitempty"` // CG-12
	SampleSource     string   `json:"sample_source,omitempty"`  // CG-13
	RuleID           string   `json:"rule_id,omitempty"`
	Notes            []string `json:"notes,omitempty"`
	Timestamp        string   `json:"timestamp"`
}

// DraftRecord wraps a gate-rejected rule with its full diagnostic verdict for optional offline review.
type DraftRecord struct {
	CPE     string      `json:"cpe"`
	Stage   string      `json:"stage"`
	Model   string      `json:"model,omitempty"`
	Rule    dsl.Rule    `json:"rule"`
	Verdict GateVerdict `json:"verdict"`
}

// CrawlReport summarizes a completed (or gracefully interrupted) batch crawl run.
type CrawlReport struct {
	TotalCandidates     int           `json:"total_candidates"`
	ResumedSkipped      int           `json:"resumed_skipped"`
	Processed           int           `json:"processed"`
	Passed              int           `json:"passed"`
	PassedGitHub        int           `json:"passed_github"`
	PassedDocker        int           `json:"passed_docker"`
	PassedLLM           int           `json:"passed_llm"`
	PassedUpgrade       int           `json:"passed_llm_upgrade"`
	Drafts              int           `json:"drafts"`
	NoEvidence          int           `json:"no_evidence"`
	Errors              int           `json:"errors"`
	BackfilledRules     int           `json:"backfilled_rules"`
	LLMPromptTokens     int64         `json:"llm_prompt_tokens,omitempty"`
	LLMCompletionTokens int64         `json:"llm_completion_tokens,omitempty"`
	LLMCachedTokens     int64         `json:"llm_cached_tokens,omitempty"`
	Duration            time.Duration `json:"duration"`
}

// RunCrawlPipeline executes the full resumable Scheme B pipeline.
func RunCrawlPipeline(ctx context.Context, cfg CrawlConfig, existingEng *dsl.Engine) (*CrawlReport, error) {
	t0 := time.Now()
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 8
	}
	if cfg.DockerWorkers <= 0 {
		cfg.DockerWorkers = 3
	}
	cfg.Funnel.Logf = logf

	// Stage 1: Collect & rank network-exposable CPE candidates + CPE dictionary.
	candidates, cpeDict, err := CollectCandidates(ctx, cfg.Funnel, existingEng)
	if err != nil {
		return nil, fmt.Errorf("stage 1 funnel: %w", err)
	}

	report := &CrawlReport{TotalCandidates: len(candidates)}

	// Optional CPE 2.3 backfill into existing community fingerprint JSONL pack.
	if strings.TrimSpace(cfg.BackfillFPPath) != "" && len(cpeDict) > 0 && !cfg.DryRun {
		total, enriched, berr := vuln.BackfillFingerprintsWithCPE(cfg.BackfillFPPath, cfg.BackfillFPPath, cpeDict)
		if berr != nil {
			logf("[crawler] warn: CPE backfill on %s failed: %v", cfg.BackfillFPPath, berr)
		} else {
			report.BackfilledRules = enriched
			logf("[crawler] CPE 2.3 backfill on %s: enriched %d/%d rules (dict=%d)", cfg.BackfillFPPath, enriched, total, len(cpeDict))
		}
	}

	// Load checkpoint resume state + already-emitted rule IDs to guarantee idempotency.
	doneKeys := loadCheckpointKeys(cfg.StatePath)
	seenRuleIDs := loadExistingRuleIDs(cfg.OutPath)

	var pending []CPEProduct
	for _, c := range candidates {
		if doneKeys[c.Key] {
			report.ResumedSkipped++
			continue
		}
		pending = append(pending, c)
	}
	logf("[crawler] candidates=%d | resumed_skipped=%d | pending=%d", len(candidates), report.ResumedSkipped, len(pending))
	if len(pending) == 0 {
		report.Duration = time.Since(t0)
		return report, nil
	}

	// Stage 3 Gate setup (built-in 36 generic specimens + optional user negative corpus JSONL).
	gate, err := NewNegativeCorpusGate(cfg.NegCorpusPath, cfg.MaxFPRate)
	if err != nil {
		return nil, fmt.Errorf("init negative corpus gate: %w", err)
	}
	logf("[crawler] negative corpus gate initialized (%d specimens, max_fp_rate=%.4f)", gate.Size(), gate.maxFPRate)

	// Stage 2A / 2B / 2C miners.
	ghMiner := NewGitHubMiner(cfg.GitHubTokens, cfg.GitHubSearch)
	var dockerMiner *DockerMiner
	var dockerSem chan struct{}
	if cfg.EnableDocker {
		dm := NewDockerMiner()
		if err := dm.CheckAvailable(ctx); err != nil {
			logf("[crawler] warn: --enable-docker requested but %v (skipping stage 2B)", err)
		} else {
			dockerMiner = dm
			dockerSem = make(chan struct{}, cfg.DockerWorkers)
			logf("[crawler] stage 2B Docker loopback sandbox active (docker_workers=%d, mem=%s)", cfg.DockerWorkers, dm.MemoryLimit)
		}
	}
	llmMiner := NewLLMMiner(cfg.LLM)
	if llmMiner.Enabled() {
		logf("[crawler] stage 2C LLM miner active (provider=%s, model=%s, upgrade=%s)",
			llmMiner.Provider(), llmMiner.PrimaryModel(), llmMiner.UpgradeModel())
	}

	// Open append-only output files unless dry-run.
	var outFile, draftFile, stateFile *os.File
	if !cfg.DryRun {
		if cfg.OutPath != "" {
			if err := os.MkdirAll(filepath.Dir(cfg.OutPath), 0o755); err != nil {
				return nil, err
			}
			outFile, err = os.OpenFile(cfg.OutPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if err != nil {
				return nil, err
			}
			defer func() { _ = outFile.Close() }()
		}
		if cfg.DraftsPath != "" {
			if err := os.MkdirAll(filepath.Dir(cfg.DraftsPath), 0o755); err != nil {
				return nil, err
			}
			draftFile, err = os.OpenFile(cfg.DraftsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if err != nil {
				return nil, err
			}
			defer func() { _ = draftFile.Close() }()
		}
		if cfg.StatePath != "" {
			if err := os.MkdirAll(filepath.Dir(cfg.StatePath), 0o755); err != nil {
				return nil, err
			}
			stateFile, err = os.OpenFile(cfg.StatePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if err != nil {
				return nil, err
			}
			defer func() { _ = stateFile.Close() }()
		}
	}

	var (
		writeMu        sync.Mutex
		tripLogOnce    sync.Once
		processedCnt   atomic.Int64
		passedCnt     atomic.Int64
		passedGH      atomic.Int64
		passedDocker  atomic.Int64
		passedLLM     atomic.Int64
		passedUpgrade atomic.Int64
		draftsCnt     atomic.Int64
		noEvCnt       atomic.Int64
		errCnt        atomic.Int64
	)

	// Periodic progress reporter.
	progDone := make(chan struct{})
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-progDone:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				done := processedCnt.Load()
				elapsed := time.Since(t0).Seconds()
				rate := 0.0
				eta := "?"
				if elapsed > 0 && done > 0 {
					rate = float64(done) / elapsed * 60.0
					rem := float64(len(pending)-int(done)) / (float64(done) / elapsed)
					if rem >= 0 {
						eta = (time.Duration(rem) * time.Second).Round(time.Second).String()
					}
				}
				logf("[progress] %d/%d (%.1f/min, ETA %s) | passed=%d (gh=%d docker=%d llm=%d upg=%d) | drafts=%d | none=%d | err=%d",
					done, len(pending), rate, eta,
					passedCnt.Load(), passedGH.Load(), passedDocker.Load(), passedLLM.Load(), passedUpgrade.Load(),
					draftsCnt.Load(), noEvCnt.Load(), errCnt.Load())
			}
		}
	}()

	jobs := make(chan CPEProduct)
	var wg sync.WaitGroup
	workers := cfg.Workers
	if workers > len(pending) {
		workers = len(pending)
	}

	processOne := func(prod CPEProduct) {
		var (
			bestCand    *MinedCandidate
			bestVerdict GateVerdict
			lastErr     error
		)

		tryCandidate := func(cand *MinedCandidate) bool {
			if cand == nil {
				return false
			}
			v := gate.EvaluateCandidate(cand, prod.WFN)
			// Preserve a stronger deterministic/self-checked candidate instead of letting a weaker
			// fallback stage overwrite it.
			shouldReplace := bestCand == nil ||
				(v.Passed && !bestVerdict.Passed) ||
				(v.Passed == bestVerdict.Passed && v.SelfCheckHit && !bestVerdict.SelfCheckHit) ||
				(v.Passed == bestVerdict.Passed && v.SelfCheckHit == bestVerdict.SelfCheckHit && v.QualityScore > bestVerdict.QualityScore)
			if shouldReplace {
				bestCand = cand
				bestVerdict = v
			}
			return v.Passed
		}

		// Stage 2A: GitHub / Raw deterministic static artifact mining (highest precision, zero scan).
		if cand, err := ghMiner.Mine(ctx, prod); err != nil {
			lastErr = err
		} else if cand != nil {
			if tryCandidate(cand) {
				goto commit
			}
		}

		// Stage 2B: Docker ephemeral loopback container live prober (opt-in).
		if dockerMiner != nil && ctx.Err() == nil {
			select {
			case dockerSem <- struct{}{}:
				cand, err := dockerMiner.Mine(ctx, prod)
				<-dockerSem
				if err != nil {
					lastErr = err
				} else if cand != nil && tryCandidate(cand) {
					goto commit
				}
			case <-ctx.Done():
				return
			}
		}

		// Stage 2C: Dual-protocol LLM synthesis (Vertex AI Express / OpenAI / DeepSeek) + frontier upgrade on rejection.
		if llmMiner.Enabled() && ctx.Err() == nil {
			cand, err := llmMiner.Mine(ctx, prod, "", nil)
			if err != nil {
				lastErr = err
				if errors.Is(err, ErrLLMFatal) {
					tripLogOnce.Do(func() {
						logf("[crawler] LLM CIRCUIT BREAKER TRIPPED (stopping further Stage 2C calls): %v", err)
					})
				}
			} else if cand != nil {
				if tryCandidate(cand) {
					goto commit
				}
				// Tiered escalation: retry ONCE with frontier upgrade model (e.g. deepseek-v4-pro / gemini-4-argon)
				// for KEV/high-CVSS products whose primary draft failed the FP gate.
				if llmMiner.UpgradeModel() != "" && (prod.KEVCount > 0 || prod.MaxCVSS >= 8.0) && llmMiner.Enabled() && ctx.Err() == nil {
					if upgCand, uerr := llmMiner.Mine(ctx, prod, llmMiner.UpgradeModel(), bestVerdict.RejectionNote); uerr == nil && upgCand != nil {
						if tryCandidate(upgCand) {
							goto commit
						}
					} else if errors.Is(uerr, ErrLLMFatal) {
						tripLogOnce.Do(func() {
							logf("[crawler] LLM CIRCUIT BREAKER TRIPPED (stopping further Stage 2C calls): %v", uerr)
						})
					}
				}
			}
		}

	commit:
		if ctx.Err() != nil && bestCand == nil {
			return
		}
		processedCnt.Add(1)
		cp := CheckpointEntry{
			Key:       prod.Key,
			CPE:       prod.CPE,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		}

		writeMu.Lock()
		defer writeMu.Unlock()

		if bestCand != nil && bestVerdict.Passed {
			if seenRuleIDs[bestCand.Rule.ID] {
				cp.Status = "existing"
				cp.RuleID = bestCand.Rule.ID
				cp.Notes = []string{"duplicate rule_id " + bestCand.Rule.ID}
			} else {
				if outFile != nil {
					b, merr := json.Marshal(bestCand.Rule)
					if merr != nil {
						errCnt.Add(1)
						cp.Status = "error"
						cp.Notes = []string{"marshal rule: " + merr.Error()}
						return
					}
					if _, werr := outFile.Write(append(b, '\n')); werr != nil {
						// Never count or checkpoint a rule whose output write failed.
						errCnt.Add(1)
						cp.Status = "error"
						cp.Notes = []string{"write outFile: " + werr.Error()}
						return
					}
				}
				seenRuleIDs[bestCand.Rule.ID] = true
				passedCnt.Add(1)
				switch bestCand.Stage {
				case "github":
					passedGH.Add(1)
				case "docker":
					passedDocker.Add(1)
				case "llm":
					passedLLM.Add(1)
				case "llm_upgrade":
					passedUpgrade.Add(1)
				}
				cp.Status = "passed"
				cp.Stage = bestCand.Stage
				cp.Model = bestCand.ModelUsed
				cp.PromptVersion = bestCand.PromptVersion
				cp.InputTokens = bestCand.InputTokens
				cp.OutputTokens = bestCand.OutputTokens
				cp.EstimatedCostUSD = bestCand.EstimatedCostUSD
				cp.SampleSource = bestVerdict.SampleSource
				cp.RuleID = bestCand.Rule.ID
				cp.Notes = bestCand.EvidenceNotes
			}
		} else if bestCand != nil {
			if draftFile != nil {
				dr := DraftRecord{
					CPE:     prod.CPE,
					Stage:   bestCand.Stage,
					Model:   bestCand.ModelUsed,
					Rule:    bestCand.Rule,
					Verdict: bestVerdict,
				}
				if b, merr := json.Marshal(dr); merr == nil {
					if _, werr := draftFile.Write(append(b, '\n')); werr != nil {
						errCnt.Add(1)
						cp.Status = "error"
						cp.Notes = []string{"write draftFile: " + werr.Error()}
						return
					}
				}
			}
			draftsCnt.Add(1)
			cp.Status = "draft"
			cp.Stage = bestCand.Stage
			cp.Model = bestCand.ModelUsed
			cp.PromptVersion = bestCand.PromptVersion
			cp.InputTokens = bestCand.InputTokens
			cp.OutputTokens = bestCand.OutputTokens
			cp.EstimatedCostUSD = bestCand.EstimatedCostUSD
			cp.SampleSource = bestVerdict.SampleSource
			cp.Notes = bestVerdict.RejectionNote
		} else if lastErr != nil {
			errCnt.Add(1)
			cp.Status = "error"
			cp.Notes = []string{lastErr.Error()}
		} else {
			noEvCnt.Add(1)
			cp.Status = "none"
		}

		if stateFile != nil && cp.Status != "error" {
			// Do not permanently mark transient API errors as done so next resume retries them!
			if b, merr := json.Marshal(cp); merr == nil {
				if _, werr := stateFile.Write(append(b, '\n')); werr != nil {
					errCnt.Add(1)
				}
			}
		}
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for prod := range jobs {
				if ctx.Err() != nil {
					return
				}
				processOne(prod)
			}
		}()
	}

feedLoop:
	for _, prod := range pending {
		select {
		case <-ctx.Done():
			break feedLoop
		case jobs <- prod:
		}
	}
	close(jobs)
	wg.Wait()
	close(progDone)

	report.Processed = int(processedCnt.Load())
	report.Passed = int(passedCnt.Load())
	report.PassedGitHub = int(passedGH.Load())
	report.PassedDocker = int(passedDocker.Load())
	report.PassedLLM = int(passedLLM.Load())
	report.PassedUpgrade = int(passedUpgrade.Load())
	report.Drafts = int(draftsCnt.Load())
	report.NoEvidence = int(noEvCnt.Load())
	report.LLMPromptTokens, report.LLMCompletionTokens, report.LLMCachedTokens = llmMiner.Usage()
	report.Errors = int(errCnt.Load())
	report.Duration = time.Since(t0)
	return report, nil
}

func loadCheckpointKeys(path string) map[string]bool {
	res := make(map[string]bool)
	if strings.TrimSpace(path) == "" {
		return res
	}
	f, err := os.Open(path)
	if err != nil {
		return res
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var cp CheckpointEntry
		if err := json.Unmarshal(sc.Bytes(), &cp); err == nil && cp.Key != "" && cp.Status != "error" {
			res[cp.Key] = true
		}
	}
	return res
}

func loadExistingRuleIDs(path string) map[string]bool {
	res := make(map[string]bool)
	if strings.TrimSpace(path) == "" {
		return res
	}
	f, err := os.Open(path)
	if err != nil {
		return res
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var r struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(sc.Bytes(), &r); err == nil && r.ID != "" {
			res[r.ID] = true
		}
	}
	return res
}
