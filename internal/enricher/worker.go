package enricher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/internal/prober/version"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/certlint"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/geoip"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/metrics"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/risk"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/storage"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/vuln"
)

// Worker consumes AssetRecords using a concurrent worker pool, enriches them via
// GeoIP + CFS DSL + Active Version + CPE/CVE + TLS linting + Risk + Asset Drift, and persists them.
type Worker struct {
	bus       transport.Bus
	store     storage.Store
	dsl       *dsl.Engine
	geo       *geoip.Enricher
	activeVer *version.ActiveExtractor
	middlebox *MiddleboxFilter
	verifier  *vuln.SafeVerifier
	vantageID string
	workers   int
}

// NewWorker creates an enricher worker with a default 8-goroutine worker pool.
func NewWorker(bus transport.Bus, store storage.Store, engine *dsl.Engine) *Worker {
	return &Worker{
		bus:       bus,
		store:     store,
		dsl:       engine,
		geo:       geoip.NewDefaultEnricher(),
		activeVer: version.NewActiveExtractor(1500 * time.Millisecond),
		middlebox: NewMiddleboxFilter(),
		workers:   8,
	}
}

// SetVantageID tags every enriched AssetRecord with the multi-vantage scanner location ID.
func (w *Worker) SetVantageID(id string) {
	w.vantageID = strings.TrimSpace(id)
}

// SetSafeVerifier enables opt-in read-only exposure posture checks (and optional compliance sidecar).
func (w *Worker) SetSafeVerifier(v *vuln.SafeVerifier) {
	w.verifier = v
}

// SetGeoEnricher replaces the GeoIP enricher (e.g., after loading MaxMind City/ASN MMDB files).
func (w *Worker) SetGeoEnricher(g *geoip.Enricher) {
	if g != nil {
		w.geo = g
	}
}

// SetWorkers configures the concurrent enrichment worker pool size.
func (w *Worker) SetWorkers(n int) {
	if n > 0 {
		w.workers = n
	}
}

// Run processes TopicScanProbed concurrently until closed or ctx is cancelled.
// On a durable DeliveryBus (e.g. NATS JetStream), deliveries are Acked ONLY after storage persistence
// succeeds, and Naked for redelivery if SaveAsset/SaveEvent fails transiently.
func (w *Worker) Run(ctx context.Context) error {
	n := w.workers
	if n <= 0 {
		n = 8
	}
	if db, ok := w.bus.(transport.DeliveryBus); ok {
		dch, err := db.SubscribeDelivery(ctx, transport.TopicScanProbed, 512)
		if err != nil {
			return err
		}
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-ctx.Done():
						for {
							select {
							case pending, ok := <-dch:
								if !ok {
									return
								}
								_ = pending.Nak(0)
							default:
								return
							}
						}
					case deliv, ok := <-dch:
						if !ok {
							return
						}
						rec, ok := deliv.Payload.(*schema.AssetRecord)
						if !ok || rec == nil {
							_ = deliv.Ack()
							continue
						}
						err := w.enrichAndSave(ctx, rec)
						if ctx.Err() != nil {
							_ = deliv.Nak(0)
							return
						}
						if err != nil {
							fmt.Fprintf(os.Stderr, "[enricher] persist %s failed (naking for redelivery): %v\n", rec.Key(), err)
							_ = deliv.Nak(2 * time.Second)
							continue
						}
						_ = deliv.Ack()
					}
				}
			}()
		}
		wg.Wait()
		return ctx.Err()
	}

	ch, err := w.bus.Subscribe(transport.TopicScanProbed, 512)
	if err != nil {
		return err
	}
	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case msg, ok := <-ch:
					if !ok {
						return
					}
					rec, ok := msg.(*schema.AssetRecord)
					if !ok || rec == nil {
						continue
					}
					if err := w.enrichAndSave(ctx, rec); err != nil {
						errMu.Lock()
						if firstErr == nil {
							firstErr = err
						}
						errMu.Unlock()
					}
				}
			}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return firstErr
}

func (w *Worker) enrichAndSave(ctx context.Context, rec *schema.AssetRecord) error {
	if w.vantageID != "" && rec.VantageID == "" {
		rec.VantageID = w.vantageID
	}
	// 1. IP Intelligence (GeoIP / ASN / Cloud / CDN / Private-vs-Public).
	if w.geo != nil && rec.Geo == nil {
		rec.Geo = w.geo.Lookup(rec.IP)
		if rec.Geo != nil && rec.Geo.IsCDN {
			rec.Tags = appendUnique(rec.Tags, "cdn")
		}
	}

	// 2. CFS fingerprint & version extraction (preserving any fingerprints already extracted by ProbeEngine).
	if w.dsl != nil {
		dslMatches := w.dsl.Match(rec)
		rec.Fingerprints = mergeFingerprints(rec.Fingerprints, dslMatches)
		if w.activeVer != nil {
			w.activeVer.Enrich(ctx, rec)
		}
	}
	for _, fp := range rec.Fingerprints {
		rec.Tags = appendUnique(rec.Tags, fp.Tags...)
	}
	if len(rec.Fingerprints) > 0 || rec.TCP != nil || rec.SMB != nil || rec.ICS != nil {
		rec.CPEs, rec.Vulns = vuln.Enrich(rec)
		for _, v := range rec.Vulns {
			rec.Tags = appendUnique(rec.Tags, "cve:"+v.CVE)
			if v.KEV {
				rec.Tags = appendUnique(rec.Tags, "kev")
			}
		}
	}
	// 2.5 Public Internet noise, honeypot (Cowrie/Conpot/Elasticpot), /24 middlebox filter, CDN/WAF/ICS/ICP tagging.
	ClassifyInternetNoise(rec)
	if w.middlebox != nil {
		w.middlebox.Observe(rec)
	}
	if rec.IsJunkPage {
		rec.Tags = appendUnique(rec.Tags, "junk_page")
	}
	// 2.6 Optional read-only exposure posture verification (--safe-verify / --verifier-endpoint).
	if w.verifier != nil {
		if checks := w.verifier.Verify(ctx, rec); len(checks) > 0 {
			if rec.Metadata == nil {
				rec.Metadata = make(map[string]string)
			}
			ids := make([]string, 0, len(checks))
			evidences := make([]string, 0, len(checks))
			for _, ch := range checks {
				ids = append(ids, ch.CheckID)
				evidences = append(evidences, ch.CheckID+": "+ch.Evidence)
				rec.Tags = appendUnique(rec.Tags, "verified:"+ch.CheckID)
			}
			rec.Metadata["verified_checks"] = strings.Join(ids, ",")
			rec.Metadata["verified_evidence"] = strings.Join(evidences, " | ")
		}
	}

	// Use the asset's ProbedAt timestamp when available so redelivered records generate
	// identical deterministic EventIDs across storage retries.
	observedAt := rec.ProbedAt.UTC()
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}

	// 3. Certificate & TLS compliance linting (Web PKI / CABForum / RFC 5280).
	var events []*schema.AssetEvent
	if rec.TLS != nil {
		certlint.Audit(rec.TLS)
		if len(rec.TLS.LintErrors) > 0 {
			events = append(events, &schema.AssetEvent{
				EventType:  "cert_lint_error",
				Severity:   "high",
				AssetKey:   rec.Key(),
				IP:         rec.IP,
				Port:       rec.Port,
				Protocol:   rec.Protocol,
				Detail:     fmt.Sprintf("TLS/X.509 lint errors: %s", strings.Join(rec.TLS.LintErrors, ", ")),
				ObservedAt: observedAt,
			})
		} else if !rec.TLS.NotAfter.IsZero() && rec.TLS.ExpiringDays >= 0 && rec.TLS.ExpiringDays <= 30 {
			events = append(events, &schema.AssetEvent{
				EventType:  "cert_expiring",
				Severity:   "medium",
				AssetKey:   rec.Key(),
				IP:         rec.IP,
				Port:       rec.Port,
				Protocol:   rec.Protocol,
				Detail:     fmt.Sprintf("X.509 certificate expires in %d days", rec.TLS.ExpiringDays),
				ObservedAt: observedAt,
			})
		}
	}

	// 4. Automated security exposure & risk scoring (aligned with Risk.Level == "high" at >= 60).
	rec.Risk = risk.Evaluate(rec)
	if rec.Risk != nil && rec.Risk.Score >= 60 {
		rec.Tags = appendUnique(rec.Tags, "risk:"+rec.Risk.Level)
		events = append(events, &schema.AssetEvent{
			EventType:  "high_risk_exposure",
			Severity:   rec.Risk.Level,
			AssetKey:   rec.Key(),
			IP:         rec.IP,
			Port:       rec.Port,
			Protocol:   rec.Protocol,
			Detail:     fmt.Sprintf("risk_score=%d findings=%v", rec.Risk.Score, rec.Risk.Findings),
			ObservedAt: observedAt,
		})
	}

	// 5. Strip internal multi-stage dedup metadata before computing final state hash and persisting.
	rec.Fingerprints = schema.StripInternalFingerprintMetadata(rec.Fingerprints)
	rec.StateHash = rec.ComputeStateHash()
	if w.store != nil {
		prevHash, exists, err := w.store.GetLastStateHash(ctx, rec.Key())
		if err == nil {
			if !exists {
				events = append(events, &schema.AssetEvent{
					EventType:  "asset_discovered",
					AssetKey:   rec.Key(),
					IP:         rec.IP,
					Port:       rec.Port,
					Protocol:   rec.Protocol,
					Detail:     fmt.Sprintf("new service %s on %s:%d", rec.Protocol, rec.IP, rec.Port),
					ObservedAt: observedAt,
				})
			} else if prevHash != rec.StateHash {
				detail := fmt.Sprintf("state changed %s -> %s", prevHash, rec.StateHash)
				if ss, ok := w.store.(storage.SnapshotStore); ok {
					if prevRec, found, serr := ss.GetLastRecord(ctx, rec.Key()); serr == nil && found {
						if diffs := storage.DiffAssets(prevRec, rec); len(diffs) > 0 {
							detail = storage.FormatDiffSummary(diffs)
						}
					}
				}
				events = append(events, &schema.AssetEvent{
					EventType:  "asset_changed",
					AssetKey:   rec.Key(),
					IP:         rec.IP,
					Port:       rec.Port,
					Protocol:   rec.Protocol,
					Detail:     detail,
					ObservedAt: observedAt,
				})
			}
		}
		confirmedStore, isConfirmed := w.store.(storage.ConfirmedStore)
		flushStore := func() error {
			if cf, ok := w.store.(storage.ContextFlusher); ok {
				return cf.Flush(ctx)
			}
			if sf, ok := w.store.(storage.SimpleFlusher); ok {
				return sf.Flush()
			}
			return nil
		}
		recordPersistFail := func(err error) {
			if storage.IsPermanent(err) {
				metrics.Default.RecordTaskPermanentFailed(rec.TaskID, 1)
			} else {
				metrics.Default.RecordTaskRedelivered(rec.TaskID, 1)
			}
		}
		metrics.Default.RecordTaskBuffered(rec.TaskID, 1)
		// BU-02 / BU-03: Persist, flush, and publish derived drift/compliance events BEFORE calling SaveAsset
		// (which advances lastStateHash). If event persistence, event flush (e.g. 400 mapping error), or
		// downstream event publish fails, redelivery still sees the previous state hash and retries cleanly!
		if len(events) > 0 {
			for _, ev := range events {
				if ev.Tenant == "" && rec.Tenant != "" {
					ev.Tenant = rec.Tenant
				}
				ev.EnsureEventID()
				var err error
				if isConfirmed {
					err = confirmedStore.SaveEventConfirmed(ctx, ev)
				} else {
					err = w.store.SaveEvent(ctx, ev)
				}
				if err != nil {
					recordPersistFail(err)
					return err
				}
				metrics.Default.EnricherDriftEvent.Add(1)
			}
			if !isConfirmed {
				if ferr := flushStore(); ferr != nil {
					recordPersistFail(ferr)
					return ferr
				}
			}
			metrics.Default.RecordTaskEvents(rec.TaskID, uint64(len(events)), 0)
			if w.bus != nil {
				for _, ev := range events {
					if perr := w.bus.Publish(ctx, transport.TopicAssetEvents, ev); perr != nil {
						if ctx.Err() == nil && !errors.Is(perr, transport.ErrTopicClosed) {
							metrics.Default.RecordTaskRedelivered(rec.TaskID, 1)
							return perr
						}
						continue
					}
					metrics.Default.RecordTaskEvents(rec.TaskID, 0, 1)
				}
			}
		}
		var saveErr error
		if isConfirmed {
			saveErr = confirmedStore.SaveAssetConfirmed(ctx, rec)
		} else {
			saveErr = w.store.SaveAsset(ctx, rec)
		}
		if saveErr != nil {
			recordPersistFail(saveErr)
			return saveErr
		}
		metrics.Default.EnricherSaved.Add(1)
		// Flush asset persistence before acknowledging durable bus delivery.
		if !isConfirmed {
			if ferr := flushStore(); ferr != nil {
				recordPersistFail(ferr)
				return ferr
			}
		}
		metrics.Default.RecordTaskPersisted(rec.TaskID, 1)
	}
	return nil
}

func mergeFingerprints(existing, added []schema.FingerprintMatch) []schema.FingerprintMatch {
	if len(existing) == 0 {
		return dsl.DeduplicateMatches(added)
	}
	if len(added) == 0 {
		return dsl.DeduplicateMatches(existing)
	}
	// DS-05: Share DSL's two-pass, order-independent CPE-part-aware deduplication across stages
	// so generic part-less evidence never merges or leaks versions into ambiguous CPE parts.
	combined := make([]schema.FingerprintMatch, 0, len(added)+len(existing))
	combined = append(combined, added...)
	combined = append(combined, existing...)
	return dsl.DeduplicateMatches(combined)
}

func appendUnique(dst []string, items ...string) []string {
	seen := make(map[string]bool, len(dst))
	for _, s := range dst {
		seen[s] = true
	}
	for _, item := range items {
		if item != "" && !seen[item] {
			seen[item] = true
			dst = append(dst, item)
		}
	}
	return dst
}
