// Package prober orchestrates Stage A LZR protocol pre-classification / fake-port circuit breaking
// and Stage B stateful protocol grabbing (Go plugins + declarative YAML probes + SAN vhost & Alt-Svc QUIC).
package prober

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/internal/prober/lzr"
	"github.com/cyberspace-scanner/cyberspace-scanner/internal/prober/plugins"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/metrics"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
)

const maxSANVHostReprobes = 3

var reAltSvcH3Port = regexp.MustCompile(`(?i)\bh3(?:-\d+)?=":(\d{1,5})"`)

// Config configures the Stage A + Stage B prober worker.
type Config struct {
	Workers            int
	ProbeTimeout       time.Duration
	MaxOpenPortsPerIP  int
	ProbeEngine        *dsl.ProbeEngine
	ScreenshotEndpoint string
	Exclude            *netengine.ExcludeList
	AllowAltSvcAnyPort bool // if false (default), Alt-Svc h3 only probes UDP on the same port as hit.Port
	AllowAltSvcUDP     bool // if false (default), Alt-Svc h3 UDP probes only run when the task authorized UDP
}

// Worker consumes DiscoveryHits, runs LZR classification + StatefulProbes + YAML Probes, and emits AssetRecords.
type Worker struct {
	bus            transport.Bus
	cfg            Config
	classifier     *lzr.Classifier
	registry       *plugins.Registry
	probeEngine    *dsl.ProbeEngine
	cancelMu       sync.RWMutex
	cancelledTasks map[string]struct{}
	activeCancels  map[string]map[*context.CancelFunc]struct{}
}

// CancelTask marks taskID cancelled so both queued/incoming hits AND currently in-flight probes
// for that distributed task are aborted immediately without publishing records (CT-05).
func (w *Worker) CancelTask(taskID string) {
	if taskID == "" {
		return
	}
	w.cancelMu.Lock()
	if w.cancelledTasks == nil {
		w.cancelledTasks = make(map[string]struct{})
	}
	if len(w.cancelledTasks) >= 10000 {
		w.cancelledTasks = make(map[string]struct{})
	}
	w.cancelledTasks[taskID] = struct{}{}
	active := w.activeCancels[taskID]
	delete(w.activeCancels, taskID)
	w.cancelMu.Unlock()

	for fn := range active {
		if fn != nil && *fn != nil {
			(*fn)()
		}
	}
}

func (w *Worker) attachTaskCancel(ctx context.Context, taskID string) (context.Context, func(), bool) {
	if taskID == "" {
		return ctx, func() {}, true
	}
	w.cancelMu.Lock()
	if _, cancelled := w.cancelledTasks[taskID]; cancelled {
		w.cancelMu.Unlock()
		return nil, func() {}, false
	}
	hitCtx, cancel := context.WithCancel(ctx)
	if w.activeCancels == nil {
		w.activeCancels = make(map[string]map[*context.CancelFunc]struct{})
	}
	if w.activeCancels[taskID] == nil {
		w.activeCancels[taskID] = make(map[*context.CancelFunc]struct{})
	}
	fnPtr := &cancel
	w.activeCancels[taskID][fnPtr] = struct{}{}
	w.cancelMu.Unlock()

	release := func() {
		cancel()
		w.cancelMu.Lock()
		if set := w.activeCancels[taskID]; set != nil {
			delete(set, fnPtr)
			if len(set) == 0 {
				delete(w.activeCancels, taskID)
			}
		}
		w.cancelMu.Unlock()
	}
	return hitCtx, release, true
}

func (w *Worker) isTaskCancelled(taskID string) bool {
	if taskID == "" {
		return false
	}
	w.cancelMu.RLock()
	_, ok := w.cancelledTasks[taskID]
	w.cancelMu.RUnlock()
	return ok
}

func (w *Worker) startCancelListener(ctx context.Context) func() {
	lctx, lcancel := context.WithCancel(ctx)
	if w.bus == nil {
		return lcancel
	}
	ch, err := w.bus.Subscribe(transport.TopicScanCancel, 64)
	if err != nil {
		return lcancel
	}
	go func() {
		for {
			select {
			case <-lctx.Done():
				return
			case msg, ok := <-ch:
				if !ok {
					return
				}
				if cb, ok := msg.(*schema.CancelBroadcast); ok && cb != nil {
					w.CancelTask(cb.TaskID)
				}
			}
		}
	}()
	return lcancel
}

// NewWorker creates a new prober worker.
func NewWorker(bus transport.Bus, cfg Config) *Worker {
	if cfg.Workers <= 0 {
		cfg.Workers = 32
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = 3 * time.Second
	}
	lzrTimeout := cfg.ProbeTimeout / 4
	if lzrTimeout < 250*time.Millisecond {
		lzrTimeout = 250 * time.Millisecond
	}
	if lzrTimeout > 1500*time.Millisecond {
		lzrTimeout = 1500 * time.Millisecond
	}
	return &Worker{
		bus:         bus,
		cfg:         cfg,
		classifier:  lzr.NewClassifier(cfg.MaxOpenPortsPerIP, lzrTimeout),
		registry:    plugins.NewDefaultRegistry(),
		probeEngine: cfg.ProbeEngine,
	}
}

// Run consumes TopicScanDiscovered until closed or ctx is cancelled.
// On a durable DeliveryBus (e.g. NATS JetStream), deliveries are Acked only after downstream publish
// succeeds, receive InProgress() heartbeats for slow probes (>20s), and are Naked on transient failures.
func (w *Worker) Run(ctx context.Context) error {
	stopCancel := w.startCancelListener(ctx)
	defer stopCancel()

	if db, ok := w.bus.(transport.DeliveryBus); ok {
		dch, err := db.SubscribeDelivery(ctx, transport.TopicScanDiscovered, 512)
		if err != nil {
			return err
		}
		var wg sync.WaitGroup
		for i := 0; i < w.cfg.Workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-ctx.Done():
						return
					case deliv, ok := <-dch:
						if !ok {
							return
						}
						hit, ok := deliv.Payload.(*schema.DiscoveryHit)
						if !ok || hit == nil {
							_ = deliv.Ack()
							continue
						}
						// Extend AckWait periodically if a slow probe exceeds 20s (zero goroutine overhead for fast hits).
						stopHB := startDeliveryHeartbeat(deliv, 20*time.Second)
						perr := w.safeHandleHit(ctx, hit)
						stopHB()
						if ctx.Err() != nil {
							_ = deliv.Nak(0)
							return
						}
						if perr != nil {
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

	ch, err := w.bus.Subscribe(transport.TopicScanDiscovered, 512)
	if err != nil {
		return err
	}

	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)
	for i := 0; i < w.cfg.Workers; i++ {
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
					hit, ok := msg.(*schema.DiscoveryHit)
					if !ok || hit == nil {
						continue
					}
					if err := w.safeHandleHit(ctx, hit); err != nil {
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

func (w *Worker) publishProbed(ctx context.Context, rec *schema.AssetRecord) error {
	if rec == nil || ctx.Err() != nil || w.isTaskCancelled(rec.TaskID) {
		return nil
	}
	if err := w.bus.Publish(ctx, transport.TopicScanProbed, rec); err != nil {
		if ctx.Err() == nil && !errors.Is(err, transport.ErrTopicClosed) {
			if n := metrics.Default.BusPublishErrors.Add(1); n == 1 || n%1000 == 0 {
				fmt.Fprintf(os.Stderr, "[prober] publish asset %s:%d failed (#%d): %v\n", rec.IP, rec.Port, n, err)
			}
		}
		return err
	}
	return nil
}

func (w *Worker) safeHandleHit(ctx context.Context, hit *schema.DiscoveryHit) (retErr error) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "[prober] recovered panic probing %s:%d: %v\n", hit.IP, hit.Port, r)
			// PR-01: Never return nil after a plugin panic (which would cause broker ACK with zero records).
			retErr = fmt.Errorf("prober panic probing %s:%d: %v", hit.IP, hit.Port, r)
		}
	}()
	return w.handleHit(ctx, hit)
}

// attachHitTCP copies passive SYN-ACK TCP fingerprint metadata (p0f/JA4TS) and tenant ownership
// from a DiscoveryHit onto rec, and marks tiny-window TCP tarpits as honeypots.
func attachHitTCP(rec *schema.AssetRecord, hit *schema.DiscoveryHit) {
	if rec == nil || hit == nil {
		return
	}
	if rec.Tenant == "" && hit.Tenant != "" {
		rec.Tenant = hit.Tenant
	}
	if hit.TCP == nil {
		return
	}
	tcpCopy := *hit.TCP
	rec.TCP = &tcpCopy
	if tcpCopy.IsTarpit {
		rec.IsHoneypot = true
		if rec.HoneypotReason == "" {
			rec.HoneypotReason = "tcp_tiny_window_tarpit"
		}
	}
}

func (w *Worker) handleHit(ctx context.Context, hit *schema.DiscoveryHit) error {
	if hit == nil {
		return nil
	}
	hitCtx, release, ok := w.attachTaskCancel(ctx, hit.TaskID)
	if !ok {
		return nil
	}
	defer release()
	ctx = hitCtx
	// Defense-in-depth scope enforcement: reject excluded IPs from both worker config and task-level policy (CT-03).
	if w.cfg.Exclude != nil && w.cfg.Exclude.ContainsString(hit.IP) {
		metrics.Default.DiscoveryExcluded.Add(1)
		return nil
	}
	if len(hit.Exclude) > 0 {
		taskExcl, err := netengine.NewExcludeList(hit.Exclude)
		if err != nil {
			// Fail closed: never probe an endpoint whose task-level exclusion policy failed to parse.
			fmt.Fprintf(os.Stderr, "[prober] rejecting hit %s:%d due to invalid task exclude policy: %v\n", hit.IP, hit.Port, err)
			metrics.Default.DiscoveryExcluded.Add(1)
			return nil
		}
		if taskExcl.ContainsString(hit.IP) {
			metrics.Default.DiscoveryExcluded.Add(1)
			return nil
		}
	}
	// Stateless UDP hits: route QUIC into Stage B TLS-in-QUIC stateful decryption (for X.509 cert + q13 JA4S),
	// pass classified single-packet UDP hits directly to enricher, and NEVER dispatch unclassified UDP hits
	// into TCP-only probes such as generic (PR-02).
	if hit.Transport == "udp" {
		if hit.ProtocolHint == "quic" {
			if qprobe, ok := w.registry.Get("quic"); ok {
				snis := []string{""}
				if len(hit.SNIs) > 0 {
					snis = hit.SNIs
				}
				var firstErr error
				for _, sni := range snis {
					rec, err := qprobe.Grab(ctx, plugins.Target{
						TaskID:        hit.TaskID,
						IP:            hit.IP,
						Port:          hit.Port,
						SNI:           sni,
						InitialBanner: hit.InitialBanner,
						Timeout:       w.cfg.ProbeTimeout,
					})
					if err != nil || rec == nil {
						meta := map[string]string{"probe_stage": "quic_deep_probe_fallback"}
						if err != nil {
							meta["probe_error"] = err.Error()
						}
						rec = &schema.AssetRecord{
							TaskID:    hit.TaskID,
							Tenant:    hit.Tenant,
							IP:        hit.IP,
							Port:      hit.Port,
							Transport: "udp",
							Protocol:  "quic",
							SNI:       sni,
							Banner:    string(hit.InitialBanner),
							Tags:      []string{"http3", "quic"},
							Metadata:  meta,
							ProbedAt:  time.Now().UTC(),
						}
					}
					attachHitTCP(rec, hit)
					metrics.Default.ProberCompleted.Add(1)
					if perr := w.publishProbed(ctx, rec); perr != nil && firstErr == nil {
						firstErr = perr
					}
				}
				return firstErr
			}
		}
		if hit.ProtocolHint != "" {
			rec := &schema.AssetRecord{
				TaskID:    hit.TaskID,
				IP:        hit.IP,
				Port:      hit.Port,
				Transport: "udp",
				Protocol:  hit.ProtocolHint,
				Banner:    string(hit.InitialBanner),
				ProbedAt:  time.Now().UTC(),
			}
			attachHitTCP(rec, hit)
			metrics.Default.ProberCompleted.Add(1)
			return w.publishProbed(ctx, rec)
		}
		// Unclassified UDP hit: try only UDP-capable YAML probes; never dial TCP-only plugins.
		if w.probeEngine != nil {
			if yrec, matched := w.probeEngine.ExecuteForPort(ctx, hit.TaskID, hit.IP, hit.Port, "udp", w.cfg.ProbeTimeout); matched && yrec != nil {
				attachHitTCP(yrec, hit)
				metrics.Default.ProberYAMLHits.Add(1)
				metrics.Default.ProberCompleted.Add(1)
				return w.publishProbed(ctx, yrec)
			}
		}
		rec := &schema.AssetRecord{
			TaskID:    hit.TaskID,
			IP:        hit.IP,
			Port:      hit.Port,
			Transport: "udp",
			Protocol:  "unknown",
			Banner:    string(hit.InitialBanner),
			Metadata:  map[string]string{"probe_stage": "udp_unclassified"},
			ProbedAt:  time.Now().UTC(),
		}
		attachHitTCP(rec, hit)
		metrics.Default.ProberCompleted.Add(1)
		return w.publishProbed(ctx, rec)
	}

	// Stage A: Fake-port / SYN-Proxy circuit breaker (scoped per task + deduplicated per port + honors task MaxOpenPortsPerIP).
	if w.classifier.RecordOpenPortForTargetWithLimit(hit.TaskID, hit.IP, hit.Port, hit.MaxOpenPortsPerIP) {
		metrics.Default.ProberLZRFake.Add(1)
		rec := &schema.AssetRecord{
			TaskID:      hit.TaskID,
			IP:          hit.IP,
			Port:        hit.Port,
			Transport:   hit.Transport,
			Protocol:    "suspect_fake",
			Banner:      string(hit.InitialBanner),
			SuspectFake: true,
			Tags:        []string{"firewall_proxy_suspect"},
			ProbedAt:    time.Now().UTC(),
		}
		attachHitTCP(rec, hit)
		metrics.Default.ProberCompleted.Add(1)
		return w.publishProbed(ctx, rec)
	}

	// Stage A: LZR fast protocol pre-classification.
	protoHint := hit.ProtocolHint
	initialBanner := hit.InitialBanner
	if protoHint == "" && hit.Transport == "tcp" {
		addr := net.JoinHostPort(hit.IP, fmt.Sprintf("%d", hit.Port))
		res := w.classifier.PreClassify(ctx, addr, hit.Port)
		protoHint = res.ProtocolHint
		if len(res.InitialBanner) > 0 {
			initialBanner = res.InitialBanner
		}
		if protoHint == "" && len(initialBanner) == 0 {
			switch hit.Port {
			case 8000:
				protoHint = "jdwp"
			case 9000:
				protoHint = "fastcgi"
			}
		}
	}

	// Stage B1: Try declarative YAML probe templates (port-matched first, then non-standard fallback).
	if protoHint == "" && w.probeEngine != nil {
		if rec, matched := w.probeEngine.ExecuteForPort(ctx, hit.TaskID, hit.IP, hit.Port, hit.Transport, w.cfg.ProbeTimeout); matched {
			attachHitTCP(rec, hit)
			metrics.Default.ProberYAMLHits.Add(1)
			metrics.Default.ProberCompleted.Add(1)
			return w.publishProbed(ctx, rec)
		}
		if len(initialBanner) == 0 {
			if rec, matched := w.probeEngine.ExecuteFallback(ctx, hit.TaskID, hit.IP, hit.Port, hit.Transport, w.cfg.ProbeTimeout, 6); matched {
				attachHitTCP(rec, hit)
				metrics.Default.ProberYAMLHits.Add(1)
				metrics.Default.ProberCompleted.Add(1)
				return w.publishProbed(ctx, rec)
			}
		}
	}

	ambiguous220 := protoHint == "" && (bytes.HasPrefix(initialBanner, []byte("220 ")) || bytes.HasPrefix(initialBanner, []byte("220-")))
	if ambiguous220 {
		// LZ-02: Ambiguous 220 greeting (e.g. "220 ftp.example.test ready" on a non-standard port);
		// let live SMTP EHLO/HELO and FTP NOOP/SYST probes arbitrate instead of guessing from hostname text.
		protoHint = "smtp"
	}
	if protoHint == "" {
		protoHint = "generic"
	}

	probe, ok := w.registry.Get(protoHint)
	if !ok {
		probe, _ = w.registry.Get("generic")
	}

	// Stage B: SNI/Host-aware multi-host probing for HTTP, HTTPS, and TLS.
	snis := []string{""}
	if (protoHint == "https" || protoHint == "http" || protoHint == "tls") && len(hit.SNIs) > 0 {
		snis = hit.SNIs
	}
	probedSNIs := make(map[string]bool, len(snis)+maxSANVHostReprobes)
	for _, s := range snis {
		probedSNIs[strings.ToLower(s)] = true
	}

	var sanCandidates []string
	var altSvcH3Ports []uint16
	var firstPubErr error

	probeSingle := func(sni string, allowSANHarvest bool) {
		if ctx.Err() != nil || w.isTaskCancelled(hit.TaskID) {
			return
		}
		target := plugins.Target{
			TaskID:             hit.TaskID,
			IP:                 hit.IP,
			Port:               hit.Port,
			SNI:                sni,
			InitialBanner:      initialBanner,
			Timeout:            w.cfg.ProbeTimeout,
			ScreenshotEndpoint: w.cfg.ScreenshotEndpoint,
		}
		rec, err := probe.Grab(ctx, target)
		if ctx.Err() != nil || w.isTaskCancelled(hit.TaskID) {
			return
		}

		// Auto-upgrade HTTP -> HTTPS when a server replies 400 "plain HTTP request was sent to HTTPS port".
		if err == nil && rec != nil && protoHint == "http" && rec.HTTP != nil && rec.HTTP.StatusCode == 400 {
			lb := strings.ToLower(rec.HTTP.BodyPreview)
			if strings.Contains(lb, "sent to https port") || strings.Contains(lb, "speaking plain http to an ssl") {
				if httpsProbe, ok := w.registry.Get("https"); ok {
					if upgraded, uerr := httpsProbe.Grab(ctx, target); uerr == nil && upgraded != nil {
						rec = upgraded
					}
				}
			}
		}

		// Upgrade client-first generic TLS (no server-first banner such as SMTPS/IMAPS/FTPS) to HTTPS when HTTP over TLS succeeds.
		if err == nil && rec != nil && protoHint == "tls" && strings.TrimSpace(rec.Banner) == "" {
			if httpsProbe, ok := w.registry.Get("https"); ok {
				if upgraded, uerr := httpsProbe.Grab(ctx, target); uerr == nil && upgraded != nil && upgraded.HTTP != nil && upgraded.HTTP.StatusCode > 0 {
					rec = upgraded
				}
			}
		}

		if err != nil {
			switch protoHint {
			case "https":
				if httpProbe, ok := w.registry.Get("http"); ok {
					rec, err = httpProbe.Grab(ctx, target)
				}
				// Preserve non-HTTP TLS services running on 443/8443/6443 instead of dropping them to "unknown".
				if err != nil {
					if tlsProbe, ok := w.registry.Get("tls"); ok {
						rec, err = tlsProbe.Grab(ctx, target)
					}
				}
			case "http":
				if httpsProbe, ok := w.registry.Get("https"); ok {
					rec, err = httpsProbe.Grab(ctx, target)
				}
			case "smtp":
				if ftpProbe, ok := w.registry.Get("ftp"); ok {
					rec, err = ftpProbe.Grab(ctx, target)
				}
				if err != nil {
					if ambiguous220 {
						if genericProbe, ok := w.registry.Get("generic"); ok {
							rec, err = genericProbe.Grab(ctx, target)
						}
					} else {
						if httpProbe, ok := w.registry.Get("http"); ok {
							rec, err = httpProbe.Grab(ctx, target)
						}
						if err != nil {
							if httpsProbe, ok := w.registry.Get("https"); ok {
								rec, err = httpsProbe.Grab(ctx, target)
							}
						}
					}
				}
			case "ftp":
				if smtpProbe, ok := w.registry.Get("smtp"); ok {
					rec, err = smtpProbe.Grab(ctx, target)
				}
				if err != nil {
					if httpProbe, ok := w.registry.Get("http"); ok {
						rec, err = httpProbe.Grab(ctx, target)
					}
					if err != nil {
						if httpsProbe, ok := w.registry.Get("https"); ok {
							rec, err = httpsProbe.Grab(ctx, target)
						}
					}
				}
			default:
				if protoHint != "generic" {
					if httpProbe, ok := w.registry.Get("http"); ok {
						rec, err = httpProbe.Grab(ctx, target)
					}
					if err != nil {
						if httpsProbe, ok := w.registry.Get("https"); ok {
							rec, err = httpsProbe.Grab(ctx, target)
						}
					}
				}
			}
			if err != nil {
				rec = &schema.AssetRecord{
					TaskID:    hit.TaskID,
					Tenant:    hit.Tenant,
					IP:        hit.IP,
					Port:      hit.Port,
					Transport: hit.Transport,
					Protocol:  "unknown",
					SNI:       sni,
					Banner:    string(initialBanner),
					Metadata: map[string]string{
						"probe_stage":   "stage_b",
						"protocol_hint": protoHint,
						"probe_error":   err.Error(),
					},
					ProbedAt: time.Now().UTC(),
				}
			}
		}

		// Harvest non-wildcard DNS SANs from an IP-only HTTPS/TLS probe for bounded same-IP vhost discovery.
		if allowSANHarvest && sni == "" && rec != nil && rec.TLS != nil && (rec.Protocol == "https" || rec.Protocol == "tls") {
			for _, san := range rec.TLS.SANs {
				if len(sanCandidates) >= maxSANVHostReprobes {
					break
				}
				if h := sanitizeSANForVHost(san); h != "" && !probedSNIs[h] {
					probedSNIs[h] = true
					sanCandidates = append(sanCandidates, h)
				}
			}
		}

		// Harvest Alt-Svc: h3=":port" advertisement for opportunistic QUIC/HTTP3 discovery.
		// Only follow up over UDP when UDP is authorized (hit.AllowUDP || w.cfg.AllowAltSvcUDP),
		// and by default restrict to the same port so untrusted headers cannot expand task scope.
		if allowSANHarvest && (hit.AllowUDP || w.cfg.AllowAltSvcUDP) && rec != nil && rec.HTTP != nil {
			if altSvc := rec.HTTP.Headers["alt-svc"]; altSvc != "" {
				if m := reAltSvcH3Port.FindStringSubmatch(altSvc); len(m) > 1 {
					if pNum, perr := strconv.Atoi(m[1]); perr == nil && pNum > 0 && pNum <= 65535 {
						uPort := uint16(pNum)
						if w.cfg.AllowAltSvcAnyPort || uPort == hit.Port {
							altSvcH3Ports = append(altSvcH3Ports, uPort)
						}
					}
				}
			}
		}

		if rec != nil && rec.Tenant == "" && hit.Tenant != "" {
			rec.Tenant = hit.Tenant
		}
		attachHitTCP(rec, hit)
		metrics.Default.ProberCompleted.Add(1)
		if perr := w.publishProbed(ctx, rec); perr != nil && firstPubErr == nil {
			firstPubErr = perr
		}
	}

	for _, sni := range snis {
		probeSingle(sni, true)
	}

	// Bounded SAN -> SNI virtual-host re-probing (at most 3 distinct hostnames on same IP:Port).
	for _, sanHost := range sanCandidates {
		if ctx.Err() != nil {
			break
		}
		probeSingle(sanHost, false)
	}

	// Opportunistic Alt-Svc: h3 -> QUIC/HTTP3 UDP probe (bounded to 1 port per hit).
	if len(altSvcH3Ports) > 0 && ctx.Err() == nil {
		if qprobe, ok := w.registry.Get("quic"); ok {
			h3SNI := ""
			if len(snis) > 0 && snis[0] != "" {
				h3SNI = snis[0]
			} else if len(sanCandidates) > 0 {
				h3SNI = sanCandidates[0]
			}
			qTimeout := w.cfg.ProbeTimeout
			if qTimeout > 1500*time.Millisecond {
				qTimeout = 1500 * time.Millisecond
			}
			if qrec, qerr := qprobe.Grab(ctx, plugins.Target{
				TaskID:  hit.TaskID,
				IP:      hit.IP,
				Port:    altSvcH3Ports[0],
				SNI:     h3SNI,
				Timeout: qTimeout,
			}); qerr == nil && qrec != nil {
				attachHitTCP(qrec, hit)
				metrics.Default.ProberCompleted.Add(1)
				if perr := w.publishProbed(ctx, qrec); perr != nil && firstPubErr == nil {
					firstPubErr = perr
				}
			}
		}
	}
	return firstPubErr
}

// startDeliveryHeartbeat lazily extends JetStream/Kafka AckWait every interval while a slow
// probe is running, without spawning a goroutine for fast probes that finish before the first tick.
func startDeliveryHeartbeat(deliv *transport.Delivery, interval time.Duration) func() {
	var (
		mu      sync.Mutex
		stopped bool
		timer   *time.Timer
	)
	var schedule func()
	schedule = func() {
		timer = time.AfterFunc(interval, func() {
			mu.Lock()
			if stopped {
				mu.Unlock()
				return
			}
			mu.Unlock()
			_ = deliv.InProgress()
			mu.Lock()
			if !stopped {
				schedule()
			}
			mu.Unlock()
		})
	}
	schedule()
	return func() {
		mu.Lock()
		stopped = true
		if timer != nil {
			timer.Stop()
		}
		mu.Unlock()
	}
}

// sanitizeSANForVHost normalizes a certificate DNS SAN for bounded same-IP virtual-host re-probing,
// rejecting wildcards, raw IPs, malformed hostnames, and private/internal/reserved suffixes.
func sanitizeSANForVHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" || strings.HasPrefix(h, "*.") || strings.ContainsAny(h, " /:@*") || !strings.Contains(h, ".") {
		return ""
	}
	if net.ParseIP(h) != nil {
		return ""
	}
	for _, bad := range []string{"localhost", ".local", ".internal", ".lan", ".home", ".arpa", ".invalid", ".example", ".nip.io", ".sslip.io", ".xip.io", ".lvh.me"} {
		if h == bad || strings.HasSuffix(h, bad) {
			return ""
		}
	}
	return h
}
