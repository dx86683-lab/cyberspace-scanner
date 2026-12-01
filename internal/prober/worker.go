// Package prober orchestrates Stage A LZR protocol pre-classification / fake-port circuit breaking
// and Stage B stateful protocol grabbing (Go plugins + declarative YAML probes + SAN vhost & Alt-Svc QUIC).
package prober

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/internal/prober/lzr"
	"github.com/cyberspace-scanner/cyberspace-scanner/internal/prober/plugins"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/metrics"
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
}

// Worker consumes DiscoveryHits, runs LZR classification + StatefulProbes + YAML Probes, and emits AssetRecords.
type Worker struct {
	bus         transport.Bus
	cfg         Config
	classifier  *lzr.Classifier
	registry    *plugins.Registry
	probeEngine *dsl.ProbeEngine
}

// NewWorker creates a new prober worker.
func NewWorker(bus transport.Bus, cfg Config) *Worker {
	if cfg.Workers <= 0 {
		cfg.Workers = 32
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = 3 * time.Second
	}
	return &Worker{
		bus:         bus,
		cfg:         cfg,
		classifier:  lzr.NewClassifier(cfg.MaxOpenPortsPerIP, 450*time.Millisecond),
		registry:    plugins.NewDefaultRegistry(),
		probeEngine: cfg.ProbeEngine,
	}
}

// Run consumes TopicScanDiscovered until closed or ctx is cancelled.
func (w *Worker) Run(ctx context.Context) error {
	ch, err := w.bus.Subscribe(transport.TopicScanDiscovered, 512)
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
				case msg, ok := <-ch:
					if !ok {
						return
					}
					hit, ok := msg.(*schema.DiscoveryHit)
					if !ok || hit == nil {
						continue
					}
					w.handleHit(ctx, hit)
				}
			}
		}()
	}

	wg.Wait()
	return ctx.Err()
}

// attachHitTCP copies passive SYN-ACK TCP fingerprint metadata (p0f/JA4TS) from a DiscoveryHit
// onto rec and marks tiny-window TCP tarpits as honeypots to suppress downstream risk false positives.
func attachHitTCP(rec *schema.AssetRecord, hit *schema.DiscoveryHit) {
	if rec == nil || hit == nil || hit.TCP == nil {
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

func (w *Worker) handleHit(ctx context.Context, hit *schema.DiscoveryHit) {
	// Stateless UDP hits: route QUIC into Stage B TLS-in-QUIC stateful decryption (for X.509 cert + q13 JA4S),
	// and pass all other classified single-packet UDP hits directly to the enricher.
	if hit.Transport == "udp" && hit.ProtocolHint != "" {
		if hit.ProtocolHint == "quic" {
			if qprobe, ok := w.registry.Get("quic"); ok {
				snis := []string{""}
				if len(hit.SNIs) > 0 {
					snis = hit.SNIs
				}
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
						rec = &schema.AssetRecord{
							TaskID:    hit.TaskID,
							IP:        hit.IP,
							Port:      hit.Port,
							Transport: "udp",
							Protocol:  "quic",
							SNI:       sni,
							Banner:    string(hit.InitialBanner),
							Tags:      []string{"http3", "quic"},
							ProbedAt:  time.Now().UTC(),
						}
					}
					metrics.Default.ProberCompleted.Add(1)
					_ = w.bus.Publish(ctx, transport.TopicScanProbed, rec)
				}
				return
			}
		}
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
		_ = w.bus.Publish(ctx, transport.TopicScanProbed, rec)
		return
	}

	// Stage A: Fake-port / SYN-Proxy circuit breaker (scoped per task + bounded memory).
	if w.classifier.RecordOpenPortForTask(hit.TaskID, hit.IP) {
		metrics.Default.ProberLZRFake.Add(1)
		rec := &schema.AssetRecord{
			TaskID:      hit.TaskID,
			IP:          hit.IP,
			Port:        hit.Port,
			Transport:   hit.Transport,
			Protocol:    "suspect_fake",
			SuspectFake: true,
			Tags:        []string{"firewall_proxy_suspect"},
			ProbedAt:    time.Now().UTC(),
		}
		attachHitTCP(rec, hit)
		metrics.Default.ProberCompleted.Add(1)
		_ = w.bus.Publish(ctx, transport.TopicScanProbed, rec)
		return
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
			_ = w.bus.Publish(ctx, transport.TopicScanProbed, rec)
			return
		}
		if len(initialBanner) == 0 {
			if rec, matched := w.probeEngine.ExecuteFallback(ctx, hit.TaskID, hit.IP, hit.Port, hit.Transport, w.cfg.ProbeTimeout, 6); matched {
				attachHitTCP(rec, hit)
				metrics.Default.ProberYAMLHits.Add(1)
				metrics.Default.ProberCompleted.Add(1)
				_ = w.bus.Publish(ctx, transport.TopicScanProbed, rec)
				return
			}
		}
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

	probeSingle := func(sni string, allowSANHarvest bool) {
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

		if err != nil {
			switch protoHint {
			case "https":
				if httpProbe, ok := w.registry.Get("http"); ok {
					rec, err = httpProbe.Grab(ctx, target)
				}
			case "http":
				if httpsProbe, ok := w.registry.Get("https"); ok {
					rec, err = httpsProbe.Grab(ctx, target)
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
					IP:        hit.IP,
					Port:      hit.Port,
					Transport: hit.Transport,
					Protocol:  "unknown",
					SNI:       sni,
					Banner:    string(initialBanner),
					ProbedAt:  time.Now().UTC(),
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
		if allowSANHarvest && rec != nil && rec.HTTP != nil {
			if altSvc := rec.HTTP.Headers["alt-svc"]; altSvc != "" {
				if m := reAltSvcH3Port.FindStringSubmatch(altSvc); len(m) > 1 {
					if pNum, perr := strconv.Atoi(m[1]); perr == nil && pNum > 0 && pNum <= 65535 {
						altSvcH3Ports = append(altSvcH3Ports, uint16(pNum))
					}
				}
			}
		}

		attachHitTCP(rec, hit)
		metrics.Default.ProberCompleted.Add(1)
		_ = w.bus.Publish(ctx, transport.TopicScanProbed, rec)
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
				metrics.Default.ProberCompleted.Add(1)
				_ = w.bus.Publish(ctx, transport.TopicScanProbed, qrec)
			}
		}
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
	for _, bad := range []string{"localhost", ".local", ".internal", ".lan", ".home", ".arpa", ".invalid", ".example"} {
		if h == bad || strings.HasSuffix(h, bad) {
			return ""
		}
	}
	return h
}
