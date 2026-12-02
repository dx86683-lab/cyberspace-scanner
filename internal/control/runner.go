package control

import (
	"context"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/internal/discovery"
	"github.com/cyberspace-scanner/cyberspace-scanner/internal/enricher"
	"github.com/cyberspace-scanner/cyberspace-scanner/internal/prober"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/geoip"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/storage"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/vuln"
)

// PipelineConfig configures an All-in-One (--role=all) scanning pipeline.
type PipelineConfig struct {
	Engine            string // "connect" | "raw" | "stdin"
	DiscoveryWorkers  int
	ProberWorkers     int
	EnrichWorkers     int
	ConnectTimeout    time.Duration
	ProbeTimeout      time.Duration
	MaxOpenPortsPerIP int
	Exclude           *netengine.ExcludeList
	CheckpointPath    string
	StdinReader       io.Reader
	ProbeEngine        *dsl.ProbeEngine
	DSLEngine          *dsl.Engine
	GeoEnricher        *geoip.Enricher
	Store              storage.Store
	ScreenshotEndpoint string
	VantageID          string
	Retries            int
	IPv6Seeds          []netip.Addr
	IPv6Budget         int
	IPv6AliasCheck     bool
	SafeVerify         bool
	VerifierEndpoint   string
}

// RunAllInOne executes tasks end-to-end across discovery -> prober -> enricher -> storage
// using an in-memory RingBuffer/Channel Bus with graceful ordered draining.
func RunAllInOne(ctx context.Context, cfg PipelineConfig, tasks []*schema.ScanTask) error {
	bus := transport.NewInMemBus(2048)
	defer func() { _ = bus.Close() }()

	// Drain asset events in background so TopicAssetEvents never blocks enricher.
	evCh, _ := bus.Subscribe(transport.TopicAssetEvents, 1024)
	go func() {
		for range evCh {
		}
	}()

	disc := discovery.NewWorker(bus, discovery.Config{
		Engine:         cfg.Engine,
		Workers:        cfg.DiscoveryWorkers,
		ConnectTimeout: cfg.ConnectTimeout,
		Retries:        cfg.Retries,
		Exclude:        cfg.Exclude,
		CheckpointPath: cfg.CheckpointPath,
		StdinReader:    cfg.StdinReader,
		IPv6Seeds:      cfg.IPv6Seeds,
		IPv6Budget:     cfg.IPv6Budget,
		IPv6AliasCheck: cfg.IPv6AliasCheck,
	})
	prb := prober.NewWorker(bus, prober.Config{
		Workers:            cfg.ProberWorkers,
		ProbeTimeout:       cfg.ProbeTimeout,
		MaxOpenPortsPerIP:  cfg.MaxOpenPortsPerIP,
		Exclude:            cfg.Exclude,
		ProbeEngine:        cfg.ProbeEngine,
		ScreenshotEndpoint: cfg.ScreenshotEndpoint,
	})
	enr := enricher.NewWorker(bus, cfg.Store, cfg.DSLEngine)
	if cfg.GeoEnricher != nil {
		enr.SetGeoEnricher(cfg.GeoEnricher)
	}
	if cfg.VantageID != "" {
		enr.SetVantageID(cfg.VantageID)
	}
	if cfg.SafeVerify || cfg.VerifierEndpoint != "" {
		enr.SetSafeVerifier(vuln.NewSafeVerifier(vuln.SafeVerifierConfig{
			EnableBuiltin:   cfg.SafeVerify,
			SidecarEndpoint: cfg.VerifierEndpoint,
			Timeout:         cfg.ProbeTimeout,
		}))
	}
	if cfg.EnrichWorkers > 0 {
		enr.SetWorkers(cfg.EnrichWorkers)
	}

	pipeCtx, pipeCancel := context.WithCancel(ctx)
	defer pipeCancel()

	var (
		discWG, probeWG, enrWG    sync.WaitGroup
		discErr, probeErr, enrErr error
		pubErr                    error
	)

	discWG.Add(1)
	go func() {
		defer discWG.Done()
		discErr = disc.Run(pipeCtx)
		if discErr != nil {
			pipeCancel()
		}
	}()

	probeWG.Add(1)
	go func() {
		defer probeWG.Done()
		probeErr = prb.Run(pipeCtx)
		if probeErr != nil {
			pipeCancel()
		}
	}()

	enrWG.Add(1)
	go func() {
		defer enrWG.Done()
		enrErr = enr.Run(pipeCtx)
		if enrErr != nil {
			pipeCancel()
		}
	}()

	for _, t := range tasks {
		if err := bus.Publish(pipeCtx, transport.TopicScanTasks, t); err != nil {
			pubErr = err
			break
		}
	}

	// Ordered graceful shutdown: close each stage's input topic once upstream drains.
	_ = bus.CloseTopic(transport.TopicScanTasks)
	discWG.Wait()

	_ = bus.CloseTopic(transport.TopicScanDiscovered)
	probeWG.Wait()

	_ = bus.CloseTopic(transport.TopicScanProbed)
	enrWG.Wait()

	_ = bus.CloseTopic(transport.TopicAssetEvents)

	for _, err := range []error{pubErr, discErr, probeErr, enrErr, ctx.Err()} {
		if err != nil {
			return err
		}
	}
	return nil
}
