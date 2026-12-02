// Command scanner is the unified single-binary entry point for Cyberspace Scanner.
//
// Subcommands:
//   - run:       Execute asset discovery, protocol probing, enrichment, and storage (all-in-one or NATS role).
//   - serve:     Start the embedded strict-CSP Web Console and REST Search/ASM API (lite JSONL or OpenSearch).
//   - vuln-sync: Synchronize CISA KEV, OSV, and NIST NVD 2.0 vulnerability/CPE feeds.
//   - cpe-gen:   Inspect a single CPE 2.3 and synthesize a self-validated CFS YAML fingerprint rule.
//   - cpe-crawl: Run the resumable automated CPE Fingerprint Factory (NVD funnel + GitHub/Docker/LLM + FP Gate).
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/internal/control"
	"github.com/cyberspace-scanner/cyberspace-scanner/internal/discovery"
	"github.com/cyberspace-scanner/cyberspace-scanner/internal/enricher"
	"github.com/cyberspace-scanner/cyberspace-scanner/internal/prober"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/cpegen"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dnsx"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/geoip"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/metrics"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/storage"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/vuln"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	var code int
	switch os.Args[1] {
	case "run":
		code = cmdRun(os.Args[2:])
	case "serve":
		code = cmdServe(os.Args[2:])
	case "vuln-sync":
		code = cmdVulnSync(os.Args[2:])
	case "cpe-gen":
		code = cmdCPEGen(os.Args[2:])
	case "cpe-crawl":
		code = cmdCPECrawl(os.Args[2:])
	default:
		printUsage()
		code = 1
	}
	os.Exit(code)
}

func printUsage() {
	fmt.Fprintf(os.Stderr, "Usage:\n  %s run [flags]        Run cyberspace asset scan (all or distributed role)\n  %s serve [flags]      Start Search API & Web UI (lite or opensearch)\n  %s vuln-sync [flags]  Sync CISA KEV / OSV / NVD 2.0 feeds & backfill CPE 2.3 dictionaries\n  %s cpe-gen [flags]    Lookup CPE 2.3 intelligence and synthesize validated CFS YAML fingerprints\n  %s cpe-crawl [flags]  Automated batch CPE fingerprint factory (NVD/KEV funnel + GitHub/Docker/Vertex-LLM + FP Gate)\n", os.Args[0], os.Args[0], os.Args[0], os.Args[0], os.Args[0])
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	role := fs.String("role", "all", "execution role: all|discovery|prober|enricher|control")
	transportMode := fs.String("transport", "inmem", "bus transport: inmem|nats|kafka")
	natsAddr := fs.String("nats-addr", "127.0.0.1:14222", "NATS server address (when --transport=nats)")
	natsToken := fs.String("nats-token", "", "optional NATS auth token (or NATS_TOKEN env)")
	natsTLS := fs.Bool("nats-tls", false, "enable TLS when connecting to NATS")
	natsJetStream := fs.Bool("nats-jetstream", true, "enable durable NATS JetStream explicit-ACK streams when broker supports -js")
	natsJSRequired := fs.Bool("nats-jetstream-required", true, "fail-closed if NATS broker lacks JetStream (-js) instead of falling back to Core NATS (pass --nats-jetstream=false to opt into Core NATS)")
	natsStream := fs.String("nats-stream", "CYBERSPACE", "JetStream durable stream name for distributed pipeline topics")
	kafkaBrokers := fs.String("kafka-brokers", "127.0.0.1:9092", "comma-separated Kafka/Redpanda broker addresses (when --transport=kafka, or KAFKA_BROKERS env)")
	kafkaGroup := fs.String("kafka-group", "", "Kafka consumer group (defaults to --queue-group or scanner-<role>)")
	kafkaPrefix := fs.String("kafka-topic-prefix", "", "optional Kafka topic prefix (e.g. prod.)")
	kafkaPartitions := fs.Int("kafka-partitions", 12, "partition count for auto-created Kafka pipeline topics")
	kafkaUser := fs.String("kafka-user", "", "optional Kafka SASL username (or KAFKA_USER env)")
	kafkaPass := fs.String("kafka-pass", "", "optional Kafka SASL password (or KAFKA_PASS env)")
	kafkaSASL := fs.String("kafka-sasl", "plain", "Kafka SASL mechanism when --kafka-user is set: plain|scram256|scram512")
	kafkaTLS := fs.Bool("kafka-tls", false, "enable TLS when connecting to Kafka")
	kafkaInsecure := fs.Bool("kafka-insecure", false, "skip TLS certificate verification for Kafka")
	queueGroup := fs.String("queue-group", "", "NATS queue group / JetStream durable consumer prefix (defaults to scanner-<role>)")
	metricsListen := fs.String("metrics-listen", "", "optional HTTP listen address for Prometheus /metrics (e.g. 127.0.0.1:19100)")
	engine := fs.String("engine", "connect", "discovery engine: connect|raw (AF_PACKET SYN)|lzr (userspace stateless TCP LZR)|stdin (ZMap/Masscan pipe)")
	inputFile := fs.String("input-file", "", "optional input file when --engine=stdin (defaults to stdin)")
	profile := fs.String("profile", "intranet", "scan profile: intranet|internet")
	targets := fs.String("targets", "", "comma-separated IPv4/IPv6 targets, CIDRs (up to /0), or ranges")
	exclude := fs.String("exclude", "", "comma-separated IP/CIDR exclusions (IPv4 or IPv6)")
	excludeFile := fs.String("exclude-file", "", "path to file containing excluded IPs/CIDRs (one per line)")
	excludeBogons := fs.Bool("exclude-bogons", false, "exclude IANA bogon/private/loopback/multicast IPv4 prefixes (recommended for /0 Internet scans)")
	checkpointPath := fs.String("checkpoint", "", "path to JSON checkpoint file for resumable BlackRock scanning")
	taskID := fs.String("task-id", "", "optional explicit task ID (stable ID auto-derived when --checkpoint is set)")
	domains := fs.String("domains", "", "comma-separated domains to resolve via DNS and chain into SNI-aware scan")
	ctDomains := fs.String("ct-domains", "", "optional comma-separated root domains to enumerate subdomains from Certificate Transparency logs")
	dnsServers := fs.String("dns-servers", "", "optional comma-separated custom upstream DNS servers for high-concurrency UDP pool (e.g. 223.5.5.5:53,8.8.8.8:53)")
	dnsWildcardFilter := fs.Bool("dns-wildcard-filter", true, "detect and filter wildcard DNS subdomains during domain resolution")
	ptrEnrich := fs.Bool("ptr-enrich", false, "reverse-lookup PTR hostnames on explicit IP targets to enrich SNI")
	ports := fs.String("ports", "top100", "named preset (top100|web|db|ics|udp-all) or comma-separated ports/ranges")
	udp := fs.Bool("udp", false, "pure stateless UDP discovery mode")
	udpPorts := fs.String("udp-ports", "", "optional simultaneous UDP ports or preset (e.g. udp-all) alongside TCP")
	rate := fs.Int("rate", 1000, "target packet/connection rate per second")
	shardID := fs.Uint64("shard-id", 0, "distributed shard index (0-based)")
	shardTotal := fs.Uint64("shard-total", 1, "total number of distributed shards")
	templatesDir := fs.String("templates", "./templates", "path to YAML fingerprint/probe templates directory")
	extraRules := fs.String("extra-rules", "", "optional comma-separated paths to extra CFS JSONL/YAML fingerprint packs")
	excludeSilver := fs.Bool("exclude-silver", true, "skip lower-confidence Silver/LLM/single-icon candidate rules by default (pass --exclude-silver=false to include)")
	geoCity := fs.String("geoip-city", "", "optional path to MaxMind GeoLite2-City.mmdb")
	geoASN := fs.String("geoip-asn", "", "optional path to MaxMind GeoLite2-ASN.mmdb")
	storageMode := fs.String("storage", "lite", "storage backend: lite|opensearch")
	osURL := fs.String("opensearch-url", "http://127.0.0.1:9200", "OpenSearch / Elasticsearch URL (when --storage=opensearch)")
	osUser := fs.String("opensearch-user", "", "OpenSearch username (or OPENSEARCH_USER env)")
	osPass := fs.String("opensearch-pass", "", "OpenSearch password (or OPENSEARCH_PASSWORD env)")
	osInsecure := fs.Bool("opensearch-insecure", false, "skip TLS certificate verification for OpenSearch")
	osHistory := fs.Bool("opensearch-history", true, "dual-write monthly immutable snapshots to cyberspace_assets_history-YYYY.MM")
	osShards := fs.Int("opensearch-shards", 1, "OpenSearch primary shard count for newly created indices")
	osReplicas := fs.Int("opensearch-replicas", 0, "OpenSearch replica shard count for newly created indices")
	output := fs.String("output", "assets.jsonl", "output JSONL file for enriched assets (when --storage=lite)")
	events := fs.String("events", "events.jsonl", "output JSONL file for Asset Drift events (when --storage=lite)")
	dnsOut := fs.String("dns-output", "", "optional JSONL output file for resolved DNS records")
	timeout := fs.Duration("timeout", 2*time.Second, "per-probe timeout")
	maxOpenPorts := fs.Int("max-open-ports", 50, "LZR fake-port circuit breaker threshold per IP")
	screenshotEndpoint := fs.String("screenshot-endpoint", "", "optional external HTTP/Playwright screenshot sidecar URL")
	vulnRules := fs.String("vuln-rules", "", "optional comma-separated external YAML/JSON CVE feed paths")
	safeVerify := fs.Bool("safe-verify", false, "enable opt-in strictly read-only HTTP exposure posture checks (e.g. /metrics, /actuator/health, HSTS)")
	verifierEndpoint := fs.String("verifier-endpoint", "", "optional external compliance verifier sidecar HTTP POST URL")
	retries := fs.Int("retries", 1, "number of discovery transmit passes (set 2 for lossy Internet paths)")
	gpsHistory := fs.String("gps-history", "", "optional historical assets JSONL to train SIGCOMM '22 GPS-Lite 65K port predictor")
	gpsBudget := fs.Int("gps-budget", 5000, "max GPS-predicted (IP, Port) targets to emit when --gps-history is set")
	ipv6SeedsPath := fs.String("ipv6-seeds", "", "optional IPv6 hitlist seed file (one IPv6 per line) for 6Tree/6Hit TGA scanning")
	ipv6Budget := fs.Int("ipv6-budget", 1024, "max generated IPv6 targets when --ipv6-seeds is set")
	ipv6AliasCheck := fs.Bool("ipv6-alias-check", true, "enable Gasser IMC '18 16-probe orthogonal-nibble aliased /64 filter during IPv6 TGA")
	vantageID := fs.String("vantage-id", "", "optional multi-vantage scanner location ID (or SCANNER_VANTAGE_ID env)")
	controlURL := fs.String("control-url", "", "optional Control Plane URL for worker heartbeats (e.g. http://127.0.0.1:8088)")
	controlAPIKey := fs.String("control-api-key", "", "API key for Control Plane worker heartbeats (or SCANNER_API_KEY env)")
	workerID := fs.String("worker-id", "", "unique distributed worker node ID (defaults to hostname-pid)")
	scannerInfoListen := fs.String("scanner-info-listen", "", "optional HTTP listen address serving ethical scanner disclosure & opt-out page")
	scanContactURL := fs.String("scan-contact-url", "", "contact / opt-out URL displayed on ethical scanner info page")
	_ = fs.Parse(args)

	explicitKafkaBrokers := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "kafka-brokers" {
			explicitKafkaBrokers = true
		}
	})

	if *vantageID == "" {
		*vantageID = os.Getenv("SCANNER_VANTAGE_ID")
	}
	if *controlAPIKey == "" {
		*controlAPIKey = os.Getenv("SCANNER_API_KEY")
	}

	if *osUser == "" {
		*osUser = os.Getenv("OPENSEARCH_USER")
	}
	if *osPass == "" {
		*osPass = os.Getenv("OPENSEARCH_PASSWORD")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *metricsListen != "" {
		mux := http.NewServeMux()
		mux.Handle("/metrics", metrics.Default.Handler())
		msrv := &http.Server{
			Addr:              *metricsListen,
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			_ = msrv.ListenAndServe()
		}()
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = msrv.Shutdown(sctx)
		}()
	}

	if *scannerInfoListen != "" {
		infoSrv := startEthicalInfoServer(*scannerInfoListen, *scanContactURL, *vantageID)
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = infoSrv.Shutdown(sctx)
		}()
	}

	excludeList, err := loadExcludes(*exclude, *excludeFile, *excludeBogons)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading excludes: %v\n", err)
		return 1
	}
	var stdinReader io.Reader
	if *engine == "stdin" {
		if *inputFile != "" {
			f, ferr := os.Open(*inputFile)
			if ferr != nil {
				fmt.Fprintf(os.Stderr, "error opening --input-file %s: %v\n", *inputFile, ferr)
				return 1
			}
			defer func() { _ = f.Close() }()
			stdinReader = f
		} else {
			stdinReader = os.Stdin
		}
	}
	dslEngine, probeEngine, err := loadTemplates(*templatesDir, *extraRules, *vulnRules, *excludeSilver)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading templates: %v\n", err)
		return 1
	}
	geoEnr := loadGeoEnricher(*geoCity, *geoASN)
	ipv6Seeds, err := loadIPv6Seeds(*ipv6SeedsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading --ipv6-seeds: %v\n", err)
		return 1
	}
	var gpsPairs []schema.HostPort
	if strings.TrimSpace(*gpsHistory) != "" {
		gpsPairs, err = buildGPSPredictions(*gpsHistory, *gpsBudget)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error training --gps-history: %v\n", err)
			return 1
		}
		fmt.Printf("[gps] trained SIGCOMM '22 GPS-Lite model from %s -> predicted %d ranked (IP,Port) targets\n", *gpsHistory, len(gpsPairs))
	}

	// Distributed role execution over durable Bus (NATS JetStream or pure-Go Kafka/Redpanda).
	if *role != "all" {
		if *transportMode != "nats" && *transportMode != "kafka" {
			fmt.Fprintf(os.Stderr, "error: distributed role %q requires --transport=nats or --transport=kafka\n", *role)
			return 1
		}
		if *controlURL != "" && *role != "control" {
			wid := strings.TrimSpace(*workerID)
			if wid == "" {
				hn, _ := os.Hostname()
				wid = fmt.Sprintf("%s-%s-%d", *role, hn, os.Getpid())
			}
			go runWorkerHeartbeatLoop(ctx, *controlURL, *controlAPIKey, wid, *role, *vantageID, *shardID, *shardTotal)
		}
		qg := *queueGroup
		if qg == "" && *role != "control" {
			qg = "scanner-" + *role
		}
		var (
			bus      transport.Bus
			busMode  string
			busAddr  string
		)
		switch *transportMode {
		case "nats":
			if *natsToken == "" {
				*natsToken = os.Getenv("NATS_TOKEN")
			}
			var jsEnabled bool
			bus, jsEnabled, err = transport.NewNATSOrJetStreamBus(transport.JetStreamConfig{
				NATS: transport.NATSConfig{
					Addr:          *natsAddr,
					QueueGroup:    qg,
					Token:         *natsToken,
					UseTLS:        *natsTLS,
					AutoReconnect: true,
				},
				StreamName:   *natsStream,
				ConsumerName: qg,
			}, *natsJetStream, *natsJSRequired)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error connecting to NATS %s: %v\n", *natsAddr, err)
				return 1
			}
			busAddr = *natsAddr
			busMode = "core-nats"
			if jsEnabled {
				busMode = "jetstream(" + *natsStream + ")"
			}
		case "kafka":
			brokersStr := strings.TrimSpace(*kafkaBrokers)
			if !explicitKafkaBrokers {
				if envB := strings.TrimSpace(os.Getenv("KAFKA_BROKERS")); envB != "" {
					brokersStr = envB
				}
			}
			if *kafkaUser == "" {
				*kafkaUser = os.Getenv("KAFKA_USER")
			}
			if *kafkaPass == "" {
				*kafkaPass = os.Getenv("KAFKA_PASS")
			}
			kg := strings.TrimSpace(*kafkaGroup)
			if kg == "" {
				kg = qg
			}
			if kg == "" {
				kg = "scanner-" + *role
			}
			qg = kg
			bus, err = transport.NewKafkaBus(transport.KafkaConfig{
				Brokers:       parseCSVTrimmed(brokersStr),
				ConsumerGroup: kg,
				TopicPrefix:   strings.TrimSpace(*kafkaPrefix),
				Partitions:    int32(*kafkaPartitions),
				SASLMechanism: *kafkaSASL,
				Username:      *kafkaUser,
				Password:      *kafkaPass,
				UseTLS:        *kafkaTLS,
				SkipTLSVerify: *kafkaInsecure,
			})
			if err != nil {
				fmt.Fprintf(os.Stderr, "error connecting to Kafka %s: %v\n", brokersStr, err)
				return 1
			}
			busAddr = brokersStr
			busMode = "kafka"
		}
		defer func() { _ = bus.Close() }()

		switch *role {
		case "discovery":
			fmt.Printf("[discovery] listening on %s (%s group=%s engine=%s excludes=%d)\n", busAddr, busMode, qg, *engine, excludeList.Count())
			w := discovery.NewWorker(bus, discovery.Config{
				Engine:         *engine,
				ConnectTimeout: *timeout,
				Retries:        *retries,
				Exclude:        excludeList,
				CheckpointPath: *checkpointPath,
				StdinReader:    stdinReader,
				IPv6Seeds:      ipv6Seeds,
				IPv6Budget:     *ipv6Budget,
				IPv6AliasCheck: *ipv6AliasCheck,
			})
			if err := w.Run(ctx); err != nil && ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "[discovery] worker error: %v\n", err)
				return 1
			}
		case "prober":
			fmt.Printf("[prober] listening on %s (%s group=%s yaml_probes=%d)\n", busAddr, busMode, qg, probeEngine.Count())
			w := prober.NewWorker(bus, prober.Config{
				ProbeTimeout:       *timeout,
				MaxOpenPortsPerIP:  *maxOpenPorts,
				ProbeEngine:        probeEngine,
				ScreenshotEndpoint: *screenshotEndpoint,
				Exclude:            excludeList,
			})
			if err := w.Run(ctx); err != nil && ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "[prober] worker error: %v\n", err)
				return 1
			}
		case "enricher":
			store, _, desc, serr := openStore(ctx, *storageMode, *osURL, *osUser, *osPass, *osInsecure, *osHistory, *osShards, *osReplicas, *output, *events)
			if serr != nil {
				fmt.Fprintf(os.Stderr, "error opening store: %v\n", serr)
				return 1
			}
			defer func() { _ = store.Close() }()
			fmt.Printf("[enricher] listening on %s (%s group=%s storage=%s fp_rules=%d)\n", busAddr, busMode, qg, desc, dslEngine.RuleCount())
			w := enricher.NewWorker(bus, store, dslEngine)
			w.SetGeoEnricher(geoEnr)
			if *vantageID != "" {
				w.SetVantageID(*vantageID)
			}
			if *safeVerify || *verifierEndpoint != "" {
				w.SetSafeVerifier(vuln.NewSafeVerifier(vuln.SafeVerifierConfig{
					EnableBuiltin:   *safeVerify,
					SidecarEndpoint: *verifierEndpoint,
					Timeout:         *timeout,
				}))
			}
			if err := w.Run(ctx); err != nil && ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "[enricher] worker error: %v\n", err)
				return 1
			}
		case "control":
			task, terr := buildTask(ctx, taskBuildOpts{
				Engine:            *engine,
				Targets:           *targets,
				Domains:           *domains,
				CTDomains:         *ctDomains,
				DNSServers:        *dnsServers,
				DNSWildcardFilter: *dnsWildcardFilter,
				PTREnrich:         *ptrEnrich,
				Ports:             *ports,
				UDP:               *udp,
				UDPPorts:          *udpPorts,
				Profile:           *profile,
				Rate:              *rate,
				MaxOpenPortsPerIP: *maxOpenPorts,
				ShardID:           *shardID,
				ShardTotal:        *shardTotal,
				DNSOut:            *dnsOut,
				Timeout:           *timeout,
				ExplicitPairs:     gpsPairs,
				HasIPv6Seeds:      len(ipv6Seeds) > 0,
				TaskID:            *taskID,
				CheckpointPath:    *checkpointPath,
			})
			if terr != nil {
				fmt.Fprintf(os.Stderr, "error building task: %v\n", terr)
				return 1
			}
			task.Exclude = excludeList.Specs()
			if err := bus.Publish(ctx, transport.TopicScanTasks, task); err != nil {
				fmt.Fprintf(os.Stderr, "error publishing task: %v\n", err)
				return 1
			}
			fmt.Printf("[control] dispatched task %s to %s (%s targets=%d gps_pairs=%d ports=%d udp_ports=%d)\n",
				task.TaskID, busAddr, busMode, len(task.Targets), len(task.ExplicitPairs), len(task.Ports), len(task.UDPPorts))
		default:
			fmt.Fprintf(os.Stderr, "unknown --role %q\n", *role)
			return 1
		}
		return 0
	}

	// Single-binary All-in-One mode (--role=all).
	task, err := buildTask(ctx, taskBuildOpts{
		Engine:            *engine,
		Targets:           *targets,
		Domains:           *domains,
		CTDomains:         *ctDomains,
		DNSServers:        *dnsServers,
		DNSWildcardFilter: *dnsWildcardFilter,
		PTREnrich:         *ptrEnrich,
		Ports:             *ports,
		UDP:               *udp,
		UDPPorts:          *udpPorts,
		Profile:           *profile,
		Rate:              *rate,
		MaxOpenPortsPerIP: *maxOpenPorts,
		ShardID:           *shardID,
		ShardTotal:        *shardTotal,
		DNSOut:            *dnsOut,
		Timeout:           *timeout,
		ExplicitPairs:     gpsPairs,
		HasIPv6Seeds:      len(ipv6Seeds) > 0,
		TaskID:            *taskID,
		CheckpointPath:    *checkpointPath,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	store, statsFn, outputDesc, err := openStore(ctx, *storageMode, *osURL, *osUser, *osPass, *osInsecure, *osHistory, *osShards, *osReplicas, *output, *events)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error opening store: %v\n", err)
		return 1
	}
	// Deferred close is ALWAYS executed on return (even on SIGINT/SIGTERM cancellation!).
	defer func() { _ = store.Close() }()

	t0 := time.Now()
	fmt.Printf("[scanner] role=%s engine=%s storage=%s udp=%v profile=%s targets=%d gps_pairs=%d ipv6_seeds=%d ports=%d udp_ports=%d excludes=%d fp_rules=%d yaml_probes=%d\n",
		*role, *engine, *storageMode, *udp, *profile, len(task.Targets), len(task.ExplicitPairs), len(ipv6Seeds), len(task.Ports), len(task.UDPPorts), excludeList.Count(), dslEngine.RuleCount(), probeEngine.Count())

	if err := control.RunAllInOne(ctx, control.PipelineConfig{
		Engine:             *engine,
		ConnectTimeout:     *timeout,
		ProbeTimeout:       *timeout,
		MaxOpenPortsPerIP:  *maxOpenPorts,
		Exclude:            excludeList,
		CheckpointPath:     *checkpointPath,
		StdinReader:        stdinReader,
		ProbeEngine:        probeEngine,
		DSLEngine:          dslEngine,
		GeoEnricher:        geoEnr,
		Store:              store,
		ScreenshotEndpoint: *screenshotEndpoint,
		VantageID:          *vantageID,
		Retries:            *retries,
		IPv6Seeds:          ipv6Seeds,
		IPv6Budget:         *ipv6Budget,
		IPv6AliasCheck:     *ipv6AliasCheck,
		SafeVerify:         *safeVerify,
		VerifierEndpoint:   *verifierEndpoint,
	}, []*schema.ScanTask{task}); err != nil {
		fmt.Fprintf(os.Stderr, "scan stopped (flushing store): %v\n", err)
		return 1
	}

	assets, evCount := statsFn()
	fmt.Printf("[scanner] done in %s | assets=%d events=%d excluded=%d | output=%s\n",
		time.Since(t0).Round(time.Millisecond), assets, evCount, metrics.Default.DiscoveryExcluded.Load(), outputDesc)
	return 0
}

func isLoopbackListenAddr(listen string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(listen))
	if err != nil {
		host = strings.TrimSpace(listen)
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsLoopback()
	}
	return false
}

func loadGeoEnricher(cityPath, asnPath string) *geoip.Enricher {
	g := geoip.NewDefaultEnricher()
	if strings.TrimSpace(cityPath) != "" {
		if err := g.LoadCityMMDB(cityPath); err != nil {
			fmt.Fprintf(os.Stderr, "[geoip] warn: failed loading City MMDB %s: %v\n", cityPath, err)
		} else {
			fmt.Printf("[geoip] loaded City MMDB: %s\n", cityPath)
		}
	}
	if strings.TrimSpace(asnPath) != "" {
		if err := g.LoadASNMMDB(asnPath); err != nil {
			fmt.Fprintf(os.Stderr, "[geoip] warn: failed loading ASN MMDB %s: %v\n", asnPath, err)
		} else {
			fmt.Printf("[geoip] loaded ASN MMDB: %s\n", asnPath)
		}
	}
	return g
}

func loadExcludes(inline, filePath string, excludeBogons bool) (*netengine.ExcludeList, error) {
	var specs []string
	if strings.TrimSpace(inline) != "" {
		specs = strings.Split(inline, ",")
	}
	el, err := netengine.NewExcludeList(specs)
	if err != nil {
		return nil, fmt.Errorf("parse --exclude: %w", err)
	}
	if excludeBogons {
		el.Merge(netengine.NewBogonExcludeList())
	}
	if filePath != "" {
		fromFile, err := netengine.LoadExcludeFile(filePath)
		if err != nil {
			return nil, fmt.Errorf("load --exclude-file %s: %w", filePath, err)
		}
		el.Merge(fromFile)
	}
	return el, nil
}

func parseCSVTrimmed(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func loadTemplates(templatesDir, extraRules, vulnRules string, excludeSilver bool) (*dsl.Engine, *dsl.ProbeEngine, error) {
	skipSilver := excludeSilver
	var dslEngine *dsl.Engine
	var probeEngine *dsl.ProbeEngine
	var rulePaths []string
	if templatesDir != "" {
		fpDir := filepath.Join(templatesDir, "fingerprints")
		if _, err := os.Stat(fpDir); err == nil {
			rulePaths = append(rulePaths, fpDir)
		}
		probeDir := filepath.Join(templatesDir, "probes")
		if _, err := os.Stat(probeDir); err == nil {
			var err error
			probeEngine, err = dsl.LoadProbesDir(probeDir)
			if err != nil {
				return nil, nil, fmt.Errorf("load probe templates from %s: %w", probeDir, err)
			}
		}
		vulnDir := filepath.Join(templatesDir, "vulns")
		if _, err := os.Stat(vulnDir); err == nil {
			if _, verr := vuln.LoadDir(vulnDir); verr != nil {
				fmt.Fprintf(os.Stderr, "[vuln] warn: failed loading %s: %v\n", vulnDir, verr)
			}
		}
	}
	if strings.TrimSpace(vulnRules) != "" {
		for _, p := range strings.Split(vulnRules, ",") {
			if p = strings.TrimSpace(p); p != "" {
				if _, verr := vuln.LoadDir(p); verr != nil {
					return nil, nil, fmt.Errorf("load vuln feed %s: %w", p, verr)
				}
			}
		}
	}
	if strings.TrimSpace(extraRules) != "" {
		for _, p := range strings.Split(extraRules, ",") {
			if p = strings.TrimSpace(p); p != "" {
				rulePaths = append(rulePaths, p)
			}
		}
	}
	if len(rulePaths) > 0 {
		var skipFile func(string) bool
		var skipRule func(dsl.Rule) bool
		if skipSilver {
			skipFile = func(path string) bool {
				base := strings.ToLower(filepath.Base(path))
				return base == "cpe_auto_silver.jsonl" || base == "cpe_auto_silver.yaml" || base == "cpe_auto_silver.yml"
			}
			// CG-08: Exclude ALL Silver/LLM-synthesized rules regardless of filename.
			skipRule = func(r dsl.Rule) bool {
				tier := strings.ToLower(strings.TrimSpace(r.EvidenceTier))
				if strings.Contains(tier, "silver") || strings.Contains(tier, "llm") {
					return true
				}
				for _, t := range r.Tags {
					if strings.EqualFold(strings.TrimSpace(t), "llm-synthesized") {
						return true
					}
				}
				return false
			}
		}
		var err error
		dslEngine, err = dsl.LoadRulesPathsWithFilters(skipFile, skipRule, rulePaths...)
		if err != nil {
			return nil, nil, fmt.Errorf("load fingerprint rules %v: %w", rulePaths, err)
		}
	}
	return dslEngine, probeEngine, nil
}

func startEthicalInfoServer(listenAddr, contactURL, vantageID string) *http.Server {
	if contactURL == "" {
		contactURL = "mailto:security-optout@example.invalid"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Authorized Network Measurement Scanner</title></head><body><h1>Authorized Cyberspace Asset Measurement Node</h1><p>This host performs benign, rate-limited security research and attack-surface discovery scans.</p><p><strong>Vantage ID:</strong> %s</p><p><strong>Opt-Out / Abuse Contact:</strong> %s</p></body></html>`,
			html.EscapeString(vantageID), html.EscapeString(contactURL))
	})
	srv := &http.Server{Addr: listenAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.ListenAndServe() }()
	return srv
}

func runWorkerHeartbeatLoop(ctx context.Context, controlURL, apiKey, workerID, role, vantageID string, shardID, shardTotal uint64) {
	endpoint := strings.TrimRight(controlURL, "/") + "/api/v1/cluster/heartbeat"
	hostname, _ := os.Hostname()
	client := &http.Client{Timeout: 5 * time.Second}
	send := func() {
		payload, _ := json.Marshal(control.WorkerNodeStatus{
			WorkerID:    workerID,
			Role:        role,
			Hostname:    hostname,
			VantageID:   vantageID,
			ShardID:     shardID,
			ShardTotal:  shardTotal,
			PacketsSent: metrics.Default.DiscoverySent.Load(),
			HitsFound:   metrics.Default.DiscoveryHits.Load(),
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if apiKey != "" {
			req.Header.Set("X-API-Key", apiKey)
		}
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}
	}
	send()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			send()
		}
	}
}

func openStore(ctx context.Context, mode, osURL, osUser, osPass string, osInsecure, osHistory bool, osShards, osReplicas int, output, events string) (storage.Store, func() (int, int), string, error) {
	if mode == "opensearch" {
		osStore, err := storage.NewOpenSearchStore(ctx, storage.OpenSearchConfig{
			BaseURL:       osURL,
			Username:      osUser,
			Password:      osPass,
			SkipTLSVerify: osInsecure,
			EnableHistory: osHistory,
			Shards:        osShards,
			Replicas:      osReplicas,
		})
		if err != nil {
			return nil, nil, "", fmt.Errorf("connect opensearch %s: %w", osURL, err)
		}
		return osStore, osStore.Stats, osURL, nil
	}
	liteStore, err := storage.NewLiteStore(output, events)
	if err != nil {
		return nil, nil, "", fmt.Errorf("open lite store: %w", err)
	}
	return liteStore, liteStore.Stats, output, nil
}

func loadIPv6Seeds(path string) ([]netip.Addr, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var seeds []netip.Addr
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if addr, err := netip.ParseAddr(line); err == nil && addr.Is6() {
			seeds = append(seeds, addr)
		}
	}
	return seeds, sc.Err()
}

func buildGPSPredictions(historyPath string, budget int) ([]schema.HostPort, error) {
	f, err := os.Open(historyPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var records []schema.AssetRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec schema.AssetRecord
		if err := json.Unmarshal([]byte(line), &rec); err == nil && rec.IP != "" && rec.Port > 0 {
			records = append(records, rec)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	gps := discovery.NewGPSPredictor()
	gps.Train(records)
	byIP := make(map[string]*discovery.SeedHost)
	for i := range records {
		r := &records[i]
		sh := byIP[r.IP]
		if sh == nil {
			sh = &discovery.SeedHost{IP: r.IP}
			byIP[r.IP] = sh
		}
		if sh.ASN == "" && r.Geo != nil {
			sh.ASN = r.Geo.ASN
		}
		sh.OpenPorts = append(sh.OpenPorts, r.Port)
	}
	hosts := make([]discovery.SeedHost, 0, len(byIP))
	for _, sh := range byIP {
		hosts = append(hosts, *sh)
	}
	if budget <= 0 {
		budget = 5000
	}
	preds := gps.PredictBatch(hosts, 32, budget)
	out := make([]schema.HostPort, 0, len(preds))
	for _, p := range preds {
		out = append(out, schema.HostPort{IP: p.IP, Port: p.Port})
	}
	return out, nil
}

type taskBuildOpts struct {
	Engine            string
	Targets           string
	Domains           string
	CTDomains         string
	DNSServers        string
	DNSWildcardFilter bool
	PTREnrich         bool
	Ports             string
	UDP               bool
	UDPPorts          string
	Profile           string
	Rate              int
	MaxOpenPortsPerIP int
	ShardID           uint64
	ShardTotal        uint64
	DNSOut            string
	Timeout           time.Duration
	ExplicitPairs     []schema.HostPort
	HasIPv6Seeds      bool
	TaskID            string
	CheckpointPath    string
}

func buildTask(ctx context.Context, opts taskBuildOpts) (*schema.ScanTask, error) {
	var targetList []string
	if strings.TrimSpace(opts.Targets) != "" {
		for _, t := range strings.Split(opts.Targets, ",") {
			if t = strings.TrimSpace(t); t != "" {
				targetList = append(targetList, t)
			}
		}
	}

	var domList []string
	if strings.TrimSpace(opts.Domains) != "" {
		for _, d := range strings.Split(opts.Domains, ",") {
			if d = strings.TrimSpace(d); d != "" {
				domList = append(domList, d)
			}
		}
	}
	if strings.TrimSpace(opts.CTDomains) != "" {
		for _, root := range strings.Split(opts.CTDomains, ",") {
			root = strings.TrimSpace(root)
			if root == "" {
				continue
			}
			ctList, err := dnsx.FetchCTDomains(ctx, root, "", 15*time.Second)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[dnsx] warn: CT log discovery for %s failed: %v\n", root, err)
				continue
			}
			fmt.Printf("[dnsx] CT log discovered %d candidate subdomains for %s\n", len(ctList), root)
			domList = append(domList, ctList...)
		}
	}

	var resolver *dnsx.Resolver
	if strings.TrimSpace(opts.DNSServers) != "" || opts.DNSWildcardFilter {
		var servers []string
		if strings.TrimSpace(opts.DNSServers) != "" {
			servers = strings.Split(opts.DNSServers, ",")
		}
		resolver = dnsx.NewPoolResolver(dnsx.PoolConfig{
			Servers:        servers,
			Workers:        64,
			Timeout:        opts.Timeout,
			Retries:        2,
			WildcardFilter: opts.DNSWildcardFilter,
		})
	} else {
		resolver = dnsx.NewResolver(32, opts.Timeout)
	}

	sniMap := make(map[string][]string)
	if len(domList) > 0 {
		dnsRecords, resolvedIPs, resolvedSNIs := resolver.ResolveAll(ctx, domList)
		wcDropped := 0
		for _, r := range dnsRecords {
			if r.Wildcard {
				wcDropped++
			}
		}
		fmt.Printf("[dnsx] resolved %d domains -> %d unique IPv4/IPv6 targets (wildcards_filtered=%d)\n",
			len(dnsRecords), len(resolvedIPs), wcDropped)
		targetList = append(targetList, resolvedIPs...)
		for ip, snis := range resolvedSNIs {
			sniMap[ip] = append(sniMap[ip], snis...)
		}
		if opts.DNSOut != "" {
			if f, err := os.Create(opts.DNSOut); err == nil {
				enc := json.NewEncoder(f)
				for _, rec := range dnsRecords {
					_ = enc.Encode(rec)
				}
				_ = f.Close()
			}
		}
	}

	if opts.PTREnrich && len(targetList) > 0 {
		var singleIPs []string
		for _, t := range targetList {
			if net.ParseIP(t) != nil {
				singleIPs = append(singleIPs, t)
			}
		}
		if len(singleIPs) > 0 {
			ptrMap := resolver.LookupPTRBatch(ctx, singleIPs)
			for ip, names := range ptrMap {
				sniMap[ip] = append(sniMap[ip], names...)
			}
			fmt.Printf("[dnsx] PTR enriched %d/%d IPs with reverse hostnames\n", len(ptrMap), len(singleIPs))
		}
	}

	if opts.Engine != "stdin" && len(targetList) == 0 && len(opts.ExplicitPairs) == 0 && !opts.HasIPv6Seeds {
		return nil, fmt.Errorf("--targets, --domains, --ct-domains, --gps-history, or --ipv6-seeds is required (unless --engine=stdin)")
	}
	var portList []uint16
	if strings.TrimSpace(opts.Ports) != "" {
		var err error
		portList, err = discovery.ParsePorts(opts.Ports)
		if err != nil {
			return nil, fmt.Errorf("parse --ports: %w", err)
		}
	}
	var udpPortList []uint16
	if strings.TrimSpace(opts.UDPPorts) != "" {
		var err error
		udpPortList, err = discovery.ParsePorts(opts.UDPPorts)
		if err != nil {
			return nil, fmt.Errorf("parse --udp-ports: %w", err)
		}
	}
	if opts.Engine != "stdin" && len(portList) == 0 && len(udpPortList) == 0 && len(opts.ExplicitPairs) == 0 {
		return nil, fmt.Errorf("at least one of --ports, --udp-ports, or --gps-history is required")
	}
	if len(sniMap) == 0 {
		sniMap = nil
	}
	resolvedTaskID := strings.TrimSpace(opts.TaskID)
	if resolvedTaskID == "" {
		if strings.TrimSpace(opts.CheckpointPath) != "" {
			// Deterministic task ID so restarting the same scan with --checkpoint resumes properly,
			// even when DNS resolution returns IPs in varying order.
			sortedTargets := append([]string(nil), targetList...)
			sort.Strings(sortedTargets)
			h := sha256.New()
			_, _ = fmt.Fprintf(h, "%s|%v|%v|%t|%v|%d/%d", opts.Engine, sortedTargets, portList, opts.UDP, udpPortList, opts.ShardID, opts.ShardTotal)
			resolvedTaskID = "ckpt-" + hex.EncodeToString(h.Sum(nil))[:16]
		} else {
			resolvedTaskID = fmt.Sprintf("task-%d", time.Now().UnixNano())
		}
	}
	return &schema.ScanTask{
		TaskID:        resolvedTaskID,
		Targets:       targetList,
		Ports:         portList,
		ExplicitPairs: opts.ExplicitPairs,
		UDP:           opts.UDP,
		UDPPorts:      udpPortList,
		Profile:           schema.Profile(opts.Profile),
		RatePPS:           opts.Rate,
		MaxOpenPortsPerIP: opts.MaxOpenPortsPerIP,
		ShardID:           opts.ShardID,
		ShardTotal:    opts.ShardTotal,
		SNIMap:        sniMap,
	}, nil
}

func cmdServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8088", "HTTP listen address (default loopback for safety)")
	storageMode := fs.String("storage", "lite", "storage backend: lite|opensearch")
	osURL := fs.String("opensearch-url", "http://127.0.0.1:9200", "OpenSearch / Elasticsearch URL (when --storage=opensearch)")
	osUser := fs.String("opensearch-user", "", "OpenSearch username (or OPENSEARCH_USER env)")
	osPass := fs.String("opensearch-pass", "", "OpenSearch password (or OPENSEARCH_PASSWORD env)")
	osInsecure := fs.Bool("opensearch-insecure", false, "skip TLS certificate verification for OpenSearch")
	osHistory := fs.Bool("opensearch-history", true, "dual-write monthly immutable snapshots to cyberspace_assets_history-YYYY.MM")
	osShards := fs.Int("opensearch-shards", 1, "OpenSearch primary shard count for newly created indices")
	osReplicas := fs.Int("opensearch-replicas", 0, "OpenSearch replica shard count for newly created indices")
	dataPath := fs.String("data", "assets.jsonl", "path to assets JSONL file (when --storage=lite)")
	eventsPath := fs.String("events", "events.jsonl", "path to Asset Drift events JSONL file (when --storage=lite)")
	stateFile := fs.String("state-file", "", "optional durable JSON state file (0600) persisting schedules, webhooks, and opt-out excludes")
	templatesDir := fs.String("templates", "./templates", "path to YAML fingerprint/probe templates for Web-dispatched scans")
	extraRules := fs.String("extra-rules", "", "optional comma-separated paths to extra CFS JSONL/YAML fingerprint packs")
	excludeSilver := fs.Bool("exclude-silver", true, "skip lower-confidence Silver/LLM/single-icon candidate rules by default (pass --exclude-silver=false to include)")
	geoCity := fs.String("geoip-city", "", "optional path to MaxMind GeoLite2-City.mmdb")
	geoASN := fs.String("geoip-asn", "", "optional path to MaxMind GeoLite2-ASN.mmdb")
	apiKey := fs.String("api-key", "", "Admin API key for X-API-Key / Bearer auth on /api/v1/* and /metrics (or SCANNER_API_KEY env)")
	rbacKeys := fs.String("rbac-keys", "", "multi-tenant RBAC keys: 'admin:k1,operator:k2,viewer:k3' (or SCANNER_RBAC_KEYS env)")
	auditLog := fs.String("audit-log", "", "optional JSONL file path for compliance API audit logging")
	webhookURL := fs.String("webhook-url", "", "optional comma-separated ASM alert webhook URLs (DingTalk/Feishu/WeCom/Slack/Generic)")
	allowPrivate := fs.Bool("allow-private", false, "allow Web-dispatched scans against loopback/link-local/IMDS addresses")
	natsAddr := fs.String("nats-addr", "", "optional NATS server address for real distributed sharded task dispatch")
	natsToken := fs.String("nats-token", "", "optional NATS auth token (or NATS_TOKEN env)")
	natsTLS := fs.Bool("nats-tls", false, "enable TLS when connecting to NATS")
	natsJetStream := fs.Bool("nats-jetstream", true, "enable durable NATS JetStream explicit-ACK streams when broker supports -js")
	natsJSRequired := fs.Bool("nats-jetstream-required", true, "fail-closed if NATS broker lacks JetStream (-js) (pass --nats-jetstream=false to opt into Core NATS)")
	natsStream := fs.String("nats-stream", "CYBERSPACE", "JetStream durable stream name for distributed task dispatch")
	kafkaBrokers := fs.String("kafka-brokers", "", "optional comma-separated Kafka/Redpanda brokers for distributed sharded task dispatch (or KAFKA_BROKERS env)")
	kafkaPrefix := fs.String("kafka-topic-prefix", "", "optional Kafka topic prefix (e.g. prod.)")
	kafkaPartitions := fs.Int("kafka-partitions", 12, "partition count for auto-created Kafka pipeline topics")
	kafkaUser := fs.String("kafka-user", "", "optional Kafka SASL username (or KAFKA_USER env)")
	kafkaPass := fs.String("kafka-pass", "", "optional Kafka SASL password (or KAFKA_PASS env)")
	kafkaSASL := fs.String("kafka-sasl", "plain", "Kafka SASL mechanism when --kafka-user is set: plain|scram256|scram512")
	kafkaTLS := fs.Bool("kafka-tls", false, "enable TLS when connecting to Kafka")
	kafkaInsecure := fs.Bool("kafka-insecure", false, "skip TLS certificate verification for Kafka")
	vantageID := fs.String("vantage-id", "", "optional vantage point ID tagged on Web-dispatched scans")
	vulnRules := fs.String("vuln-rules", "", "optional comma-separated external YAML/JSON CVE feed paths")
	_ = fs.Parse(args)

	explicitKafkaBrokers := false
	explicitNATSAddr := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "kafka-brokers":
			explicitKafkaBrokers = true
		case "nats-addr":
			explicitNATSAddr = true
		}
	})

	if *natsToken == "" {
		*natsToken = os.Getenv("NATS_TOKEN")
	}
	if *vantageID == "" {
		*vantageID = os.Getenv("SCANNER_VANTAGE_ID")
	}

	if *apiKey == "" {
		*apiKey = os.Getenv("SCANNER_API_KEY")
	}
	if *rbacKeys == "" {
		*rbacKeys = os.Getenv("SCANNER_RBAC_KEYS")
	}
	if *osUser == "" {
		*osUser = os.Getenv("OPENSEARCH_USER")
	}
	if *osPass == "" {
		*osPass = os.Getenv("OPENSEARCH_PASSWORD")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dslEng, probeEng, err := loadTemplates(*templatesDir, *extraRules, *vulnRules, *excludeSilver)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading templates: %v\n", err)
		return 1
	}
	geoEnr := loadGeoEnricher(*geoCity, *geoASN)

	var srv *control.SearchServer
	var osStore *storage.OpenSearchStore
	if *storageMode == "opensearch" {
		osStore, err = storage.NewOpenSearchStore(ctx, storage.OpenSearchConfig{
			BaseURL:       *osURL,
			Username:      *osUser,
			Password:      *osPass,
			SkipTLSVerify: *osInsecure,
			EnableHistory: *osHistory,
			Shards:        *osShards,
			Replicas:      *osReplicas,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error connecting to opensearch: %v\n", err)
			return 1
		}
		defer func() { _ = osStore.Close() }()
		srv = control.NewOpenSearchServer(osStore, dslEng, probeEng)
		fmt.Printf("[scanner] OpenSearch Platform API & Web Console listening on http://%s (backend=%s fp_rules=%d yaml_probes=%d auth=%v)\n",
			*listen, *osURL, dslEng.RuleCount(), probeEng.Count(), *apiKey != "" || *rbacKeys != "")
	} else {
		srv, err = control.NewSearchServer(*dataPath, *eventsPath, dslEng, probeEng)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error loading data: %v\n", err)
			return 1
		}
		fmt.Printf("[scanner] Platform API & Web Console listening on http://%s (data=%s fp_rules=%d yaml_probes=%d auth=%v)\n",
			*listen, *dataPath, dslEng.RuleCount(), probeEng.Count(), *apiKey != "" || *rbacKeys != "")
	}
	defer func() { _ = srv.Close() }()
	srv.SetAPIKey(*apiKey)
	if *rbacKeys != "" {
		if err := srv.LoadRBACKeys(*rbacKeys); err != nil {
			fmt.Fprintf(os.Stderr, "error loading --rbac-keys (fail-closed): %v\n", err)
			return 1
		}
	}
	if *apiKey == "" && *rbacKeys == "" && !isLoopbackListenAddr(*listen) {
		fmt.Fprintf(os.Stderr, "[SECURITY WARNING] serve is binding non-loopback address %q with API authentication DISABLED! Set --api-key / --rbac-keys or bind 127.0.0.1.\n", *listen)
	}
	if *auditLog != "" {
		if err := srv.SetAuditLogFile(*auditLog); err != nil {
			fmt.Fprintf(os.Stderr, "error opening --audit-log %s (fail-closed): %v\n", *auditLog, err)
			return 1
		}
	}
	// Configure enrichment, private-target policy, vantage ID, and distributed bus BEFORE loading
	// persisted state so restored schedules/webhooks inherit the exact runtime policy and never
	// fire locally before the distributed bus is attached.
	srv.SetGeoEnricher(geoEnr)
	srv.SetAllowPrivate(*allowPrivate)
	if *vantageID != "" {
		srv.SetVantageID(*vantageID)
	}
	if !explicitKafkaBrokers && !explicitNATSAddr && strings.TrimSpace(*kafkaBrokers) == "" {
		*kafkaBrokers = strings.TrimSpace(os.Getenv("KAFKA_BROKERS"))
	}
	if *kafkaUser == "" {
		*kafkaUser = os.Getenv("KAFKA_USER")
	}
	if *kafkaPass == "" {
		*kafkaPass = os.Getenv("KAFKA_PASS")
	}
	if strings.TrimSpace(*kafkaBrokers) != "" {
		distBus, berr := transport.NewKafkaBus(transport.KafkaConfig{
			Brokers:       parseCSVTrimmed(*kafkaBrokers),
			ConsumerGroup: "scanner-control",
			TopicPrefix:   strings.TrimSpace(*kafkaPrefix),
			Partitions:    int32(*kafkaPartitions),
			SASLMechanism: *kafkaSASL,
			Username:      *kafkaUser,
			Password:      *kafkaPass,
			UseTLS:        *kafkaTLS,
			SkipTLSVerify: *kafkaInsecure,
		})
		if berr != nil {
			fmt.Fprintf(os.Stderr, "error connecting serve to Kafka %s: %v\n", *kafkaBrokers, berr)
			return 1
		}
		defer func() { _ = distBus.Close() }()
		srv.SetDistributedBus(distBus)
		fmt.Printf("[scanner] distributed Kafka task dispatch enabled (%s)\n", *kafkaBrokers)
	} else if strings.TrimSpace(*natsAddr) != "" {
		distBus, jsEnabled, berr := transport.NewNATSOrJetStreamBus(transport.JetStreamConfig{
			NATS: transport.NATSConfig{
				Addr:          strings.TrimSpace(*natsAddr),
				Token:         *natsToken,
				UseTLS:        *natsTLS,
				AutoReconnect: true,
			},
			StreamName:   *natsStream,
			ConsumerName: "scanner-control",
		}, *natsJetStream, *natsJSRequired)
		if berr != nil {
			fmt.Fprintf(os.Stderr, "error connecting serve to NATS %s: %v\n", *natsAddr, berr)
			return 1
		}
		defer func() { _ = distBus.Close() }()
		srv.SetDistributedBus(distBus)
		fmt.Printf("[scanner] distributed NATS task dispatch enabled (%s jetstream=%v stream=%s)\n", *natsAddr, jsEnabled, *natsStream)
	}
	if *stateFile != "" {
		if err := srv.SetStateFile(*stateFile); err != nil {
			fmt.Fprintf(os.Stderr, "error loading --state-file %s: %v\n", *stateFile, err)
			return 1
		}
		fmt.Printf("[scanner] control-plane state persistence enabled (%s)\n", *stateFile)
	}
	if strings.TrimSpace(*webhookURL) != "" {
		for idx, rawURL := range strings.Split(*webhookURL, ",") {
			if rawURL = strings.TrimSpace(rawURL); rawURL != "" {
				id := fmt.Sprintf("cli-webhook-%d", idx+1)
				if _, werr := srv.AddWebhook(control.WebhookTarget{
					ID:   id,
					Name: id,
					URL:  rawURL,
				}); werr != nil {
					fmt.Fprintf(os.Stderr, "[webhook] warn: invalid URL %q: %v\n", rawURL, werr)
				}
			}
		}
	}

	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		fmt.Fprintln(os.Stderr, "[scanner] shutting down HTTP server cleanly...")
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(sctx)
		return 0
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "server error: %v\n", err)
			return 1
		}
		return 0
	}
}

func cmdVulnSync(args []string) int {
	fs := flag.NewFlagSet("vuln-sync", flag.ExitOnError)
	kevURL := fs.String("kev-url", vuln.DefaultCISAKEVURL, "CISA KEV JSON catalog URL (set empty when using offline files)")
	kevFile := fs.String("kev-file", "", "optional local CISA KEV JSON file (for air-gapped enterprise intranets)")
	osvFile := fs.String("osv-file", "", "optional local OSV JSON advisory file (object or array) with SemVer introduced/fixed ranges")
	nvdURL := fs.String("nvd-url", "", "optional NVD API 2.0 CVE endpoint URL (e.g. https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=...)")
	nvdFile := fs.String("nvd-file", "", "optional local NVD API 2.0 JSON file")
	nvdAPIKey := fs.String("nvd-api-key", "", "optional NIST NVD API key (or NVD_API_KEY env)")
	cpeDict := fs.String("cpe-dict", "", "optional NVD CPE 2.0 JSON or line-delimited CPE 2.3 dictionary file for fingerprint backfill")
	backfillFP := fs.String("backfill-fp", "", "optional JSONL fingerprint pack (e.g. templates/fingerprints/oss_community.jsonl) to enrich with --cpe-dict")
	templatesDir := fs.String("templates", "./templates", "existing templates directory (loaded first so KEV overlays tag existing CVEs)")
	outPath := fs.String("out", "./templates/vulns/kev_synced.yaml", "output YAML file path for synced KEV/OSV/NVD rules")
	timeout := fs.Duration("timeout", 25*time.Second, "HTTP fetch timeout for remote sync")
	_ = fs.Parse(args)

	if *nvdAPIKey == "" {
		*nvdAPIKey = os.Getenv("NVD_API_KEY")
	}
	if *templatesDir != "" {
		_, _ = vuln.LoadDir(filepath.Join(*templatesDir, "vulns"))
	}

	// Optional NIST CPE 2.3 dictionary backfill into fingerprint JSONL pack.
	if strings.TrimSpace(*cpeDict) != "" && strings.TrimSpace(*backfillFP) != "" {
		rawDict, derr := os.ReadFile(*cpeDict)
		if derr != nil {
			fmt.Fprintf(os.Stderr, "[vuln-sync] error reading --cpe-dict: %v\n", derr)
			return 1
		}
		dictMap, perr := vuln.ParseNISTCPEDict(rawDict)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "[vuln-sync] error parsing --cpe-dict: %v\n", perr)
			return 1
		}
		total, enriched, berr := vuln.BackfillFingerprintsWithCPE(*backfillFP, *backfillFP, dictMap)
		if berr != nil {
			fmt.Fprintf(os.Stderr, "[vuln-sync] error backfilling %s: %v\n", *backfillFP, berr)
			return 1
		}
		fmt.Printf("[vuln-sync] CPE 2.3 backfill complete: %d/%d rules enriched in %s (dict_entries=%d)\n", enriched, total, *backfillFP, len(dictMap))
		if *kevFile == "" && *osvFile == "" && *nvdFile == "" && *nvdURL == "" && *kevURL == "" {
			return 0
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout+5*time.Second)
	defer cancel()

	rep, err := vuln.SyncFeeds(ctx, vuln.SyncConfig{
		KEVURL:    *kevURL,
		KEVFile:   *kevFile,
		OSVFile:   *osvFile,
		NVDURL:    *nvdURL,
		NVDFile:   *nvdFile,
		NVDAPIKey: *nvdAPIKey,
		OutPath:   *outPath,
		Timeout:   *timeout,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[vuln-sync] error: %v\n", err)
		return 1
	}
	fmt.Printf("[vuln-sync] synced CISA KEV=%d, OSV=%d, NVD2.0=%d -> wrote %d normalized rules to %s (total active rules=%d)\n",
		rep.KEVEntries, rep.OSVRules, rep.NVDRules, rep.WrittenRules, rep.OutPath, vuln.RuleCount())
	return 0
}

func cmdCPEGen(args []string) int {
	fs := flag.NewFlagSet("cpe-gen", flag.ExitOnError)
	rawCPE := fs.String("cpe", "", "CPE 2.3 URI (e.g. cpe:2.3:a:apache:tomcat:* or cpe:2.3:h:siemens:simatic_s7-1200:*)")
	templatesDir := fs.String("templates", "./templates", "path to existing templates directory for rule/CVE cross-reference")
	extraRules := fs.String("extra-rules", "", "optional extra fingerprint rule paths")
	dataPath := fs.String("data", "", "optional scanned assets.jsonl corpus to mine live signatures for this CPE")
	proto := fs.String("protocol", "", "optional protocol override (http|ssh|mysql|s7|...)")
	sampleURL := fs.String("sample-url", "", "optional read-only target HTTP(S) URL running this product to mine real headers/title/cookies")
	sampleServer := fs.String("sample-server", "", "optional observed HTTP Server header")
	sampleTitle := fs.String("sample-title", "", "optional observed HTML title")
	sampleBanner := fs.String("sample-banner", "", "optional observed raw TCP/UDP banner")
	online := fs.Bool("online", false, "query live NIST NVD API 2.0 for official product titles, references, and CVEs")
	nvdAPIKey := fs.String("nvd-api-key", "", "optional NIST NVD API key (or NVD_API_KEY env)")
	allowPrivate := fs.Bool("allow-private", false, "allow --sample-url on loopback/private intranet addresses")
	outPath := fs.String("out", "", "optional output YAML file path (append/write generated rule; prints to stdout when empty)")
	_ = fs.Parse(args)

	if strings.TrimSpace(*rawCPE) == "" {
		fmt.Fprintln(os.Stderr, "error: --cpe is required (e.g. --cpe='cpe:2.3:a:apache:tomcat:*')")
		return 1
	}
	if *nvdAPIKey == "" {
		*nvdAPIKey = os.Getenv("NVD_API_KEY")
	}
	dslEng, _, _ := loadTemplates(*templatesDir, *extraRules, "", false)

	var corpus []schema.AssetRecord
	if strings.TrimSpace(*dataPath) != "" {
		if f, err := os.Open(*dataPath); err == nil {
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
			for sc.Scan() {
				var rec schema.AssetRecord
				if err := json.Unmarshal(sc.Bytes(), &rec); err == nil {
					corpus = append(corpus, rec)
				}
			}
			_ = f.Close()
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := cpegen.Generate(ctx, cpegen.GenerateRequest{
		CPE:          *rawCPE,
		Protocol:     *proto,
		SampleURL:    *sampleURL,
		SampleServer: *sampleServer,
		SampleTitle:  *sampleTitle,
		SampleBanner: *sampleBanner,
		CorpusAssets: corpus,
		OnlineNVD:    *online,
		NVDAPIKey:    *nvdAPIKey,
		AllowPrivate: *allowPrivate,
	}, dslEng)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[cpe-gen] error: %v\n", err)
		return 1
	}

	fmt.Fprintf(os.Stderr, "[cpe-gen] CPE=%s | Product=%q | Mode=%s | Draft=%v | Validated=%v | ExistingRules=%d | KnownCVEs=%d (KEV=%d) | CorpusAssets=%d\n",
		res.Lookup.CPE, res.Rule.Product, res.EvidenceMode, res.Draft, res.Validated,
		len(res.Lookup.ExistingRules), len(res.Lookup.KnownCVEs), res.Lookup.KEVCount, res.Lookup.MatchedAssets)
	for _, note := range res.ReviewNotes {
		fmt.Fprintf(os.Stderr, "  note: %s\n", note)
	}
	if strings.TrimSpace(*outPath) != "" {
		if err := os.WriteFile(*outPath, []byte(res.YAML), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "[cpe-gen] write %s failed: %v\n", *outPath, err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "[cpe-gen] wrote CFS YAML rule to %s\n", *outPath)
	} else {
		fmt.Print(res.YAML)
	}
	return 0
}

func cmdCPECrawl(args []string) int {
	fs := flag.NewFlagSet("cpe-crawl", flag.ExitOnError)
	templatesDir := fs.String("templates", "./templates", "existing templates directory (skip already-covered CPEs)")
	extraRules := fs.String("extra-rules", "", "optional extra fingerprint rule paths to check for existing coverage")
	outPath := fs.String("out", "./templates/fingerprints/cpe_auto.jsonl", "output JSONL path for gate-verified fingerprint rules")
	draftsPath := fs.String("drafts", "./cpe_drafts.jsonl", "output JSONL path for gate-rejected/draft rules (isolated from main pack)")
	statePath := fs.String("state", "./cpe_crawl_state.jsonl", "resumable JSONL checkpoint state file")
	cacheDir := fs.String("cache-dir", "./.cpe_cache", "local cache directory for CISA KEV / NVD 2.0 responses")
	backfillFP := fs.String("backfill-fp", "", "optional existing JSONL pack (e.g. templates/fingerprints/oss_community.jsonl) to backfill with discovered CPEs")
	seedCPEs := fs.String("seed-cpes", "", "optional comma-separated explicit CPE 2.3 URIs to prioritize/test")
	kevFile := fs.String("kev-file", "", "optional local CISA KEV JSON file")
	skipKEV := fs.Bool("skip-kev", false, "skip fetching CISA KEV catalog")
	nvdFile := fs.String("nvd-file", "", "optional local NVD API 2.0 CVE JSON file(s), comma-separated")
	cpeFile := fs.String("cpe-file", "", "optional local NIST CPE 2.0 JSON or line-delimited CPE 2.3 / JSONL file")
	fetchNVD := fs.Bool("fetch-nvd", true, "fetch NVD API 2.0 AV:N network-exploitable CVEs to harvest target CPEs and GitHub refs")
	nvdPages := fs.Int("nvd-pages", 10, "max NVD API 2.0 CVE pages (2000 CVEs/page)")
	nvdSevs := fs.String("nvd-severities", "CRITICAL,HIGH", "comma-separated CVSS v3 severities for NVD CVE harvest")
	fetchCPEDict := fs.Bool("fetch-cpe-dict", false, "also paginate NVD CPE 2.0 dictionary for broader CPE coverage and backfill")
	cpePages := fs.Int("cpe-pages", 5, "max NVD CPE 2.0 dictionary pages (10,000 CPEs/page)")
	nvdAPIKey := fs.String("nvd-api-key", "", "NIST NVD API key (or NVD_API_KEY env)")
	githubTokens := fs.String("github-tokens", "", "comma-separated GitHub personal access tokens for round-robin (or GITHUB_TOKENS / GITHUB_TOKEN env)")
	githubSearch := fs.Bool("github-search", true, "fallback to GitHub Search API when CPE lacks an explicit GitHub reference")
	enableDocker := fs.Bool("enable-docker", false, "enable Stage 2B ephemeral loopback-only Docker sandbox prober")
	dockerWorkers := fs.Int("docker-workers", 3, "concurrent Docker sandbox containers when --enable-docker is set")
	llmProvider := fs.String("llm-provider", "auto", "Stage 2C LLM protocol: auto|vertex|openai|deepseek")
	llmBaseURL := fs.String("llm-base-url", "", "Stage 2C LLM endpoint base URL (or LLM_BASE_URL env)")
	llmAPIKey := fs.String("llm-api-key", "", "Stage 2C LLM API key (or LLM_API_KEY env)")
	llmModel := fs.String("llm-model", "", "Stage 2C primary model (e.g. deepseek-flash, gemini-3.8-flash; or LLM_MODEL env)")
	llmUpgradeModel := fs.String("llm-upgrade-model", "", "optional Stage 2C frontier escalation model on KEV/rejected drafts (e.g. deepseek-v4-pro, gemini-4-argon; or LLM_UPGRADE_MODEL env)")
	llmProject := fs.String("llm-project", "", "optional GCP project number/ID for Vertex global models (auto-discovered if omitted; or LLM_PROJECT env)")
	llmQPS := fs.Float64("llm-qps", 0, "optional Stage 2C LLM client rate limit in requests/sec (0 = unlimited; or LLM_QPS env)")
	llmTest := fs.Bool("llm-test", false, "test Stage 2C LLM connectivity (primary + optional upgrade model) and exit")
	negCorpus := fs.String("neg-corpus", "", "optional scanned assets.jsonl negative corpus to augment built-in 36-specimen FP gate")
	maxFPRate := fs.Float64("max-fp-rate", 0.001, "maximum tolerated false-positive rate on external negative corpus (default 0.001 = 0.1%)")
	workers := fs.Int("workers", 8, "concurrent CPE processing workers")
	maxProducts := fs.Int("max-products", 2000, "maximum priority-ranked CPE products to process in this run (0 = unlimited)")
	includeExisting := fs.Bool("include-existing", false, "also process CPEs already matched by loaded templates")
	dryRun := fs.Bool("dry-run", false, "run funnel, miners, and FP gate without writing output/state files")
	_ = fs.Parse(args)

	if *nvdAPIKey == "" {
		*nvdAPIKey = os.Getenv("NVD_API_KEY")
	}
	if *githubTokens == "" {
		*githubTokens = os.Getenv("GITHUB_TOKENS")
		if *githubTokens == "" {
			*githubTokens = os.Getenv("GITHUB_TOKEN")
		}
	}
	if *llmBaseURL == "" {
		*llmBaseURL = os.Getenv("LLM_BASE_URL")
	}
	if *llmAPIKey == "" {
		*llmAPIKey = os.Getenv("LLM_API_KEY")
	}
	if *llmModel == "" {
		*llmModel = os.Getenv("LLM_MODEL")
	}
	if *llmUpgradeModel == "" {
		*llmUpgradeModel = os.Getenv("LLM_UPGRADE_MODEL")
	}
	if *llmProject == "" {
		*llmProject = os.Getenv("LLM_PROJECT")
	}
	if *llmProvider == "auto" && os.Getenv("LLM_PROVIDER") != "" {
		*llmProvider = os.Getenv("LLM_PROVIDER")
	}
	if *llmQPS == 0 && os.Getenv("LLM_QPS") != "" {
		if q, qerr := strconv.ParseFloat(strings.TrimSpace(os.Getenv("LLM_QPS")), 64); qerr == nil && q > 0 {
			*llmQPS = q
		}
	}

	llmCfg := cpegen.LLMConfig{
		Provider:     *llmProvider,
		BaseURL:      *llmBaseURL,
		APIKey:       *llmAPIKey,
		Model:        *llmModel,
		UpgradeModel: *llmUpgradeModel,
		ProjectID:    *llmProject,
		QPS:          *llmQPS,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *llmTest {
		miner := cpegen.NewLLMMiner(llmCfg)
		if !miner.Enabled() {
			fmt.Fprintln(os.Stderr, "[cpe-crawl] --llm-test failed: no --llm-api-key / LLM_API_KEY configured")
			return 1
		}
		fmt.Printf("[cpe-crawl] testing LLM provider=%s primary=%s ...\n", miner.Provider(), miner.PrimaryModel())
		out, err := miner.TestConnectivity(ctx, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "[cpe-crawl] primary model %s FAILED: %v\n", miner.PrimaryModel(), err)
			return 1
		}
		fmt.Printf("[cpe-crawl] primary model %s OK: %s\n", miner.PrimaryModel(), strings.TrimSpace(out))
		if miner.UpgradeModel() != "" {
			fmt.Printf("[cpe-crawl] testing upgrade model=%s ...\n", miner.UpgradeModel())
			uout, uerr := miner.TestConnectivity(ctx, miner.UpgradeModel())
			if uerr != nil {
				fmt.Fprintf(os.Stderr, "[cpe-crawl] upgrade model %s FAILED: %v\n", miner.UpgradeModel(), uerr)
				return 1
			}
			fmt.Printf("[cpe-crawl] upgrade model %s OK: %s\n", miner.UpgradeModel(), strings.TrimSpace(uout))
		}
		return 0
	}

	dslEng, _, err := loadTemplates(*templatesDir, *extraRules, "", false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[cpe-crawl] warn: loading templates %s: %v\n", *templatesDir, err)
	}

	var seeds []string
	if strings.TrimSpace(*seedCPEs) != "" {
		for _, s := range strings.Split(*seedCPEs, ",") {
			if s = strings.TrimSpace(s); s != "" {
				seeds = append(seeds, s)
			}
		}
	}
	var sevs []string
	for _, s := range strings.Split(*nvdSevs, ",") {
		if s = strings.TrimSpace(strings.ToUpper(s)); s != "" {
			sevs = append(sevs, s)
		}
	}
	var ghToks []string
	for _, t := range strings.Split(*githubTokens, ",") {
		if t = strings.TrimSpace(t); t != "" {
			ghToks = append(ghToks, t)
		}
	}

	logf := func(format string, a ...any) {
		fmt.Fprintf(os.Stderr, time.Now().Format("15:04:05")+" "+format+"\n", a...)
	}

	rep, err := cpegen.RunCrawlPipeline(ctx, cpegen.CrawlConfig{
		Funnel: cpegen.FunnelConfig{
			NVDAPIKey:       *nvdAPIKey,
			KEVFile:         *kevFile,
			SkipKEV:         *skipKEV,
			NVDFile:         *nvdFile,
			CPEFile:         *cpeFile,
			SeedCPEs:        seeds,
			FetchNVDNetwork: *fetchNVD,
			NVDMaxPages:     *nvdPages,
			NVDSeverities:   sevs,
			FetchCPEDict:    *fetchCPEDict,
			CPEMaxPages:     *cpePages,
			CacheDir:        *cacheDir,
			MaxProducts:     *maxProducts,
			IncludeExisting: *includeExisting,
		},
		GitHubTokens:   ghToks,
		GitHubSearch:   *githubSearch,
		EnableDocker:   *enableDocker,
		DockerWorkers:  *dockerWorkers,
		LLM:            llmCfg,
		NegCorpusPath:  *negCorpus,
		MaxFPRate:      *maxFPRate,
		OutPath:        *outPath,
		DraftsPath:     *draftsPath,
		StatePath:      *statePath,
		BackfillFPPath: *backfillFP,
		Workers:        *workers,
		DryRun:         *dryRun,
		Logf:           logf,
	}, dslEng)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[cpe-crawl] error: %v\n", err)
		return 1
	}

	fmt.Printf("[cpe-crawl] DONE in %s | candidates=%d resumed_skipped=%d processed=%d | passed=%d (github=%d docker=%d llm=%d upgrade=%d) | drafts=%d none=%d err=%d | backfilled=%d | out=%s\n",
		rep.Duration.Round(time.Millisecond),
		rep.TotalCandidates, rep.ResumedSkipped, rep.Processed,
		rep.Passed, rep.PassedGitHub, rep.PassedDocker, rep.PassedLLM, rep.PassedUpgrade,
		rep.Drafts, rep.NoEvidence, rep.Errors, rep.BackfilledRules, *outPath)
	return 0
}
