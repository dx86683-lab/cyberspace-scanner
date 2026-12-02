package discovery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/metrics"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
)

// EndpointObservation captures per-endpoint L4 outcomes distinguishing closed/refused,
// timeout/filtered, ICMP unreachable, and open endpoints (DI-03 / DI-04).
type EndpointObservation struct {
	TaskID     string    `json:"task_id"`
	IP         string    `json:"ip"`
	Port       uint16    `json:"port"`
	Transport  string    `json:"transport"` // "tcp" | "udp"
	Outcome    string    `json:"outcome"`   // "open" | "refused" | "timeout" | "icmp_unreach" | "empty" | "error"
	Error      string    `json:"error,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
}

// Config controls the discovery worker behavior.
type Config struct {
	Engine          string // "connect" | "raw" (AF_PACKET SYN) | "stdin" (ZMap/Masscan pipe)
	Workers         int
	ConnectTimeout  time.Duration
	Seed            uint64
	Retries         int // Number of transmit passes (default 1; set 2 for lossy Internet paths)
	RawWaitAfter    time.Duration
	Exclude         *netengine.ExcludeList
	CheckpointPath  string
	StdinReader     io.Reader                 // used when Engine == "stdin" (defaults to os.Stdin)
	IPv6Seeds       []netip.Addr              // optional IPv6 hitlist seeds for 6Tree/6Hit TGA scanning
	IPv6Budget      int                       // max generated IPv6 targets (default 1024 when IPv6Seeds set)
	IPv6AliasCheck  bool                      // enable Gasser IMC '18 16-probe orthogonal-nibble aliased /64 filter
	ObservationSink func(EndpointObservation) // optional per-endpoint outcome callback for DI-03/DI-04 accounting
}

// Worker consumes ScanTasks, permutes (IP, Port) via BlackRock, and publishes DiscoveryHits.
type Worker struct {
	bus       transport.Bus
	cfg       Config
	udpProbes map[uint16][]StatelessUDPProbe

	taskMu         sync.Mutex
	activeTask     *schema.ScanTask
	activeCancel   context.CancelFunc
	taskPubErr     error
	taskEmitted    map[string]struct{}
	cancelledTasks map[string]struct{}
}

// NewWorker creates a new discovery worker.
func NewWorker(bus transport.Bus, cfg Config) *Worker {
	if cfg.Engine == "" {
		cfg.Engine = "connect"
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 64
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 1200 * time.Millisecond
	}
	if cfg.Seed == 0 {
		cfg.Seed = 0x20261127
	}
	if cfg.RawWaitAfter <= 0 {
		cfg.RawWaitAfter = 1500 * time.Millisecond
	}
	udpMap := make(map[uint16][]StatelessUDPProbe)
	for _, p := range DefaultUDPProbes() {
		for _, port := range p.DefaultPorts() {
			udpMap[port] = append(udpMap[port], p)
		}
	}
	return &Worker{bus: bus, cfg: cfg, udpProbes: udpMap}
}

// CancelTask marks taskID cancelled and aborts any matching in-flight discovery execution immediately (CT-05).
func (w *Worker) CancelTask(taskID string) {
	if taskID == "" {
		return
	}
	w.taskMu.Lock()
	if w.cancelledTasks == nil {
		w.cancelledTasks = make(map[string]struct{})
	}
	if len(w.cancelledTasks) >= 10000 {
		w.cancelledTasks = make(map[string]struct{})
	}
	w.cancelledTasks[taskID] = struct{}{}
	var cancelFn context.CancelFunc
	if w.activeTask != nil && w.activeTask.TaskID == taskID {
		cancelFn = w.activeCancel
	}
	w.taskMu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
}

func (w *Worker) isTaskCancelled(taskID string) bool {
	if taskID == "" {
		return false
	}
	w.taskMu.Lock()
	_, ok := w.cancelledTasks[taskID]
	w.taskMu.Unlock()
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

// Run processes tasks from TopicScanTasks until the topic closes or ctx is cancelled.
// When backed by a durable DeliveryBus (e.g. NATS JetStream), tasks receive periodic InProgress()
// heartbeats while running and are explicitly Acked on completion or Naked on failure/shutdown.
func (w *Worker) Run(ctx context.Context) error {
	stopCancel := w.startCancelListener(ctx)
	defer stopCancel()

	if db, ok := w.bus.(transport.DeliveryBus); ok {
		dch, err := db.SubscribeDelivery(ctx, transport.TopicScanTasks, 128)
		if err != nil {
			return err
		}
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case deliv, ok := <-dch:
				if !ok {
					return nil
				}
				task, ok := deliv.Payload.(*schema.ScanTask)
				if !ok || task == nil {
					_ = deliv.Ack()
					continue
				}
				if w.isTaskCancelled(task.TaskID) {
					_ = deliv.Ack()
					continue
				}
				taskCtx, taskCancel := context.WithCancel(ctx)
				w.taskMu.Lock()
				w.activeCancel = taskCancel
				w.taskMu.Unlock()
				stopHB := make(chan struct{})
				go func(d *transport.Delivery) {
					tk := time.NewTicker(20 * time.Second)
					defer tk.Stop()
					for {
						select {
						case <-stopHB:
							return
						case <-ctx.Done():
							return
						case <-tk.C:
							_ = d.InProgress()
						}
					}
				}(deliv)
				execErr := w.executeTask(taskCtx, task)
				close(stopHB)
				taskCancel()
				w.taskMu.Lock()
				w.activeCancel = nil
				w.taskMu.Unlock()
				if ctx.Err() != nil {
					_ = deliv.Nak(0)
					return ctx.Err()
				}
				if w.isTaskCancelled(task.TaskID) {
					_ = deliv.Ack()
					continue
				}
				if execErr != nil {
					fmt.Fprintf(os.Stderr, "[discovery] task %s failed (naking for redelivery): %v\n", task.TaskID, execErr)
					_ = deliv.Nak(2 * time.Second)
					continue
				}
				_ = deliv.Ack()
			}
		}
	}

	ch, err := w.bus.Subscribe(transport.TopicScanTasks, 128)
	if err != nil {
		return err
	}
	var firstErr error
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case msg, ok := <-ch:
			if !ok {
				return firstErr
			}
			task, ok := msg.(*schema.ScanTask)
			if !ok || task == nil {
				continue
			}
			if w.isTaskCancelled(task.TaskID) {
				continue
			}
			taskCtx, taskCancel := context.WithCancel(ctx)
			w.taskMu.Lock()
			w.activeCancel = taskCancel
			w.taskMu.Unlock()
			err := w.executeTask(taskCtx, task)
			taskCancel()
			w.taskMu.Lock()
			w.activeCancel = nil
			w.taskMu.Unlock()
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if w.isTaskCancelled(task.TaskID) {
					continue
				}
				if firstErr == nil {
					firstErr = err
				}
			}
		}
	}
}

func (w *Worker) publishHit(ctx context.Context, hit *schema.DiscoveryHit) {
	if hit != nil {
		tr := hit.Transport
		if tr == "" {
			tr = "tcp"
		}
		canonIP := hit.IP
		if addr, err := netip.ParseAddr(strings.TrimSpace(hit.IP)); err == nil {
			canonIP = addr.Unmap().String()
		}
		dedupKey := fmt.Sprintf("%s|%d|%s", canonIP, hit.Port, tr)
		w.taskMu.Lock()
		at := w.activeTask
		if w.taskEmitted != nil {
			if _, dup := w.taskEmitted[dedupKey]; dup {
				w.taskMu.Unlock()
				return
			}
			if len(w.taskEmitted) < 500000 {
				w.taskEmitted[dedupKey] = struct{}{}
			}
		}
		w.taskMu.Unlock()
		if at != nil {
			if hit.Tenant == "" {
				hit.Tenant = at.Tenant
			}
			if len(hit.Exclude) == 0 && len(at.Exclude) > 0 {
				hit.Exclude = at.Exclude
			}
			if hit.MaxOpenPortsPerIP <= 0 && at.MaxOpenPortsPerIP > 0 {
				hit.MaxOpenPortsPerIP = at.MaxOpenPortsPerIP
			}
			// PR-02: Only authorize Alt-Svc UDP follow-up on hit.Port when that exact port is in UDP scope.
			if !hit.AllowUDP {
				if at.UDP {
					hit.AllowUDP = true
				} else {
					for _, up := range at.UDPPorts {
						if up == hit.Port {
							hit.AllowUDP = true
							break
						}
					}
				}
			}
		}
	}
	if err := w.bus.Publish(ctx, transport.TopicScanDiscovered, hit); err != nil {
		if ctx.Err() == nil && !errors.Is(err, transport.ErrTopicClosed) {
			w.taskMu.Lock()
			if w.taskPubErr == nil {
				w.taskPubErr = err
			}
			w.taskMu.Unlock()
			if n := metrics.Default.BusPublishErrors.Add(1); n == 1 || n%1000 == 0 {
				fmt.Fprintf(os.Stderr, "[discovery] publish hit %s:%d failed (#%d): %v\n", hit.IP, hit.Port, n, err)
			}
		}
	}
}

func (w *Worker) beginTask(task *schema.ScanTask) bool {
	w.taskMu.Lock()
	defer w.taskMu.Unlock()
	if task != nil && task.TaskID != "" {
		if _, cancelled := w.cancelledTasks[task.TaskID]; cancelled {
			return false
		}
	}
	w.activeTask = task
	w.taskPubErr = nil
	w.taskEmitted = make(map[string]struct{}, 256)
	return true
}

func (w *Worker) finishTaskErr(execErr error) error {
	w.taskMu.Lock()
	pubErr := w.taskPubErr
	w.activeTask = nil
	w.taskPubErr = nil
	w.taskEmitted = nil
	w.taskMu.Unlock()
	if execErr != nil {
		return execErr
	}
	return pubErr
}

type targetPair struct {
	ip   string
	port uint16
	snis []string
}

func (w *Worker) effectiveExclude(task *schema.ScanTask) (*netengine.ExcludeList, error) {
	if task == nil || len(task.Exclude) == 0 {
		return w.cfg.Exclude, nil
	}
	merged, err := netengine.NewExcludeList(task.Exclude)
	if err != nil {
		return nil, err
	}
	if w.cfg.Exclude != nil {
		merged.Merge(w.cfg.Exclude)
	}
	return merged, nil
}

func dedupePorts(ports []uint16) []uint16 {
	if len(ports) <= 1 {
		return ports
	}
	seen := make(map[uint16]struct{}, len(ports))
	out := make([]uint16, 0, len(ports))
	for _, p := range ports {
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

func (w *Worker) executeTask(ctx context.Context, task *schema.ScanTask) (retErr error) {
	if task != nil {
		cp := *task
		cp.Ports = dedupePorts(task.Ports)
		cp.UDPPorts = dedupePorts(task.UDPPorts)
		task = &cp
	}
	if !w.beginTask(task) {
		return context.Canceled
	}
	defer func() {
		retErr = w.finishTaskErr(retErr)
	}()

	effExclude, err := w.effectiveExclude(task)
	if err != nil {
		return err
	}

	if w.cfg.Engine == "stdin" {
		r := w.cfg.StdinReader
		if r == nil {
			r = os.Stdin
		}
		_, err := StreamStdinDiscovery(ctx, r, w.bus, task, effExclude)
		return err
	}

	// Compile Targets before ExplicitPairs so overlapping (IP, Port) targets across ExplicitPairs
	// and Targets × Ports are assigned deterministically to exactly ONE shard cluster-wide (DI-08).
	var (
		ips      *netengine.IPv4TargetSet
		ipv6s    []string
		excluded uint64
	)
	if len(task.Targets) > 0 {
		ips, ipv6s, excluded, err = CompileDualStackTargets(task.Targets, effExclude)
		if err != nil {
			return err
		}
		if excluded > 0 {
			metrics.Default.DiscoveryExcluded.Add(excluded)
		}
	}

	// GPS-Lite predictive explicit (IP, Port) targets (SIGCOMM '22 two-stage scan).
	// PR-02 / DI-07: Never dial TCP when task.UDP marks a UDP-only scan task.
	if len(task.ExplicitPairs) > 0 {
		if task.UDP {
			return fmt.Errorf("explicit host:port pairs are TCP-only and not supported for UDP-only tasks (%d pairs)", len(task.ExplicitPairs))
		}
		if err := w.executeExplicitPairs(ctx, task, effExclude, ips, ipv6s); err != nil {
			return err
		}
	}

	// 6Tree / 6Hit UCB1 IPv6 Target Generation + Gasser IMC '18 Aliased /64 Filter.
	// PR-02 / DI-07: Skip TCP IPv6 TGA on UDP-only tasks.
	if len(w.cfg.IPv6Seeds) > 0 && !task.UDP && len(task.Ports) > 0 {
		if err := w.executeIPv6TGA(ctx, task, effExclude); err != nil {
			return err
		}
	}

	if len(task.Targets) == 0 {
		return nil
	}
	if (ips == nil || ips.Total() == 0) && len(ipv6s) == 0 || (len(task.Ports) == 0 && len(task.UDPPorts) == 0) {
		return nil
	}

	// DI-05/DI-07: Fail visibly instead of silently succeeding with zero UDP sends on IPv6-only targets.
	ipv6OnlyUDP := len(ipv6s) > 0 && ips.Total() == 0 && (task.UDP || len(task.UDPPorts) > 0)
	if ipv6OnlyUDP && (task.UDP || len(task.Ports) == 0) {
		return fmt.Errorf("udp discovery over IPv6-only targets is not supported (%d IPv6 targets, 0 IPv4 targets)", len(ipv6s))
	}

	if len(ipv6s) > 0 && !task.UDP && len(task.Ports) > 0 {
		if err := w.executeIPv6Connect(ctx, task, ipv6s); err != nil {
			return err
		}
	}
	if ips.Total() == 0 {
		if ipv6OnlyUDP {
			return fmt.Errorf("udp discovery stage over IPv6-only targets is not supported (%d IPv6 targets, 0 IPv4 targets)", len(ipv6s))
		}
		return nil
	}

	if task.UDP {
		udpPorts := task.UDPPorts
		if len(udpPorts) == 0 {
			udpPorts = task.Ports
		}
		err := w.executeUDP(ctx, task, ips, udpPorts, effExclude)
		if err == nil && len(ipv6s) > 0 {
			return fmt.Errorf("udp discovery skipped %d IPv6 targets (IPv6 UDP unsupported)", len(ipv6s))
		}
		return err
	}
	var udpStageErr error
	if len(task.UDPPorts) > 0 {
		if err := w.executeUDP(ctx, task, ips, task.UDPPorts, effExclude); err != nil {
			if ctx.Err() != nil {
				return err
			}
			// DI-07: Preserve UDP stage failure even in mixed TCP+UDP tasks so callers observe the failure.
			udpStageErr = fmt.Errorf("udp discovery stage failed: %w", err)
		} else if len(ipv6s) > 0 {
			udpStageErr = fmt.Errorf("udp discovery stage skipped %d IPv6 targets (IPv6 UDP unsupported)", len(ipv6s))
		}
	}
	if len(task.Ports) == 0 {
		return udpStageErr
	}
	if w.cfg.Engine == "lzr" {
		if err := w.executeRawLZR(ctx, task, ips); err == nil {
			return udpStageErr
		} else if ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "[discovery] raw userspace LZR unavailable (%v), falling back to raw SYN / tcp connect\n", err)
		} else {
			return err
		}
	}
	if w.cfg.Engine == "raw" || w.cfg.Engine == "lzr" {
		if err := w.executeRawSYN(ctx, task, ips); err == nil {
			return udpStageErr
		} else if ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "[discovery] raw SYN unavailable (%v), falling back to tcp connect\n", err)
		} else {
			return err
		}
	}
	if err := w.executeTCPConnect(ctx, task, ips); err != nil {
		return err
	}
	return udpStageErr
}

func (w *Worker) executeIPv6Connect(ctx context.Context, task *schema.ScanTask, ipv6s []string) error {
	total := uint64(len(ipv6s)) * uint64(len(task.Ports))
	if total == 0 {
		return nil
	}
	// DI-08: Honor distributed ShardID/ShardTotal across IPv6 endpoints so each endpoint is owned by exactly one shard.
	start, end := netengine.ShardBounds(total, task.ShardID, task.ShardTotal)
	if start >= end {
		return nil
	}
	workers := w.cfg.Workers
	if workers > 64 {
		workers = 64
	}
	dialer := &net.Dialer{Timeout: w.cfg.ConnectTimeout}
	limiter := netengine.NewAdaptiveLimiter(task.RatePPS, task.Profile == schema.ProfileIntranet)
	jobs := make(chan targetPair, workers*2)
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for pair := range jobs {
				if ctx.Err() != nil {
					return
				}
				metrics.Default.DiscoverySent.Add(1)
				t0 := time.Now()
				conn, err := dialer.DialContext(ctx, "tcp6", net.JoinHostPort(pair.ip, fmt.Sprintf("%d", pair.port)))
				if err != nil {
					w.recordOutcome(task.TaskID, pair.ip, pair.port, "tcp", classifyTCPDialError(err), err)
					continue
				}
				w.recordOutcome(task.TaskID, pair.ip, pair.port, "tcp", "open", nil)
				rtt := float64(time.Since(t0).Microseconds()) / 1000.0
				_ = conn.Close()
				metrics.Default.DiscoveryHits.Add(1)
				w.publishHit(ctx, &schema.DiscoveryHit{
					TaskID:       task.TaskID,
					IP:           pair.ip,
					Port:         pair.port,
					Transport:    "tcp",
					RTTMillis:    rtt,
					SNIs:         pair.snis,
					DiscoveredAt: time.Now().UTC(),
				})
			}
		}()
	}

	numPorts := uint64(len(task.Ports))
	for idx := start; idx < end; idx++ {
		ipStr := ipv6s[idx/numPorts]
		port := task.Ports[idx%numPorts]
		var snis []string
		if task.SNIMap != nil {
			snis = task.SNIMap[ipStr]
		}
		if err := limiter.Wait(ctx); err != nil {
			close(jobs)
			wg.Wait()
			return err
		}
		select {
		case jobs <- targetPair{ip: ipStr, port: port, snis: snis}:
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return ctx.Err()
		}
	}
	close(jobs)
	wg.Wait()
	return nil
}

// executeExplicitPairs scans a ranked list of GPS-predicted (IP, Port) targets while honoring
// rate limits, deterministic sharding, per-endpoint outcome observation (DI-03), cross-shard
// deduplication against duplicate pairs and Targets × Ports overlap (DI-08), and dynamic exclusions.
func (w *Worker) executeExplicitPairs(ctx context.Context, task *schema.ScanTask, excl *netengine.ExcludeList, coveredV4 *netengine.IPv4TargetSet, coveredV6 []string) error {
	var tcpPortSet map[uint16]struct{}
	if !task.UDP && len(task.Ports) > 0 {
		tcpPortSet = make(map[uint16]struct{}, len(task.Ports))
		for _, p := range task.Ports {
			tcpPortSet[p] = struct{}{}
		}
	}
	var v6Set map[string]struct{}
	if len(coveredV6) > 0 {
		v6Set = make(map[string]struct{}, len(coveredV6))
		for _, ip := range coveredV6 {
			v6Set[ip] = struct{}{}
		}
	}

	seenPairs := make(map[string]struct{}, len(task.ExplicitPairs))
	uniquePairs := make([]schema.HostPort, 0, len(task.ExplicitPairs))
	for _, hp := range task.ExplicitPairs {
		ipStr := strings.TrimSpace(hp.IP)
		if ipStr == "" || hp.Port == 0 {
			continue
		}
		var parsedAddr netip.Addr
		if addr, err := netip.ParseAddr(ipStr); err == nil {
			if addr.Is4In6() {
				addr = addr.Unmap()
			}
			parsedAddr = addr
			ipStr = addr.String()
		}
		if excl != nil && excl.ContainsString(ipStr) {
			metrics.Default.DiscoveryExcluded.Add(1)
			continue
		}
		pk := fmt.Sprintf("%s:%d", ipStr, hp.Port)
		if _, dup := seenPairs[pk]; dup {
			continue
		}
		seenPairs[pk] = struct{}{}
		// Skip pairs already covered by Targets × Ports, which shards deterministically via ShardBounds.
		if tcpPortSet != nil {
			if _, hasPort := tcpPortSet[hp.Port]; hasPort && parsedAddr.IsValid() {
				if parsedAddr.Is4() && coveredV4 != nil {
					b := parsedAddr.As4()
					u := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
					if coveredV4.Contains(u) {
						continue
					}
				} else if parsedAddr.Is6() && v6Set != nil {
					if _, hasIP := v6Set[ipStr]; hasIP {
						continue
					}
				}
			}
		}
		uniquePairs = append(uniquePairs, schema.HostPort{IP: ipStr, Port: hp.Port})
	}
	if len(uniquePairs) == 0 {
		return nil
	}
	start, end := netengine.ShardBounds(uint64(len(uniquePairs)), task.ShardID, task.ShardTotal)
	if start >= end {
		return nil
	}

	workers := w.cfg.Workers
	if workers <= 0 {
		workers = 64
	}
	dialer := &net.Dialer{Timeout: w.cfg.ConnectTimeout}
	limiter := netengine.NewAdaptiveLimiter(task.RatePPS, task.Profile == schema.ProfileIntranet)
	jobs := make(chan targetPair, workers*2)
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for pair := range jobs {
				if ctx.Err() != nil {
					return
				}
				netProto := "tcp4"
				if strings.Contains(pair.ip, ":") {
					netProto = "tcp6"
				}
				metrics.Default.DiscoverySent.Add(1)
				t0 := time.Now()
				conn, err := dialer.DialContext(ctx, netProto, net.JoinHostPort(pair.ip, fmt.Sprintf("%d", pair.port)))
				if err != nil {
					w.recordOutcome(task.TaskID, pair.ip, pair.port, "tcp", classifyTCPDialError(err), err)
					continue
				}
				w.recordOutcome(task.TaskID, pair.ip, pair.port, "tcp", "open", nil)
				rtt := float64(time.Since(t0).Microseconds()) / 1000.0
				_ = conn.Close()
				metrics.Default.DiscoveryHits.Add(1)
				w.publishHit(ctx, &schema.DiscoveryHit{
					TaskID:       task.TaskID,
					IP:           pair.ip,
					Port:         pair.port,
					Transport:    "tcp",
					RTTMillis:    rtt,
					SNIs:         pair.snis,
					DiscoveredAt: time.Now().UTC(),
				})
			}
		}()
	}

	for idx := start; idx < end; idx++ {
		hp := uniquePairs[idx]
		if err := limiter.Wait(ctx); err != nil {
			close(jobs)
			wg.Wait()
			return err
		}
		var snis []string
		if task.SNIMap != nil {
			snis = task.SNIMap[hp.IP]
		}
		select {
		case jobs <- targetPair{ip: hp.IP, port: hp.Port, snis: snis}:
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return ctx.Err()
		}
	}
	close(jobs)
	wg.Wait()
	return nil
}

// executeIPv6TGA runs 6Tree entropy-split + 6Hit UCB1 online feedback target generation over
// IPv6 hitlist seeds, optionally filtering aliased /64 prefixes via Gasser's 16-probe detector.
func (w *Worker) executeIPv6TGA(ctx context.Context, task *schema.ScanTask, excl *netengine.ExcludeList) error {
	budget := w.cfg.IPv6Budget
	if budget <= 0 {
		budget = 1024
	}
	dialer := &net.Dialer{Timeout: w.cfg.ConnectTimeout}
	probePort := task.Ports[0]

	var aliased *AliasedPrefixDetector
	if w.cfg.IPv6AliasCheck {
		aliased = NewAliasedPrefixDetector(12)
		checked := make(map[netip.Prefix]bool)
		probeAlive := func(pctx context.Context, addr netip.Addr) bool {
			c, err := dialer.DialContext(pctx, "tcp6", net.JoinHostPort(addr.String(), fmt.Sprintf("%d", probePort)))
			if err != nil {
				return false
			}
			_ = c.Close()
			return true
		}
		for _, s := range w.cfg.IPv6Seeds {
			if !s.Is6() {
				continue
			}
			if p64, err := s.Prefix(64); err == nil && !checked[p64] {
				checked[p64] = true
				aliased.CheckPrefix(ctx, p64, probeAlive)
			}
		}
	}

	tga := NewIPv6TGA(w.cfg.IPv6Seeds, 16, excl, aliased)
	if tga.RegionCount() == 0 {
		return nil
	}

	limiter := netengine.NewAdaptiveLimiter(task.RatePPS, task.Profile == schema.ProfileIntranet)
	probed := 0
	for probed < budget && ctx.Err() == nil {
		batchSize := 64
		if budget-probed < batchSize {
			batchSize = budget - probed
		}
		addrs := tga.NextBatch(batchSize)
		if len(addrs) == 0 {
			break
		}
		var wg sync.WaitGroup
		sem := make(chan struct{}, 32)
		for _, addr := range addrs {
			if ctx.Err() != nil {
				break
			}
			probed++
			if err := limiter.Wait(ctx); err != nil {
				break
			}
			a := addr
			sem <- struct{}{}
			wg.Add(1)
			go func() {
				defer func() {
					<-sem
					wg.Done()
				}()
				ipStr := a.String()
				anyHit := false
				for _, port := range task.Ports {
					if ctx.Err() != nil {
						return
					}
					metrics.Default.DiscoverySent.Add(1)
					t0 := time.Now()
					conn, err := dialer.DialContext(ctx, "tcp6", net.JoinHostPort(ipStr, fmt.Sprintf("%d", port)))
					if err != nil {
						continue
					}
					rtt := float64(time.Since(t0).Microseconds()) / 1000.0
					_ = conn.Close()
					anyHit = true
					metrics.Default.DiscoveryHits.Add(1)
					w.publishHit(ctx, &schema.DiscoveryHit{
						TaskID:       task.TaskID,
						IP:           ipStr,
						Port:         port,
						Transport:    "tcp",
						RTTMillis:    rtt,
						DiscoveredAt: time.Now().UTC(),
					})
				}
				if anyHit {
					tga.Feedback(a, true)
				}
			}()
		}
		wg.Wait()
	}
	return ctx.Err()
}

func (w *Worker) executeRawSYN(ctx context.Context, task *schema.ScanTask, ips *netengine.IPv4TargetSet) error {
	sample, ok := ips.SampleIP()
	if !ok {
		return nil
	}
	sampleIP := netengine.Uint32ToIPv4(sample).String()
	route, err := netengine.ResolveDefaultRoute(sampleIP)
	if err != nil {
		return err
	}
	eng, err := netengine.OpenAFPacket(route.InterfaceName)
	if err != nil {
		return err
	}
	defer func() { _ = eng.Close() }()

	tpl := netengine.NewPacketTemplate(route.SrcMAC, route.GatewayMAC, route.SrcIP)
	cookies := netengine.NewCookieGen()
	const (
		srcPortBase uint16 = 40000
		srcPortSpan uint16 = 256
		maxBatch           = 64
	)

	numPorts := uint64(len(task.Ports))
	total := ips.Total() * numPorts
	start, end := netengine.ShardBounds(total, task.ShardID, task.ShardTotal)
	if cp, err := LoadCheckpoint(w.cfg.CheckpointPath); err == nil && cp != nil &&
		cp.TaskID == task.TaskID && cp.Total == total &&
		cp.ShardID == task.ShardID && cp.ShardTotal == task.ShardTotal &&
		cp.NextIndex > start && cp.NextIndex < end {
		start = cp.NextIndex
	}
	br := netengine.NewBlackRock(total, w.cfg.Seed, 4)

	adaptive := task.Profile == schema.ProfileIntranet
	rate := task.RatePPS
	if rate <= 0 {
		if adaptive {
			rate = 1000
		} else {
			rate = 10000
		}
	}
	limiter := netengine.NewAdaptiveLimiter(rate, adaptive)

	// Scale sendmmsg batch size with target rate: smooth small bursts on intranet, full 64-frame batches at high PPS.
	batchSize := 64
	if adaptive || rate < 2000 {
		batchSize = rate / 100
		if batchSize < 1 {
			batchSize = 1
		}
		if batchSize > 16 {
			batchSize = 16
		}
	}

	rxCtx, rxCancel := context.WithCancel(ctx)
	var rxWG sync.WaitGroup
	rxWG.Add(1)
	go func() {
		defer rxWG.Done()
		rxSlab := make([]byte, maxBatch*256)
		rxBufs := make([][]byte, maxBatch)
		rxLens := make([]int, maxBatch)
		for i := 0; i < maxBatch; i++ {
			rxBufs[i] = rxSlab[i*256 : (i+1)*256]
		}
		seen := make(map[uint64]struct{}, 4096)
		const maxSeenCap = 2000000
		var parsed netengine.ParsedSYNACK
		for {
			if rxCtx.Err() != nil {
				return
			}
			got, rerr := eng.RecvBatch(rxBufs, rxLens)
			if rerr != nil {
				if errors.Is(rerr, syscall.EAGAIN) || errors.Is(rerr, syscall.EWOULDBLOCK) || errors.Is(rerr, syscall.EINTR) {
					continue
				}
				if errors.Is(rerr, syscall.EBADF) {
					return
				}
				time.Sleep(5 * time.Millisecond)
				continue
			}
			for i := 0; i < got; i++ {
				n := rxLens[i]
				if n <= 0 || n > len(rxBufs[i]) {
					continue
				}
				if !netengine.ParseEthernetSYNACK(rxBufs[i][:n], &parsed) {
					continue
				}
				if parsed.DstPort < srcPortBase || parsed.DstPort >= srcPortBase+srcPortSpan {
					continue
				}
				if !cookies.VerifyTCPAck(parsed.SrcIP, parsed.SrcPort, parsed.DstPort, parsed.AckNum) {
					continue
				}
				key := (uint64(parsed.SrcIP) << 16) | uint64(parsed.SrcPort)
				if _, dup := seen[key]; dup {
					continue
				}
				if len(seen) < maxSeenCap {
					seen[key] = struct{}{}
				}

				ipStr := netengine.Uint32ToIPv4(parsed.SrcIP).String()
				var snis []string
				if task.SNIMap != nil {
					snis = task.SNIMap[ipStr]
				}
				metrics.Default.DiscoveryHits.Add(1)
				w.publishHit(ctx, &schema.DiscoveryHit{
					TaskID:       task.TaskID,
					IP:           ipStr,
					Port:         parsed.SrcPort,
					Transport:    "tcp",
					SNIs:         snis,
					TCP:          netengine.BuildTCPInfo(&parsed),
					DiscoveredAt: time.Now().UTC(),
				})
			}
		}
	}()

	const txSlotBytes = 96 // fits 74-byte Eth+IPv4+40B TCP SYN frame cleanly
	txSlab := make([]byte, batchSize*txSlotBytes)
	txFrames := make([][]byte, batchSize)
	passes := w.cfg.Retries
	if passes < 1 {
		passes = 1
	}
	lastCP := time.Now()
	for pass := 0; pass < passes; pass++ {
		passBR := br
		passStart := start
		if pass > 0 {
			passBR = netengine.NewBlackRock(total, w.cfg.Seed^uint64(pass*0x9e3779b9), 4)
			passStart, _ = netengine.ShardBounds(total, task.ShardID, task.ShardTotal)
		}
		for idx := passStart; idx < end; {
			rem := end - idx
			curBatch := batchSize
			if uint64(curBatch) > rem {
				curBatch = int(rem)
			}
			if err := limiter.WaitN(ctx, curBatch); err != nil {
				_ = SaveCheckpoint(w.cfg.CheckpointPath, Checkpoint{TaskID: task.TaskID, ShardID: task.ShardID, ShardTotal: task.ShardTotal, NextIndex: idx, Total: total})
				break
			}
			valid := 0
			for b := 0; b < curBatch; b++ {
				perm := passBR.Permute(idx + uint64(b))
				dstIP := ips.At(perm / numPorts)
				dstPort := task.Ports[perm%numPorts]
				srcPort := srcPortBase + uint16((perm+uint64(pass))%uint64(srcPortSpan))
				seq := cookies.TCPSyncookie(dstIP, dstPort, srcPort)
				slot := txSlab[valid*txSlotBytes : (valid+1)*txSlotBytes]
				n := tpl.BuildTCPSYN(slot, dstIP, srcPort, dstPort, seq)
				if n > 0 {
					txFrames[valid] = slot[:n]
					valid++
				}
			}
			var batchErr error
			sentInBatch := 0
			if valid > 0 {
				pending := txFrames[:valid]
				for retries := 0; len(pending) > 0 && retries < 6; retries++ {
					sent, serr := eng.SendBatch(pending)
					if sent > 0 {
						metrics.Default.DiscoverySent.Add(uint64(sent))
						sentInBatch += sent
						pending = pending[sent:]
					}
					if len(pending) == 0 {
						break
					}
					if serr == nil {
						if sent == 0 {
							batchErr = fmt.Errorf("raw SYN SendBatch stalled with %d unsent frames", len(pending))
							break
						}
						continue
					}
					if errors.Is(serr, syscall.ENOBUFS) || errors.Is(serr, syscall.EAGAIN) || errors.Is(serr, syscall.EINTR) {
						limiter.ReportCongestion()
						batchErr = serr
						time.Sleep(time.Duration(retries+1) * 2 * time.Millisecond)
						continue
					}
					batchErr = serr
					break
				}
				if len(pending) == 0 {
					batchErr = nil
				} else if batchErr == nil {
					batchErr = fmt.Errorf("raw SYN SendBatch exhausted retries with %d unsent frames", len(pending))
				}
			}
			if batchErr != nil {
				// DI-01/DI-06: Never advance checkpoint cursor past unsent frames on send failure.
				idx += uint64(sentInBatch)
				if pass == 0 && w.cfg.CheckpointPath != "" {
					_ = SaveCheckpoint(w.cfg.CheckpointPath, Checkpoint{TaskID: task.TaskID, NextIndex: idx, Total: total, ShardID: task.ShardID, ShardTotal: task.ShardTotal})
				}
				rxCancel()
				rxWG.Wait()
				return batchErr
			}
			idx += uint64(curBatch)
			if pass == 0 && w.cfg.CheckpointPath != "" && (idx-start)%5000 < uint64(curBatch) && time.Since(lastCP) >= 2*time.Second {
				_ = SaveCheckpoint(w.cfg.CheckpointPath, Checkpoint{TaskID: task.TaskID, ShardID: task.ShardID, ShardTotal: task.ShardTotal, NextIndex: idx, Total: total})
				lastCP = time.Now()
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	if w.cfg.CheckpointPath != "" && ctx.Err() == nil {
		_ = SaveCheckpoint(w.cfg.CheckpointPath, Checkpoint{TaskID: task.TaskID, ShardID: task.ShardID, ShardTotal: task.ShardTotal, NextIndex: end, Total: total})
	}

	// Wait briefly for in-flight SYN-ACK responses to arrive before stopping RX and closing AF_PACKET.
	// Always wait for rxWG before closing the fd so syscall.Close never races an in-flight recvmmsg.
	timer := time.NewTimer(w.cfg.RawWaitAfter)
	select {
	case <-ctx.Done():
		timer.Stop()
	case <-timer.C:
	}
	rxCancel()
	rxWG.Wait()
	_ = eng.Close()
	return ctx.Err()
}

// executeUDP runs a ZMap-style decoupled async TX+RX stateless UDP engine so closed/filtered UDP
// ports NEVER stall worker threads on ReadFrom timeouts (scaling cleanly from 53 PPS to 50k+ PPS).
// Probes requiring a fixed source port (RequiredSrcPort != 0) automatically get a dedicated bound socket.
func (w *Worker) executeUDP(ctx context.Context, task *schema.ScanTask, ips *netengine.IPv4TargetSet, udpPorts []uint16, excl *netengine.ExcludeList) error {
	cookies := netengine.NewCookieGen()
	rate := task.RatePPS
	if rate <= 0 {
		if task.Profile == schema.ProfileIntranet {
			rate = 1000
		} else {
			rate = 10000
		}
	}
	limiter := netengine.NewAdaptiveLimiter(rate, task.Profile == schema.ProfileIntranet)

	// Open shared ephemeral UDP socket pool (4 sockets) plus any probe-required fixed source ports.
	const numEphSockets = 4
	var ephConns []net.PacketConn
	for i := 0; i < numEphSockets; i++ {
		pc, err := net.ListenPacket("udp4", ":0")
		if err != nil {
			if i == 0 {
				return err
			}
			break
		}
		if uc, ok := pc.(*net.UDPConn); ok {
			_ = uc.SetReadBuffer(8 * 1024 * 1024)
			_ = uc.SetWriteBuffer(8 * 1024 * 1024)
		}
		ephConns = append(ephConns, pc)
	}
	fixedConns := make(map[uint16]net.PacketConn)
	for _, port := range udpPorts {
		for _, pr := range w.udpProbes[port] {
			if sp := pr.RequiredSrcPort(); sp != 0 {
				if _, exists := fixedConns[sp]; !exists {
					if pc, err := net.ListenPacket("udp4", fmt.Sprintf(":%d", sp)); err == nil {
						if uc, ok := pc.(*net.UDPConn); ok {
							_ = uc.SetReadBuffer(4 * 1024 * 1024)
							_ = uc.SetWriteBuffer(4 * 1024 * 1024)
						}
						fixedConns[sp] = pc
					}
				}
			}
		}
	}

	allConns := make([]net.PacketConn, 0, len(ephConns)+len(fixedConns))
	allConns = append(allConns, ephConns...)
	for _, pc := range fixedConns {
		allConns = append(allConns, pc)
	}

	// Track active ephemeral-reply targets (e.g. TFTP RFC 1350 TID, SSDP, mDNS) by IPv4 uint32.
	var (
		ephMu    sync.RWMutex
		ephPorts = make(map[uint32][]uint16)
		seenMu   sync.Mutex
		seenHits = make(map[string]struct{}, 1024)
	)
	const maxSeenUDPHits = 2000000

	activePorts := make(map[uint16]bool, len(udpPorts))
	for _, p := range udpPorts {
		activePorts[p] = true
	}

	rxCtx, rxCancel := context.WithCancel(ctx)
	var rxWG sync.WaitGroup
	for _, pc := range allConns {
		pc := pc
		rxWG.Add(1)
		go func() {
			defer rxWG.Done()
			rxBuf := make([]byte, 4096)
			for {
				if rxCtx.Err() != nil {
					return
				}
				_ = pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				rn, from, rerr := pc.ReadFrom(rxBuf)
				if rerr != nil || rn <= 0 {
					outcome := classifyUDPReadError(rerr, rn)
					if outcome != "timeout" {
						var fromIP string
						var fromPort uint16
						if ua, ok := from.(*net.UDPAddr); ok && ua != nil && ua.IP != nil {
							fromIP = ua.IP.String()
							fromPort = uint16(ua.Port)
						}
						w.recordOutcome(task.TaskID, fromIP, fromPort, "udp", outcome, rerr)
					}
					continue
				}
				ua, ok := from.(*net.UDPAddr)
				if !ok || ua.IP == nil {
					continue
				}
				ip4 := ua.IP.To4()
				if ip4 == nil {
					continue
				}
				ipUint := netengine.IPv4ToUint32(ip4)
				ipStr := ip4.String()
				// Drop spoofed or out-of-scope UDP replies not belonging to active scan targets.
				if !ips.Contains(ipUint) || (excl != nil && excl.ContainsString(ipStr)) {
					continue
				}
				srcPort := uint16(ua.Port)

				// Candidate destination ports to match against probes: direct srcPort first,
				// then any ephemeral-reply ports recently probed on this IP (TFTP/SSDP/mDNS).
				candPorts := make([]uint16, 0, 4)
				if activePorts[srcPort] {
					candPorts = append(candPorts, srcPort)
				}
				ephMu.RLock()
				for _, ep := range ephPorts[ipUint] {
					if ep != srcPort {
						candPorts = append(candPorts, ep)
					}
				}
				ephMu.RUnlock()

				now := time.Now().UTC()
				curBucket := uint32(now.Unix() / 60)
				matched := false
				for _, tp := range candPorts {
					for _, probe := range w.udpProbes[tp] {
						// Check current and previous minute cookie bucket across minute boundaries.
						for _, bkt := range []uint32{curBucket, curBucket - 1} {
							ck := cookies.UDPCookie(ipUint, tp, probe.RequiredSrcPort(), bkt)
							if hit, ok := probe.Classify(ProbeTarget{IP: ipStr, Port: tp}, rxBuf[:rn], ck, now); ok {
								dedupKey := fmt.Sprintf("%s:%d:%s", ipStr, tp, probe.Name())
								seenMu.Lock()
								_, dup := seenHits[dedupKey]
								if !dup && len(seenHits) < maxSeenUDPHits {
									seenHits[dedupKey] = struct{}{}
								}
								seenMu.Unlock()
								if !dup {
									hit.TaskID = task.TaskID
									if task.SNIMap != nil {
										hit.SNIs = task.SNIMap[ipStr]
									}
									metrics.Default.DiscoveryHits.Add(1)
									w.publishHit(ctx, hit)
								}
								matched = true
								break
							}
						}
						if matched {
							break
						}
					}
					if matched {
						break
					}
				}
			}
		}()
	}

	// Fast stateless TX loop over BlackRock-permuted (IP, udpPort) space.
	numPorts := uint64(len(udpPorts))
	total := ips.Total() * numPorts
	start, end := netengine.ShardBounds(total, task.ShardID, task.ShardTotal)
	br := netengine.NewBlackRock(total, w.cfg.Seed^0x55d9, 4)
	txBuf := make([]byte, 1400)

	for idx := start; idx < end; idx++ {
		if err := limiter.Wait(ctx); err != nil {
			break
		}
		perm := br.Permute(idx)
		ipUint := ips.At(perm / numPorts)
		port := udpPorts[perm%numPorts]
		probes := w.udpProbes[port]
		if len(probes) == 0 {
			continue
		}
		ip4 := netengine.Uint32ToIPv4(ipUint)
		ipStr := ip4.String()
		dstAddr := &net.UDPAddr{IP: ip4, Port: int(port)}
		bucket := uint32(time.Now().Unix() / 60)

		// Remember TFTP(69)/SSDP(1900)/mDNS(5353) targets that may reply from an ephemeral port.
		if port == 69 || port == 1900 || port == 5353 {
			ephMu.Lock()
			if len(ephPorts) < 50000 {
				list := ephPorts[ipUint]
				found := false
				for _, p := range list {
					if p == port {
						found = true
						break
					}
				}
				if !found {
					ephPorts[ipUint] = append(list, port)
				}
			}
			ephMu.Unlock()
		}

		for _, probe := range probes {
			pc := ephConns[idx%uint64(len(ephConns))]
			if sp := probe.RequiredSrcPort(); sp != 0 {
				if fpc, ok := fixedConns[sp]; ok {
					pc = fpc
				}
			}
			ck := cookies.UDPCookie(ipUint, port, probe.RequiredSrcPort(), bucket)
			n, perr := probe.Prepare(ProbeTarget{IP: ipStr, Port: port}, ck, txBuf)
			if perr != nil || n == 0 {
				continue
			}
			if _, werr := pc.WriteTo(txBuf[:n], dstAddr); werr != nil {
				if errors.Is(werr, syscall.ENOBUFS) || errors.Is(werr, syscall.EAGAIN) || errors.Is(werr, syscall.EINTR) {
					limiter.ReportCongestion()
					continue
				}
				if errors.Is(werr, net.ErrClosed) || errors.Is(werr, syscall.EBADF) ||
					errors.Is(werr, syscall.EACCES) || errors.Is(werr, syscall.EPERM) {
					rxCancel()
					rxWG.Wait()
					for _, c := range allConns {
						_ = c.Close()
					}
					return fmt.Errorf("udp send failed: %w", werr)
				}
				continue
			}
			// DI-01: Count UDP probes only after WriteTo succeeds.
			metrics.Default.DiscoverySent.Add(1)
		}
	}

	// Wait for in-flight UDP replies before closing sockets.
	waitDur := w.cfg.RawWaitAfter
	if w.cfg.ConnectTimeout > 0 && w.cfg.ConnectTimeout < waitDur {
		waitDur = w.cfg.ConnectTimeout
	}
	timer := time.NewTimer(waitDur)
	select {
	case <-ctx.Done():
		timer.Stop()
	case <-timer.C:
	}
	rxCancel()
	rxWG.Wait()
	for _, pc := range allConns {
		_ = pc.Close()
	}
	return ctx.Err()
}

func classifyTCPDialError(err error) string {
	if err == nil {
		return "open"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "refused"
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return "timeout"
	}
	return "error"
}

func classifyUDPReadError(err error, n int) string {
	if err == nil {
		if n == 0 {
			return "empty"
		}
		return "open"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "icmp_unreach"
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return "timeout"
	}
	return "error"
}

func (w *Worker) recordOutcome(taskID, ip string, port uint16, transport, outcome string, err error) {
	switch outcome {
	case "refused":
		metrics.Default.DiscoveryRefused.Add(1)
	case "timeout":
		metrics.Default.DiscoveryTimeouts.Add(1)
	case "icmp_unreach":
		metrics.Default.DiscoveryUDPICMPUnreach.Add(1)
	}
	if w.cfg.ObservationSink != nil {
		obs := EndpointObservation{
			TaskID:     taskID,
			IP:         ip,
			Port:       port,
			Transport:  transport,
			Outcome:    outcome,
			ObservedAt: time.Now().UTC(),
		}
		if err != nil {
			obs.Error = err.Error()
		}
		w.cfg.ObservationSink(obs)
	}
}

func (w *Worker) executeTCPConnect(ctx context.Context, task *schema.ScanTask, ips *netengine.IPv4TargetSet) error {
	numPorts := uint64(len(task.Ports))
	total := ips.Total() * numPorts
	start, end := netengine.ShardBounds(total, task.ShardID, task.ShardTotal)
	if cp, err := LoadCheckpoint(w.cfg.CheckpointPath); err == nil && cp != nil &&
		cp.TaskID == task.TaskID && cp.Total == total &&
		cp.ShardID == task.ShardID && cp.ShardTotal == task.ShardTotal &&
		cp.NextIndex > start && cp.NextIndex < end {
		start = cp.NextIndex
	}
	br := netengine.NewBlackRock(total, w.cfg.Seed, 4)

	adaptive := task.Profile == schema.ProfileIntranet
	rate := task.RatePPS
	if rate <= 0 {
		if adaptive {
			rate = 500
		} else {
			rate = 5000
		}
	}
	limiter := netengine.NewAdaptiveLimiter(rate, adaptive)

	workers := w.cfg.Workers
	if adaptive && workers > 32 {
		workers = 32
	}

	jobs := make(chan targetPair, workers*2)
	var wg sync.WaitGroup
	dialer := &net.Dialer{Timeout: w.cfg.ConnectTimeout}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for pair := range jobs {
				if ctx.Err() != nil {
					return
				}
				t0 := time.Now()
				metrics.Default.DiscoverySent.Add(1)
				addr := net.JoinHostPort(pair.ip, fmt.Sprintf("%d", pair.port))
				conn, err := dialer.DialContext(ctx, "tcp", addr)
				if err != nil {
					outcome := classifyTCPDialError(err)
					w.recordOutcome(task.TaskID, pair.ip, pair.port, "tcp", outcome, err)
					// Only back off on local resource exhaustion (EMFILE/ENOBUFS), not normal filtered ports.
					if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EADDRNOTAVAIL) {
						limiter.ReportCongestion()
					}
					continue
				}
				w.recordOutcome(task.TaskID, pair.ip, pair.port, "tcp", "open", nil)
				rtt := float64(time.Since(t0).Microseconds()) / 1000.0
				_ = conn.Close()
				limiter.ReportHealthy()
				metrics.Default.DiscoveryHits.Add(1)

				hit := &schema.DiscoveryHit{
					TaskID:       task.TaskID,
					IP:           pair.ip,
					Port:         pair.port,
					Transport:    "tcp",
					RTTMillis:    rtt,
					SNIs:         pair.snis,
					DiscoveredAt: time.Now().UTC(),
				}
				w.publishHit(ctx, hit)
			}
		}()
	}

	lastCP := time.Now()
	for idx := start; idx < end; idx++ {
		if err := limiter.Wait(ctx); err != nil {
			_ = SaveCheckpoint(w.cfg.CheckpointPath, Checkpoint{TaskID: task.TaskID, ShardID: task.ShardID, ShardTotal: task.ShardTotal, NextIndex: idx, Total: total})
			break
		}
		perm := br.Permute(idx)
		ipUint := ips.At(perm / numPorts)
		port := task.Ports[perm%numPorts]
		ipStr := netengine.Uint32ToIPv4(ipUint).String()
		var snis []string
		if task.SNIMap != nil {
			snis = task.SNIMap[ipStr]
		}
		select {
		case jobs <- targetPair{ip: ipStr, port: port, snis: snis}:
		case <-ctx.Done():
			_ = SaveCheckpoint(w.cfg.CheckpointPath, Checkpoint{TaskID: task.TaskID, ShardID: task.ShardID, ShardTotal: task.ShardTotal, NextIndex: idx, Total: total})
			close(jobs)
			wg.Wait()
			return ctx.Err()
		}
		if w.cfg.CheckpointPath != "" && (idx-start+1)%5000 == 0 && time.Since(lastCP) >= 2*time.Second {
			_ = SaveCheckpoint(w.cfg.CheckpointPath, Checkpoint{TaskID: task.TaskID, ShardID: task.ShardID, ShardTotal: task.ShardTotal, NextIndex: idx + 1, Total: total})
			lastCP = time.Now()
		}
	}

	close(jobs)
	wg.Wait()
	if w.cfg.CheckpointPath != "" && ctx.Err() == nil {
		_ = SaveCheckpoint(w.cfg.CheckpointPath, Checkpoint{TaskID: task.TaskID, ShardID: task.ShardID, ShardTotal: task.ShardTotal, NextIndex: end, Total: total})
	}
	return ctx.Err()
}
