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

// Config controls the discovery worker behavior.
type Config struct {
	Engine         string // "connect" | "raw" (AF_PACKET SYN) | "stdin" (ZMap/Masscan pipe)
	Workers        int
	ConnectTimeout time.Duration
	Seed           uint64
	Retries        int // Number of transmit passes (default 1; set 2 for lossy Internet paths)
	RawWaitAfter   time.Duration
	Exclude        *netengine.ExcludeList
	CheckpointPath string
	StdinReader    io.Reader    // used when Engine == "stdin" (defaults to os.Stdin)
	IPv6Seeds      []netip.Addr // optional IPv6 hitlist seeds for 6Tree/6Hit TGA scanning
	IPv6Budget     int          // max generated IPv6 targets (default 1024 when IPv6Seeds set)
	IPv6AliasCheck bool         // enable Gasser IMC '18 16-probe orthogonal-nibble aliased /64 filter
}

// Worker consumes ScanTasks, permutes (IP, Port) via BlackRock, and publishes DiscoveryHits.
type Worker struct {
	bus       transport.Bus
	cfg       Config
	udpProbes map[uint16][]StatelessUDPProbe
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

// Run processes tasks from TopicScanTasks until the topic closes or ctx is cancelled.
func (w *Worker) Run(ctx context.Context) error {
	ch, err := w.bus.Subscribe(transport.TopicScanTasks, 128)
	if err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case msg, ok := <-ch:
			if !ok {
				return nil
			}
			task, ok := msg.(*schema.ScanTask)
			if !ok || task == nil {
				continue
			}
			if err := w.executeTask(ctx, task); err != nil && ctx.Err() != nil {
				return ctx.Err()
			}
		}
	}
}

type targetPair struct {
	ip   string
	port uint16
	snis []string
}

func (w *Worker) executeTask(ctx context.Context, task *schema.ScanTask) error {
	if w.cfg.Engine == "stdin" {
		r := w.cfg.StdinReader
		if r == nil {
			r = os.Stdin
		}
		_, err := StreamStdinDiscovery(ctx, r, w.bus, task, w.cfg.Exclude)
		return err
	}

	// GPS-Lite predictive explicit (IP, Port) targets (SIGCOMM '22 two-stage scan).
	if len(task.ExplicitPairs) > 0 {
		if err := w.executeExplicitPairs(ctx, task); err != nil && ctx.Err() != nil {
			return err
		}
	}

	// 6Tree / 6Hit UCB1 IPv6 Target Generation + Gasser IMC '18 Aliased /64 Filter.
	if len(w.cfg.IPv6Seeds) > 0 && len(task.Ports) > 0 {
		if err := w.executeIPv6TGA(ctx, task); err != nil && ctx.Err() != nil {
			return err
		}
	}

	if len(task.Targets) == 0 {
		return nil
	}

	ips, ipv6s, excluded, err := CompileDualStackTargets(task.Targets, w.cfg.Exclude)
	if err != nil {
		return err
	}
	if excluded > 0 {
		metrics.Default.DiscoveryExcluded.Add(excluded)
	}
	if (ips.Total() == 0 && len(ipv6s) == 0) || (len(task.Ports) == 0 && len(task.UDPPorts) == 0) {
		return nil
	}

	if len(ipv6s) > 0 && !task.UDP && len(task.Ports) > 0 {
		if err := w.executeIPv6Connect(ctx, task, ipv6s); err != nil && ctx.Err() != nil {
			return err
		}
	}
	if ips.Total() == 0 {
		return nil
	}

	if task.UDP {
		udpPorts := task.UDPPorts
		if len(udpPorts) == 0 {
			udpPorts = task.Ports
		}
		return w.executeUDP(ctx, task, ips, udpPorts)
	}
	if len(task.UDPPorts) > 0 {
		if err := w.executeUDP(ctx, task, ips, task.UDPPorts); err != nil && ctx.Err() != nil {
			return err
		}
	}
	if len(task.Ports) == 0 {
		return nil
	}
	if w.cfg.Engine == "lzr" {
		if err := w.executeRawLZR(ctx, task, ips); err == nil {
			return nil
		} else if ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "[discovery] raw userspace LZR unavailable (%v), falling back to raw SYN / tcp connect\n", err)
		} else {
			return err
		}
	}
	if w.cfg.Engine == "raw" || w.cfg.Engine == "lzr" {
		if err := w.executeRawSYN(ctx, task, ips); err == nil {
			return nil
		} else if ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "[discovery] raw SYN unavailable (%v), falling back to tcp connect\n", err)
		} else {
			return err
		}
	}
	return w.executeTCPConnect(ctx, task, ips)
}

func (w *Worker) executeIPv6Connect(ctx context.Context, task *schema.ScanTask, ipv6s []string) error {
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
					continue
				}
				rtt := float64(time.Since(t0).Microseconds()) / 1000.0
				_ = conn.Close()
				metrics.Default.DiscoveryHits.Add(1)
				_ = w.bus.Publish(ctx, transport.TopicScanDiscovered, &schema.DiscoveryHit{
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

	for _, ipStr := range ipv6s {
		var snis []string
		if task.SNIMap != nil {
			snis = task.SNIMap[ipStr]
		}
		for _, port := range task.Ports {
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
	}
	close(jobs)
	wg.Wait()
	return nil
}

// executeExplicitPairs scans a ranked list of GPS-predicted (IP, Port) targets while honoring
// rate limits, sharding, and dynamic exclusions.
func (w *Worker) executeExplicitPairs(ctx context.Context, task *schema.ScanTask) error {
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
					continue
				}
				rtt := float64(time.Since(t0).Microseconds()) / 1000.0
				_ = conn.Close()
				metrics.Default.DiscoveryHits.Add(1)
				_ = w.bus.Publish(ctx, transport.TopicScanDiscovered, &schema.DiscoveryHit{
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

	shardTotal := task.ShardTotal
	if shardTotal == 0 {
		shardTotal = 1
	}
	for idx, hp := range task.ExplicitPairs {
		if uint64(idx)%shardTotal != task.ShardID%shardTotal {
			continue
		}
		if w.cfg.Exclude != nil && w.cfg.Exclude.ContainsString(hp.IP) {
			metrics.Default.DiscoveryExcluded.Add(1)
			continue
		}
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
func (w *Worker) executeIPv6TGA(ctx context.Context, task *schema.ScanTask) error {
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

	tga := NewIPv6TGA(w.cfg.IPv6Seeds, 16, w.cfg.Exclude, aliased)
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
					_ = w.bus.Publish(ctx, transport.TopicScanDiscovered, &schema.DiscoveryHit{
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
		cp.TaskID == task.TaskID && cp.Total == total && cp.NextIndex > start && cp.NextIndex < end {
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
				_ = w.bus.Publish(ctx, transport.TopicScanDiscovered, &schema.DiscoveryHit{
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
				_ = SaveCheckpoint(w.cfg.CheckpointPath, Checkpoint{TaskID: task.TaskID, NextIndex: idx, Total: total})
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
			if valid > 0 {
				pending := txFrames[:valid]
				for retries := 0; len(pending) > 0 && retries < 4; retries++ {
					sent, serr := eng.SendBatch(pending)
					if sent > 0 {
						metrics.Default.DiscoverySent.Add(uint64(sent))
						pending = pending[sent:]
					}
					if serr == nil || len(pending) == 0 {
						break
					}
					if errors.Is(serr, syscall.ENOBUFS) || errors.Is(serr, syscall.EAGAIN) || errors.Is(serr, syscall.EINTR) {
						limiter.ReportCongestion()
						time.Sleep(time.Duration(retries+1) * 2 * time.Millisecond)
						continue
					}
					break
				}
			}
			idx += uint64(curBatch)
			if pass == 0 && w.cfg.CheckpointPath != "" && (idx-start)%5000 < uint64(curBatch) && time.Since(lastCP) >= 2*time.Second {
				_ = SaveCheckpoint(w.cfg.CheckpointPath, Checkpoint{TaskID: task.TaskID, NextIndex: idx, Total: total})
				lastCP = time.Now()
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	if w.cfg.CheckpointPath != "" && ctx.Err() == nil {
		_ = SaveCheckpoint(w.cfg.CheckpointPath, Checkpoint{TaskID: task.TaskID, NextIndex: end, Total: total})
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
	return nil
}

// executeUDP runs a ZMap-style decoupled async TX+RX stateless UDP engine so closed/filtered UDP
// ports NEVER stall worker threads on ReadFrom timeouts (scaling cleanly from 53 PPS to 50k+ PPS).
// Probes requiring a fixed source port (RequiredSrcPort != 0) automatically get a dedicated bound socket.
func (w *Worker) executeUDP(ctx context.Context, task *schema.ScanTask, ips *netengine.IPv4TargetSet, udpPorts []uint16) error {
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
									_ = w.bus.Publish(ctx, transport.TopicScanDiscovered, hit)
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
			metrics.Default.DiscoverySent.Add(1)
			if _, werr := pc.WriteTo(txBuf[:n], dstAddr); werr != nil {
				if errors.Is(werr, syscall.ENOBUFS) || errors.Is(werr, syscall.EAGAIN) {
					limiter.ReportCongestion()
				}
			}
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

func (w *Worker) executeTCPConnect(ctx context.Context, task *schema.ScanTask, ips *netengine.IPv4TargetSet) error {
	numPorts := uint64(len(task.Ports))
	total := ips.Total() * numPorts
	start, end := netengine.ShardBounds(total, task.ShardID, task.ShardTotal)
	if cp, err := LoadCheckpoint(w.cfg.CheckpointPath); err == nil && cp != nil &&
		cp.TaskID == task.TaskID && cp.Total == total && cp.NextIndex > start && cp.NextIndex < end {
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
					// Only back off on local resource exhaustion (EMFILE/ENOBUFS), not normal filtered ports.
					if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EADDRNOTAVAIL) {
						limiter.ReportCongestion()
					}
					continue
				}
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
				_ = w.bus.Publish(ctx, transport.TopicScanDiscovered, hit)
			}
		}()
	}

	lastCP := time.Now()
	for idx := start; idx < end; idx++ {
		if err := limiter.Wait(ctx); err != nil {
			_ = SaveCheckpoint(w.cfg.CheckpointPath, Checkpoint{TaskID: task.TaskID, NextIndex: idx, Total: total})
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
			_ = SaveCheckpoint(w.cfg.CheckpointPath, Checkpoint{TaskID: task.TaskID, NextIndex: idx, Total: total})
			close(jobs)
			wg.Wait()
			return ctx.Err()
		}
		if w.cfg.CheckpointPath != "" && (idx-start+1)%5000 == 0 && time.Since(lastCP) >= 2*time.Second {
			_ = SaveCheckpoint(w.cfg.CheckpointPath, Checkpoint{TaskID: task.TaskID, NextIndex: idx + 1, Total: total})
			lastCP = time.Now()
		}
	}

	close(jobs)
	wg.Wait()
	if w.cfg.CheckpointPath != "" && ctx.Err() == nil {
		_ = SaveCheckpoint(w.cfg.CheckpointPath, Checkpoint{TaskID: task.TaskID, NextIndex: end, Total: total})
	}
	return nil
}
