package discovery

import (
	"context"
	"errors"
	"sync"
	"syscall"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/internal/prober/lzr"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/metrics"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
)

// executeRawLZR executes a high-speed USENIX Security '21 userspace stateless TCP LZR scan over AF_PACKET:
// sends BlackRock-permuted SYNs from a dedicated source port window (50000..50255), completes the handshake
// and benign Stage-A protocol greeting in userspace (zero kernel TIME_WAIT), filters SYN-proxy / RST-on-data /
// tarpit middleboxes, and publishes pre-classified DiscoveryHits with InitialBanner & p0f/JA4TS TCPInfo.
func (w *Worker) executeRawLZR(ctx context.Context, task *schema.ScanTask, ips *netengine.IPv4TargetSet) error {
	sample, ok := ips.SampleIP()
	if !ok {
		return nil
	}
	sampleIP := netengine.Uint32ToIPv4(sample).String()
	route, err := netengine.ResolveDefaultRoute(sampleIP)
	if err != nil {
		return err
	}
	srcPortMin := netengine.DefaultLZRSourcePortMin
	srcPortMax := netengine.DefaultLZRSourcePortMax
	srcPortSpan := uint16(srcPortMax - srcPortMin + 1)

	eng, err := netengine.OpenAFPacketLZR(route.InterfaceName, srcPortMin, srcPortMax)
	if err != nil {
		return err
	}
	defer func() { _ = eng.Close() }()

	tpl := netengine.NewPacketTemplate(route.SrcMAC, route.GatewayMAC, route.SrcIP)
	cookies := netengine.NewCookieGen()
	const maxBatch = 64

	var seenMu sync.Mutex
	seen := make(map[uint64]struct{}, 1024)

	sm := netengine.NewLZRStateMachine(tpl, cookies, w.cfg.ConnectTimeout, eng.Send, func(res netengine.LZRResult) {
		if res.MiddleboxFiltered {
			return
		}
		dedupKey := (uint64(res.DstIP) << 16) | uint64(res.DstPort)
		seenMu.Lock()
		if _, dup := seen[dedupKey]; dup {
			seenMu.Unlock()
			return
		}
		seen[dedupKey] = struct{}{}
		seenMu.Unlock()

		ipStr := netengine.Uint32ToIPv4(res.DstIP).String()
		var snis []string
		if task.SNIMap != nil {
			snis = task.SNIMap[ipStr]
		}
		hint := lzr.ClassifyBanner(res.InitialBanner)
		metrics.Default.DiscoveryHits.Add(1)
		_ = w.bus.Publish(ctx, transport.TopicScanDiscovered, &schema.DiscoveryHit{
			TaskID:        task.TaskID,
			IP:            ipStr,
			Port:          res.DstPort,
			Transport:     "tcp",
			ProtocolHint:  hint,
			InitialBanner: res.InitialBanner,
			TCP:           res.TCPInfo,
			SNIs:          snis,
			DiscoveredAt:  time.Now().UTC(),
		})
	})

	rxCtx, rxCancel := context.WithCancel(ctx)
	var rxWG sync.WaitGroup
	rxWG.Add(1)
	go func() {
		defer rxWG.Done()
		rxBufs := make([][]byte, maxBatch)
		rxLens := make([]int, maxBatch)
		for i := 0; i < maxBatch; i++ {
			rxBufs[i] = make([]byte, 1600)
		}
		lastSweep := time.Now()
		for rxCtx.Err() == nil {
			nPkts, rerr := eng.RecvBatch(rxBufs, rxLens)
			now := time.Now()
			if rerr != nil {
				if errors.Is(rerr, syscall.EAGAIN) || errors.Is(rerr, syscall.EWOULDBLOCK) || errors.Is(rerr, syscall.EINTR) {
					if now.Sub(lastSweep) >= 150*time.Millisecond {
						sm.SweepTimeouts(now)
						lastSweep = now
					}
					continue
				}
				return
			}
			for i := 0; i < nPkts; i++ {
				if rxLens[i] > 0 {
					sm.HandleFrame(rxBufs[i][:rxLens[i]], now)
				}
			}
			if now.Sub(lastSweep) >= 150*time.Millisecond {
				sm.SweepTimeouts(now)
				lastSweep = now
			}
		}
	}()

	totalSpace := ips.Total() * uint64(len(task.Ports))
	br := netengine.NewBlackRock(totalSpace, w.cfg.Seed^uint64(task.ShardID), 4)
	limiter := netengine.NewAdaptiveLimiter(task.RatePPS, task.Profile == schema.ProfileIntranet)
	shardTotal := task.ShardTotal
	if shardTotal == 0 {
		shardTotal = 1
	}
	numPorts := uint64(len(task.Ports))
	passes := w.cfg.Retries
	if passes < 1 {
		passes = 1
	}

	const frameSize = netengine.EthHeaderLen + netengine.IPv4HeaderLen + netengine.TCPSYNHeaderLen
	txSlab := make([]byte, maxBatch*frameSize)
	txFrames := make([][]byte, 0, maxBatch)

	flushBatch := func() {
		if len(txFrames) == 0 {
			return
		}
		remaining := txFrames
		for attempt := 0; attempt < 3 && len(remaining) > 0; attempt++ {
			sent, serr := eng.SendBatch(remaining)
			if sent > 0 {
				metrics.Default.DiscoverySent.Add(uint64(sent))
				remaining = remaining[sent:]
			}
			if serr == nil || len(remaining) == 0 {
				break
			}
			limiter.ReportCongestion()
			time.Sleep(2 * time.Millisecond)
		}
		txFrames = txFrames[:0]
	}

	for pass := 0; pass < passes; pass++ {
		for idx := task.ShardID; idx < totalSpace; idx += shardTotal {
			if ctx.Err() != nil {
				break
			}
			perm := br.Permute(idx)
			ipIdx := perm / numPorts
			portIdx := perm % numPorts
			dstIP := ips.At(ipIdx)
			dstPort := task.Ports[portIdx]
			srcPort := srcPortMin + uint16((perm+uint64(pass)*17)%uint64(srcPortSpan))
			seq := cookies.TCPSyncookie(dstIP, dstPort, srcPort)

			if err := limiter.Wait(ctx); err != nil {
				break
			}
			slot := len(txFrames)
			frame := txSlab[slot*frameSize : (slot+1)*frameSize]
			n := tpl.BuildTCPSYN(frame, dstIP, srcPort, dstPort, seq)
			if n > 0 {
				txFrames = append(txFrames, frame[:n])
			}
			if len(txFrames) >= maxBatch {
				flushBatch()
			}
		}
		flushBatch()
	}

	// Drain in-flight LZR handshakes & timeout sweeps before stopping RX.
	waitDur := w.cfg.RawWaitAfter
	if waitDur < w.cfg.ConnectTimeout+300*time.Millisecond {
		waitDur = w.cfg.ConnectTimeout + 300*time.Millisecond
	}
	timer := time.NewTimer(waitDur)
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
	timer.Stop()
	sm.SweepTimeouts(time.Now().Add(w.cfg.ConnectTimeout * 2))
	rxCancel()
	_ = eng.Close()
	rxWG.Wait()
	return ctx.Err()
}
