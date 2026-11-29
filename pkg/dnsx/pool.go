package dnsx

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"
)

const maxWildcardCacheSize = 50000

// PoolConfig configures the pure-Go high-concurrency UDP/TCP DNS resolver pool.
type PoolConfig struct {
	Servers        []string      // Upstream DNS servers (host:port); auto-loaded from /etc/resolv.conf if empty
	Workers        int           // Concurrent resolution workers (default 64)
	Timeout        time.Duration // Per-query UDP/TCP timeout (default 2s)
	Retries        int           // Retries across upstream pool on timeout/SERVFAIL (default 2)
	WildcardFilter bool          // Detect and filter wildcard DNS subdomains
}

// UDPPool executes concurrent raw UDP (with automatic TCP fallback on TC bit) DNS queries
// across a pool of upstream nameservers with singleflight eTLD+1-aware wildcard detection.
type UDPPool struct {
	servers        []string
	workers        int
	timeout        time.Duration
	retries        int
	wildcardFilter bool

	rrIdx    atomic.Uint64
	txSeq    atomic.Uint32
	querySem chan struct{}

	wcMu       sync.Mutex
	wcCache    map[string]wildcardZone
	wcInflight map[string]*wcCall
}

type wcCall struct {
	done chan struct{}
	res  wildcardZone
}

type wildcardZone struct {
	isWildcard bool
	ips        map[string]struct{}
	cnames     map[string]struct{}
}

// NewUDPPool builds a custom concurrent UDP/TCP DNS resolver pool.
func NewUDPPool(cfg PoolConfig) *UDPPool {
	servers := normalizeDNSServers(cfg.Servers)
	if len(servers) == 0 {
		servers = loadSystemNameservers()
	}
	if len(servers) == 0 {
		servers = []string{"8.8.8.8:53", "1.1.1.1:53"}
	}
	workers := cfg.Workers
	if workers <= 0 {
		workers = 64
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	retries := cfg.Retries
	if retries <= 0 {
		retries = 2
	}
	semCap := workers * 2
	if semCap < 16 {
		semCap = 16
	}
	return &UDPPool{
		servers:        servers,
		workers:        workers,
		timeout:        timeout,
		retries:        retries,
		wildcardFilter: cfg.WildcardFilter,
		querySem:       make(chan struct{}, semCap),
		wcCache:        make(map[string]wildcardZone),
		wcInflight:     make(map[string]*wcCall),
	}
}

func normalizeDNSServers(in []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func loadSystemNameservers() []string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var servers []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") || !strings.HasPrefix(line, "nameserver") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && net.ParseIP(fields[1]) != nil {
			servers = append(servers, net.JoinHostPort(fields[1], "53"))
		}
	}
	return servers
}

func (p *UDPPool) nextServer() string {
	idx := p.rrIdx.Add(1) - 1
	return p.servers[idx%uint64(len(p.servers))]
}

func (p *UDPPool) nextTXID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err == nil {
		id := binary.BigEndian.Uint16(b[:])
		if id != 0 {
			return id
		}
	}
	return uint16(p.txSeq.Add(1)&0xffff) | 1
}

// Query sends a single DNS query via UDP across the upstream pool with semaphore backpressure,
// automatic retries, and RFC 1035 TCP fallback on TC (Truncated).
func (p *UDPPool) Query(ctx context.Context, name string, qtype uint16) (*DNSMessage, error) {
	if p.querySem != nil {
		select {
		case p.querySem <- struct{}{}:
			defer func() { <-p.querySem }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	txID := p.nextTXID()
	wire, err := BuildQuery(txID, name, qtype)
	if err != nil {
		return nil, err
	}

	var lastErr error
	attempts := p.retries
	if attempts < 1 {
		attempts = 1
	}
	for attempt := 0; attempt < attempts; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		server := p.nextServer()
		msg, err := p.exchangeUDP(ctx, server, wire, txID)
		if err != nil {
			lastErr = err
			continue
		}
		if msg.Truncated {
			tcpMsg, terr := p.exchangeTCP(ctx, server, wire, txID)
			if terr != nil {
				lastErr = fmt.Errorf("dnsx: TCP fallback failed after TC=1 from %s: %w", server, terr)
				continue
			}
			msg = tcpMsg
		}
		if msg.RCode == RCodeServFail && attempt+1 < attempts {
			lastErr = fmt.Errorf("dnsx: SERVFAIL from %s", server)
			continue
		}
		return msg, nil
	}
	return nil, lastErr
}

func (p *UDPPool) exchangeUDP(ctx context.Context, server string, wire []byte, txID uint16) (*DNSMessage, error) {
	d := net.Dialer{Timeout: p.timeout}
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(p.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	msg, err := ParseResponse(buf[:n])
	if err != nil {
		return nil, err
	}
	if !msg.IsResp || msg.TXID != txID {
		return nil, fmt.Errorf("dnsx: mismatched TXID (got %d want %d)", msg.TXID, txID)
	}
	return msg, nil
}

func (p *UDPPool) exchangeTCP(ctx context.Context, server string, wire []byte, txID uint16) (*DNSMessage, error) {
	d := net.Dialer{Timeout: p.timeout}
	conn, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(p.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	framed := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(wire)))
	copy(framed[2:], wire)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > 65535 {
		return nil, fmt.Errorf("dnsx: invalid TCP DNS frame size %d", respLen)
	}
	buf := make([]byte, respLen)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	msg, err := ParseResponse(buf)
	if err != nil {
		return nil, err
	}
	if !msg.IsResp || msg.TXID != txID {
		return nil, fmt.Errorf("dnsx: mismatched TCP TXID")
	}
	return msg, nil
}

// DetectWildcard probes two nonexistent random subdomains under zone with singleflight deduplication,
// bounded cache eviction, and transient-error protection (network errors are never permanently cached).
func (p *UDPPool) DetectWildcard(ctx context.Context, zone string) wildcardZone {
	zone = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if zone == "" || strings.Count(zone, ".") < 1 {
		return wildcardZone{}
	}

	p.wcMu.Lock()
	if cached, ok := p.wcCache[zone]; ok {
		p.wcMu.Unlock()
		return cached
	}
	if call, inflight := p.wcInflight[zone]; inflight {
		p.wcMu.Unlock()
		select {
		case <-call.done:
			return call.res
		case <-ctx.Done():
			return wildcardZone{}
		}
	}
	call := &wcCall{done: make(chan struct{})}
	p.wcInflight[zone] = call
	p.wcMu.Unlock()

	wz := wildcardZone{
		ips:    make(map[string]struct{}),
		cnames: make(map[string]struct{}),
	}
	gotAnyResponse := false
	for probe := 0; probe < 2; probe++ {
		var rnd [6]byte
		_, _ = rand.Read(rnd[:])
		label := "zz-nx-" + hex.EncodeToString(rnd[:]) + "." + zone
		for _, qt := range []uint16{TypeA, TypeAAAA} {
			msg, err := p.Query(ctx, label, qt)
			if err != nil || msg == nil {
				continue
			}
			gotAnyResponse = true
			if msg.RCode != RCodeNoError {
				continue
			}
			for _, ans := range msg.Answers {
				switch ans.Type {
				case TypeA, TypeAAAA:
					wz.isWildcard = true
					wz.ips[ans.Value] = struct{}{}
				case TypeCNAME:
					wz.isWildcard = true
					wz.cnames[strings.ToLower(ans.Value)] = struct{}{}
				}
			}
		}
	}

	p.wcMu.Lock()
	if gotAnyResponse {
		if len(p.wcCache) >= maxWildcardCacheSize {
			// Evict ~1/4 of entries to keep memory bounded on long scans.
			evict := maxWildcardCacheSize / 4
			for k := range p.wcCache {
				delete(p.wcCache, k)
				evict--
				if evict <= 0 {
					break
				}
			}
		}
		p.wcCache[zone] = wz
	}
	call.res = wz
	delete(p.wcInflight, zone)
	close(call.done)
	p.wcMu.Unlock()
	return wz
}

// IsWildcardMatch checks whether rec's resolved A/AAAA/CNAME answers match its parent zone's wildcard
// signature. Uses the Public Suffix List (eTLD+1) so multi-label apexes like example.co.uk are never
// misclassified as subdomains of co.uk.
func (p *UDPPool) IsWildcardMatch(ctx context.Context, rec Record) bool {
	if !p.wildcardFilter {
		return false
	}
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Domain), "."))
	if dom == "" {
		return false
	}
	// Never wildcard-filter an apex / registrable domain (e.g. example.com, example.co.uk).
	if etld1, err := publicsuffix.EffectiveTLDPlusOne(dom); err == nil {
		if dom == etld1 {
			return false
		}
	} else if strings.Count(dom, ".") < 2 {
		return false
	}
	dot := strings.IndexByte(dom, '.')
	if dot <= 0 || dot+1 >= len(dom) {
		return false
	}
	parentZone := dom[dot+1:]
	wz := p.DetectWildcard(ctx, parentZone)
	if !wz.isWildcard {
		return false
	}
	totalIPs := len(rec.A) + len(rec.AAAA)
	if totalIPs > 0 && len(wz.ips) > 0 {
		matched := 0
		for _, ip := range rec.A {
			if _, ok := wz.ips[ip]; ok {
				matched++
			}
		}
		for _, ip := range rec.AAAA {
			if _, ok := wz.ips[ip]; ok {
				matched++
			}
		}
		if matched == totalIPs {
			return true
		}
	}
	if rec.CNAME != "" && len(wz.cnames) > 0 {
		if _, ok := wz.cnames[strings.ToLower(rec.CNAME)]; ok {
			return true
		}
	}
	return false
}

// ResolveOne resolves A and AAAA first, short-circuiting immediately on NXDOMAIN, then queries
// CNAME, NS, MX, TXT, CAA, and HTTPS (TYPE65) for live domains without spawning unbounded goroutines.
func (p *UDPPool) ResolveOne(ctx context.Context, domain string) Record {
	rec := Record{
		Domain:     strings.TrimSuffix(strings.TrimSpace(domain), "."),
		ResolvedAt: time.Now().UTC(),
	}
	if rec.Domain == "" {
		return rec
	}

	applyAnswers := func(msg *DNSMessage) {
		if msg == nil || msg.RCode != RCodeNoError {
			return
		}
		for _, ans := range msg.Answers {
			switch ans.Type {
			case TypeA:
				if !containsStr(rec.A, ans.Value) {
					rec.A = append(rec.A, ans.Value)
				}
			case TypeAAAA:
				if !containsStr(rec.AAAA, ans.Value) {
					rec.AAAA = append(rec.AAAA, ans.Value)
				}
			case TypeCNAME:
				if rec.CNAME == "" && !strings.EqualFold(ans.Value, rec.Domain) {
					rec.CNAME = ans.Value
				}
			case TypeNS:
				if !containsStr(rec.NS, ans.Value) {
					rec.NS = append(rec.NS, ans.Value)
				}
			case TypeMX:
				if !containsStr(rec.MX, ans.Value) {
					rec.MX = append(rec.MX, ans.Value)
				}
			case TypeTXT:
				if !containsStr(rec.TXT, ans.Value) {
					rec.TXT = append(rec.TXT, ans.Value)
				}
			case TypeCAA:
				if !containsStr(rec.CAA, ans.Value) {
					rec.CAA = append(rec.CAA, ans.Value)
				}
			case TypeHTTPS:
				if !containsStr(rec.HTTPS, ans.Value) {
					rec.HTTPS = append(rec.HTTPS, ans.Value)
				}
			}
		}
	}

	// Phase 1: Query A and AAAA first. On NXDOMAIN, skip all auxiliary queries immediately.
	msgA, errA := p.Query(ctx, rec.Domain, TypeA)
	applyAnswers(msgA)
	if errA == nil && msgA != nil && msgA.RCode == RCodeNXDomain {
		return rec
	}
	msgAAAA, errAAAA := p.Query(ctx, rec.Domain, TypeAAAA)
	applyAnswers(msgAAAA)
	if errAAAA == nil && msgAAAA != nil && msgAAAA.RCode == RCodeNXDomain && len(rec.A) == 0 && rec.CNAME == "" {
		return rec
	}

	// Phase 2: Query auxiliary records bounded by p.querySem.
	auxTypes := []uint16{TypeCNAME, TypeNS, TypeMX, TypeTXT, TypeCAA, TypeHTTPS}
	var (
		wg sync.WaitGroup
		mu sync.Mutex
	)
	wg.Add(len(auxTypes))
	for _, qt := range auxTypes {
		qt := qt
		go func() {
			defer wg.Done()
			msg, err := p.Query(ctx, rec.Domain, qt)
			if err != nil || msg == nil || msg.RCode != RCodeNoError {
				return
			}
			mu.Lock()
			applyAnswers(msg)
			mu.Unlock()
		}()
	}
	wg.Wait()
	rec.Wildcard = p.IsWildcardMatch(ctx, rec)
	return rec
}

// ResolveAll concurrently resolves domains via UDPPool, filtering out wildcard noise from returned targets/SNIMap.
func (p *UDPPool) ResolveAll(ctx context.Context, domains []string) ([]Record, []string, map[string][]string) {
	if len(domains) == 0 {
		return nil, nil, map[string][]string{}
	}
	jobs := make(chan string, len(domains))
	queued := 0
	for _, d := range domains {
		if d = strings.TrimSpace(d); d != "" {
			jobs <- d
			queued++
		}
	}
	close(jobs)
	if queued == 0 {
		return nil, nil, map[string][]string{}
	}

	var (
		mu      sync.Mutex
		records []Record
		ipSet   = make(map[string]bool)
		sniMap  = make(map[string][]string)
		wg      sync.WaitGroup
	)
	wCount := p.workers
	if wCount > queued {
		wCount = queued
	}
	for i := 0; i < wCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for domain := range jobs {
				if ctx.Err() != nil {
					return
				}
				rec := p.ResolveOne(ctx, domain)
				mu.Lock()
				records = append(records, rec)
				if !rec.Wildcard {
					for _, ip := range rec.A {
						ipSet[ip] = true
						if !containsStr(sniMap[ip], rec.Domain) {
							sniMap[ip] = append(sniMap[ip], rec.Domain)
						}
					}
					for _, ip := range rec.AAAA {
						ipSet[ip] = true
						if !containsStr(sniMap[ip], rec.Domain) {
							sniMap[ip] = append(sniMap[ip], rec.Domain)
						}
					}
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	ips := make([]string, 0, len(ipSet))
	for ip := range ipSet {
		ips = append(ips, ip)
	}
	return records, ips, sniMap
}

// LookupPTR resolves reverse DNS PTR records for a single IPv4 or IPv6 address via UDPPool.
func (p *UDPPool) LookupPTR(ctx context.Context, ip string) []string {
	rev, err := ReverseIPName(ip)
	if err != nil {
		return nil
	}
	msg, err := p.Query(ctx, rev, TypePTR)
	if err != nil || msg == nil || msg.RCode != RCodeNoError {
		return nil
	}
	var out []string
	for _, ans := range msg.Answers {
		if ans.Type == TypePTR && ans.Value != "" && !containsStr(out, ans.Value) {
			out = append(out, ans.Value)
		}
	}
	return out
}

// LookupPTRBatch concurrently resolves reverse PTR hostnames for a batch of IP addresses.
func (p *UDPPool) LookupPTRBatch(ctx context.Context, ips []string) map[string][]string {
	if len(ips) == 0 {
		return nil
	}
	jobs := make(chan string, len(ips))
	queued := 0
	for _, ip := range ips {
		if ip = strings.TrimSpace(ip); ip != "" {
			jobs <- ip
			queued++
		}
	}
	close(jobs)
	if queued == 0 {
		return nil
	}

	var (
		mu  sync.Mutex
		out = make(map[string][]string)
		wg  sync.WaitGroup
	)
	wCount := p.workers
	if wCount > queued {
		wCount = queued
	}
	for i := 0; i < wCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				if names := p.LookupPTR(ctx, ip); len(names) > 0 {
					mu.Lock()
					out[ip] = names
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	return out
}

func containsStr(slice []string, val string) bool {
	for _, s := range slice {
		if s == val {
			return true
		}
	}
	return false
}
