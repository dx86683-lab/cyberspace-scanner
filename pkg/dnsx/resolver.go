package dnsx

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

// Record captures ZDNS-style structured DNS resolution results for a domain.
type Record struct {
	Domain     string    `json:"domain"`
	A          []string  `json:"a,omitempty"`
	AAAA       []string  `json:"aaaa,omitempty"`
	CNAME      string    `json:"cname,omitempty"`
	NS         []string  `json:"ns,omitempty"`
	MX         []string  `json:"mx,omitempty"`
	TXT        []string  `json:"txt,omitempty"`
	CAA        []string  `json:"caa,omitempty"`
	HTTPS      []string  `json:"https,omitempty"`
	PTR        []string  `json:"ptr,omitempty"`
	Wildcard   bool      `json:"wildcard,omitempty"`
	ResolvedAt time.Time `json:"resolved_at"`
}

// Resolver performs concurrent DNS lookups to bridge domain -> dual-stack IP -> SNI-aware scanning.
// When pool is configured (via NewPoolResolver or SetServers), queries bypass the system resolver
// and run over the high-concurrency raw UDP/TCP pool with wildcard detection.
type Resolver struct {
	netResolver *net.Resolver
	pool        *UDPPool
	timeout     time.Duration
	workers     int
}

// NewResolver creates a concurrent DNS resolver using the system resolver by default.
func NewResolver(workers int, timeout time.Duration) *Resolver {
	if workers <= 0 {
		workers = 16
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &Resolver{
		netResolver: net.DefaultResolver,
		timeout:     timeout,
		workers:     workers,
	}
}

// NewPoolResolver creates a high-concurrency Resolver backed by UDPPool with optional wildcard filtering.
func NewPoolResolver(cfg PoolConfig) *Resolver {
	pool := NewUDPPool(cfg)
	return &Resolver{
		netResolver: net.DefaultResolver,
		pool:        pool,
		timeout:     pool.timeout,
		workers:     pool.workers,
	}
}

// LookupPTR performs a reverse DNS lookup for an IPv4/IPv6 address.
func (r *Resolver) LookupPTR(ctx context.Context, ip string) []string {
	if r.pool != nil {
		return r.pool.LookupPTR(ctx, ip)
	}
	qctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	names, err := r.netResolver.LookupAddr(qctx, ip)
	if err != nil || len(names) == 0 {
		return nil
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		if trimmed := strings.TrimSuffix(strings.TrimSpace(n), "."); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// LookupPTRBatch concurrently resolves PTR hostnames for a batch of IPs.
func (r *Resolver) LookupPTRBatch(ctx context.Context, ips []string) map[string][]string {
	if r.pool != nil {
		return r.pool.LookupPTRBatch(ctx, ips)
	}
	out := make(map[string][]string)
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, r.workers)
	for _, ip := range ips {
		ip := strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if names := r.LookupPTR(ctx, ip); len(names) > 0 {
				mu.Lock()
				out[ip] = names
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out
}

// ResolveAll concurrently resolves a batch of domains and returns structured records,
// unique dual-stack (IPv4 + IPv6) targets, and an IP -> []SNI mapping for SNI-aware TLS/HTTP probing.
func (r *Resolver) ResolveAll(ctx context.Context, domains []string) ([]Record, []string, map[string][]string) {
	if r.pool != nil {
		return r.pool.ResolveAll(ctx, domains)
	}
	jobs := make(chan string, len(domains))
	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d != "" {
			jobs <- d
		}
	}
	close(jobs)

	var (
		mu      sync.Mutex
		records []Record
		ipSet   = make(map[string]bool)
		sniMap  = make(map[string][]string)
		wg      sync.WaitGroup
	)

	wCount := r.workers
	if wCount > len(domains) && len(domains) > 0 {
		wCount = len(domains)
	}
	for i := 0; i < wCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for domain := range jobs {
				rec := r.resolveOne(ctx, domain)
				mu.Lock()
				records = append(records, rec)
				for _, ip := range rec.A {
					ipSet[ip] = true
					sniMap[ip] = append(sniMap[ip], domain)
				}
				for _, ip := range rec.AAAA {
					ipSet[ip] = true
					sniMap[ip] = append(sniMap[ip], domain)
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

func (r *Resolver) resolveOne(ctx context.Context, domain string) Record {
	rec := Record{
		Domain:     domain,
		ResolvedAt: time.Now().UTC(),
	}
	var (
		wg sync.WaitGroup
		mu sync.Mutex
	)
	wg.Add(5)

	go func() {
		defer wg.Done()
		qctx, cancel := context.WithTimeout(ctx, r.timeout)
		defer cancel()
		if ips, err := r.netResolver.LookupIP(qctx, "ip", domain); err == nil {
			var aList, aaaaList []string
			for _, ip := range ips {
				if ip4 := ip.To4(); ip4 != nil {
					aList = append(aList, ip4.String())
				} else {
					aaaaList = append(aaaaList, ip.String())
				}
			}
			mu.Lock()
			rec.A = aList
			rec.AAAA = aaaaList
			mu.Unlock()
		}
	}()

	go func() {
		defer wg.Done()
		qctx, cancel := context.WithTimeout(ctx, r.timeout)
		defer cancel()
		if cname, err := r.netResolver.LookupCNAME(qctx, domain); err == nil && cname != "" && strings.TrimSuffix(cname, ".") != domain {
			mu.Lock()
			rec.CNAME = strings.TrimSuffix(cname, ".")
			mu.Unlock()
		}
	}()

	go func() {
		defer wg.Done()
		qctx, cancel := context.WithTimeout(ctx, r.timeout)
		defer cancel()
		if nss, err := r.netResolver.LookupNS(qctx, domain); err == nil {
			list := make([]string, 0, len(nss))
			for _, ns := range nss {
				list = append(list, strings.TrimSuffix(ns.Host, "."))
			}
			mu.Lock()
			rec.NS = list
			mu.Unlock()
		}
	}()

	go func() {
		defer wg.Done()
		qctx, cancel := context.WithTimeout(ctx, r.timeout)
		defer cancel()
		if mxs, err := r.netResolver.LookupMX(qctx, domain); err == nil {
			list := make([]string, 0, len(mxs))
			for _, mx := range mxs {
				list = append(list, strings.TrimSuffix(mx.Host, "."))
			}
			mu.Lock()
			rec.MX = list
			mu.Unlock()
		}
	}()

	go func() {
		defer wg.Done()
		qctx, cancel := context.WithTimeout(ctx, r.timeout)
		defer cancel()
		if txts, err := r.netResolver.LookupTXT(qctx, domain); err == nil {
			mu.Lock()
			rec.TXT = append(rec.TXT, txts...)
			mu.Unlock()
		}
	}()

	wg.Wait()
	return rec
}
