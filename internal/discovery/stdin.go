package discovery

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/metrics"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/transport"
)

type stdinHitJSON struct {
	IP        string   `json:"ip"`
	SAddr     string   `json:"saddr"`
	Port      uint16   `json:"port"`
	SPort     uint16   `json:"sport"`
	Transport string   `json:"transport"`
	Proto     string   `json:"proto"`
	SNI       string   `json:"sni"`
	SNIs      []string `json:"snis"`
	Domain    string   `json:"domain"`
}

// ParseStdinHitLine parses one line from external high-speed discovery engines (ZMap, Masscan, LZR)
// supporting JSONL, ip:port, [ipv6]:port, ip,port[,proto], and bare IP (using defaultPorts).
func ParseStdinHitLine(line string, defaultPorts []uint16, defaultTransport string) ([]*schema.DiscoveryHit, bool) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") {
		return nil, false
	}
	if defaultTransport == "" {
		defaultTransport = "tcp"
	}

	// 1. JSONL format: {"ip":"1.2.3.4","port":443} or ZMap {"saddr":"1.2.3.4","sport":443}
	if strings.HasPrefix(s, "{") {
		var j stdinHitJSON
		if err := json.Unmarshal([]byte(s), &j); err != nil {
			return nil, false
		}
		ipStr := strings.TrimSpace(j.IP)
		if ipStr == "" {
			ipStr = strings.TrimSpace(j.SAddr)
		}
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			return nil, false
		}
		addr = addr.Unmap()
		port := j.Port
		if port == 0 {
			port = j.SPort
		}
		tr := strings.ToLower(strings.TrimSpace(j.Transport))
		if tr == "" {
			tr = strings.ToLower(strings.TrimSpace(j.Proto))
		}
		if tr != "tcp" && tr != "udp" {
			tr = defaultTransport
		}
		var snis []string
		snis = append(snis, j.SNIs...)
		if j.SNI != "" {
			snis = append(snis, j.SNI)
		}
		if j.Domain != "" {
			snis = append(snis, j.Domain)
		}
		if port > 0 {
			return []*schema.DiscoveryHit{{
				IP:           addr.String(),
				Port:         port,
				Transport:    tr,
				SNIs:         snis,
				DiscoveredAt: time.Now().UTC(),
			}}, true
		}
		if len(defaultPorts) == 0 {
			return nil, false
		}
		hits := make([]*schema.DiscoveryHit, 0, len(defaultPorts))
		for _, p := range defaultPorts {
			hits = append(hits, &schema.DiscoveryHit{
				IP:           addr.String(),
				Port:         p,
				Transport:    tr,
				SNIs:         snis,
				DiscoveredAt: time.Now().UTC(),
			})
		}
		return hits, true
	}

	// 2. CSV format: ip,port[,transport] (e.g. zmap -f saddr,sport)
	if strings.Contains(s, ",") {
		parts := strings.Split(s, ",")
		addr, err := netip.ParseAddr(strings.TrimSpace(parts[0]))
		if err != nil {
			return nil, false // skips CSV header lines like "saddr,sport"
		}
		addr = addr.Unmap()
		p, err := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil || p < 1 || p > 65535 {
			return nil, false
		}
		tr := defaultTransport
		if len(parts) >= 3 {
			if cand := strings.ToLower(strings.TrimSpace(parts[2])); cand == "tcp" || cand == "udp" {
				tr = cand
			}
		}
		return []*schema.DiscoveryHit{{
			IP:           addr.String(),
			Port:         uint16(p),
			Transport:    tr,
			DiscoveredAt: time.Now().UTC(),
		}}, true
	}

	// 3. Bare IP (IPv4 or IPv6) -> expand across defaultPorts (e.g., zmap -p 443 | scanner --engine=stdin --ports=443)
	if addr, err := netip.ParseAddr(s); err == nil {
		addr = addr.Unmap()
		if len(defaultPorts) == 0 {
			return nil, false
		}
		hits := make([]*schema.DiscoveryHit, 0, len(defaultPorts))
		for _, p := range defaultPorts {
			hits = append(hits, &schema.DiscoveryHit{
				IP:           addr.String(),
				Port:         p,
				Transport:    defaultTransport,
				DiscoveredAt: time.Now().UTC(),
			})
		}
		return hits, true
	}

	// 4. host:port or [ipv6]:port
	host, portStr, err := net.SplitHostPort(s)
	if err == nil {
		addr, aerr := netip.ParseAddr(host)
		p, perr := strconv.Atoi(portStr)
		if aerr == nil && perr == nil && p >= 1 && p <= 65535 {
			addr = addr.Unmap()
			return []*schema.DiscoveryHit{{
				IP:           addr.String(),
				Port:         uint16(p),
				Transport:    defaultTransport,
				DiscoveredAt: time.Now().UTC(),
			}}, true
		}
	}

	return nil, false
}

// StreamStdinDiscovery reads externally discovered hits (from zmap/masscan/file) and publishes them
// directly into TopicScanDiscovered after applying ExcludeList filtering and SNIMap enrichment.
// Scanning runs in a helper goroutine so ctx cancellation unblocks promptly even when stdin stalls.
func StreamStdinDiscovery(ctx context.Context, r io.Reader, bus transport.Bus, task *schema.ScanTask, exclude *netengine.ExcludeList) (uint64, error) {
	if r == nil {
		return 0, fmt.Errorf("stdin reader is nil")
	}
	tr := "tcp"
	defaultPorts := task.Ports
	if task.UDP {
		tr = "udp"
		if len(task.UDPPorts) > 0 {
			defaultPorts = task.UDPPorts
		}
		// CT-03 / PR-02 / DI-07: Mirror scanner.go pure-UDP port scope — if neither UDPPorts nor
		// Ports specifies any authorized UDP port, emit 0 hits instead of accepting arbitrary ports.
		if len(defaultPorts) == 0 {
			return 0, nil
		}
	}

	lineCh := make(chan string, 128)
	errCh := make(chan error, 1)
	go func() {
		defer close(lineCh)
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			select {
			case lineCh <- sc.Text():
			case <-ctx.Done():
				return
			}
		}
		errCh <- sc.Err()
	}()

	var emitted uint64
	for {
		select {
		case <-ctx.Done():
			return emitted, ctx.Err()
		case line, ok := <-lineCh:
			if !ok {
				select {
				case serr := <-errCh:
					return emitted, serr
				default:
					return emitted, nil
				}
			}
			hits, parsed := ParseStdinHitLine(line, defaultPorts, tr)
			if !parsed {
				continue
			}
			for _, hit := range hits {
				// PR-02 / DI-07 / CT-03: Enforce the task's transport and UDP port scope on externally imported hits.
				// Pure UDP tasks mirror scanner.go's port resolution: use UDPPorts if set, else fall back to Ports.
				if task.UDP {
					if hit.Transport != "udp" {
						continue
					}
					allowedUDPPorts := task.UDPPorts
					if len(allowedUDPPorts) == 0 {
						allowedUDPPorts = task.Ports
					}
					if len(allowedUDPPorts) > 0 {
						allowedUDP := false
						for _, up := range allowedUDPPorts {
							if up == hit.Port {
								allowedUDP = true
								break
							}
						}
						if !allowedUDP {
							continue
						}
					}
					hit.AllowUDP = true
				} else if hit.Transport == "udp" {
					allowedUDP := false
					for _, up := range task.UDPPorts {
						if up == hit.Port {
							allowedUDP = true
							break
						}
					}
					if !allowedUDP {
						continue
					}
					hit.AllowUDP = true
				} else {
					// If the task explicitly configured UDPPorts with no TCP Ports, reject TCP stdin hits.
					if len(task.Ports) == 0 && len(task.UDPPorts) > 0 {
						continue
					}
					for _, up := range task.UDPPorts {
						if up == hit.Port {
							hit.AllowUDP = true
							break
						}
					}
				}
				if exclude != nil && exclude.ContainsString(hit.IP) {
					metrics.Default.DiscoveryExcluded.Add(1)
					continue
				}
				hit.TaskID = task.TaskID
				hit.Tenant = task.Tenant
				if len(task.Exclude) > 0 {
					hit.Exclude = task.Exclude
				}
				if task.MaxOpenPortsPerIP > 0 {
					hit.MaxOpenPortsPerIP = task.MaxOpenPortsPerIP
				}
				if len(hit.SNIs) == 0 && task.SNIMap != nil {
					hit.SNIs = task.SNIMap[hit.IP]
				}
				metrics.Default.DiscoveryHits.Add(1)
				if err := bus.Publish(ctx, transport.TopicScanDiscovered, hit); err != nil {
					return emitted, err
				}
				emitted++
			}
		}
	}
}
