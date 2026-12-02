package plugins

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/internal/prober/crawler"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/lsh"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/tlsx"
)

// Target holds parameters for Stage B L7 probing.
type Target struct {
	TaskID             string
	IP                 string
	Port               uint16
	SNI                string
	InitialBanner      []byte
	Timeout            time.Duration
	ScreenshotEndpoint string
}

// StatefulProbe defines the unified Go interface for multi-round L7 protocol probes.
type StatefulProbe interface {
	Name() string
	Transport() string
	Grab(ctx context.Context, target Target) (*schema.AssetRecord, error)
}

// Registry holds built-in Go StatefulProbe plugins.
type Registry struct {
	probes map[string]StatefulProbe
}

// NewDefaultRegistry returns a Registry preloaded with core + extended protocols.
func NewDefaultRegistry() *Registry {
	r := &Registry{probes: make(map[string]StatefulProbe)}
	r.Register(&HTTPProbe{useTLS: false})
	r.Register(&HTTPProbe{useTLS: true})
	r.Register(&SSHProbe{})
	r.Register(&RedisProbe{})
	r.Register(&MySQLProbe{})
	r.Register(&BannerProbe{name: "generic"})
	RegisterExtraProbes(r)
	RegisterExtendedProbes(r)
	r.Register(&QUICStateProbe{})
	r.Register(&KerberosProbe{})
	return r
}

func (r *Registry) Register(p StatefulProbe) {
	r.probes[p.Name()] = p
}

func (r *Registry) Get(name string) (StatefulProbe, bool) {
	p, ok := r.probes[name]
	return p, ok
}

// allTLSCipherSuites includes both secure and legacy/insecure cipher suites so the scanner
// can inspect older Internet TLS servers (CBC/3DES/RC4/RSA-KEX) instead of failing handshake.
func allTLSCipherSuites() []uint16 {
	var ids []uint16
	for _, cs := range tls.CipherSuites() {
		ids = append(ids, cs.ID)
	}
	for _, cs := range tls.InsecureCipherSuites() {
		ids = append(ids, cs.ID)
	}
	return ids
}

// HTTPProbe handles both plain HTTP and SNI-aware HTTPS + TLS/JA4S + Web crawl extraction.
type HTTPProbe struct {
	useTLS bool
}

func (p *HTTPProbe) Name() string {
	if p.useTLS {
		return "https"
	}
	return "http"
}

func (p *HTTPProbe) Transport() string { return "tcp" }

func extractTLSInfo(cs tls.ConnectionState, sni string) *schema.TLSInfo {
	return tlsx.ExtractTLSInfo(cs, sni)
}

func formatHTTPHost(host string, scheme string, port uint16) string {
	isDefault := (scheme == "http" && port == 80) || (scheme == "https" && port == 443)
	if isDefault {
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, fmt.Sprintf("%d", port))
}

// redactSensitiveHeaderValue scrubs session cookie values and credential tokens before
// persistence while preserving cookie names/attributes so cookie-name fingerprints keep matching.
func redactSensitiveHeaderValue(lowerKey, val string) string {
	switch lowerKey {
	case "set-cookie":
		parts := strings.Split(val, ";")
		if len(parts) > 0 {
			if eq := strings.IndexByte(parts[0], '='); eq > 0 {
				parts[0] = parts[0][:eq+1] + "[REDACTED]"
			}
		}
		return strings.Join(parts, ";")
	case "cookie":
		pairs := strings.Split(val, ";")
		for i, p := range pairs {
			if eq := strings.IndexByte(p, '='); eq > 0 {
				pairs[i] = p[:eq+1] + "[REDACTED]"
			}
		}
		return strings.Join(pairs, ";")
	case "authorization", "proxy-authorization", "x-api-key", "x-auth-token":
		return "[REDACTED]"
	default:
		return val
	}
}

func (p *HTTPProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	timeout := target.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	scheme := "http"
	if p.useTLS {
		scheme = "https"
	}

	sni := target.SNI
	if sni == "" {
		sni = target.IP
	}

	var (
		capturedTLS *schema.TLSInfo
		ja4sSniff   *tlsx.SniffJA4SConn
	)
	tr := &http.Transport{
		DisableKeepAlives:   false,
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     5 * time.Second,
		ForceAttemptHTTP2:   true,
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: timeout}
			c, derr := d.DialContext(dctx, network, addr)
			if derr != nil {
				return nil, derr
			}
			if p.useTLS && ja4sSniff == nil {
				sn := tlsx.NewSniffJA4SConn(c)
				ja4sSniff = sn
				return sn, nil
			}
			return c, nil
		},
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // asset scanner intentionally inspects self-signed/expired certs
			ServerName:         sni,
			MinVersion:         tls.VersionTLS10,
			CipherSuites:       allTLSCipherSuites(),
		},
	}
	defer tr.CloseIdleConnections()

	hostHeader := formatHTTPHost(sni, scheme, target.Port)
	startURL := fmt.Sprintf("%s://%s/", scheme, hostHeader)

	var redirectChain []string
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			redirectChain = append(redirectChain, req.URL.String())
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			// Do not follow cross-scheme, cross-host, or cross-port redirects over a pinned
			// DialContext (prevents http:80 -> https:443 TLS-over-port-80 failures & SSRF).
			orig := via[0].URL
			if !strings.EqualFold(req.URL.Scheme, orig.Scheme) ||
				!strings.EqualFold(req.URL.Hostname(), orig.Hostname()) ||
				req.URL.Port() != orig.Port() {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, startURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; CyberspaceScanner/1.1)")

	resp, err := client.Do(req)
	if err != nil {
		// If Go strict crypto/tls rejected a legacy SSLv3 / malformed-ASN.1 HTTPS server,
		// fall back to zmap/zcrypto so we still capture full TLSInfo + JARM + JA4S + WebPKI ZLint.
		// Never waste a full timeout retrying TCP dial refusal/timeouts.
		if p.useTLS && tlsx.IsTLSHandshakeError(err) {
			legacyTLS, lerr := tlsx.GrabLegacyTLS(ctx, addr, sni, target.SNI, timeout)
			if lerr == nil && legacyTLS != nil {
				legacyTLS.JARM = tlsx.ComputeJARM(ctx, addr, sni, 900*time.Millisecond)
				if ja4s := tlsx.ComputeRawJA4S(ctx, addr, sni, 900*time.Millisecond); ja4s != "" {
					legacyTLS.JA4S = ja4s
				}
				return &schema.AssetRecord{
					TaskID:    target.TaskID,
					IP:        target.IP,
					Port:      target.Port,
					Transport: "tcp",
					Protocol:  "tls", // PR-08: handshake-only ZCrypto fallback without verified HTTP response reports tls, not https
					SNI:       target.SNI,
					Banner:    fmt.Sprintf("LegacyTLS %s %s", legacyTLS.Version, legacyTLS.CipherSuite),
					TLS:       legacyTLS,
					Metadata: map[string]string{
						"tls_fallback":      "zcrypto",
						"tls_primary_error": err.Error(),
					},
					ProbedAt: time.Now().UTC(),
				}, nil
			}
			if lerr != nil {
				return nil, fmt.Errorf("%w (zcrypto fallback failed: %v)", err, lerr)
			}
		}
		return nil, err
	}

	if resp.TLS != nil {
		capturedTLS = extractTLSInfo(*resp.TLS, target.SNI)
		// Zero-redial JA4S: read raw ServerHello directly from the primary TLS handshake socket!
		if sniffed := ja4sSniff.JA4S(resp.TLS.NegotiatedProtocol); sniffed != "" {
			capturedTLS.JA4S = sniffed
		}
		capturedTLS.JARM = tlsx.ComputeJARM(ctx, addr, sni, 900*time.Millisecond)
	}

	rawBodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	// Drain small trailing bytes & close resp.Body immediately so HTTP keep-alive can reuse the
	// socket for Meta/JS redirects, favicon, and robots.txt, and never leak the original FD.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	finalURL := startURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	// Follow 1 same-origin client-side Meta/JS redirect on tiny landing stubs (e.g. login portals).
	clientRedir := crawler.ExtractMetaJSRedirect(rawBodyBytes)
	if resp.StatusCode == http.StatusOK && clientRedir != "" && len(rawBodyBytes) < 8192 {
		if baseU, berr := url.Parse(finalURL); berr == nil {
			if relU, rerr := url.Parse(clientRedir); rerr == nil {
				nextU := baseU.ResolveReference(relU)
				if strings.EqualFold(nextU.Scheme, baseU.Scheme) &&
					strings.EqualFold(nextU.Hostname(), baseU.Hostname()) &&
					nextU.Port() == baseU.Port() && nextU.String() != finalURL {
					if req2, nerr := http.NewRequestWithContext(ctx, http.MethodGet, nextU.String(), nil); nerr == nil {
						req2.Header.Set("User-Agent", "Mozilla/5.0 (compatible; CyberspaceScanner/1.2)")
						if resp2, derr := client.Do(req2); derr == nil {
							b2, berr2 := io.ReadAll(io.LimitReader(resp2.Body, 128*1024))
							_, _ = io.Copy(io.Discard, io.LimitReader(resp2.Body, 4096))
							_ = resp2.Body.Close()
							if berr2 == nil && len(b2) > 0 {
								redirectChain = append(redirectChain, nextU.String())
								rawBodyBytes = b2
								resp = resp2
								finalURL = nextU.String()
							}
						}
					}
				}
			}
		}
	}

	bodySum := sha256.Sum256(rawBodyBytes)

	headers := make(map[string]string, len(resp.Header))
	var rawHeaderBuf strings.Builder
	rawHeaderBuf.WriteString(resp.Proto)
	rawHeaderBuf.WriteByte(' ')
	rawHeaderBuf.WriteString(resp.Status)
	rawHeaderBuf.WriteString("\r\n")
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		redactedVals := make([]string, len(vals))
		for i, v := range vals {
			redactedVals[i] = redactSensitiveHeaderValue(lk, v)
		}
		joined := strings.Join(redactedVals, ", ")
		headers[lk] = joined
		rawHeaderBuf.WriteString(k)
		rawHeaderBuf.WriteString(": ")
		rawHeaderBuf.WriteString(joined)
		rawHeaderBuf.WriteString("\r\n")
	}
	var cookies []string
	for _, c := range resp.Cookies() {
		cookies = append(cookies, c.Name)
	}

	// Decode GBK/GB18030/Big5/Shift_JIS/EUC-KR/Windows-1252/UTF-16 pages cleanly into UTF-8.
	bodyBytes, charset := crawler.DecodeHTMLToUTF8(headers["content-type"], rawBodyBytes)

	title := crawler.ExtractTitle(bodyBytes)
	icp := crawler.ExtractICP(bodyBytes)
	domHash := crawler.ComputeDOMHash(bodyBytes)
	domSimHash := crawler.ComputeDOMSimHash(bodyBytes)
	bodyMMH3 := crawler.ComputeBodyMMH3(rawBodyBytes)
	headerHash := crawler.ComputeHeaderHash(headers)
	metaGen := crawler.ExtractMetaGenerator(bodyBytes)
	jsPaths := crawler.ExtractJSPaths(bodyBytes)
	faviconHash, faviconPHash := crawler.FetchFaviconHashes(ctx, client, finalURL, bodyBytes)
	robots := crawler.FetchRobots(ctx, client, finalURL)
	waf := crawler.DetectWAF(headers, cookies, bodyBytes)
	cdn := crawler.DetectCDN(headers)
	isHoneypot, honeypotReason, isJunk := crawler.ClassifyPage(headers, title, bodyBytes)
	screenshotPath := ""
	if target.ScreenshotEndpoint != "" && resp.StatusCode > 0 {
		screenshotPath = crawler.CaptureScreenshot(ctx, target.ScreenshotEndpoint, finalURL, minDuration(timeout, 4*time.Second))
	}

	var meta map[string]string
	var tags []string
	if altSvc := headers["alt-svc"]; altSvc != "" && strings.Contains(strings.ToLower(altSvc), "h3") {
		meta = map[string]string{"alt_svc": crawler.TruncateUTF8(altSvc, 256)}
		tags = append(tags, "http3_advertised")
	}

	redirectURL := resp.Header.Get("Location")
	if redirectURL == "" {
		redirectURL = clientRedir
	}

	// Preserve up to 32 KiB of BodyPreview (UTF-8 safe) so body fingerprint rules past 1 KiB match accurately.
	preview := crawler.TruncateUTF8(string(bodyBytes), 32*1024)

	// Populate Banner with status line + headers + leading body snippet (up to 4 KiB) so banner= rules match.
	rawHeaderBuf.WriteString("\r\n")
	rawHeaderBuf.WriteString(crawler.TruncateUTF8(preview, 2048))
	banner := crawler.TruncateUTF8(rawHeaderBuf.String(), 4096)

	return &schema.AssetRecord{
		TaskID:         target.TaskID,
		IP:             target.IP,
		Port:           target.Port,
		Transport:      "tcp",
		Protocol:       p.Name(),
		SNI:            target.SNI,
		Banner:         banner,
		TLS:            capturedTLS,
		IsHoneypot:     isHoneypot,
		HoneypotReason: honeypotReason,
		IsJunkPage:     isJunk,
		Metadata:       meta,
		Tags:           tags,
		HTTP: &schema.HTTPInfo{
			StatusCode:        resp.StatusCode,
			FinalURL:          finalURL,
			RedirectChain:     redirectChain,
			Title:             title,
			Server:            resp.Header.Get("Server"),
			Charset:           charset,
			MetaGenerator:     metaGen,
			ICP:               icp,
			WAF:               waf,
			CDN:               cdn,
			Headers:           headers,
			Cookies:           cookies,
			JSPaths:           jsPaths,
			RobotsPreview:     robots,
			BodyPreview:       preview,
			BodySHA256:        hex.EncodeToString(bodySum[:]),
			BodyMMH3:          bodyMMH3,
			HeaderHash:        headerHash,
			DOMHash:           domHash,
			DOMSimHash:        domSimHash,
			DOMSimHashBands:   lsh.Bands64(domSimHash),
			FaviconHash:       faviconHash,
			FaviconPHash:      faviconPHash,
			FaviconPHashBands: lsh.Bands64(faviconPHash),
			ScreenshotPath:    screenshotPath,
			RedirectURL:       redirectURL,
		},
		ProbedAt: time.Now().UTC(),
	}, nil
}

// SSHProbe performs an RFC 4253 SSH banner + KEXINIT exchange and computes HASSH-Server.
type SSHProbe struct{}

func (p *SSHProbe) Name() string      { return "ssh" }
func (p *SSHProbe) Transport() string { return "tcp" }

func (p *SSHProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	timeout := target.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	banner, sshInfo, err := probeSSHDeep(ctx, addr, timeout)
	if err != nil {
		// Fall back to LZR initial banner if server closed before second connection
		banner = strings.TrimSpace(string(target.InitialBanner))
		if !strings.HasPrefix(banner, "SSH-") {
			return nil, err
		}
		sshInfo = &schema.SSHInfo{ProtocolVersion: banner}
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "ssh",
		Banner:    crawler.TruncateUTF8(banner, 512),
		SSH:       sshInfo,
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// RedisProbe sends INFO server and validates RESP protocol framing.
type RedisProbe struct{}

func (p *RedisProbe) Name() string      { return "redis" }
func (p *RedisProbe) Transport() string { return "tcp" }

func (p *RedisProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	raw, err := readBanner(ctx, target, []byte("INFO server\r\n"))
	if err != nil {
		return nil, err
	}
	banner := strings.TrimSpace(string(raw))
	if !(strings.HasPrefix(banner, "$") || strings.HasPrefix(banner, "+") ||
		strings.HasPrefix(banner, "-NOAUTH") || strings.HasPrefix(banner, "-ERR") ||
		strings.Contains(banner, "redis_version")) {
		return nil, fmt.Errorf("redis: non-RESP response")
	}
	banner = crawler.TruncateUTF8(banner, 1024)
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "redis",
		Banner:    banner,
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// MySQLProbe parses the MySQL initial handshake greeting packet.
type MySQLProbe struct{}

func (p *MySQLProbe) Name() string      { return "mysql" }
func (p *MySQLProbe) Transport() string { return "tcp" }

func (p *MySQLProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	timeout := target.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	var (
		raw  []byte
		conn net.Conn
		err  error
	)
	if len(target.InitialBanner) > 0 {
		raw = target.InitialBanner
	} else {
		conn, err = (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		defer func() {
			if conn != nil {
				_ = conn.Close()
			}
		}()
		stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
		defer stopCancel()
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		buf := make([]byte, 2048)
		n, rerr := conn.Read(buf)
		if n == 0 {
			return nil, rerr
		}
		raw = buf[:n]
	}
	if len(raw) < 5 || raw[3] != 0x00 {
		return nil, fmt.Errorf("mysql: invalid packet header")
	}
	banner := string(raw)
	var meta map[string]string
	var tlsInfo *schema.TLSInfo
	if raw[4] == 0xff && len(raw) >= 7 {
		errCode := uint16(raw[5]) | (uint16(raw[6]) << 8)
		banner = fmt.Sprintf("MySQL ERR(%d) %s", errCode, strings.TrimSpace(string(raw[7:])))
	} else if raw[4] == 0x0a || raw[4] == 0x09 {
		if idx := bytes.IndexByte(raw[5:], 0x00); idx > 0 {
			ver := string(raw[5 : 5+idx])
			banner = fmt.Sprintf("MySQL/%d %s", raw[4], ver)
			meta = map[string]string{"mysql_version": ver}
			capOff := 5 + idx + 1 + 4 + 8 + 1
			if raw[4] == 0x0a && capOff+2 <= len(raw) {
				capLo := uint32(raw[capOff]) | (uint32(raw[capOff+1]) << 8)
				sslSupported := (capLo & 0x0800) != 0
				if sslSupported {
					meta["mysql_ssl"] = "yes"
				} else {
					meta["mysql_ssl"] = "no"
				}
				if plugOff := capOff + 2 + 1 + 2 + 2 + 1 + 10 + 13; plugOff < len(raw) {
					rem := raw[plugOff:]
					if z := bytes.IndexByte(rem, 0x00); z > 0 {
						rem = rem[:z]
					}
					if pName := strings.TrimSpace(cleanASCII(rem)); pName != "" {
						meta["mysql_auth_plugin"] = pName
					}
				}
				// Opportunistic MySQL SSLRequest STARTTLS upgrade on the same socket to capture cert + JA4S.
				if sslSupported && conn != nil {
					// 4B packet header (len=32, seq=1) + 4B capability flags (CLIENT_PROTOCOL_41|CLIENT_SSL|CLIENT_SECURE_CONNECTION) + 4B max_pkt + 1B charset(utf8mb4=45) + 23B reserved
					sslReq := make([]byte, 36)
					sslReq[0] = 32
					sslReq[3] = 1
					sslReq[4], sslReq[5], sslReq[6], sslReq[7] = 0x05, 0xae, 0x03, 0x00
					sslReq[11] = 0x01 // max packet size 16 MiB
					sslReq[12] = 0x2d // utf8mb4
					_ = conn.SetDeadline(time.Now().Add(minDuration(timeout, 1200*time.Millisecond)))
					if _, werr := conn.Write(sslReq); werr == nil {
						sni := target.SNI
						if sni == "" {
							sni = target.IP
						}
						sniff := tlsx.NewSniffJA4SConn(conn)
						tlsConn := tls.Client(sniff, &tls.Config{
							InsecureSkipVerify: true, //nolint:gosec
							ServerName:         sni,
							MinVersion:         tls.VersionTLS10,
							CipherSuites:       allTLSCipherSuites(),
						})
						if herr := tlsConn.HandshakeContext(ctx); herr == nil {
							cs := tlsConn.ConnectionState()
							tlsInfo = extractTLSInfo(cs, target.SNI)
							if ja4s := sniff.JA4S(cs.NegotiatedProtocol); ja4s != "" {
								tlsInfo.JA4S = ja4s
							}
						}
					}
				}
			}
		}
	} else {
		return nil, fmt.Errorf("mysql: unexpected protocol byte 0x%02x", raw[4])
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "mysql",
		Banner:    crawler.TruncateUTF8(banner, 512),
		TLS:       tlsInfo,
		Metadata:  meta,
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// BannerProbe is a lightweight server-first banner grabber (SMTP, FTP, generic).
type BannerProbe struct {
	name string
}

func (p *BannerProbe) Name() string      { return p.name }
func (p *BannerProbe) Transport() string { return "tcp" }

func (p *BannerProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	raw := target.InitialBanner
	if len(raw) == 0 {
		var err error
		raw, err = readBanner(ctx, target, nil)
		if err != nil {
			return nil, err
		}
	}
	banner := crawler.TruncateUTF8(strings.TrimSpace(string(raw)), 512)
	if !validateBannerProtocol(p.name, banner) {
		return nil, fmt.Errorf("%s: banner does not match protocol signature: %q", p.name, banner)
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  p.name,
		Banner:    banner,
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// validateBannerProtocol enforces protocol-specific greeting signatures on BannerProbe protocols (LZ-02/LZ-06).
func validateBannerProtocol(proto, banner string) bool {
	if banner == "" {
		return false
	}
	switch proto {
	case "vnc":
		if len(banner) < 11 || !strings.HasPrefix(banner, "RFB ") || banner[7] != '.' {
			return false
		}
		for _, idx := range []int{4, 5, 6, 8, 9, 10} {
			if banner[idx] < '0' || banner[idx] > '9' {
				return false
			}
		}
		return true
	case "nats":
		return strings.HasPrefix(banner, "INFO {")
	case "rsync":
		return strings.HasPrefix(banner, "@RSYNCD:")
	default:
		return true
	}
}

func readBanner(ctx context.Context, target Target, payload []byte) ([]byte, error) {
	timeout := target.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	if len(payload) > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(payload); err != nil {
			return nil, err
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	reader := bufio.NewReaderSize(conn, 2048)
	buf := make([]byte, 2048)
	n, err := reader.Read(buf)
	if n > 0 {
		return buf[:n], nil
	}
	return nil, err
}
