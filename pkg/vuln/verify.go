package vuln

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// ExposureCheckResult describes a strictly read-only, non-intrusive exposure verification finding
// (e.g. unauthenticated metrics/status endpoints or missing baseline security headers).
type ExposureCheckResult struct {
	CheckID    string    `json:"check_id"`
	Severity   string    `json:"severity"` // "high" | "medium" | "low" | "info"
	Endpoint   string    `json:"endpoint"`
	Evidence   string    `json:"evidence"`
	VerifiedAt time.Time `json:"verified_at"`
}

// SafeVerifierConfig configures opt-in read-only exposure posture checks and an optional
// operator-supplied external compliance verifier sidecar HTTP endpoint.
type SafeVerifierConfig struct {
	EnableBuiltin    bool          // Enable strictly read-only GET/HEAD exposure checks
	SidecarEndpoint  string        // Optional external compliance verifier HTTP POST endpoint
	AllowPrivateHook bool          // Allow sidecar endpoint on loopback/private addresses (for local sidecars/tests)
	Timeout          time.Duration // Per-request timeout (default 2s)
}

// SafeVerifier executes strictly read-only, non-intrusive HTTP exposure posture verification
// (zero mutating requests, zero attack payloads, bounded 16 KiB response reads).
type SafeVerifier struct {
	cfg           SafeVerifierConfig
	probeClient   *http.Client
	sidecarClient *http.Client
}

// NewSafeVerifier creates a read-only exposure verifier.
func NewSafeVerifier(cfg SafeVerifierConfig) *SafeVerifier {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	probeClient := &http.Client{
		Timeout: cfg.Timeout,
		Transport: &http.Transport{
			MaxIdleConns:        32,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     30 * time.Second,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // asset inventory targets often have self-signed certs
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var sidecarClient *http.Client
	if strings.TrimSpace(cfg.SidecarEndpoint) != "" {
		sidecarClient = &http.Client{
			Timeout: cfg.Timeout * 2,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					return safeSidecarDial(ctx, network, address, cfg.AllowPrivateHook)
				},
			},
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	return &SafeVerifier{
		cfg:           cfg,
		probeClient:   probeClient,
		sidecarClient: sidecarClient,
	}
}

func safeSidecarDial(ctx context.Context, network, address string, allowPrivate bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 3 * time.Second}
	if ip, perr := netip.ParseAddr(host); perr == nil {
		u := ip.Unmap()
		if !allowPrivate && isPrivateOrLocal(u) {
			return nil, fmt.Errorf("verifier sidecar blocked private/loopback IP %s", u)
		}
		return d.DialContext(ctx, network, net.JoinHostPort(u.String(), port))
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("verifier sidecar resolve %s: %w", host, err)
	}
	for _, a := range addrs {
		u := a.Unmap()
		if !allowPrivate && isPrivateOrLocal(u) {
			return nil, fmt.Errorf("verifier sidecar resolved disallowed IP %s for %s", u, host)
		}
	}
	return d.DialContext(ctx, network, net.JoinHostPort(addrs[0].Unmap().String(), port))
}

func isPrivateOrLocal(a netip.Addr) bool {
	return !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified()
}

type readOnlyCheckSpec struct {
	id       string
	severity string
	path     string
	matchFn  func(status int, ct string, body string) (bool, string)
}

var readOnlyExposureChecks = []readOnlyCheckSpec{
	{
		id:       "prometheus_metrics_exposed",
		severity: "medium",
		path:     "/metrics",
		matchFn: func(status int, _ string, body string) (bool, string) {
			if status == 200 && strings.Contains(body, "# HELP ") && strings.Contains(body, "# TYPE ") {
				return true, "unauthenticated Prometheus /metrics exposition"
			}
			return false, ""
		},
	},
	{
		id:       "actuator_health_exposed",
		severity: "medium",
		path:     "/actuator/health",
		matchFn: func(status int, ct string, body string) (bool, string) {
			if status == 200 && strings.Contains(strings.ToLower(ct), "json") && strings.Contains(body, `"status"`) {
				return true, "unauthenticated Spring Boot /actuator/health metadata"
			}
			return false, ""
		},
	},
	{
		id:       "openapi_spec_exposed",
		severity: "low",
		path:     "/openapi.json",
		matchFn: func(status int, ct string, body string) (bool, string) {
			if status == 200 && (strings.Contains(body, `"openapi"`) || strings.Contains(body, `"swagger"`)) && strings.Contains(strings.ToLower(ct), "json") {
				return true, "public OpenAPI/Swagger specification at /openapi.json"
			}
			return false, ""
		},
	},
	{
		id:       "git_head_exposed",
		severity: "high",
		path:     "/.git/HEAD",
		matchFn: func(status int, _ string, body string) (bool, string) {
			if status == 200 && strings.HasPrefix(strings.TrimSpace(body), "ref: refs/") {
				return true, "exposed .git/HEAD repository metadata"
			}
			return false, ""
		},
	},
	{
		id:       "apache_server_status_exposed",
		severity: "medium",
		path:     "/server-status",
		matchFn: func(status int, _ string, body string) (bool, string) {
			if status == 200 && strings.Contains(body, "Apache Server Status") {
				return true, "exposed Apache mod_status diagnostic page"
			}
			return false, ""
		},
	},
}

// Verify runs strictly read-only exposure posture checks on HTTP/HTTPS assets and optional sidecar calls.
func (v *SafeVerifier) Verify(ctx context.Context, rec *schema.AssetRecord) []ExposureCheckResult {
	if v == nil || rec == nil || rec.SuspectFake || rec.IsHoneypot {
		return nil
	}
	var results []ExposureCheckResult
	if v.cfg.EnableBuiltin && rec.HTTP != nil && (rec.Protocol == "http" || rec.Protocol == "https") {
		scheme := "http"
		if rec.Protocol == "https" || rec.TLS != nil {
			scheme = "https"
		}
		baseURL := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(rec.IP, fmt.Sprintf("%d", rec.Port)))
		hostHeader := rec.SNI

		// Check passive baseline security header posture on HTTPS (zero extra requests).
		if scheme == "https" && rec.HTTP.Headers != nil {
			hasHSTS := false
			for k := range rec.HTTP.Headers {
				if strings.EqualFold(k, "Strict-Transport-Security") {
					hasHSTS = true
					break
				}
			}
			if !hasHSTS && rec.HTTP.StatusCode > 0 && rec.HTTP.StatusCode < 400 {
				results = append(results, ExposureCheckResult{
					CheckID:    "missing_hsts_header",
					Severity:   "low",
					Endpoint:   baseURL + "/",
					Evidence:   "HTTPS endpoint missing Strict-Transport-Security header",
					VerifiedAt: time.Now().UTC(),
				})
			}
		}

		for _, spec := range readOnlyExposureChecks {
			if ctx.Err() != nil {
				break
			}
			targetURL := baseURL + spec.path
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
			if err != nil {
				continue
			}
			req.Header.Set("User-Agent", "CyberspaceScanner-SafeVerify/1.3")
			if hostHeader != "" {
				req.Host = hostHeader
			}
			resp, err := v.probeClient.Do(req)
			if err != nil {
				continue
			}
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
			_ = resp.Body.Close()
			if ok, ev := spec.matchFn(resp.StatusCode, resp.Header.Get("Content-Type"), string(bodyBytes)); ok {
				results = append(results, ExposureCheckResult{
					CheckID:    spec.id,
					Severity:   spec.severity,
					Endpoint:   targetURL,
					Evidence:   ev,
					VerifiedAt: time.Now().UTC(),
				})
			}
		}
	}

	if v.sidecarClient != nil && strings.TrimSpace(v.cfg.SidecarEndpoint) != "" {
		if u, err := url.Parse(strings.TrimSpace(v.cfg.SidecarEndpoint)); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
			if extRes := v.callSidecar(ctx, u.String(), rec); len(extRes) > 0 {
				results = append(results, extRes...)
			}
		}
	}
	return results
}

func (v *SafeVerifier) callSidecar(ctx context.Context, endpoint string, rec *schema.AssetRecord) []ExposureCheckResult {
	payload, err := json.Marshal(rec)
	if err != nil {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := v.sidecarClient.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil
	}
	var wrapped struct {
		Results []ExposureCheckResult `json:"results"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil && len(wrapped.Results) > 0 {
		return wrapped.Results
	}
	var direct []ExposureCheckResult
	if err := json.Unmarshal(raw, &direct); err == nil {
		return direct
	}
	return nil
}
