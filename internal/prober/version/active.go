// Package version implements bounded, strictly read-only secondary HTTP GET version extractors
// for common cloud-native and monitoring endpoints when the root page omits exact version strings.
package version

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// ActiveRule defines a controlled, read-only secondary HTTP GET probe to extract exact product versions
// when the root page identified the product but omitted its version string.
type ActiveRule struct {
	ProductKey   string
	Path         string
	VersionRegex *regexp.Regexp
}

var defaultActiveRules = []ActiveRule{
	{"grafana", "/api/health", regexp.MustCompile(`"version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"`)},
	{"prometheus", "/api/v1/status/buildinfo", regexp.MustCompile(`"version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"`)},
	{"kibana", "/api/status", regexp.MustCompile(`"number"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"`)},
	{"consul", "/v1/agent/self", regexp.MustCompile(`"Version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"`)},
	{"vault", "/v1/sys/health", regexp.MustCompile(`"version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"`)},
	{"docker engine", "/version", regexp.MustCompile(`"Version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"`)},
	{"kubernetes", "/version", regexp.MustCompile(`"gitVersion"\s*:\s*"v?([0-9]+\.[0-9]+\.[0-9]+)"`)},
	{"apache solr", "/solr/admin/info/system?wt=json", regexp.MustCompile(`"solr-spec-version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"`)},
	{"etcd", "/version", regexp.MustCompile(`"etcdserver"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"`)},
}

// ActiveExtractor performs bounded, read-only secondary HTTP GET probes for version enrichment.
type ActiveExtractor struct {
	rules   []ActiveRule
	timeout time.Duration
}

// NewActiveExtractor creates a controlled secondary version extractor.
func NewActiveExtractor(timeout time.Duration) *ActiveExtractor {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	return &ActiveExtractor{
		rules:   defaultActiveRules,
		timeout: timeout,
	}
}

// Enrich inspects an HTTP/HTTPS AssetRecord and, for any matched product missing a version,
// issues at most one read-only GET to the matching version endpoint.
func (e *ActiveExtractor) Enrich(ctx context.Context, rec *schema.AssetRecord) {
	if e == nil || rec == nil || (rec.Protocol != "http" && rec.Protocol != "https") || len(rec.Fingerprints) == 0 {
		return
	}
	scheme := rec.Protocol
	addr := net.JoinHostPort(rec.IP, fmt.Sprintf("%d", rec.Port))
	host := rec.SNI
	if host == "" {
		host = rec.IP
	}

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: e.timeout}
			return d.DialContext(dctx, network, addr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: host}, //nolint:gosec
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   e.timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for i := range rec.Fingerprints {
		if rec.Fingerprints[i].Version != "" {
			continue
		}
		lp := strings.ToLower(rec.Fingerprints[i].Product)
		for _, r := range e.rules {
			if !strings.Contains(lp, r.ProductKey) {
				continue
			}
			targetURL := fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(host, fmt.Sprintf("%d", rec.Port)), r.Path)
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
			if err != nil {
				continue
			}
			req.Header.Set("User-Agent", "CyberspaceScanner/1.0")
			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
			_ = resp.Body.Close()
			if m := r.VersionRegex.FindSubmatch(body); len(m) > 1 {
				rec.Fingerprints[i].Version = string(m[1])
				break
			}
		}
	}
}
