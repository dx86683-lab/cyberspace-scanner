package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// WebhookTarget configures an Enterprise ASM alert destination (Generic JSON, DingTalk, Feishu, WeCom, Slack).
type WebhookTarget struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	URL        string   `json:"url"`
	Type       string   `json:"type,omitempty"`        // "generic" | "dingtalk" | "feishu" | "wecom" | "slack"
	EventTypes []string `json:"event_types,omitempty"` // empty => high_risk_exposure, cert_lint_error, cert_expiring, asset_changed
	Enabled    bool     `json:"enabled"`
}

// WebhookDispatcher asynchronously delivers deduplicated Asset Drift & Risk alerts with post-DNS SSRF protection,
// multi-worker delivery, bounded dedup cache, secret masking, and graceful draining.
type WebhookDispatcher struct {
	mu           sync.RWMutex
	targets      map[string]*WebhookTarget
	dedup        map[string]time.Time
	allowPrivate bool
	seq          atomic.Uint64
	client       *http.Client
	queue        chan schema.AssetEvent

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewWebhookDispatcher starts a non-blocking alert delivery worker pool with post-DNS SSRF protection.
func NewWebhookDispatcher() *WebhookDispatcher {
	d := &WebhookDispatcher{
		targets: make(map[string]*WebhookTarget),
		dedup:   make(map[string]time.Time),
		queue:   make(chan schema.AssetEvent, 512),
		stopCh:  make(chan struct{}),
	}
	tr := &http.Transport{
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
		DialContext:         d.safeDialContext,
	}
	d.client = &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			// Disallow redirects on alert webhooks to prevent redirect-based SSRF.
			return http.ErrUseLastResponse
		},
	}
	for i := 0; i < 4; i++ {
		d.wg.Add(1)
		go d.loop()
	}
	return d
}

// SetAllowPrivate permits delivering webhooks to loopback/private addresses (e.g., internal alerting gateways or tests).
func (d *WebhookDispatcher) SetAllowPrivate(allow bool) {
	d.mu.Lock()
	d.allowPrivate = allow
	d.mu.Unlock()
}

func isDisallowedWebhookAddr(addr netip.Addr) bool {
	a := addr.Unmap()
	return !a.IsValid() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified() || a.IsPrivate()
}

func (d *WebhookDispatcher) safeDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	d.mu.RLock()
	allowPriv := d.allowPrivate
	d.mu.RUnlock()

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !allowPriv && isDisallowedWebhookAddr(ip) {
			return nil, fmt.Errorf("webhook SSRF blocked: disallowed destination IP %s", ip)
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("webhook DNS resolve %s: %w", host, err)
	}
	for _, a := range addrs {
		if !allowPriv && isDisallowedWebhookAddr(a) {
			continue
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(a.Unmap().String(), port))
	}
	return nil, fmt.Errorf("webhook SSRF blocked: all resolved IPs for %q are private/loopback/link-local", host)
}

// Add registers or updates a webhook target after validating its HTTP/HTTPS URL and SSRF safety.
func (d *WebhookDispatcher) Add(t WebhookTarget) (*WebhookTarget, error) {
	u, err := url.Parse(strings.TrimSpace(t.URL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid webhook URL %q", t.URL)
	}
	d.mu.RLock()
	allowPriv := d.allowPrivate
	d.mu.RUnlock()
	if !allowPriv {
		if ip, perr := netip.ParseAddr(u.Hostname()); perr == nil && isDisallowedWebhookAddr(ip) {
			return nil, fmt.Errorf("webhook target IP %s is disallowed (loopback/link-local/private)", ip)
		}
		lh := strings.ToLower(u.Hostname())
		if lh == "localhost" || strings.HasSuffix(lh, ".localhost") || lh == "metadata.google.internal" {
			return nil, fmt.Errorf("webhook host %q is disallowed", lh)
		}
	}
	if t.ID == "" {
		t.ID = fmt.Sprintf("wh-%d-%d", time.Now().UnixMilli(), d.seq.Add(1))
	}
	if t.Type == "" {
		t.Type = detectWebhookType(t.URL)
	}
	if len(t.EventTypes) == 0 {
		t.EventTypes = []string{"high_risk_exposure", "cert_lint_error", "cert_expiring", "asset_changed", "asset_disappeared"}
	}
	t.Enabled = true
	stored := t
	d.mu.Lock()
	d.targets[t.ID] = &stored
	d.mu.Unlock()
	cp := stored
	cp.URL = maskWebhookURL(cp.URL)
	return &cp, nil
}

// RestoreTarget loads a persisted webhook target (preserving its ID and unmasked URL).
func (d *WebhookDispatcher) RestoreTarget(t WebhookTarget) error {
	t.URL = strings.TrimSpace(t.URL)
	if t.URL == "" {
		return fmt.Errorf("webhook url is required")
	}
	u, err := url.Parse(t.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid webhook url %q: must be http(s)", t.URL)
	}
	if strings.TrimSpace(t.ID) == "" {
		t.ID = fmt.Sprintf("wh-%d-%d", time.Now().UnixMilli(), d.seq.Add(1))
	}
	if strings.TrimSpace(t.Type) == "" {
		t.Type = detectWebhookType(t.URL)
	}
	if len(t.EventTypes) == 0 {
		t.EventTypes = []string{"high_risk_exposure", "cert_lint_error", "cert_expiring", "asset_changed", "asset_disappeared"}
	}
	stored := t
	d.mu.Lock()
	d.targets[t.ID] = &stored
	d.mu.Unlock()
	return nil
}

// ExportTargets returns unmasked copies of registered webhooks for local 0600 disk persistence only.
func (d *WebhookDispatcher) ExportTargets() []WebhookTarget {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]WebhookTarget, 0, len(d.targets))
	for _, t := range d.targets {
		cp := *t
		cp.EventTypes = append([]string(nil), t.EventTypes...)
		out = append(out, cp)
	}
	return out
}

// Remove deletes a webhook target by ID.
func (d *WebhookDispatcher) Remove(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.targets[id]; ok {
		delete(d.targets, id)
		return true
	}
	return false
}

// List returns value copies of all registered webhook targets with query tokens & secret path segments masked.
func (d *WebhookDispatcher) List() []WebhookTarget {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]WebhookTarget, 0, len(d.targets))
	for _, t := range d.targets {
		cp := *t
		cp.URL = maskWebhookURL(cp.URL)
		out = append(out, cp)
	}
	return out
}

func maskWebhookURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "***"
	}
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			q.Set(k, "***")
		}
		u.RawQuery = q.Encode()
	}
	// Redact trailing secret path token on Slack/Feishu/Discord webhook paths
	segs := strings.Split(u.Path, "/")
	if len(segs) >= 3 && len(segs[len(segs)-1]) >= 12 {
		segs[len(segs)-1] = "***"
		u.Path = strings.Join(segs, "/")
	}
	u.User = nil
	return u.String()
}

// Notify enqueues an AssetEvent for asynchronous delivery (non-blocking).
func (d *WebhookDispatcher) Notify(ev *schema.AssetEvent) {
	if d == nil || ev == nil {
		return
	}
	d.mu.RLock()
	hasTargets := len(d.targets) > 0
	d.mu.RUnlock()
	if !hasTargets {
		return
	}
	select {
	case d.queue <- *ev:
	default:
	}
}

// Close stops accepting new waits and drains already-queued notifications before returning.
func (d *WebhookDispatcher) Close() {
	if d == nil {
		return
	}
	d.stopOnce.Do(func() {
		close(d.stopCh)
	})
	d.wg.Wait()
}

func (d *WebhookDispatcher) loop() {
	defer d.wg.Done()
	for {
		select {
		case <-d.stopCh:
			// Drain buffered notifications briefly before exiting.
			for {
				select {
				case ev := <-d.queue:
					d.deliver(ev)
				default:
					return
				}
			}
		case ev := <-d.queue:
			d.deliver(ev)
		}
	}
}

func (d *WebhookDispatcher) deliver(ev schema.AssetEvent) {
	now := time.Now()
	dedupKey := ev.EventType + "|" + ev.AssetKey + "|" + ev.Detail
	d.mu.Lock()
	if last, ok := d.dedup[dedupKey]; ok && now.Sub(last) < 5*time.Minute {
		d.mu.Unlock()
		return
	}
	if len(d.dedup) >= 10000 {
		// Bounded eviction: remove expired first, then hard-cap at 8000 entries to prevent O(N^2).
		for k, ts := range d.dedup {
			if now.Sub(ts) >= 5*time.Minute {
				delete(d.dedup, k)
			}
		}
		if len(d.dedup) >= 10000 {
			drop := len(d.dedup) - 8000
			for k := range d.dedup {
				delete(d.dedup, k)
				drop--
				if drop <= 0 {
					break
				}
			}
		}
	}
	d.dedup[dedupKey] = now
	targets := make([]WebhookTarget, 0, len(d.targets))
	for _, t := range d.targets {
		if t.Enabled && matchesEventFilter(t.EventTypes, ev.EventType) {
			targets = append(targets, *t)
		}
	}
	d.mu.Unlock()

	for _, t := range targets {
		payload := formatWebhookPayload(t.Type, ev)
		for attempt := 0; attempt < 3; attempt++ {
			if attempt > 0 {
				time.Sleep(time.Duration(attempt*300) * time.Millisecond)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL, bytes.NewReader(payload))
			if err != nil {
				cancel()
				break
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := d.client.Do(req)
			cancel()
			if err == nil {
				_, _ = io.CopyN(io.Discard, resp.Body, 4096)
				_ = resp.Body.Close()
				if resp.StatusCode < 500 {
					break
				}
			}
		}
	}
}

func detectWebhookType(rawURL string) string {
	lu := strings.ToLower(rawURL)
	switch {
	case strings.Contains(lu, "oapi.dingtalk.com"):
		return "dingtalk"
	case strings.Contains(lu, "open.feishu.cn") || strings.Contains(lu, "open.larksuite.com"):
		return "feishu"
	case strings.Contains(lu, "qyapi.weixin.qq.com"):
		return "wecom"
	case strings.Contains(lu, "hooks.slack.com"):
		return "slack"
	default:
		return "generic"
	}
}

func matchesEventFilter(allowed []string, evType string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		if a == "*" || strings.EqualFold(a, evType) {
			return true
		}
	}
	return false
}

func formatWebhookPayload(whType string, ev schema.AssetEvent) []byte {
	summary := fmt.Sprintf("[Cyberspace ASM] %s (%s)\nTarget: %s:%d (%s)\nDetail: %s\nObserved: %s",
		ev.EventType, ev.Severity, ev.IP, ev.Port, ev.Protocol, ev.Detail, ev.ObservedAt.Format(time.RFC3339))

	var body any
	switch whType {
	case "dingtalk":
		body = map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"title": "Cyberspace ASM Alert: " + ev.EventType,
				"text":  summary,
			},
		}
	case "feishu":
		body = map[string]any{
			"msg_type": "text",
			"content":  map[string]string{"text": summary},
		}
	case "wecom":
		body = map[string]any{
			"msgtype":  "markdown",
			"markdown": map[string]string{"content": summary},
		}
	case "slack":
		body = map[string]any{"text": summary}
	default:
		body = ev
	}
	b, _ := json.Marshal(body)
	return b
}
