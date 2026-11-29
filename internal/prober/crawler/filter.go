package crawler

import (
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// ClassifyPage inspects HTTP headers, title, and body to detect L7 web honeypots and parked/junk pages.
func ClassifyPage(headers map[string]string, title string, body []byte) (isHoneypot bool, honeypotReason string, isJunk bool) {
	lowerTitle := strings.ToLower(title)
	lowerBody := strings.ToLower(string(body))
	srv := strings.ToLower(headers["server"])

	// 1. Known web honeypot signatures (checked in Server header / Title, avoiding false positives on security blogs in body)
	honeypotMarkers := []struct {
		marker string
		reason string
	}{
		{"hfish", "honeypot:hfish"},
		{"glastopf", "honeypot:glastopf"},
		{"kippo", "honeypot:kippo"},
		{"cowrie", "honeypot:cowrie"},
		{"dionaea", "honeypot:dionaea"},
		{"conpot", "honeypot:conpot"},
		{"canarytokens", "honeypot:canarytoken"},
	}
	for _, hm := range honeypotMarkers {
		if strings.Contains(srv, hm.marker) || strings.Contains(lowerTitle, hm.marker) {
			return true, hm.reason, false
		}
	}

	// 2. Domain parking / junk / placeholder pages
	junkMarkers := []string{
		"this domain is for sale",
		"buy this domain",
		"domain parked",
		"sedoparking",
		"godaddy.com/domainsearch",
		"dan.com/buy-domain",
		"hugedomains.com",
		"afternic.com",
	}
	for _, jm := range junkMarkers {
		if strings.Contains(lowerTitle, jm) || strings.Contains(lowerBody, jm) {
			return false, "", true
		}
	}
	return false, "", false
}

// URLDedup implements a clean-room thread-safe URL canonicalizer and TTL cooldown deduplicator (inspired by checkurl).
type URLDedup struct {
	mu       sync.Mutex
	seen     map[string]time.Time
	cooldown time.Duration
	maxItems int
}

// NewURLDedup creates a URL deduplicator with a TTL cooldown window.
func NewURLDedup(cooldown time.Duration, maxItems int) *URLDedup {
	if cooldown <= 0 {
		cooldown = 10 * time.Minute
	}
	if maxItems <= 0 {
		maxItems = 100000
	}
	return &URLDedup{
		seen:     make(map[string]time.Time),
		cooldown: cooldown,
		maxItems: maxItems,
	}
}

// Canonicalize normalizes scheme/host casing, brackets IPv6 hosts properly, strips default ports (:80/:443),
// fragments, and sorts query keys.
func Canonicalize(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return rawURL
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	if u.Path == "" {
		u.Path = "/"
	}
	u.Fragment = ""
	if u.RawQuery != "" {
		q := u.Query()
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			vals := q[k]
			sort.Strings(vals)
			for _, v := range vals {
				parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
			}
		}
		u.RawQuery = strings.Join(parts, "&")
	}
	return u.String()
}

// Allow returns true if rawURL has not been seen within the cooldown window and records it.
func (d *URLDedup) Allow(rawURL string) bool {
	if d == nil {
		return true
	}
	key := Canonicalize(rawURL)
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if ts, ok := d.seen[key]; ok && now.Sub(ts) < d.cooldown {
		return false
	}
	if len(d.seen) >= d.maxItems {
		// Evict expired entries first.
		for k, ts := range d.seen {
			if now.Sub(ts) >= d.cooldown {
				delete(d.seen, k)
			}
		}
		// Hard bound: if still at capacity, evict 25% immediately to prevent O(N^2) thrashing and OOM.
		if len(d.seen) >= d.maxItems {
			toDrop := d.maxItems / 4
			if toDrop < 1 {
				toDrop = 1
			}
			for k := range d.seen {
				delete(d.seen, k)
				toDrop--
				if toDrop <= 0 {
					break
				}
			}
		}
	}
	d.seen[key] = now
	return true
}
