package crawler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/bits"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	reTitle       = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reLinkTag     = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	reMetaTag     = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	reAttrRel     = regexp.MustCompile(`(?is)\brel=["']([^"']+)["']`)
	reAttrHref    = regexp.MustCompile(`(?is)\bhref=["']([^"']+)["']`)
	reAttrName    = regexp.MustCompile(`(?is)\bname=["']([^"']+)["']`)
	reAttrContent = regexp.MustCompile(`(?is)\bcontent=["']([^"']+)["']`)
	reAttrEquiv   = regexp.MustCompile(`(?is)\bhttp-equiv=["']refresh["']`)
	reMetaURL     = regexp.MustCompile(`(?is)url\s*=\s*['"]?([^'">\s;]+)`)
	reJSRedirect  = regexp.MustCompile(`(?is)(?:window\.|self\.|top\.)?location(?:\.href)?\s*=\s*['"]([^'"]+)['"]`)
	reScriptSrc   = regexp.MustCompile(`(?is)<script[^>]+src=["']([^"']+)["']`)
	reHTMLTag     = regexp.MustCompile(`<([a-zA-Z0-9]+)[^>]*>`)
	reMetaCharset = regexp.MustCompile(`(?is)charset=["']?([a-zA-Z0-9\-_]+)`)
)

// TruncateUTF8 truncates s to at most maxBytes without splitting a multi-byte UTF-8 rune.
func TruncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes || maxBytes <= 0 {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

// ExtractTitle returns the trimmed HTML <title> text (max 200 bytes, UTF-8 safe).
func ExtractTitle(body []byte) string {
	if m := reTitle.FindSubmatch(body); len(m) > 1 {
		t := strings.TrimSpace(string(m[1]))
		t = strings.Join(strings.Fields(t), " ")
		return TruncateUTF8(t, 200)
	}
	return ""
}

// ExtractMetaGenerator returns the <meta name="generator" content="..."> value regardless of attribute order.
func ExtractMetaGenerator(body []byte) string {
	for _, tag := range reMetaTag.FindAll(body, 64) {
		nm := reAttrName.FindSubmatch(tag)
		if len(nm) > 1 && strings.EqualFold(strings.TrimSpace(string(nm[1])), "generator") {
			if cm := reAttrContent.FindSubmatch(tag); len(cm) > 1 {
				return strings.TrimSpace(string(cm[1]))
			}
		}
	}
	return ""
}

// ExtractMetaJSRedirect extracts client-side <meta http-equiv="refresh"> or simple JS location redirects.
func ExtractMetaJSRedirect(body []byte) string {
	head := body
	if len(head) > 8192 {
		head = head[:8192]
	}
	for _, tag := range reMetaTag.FindAll(head, 32) {
		if reAttrEquiv.Match(tag) {
			if cm := reAttrContent.FindSubmatch(tag); len(cm) > 1 {
				if um := reMetaURL.FindSubmatch(cm[1]); len(um) > 1 {
					return strings.TrimSpace(string(um[1]))
				}
			}
		}
	}
	if jm := reJSRedirect.FindSubmatch(head); len(jm) > 1 {
		return strings.TrimSpace(string(jm[1]))
	}
	return ""
}

// ExtractJSPaths extracts up to 20 unique <script src="..."> paths.
func ExtractJSPaths(body []byte) []string {
	matches := reScriptSrc.FindAllSubmatch(body, 20)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(matches))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		s := strings.TrimSpace(string(m[1]))
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ComputeDOMHash hashes the HTML tag skeleton (stripping text/attributes) for template clustering.
func ComputeDOMHash(body []byte) string {
	tags := reHTMLTag.FindAllSubmatch(body, 512)
	if len(tags) == 0 {
		return ""
	}
	var b bytes.Buffer
	for _, m := range tags {
		b.WriteByte('<')
		b.Write(bytes.ToLower(m[1]))
		b.WriteByte('>')
	}
	sum := sha256.Sum256(b.Bytes())
	return hex.EncodeToString(sum[:8])
}

// MurmurHash3_32 computes the standard x86 32-bit MurmurHash3 (seed=0), returning signed int32
// for deterministic web favicon and body hashing.
func MurmurHash3_32(data []byte, seed uint32) int32 {
	const (
		c1 uint32 = 0xcc9e2d51
		c2 uint32 = 0x1b873593
	)
	h1 := seed
	nblocks := len(data) / 4
	for i := 0; i < nblocks; i++ {
		k1 := binary.LittleEndian.Uint32(data[i*4 : i*4+4])
		k1 *= c1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= c2

		h1 ^= k1
		h1 = bits.RotateLeft32(h1, 13)
		h1 = h1*5 + 0xe6546b64
	}

	tail := data[nblocks*4:]
	var k1 uint32
	switch len(tail) {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= c2
		h1 ^= k1
	}

	h1 ^= uint32(len(data))
	h1 ^= h1 >> 16
	h1 *= 0x85ebca6b
	h1 ^= h1 >> 13
	h1 *= 0xc2b2ae35
	h1 ^= h1 >> 16
	return int32(h1)
}

// ComputeFaviconHash computes the standard MurmurHash3-32 icon_hash of raw favicon bytes
// using standard RFC 2045 76-character Base64 line wrapping.
func ComputeFaviconHash(rawIcon []byte) string {
	if len(rawIcon) == 0 {
		return ""
	}
	encoded := base64.StdEncoding.EncodeToString(rawIcon)
	var wrapped bytes.Buffer
	for i := 0; i < len(encoded); i += 76 {
		end := i + 76
		if end > len(encoded) {
			end = len(encoded)
		}
		wrapped.WriteString(encoded[i:end])
		wrapped.WriteByte('\n')
	}
	return fmt.Sprintf("%d", MurmurHash3_32(wrapped.Bytes(), 0))
}

// FetchFaviconHash discovers the favicon URL from HTML (handling any attribute order and inline data: URIs),
// enforces same-origin SSRF safety, falls back to /favicon.ico, and returns its MurmurHash3 icon_hash.
func FetchFaviconHash(ctx context.Context, client *http.Client, baseURL string, body []byte) string {
	raw := fetchFaviconRaw(ctx, client, baseURL, body)
	if len(raw) == 0 {
		return ""
	}
	return ComputeFaviconHash(raw)
}

func fetchFaviconRaw(ctx context.Context, client *http.Client, baseURL string, body []byte) []byte {
	var candidates []string
	for _, tag := range reLinkTag.FindAll(body, 64) {
		rm := reAttrRel.FindSubmatch(tag)
		if len(rm) <= 1 || !strings.Contains(strings.ToLower(string(rm[1])), "icon") {
			continue
		}
		hm := reAttrHref.FindSubmatch(tag)
		if len(hm) <= 1 {
			continue
		}
		href := strings.TrimSpace(string(hm[1]))
		if href == "" {
			continue
		}
		// Inline data:image/...;base64,... favicon support
		if strings.HasPrefix(strings.ToLower(href), "data:") {
			if idx := strings.Index(href, ";base64,"); idx > 0 {
				if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(href[idx+8:])); err == nil && len(raw) > 0 {
					return raw
				}
			}
			continue
		}
		candidates = append(candidates, href)
		break
	}
	candidates = append(candidates, "/favicon.ico")

	base, err := url.Parse(baseURL)
	if err != nil {
		return nil
	}

	seen := make(map[string]bool)
	for _, iconRel := range candidates {
		rel, err := url.Parse(iconRel)
		if err != nil {
			continue
		}
		resolved := base.ResolveReference(rel)
		// Same-origin SSRF guard: never fetch favicon from third-party/internal hosts or different scheme/port.
		if !strings.EqualFold(resolved.Scheme, base.Scheme) ||
			!strings.EqualFold(resolved.Hostname(), base.Hostname()) ||
			resolved.Port() != base.Port() {
			continue
		}
		iconURL := resolved.String()
		if seen[iconURL] {
			continue
		}
		seen[iconURL] = true

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, iconURL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; CyberspaceScanner/1.2)")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || rerr != nil || len(raw) == 0 {
			continue
		}
		// Reject HTML/JSON/XML/plain-text soft-404 pages returned as 200 OK.
		if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/json") || strings.Contains(ct, "text/plain") {
			continue
		}
		trimmed := bytes.TrimSpace(raw)
		lowerHead := bytes.ToLower(trimmed)
		if bytes.HasPrefix(lowerHead, []byte("<!doctype html")) || bytes.HasPrefix(lowerHead, []byte("<html")) ||
			bytes.HasPrefix(trimmed, []byte("{")) {
			continue
		}
		return raw
	}
	return nil
}

// DetectCharset identifies the declared character encoding from Content-Type or HTML meta tags.
func DetectCharset(contentType string, body []byte) string {
	if m := reMetaCharset.FindStringSubmatch(contentType); len(m) > 1 {
		return strings.ToLower(m[1])
	}
	head := body
	if len(head) > 2048 {
		head = head[:2048]
	}
	if m := reMetaCharset.FindSubmatch(head); len(m) > 1 {
		return strings.ToLower(string(m[1]))
	}
	return "utf-8"
}

// DetectCDN identifies major CDN providers from HTTP response headers.
func DetectCDN(headers map[string]string) string {
	if headers == nil {
		return ""
	}
	if _, ok := headers["cf-ray"]; ok {
		return "Cloudflare"
	}
	if strings.Contains(strings.ToLower(headers["server"]), "cloudflare") {
		return "Cloudflare"
	}
	if _, ok := headers["x-amz-cf-id"]; ok {
		return "AWS CloudFront"
	}
	if _, ok := headers["x-fastly-request-id"]; ok || (strings.Contains(strings.ToLower(headers["via"]), "varnish") && headers["x-served-by"] != "") {
		return "Fastly"
	}
	if _, ok := headers["x-akamai-transformed"]; ok || strings.Contains(strings.ToLower(headers["server"]), "akamaighost") {
		return "Akamai"
	}
	if _, ok := headers["ali-swift-global-savetime"]; ok || strings.Contains(strings.ToLower(headers["via"]), "kunlun") {
		return "Alibaba Cloud CDN"
	}
	if headers["x-nws-log-uuid"] != "" || headers["x-daa-tunnel"] != "" {
		return "Tencent Cloud CDN"
	}
	return ""
}

// DetectWAF identifies dedicated WAF security layers from headers, cookies, and block bodies.
// Plain reverse proxies (OpenResty/Tengine) are NOT misclassified as WAFs.
func DetectWAF(headers map[string]string, cookies []string, body []byte) string {
	srv := strings.ToLower(headers["server"])
	switch {
	case strings.Contains(srv, "cloudflare") || headers["cf-ray"] != "":
		return "Cloudflare WAF"
	case strings.Contains(srv, "bigip") || strings.Contains(srv, "big-ip"):
		return "F5 BIG-IP ASM"
	case headers["x-sucuri-id"] != "":
		return "Sucuri WAF"
	case strings.EqualFold(headers["x-cdn"], "Imperva") || headers["x-iinfo"] != "":
		return "Imperva Incapsula"
	case headers["x-amzn-requestid"] != "" && strings.Contains(strings.ToLower(string(body)), "aws waf"):
		return "AWS WAF"
	case strings.Contains(srv, "safedog"):
		return "SafeDog WAF"
	case strings.Contains(srv, "yunjiasu"):
		return "Baidu Yunjiasu"
	case strings.Contains(srv, "aliyun") && strings.Contains(srv, "waf"):
		return "Alibaba Cloud WAF"
	case strings.Contains(srv, "chaitin") || headers["x-safeline-id"] != "":
		return "SafeLine WAF"
	}
	for _, c := range cookies {
		lc := strings.ToLower(c)
		if strings.HasPrefix(lc, "__cf_bm") || strings.HasPrefix(lc, "cf_clearance") {
			return "Cloudflare WAF"
		}
		if strings.HasPrefix(lc, "visid_incap_") || strings.HasPrefix(lc, "incap_ses_") {
			return "Imperva Incapsula"
		}
		if strings.HasPrefix(lc, "bigipserver") {
			return "F5 BIG-IP"
		}
	}
	return ""
}

// ComputeBodyMMH3 computes the signed 32-bit MurmurHash3 of the HTTP response body (Shodan/Quake body_hash).
func ComputeBodyMMH3(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	return fmt.Sprintf("%d", MurmurHash3_32(body, 0))
}

// ComputeHeaderHash hashes the sorted HTTP response header keys (excluding dynamic Date/ETag) for server stack clustering.
func ComputeHeaderHash(headers map[string]string) string {
	if len(headers) == 0 {
		return ""
	}
	var keys []string
	for k := range headers {
		lk := strings.ToLower(k)
		if lk == "date" || lk == "etag" || lk == "x-request-id" || lk == "cf-ray" {
			continue
		}
		keys = append(keys, lk)
	}
	if len(keys) == 0 {
		return ""
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(keys, "\n")))
	return hex.EncodeToString(sum[:8])
}

// FetchRobots fetches /robots.txt (up to 4 KiB) to expose hidden admin/API paths.
func FetchRobots(ctx context.Context, client *http.Client, baseURL string) string {
	base, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	rel, _ := url.Parse("/robots.txt")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.ResolveReference(rel).String(), nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; CyberspaceScanner/1.1)")
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	s := strings.TrimSpace(string(raw))
	lower := strings.ToLower(s)
	if !strings.Contains(lower, "user-agent:") && !strings.Contains(lower, "disallow:") && !strings.Contains(lower, "allow:") {
		return ""
	}
	return TruncateUTF8(s, 512)
}
