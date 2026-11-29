package dnsx

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const defaultCTEndpoint = "https://crt.sh/?q=%s&output=json"

type crtShEntry struct {
	CommonName string `json:"common_name"`
	NameValue  string `json:"name_value"`
}

// FetchCTDomains enumerates unique candidate subdomains for rootDomain from a Certificate
// Transparency log JSON API (defaults to crt.sh when endpointTemplate is empty).
func FetchCTDomains(ctx context.Context, rootDomain string, endpointTemplate string, timeout time.Duration) ([]string, error) {
	root := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rootDomain), "."))
	if root == "" || !strings.Contains(root, ".") || strings.ContainsAny(root, " /\\@") {
		return nil, fmt.Errorf("dnsx: invalid CT root domain %q", rootDomain)
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if strings.TrimSpace(endpointTemplate) == "" {
		endpointTemplate = defaultCTEndpoint
	}
	targetURL := fmt.Sprintf(endpointTemplate, url.QueryEscape("%."+root))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "CyberspaceScanner/1.2 (+CT-Discovery)")
	req.Header.Set("Accept", "application/json")

	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("dnsx: CT log endpoint returned HTTP %d", resp.StatusCode)
	}
	// Stream JSON array elements incrementally (up to 50 MiB) to avoid OOM or 10 MiB truncation
	// on large enterprise domains in crt.sh.
	dec := json.NewDecoder(io.LimitReader(resp.Body, 50*1024*1024))
	tok, err := dec.Token()
	if err != nil {
		if err == io.EOF {
			return nil, nil
		}
		return nil, fmt.Errorf("dnsx: decode CT response: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, fmt.Errorf("dnsx: unexpected CT response format (expected JSON array)")
	}

	seen := make(map[string]struct{})
	addCandidate := func(raw string) {
		for _, line := range strings.Split(raw, "\n") {
			h := strings.ToLower(strings.TrimSpace(line))
			h = strings.TrimPrefix(h, "*.")
			h = strings.TrimSuffix(h, ".")
			if h == "" || strings.ContainsAny(h, " *@/\\") {
				continue
			}
			if h == root || strings.HasSuffix(h, "."+root) {
				seen[h] = struct{}{}
			}
		}
	}
	for dec.More() {
		var e crtShEntry
		if derr := dec.Decode(&e); derr != nil {
			// If we hit the 50 MiB stream cap mid-array, return everything cleanly harvested so far.
			if len(seen) > 0 {
				break
			}
			return nil, fmt.Errorf("dnsx: decode CT entry: %w", derr)
		}
		addCandidate(e.CommonName)
		addCandidate(e.NameValue)
	}

	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, nil
}
