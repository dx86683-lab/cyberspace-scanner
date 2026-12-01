package cpegen

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// MinedCandidate represents a fingerprint rule + optional observed positive specimen
// produced by one of Stage 2A (GitHub), Stage 2B (Docker), or Stage 2C (LLM).
type MinedCandidate struct {
	Rule           dsl.Rule
	PositiveSample *schema.AssetRecord
	Stage          string // "github" | "docker" | "llm" | "llm_upgrade"
	ModelUsed      string
	EvidenceNotes  []string
}

// ComputeFaviconMMH3 computes the standard RFC 2045 Base64-wrapped MurmurHash3-32 signed int32
// icon_hash, byte-for-byte identical to internal/prober/crawler.ComputeFaviconHash.
func ComputeFaviconMMH3(rawIcon []byte) string {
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
	return fmt.Sprintf("%d", murmurHash3_32(wrapped.Bytes(), 0))
}

func murmurHash3_32(data []byte, seed uint32) int32 {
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

// IsValidIconBytes checks binary magic headers (ICO/PNG/GIF/WebP/JPEG/BMP/SVG) to ensure
// 404 HTML pages or Git LFS text pointers are never hashed as favicons.
func IsValidIconBytes(b []byte) bool {
	if len(b) < 16 || len(b) > 512*1024 {
		return false
	}
	switch {
	case b[0] == 0x00 && b[1] == 0x00 && (b[2] == 0x01 || b[2] == 0x02) && b[3] == 0x00: // ICO / CUR
		return true
	case bytes.HasPrefix(b, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}): // PNG
		return true
	case bytes.HasPrefix(b, []byte("GIF87a")) || bytes.HasPrefix(b, []byte("GIF89a")):
		return true
	case bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff}): // JPEG
		return true
	case len(b) >= 12 && bytes.HasPrefix(b, []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP")):
		return true
	case bytes.HasPrefix(b, []byte("BM")):
		return true
	}
	trimmed := bytes.TrimSpace(b)
	if bytes.HasPrefix(trimmed, []byte("<svg")) || (bytes.HasPrefix(trimmed, []byte("<?xml")) && bytes.Contains(trimmed[:minInt(len(trimmed), 256)], []byte("<svg"))) {
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// Stage 2A: GitHub / Raw Static Asset Miner (Zero Third-Party Scanning)
// ---------------------------------------------------------------------------

// GitHubMiner extracts deterministic favicon MurmurHash3 hashes, HTML titles, and generator
// markers from official open-source product repositories via raw.githubusercontent.com and
// multi-token GitHub REST APIs.
type GitHubMiner struct {
	Tokens      []string
	APIBaseURL  string // default https://api.github.com
	RawBaseURL  string // default https://raw.githubusercontent.com
	AllowSearch bool   // allow GitHub Search API when CPE has no explicit GitHub ref
	HTTPClient  *http.Client

	tokIdx atomic.Uint64
}

func NewGitHubMiner(tokens []string, allowSearch bool) *GitHubMiner {
	var clean []string
	for _, t := range tokens {
		if t = strings.TrimSpace(t); t != "" {
			clean = append(clean, t)
		}
	}
	return &GitHubMiner{
		Tokens:      clean,
		APIBaseURL:  "https://api.github.com",
		RawBaseURL:  "https://raw.githubusercontent.com",
		AllowSearch: allowSearch,
		HTTPClient:  &http.Client{Timeout: 12 * time.Second},
	}
}

func (m *GitHubMiner) nextToken() string {
	if len(m.Tokens) == 0 {
		return ""
	}
	i := m.tokIdx.Add(1) - 1
	return m.Tokens[i%uint64(len(m.Tokens))]
}

var commonFaviconPaths = []string{
	"favicon.ico",
	"public/favicon.ico",
	"static/favicon.ico",
	"web/favicon.ico",
	"web/public/favicon.ico",
	"ui/public/favicon.ico",
	"frontend/public/favicon.ico",
	"client/public/favicon.ico",
	"assets/favicon.ico",
	"app/favicon.ico",
}

var commonHTMLPaths = []string{
	"public/index.html",
	"web/public/index.html",
	"ui/public/index.html",
	"frontend/public/index.html",
	"static/index.html",
	"index.html",
}

// Mine attempts Stage 2A static artifact extraction for prod.
func (m *GitHubMiner) Mine(ctx context.Context, prod CPEProduct) (*MinedCandidate, error) {
	if prod.Protocol != "http" && prod.Protocol != "https" {
		return nil, nil
	}
	repo := strings.TrimSpace(prod.GitHubRepo)
	if repo != "" && !IsRelevantGitHubRepo(repo, prod.WFN, prod.Title) {
		repo = ""
	}
	if repo == "" && m.AllowSearch && len(m.Tokens) > 0 {
		found, err := m.searchRepo(ctx, prod)
		if err == nil && IsRelevantGitHubRepo(found, prod.WFN, prod.Title) {
			repo = found
		}
	}
	if repo == "" {
		return nil, nil
	}

	var iconHash, iconPath string
	var htmlTitle, metaGen, htmlPath string

	// 1. Fast zero-API-quota raw.githubusercontent.com probe on common favicon locations.
	for _, p := range commonFaviconPaths {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if raw, ok := m.fetchRawFile(ctx, repo, "HEAD", p, 256*1024); ok && IsValidIconBytes(raw) {
			ih := ComputeFaviconMMH3(raw)
			if ih != "" && !genericFrameworkFaviconHashes[ih] {
				iconHash = ih
				iconPath = p
				break
			}
		}
	}

	// 2. If not found at common paths and we have a GitHub token, inspect Git Trees API once.
	if iconHash == "" && len(m.Tokens) > 0 {
		favPaths, htmlPaths, err := m.discoverRepoPaths(ctx, repo)
		if err == nil {
			for _, p := range favPaths {
				if raw, ok := m.fetchRawFile(ctx, repo, "HEAD", p, 256*1024); ok && IsValidIconBytes(raw) {
					ih := ComputeFaviconMMH3(raw)
					if ih != "" && !genericFrameworkFaviconHashes[ih] {
						iconHash = ih
						iconPath = p
						break
					}
				}
			}
			for _, p := range htmlPaths {
				if raw, ok := m.fetchRawFile(ctx, repo, "HEAD", p, 64*1024); ok {
					t, mg := extractCleanHTMLSignatures(string(raw), prod)
					if t != "" || mg != "" {
						htmlTitle, metaGen, htmlPath = t, mg, p
						break
					}
				}
			}
		}
	}

	// 3. Also check common index.html via zero-quota raw endpoint for title / meta generator.
	if htmlTitle == "" && metaGen == "" {
		for _, p := range commonHTMLPaths {
			if ctx.Err() != nil {
				break
			}
			if raw, ok := m.fetchRawFile(ctx, repo, "HEAD", p, 64*1024); ok {
				t, mg := extractCleanHTMLSignatures(string(raw), prod)
				if t != "" || mg != "" {
					htmlTitle, metaGen, htmlPath = t, mg, p
					break
				}
			}
		}
	}

	if iconHash == "" && htmlTitle == "" && metaGen == "" {
		return nil, nil
	}

	var matchers []dsl.Matcher
	var notes []string
	posRec := &schema.AssetRecord{
		Protocol: "http",
		HTTP: &schema.HTTPInfo{
			StatusCode: 200,
			Headers:    map[string]string{},
		},
	}

	if iconHash != "" {
		matchers = append(matchers, dsl.Matcher{Field: "icon_hash", Equals: []string{iconHash}})
		posRec.HTTP.FaviconHash = iconHash
		notes = append(notes, fmt.Sprintf("github:%s/%s -> icon_hash=%s", repo, iconPath, iconHash))
	}
	if metaGen != "" {
		matchers = append(matchers, dsl.Matcher{Field: "meta_generator", Contains: []string{strings.ToLower(metaGen)}})
		posRec.HTTP.MetaGenerator = metaGen
		notes = append(notes, fmt.Sprintf("github:%s/%s -> meta_generator=%q", repo, htmlPath, metaGen))
	}
	if htmlTitle != "" {
		matchers = append(matchers, dsl.Matcher{Field: "title", Contains: []string{strings.ToLower(htmlTitle)}})
		posRec.HTTP.Title = htmlTitle
		notes = append(notes, fmt.Sprintf("github:%s/%s -> title=%q", repo, htmlPath, htmlTitle))
	}

	conf := 86
	if iconHash != "" {
		conf = 92
	}
	rule := buildCanonicalRule(prod, matchers, "or", conf, "", []string{"cpe-auto", "github-mined", prod.Category})
	return &MinedCandidate{
		Rule:           rule,
		PositiveSample: posRec,
		Stage:          "github",
		EvidenceNotes:  notes,
	}, nil
}

func (m *GitHubMiner) searchRepo(ctx context.Context, prod CPEProduct) (string, error) {
	q := strings.ReplaceAll(prod.WFN.Vendor+" "+prod.WFN.Product, "_", " ")
	endpoint := strings.TrimRight(m.APIBaseURL, "/") + "/search/repositories?q=" + url.QueryEscape(q) + "&sort=stars&per_page=3"
	body, err := m.githubAPIGet(ctx, endpoint)
	if err != nil {
		return "", err
	}
	var resp struct {
		Items []struct {
			FullName    string `json:"full_name"`
			Name        string `json:"name"`
			Description string `json:"description"`
			Stars       int    `json:"stargazers_count"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", err
	}
	prodSlug := strings.ToLower(strings.ReplaceAll(prod.WFN.Product, "_", ""))
	vendSlug := strings.ToLower(strings.ReplaceAll(prod.WFN.Vendor, "_", ""))
	for _, it := range resp.Items {
		if it.Stars < 15 {
			continue
		}
		fn := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(it.FullName, "-", ""), "_", ""))
		nm := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(it.Name, "-", ""), "_", ""))
		if nm == prodSlug || (strings.Contains(fn, vendSlug) && strings.Contains(fn, prodSlug)) {
			return strings.ToLower(it.FullName), nil
		}
	}
	return "", nil
}

func (m *GitHubMiner) discoverRepoPaths(ctx context.Context, repo string) (favs []string, htmls []string, err error) {
	endpoint := strings.TrimRight(m.APIBaseURL, "/") + "/repos/" + repo + "/git/trees/HEAD?recursive=1"
	body, err := m.githubAPIGet(ctx, endpoint)
	if err != nil {
		return nil, nil, err
	}
	var resp struct {
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
			Size int    `json:"size"`
		} `json:"tree"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, nil, err
	}
	for _, entry := range resp.Tree {
		if entry.Type != "blob" || entry.Size <= 0 || entry.Size > 256*1024 {
			continue
		}
		lp := strings.ToLower(entry.Path)
		if strings.Contains(lp, "docs/") || strings.Contains(lp, "doc/") || strings.Contains(lp, "manual/") ||
			strings.Contains(lp, "website/") || strings.Contains(lp, "microsite/") || strings.Contains(lp, "site/") ||
			strings.Contains(lp, "antora/") || strings.Contains(lp, "gh-pages/") ||
			strings.Contains(lp, "demo/") || strings.Contains(lp, "sample/") || strings.Contains(lp, "samples/") ||
			strings.Contains(lp, "benchmark/") || strings.Contains(lp, "deprecated/") ||
			strings.Contains(lp, "test/") || strings.Contains(lp, "tests/") ||
			strings.Contains(lp, "example") || strings.Contains(lp, "node_modules/") ||
			strings.Contains(lp, "bower_components/") || strings.Contains(lp, "vendor/") ||
			strings.Contains(lp, "third_party/") || strings.Contains(lp, "datatables/") ||
			strings.Contains(lp, "fixtures/") {
			continue
		}
		if (strings.HasSuffix(lp, "/favicon.ico") || lp == "favicon.ico") && len(favs) < 4 {
			favs = append(favs, entry.Path)
		} else if (strings.HasSuffix(lp, "/index.html") || lp == "index.html" || strings.HasSuffix(lp, "/login.html")) && len(htmls) < 3 {
			htmls = append(htmls, entry.Path)
		}
	}
	return favs, htmls, nil
}

func (m *GitHubMiner) githubAPIGet(ctx context.Context, endpoint string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "CyberspaceScanner-CPECrawl/1.4")
	if tok := m.nextToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := m.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == 403 || resp.StatusCode == 429 {
		return nil, fmt.Errorf("github rate limited HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("github HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
}

func (m *GitHubMiner) fetchRawFile(ctx context.Context, repo, ref, filePath string, maxBytes int64) ([]byte, bool) {
	rawURL := fmt.Sprintf("%s/%s/%s/%s", strings.TrimRight(m.RawBaseURL, "/"), repo, ref, strings.TrimLeft(filePath, "/"))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("User-Agent", "CyberspaceScanner-CPECrawl/1.4")
	resp, err := m.HTTPClient.Do(req)
	if err != nil {
		return nil, false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil || len(b) == 0 {
		return nil, false
	}
	return b, true
}

func extractCleanHTMLSignatures(htmlBody string, prod CPEProduct) (title, metaGen string) {
	prodWords := strings.Fields(strings.ToLower(strings.ReplaceAll(prod.WFN.Product, "_", " ")))
	vendWord := strings.ToLower(strings.ReplaceAll(prod.WFN.Vendor, "_", " "))

	matchesProduct := func(s string) bool {
		ls := strings.ToLower(s)
		for _, w := range prodWords {
			if len(w) >= 3 && strings.Contains(ls, w) {
				return true
			}
		}
		return len(vendWord) >= 4 && strings.Contains(ls, vendWord)
	}

	if mg := extractMetaGenerator(htmlBody); mg != "" && !hasTemplateSyntax(mg) && len(mg) <= 80 && matchesProduct(mg) {
		metaGen = mg
	}
	if m := titleRe.FindStringSubmatch(htmlBody); len(m) > 1 {
		t := strings.TrimSpace(strings.Join(strings.Fields(m[1]), " "))
		lt := strings.ToLower(t)
		isDocTitle := strings.Contains(lt, "documentation") || strings.Contains(lt, "user's guide") ||
			strings.Contains(lt, "manual") || strings.Contains(lt, "javadoc") ||
			strings.Contains(lt, "api docs") || strings.Contains(lt, "readme") ||
			strings.Contains(lt, "changelog") || strings.Contains(lt, "&rsquo;") ||
			strings.Contains(lt, "&mdash;") || strings.Contains(lt, "&#")
		if len(t) >= 4 && len(t) <= 80 && !hasTemplateSyntax(t) && !genericWeakTokens[lt] && !isDocTitle && matchesProduct(t) {
			title = t
		}
	}
	return title, metaGen
}

func hasTemplateSyntax(s string) bool {
	return strings.Contains(s, "{{") || strings.Contains(s, "<%") || strings.Contains(s, "${") || strings.Contains(s, "%REACT_") || strings.Contains(s, "%PUBLIC_")
}

// ---------------------------------------------------------------------------
// Stage 2B: Ephemeral Loopback-Only Docker Sandbox Prober (Opt-In)
// ---------------------------------------------------------------------------

// DockerMiner runs ephemeral, resource-capped, 127.0.0.1-only containers for server CPEs,
// probes live HTTP/Favicon/TCP banners, and immediately deletes the container and image.
type DockerMiner struct {
	MemoryLimit  string        // default "1536m"
	CPULimit     string        // default "1.5"
	PullTimeout  time.Duration // default 90s
	ReadyTimeout time.Duration // default 20s
	CleanupImage bool          // default true (prevents disk exhaustion)
	HTTPClient   *http.Client

	rateLimitedUntil atomic.Int64
}

func NewDockerMiner() *DockerMiner {
	return &DockerMiner{
		MemoryLimit:  "1536m",
		CPULimit:     "1.5",
		PullTimeout:  90 * time.Second,
		ReadyTimeout: 20 * time.Second,
		CleanupImage: true,
		HTTPClient: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
			},
		},
	}
}

// CheckAvailable verifies local docker daemon responsiveness.
func (d *DockerMiner) CheckAvailable(ctx context.Context) error {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "docker", "info", "--format", "{{.ServerVersion}}")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("docker unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Mine pulls an image for prod (preferring ghcr.io / quay.io over Docker Hub), starts a
// loopback-only container with strict memory/CPU caps, extracts runtime HTTP/Banner/Favicon
// signatures, and guarantees full cleanup on return.
func (d *DockerMiner) Mine(ctx context.Context, prod CPEProduct) (*MinedCandidate, error) {
	image := strings.TrimSpace(prod.DockerImage)
	if image == "" {
		// Only auto-try ghcr.io when GitHubRepo is known to avoid Docker Hub anonymous pull storms.
		if prod.GitHubRepo != "" {
			image = "ghcr.io/" + prod.GitHubRepo + ":latest"
		} else {
			return nil, nil
		}
	}
	if !strings.Contains(image, ":") {
		image += ":latest"
	}
	if !strings.HasPrefix(image, "ghcr.io/") && !strings.HasPrefix(image, "quay.io/") {
		if time.Now().Unix() < d.rateLimitedUntil.Load() {
			return nil, nil
		}
	}

	pullCtx, pullCancel := context.WithTimeout(ctx, d.PullTimeout)
	pullCmd := exec.CommandContext(pullCtx, "docker", "pull", "-q", image)
	pullOut, pullErr := pullCmd.CombinedOutput()
	pullCancel()
	if pullErr != nil {
		if strings.Contains(strings.ToLower(string(pullOut)), "toomanyrequests") {
			d.rateLimitedUntil.Store(time.Now().Add(30 * time.Minute).Unix())
		}
		return nil, nil
	}
	if d.CleanupImage {
		defer func() {
			rmCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			_ = exec.CommandContext(rmCtx, "docker", "rmi", "-f", image).Run()
		}()
	}

	// Inspect exposed TCP ports so every port binding is strictly 127.0.0.1-only.
	ports := inspectDockerExposedPorts(ctx, image)
	if len(ports) == 0 {
		ports = []int{80, 8080, 3000}
	}
	if len(ports) > 4 {
		ports = ports[:4]
	}

	runArgs := []string{
		"run", "-d", "--rm",
		"--memory=" + d.MemoryLimit,
		"--cpus=" + d.CPULimit,
		"--pids-limit=256",
		"--security-opt=no-new-privileges",
	}
	for _, p := range ports {
		runArgs = append(runArgs, "-p", fmt.Sprintf("127.0.0.1:0:%d", p))
	}
	runArgs = append(runArgs, image)

	runCtx, runCancel := context.WithTimeout(ctx, 20*time.Second)
	cidBytes, runErr := exec.CommandContext(runCtx, "docker", runArgs...).Output()
	runCancel()
	if runErr != nil {
		return nil, nil
	}
	cid := strings.TrimSpace(string(cidBytes))
	if cid == "" {
		return nil, nil
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = exec.CommandContext(stopCtx, "docker", "rm", "-f", cid).Run()
	}()

	hostPorts := inspectDockerHostPorts(ctx, cid, ports)
	if len(hostPorts) == 0 {
		return nil, nil
	}

	// Poll loopback ports until a live HTTP response or TCP banner is captured.
	deadline := time.Now().Add(d.ReadyTimeout)
	var observed *schema.AssetRecord
	for time.Now().Before(deadline) && ctx.Err() == nil {
		for _, hp := range hostPorts {
			if rec := d.probeLoopbackPort(ctx, hp, prod.Protocol); rec != nil {
				observed = rec
				break
			}
		}
		if observed != nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(1500 * time.Millisecond):
		}
	}
	if observed == nil {
		return nil, nil
	}

	matchers, verRe, notes := mineEvidenceFromRecord(prod.WFN, observed)
	if len(matchers) == 0 {
		return nil, nil
	}
	rule := buildCanonicalRule(prod, matchers, "or", 94, verRe, []string{"cpe-auto", "docker-verified", prod.Category})
	if observed.Protocol != "" {
		rule.Protocol = observed.Protocol
	}
	return &MinedCandidate{
		Rule:           rule,
		PositiveSample: observed,
		Stage:          "docker",
		EvidenceNotes:  append([]string{"docker_image=" + image}, notes...),
	}, nil
}

func inspectDockerExposedPorts(ctx context.Context, image string) []int {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "docker", "image", "inspect", "--format", "{{json .Config.ExposedPorts}}", image).Output()
	if err != nil {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out), &m); err != nil {
		return nil
	}
	var ports []int
	for k := range m {
		numStr := strings.SplitN(k, "/", 2)[0]
		if p, err := strconv.Atoi(numStr); err == nil && p > 0 && p <= 65535 {
			ports = append(ports, p)
		}
	}
	return ports
}

func inspectDockerHostPorts(ctx context.Context, cid string, containerPorts []int) []int {
	var hostPorts []int
	for _, cp := range containerPorts {
		cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		out, err := exec.CommandContext(cctx, "docker", "port", cid, fmt.Sprintf("%d/tcp", cp)).Output()
		cancel()
		if err != nil {
			continue
		}
		line := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
		if _, portStr, err := net.SplitHostPort(line); err == nil {
			if p, perr := strconv.Atoi(portStr); perr == nil && p > 0 {
				hostPorts = append(hostPorts, p)
			}
		}
	}
	return hostPorts
}

func (d *DockerMiner) probeLoopbackPort(ctx context.Context, port int, wantProto string) *schema.AssetRecord {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if wantProto == "http" || wantProto == "https" || wantProto == "" {
		for _, scheme := range []string{"http", "https"} {
			u := fmt.Sprintf("%s://%s/", scheme, addr)
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				continue
			}
			req.Header.Set("User-Agent", "CyberspaceScanner-DockerProbe/1.4")
			resp, err := d.HTTPClient.Do(req)
			if err != nil {
				continue
			}
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 48*1024))
			_ = resp.Body.Close()
			body := string(bodyBytes)
			hdrs := make(map[string]string, len(resp.Header))
			for k, vals := range resp.Header {
				if len(vals) > 0 {
					hdrs[k] = vals[0]
				}
			}
			title := ""
			if m := titleRe.FindStringSubmatch(body); len(m) > 1 {
				title = strings.TrimSpace(m[1])
			}
			// Fetch /favicon.ico on loopback.
			favHash := ""
			if freq, ferr := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s://%s/favicon.ico", scheme, addr), nil); ferr == nil {
				if fresp, ferr := d.HTTPClient.Do(freq); ferr == nil {
					fb, _ := io.ReadAll(io.LimitReader(fresp.Body, 256*1024))
					_ = fresp.Body.Close()
					if fresp.StatusCode == 200 && IsValidIconBytes(fb) {
						ih := ComputeFaviconMMH3(fb)
						if !genericFrameworkFaviconHashes[ih] {
							favHash = ih
						}
					}
				}
			}
			return &schema.AssetRecord{
				Protocol: "http",
				HTTP: &schema.HTTPInfo{
					StatusCode:    resp.StatusCode,
					Server:        resp.Header.Get("Server"),
					Title:         title,
					Headers:       hdrs,
					BodyPreview:   body,
					MetaGenerator: extractMetaGenerator(body),
					FaviconHash:   favHash,
				},
			}
		}
	}
	// Fallback raw TCP banner grab (SSH, SMTP, FTP, MySQL, Redis, etc.).
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, _ := conn.Read(buf)
	if n > 0 {
		proto := wantProto
		if proto == "" {
			proto = "tcp"
		}
		return &schema.AssetRecord{
			Protocol: proto,
			Banner:   strings.TrimSpace(string(buf[:n])),
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Stage 2C: Dual-Protocol LLM Extractor (Vertex AI Express + OpenAI Compatible)
// ---------------------------------------------------------------------------

// ErrLLMFatal indicates a non-retryable auth, billing, or policy block (HTTP 401/402/403)
// that immediately trips the LLMMiner circuit breaker to prevent wasted error loops.
var ErrLLMFatal = errors.New("llm fatal auth/billing/policy error")

// LLMConfig configures the optional Stage 2C structured fingerprint extractor.
type LLMConfig struct {
	Provider     string  // "auto" | "vertex" | "openai" | "deepseek"
	BaseURL      string  // optional custom endpoint (e.g. https://api.deepseek.com/v1 or http://127.0.0.1:11434/v1)
	APIKey       string
	Model        string  // default "gemini-3.8-flash" for vertex, "deepseek-flash" for deepseek, "gpt-4o-mini" for openai
	UpgradeModel string  // optional frontier escalation model (e.g. "deepseek-v4-pro" or "gemini-4-argon")
	ProjectID    string  // optional GCP project number/ID for Vertex global models (auto-discovered on 404 if omitted)
	Location     string  // optional Vertex location (auto-uses "global" for gemini-4-*)
	QPS          float64 // optional client-side rate limit (requests/second; 0 = unlimited)
	Timeout      time.Duration
	HTTPClient   *http.Client
}

// LLMMiner invokes Vertex AI Express or OpenAI-compatible Chat Completions (including DeepSeek)
// with cache-friendly static system prompts, QPS pacing, fatal-error circuit breaker, and
// automatic frontier escalation when a high-priority product fails the FP gate.
type LLMMiner struct {
	cfg        LLMConfig
	provider   string
	mu         sync.RWMutex
	projectID  string
	tripped    atomic.Bool
	tripReason string
	paceMu     sync.Mutex
	nextSlot   time.Time
}

func NewLLMMiner(cfg LLMConfig) *LLMMiner {
	prov := strings.ToLower(strings.TrimSpace(cfg.Provider))
	if prov == "" || prov == "auto" {
		if strings.HasPrefix(strings.TrimSpace(cfg.APIKey), "AQ.") || strings.Contains(strings.ToLower(cfg.BaseURL), "aiplatform.googleapis.com") {
			prov = "vertex"
		} else if strings.Contains(strings.ToLower(cfg.BaseURL), "deepseek.com") {
			prov = "deepseek"
		} else {
			prov = "openai"
		}
	}
	if prov == "deepseek" {
		if cfg.BaseURL == "" {
			cfg.BaseURL = "https://api.deepseek.com/v1"
		}
		if cfg.Model == "" {
			cfg.Model = "deepseek-flash"
		}
		prov = "openai"
	}
	if cfg.Model == "" {
		if prov == "vertex" {
			cfg.Model = "gemini-3.8-flash"
		} else {
			cfg.Model = "gpt-4o-mini"
		}
	}
	if cfg.BaseURL == "" {
		if prov == "vertex" {
			cfg.BaseURL = "https://aiplatform.googleapis.com"
		} else {
			cfg.BaseURL = "https://api.openai.com/v1"
		}
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 45 * time.Second
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: cfg.Timeout}
	}
	return &LLMMiner{
		cfg:       cfg,
		provider:  prov,
		projectID: strings.TrimSpace(cfg.ProjectID),
	}
}

// Enabled reports whether an API key (or local Ollama base URL) is configured and the circuit breaker is closed.
func (l *LLMMiner) Enabled() bool {
	if l == nil || l.tripped.Load() {
		return false
	}
	if strings.TrimSpace(l.cfg.APIKey) != "" {
		return true
	}
	return strings.Contains(l.cfg.BaseURL, "127.0.0.1") || strings.Contains(l.cfg.BaseURL, "localhost")
}

// IsTripped reports whether the fatal-error circuit breaker has fired.
func (l *LLMMiner) IsTripped() (bool, string) {
	if l == nil || !l.tripped.Load() {
		return false, ""
	}
	l.mu.RLock()
	reason := l.tripReason
	l.mu.RUnlock()
	return true, reason
}

func (l *LLMMiner) trip(reason string) {
	if l.tripped.CompareAndSwap(false, true) {
		l.mu.Lock()
		l.tripReason = reason
		l.mu.Unlock()
	}
}

func (l *LLMMiner) waitRateLimit(ctx context.Context) error {
	if l.cfg.QPS <= 0 {
		return nil
	}
	interval := time.Duration(float64(time.Second) / l.cfg.QPS)
	l.paceMu.Lock()
	now := time.Now()
	if l.nextSlot.Before(now) {
		l.nextSlot = now
	}
	wait := time.Until(l.nextSlot)
	l.nextSlot = l.nextSlot.Add(interval)
	l.paceMu.Unlock()
	if wait <= 0 {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(wait):
		return nil
	}
}

// Provider returns the resolved backend ("vertex" or "openai").
func (l *LLMMiner) Provider() string { return l.provider }

// PrimaryModel returns the configured primary model ID.
func (l *LLMMiner) PrimaryModel() string { return l.cfg.Model }

// UpgradeModel returns the optional frontier escalation model ID.
func (l *LLMMiner) UpgradeModel() string { return l.cfg.UpgradeModel }

// TestConnectivity executes a lightweight JSON round-trip check against the configured model.
func (l *LLMMiner) TestConnectivity(ctx context.Context, modelOverride string) (string, error) {
	model := modelOverride
	if model == "" {
		model = l.cfg.Model
	}
	raw, err := l.callJSON(ctx, model, "", `Reply with valid JSON only: {"ok": true, "ready": true}`)
	if err != nil {
		return "", err
	}
	return raw, nil
}

type llmFingerprintPayload struct {
	Fingerprintable bool   `json:"fingerprintable"`
	Reason          string `json:"reason,omitempty"`
	ProductName     string `json:"product_name,omitempty"`
	Category        string `json:"category,omitempty"`
	Protocol        string `json:"protocol,omitempty"`
	Condition       string `json:"condition,omitempty"`
	Confidence      int    `json:"confidence,omitempty"`
	VersionRegex    string `json:"version_regex,omitempty"`
	Matchers        []struct {
		Field    string   `json:"field"`
		Contains []string `json:"contains,omitempty"`
		Equals   []string `json:"equals,omitempty"`
		Regex    string   `json:"regex,omitempty"`
	} `json:"matchers,omitempty"`
	PositiveSample *struct {
		Server        string            `json:"server,omitempty"`
		Title         string            `json:"title,omitempty"`
		MetaGenerator string            `json:"meta_generator,omitempty"`
		Headers       map[string]string `json:"headers,omitempty"`
		Body          string            `json:"body,omitempty"`
		Banner        string            `json:"banner,omitempty"`
		CertSubject   string            `json:"cert_subject,omitempty"`
	} `json:"positive_sample,omitempty"`
}

// Mine asks the configured primary LLM (and optionally escalates to UpgradeModel if priorRejections
// are supplied) to synthesize a high-precision CFS fingerprint rule for prod.
func (l *LLMMiner) Mine(ctx context.Context, prod CPEProduct, modelOverride string, priorRejections []string) (*MinedCandidate, error) {
	if !l.Enabled() {
		return nil, nil
	}
	model := modelOverride
	stage := "llm"
	if model == "" {
		model = l.cfg.Model
	} else if model == l.cfg.UpgradeModel {
		stage = "llm_upgrade"
	}

	userPrompt := buildLLMUserPrompt(prod, priorRejections)
	raw, err := l.callJSON(ctx, model, llmSystemPrompt, userPrompt)
	if err != nil {
		return nil, err
	}
	cleaned := stripJSONFences(raw)
	var payload llmFingerprintPayload
	if err := json.Unmarshal([]byte(cleaned), &payload); err != nil {
		return nil, fmt.Errorf("parse LLM JSON (%s): %w", model, err)
	}
	if !payload.Fingerprintable || len(payload.Matchers) == 0 {
		return nil, nil
	}

	var matchers []dsl.Matcher
	for _, m := range payload.Matchers {
		f := strings.ToLower(strings.TrimSpace(m.Field))
		// Security/integrity rule: NEVER trust LLM-invented cryptographic/Murmur hashes.
		if f == "icon_hash" || f == "dom_hash" || f == "body_hash" || f == "header_hash" || f == "jarm" || f == "ja4s" {
			continue
		}
		if !allowedDSLFields[f] {
			continue
		}
		if len(m.Contains) == 0 && len(m.Equals) == 0 && strings.TrimSpace(m.Regex) == "" {
			continue
		}
		matchers = append(matchers, dsl.Matcher{
			Field:    f,
			Contains: m.Contains,
			Equals:   m.Equals,
			Regex:    strings.TrimSpace(m.Regex),
		})
	}
	if len(matchers) == 0 {
		return nil, nil
	}

	cond := strings.ToLower(strings.TrimSpace(payload.Condition))
	if cond != "and" && cond != "or" {
		if len(matchers) >= 2 {
			cond = "and"
		} else {
			cond = "or"
		}
	}
	conf := payload.Confidence
	if conf < 70 || conf > 92 {
		conf = 82
	}
	if payload.Protocol != "" {
		prod.Protocol = strings.ToLower(strings.TrimSpace(payload.Protocol))
	}
	if payload.Category != "" {
		prod.Category = strings.ToLower(strings.TrimSpace(payload.Category))
	}
	if payload.ProductName != "" && len(payload.ProductName) <= 80 {
		prod.Title = strings.TrimSpace(payload.ProductName)
	}

	rule := buildCanonicalRule(prod, matchers, cond, conf, strings.TrimSpace(payload.VersionRegex), []string{"cpe-auto", "llm-synthesized", prod.Category})

	var posRec *schema.AssetRecord
	if payload.PositiveSample != nil {
		ps := payload.PositiveSample
		posRec = &schema.AssetRecord{
			Protocol: rule.Protocol,
			Banner:   ps.Banner,
		}
		if ps.Server != "" || ps.Title != "" || ps.MetaGenerator != "" || len(ps.Headers) > 0 || ps.Body != "" {
			posRec.HTTP = &schema.HTTPInfo{
				StatusCode:    200,
				Server:        ps.Server,
				Title:         ps.Title,
				MetaGenerator: ps.MetaGenerator,
				Headers:       ps.Headers,
				BodyPreview:   ps.Body,
			}
		}
		if ps.CertSubject != "" {
			posRec.TLS = &schema.TLSInfo{Subject: ps.CertSubject}
		}
	}

	return &MinedCandidate{
		Rule:           rule,
		PositiveSample: posRec,
		Stage:          stage,
		ModelUsed:      model,
		EvidenceNotes:  []string{fmt.Sprintf("llm:%s(%s)", l.provider, model)},
	}, nil
}

// llmSystemPrompt is kept 100% static so OpenAI/DeepSeek automatic prompt prefix caching
// delivers ~80% input token discount across batch runs, and intentionally contains pure
// IT software catalog classification guidance with zero vulnerability/exploit terminology.
const llmSystemPrompt = `You are an IT software inventory specialist classifying public NIST CPE 2.3 catalog entries into passive service-identification metadata rules (CFS v1.1 JSON).

STRICT RULES:
1. Only emit real, well-known passive network response metadata returned by a DEPLOYED INSTANCE of this software/appliance (HTTP Server/X-* headers, unique Set-Cookie names, exact login <title>, <meta name="generator">, unique web UI static asset/API paths in body, TLS cert CN/O, or raw TCP/UDP protocol banner).
2. NEVER use vendor marketing website strings. NEVER fabricate icon_hash/dom_hash/jarm hashes.
3. NEVER use generic single words like "admin", "login", "portal", "server", "dashboard", "router", "nginx", "apache", "error", "welcome".
4. If this software is a local desktop/mobile app, raw library, driver, or you do not know a high-precision remote service signature for it, set "fingerprintable": false.
5. Allowed matcher fields ONLY: "server", "title", "headers", "body", "meta_generator", "banner", "cert".
6. All regexes must be valid Go RE2 syntax (no lookahead/lookbehind). version_regex must have exactly one capture group (...) for version if included.

Return ONLY valid JSON matching this schema:
{
  "fingerprintable": true,
  "reason": "short explanation",
  "product_name": "Canonical Product Name",
  "category": "web-server|web-app|cms|database|devops|security|network|ics|remote-access|iot|middleware",
  "protocol": "http|ssh|mysql|postgres|redis|ftp|smtp|s7|modbus|snmp|tcp",
  "condition": "and|or",
  "confidence": 85,
  "version_regex": "",
  "matchers": [
    {"field": "headers", "contains": ["unique-vendor-header:"]}
  ],
  "positive_sample": {
    "server": "",
    "title": "",
    "meta_generator": "",
    "headers": {},
    "body": "",
    "banner": "",
    "cert_subject": ""
  }
}`

// buildLLMUserPrompt emits ONLY clean IT software catalog metadata (zero CVE IDs or
// vulnerability descriptions) so prompts remain minimal, prefix-cacheable, and compliant.
func buildLLMUserPrompt(prod CPEProduct, priorRejections []string) string {
	var sb strings.Builder
	sb.WriteString("Target CPE 2.3: " + prod.CPE + "\n")
	sb.WriteString("Software Title: " + prod.Title + "\n")
	sb.WriteString("Inferred Category/Protocol: " + prod.Category + " / " + prod.Protocol + "\n")
	if prod.GitHubRepo != "" {
		sb.WriteString("Official Repository: https://github.com/" + prod.GitHubRepo + "\n")
	}
	if len(priorRejections) > 0 {
		sb.WriteString("\nPREVIOUS DRAFT FAILED PRECISION VALIDATION (FIX ALL OF THESE):\n")
		for _, r := range priorRejections {
			sb.WriteString("- " + r + "\n")
		}
	}
	return sb.String()
}

var vertexProjectExtractRe = regexp.MustCompile(`projects/([0-9a-zA-Z_-]+)/locations/`)

func (l *LLMMiner) callJSON(ctx context.Context, model, systemPrompt, userPrompt string) (string, error) {
	if tripped, reason := l.IsTripped(); tripped {
		return "", fmt.Errorf("%w: %s", ErrLLMFatal, reason)
	}
	if err := l.waitRateLimit(ctx); err != nil {
		return "", err
	}
	if l.provider == "vertex" {
		fullPrompt := userPrompt
		if systemPrompt != "" {
			fullPrompt = systemPrompt + "\n\n" + userPrompt
		}
		return l.callVertex(ctx, model, fullPrompt)
	}
	return l.callOpenAI(ctx, model, systemPrompt, userPrompt)
}

func (l *LLMMiner) callVertex(ctx context.Context, model, prompt string) (string, error) {
	reqBody := map[string]any{
		"contents": []map[string]any{
			{
				"role": "user",
				"parts": []map[string]string{
					{"text": prompt},
				},
			},
		},
		"generationConfig": map[string]any{
			"temperature":      0.1,
			"responseMimeType": "application/json",
		},
	}
	payloadBytes, _ := json.Marshal(reqBody)

	useGlobal := strings.HasPrefix(strings.ToLower(model), "gemini-4-") || strings.EqualFold(l.cfg.Location, "global")
	triedGlobalWithProj := false
	buildURL := func(global bool) (string, bool) {
		base := strings.TrimRight(l.cfg.BaseURL, "/")
		l.mu.RLock()
		proj := l.projectID
		l.mu.RUnlock()
		if global && proj != "" {
			return fmt.Sprintf("%s/v1/projects/%s/locations/global/publishers/google/models/%s:generateContent", base, proj, model), true
		}
		return fmt.Sprintf("%s/v1/publishers/google/models/%s:generateContent", base, model), false
	}

	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		endpoint, usedGlobalProj := buildURL(useGlobal)
		if usedGlobalProj {
			triedGlobalWithProj = true
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payloadBytes))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-goog-api-key", strings.TrimSpace(l.cfg.APIKey))

		resp, err := l.cfg.HTTPClient.Do(req)
		if err != nil {
			lastErr = err
		} else {
			raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
			_ = resp.Body.Close()
			if rerr == nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
				var vr struct {
					Candidates []struct {
						Content struct {
							Parts []struct {
								Text string `json:"text"`
							} `json:"parts"`
						} `json:"content"`
					} `json:"candidates"`
				}
				if err := json.Unmarshal(raw, &vr); err != nil {
					return "", fmt.Errorf("decode vertex response: %w", err)
				}
				if len(vr.Candidates) == 0 || len(vr.Candidates[0].Content.Parts) == 0 {
					return "", fmt.Errorf("empty vertex candidates")
				}
				return vr.Candidates[0].Content.Parts[0].Text, nil
			}
			// Auto-discover GCP project number on 404 regional miss and retry locations/global!
			if resp.StatusCode == 404 && !triedGlobalWithProj {
				if m := vertexProjectExtractRe.FindSubmatch(raw); len(m) > 1 {
					l.mu.Lock()
					l.projectID = string(m[1])
					l.mu.Unlock()
					useGlobal = true
					continue
				}
			}
			lastErr = fmt.Errorf("vertex HTTP %d (%s): %s", resp.StatusCode, model, truncateStr(string(raw), 220))
			if resp.StatusCode == 401 || resp.StatusCode == 402 || resp.StatusCode == 403 {
				l.trip(lastErr.Error())
				return "", fmt.Errorf("%w: %v", ErrLLMFatal, lastErr)
			}
			if resp.StatusCode != 429 && resp.StatusCode < 500 {
				return "", lastErr
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 3 * time.Second):
		}
	}
	return "", lastErr
}

func (l *LLMMiner) callOpenAI(ctx context.Context, model, systemPrompt, userPrompt string) (string, error) {
	msgs := make([]map[string]string, 0, 2)
	if systemPrompt != "" {
		msgs = append(msgs, map[string]string{"role": "system", "content": systemPrompt})
	}
	msgs = append(msgs, map[string]string{"role": "user", "content": userPrompt})
	reqBody := map[string]any{
		"model":       model,
		"temperature": 0.1,
		"response_format": map[string]string{
			"type": "json_object",
		},
		"messages": msgs,
	}
	payloadBytes, _ := json.Marshal(reqBody)
	endpoint := strings.TrimRight(l.cfg.BaseURL, "/") + "/chat/completions"

	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payloadBytes))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		if strings.TrimSpace(l.cfg.APIKey) != "" {
			req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(l.cfg.APIKey))
		}
		resp, err := l.cfg.HTTPClient.Do(req)
		if err != nil {
			lastErr = err
		} else {
			raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
			_ = resp.Body.Close()
			if rerr == nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
				var or struct {
					Choices []struct {
						Message struct {
							Content string `json:"content"`
						} `json:"message"`
					} `json:"choices"`
				}
				if err := json.Unmarshal(raw, &or); err != nil {
					return "", fmt.Errorf("decode openai response: %w", err)
				}
				if len(or.Choices) == 0 {
					return "", fmt.Errorf("empty openai choices")
				}
				return or.Choices[0].Message.Content, nil
			}
			lastErr = fmt.Errorf("openai HTTP %d (%s): %s", resp.StatusCode, model, truncateStr(string(raw), 220))
			if resp.StatusCode == 401 || resp.StatusCode == 402 || resp.StatusCode == 403 {
				l.trip(lastErr.Error())
				return "", fmt.Errorf("%w: %v", ErrLLMFatal, lastErr)
			}
			if resp.StatusCode != 429 && resp.StatusCode < 500 {
				return "", lastErr
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 3 * time.Second):
		}
	}
	return "", lastErr
}

func stripJSONFences(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		if idx := strings.IndexByte(s, '\n'); idx != -1 {
			s = s[idx+1:]
		}
		if end := strings.LastIndex(s, "```"); end != -1 {
			s = s[:end]
		}
	}
	s = strings.TrimSpace(s)
	if start := strings.IndexByte(s, '{'); start > 0 {
		if end := strings.LastIndexByte(s, '}'); end > start {
			s = s[start : end+1]
		}
	}
	return strings.TrimSpace(s)
}

func truncateStr(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}

func buildCanonicalRule(prod CPEProduct, matchers []dsl.Matcher, cond string, conf int, verRe string, tags []string) dsl.Rule {
	cpeTpl := strings.Replace(prod.CPE, ":*:", ":${version}:", 1)
	id := "fp-cpe-" + strings.ReplaceAll(prod.WFN.Vendor, "_", "-") + "-" + strings.ReplaceAll(prod.WFN.Product, "_", "-")
	return dsl.Rule{
		ID:           id,
		Product:      prod.Title,
		Vendor:       humanizeSingle(prod.WFN.Vendor),
		Category:     prod.Category,
		Protocol:     prod.Protocol,
		CPE:          cpeTpl,
		Confidence:   conf,
		Condition:    cond,
		Matchers:     matchers,
		VersionRegex: verRe,
		Tags:         tags,
	}
}
