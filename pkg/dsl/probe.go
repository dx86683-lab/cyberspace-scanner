package dsl

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"gopkg.in/yaml.v3"
)

// ProbeTemplate defines a declarative YAML TCP/UDP protocol probe.
type ProbeTemplate struct {
	ID           string   `json:"id" yaml:"id"`
	Protocol     string   `json:"protocol" yaml:"protocol"`
	Transport    string   `json:"transport" yaml:"transport"` // "tcp" | "udp"
	Ports        []uint16 `json:"ports" yaml:"ports"`
	Send         string   `json:"send" yaml:"send"`                   // wire payload (use YAML double-quoted escapes e.g. "\r\n", "\x00")
	SendHex      string   `json:"send_hex" yaml:"send_hex"`           // raw hex payload
	Contains     []string `json:"contains" yaml:"contains"`           // ASCII/case-insensitive substring checks
	ContainsHex  string   `json:"contains_hex" yaml:"contains_hex"`   // raw binary prefix/substring hex match
	Regex        string   `json:"regex" yaml:"regex"`
	VersionRegex string   `json:"version_regex" yaml:"version_regex"`
	Tags         []string `json:"tags" yaml:"tags"`
}

type compiledProbe struct {
	tpl           ProbeTemplate
	payload       []byte
	lowerContains []string
	containsBytes []byte
	re            *regexp.Regexp
	versionRe     *regexp.Regexp
	portSet       map[uint16]bool
}

// ProbeEngine runs declarative YAML protocol probes against open ports.
type ProbeEngine struct {
	probes []compiledProbe
}

// LoadProbesDir recursively loads all YAML probe templates from dir.
func LoadProbesDir(dir string) (*ProbeEngine, error) {
	var list []ProbeTemplate
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		items, err := parseProbeYAMLFile(path)
		if err != nil {
			return fmt.Errorf("parse probe %s: %w", path, err)
		}
		list = append(list, items...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return NewProbeEngine(list)
}

// NewProbeEngine compiles declarative ProbeTemplates.
func NewProbeEngine(templates []ProbeTemplate) (*ProbeEngine, error) {
	pe := &ProbeEngine{probes: make([]compiledProbe, 0, len(templates))}
	for i, tpl := range templates {
		if strings.TrimSpace(tpl.ID) == "" || strings.TrimSpace(tpl.Protocol) == "" {
			return nil, fmt.Errorf("probe[%d] missing required id or protocol", i)
		}
		if tpl.Transport == "" {
			tpl.Transport = "tcp"
		}
		cp := compiledProbe{
			tpl:     tpl,
			portSet: make(map[uint16]bool, len(tpl.Ports)),
		}
		for _, p := range tpl.Ports {
			if p > 0 {
				cp.portSet[p] = true
			}
		}
		if tpl.SendHex != "" {
			b, err := hex.DecodeString(strings.ReplaceAll(tpl.SendHex, " ", ""))
			if err != nil {
				return nil, fmt.Errorf("probe %q invalid send_hex: %w", tpl.ID, err)
			}
			cp.payload = b
		} else if tpl.Send != "" {
			cp.payload = []byte(tpl.Send)
		}
		for _, c := range tpl.Contains {
			if c != "" {
				cp.lowerContains = append(cp.lowerContains, strings.ToLower(c))
			}
		}
		if tpl.ContainsHex != "" {
			hb, err := hex.DecodeString(strings.ReplaceAll(tpl.ContainsHex, " ", ""))
			if err != nil {
				return nil, fmt.Errorf("probe %q invalid contains_hex: %w", tpl.ID, err)
			}
			cp.containsBytes = hb
		}
		if tpl.Regex != "" {
			re, err := regexp.Compile(tpl.Regex)
			if err != nil {
				return nil, fmt.Errorf("probe %q invalid regex: %w", tpl.ID, err)
			}
			cp.re = re
		}
		if len(cp.lowerContains) == 0 && len(cp.containsBytes) == 0 && cp.re == nil {
			return nil, fmt.Errorf("probe %q has no match conditions (requires contains, contains_hex, or regex)", tpl.ID)
		}
		if tpl.VersionRegex != "" {
			vre, err := regexp.Compile(tpl.VersionRegex)
			if err != nil {
				return nil, fmt.Errorf("probe %q invalid version_regex: %w", tpl.ID, err)
			}
			cp.versionRe = vre
		}
		pe.probes = append(pe.probes, cp)
	}
	return pe, nil
}

// Count returns the number of compiled declarative probes.
func (pe *ProbeEngine) Count() int {
	if pe == nil {
		return 0
	}
	return len(pe.probes)
}

// ExecuteForPort runs matching declarative YAML probes for (transport, port) against ip:port.
func (pe *ProbeEngine) ExecuteForPort(ctx context.Context, taskID, ip string, port uint16, transport string, timeout time.Duration) (*schema.AssetRecord, bool) {
	if pe == nil || len(pe.probes) == 0 {
		return nil, false
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	addr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))

	for i := range pe.probes {
		cp := &pe.probes[i]
		if cp.tpl.Transport != transport {
			continue
		}
		if len(cp.portSet) > 0 && !cp.portSet[port] {
			continue
		}
		resp, err := sendAndRecv(ctx, transport, addr, cp.payload, timeout)
		if err != nil || len(resp) == 0 {
			continue
		}
		if !cp.matches(resp) {
			continue
		}
		return cp.buildRecord(taskID, ip, port, transport, resp), true
	}
	return nil, false
}

// ExecuteFallback runs declarative YAML probes regardless of default port (for LZR non-standard port detection).
func (pe *ProbeEngine) ExecuteFallback(ctx context.Context, taskID, ip string, port uint16, transport string, timeout time.Duration, maxProbes int) (*schema.AssetRecord, bool) {
	if pe == nil || len(pe.probes) == 0 {
		return nil, false
	}
	if maxProbes <= 0 {
		maxProbes = 8
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	addr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))
	tried := 0
	for i := range pe.probes {
		cp := &pe.probes[i]
		if cp.tpl.Transport != transport || len(cp.payload) == 0 {
			continue
		}
		if tried >= maxProbes {
			break
		}
		tried++
		resp, err := sendAndRecv(ctx, transport, addr, cp.payload, timeout)
		if err != nil || len(resp) == 0 {
			continue
		}
		if cp.matches(resp) {
			return cp.buildRecord(taskID, ip, port, transport, resp), true
		}
	}
	return nil, false
}

func (cp *compiledProbe) buildRecord(taskID, ip string, port uint16, transport string, resp []byte) *schema.AssetRecord {
	banner := strings.TrimSpace(string(resp))
	if len(banner) > 1024 {
		banner = banner[:1024]
	}
	rec := &schema.AssetRecord{
		TaskID:    taskID,
		IP:        ip,
		Port:      port,
		Transport: transport,
		Protocol:  cp.tpl.Protocol,
		Banner:    banner,
		Tags:      append([]string(nil), cp.tpl.Tags...),
		ProbedAt:  time.Now().UTC(),
	}
	if cp.versionRe != nil {
		if m := cp.versionRe.FindStringSubmatch(banner); len(m) > 1 {
			rec.Fingerprints = append(rec.Fingerprints, schema.FingerprintMatch{
				RuleID:  cp.tpl.ID,
				Product: cp.tpl.Protocol,
				Version: m[1],
			})
		}
	}
	return rec
}

func (cp *compiledProbe) matches(resp []byte) bool {
	if len(cp.containsBytes) > 0 && !bytes.Contains(resp, cp.containsBytes) {
		return false
	}
	s := string(resp)
	lower := strings.ToLower(s)
	for _, needle := range cp.lowerContains {
		if !strings.Contains(lower, needle) {
			return false
		}
	}
	if cp.re != nil && !cp.re.Match(resp) {
		return false
	}
	return true
}

func sendAndRecv(ctx context.Context, network, addr string, payload []byte, timeout time.Duration) ([]byte, error) {
	d := &net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	if len(payload) > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(payload); err != nil {
			return nil, err
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if n > 0 {
		return buf[:n], nil
	}
	return nil, err
}

func parseProbeYAMLFile(path string) ([]ProbeTemplate, error) {
	if fi, err := os.Stat(path); err == nil && fi.Size() > maxRuleFileBytes {
		return nil, fmt.Errorf("%s: probe file size %d exceeds limit %d bytes", path, fi.Size(), maxRuleFileBytes)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))

	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var list []ProbeTemplate
	sawDoc := false
	for {
		var node yaml.Node
		if err := dec.Decode(&node); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("yaml: decode %s: %w", path, err)
		}
		if node.Kind == 0 || (node.Kind == yaml.DocumentNode && len(node.Content) == 1 && node.Content[0].Tag == "!!null") {
			continue
		}
		sawDoc = true
		lowercaseYAMLMappingKeys(&node)
		var docItems []ProbeTemplate
		if err := node.Decode(&docItems); err != nil {
			return nil, fmt.Errorf("yaml: decode probes in %s: %w", path, err)
		}
		list = append(list, docItems...)
	}
	if sawDoc && len(list) == 0 {
		return nil, fmt.Errorf("yaml: no probe entries found in %s", path)
	}
	return list, nil
}
