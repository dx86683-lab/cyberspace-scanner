package dsl

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// ProbeTemplate defines a declarative YAML TCP/UDP protocol probe.
type ProbeTemplate struct {
	ID           string   `json:"id"`
	Protocol     string   `json:"protocol"`
	Transport    string   `json:"transport"` // "tcp" | "udp"
	Ports        []uint16 `json:"ports"`
	Send         string   `json:"send"`         // plain text with \r\n escapes
	SendHex      string   `json:"send_hex"`     // raw hex payload
	Contains     []string `json:"contains"`     // ASCII/case-insensitive substring checks
	ContainsHex  string   `json:"contains_hex"` // raw binary prefix/substring hex match
	Regex        string   `json:"regex"`
	VersionRegex string   `json:"version_regex"`
	Tags         []string `json:"tags"`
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
	for _, tpl := range templates {
		if tpl.ID == "" || tpl.Protocol == "" {
			continue
		}
		if tpl.Transport == "" {
			tpl.Transport = "tcp"
		}
		cp := compiledProbe{
			tpl:     tpl,
			portSet: make(map[uint16]bool, len(tpl.Ports)),
		}
		for _, p := range tpl.Ports {
			cp.portSet[p] = true
		}
		if tpl.SendHex != "" {
			b, err := hex.DecodeString(strings.ReplaceAll(tpl.SendHex, " ", ""))
			if err != nil {
				return nil, fmt.Errorf("probe %q invalid send_hex: %w", tpl.ID, err)
			}
			cp.payload = b
		} else if tpl.Send != "" {
			cp.payload = []byte(unescapeProbeString(tpl.Send))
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
	return pe.execute(ctx, taskID, ip, port, transport, timeout, true)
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

func (pe *ProbeEngine) execute(ctx context.Context, taskID, ip string, port uint16, transport string, timeout time.Duration, restrictPort bool) (*schema.AssetRecord, bool) {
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
		if restrictPort && len(cp.portSet) > 0 && !cp.portSet[port] {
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

// unescapeProbeString decodes \r, \n, \t, \0, \\, and \xNN hex escapes into raw wire bytes.
func unescapeProbeString(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case 'r':
				out.WriteByte('\r')
				i++
				continue
			case 'n':
				out.WriteByte('\n')
				i++
				continue
			case 't':
				out.WriteByte('\t')
				i++
				continue
			case '0':
				out.WriteByte(0x00)
				i++
				continue
			case '\\':
				out.WriteByte('\\')
				i++
				continue
			case 'x', 'X':
				if i+3 < len(s) {
					if v, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
						out.WriteByte(byte(v))
						i += 3
						continue
					}
				}
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

func parseProbeYAMLFile(path string) ([]ProbeTemplate, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var list []ProbeTemplate
	var cur *ProbeTemplate
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		rawLine := sc.Text()
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " "))
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if indent == 0 && strings.HasPrefix(line, "- ") {
			if cur != nil {
				list = append(list, *cur)
			}
			cur = &ProbeTemplate{}
			line = strings.TrimSpace(strings.TrimPrefix(line, "- "))
		}
		if cur == nil {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		val := unquoteYAML(strings.TrimSpace(line[colon+1:]))
		switch key {
		case "id":
			cur.ID = val
		case "protocol":
			cur.Protocol = val
		case "transport":
			cur.Transport = val
		case "send":
			cur.Send = val
		case "send_hex":
			cur.SendHex = val
		case "contains_hex":
			cur.ContainsHex = val
		case "regex":
			cur.Regex = val
		case "version_regex":
			cur.VersionRegex = val
		case "contains":
			rawItems := parseInlineList(val)
			for _, item := range rawItems {
				cur.Contains = append(cur.Contains, unescapeProbeString(item))
			}
		case "tags":
			cur.Tags = parseInlineList(val)
		case "ports":
			for _, item := range parseInlineList(val) {
				if p, err := strconv.Atoi(item); err == nil && p > 0 && p <= 65535 {
					cur.Ports = append(cur.Ports, uint16(p))
				}
			}
		}
	}
	if cur != nil {
		list = append(list, *cur)
	}
	return list, sc.Err()
}
