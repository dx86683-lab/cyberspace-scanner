// Package schema defines the canonical JSON data contracts shared across discovery, prober,
// enricher, storage, and control-plane subsystems, including deterministic Asset Drift state hashing.
package schema

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Profile defines the operational scanning mode.
type Profile string

const (
	ProfileIntranet Profile = "intranet"
	ProfileInternet Profile = "internet"
)

// HostPort represents a targeted (IP, Port) pair (used by GPS-Lite predictive port scanning).
type HostPort struct {
	IP   string `json:"ip"`
	Port uint16 `json:"port"`
}

// ScanTask represents a unit of discovery work dispatched by control.
type ScanTask struct {
	TaskID            string              `json:"task_id"`
	Tenant            string              `json:"tenant,omitempty"`
	Targets           []string            `json:"targets"`
	Exclude           []string            `json:"exclude,omitempty"`
	Ports             []uint16            `json:"ports"`
	ExplicitPairs     []HostPort          `json:"explicit_pairs,omitempty"`
	UDP               bool                `json:"udp,omitempty"`
	UDPPorts          []uint16            `json:"udp_ports,omitempty"`
	Profile           Profile             `json:"profile"`
	RatePPS           int                 `json:"rate_pps"`
	MaxOpenPortsPerIP int                 `json:"max_open_ports_per_ip,omitempty"`
	ShardID           uint64              `json:"shard_id"`
	ShardTotal        uint64              `json:"shard_total"`
	Generation        int64               `json:"generation,omitempty"`
	SNIMap            map[string][]string `json:"sni_map,omitempty"`
}

// CancelBroadcast is published on TopicScanCancel to abort in-flight distributed shards/probes (CT-05).
type CancelBroadcast struct {
	TaskID      string    `json:"task_id"`
	Generation  int64     `json:"generation,omitempty"`
	Tenant      string    `json:"tenant,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	CancelledAt time.Time `json:"cancelled_at"`
}

// DiscoveryHit represents a responsive L4 target emitted by discovery.
type DiscoveryHit struct {
	TaskID            string    `json:"task_id"`
	Tenant            string    `json:"tenant,omitempty"`
	IP                string    `json:"ip"`
	Port              uint16    `json:"port"`
	Transport         string    `json:"transport"` // "tcp" | "udp"
	AllowUDP          bool      `json:"allow_udp,omitempty"`
	MaxOpenPortsPerIP int       `json:"max_open_ports_per_ip,omitempty"`
	Exclude           []string  `json:"exclude,omitempty"`
	ProtocolHint      string    `json:"protocol_hint,omitempty"`
	InitialBanner     []byte    `json:"initial_banner,omitempty"`
	TCP               *TCPInfo  `json:"tcp,omitempty"`
	RTTMillis         float64   `json:"rtt_ms,omitempty"`
	SNIs              []string  `json:"snis,omitempty"`
	DiscoveredAt      time.Time `json:"discovered_at"`
}

// TLSInfo captures TLS handshake, JARM/JA4S, and X.509 certificate compliance metadata.
type TLSInfo struct {
	Version            string    `json:"version"`
	CipherSuite        string    `json:"cipher_suite"`
	ALPN               string    `json:"alpn,omitempty"`
	SNI                string    `json:"sni,omitempty"`
	JA4S               string    `json:"ja4s,omitempty"`
	JARM               string    `json:"jarm,omitempty"`
	Subject            string    `json:"subject,omitempty"`
	Issuer             string    `json:"issuer,omitempty"`
	SANs               []string  `json:"sans,omitempty"`
	KeyAlgorithm       string    `json:"key_algorithm,omitempty"`
	KeyBits            int       `json:"key_bits,omitempty"`
	SignatureAlgorithm string    `json:"signature_algorithm,omitempty"`
	ChainLength        int       `json:"chain_length,omitempty"`
	NotBefore          time.Time `json:"not_before,omitempty"`
	NotAfter           time.Time `json:"not_after,omitempty"`
	CertSHA256         string    `json:"cert_sha256,omitempty"`
	CertSHA1           string    `json:"cert_sha1,omitempty"`
	SPKISHA256         string    `json:"spki_sha256,omitempty"`
	SerialNumber       string    `json:"serial_number,omitempty"`
	IsCA               bool      `json:"is_ca,omitempty"`
	TrustedCA          bool      `json:"trusted_ca,omitempty"`
	ChainTrusted       bool      `json:"chain_trusted,omitempty"`
	HostnameMismatch   bool      `json:"hostname_mismatch,omitempty"`
	SelfSigned         bool      `json:"self_signed,omitempty"`
	Expired            bool      `json:"expired,omitempty"`
	ExpiringDays       int       `json:"expiring_days,omitempty"`
	LintWarnings       []string  `json:"lint_warnings,omitempty"`
	LintErrors         []string  `json:"lint_errors,omitempty"`
}

// TCPInfo captures zero-extra-packet L4 SYN-ACK stack fingerprint (p0f v3 / FoxIO JA4TS / Tarpit / Middlebox).
type TCPInfo struct {
	TTL      uint8  `json:"ttl,omitempty"`
	DF       bool   `json:"df,omitempty"`
	Window   uint16 `json:"window,omitempty"`
	MSS      uint16 `json:"mss,omitempty"`
	WScale   uint8  `json:"wscale,omitempty"`
	JA4TS    string `json:"ja4ts,omitempty"`
	OSGuess  string `json:"os_guess,omitempty"`
	IsTarpit bool   `json:"is_tarpit,omitempty"`
}

// HTTPInfo captures Web crawl, favicon/DOM hash, SimHash/pHash + LSH bands, ICP, and CDN/WAF detection metadata.
type HTTPInfo struct {
	StatusCode        int               `json:"status_code"`
	FinalURL          string            `json:"final_url,omitempty"`
	RedirectChain     []string          `json:"redirect_chain,omitempty"`
	Title             string            `json:"title,omitempty"`
	Server            string            `json:"server,omitempty"`
	Charset           string            `json:"charset,omitempty"`
	MetaGenerator     string            `json:"meta_generator,omitempty"`
	ICP               string            `json:"icp,omitempty"`
	WAF               string            `json:"waf,omitempty"`
	CDN               string            `json:"cdn,omitempty"`
	Headers           map[string]string `json:"headers,omitempty"`
	Cookies           []string          `json:"cookies,omitempty"`
	JSPaths           []string          `json:"js_paths,omitempty"`
	RobotsPreview     string            `json:"robots_preview,omitempty"`
	BodyPreview       string            `json:"body_preview,omitempty"`
	BodySHA256        string            `json:"body_sha256,omitempty"`
	BodyMMH3          string            `json:"body_mmh3,omitempty"`
	HeaderHash        string            `json:"header_hash,omitempty"`
	DOMHash           string            `json:"dom_hash,omitempty"`
	DOMSimHash        string            `json:"dom_simhash,omitempty"`
	DOMSimHashBands   []string          `json:"dom_simhash_bands,omitempty"`
	FaviconHash       string            `json:"favicon_hash,omitempty"`
	FaviconPHash      string            `json:"favicon_phash,omitempty"`
	FaviconPHashBands []string          `json:"favicon_phash_bands,omitempty"`
	RedirectURL       string            `json:"redirect_url,omitempty"`
	ScreenshotPath    string            `json:"screenshot_path,omitempty"`
}

// SSHInfo captures RFC 4253 SSH KEXINIT algorithms and Salesforce HASSH-Server fingerprint.
type SSHInfo struct {
	ProtocolVersion   string   `json:"protocol_version,omitempty"`
	HASSH             string   `json:"hassh,omitempty"`
	HostKeyType       string   `json:"host_key_type,omitempty"`
	HostKeySHA256     string   `json:"host_key_sha256,omitempty"`
	KexAlgorithms     []string `json:"kex_algorithms,omitempty"`
	HostKeyAlgorithms []string `json:"host_key_algorithms,omitempty"`
	Ciphers           []string `json:"ciphers,omitempty"`
	MACs              []string `json:"macs,omitempty"`
	Compression       []string `json:"compression,omitempty"`
}

// SMBInfo captures SMB2/3 negotiation and NTLMSSP Type-2 identity metadata (Windows domain/OS).
type SMBInfo struct {
	Dialect         string `json:"dialect,omitempty"`
	SigningEnabled  bool   `json:"signing_enabled,omitempty"`
	SigningRequired bool   `json:"signing_required,omitempty"`
	NTLMTargetName  string `json:"ntlm_target_name,omitempty"`
	NetBIOSDomain   string `json:"netbios_domain,omitempty"`
	NetBIOSComputer string `json:"netbios_computer,omitempty"`
	DNSDomain       string `json:"dns_domain,omitempty"`
	DNSComputer     string `json:"dns_computer,omitempty"`
	OSVersion       string `json:"os_version,omitempty"`
}

// ICSInfo captures structured industrial control / OT device identification (S7 SZL, Modbus MEI, BACnet).
type ICSInfo struct {
	Vendor          string `json:"vendor,omitempty"`
	ProductName     string `json:"product_name,omitempty"`
	Model           string `json:"model,omitempty"`
	Module          string `json:"module,omitempty"`
	FirmwareVersion string `json:"firmware_version,omitempty"`
	SerialNumber    string `json:"serial_number,omitempty"`
	PlantID         string `json:"plant_id,omitempty"`
	SystemName      string `json:"system_name,omitempty"`
	Copyright       string `json:"copyright,omitempty"`
}

// GeoPoint represents a WGS84 latitude/longitude coordinate pair compatible with OpenSearch geo_point.
type GeoPoint struct {
	Lat float64 `json:"lat"`
	Lon float64 `json:"lon"`
}

// GeoCluster represents an aggregated geographic point bucket returned by /api/v1/stats for map/globe plotting.
type GeoCluster struct {
	Lat       float64 `json:"lat"`
	Lon       float64 `json:"lon"`
	Country   string  `json:"country,omitempty"`
	Region    string  `json:"region,omitempty"`
	City      string  `json:"city,omitempty"`
	Count     int     `json:"count"`
	Precision string  `json:"precision,omitempty"` // "city" | "grid" | "country"
}

// GeoInfo captures IP geolocation, ASN, cloud provider, and network scope intelligence.
type GeoInfo struct {
	Country        string    `json:"country,omitempty"`
	Region         string    `json:"region,omitempty"`
	City           string    `json:"city,omitempty"`
	Location       *GeoPoint `json:"location,omitempty"`
	AccuracyRadius uint16    `json:"accuracy_radius,omitempty"`
	ASN            string    `json:"asn,omitempty"`
	Org            string    `json:"org,omitempty"`
	CloudProvider  string    `json:"cloud_provider,omitempty"`
	IsCDN          bool      `json:"is_cdn,omitempty"`
	IsPrivate      bool      `json:"is_private,omitempty"`
}

// RiskInfo captures automated security exposure scoring and findings.
type RiskInfo struct {
	Score    int      `json:"score"`              // 0-100
	Level    string   `json:"level"`              // "info" | "low" | "medium" | "high" | "critical"
	Findings []string `json:"findings,omitempty"` // machine-readable finding codes
}

// FingerprintMatch records a matched product, optional version, CPE, confidence, and inferred components.
type FingerprintMatch struct {
	RuleID             string             `json:"rule_id"`
	Product            string             `json:"product"`
	Vendor             string             `json:"vendor,omitempty"`
	Category           string             `json:"category,omitempty"`
	Version            string             `json:"version,omitempty"`
	CPE                string             `json:"cpe,omitempty"`
	Confidence         int                `json:"confidence,omitempty"`
	VersionConfidence  int                `json:"version_confidence,omitempty"`  // Provenance confidence for Version when merged from a lower/different-confidence rule (DS-05)
	CPEConfidence      int                `json:"cpe_confidence,omitempty"`      // Provenance confidence for CPE when merged from a different-confidence rule (DS-05)
	VendorConfidence   int                `json:"vendor_confidence,omitempty"`   // Provenance confidence for Vendor across multi-stage JSON handoffs (DS-05)
	ProductConfidence  int                `json:"product_confidence,omitempty"`  // Provenance confidence for Product across multi-stage JSON handoffs (DS-05)
	CategoryConfidence int                `json:"category_confidence,omitempty"` // Provenance confidence for Category across multi-stage JSON handoffs (DS-05)
	Implies            []string           `json:"implies,omitempty"`
	Tags               []string           `json:"tags,omitempty"`
	TypedBase          *FingerprintMatch  `json:"typed_base,omitempty"`      // Original typed CPE evidence before absorbing part-less evidence (DS-05 stage associativity across JSON)
	MergedPartless     []FingerprintMatch `json:"merged_partless,omitempty"` // Part-less evidence absorbed when only one CPE part was visible (DS-05 stage associativity across JSON)
}

// StripInternalFingerprintMetadata returns a copy of fps with internal multi-stage deduplication
// scratch fields cleared so storage mappings and public API JSON stay clean and minimal.
func StripInternalFingerprintMetadata(fps []FingerprintMatch) []FingerprintMatch {
	if len(fps) == 0 {
		return fps
	}
	out := make([]FingerprintMatch, len(fps))
	for i, m := range fps {
		m.VersionConfidence = 0
		m.CPEConfidence = 0
		m.VendorConfidence = 0
		m.ProductConfidence = 0
		m.CategoryConfidence = 0
		m.TypedBase = nil
		m.MergedPartless = nil
		out[i] = m
	}
	return out
}

// VulnMatch records a CPE-mapped known vulnerability (CVE) derived from product + version,
// enriched with CISA KEV (Known Exploited Vulnerabilities) & ransomware campaign priority metadata.
type VulnMatch struct {
	CVE           string  `json:"cve"`
	CVSS          float64 `json:"cvss"`
	Severity      string  `json:"severity"` // "critical" | "high" | "medium" | "low"
	CPE           string  `json:"cpe"`
	Product       string  `json:"product"`
	Version       string  `json:"version"`
	Summary       string  `json:"summary"`
	KEV           bool    `json:"kev,omitempty"`
	RansomwareUse bool    `json:"ransomware_use,omitempty"`
	CWE           string  `json:"cwe,omitempty"`
}

// AssetRecord is the unified L7 + enriched asset document.
type AssetRecord struct {
	TaskID       string             `json:"task_id"`
	Tenant       string             `json:"tenant,omitempty"`
	IP           string             `json:"ip"`
	Port         uint16             `json:"port"`
	Transport    string             `json:"transport"`
	Protocol     string             `json:"protocol"`
	SNI          string             `json:"sni,omitempty"`
	Banner         string             `json:"banner,omitempty"`
	TCP            *TCPInfo           `json:"tcp,omitempty"`
	TLS            *TLSInfo           `json:"tls,omitempty"`
	HTTP           *HTTPInfo          `json:"http,omitempty"`
	SSH            *SSHInfo           `json:"ssh,omitempty"`
	SMB            *SMBInfo           `json:"smb,omitempty"`
	ICS            *ICSInfo           `json:"ics,omitempty"`
	Metadata       map[string]string  `json:"metadata,omitempty"`
	Geo            *GeoInfo           `json:"geo,omitempty"`
	Risk           *RiskInfo          `json:"risk,omitempty"`
	Fingerprints   []FingerprintMatch `json:"fingerprints,omitempty"`
	CPEs           []string           `json:"cpes,omitempty"`
	Vulns          []VulnMatch        `json:"vulns,omitempty"`
	Tags           []string           `json:"tags,omitempty"`
	VantageID      string             `json:"vantage_id,omitempty"`
	EntityID       string             `json:"entity_id,omitempty"`
	SuspectFake    bool               `json:"suspect_fake,omitempty"`
	IsHoneypot     bool               `json:"is_honeypot,omitempty"`
	HoneypotReason string             `json:"honeypot_reason,omitempty"`
	IsJunkPage     bool               `json:"is_junk_page,omitempty"`
	StateHash      string             `json:"state_hash,omitempty"`
	ProbedAt       time.Time          `json:"probed_at"`
}

// HostSummary aggregates all ports, services, certificates, CVEs, and risk posture for a single IP (Censys/Shodan Host View).
type HostSummary struct {
	IP           string             `json:"ip"`
	Geo          *GeoInfo           `json:"geo,omitempty"`
	MaxRiskScore int                `json:"max_risk_score"`
	MaxRiskLevel string             `json:"max_risk_level"`
	OpenTCPPorts []uint16           `json:"open_tcp_ports,omitempty"`
	OpenUDPPorts []uint16           `json:"open_udp_ports,omitempty"`
	Protocols    []string           `json:"protocols,omitempty"`
	Products     []string           `json:"products,omitempty"`
	CPEs         []string           `json:"cpes,omitempty"`
	Vulns        []VulnMatch        `json:"vulns,omitempty"`
	Tags         []string           `json:"tags,omitempty"`
	Services     []AssetRecord      `json:"services"`
	RecentEvents []AssetEvent       `json:"recent_events,omitempty"`
}

// Key returns the canonical identity key for Asset Drift tracking and storage deduplication.
// It normalizes IPv4/IPv6 text forms (unmapping ::ffff:a.b.c.d), defaults empty transport to "tcp",
// and normalizes SNI to lowercase without trailing DNS root dots.
func (a *AssetRecord) Key() string {
	ip := strings.TrimSpace(a.IP)
	if addr, err := netip.ParseAddr(ip); err == nil {
		ip = addr.Unmap().String()
	}
	tr := strings.ToLower(strings.TrimSpace(a.Transport))
	if tr == "" {
		tr = "tcp"
	}
	sni := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.SNI)), ".")
	base := fmt.Sprintf("%s:%d/%s/%s", ip, a.Port, tr, sni)
	if t := strings.TrimSpace(a.Tenant); t != "" {
		return t + "|" + base
	}
	return base
}

// ComputeStateHash computes a deterministic digest of all security-relevant asset state fields.
func (a *AssetRecord) ComputeStateHash() string {
	var parts []string
	parts = append(parts, a.Protocol)
	if a.HTTP != nil {
		parts = append(parts, fmt.Sprintf("http:%d:%s:%s:%s:%s", a.HTTP.StatusCode, a.HTTP.Server, a.HTTP.Title, a.HTTP.FaviconHash, a.HTTP.ICP))
	}
	if a.TLS != nil {
		parts = append(parts, fmt.Sprintf("tls:%s:%s:%s:%s:%s", a.TLS.Version, a.TLS.CipherSuite, a.TLS.CertSHA256, a.TLS.JARM, a.TLS.JA4S))
	}
	if a.SSH != nil {
		parts = append(parts, fmt.Sprintf("ssh:%s:%s", a.SSH.HASSH, a.SSH.HostKeySHA256))
	}
	if a.SMB != nil {
		parts = append(parts, fmt.Sprintf("smb:%s:%s:%s", a.SMB.Dialect, a.SMB.DNSDomain, a.SMB.OSVersion))
	}
	if a.ICS != nil {
		parts = append(parts, fmt.Sprintf("ics:%s:%s:%s", a.ICS.Vendor, a.ICS.Model, a.ICS.SerialNumber))
	}
	var fps []string
	for _, f := range a.Fingerprints {
		fps = append(fps, f.Product+"@"+f.Version)
	}
	sort.Strings(fps)
	parts = append(parts, strings.Join(fps, ","))
	var cves []string
	for _, v := range a.Vulns {
		cves = append(cves, v.CVE)
	}
	sort.Strings(cves)
	parts = append(parts, strings.Join(cves, ","))
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:16])
}

// AssetEvent represents an Asset Drift or Risk Alert event emitted by enricher or control plane.
type AssetEvent struct {
	EventID    string    `json:"event_id,omitempty"` // deterministic idempotency key for at-least-once bus redelivery
	Tenant     string    `json:"tenant,omitempty"`
	EventType  string    `json:"event_type"` // "asset_discovered" | "asset_changed" | "asset_disappeared" | "cert_expiring" | "cert_lint_error" | "high_risk_exposure"
	Severity   string    `json:"severity,omitempty"`
	AssetKey   string    `json:"asset_key"`
	IP         string    `json:"ip"`
	Port       uint16    `json:"port"`
	Protocol   string    `json:"protocol"`
	Detail     string    `json:"detail"`
	ObservedAt time.Time `json:"observed_at"`
}

// EnsureEventID computes and populates a deterministic 32-hex-char idempotency key for this event
// so at-least-once broker redeliveries never duplicate stored events or inflate counters,
// without colliding distinct events occurring within the same minute.
func (e *AssetEvent) EnsureEventID() string {
	if e == nil {
		return ""
	}
	if e.EventID != "" {
		return e.EventID
	}
	tsKey := ""
	if !e.ObservedAt.IsZero() {
		tsKey = e.ObservedAt.UTC().Format(time.RFC3339Nano)
	}
	raw := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%s|%s|%s",
		strings.TrimSpace(e.Tenant), e.EventType, e.Severity, e.AssetKey, e.IP, e.Port, e.Protocol, e.Detail, tsKey)
	sum := sha256.Sum256([]byte(raw))
	e.EventID = hex.EncodeToString(sum[:16])
	return e.EventID
}

// DeduplicationID implements transport.MessageIDProvider for broker-side message deduplication (e.g. Nats-Msg-Id).
func (e *AssetEvent) DeduplicationID() string {
	return e.EnsureEventID()
}

// TaskSummary tracks the live lifecycle of a control-plane scan task.
type TaskSummary struct {
	TaskID      string    `json:"task_id"`
	Tenant      string    `json:"tenant,omitempty"`
	Targets     string    `json:"targets"`
	Domains     string    `json:"domains,omitempty"`
	Ports       string    `json:"ports"`
	UDPPorts    string    `json:"udp_ports,omitempty"`
	Profile     Profile   `json:"profile"`
	Status      string    `json:"status"` // "queued" | "running" | "completed" | "failed"
	AssetsFound int       `json:"assets_found"`
	EventsCount int       `json:"events_count"`
	Error       string    `json:"error,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	CompletedAt time.Time `json:"completed_at,omitempty"`
	DurationMs  int64     `json:"duration_ms,omitempty"`
}

// ScheduleSpec defines a recurring periodic scan job for continuous Asset Drift monitoring.
type ScheduleSpec struct {
	ID              string    `json:"id"`
	Tenant          string    `json:"tenant,omitempty"`
	Name            string    `json:"name"`
	Targets         string    `json:"targets"`
	Ports           string    `json:"ports"`
	UDPPorts        string    `json:"udp_ports,omitempty"`
	Profile         Profile   `json:"profile"`
	IntervalSeconds int       `json:"interval_seconds"`
	Enabled         bool      `json:"enabled"`
	LastRunAt       time.Time `json:"last_run_at,omitempty"`
	RunCount        int       `json:"run_count"`
}
