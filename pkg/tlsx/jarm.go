package tlsx

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // SHA-1 thumbprint is a standard X.509 certificate fingerprint
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/certlint"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// ExtractTLSInfo populates full TLS, JA4S, certificate SHA1/SHA256/SPKI, serial, CA, SANs (DNS+IP+Email+URI),
// cryptographic self-signed verification, and deep X.509 certlint auditing directly on *x509.Certificate.
func ExtractTLSInfo(cs tls.ConnectionState, sni string) *schema.TLSInfo {
	info := &schema.TLSInfo{
		Version:     VersionName(cs.Version),
		CipherSuite: tls.CipherSuiteName(cs.CipherSuite),
		ALPN:        cs.NegotiatedProtocol,
		SNI:         sni,
		JA4S:        ComputeJA4S(cs),
		ChainLength: len(cs.PeerCertificates),
	}
	if len(cs.PeerCertificates) > 0 {
		cert := cs.PeerCertificates[0]
		sum256 := sha256.Sum256(cert.Raw)
		sum1 := sha1.Sum(cert.Raw)
		spki256 := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		info.CertSHA256 = hex.EncodeToString(sum256[:])
		info.CertSHA1 = hex.EncodeToString(sum1[:])
		info.SPKISHA256 = hex.EncodeToString(spki256[:])
		if cert.SerialNumber != nil {
			info.SerialNumber = cert.SerialNumber.Text(16)
		}
		info.IsCA = cert.IsCA
		info.Subject = cert.Subject.String()
		info.Issuer = cert.Issuer.String()

		// Collect ALL Subject Alternative Names (DNS, IP, Email, URI).
		sans := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses)+len(cert.EmailAddresses)+len(cert.URIs))
		sans = append(sans, cert.DNSNames...)
		for _, ip := range cert.IPAddresses {
			sans = append(sans, ip.String())
		}
		sans = append(sans, cert.EmailAddresses...)
		for _, u := range cert.URIs {
			if u != nil {
				sans = append(sans, u.String())
			}
		}
		info.SANs = sans

		info.SignatureAlgorithm = cert.SignatureAlgorithm.String()
		info.KeyAlgorithm, info.KeyBits = publicKeyInfo(cert)
		info.NotBefore = cert.NotBefore.UTC()
		info.NotAfter = cert.NotAfter.UTC()
		info.SelfSigned = bytes.Equal(cert.RawSubject, cert.RawIssuer) &&
			cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
		verifyHost := sni
		if verifyHost == "" {
			verifyHost = cs.ServerName
		}
		info.TrustedCA, info.ChainTrusted, info.HostnameMismatch = verifySystemTrustDetailed(cs.PeerCertificates, verifyHost)
		now := time.Now().UTC()
		info.Expired = now.After(cert.NotAfter)
		info.ExpiringDays = int(cert.NotAfter.Sub(now).Hours() / 24)

		// Run deep ASN.1 / KeyUsage / EKU / Serial / RSA / ECDSA lints + full 250+ zmap/zlint/v3 checks.
		certlint.AuditCertificate(info, cert)
		certlint.AuditRawDER(info, cert.Raw)
	}
	return info
}

// verifySystemTrustDetailed separates full hostname+time+chain trust (TrustedCA) from issuer
// chain trust against the system WebPKI root store (ChainTrusted) and hostname mismatch (PR-10).
func verifySystemTrustDetailed(chain []*x509.Certificate, host string) (trustedCA, chainTrusted, hostnameMismatch bool) {
	if len(chain) == 0 {
		return false, false, false
	}
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	opts := x509.VerifyOptions{
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if host != "" {
		// Go's x509.Verify supports both DNS names and IP literals in DNSName (verifying IP SANs for IPs).
		opts.DNSName = host
	}
	_, err := chain[0].Verify(opts)
	if err == nil {
		return true, true, false
	}
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		hostnameMismatch = true
	} else if host != "" && chain[0].VerifyHostname(host) != nil {
		// PR-10: Detect hostname mismatch independently even when expiration or untrusted-CA fails Verify first.
		hostnameMismatch = true
	}
	// Independently verify whether the certificate chain roots in a publicly trusted CA
	// (ignoring hostname mismatch and expiration) so ZLint keeps WebPKI policy errors active.
	chainOpts := x509.VerifyOptions{
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if !chain[0].NotBefore.IsZero() && !chain[0].NotAfter.IsZero() && chain[0].NotAfter.After(chain[0].NotBefore) {
		mid := chain[0].NotBefore.Add(chain[0].NotAfter.Sub(chain[0].NotBefore) / 2)
		chainOpts.CurrentTime = mid
	}
	if _, cerr := chain[0].Verify(chainOpts); cerr == nil {
		chainTrusted = true
	}
	return false, chainTrusted, hostnameMismatch
}

func publicKeyInfo(cert *x509.Certificate) (string, int) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", pub.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		return cert.PublicKeyAlgorithm.String(), 0
	}
}

// VersionCode returns the 2-char TLS version code for JA4S.
func VersionCode(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "13"
	case tls.VersionTLS12:
		return "12"
	case tls.VersionTLS11:
		return "11"
	case tls.VersionTLS10:
		return "10"
	case 0x0300:
		return "s3"
	default:
		return "00"
	}
}

// VersionName returns human-readable TLS version.
func VersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	case 0x0300:
		return "SSL 3.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// formatJA4ALPN encodes ALPN per FoxIO JA4/JA4S spec: first + last char ("http/1.1" -> "h1", "h2" -> "h2", "" -> "00").
func formatJA4ALPN(alpn string) string {
	if len(alpn) == 0 {
		return "00"
	}
	first := alpn[0]
	last := alpn[len(alpn)-1]
	if !isAlnum(first) || !isAlnum(last) {
		return fmt.Sprintf("%02x", first)[:1] + fmt.Sprintf("%02x", last)[1:]
	}
	return string([]byte{first, last})
}

func isAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// ComputeJA4S computes a fallback JA4S fingerprint from Go's tls.ConnectionState (when raw ServerHello is unavailable).
func ComputeJA4S(cs tls.ConnectionState) string {
	return fmt.Sprintf("t%s00%s_%04x_000000000000", VersionCode(cs.Version), formatJA4ALPN(cs.NegotiatedProtocol), cs.CipherSuite)
}

// ParsedServerHello represents raw wire fields extracted from a TLS ServerHello message.
type ParsedServerHello struct {
	Version    uint16
	Cipher     uint16
	ALPN       string
	Extensions []uint16
}

// FormatJA4S formats a FoxIO spec-compliant TCP JA4S fingerprint from a parsed raw ServerHello.
func FormatJA4S(sh *ParsedServerHello) string {
	return FormatJA4SWithTransport(sh, 't')
}

// FormatJA4SWithTransport formats a FoxIO spec-compliant JA4S fingerprint for TCP ('t'), QUIC ('q'), or DTLS ('d'):
// <t|q|d><ver><extCount2><alpnFirstLast>_<cipher4hex>_<sha256(comma_hex_exts)[:12]>.
func FormatJA4SWithTransport(sh *ParsedServerHello, transport byte) string {
	if sh == nil {
		return ""
	}
	if transport == 0 {
		transport = 't'
	}
	extCount := len(sh.Extensions)
	if extCount > 99 {
		extCount = 99
	}
	extHash := "000000000000"
	if len(sh.Extensions) > 0 {
		parts := make([]string, len(sh.Extensions))
		for i, e := range sh.Extensions {
			parts[i] = fmt.Sprintf("%04x", e)
		}
		sum := sha256.Sum256([]byte(strings.Join(parts, ",")))
		extHash = hex.EncodeToString(sum[:])[:12]
	}
	return fmt.Sprintf("%c%s%02d%s_%04x_%s", transport, VersionCode(sh.Version), extCount, formatJA4ALPN(sh.ALPN), sh.Cipher, extHash)
}

// ComputeRawJA4S sends a raw TLS ClientHello over TCP and computes the spec-compliant FoxIO JA4S fingerprint
// including true ServerHello extension count and SHA-256 extension hash (zero external dependencies).
func ComputeRawJA4S(ctx context.Context, addr, sni string, timeout time.Duration) string {
	if timeout <= 0 || timeout > 1500*time.Millisecond {
		timeout = 900 * time.Millisecond
	}
	spec := jarmProbeSpec{
		version:   tls.VersionTLS12,
		ciphers:   jarmAllCiphers,
		order:     "forward",
		grease:    false,
		alpn:      "alpn",
		v13Mode:   "1.3",
		extOrder:  "forward",
	}
	ch := buildClientHello(sni, spec)
	sh, err := sendRawClientHello(ctx, addr, ch, timeout)
	if err != nil || sh == nil {
		return ""
	}
	return FormatJA4S(sh)
}

// ParseServerHello parses a raw TLS record containing a ServerHello handshake message (type 0x02).
func ParseServerHello(raw []byte) (*ParsedServerHello, bool) {
	// TLS record header: type(1)=0x16, recordVer(2), recordLen(2)
	if len(raw) < 5 || raw[0] != 0x16 {
		return nil, false
	}
	recLen := int(binary.BigEndian.Uint16(raw[3:5]))
	if 5+recLen > len(raw) {
		recLen = len(raw) - 5
	}
	return ParseServerHelloHandshake(raw[5 : 5+recLen])
}

// ParseServerHelloHandshake parses a raw TLS Handshake message (starting at 0x02 ServerHello,
// without the 5-byte TLS record header — used by both TLS-over-TCP and QUIC CRYPTO frames).
func ParseServerHelloHandshake(hs []byte) (*ParsedServerHello, bool) {
	// Handshake header: msgType(1)=0x02 (ServerHello), hsLen(3)
	if len(hs) < 38 || hs[0] != 0x02 {
		return nil, false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+hsLen > len(hs) {
		hsLen = len(hs) - 4
	}
	body := hs[4 : 4+hsLen]
	if len(body) < 35 {
		return nil, false
	}
	version := binary.BigEndian.Uint16(body[0:2])
	// skip 32-byte server random -> pos = 34
	pos := 34
	sessIDLen := int(body[pos])
	pos++
	if pos+sessIDLen+3 > len(body) {
		return nil, false
	}
	pos += sessIDLen
	cipher := binary.BigEndian.Uint16(body[pos : pos+2])
	pos += 3 // cipher(2) + compression(1)

	sh := &ParsedServerHello{
		Version: version,
		Cipher:  cipher,
	}
	if pos+2 <= len(body) {
		extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		end := pos + extTotalLen
		if end > len(body) {
			end = len(body)
		}
		for pos+4 <= end {
			extType := binary.BigEndian.Uint16(body[pos : pos+2])
			extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
			pos += 4
			if pos+extLen > end {
				break
			}
			extData := body[pos : pos+extLen]
			pos += extLen
			sh.Extensions = append(sh.Extensions, extType)
			switch extType {
			case 0x002b: // supported_versions (TLS 1.3 overrides legacy ServerHello version 0x0303)
				if len(extData) == 2 {
					sh.Version = binary.BigEndian.Uint16(extData)
				}
			case 0x0010: // ALPN
				if len(extData) >= 3 {
					pLen := int(extData[2])
					if 3+pLen <= len(extData) {
						sh.ALPN = string(extData[3 : 3+pLen])
					}
				}
			}
		}
	}
	return sh, true
}

func sendRawClientHello(ctx context.Context, addr string, clientHello []byte, timeout time.Duration) (*ParsedServerHello, error) {
	d := &net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopCancel()
	dl := time.Now().Add(timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)
	if _, err := conn.Write(clientHello); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if n < 5 {
		if err != nil && err != io.EOF {
			return nil, err
		}
		return nil, fmt.Errorf("short tls response")
	}
	sh, ok := ParseServerHello(buf[:n])
	if !ok {
		return nil, fmt.Errorf("not server hello")
	}
	return sh, nil
}

// --- Spec-Compliant Salesforce 10-Probe JARM Implementation (Pure Go, Zero External Deps) ---

type jarmProbeSpec struct {
	version  uint16
	ciphers  []uint16
	order    string // "forward" | "reverse" | "top_half" | "bottom_half" | "middle_out"
	grease   bool
	alpn     string // "alpn" | "rare_alpn" | "none"
	v13Mode  string // "none" | "1.2" | "1.3" | "no1.3"
	extOrder string // "forward" | "reverse"
}

var jarmAllCiphers = []uint16{
	0x0016, 0x0033, 0x0067, 0xc09e, 0xc0a2, 0x009e, 0x0039, 0x006b,
	0xc09f, 0xc0a3, 0x009f, 0x0045, 0x00be, 0x0088, 0x00c4, 0x009a,
	0xc008, 0xc009, 0xc023, 0xc0ac, 0xc0ae, 0xc02b, 0xc00a, 0xc024,
	0xc0ad, 0xc0af, 0xc02c, 0xc072, 0xc073, 0xcca9, 0x1302, 0x1301,
	0xcc14, 0xc007, 0xc012, 0xc013, 0xc027, 0xc02f, 0xc014, 0xc028,
	0xc030, 0xc060, 0xc061, 0xc076, 0xc077, 0xcca8, 0x1305, 0x1304,
	0x1303, 0xcc13, 0xc011, 0x000a, 0x002f, 0x003c, 0xc09c, 0xc0a0,
	0x009c, 0x0035, 0x003d, 0xc09d, 0xc0a1, 0x009d, 0x0041, 0x00ba,
	0x0084, 0x00c0, 0x0007, 0x0004, 0x0005,
}

var jarmNo13Ciphers = []uint16{
	0x0016, 0x0033, 0x0067, 0xc09e, 0xc0a2, 0x009e, 0x0039, 0x006b,
	0xc09f, 0xc0a3, 0x009f, 0x0045, 0x00be, 0x0088, 0x00c4, 0x009a,
	0xc008, 0xc009, 0xc023, 0xc0ac, 0xc0ae, 0xc02b, 0xc00a, 0xc024,
	0xc0ad, 0xc0af, 0xc02c, 0xc072, 0xc073, 0xcca9, 0xcc14, 0xc007,
	0xc012, 0xc013, 0xc027, 0xc02f, 0xc014, 0xc028, 0xc030, 0xc060,
	0xc061, 0xc076, 0xc077, 0xcca8, 0xcc13, 0xc011, 0x000a, 0x002f,
	0x003c, 0xc09c, 0xc0a0, 0x009c, 0x0035, 0x003d, 0xc09d, 0xc0a1,
	0x009d, 0x0041, 0x00ba, 0x0084, 0x00c0, 0x0007, 0x0004, 0x0005,
}

var jarm13Ciphers = []uint16{
	0x1301, 0x1302, 0x1303, 0x1304, 0x1305,
}

// jarmCipherLookup is the exact official Salesforce jarm.py cipher_bytes() table:
// the 64 non-TLS-1.3 ciphers sorted numerically ascending followed by the 5 TLS 1.3 ciphers (1-based hex 01..45).
var jarmCipherLookup = []uint16{
	0x0004, 0x0005, 0x0007, 0x000a, 0x0016, 0x002f, 0x0033, 0x0035,
	0x0039, 0x003c, 0x003d, 0x0041, 0x0045, 0x0067, 0x006b, 0x0084,
	0x0088, 0x009a, 0x009c, 0x009d, 0x009e, 0x009f, 0x00ba, 0x00be,
	0x00c0, 0x00c4, 0xc007, 0xc008, 0xc009, 0xc00a, 0xc011, 0xc012,
	0xc013, 0xc014, 0xc023, 0xc024, 0xc027, 0xc028, 0xc02b, 0xc02c,
	0xc02f, 0xc030, 0xc060, 0xc061, 0xc072, 0xc073, 0xc076, 0xc077,
	0xc09c, 0xc09d, 0xc09e, 0xc09f, 0xc0a0, 0xc0a1, 0xc0a2, 0xc0a3,
	0xc0ac, 0xc0ad, 0xc0ae, 0xc0af, 0xcc13, 0xcc14, 0xcca8, 0xcca9,
	0x1301, 0x1302, 0x1303, 0x1304, 0x1305,
}

// Exact 10 Salesforce JARM probe definitions.
var salesforceJARMProbes = []jarmProbeSpec{
	{tls.VersionTLS12, jarmAllCiphers, "forward", false, "alpn", "1.2", "forward"},     // 1. tls1_2_forward
	{tls.VersionTLS12, jarmAllCiphers, "reverse", false, "alpn", "1.2", "forward"},     // 2. tls1_2_reverse
	{tls.VersionTLS12, jarmAllCiphers, "top_half", false, "none", "none", "forward"},  // 3. tls1_2_top_half
	{tls.VersionTLS12, jarmAllCiphers, "bottom_half", false, "rare_alpn", "none", "forward"}, // 4. tls1_2_bottom_half
	{tls.VersionTLS12, jarmAllCiphers, "middle_out", true, "rare_alpn", "none", "reverse"},   // 5. tls1_2_middle_out
	{tls.VersionTLS11, jarmAllCiphers, "forward", false, "none", "none", "forward"},   // 6. tls1_1_middle_out / forward
	{tls.VersionTLS12, jarm13Ciphers, "forward", false, "alpn", "1.3", "reverse"},     // 7. tls1_3_forward
	{tls.VersionTLS12, jarm13Ciphers, "reverse", false, "alpn", "1.3", "forward"},     // 8. tls1_3_reverse
	{tls.VersionTLS12, jarmNo13Ciphers, "forward", false, "none", "no1.3", "forward"}, // 9. tls1_3_invalid
	{tls.VersionTLS12, jarm13Ciphers, "middle_out", true, "alpn", "1.3", "reverse"},   // 10. tls1_3_middle_out
}

func reorderCiphers(in []uint16, mode string) []uint16 {
	c := append([]uint16(nil), in...)
	switch mode {
	case "reverse":
		for i, j := 0, len(c)-1; i < j; i, j = i+1, j-1 {
			c[i], c[j] = c[j], c[i]
		}
		return c
	case "top_half":
		return c[:len(c)/2]
	case "bottom_half":
		if len(c)%2 == 1 {
			return c[len(c)/2+1:]
		}
		return c[len(c)/2:]
	case "middle_out":
		mid := len(c) / 2
		out := make([]uint16, 0, len(c))
		for offset := 0; offset <= mid; offset++ {
			if mid-offset >= 0 && offset > 0 {
				out = append(out, c[mid-offset])
			}
			if mid+offset < len(c) {
				out = append(out, c[mid+offset])
			}
		}
		return out
	default:
		return c
	}
}

func buildClientHello(sni string, spec jarmProbeSpec) []byte {
	ciphers := reorderCiphers(spec.ciphers, spec.order)
	if spec.grease {
		ciphers = append([]uint16{0x0a0a}, ciphers...)
	}

	var exts [][]byte
	// SNI extension (0x0000) when sni is a hostname (not raw IP)
	if sni != "" && net.ParseIP(sni) == nil {
		var b bytes.Buffer
		sniBytes := []byte(sni)
		_ = binary.Write(&b, binary.BigEndian, uint16(0x0000))
		_ = binary.Write(&b, binary.BigEndian, uint16(len(sniBytes)+5))
		_ = binary.Write(&b, binary.BigEndian, uint16(len(sniBytes)+3))
		b.WriteByte(0x00)
		_ = binary.Write(&b, binary.BigEndian, uint16(len(sniBytes)))
		b.Write(sniBytes)
		exts = append(exts, b.Bytes())
	}
	// extended_master_secret (0x0017) + max_fragment_length / renegotiation_info (0xff01)
	exts = append(exts, []byte{0x00, 0x17, 0x00, 0x00})
	exts = append(exts, []byte{0xff, 0x01, 0x00, 0x01, 0x00})
	// supported_groups (0x000a): x25519, secp256r1, secp384r1, secp521r1
	exts = append(exts, []byte{0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19})
	// ec_point_formats (0x000b)
	exts = append(exts, []byte{0x00, 0x0b, 0x00, 0x02, 0x01, 0x00})
	// session_ticket (0x0023)
	exts = append(exts, []byte{0x00, 0x23, 0x00, 0x00})
	// signature_algorithms (0x000d)
	exts = append(exts, []byte{
		0x00, 0x0d, 0x00, 0x14, 0x00, 0x12,
		0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
		0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
		0x08, 0x06, 0x06, 0x01, 0x02, 0x01,
	})

	if spec.alpn == "alpn" || spec.alpn == "rare_alpn" {
		var protos []string
		if spec.alpn == "rare_alpn" {
			protos = []string{"http/0.9", "http/1.0", "spdy/1", "spdy/2", "spdy/3", "h2c", "hq"}
		} else {
			protos = []string{"http/0.9", "http/1.0", "http/1.1", "spdy/1", "spdy/2", "spdy/3", "h2", "h2c", "hq"}
		}
		var list bytes.Buffer
		for _, p := range protos {
			list.WriteByte(byte(len(p)))
			list.WriteString(p)
		}
		var ab bytes.Buffer
		_ = binary.Write(&ab, binary.BigEndian, uint16(0x0010))
		_ = binary.Write(&ab, binary.BigEndian, uint16(list.Len()+2))
		_ = binary.Write(&ab, binary.BigEndian, uint16(list.Len()))
		ab.Write(list.Bytes())
		exts = append(exts, ab.Bytes())
	}

	if spec.v13Mode == "1.3" || spec.v13Mode == "1.2" || spec.v13Mode == "no1.3" {
		var vers []uint16
		switch spec.v13Mode {
		case "1.3":
			vers = []uint16{0x0304, 0x0303, 0x0302, 0x0301}
		case "1.2":
			vers = []uint16{0x0303, 0x0302, 0x0301}
		case "no1.3":
			vers = []uint16{0x0303, 0x0302, 0x0301}
		}
		var vb bytes.Buffer
		_ = binary.Write(&vb, binary.BigEndian, uint16(0x002b))
		_ = binary.Write(&vb, binary.BigEndian, uint16(len(vers)*2+1))
		vb.WriteByte(byte(len(vers) * 2))
		for _, v := range vers {
			_ = binary.Write(&vb, binary.BigEndian, v)
		}
		exts = append(exts, vb.Bytes())

		if spec.v13Mode == "1.3" {
			// key_share (0x0033) with 32-byte x25519 key
			var ks bytes.Buffer
			keyBytes := make([]byte, 32)
			_, _ = rand.Read(keyBytes)
			_ = binary.Write(&ks, binary.BigEndian, uint16(0x0033))
			_ = binary.Write(&ks, binary.BigEndian, uint16(38))
			_ = binary.Write(&ks, binary.BigEndian, uint16(36))
			_ = binary.Write(&ks, binary.BigEndian, uint16(0x001d))
			_ = binary.Write(&ks, binary.BigEndian, uint16(32))
			ks.Write(keyBytes)
			exts = append(exts, ks.Bytes())
		}
	}

	if spec.extOrder == "reverse" {
		for i, j := 0, len(exts)-1; i < j; i, j = i+1, j-1 {
			exts[i], exts[j] = exts[j], exts[i]
		}
	}

	var extBuf bytes.Buffer
	for _, e := range exts {
		extBuf.Write(e)
	}

	var hs bytes.Buffer
	_ = binary.Write(&hs, binary.BigEndian, spec.version)
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	hs.Write(rnd)
	hs.WriteByte(0x00) // session_id len = 0
	_ = binary.Write(&hs, binary.BigEndian, uint16(len(ciphers)*2))
	for _, c := range ciphers {
		_ = binary.Write(&hs, binary.BigEndian, c)
	}
	hs.Write([]byte{0x01, 0x00}) // compression methods: null
	_ = binary.Write(&hs, binary.BigEndian, uint16(extBuf.Len()))
	hs.Write(extBuf.Bytes())

	hsLen := hs.Len()
	var rec bytes.Buffer
	rec.WriteByte(0x16)
	_ = binary.Write(&rec, binary.BigEndian, uint16(0x0301)) // record layer TLS 1.0 compat
	_ = binary.Write(&rec, binary.BigEndian, uint16(hsLen+4))
	rec.WriteByte(0x01) // ClientHello
	rec.WriteByte(byte(hsLen >> 16))
	rec.WriteByte(byte(hsLen >> 8))
	rec.WriteByte(byte(hsLen))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

// jarmCipherByte maps cipher suite hex to Salesforce's 2-char cipher code (first 2 hex or "00").
func jarmFuzzyHash(rawResponses []string) string {
	allEmpty := true
	for _, r := range rawResponses {
		if r != "|||" {
			allEmpty = false
			break
		}
	}
	if allEmpty {
		return strings.Repeat("0", 62)
	}

	var fuzzy strings.Builder
	var alpnsAndExt strings.Builder
	verMap := map[string]string{
		"0300": "a", "0301": "b", "0302": "c", "0303": "d", "0304": "e",
	}
	for _, r := range rawResponses {
		parts := strings.Split(r, "|")
		if len(parts) < 4 || parts[0] == "" {
			fuzzy.WriteString("000")
			continue
		}
		cipherHex := parts[0]
		verHex := parts[1]
		alpn := parts[2]
		exts := parts[3]

		// Salesforce jarm.py cipher_bytes(): 1-based hex index in sorted jarmCipherLookup,
		// or len(jarmCipherLookup)+1 ("46") for any non-empty unlisted cipher suite (empty -> "00").
		cCode := "00"
		if cipherHex != "" {
			cCode = fmt.Sprintf("%02x", len(jarmCipherLookup)+1)
			if cv, err := hex.DecodeString(cipherHex); err == nil && len(cv) == 2 {
				u := binary.BigEndian.Uint16(cv)
				for i, known := range jarmCipherLookup {
					if known == u {
						cCode = fmt.Sprintf("%02x", i+1)
						break
					}
				}
			}
		}
		vCode := verMap[verHex]
		if vCode == "" {
			vCode = "0"
		}
		fuzzy.WriteString(cCode)
		fuzzy.WriteString(vCode)
		// Official Salesforce jarm.py: alpns_and_ext += components[2] + components[3] (direct concat, no delimiter).
		alpnsAndExt.WriteString(alpn)
		alpnsAndExt.WriteString(exts)
	}

	sum := sha256.Sum256([]byte(alpnsAndExt.String()))
	return fuzzy.String() + hex.EncodeToString(sum[:16])
}

var (
	jarmCacheMu sync.Mutex
	jarmCache   = make(map[string]string)
)

// ComputeJARM executes all 10 Salesforce JARM raw-ClientHello probes (bounded parallelism + bounded cache)
// and computes the standard 62-char JARM active TLS server fingerprint (pure Go, zero external deps).
func ComputeJARM(ctx context.Context, addr, sni string, timeout time.Duration) string {
	cacheKey := addr + "|" + sni
	jarmCacheMu.Lock()
	if cached, ok := jarmCache[cacheKey]; ok {
		jarmCacheMu.Unlock()
		return cached
	}
	jarmCacheMu.Unlock()

	if timeout <= 0 || timeout > 1500*time.Millisecond {
		timeout = 900 * time.Millisecond
	}

	rawResponses := make([]string, len(salesforceJARMProbes))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 5) // 5 concurrent probes cuts 10-probe wall time by ~5x

	for i, spec := range salesforceJARMProbes {
		wg.Add(1)
		go func(idx int, sp jarmProbeSpec) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				rawResponses[idx] = "|||"
				return
			}
			ch := buildClientHello(sni, sp)
			sh, err := sendRawClientHello(ctx, addr, ch, timeout)
			if err != nil || sh == nil {
				rawResponses[idx] = "|||"
				return
			}
			extStrs := make([]string, len(sh.Extensions))
			for j, e := range sh.Extensions {
				extStrs[j] = fmt.Sprintf("%04x", e)
			}
			rawResponses[idx] = fmt.Sprintf("%04x|%04x|%s|%s", sh.Cipher, sh.Version, sh.ALPN, strings.Join(extStrs, "-"))
		}(i, spec)
	}
	wg.Wait()

	hash := jarmFuzzyHash(rawResponses)
	// Never cache all-zero failed JARM hashes caused by transient timeouts or network errors.
	if hash != strings.Repeat("0", 62) {
		jarmCacheMu.Lock()
		if len(jarmCache) >= 50000 {
			clear(jarmCache)
		}
		jarmCache[cacheKey] = hash
		jarmCacheMu.Unlock()
	}
	return hash
}
