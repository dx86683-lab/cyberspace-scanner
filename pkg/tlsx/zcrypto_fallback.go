package tlsx

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // SHA-1 thumbprint is a standard X.509 certificate fingerprint
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"net"
	"strings"
	"time"

	zrsa "github.com/zmap/zcrypto/rsa"
	ztls "github.com/zmap/zcrypto/tls"
	zx509 "github.com/zmap/zcrypto/x509"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/certlint"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// legacyCipherSuites offers modern + legacy/deprecated suites (RC4, 3DES, DHE, CBC, RSA-KEX)
// via zmap/zcrypto so old routers, IoT appliances, and servers with malformed ASN.1 certs
// can still be handshaken and fingerprinted when Go's strict stdlib crypto/tls rejects them.
var legacyCipherSuites = []uint16{
	ztls.TLS_AES_128_GCM_SHA256,
	ztls.TLS_AES_256_GCM_SHA384,
	ztls.TLS_CHACHA20_POLY1305_SHA256,
	ztls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	ztls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	ztls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	ztls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	ztls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	ztls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
	ztls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
	ztls.TLS_ECDHE_RSA_WITH_RC4_128_SHA,
	ztls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	ztls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	ztls.TLS_RSA_WITH_AES_128_CBC_SHA,
	ztls.TLS_RSA_WITH_AES_256_CBC_SHA,
	ztls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
	ztls.TLS_RSA_WITH_RC4_128_SHA,
	ztls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
	ztls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
	ztls.TLS_DHE_RSA_WITH_AES_256_CBC_SHA,
	ztls.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA,
}

// IsTLSHandshakeError reports whether err is a TLS/X.509 negotiation failure worth retrying via zmap/zcrypto
// (as opposed to TCP dial refusal/timeout/context cancellation where retrying wastes a full timeout).
func IsTLSHandshakeError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "tls:") || strings.Contains(s, "x509:") ||
		strings.Contains(s, "handshake") || strings.Contains(s, "asn1:") ||
		strings.Contains(s, "remote error:") || strings.Contains(s, "protocol version") ||
		strings.Contains(s, "cipher")
}

// GrabLegacyTLS performs a context-aware tolerant zmap/zcrypto TLS handshake (down to SSL 3.0 and legacy suites)
// and extracts full TLSInfo (with accurate RSA/ECDSA KeyBits) + cached WebPKI zlint/v3 compliance results.
func GrabLegacyTLS(ctx context.Context, addr, serverName, recordSNI string, timeout time.Duration) (*schema.TLSInfo, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rawConn.Close() }()

	dl := time.Now().Add(timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	cfg := &ztls.Config{
		InsecureSkipVerify: true, //nolint:gosec // asset scanner intentionally inspects untrusted/malformed certs
		ServerName:         serverName,
		MinVersion:         ztls.VersionSSL30,
		MaxVersion:         ztls.VersionTLS13,
		CipherSuites:       legacyCipherSuites,
		ForceSuites:        true,
	}
	zconn := ztls.Client(rawConn, cfg)
	_ = zconn.SetDeadline(dl)
	if err := zconn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return ExtractZCryptoTLSInfo(zconn.ConnectionState(), recordSNI), nil
}

// ExtractZCryptoTLSInfo extracts structured TLSInfo from a tolerant zcrypto/tls ConnectionState
// and runs both built-in certlint and cached WebPKI zmap/zlint/v3 compliance audits.
func ExtractZCryptoTLSInfo(cs ztls.ConnectionState, sni string) *schema.TLSInfo {
	info := &schema.TLSInfo{
		Version:     VersionName(cs.Version),
		CipherSuite: ztls.CipherSuiteName(cs.CipherSuite),
		ALPN:        cs.NegotiatedProtocol,
		SNI:         sni,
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

		sans := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses)+len(cert.EmailAddresses)+len(cert.URIs))
		sans = append(sans, cert.DNSNames...)
		for _, ip := range cert.IPAddresses {
			sans = append(sans, ip.String())
		}
		sans = append(sans, cert.EmailAddresses...)
		sans = append(sans, cert.URIs...)
		info.SANs = sans

		info.SignatureAlgorithm = cert.SignatureAlgorithm.String()
		info.KeyAlgorithm, info.KeyBits = zcryptoPublicKeyInfo(cert)
		info.NotBefore = cert.NotBefore.UTC()
		info.NotAfter = cert.NotAfter.UTC()
		info.SelfSigned = bytes.Equal(cert.RawSubject, cert.RawIssuer) &&
			cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
		// Only run stdlib verifySystemTrustDetailed and deep stdlib x509 lint checks when the LEAF
		// itself (PeerCertificates[0]) parses cleanly under stdlib x509 — never promote an intermediate CA!
		var leafStd *x509.Certificate
		if parsedLeaf, lerr := x509.ParseCertificate(cert.Raw); lerr == nil {
			leafStd = parsedLeaf
			stdChain := make([]*x509.Certificate, 0, len(cs.PeerCertificates))
			stdChain = append(stdChain, leafStd)
			for _, zc := range cs.PeerCertificates[1:] {
				if sc, perr := x509.ParseCertificate(zc.Raw); perr == nil {
					stdChain = append(stdChain, sc)
				}
			}
			verifyHost := sni
			if verifyHost == "" {
				verifyHost = cs.ServerName
			}
			info.TrustedCA, info.ChainTrusted, info.HostnameMismatch = verifySystemTrustDetailed(stdChain, verifyHost)
		}
		now := time.Now().UTC()
		info.Expired = now.After(cert.NotAfter)
		info.ExpiringDays = int(cert.NotAfter.Sub(now).Hours() / 24)

		if leafStd != nil {
			certlint.AuditCertificate(info, leafStd)
		} else {
			certlint.Audit(info)
		}
		certlint.AuditZCryptoCertificate(info, cert)
	}
	return info
}

// zcryptoPublicKeyInfo matches zcrypto's native *zrsa.PublicKey and *zx509.AugmentedECDSA
// (in addition to stdlib fallbacks) so weak legacy RSA/ECDSA keys always report exact KeyBits.
func zcryptoPublicKeyInfo(cert *zx509.Certificate) (string, int) {
	switch pub := cert.PublicKey.(type) {
	case *zrsa.PublicKey:
		if pub != nil && pub.N != nil {
			return "RSA", pub.N.BitLen()
		}
		return "RSA", 0
	case *rsa.PublicKey:
		if pub != nil && pub.N != nil {
			return "RSA", pub.N.BitLen()
		}
		return "RSA", 0
	case *zx509.AugmentedECDSA:
		if pub != nil && pub.Pub != nil && pub.Pub.Curve != nil {
			return "ECDSA", pub.Pub.Curve.Params().BitSize
		}
		return "ECDSA", 0
	case *ecdsa.PublicKey:
		if pub != nil && pub.Curve != nil {
			return "ECDSA", pub.Curve.Params().BitSize
		}
		return "ECDSA", 0
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		return cert.PublicKeyAlgorithm.String(), 0
	}
}
