package certlint

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func hasCode(list []string, prefix string) bool {
	for _, s := range list {
		if s == prefix || strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

func TestAuditCertificateDeepLints(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		Version:      3,
		SerialNumber: big.NewInt(0), // RFC 5280 violation: not positive
		Subject: pkix.Name{
			CommonName: strings.Repeat("a", 70), // > 64 chars
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(500 * 24 * time.Hour), // > 398d
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, // missing ServerAuth
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	info := &schema.TLSInfo{
		Version:            "TLS 1.0",
		CipherSuite:        "TLS_RSA_WITH_RC4_128_SHA",
		KeyAlgorithm:       "ECDSA",
		KeyBits:            224,
		SignatureAlgorithm: "SHA1WithRSA",
		Subject:            "CN=localhost",
		NotBefore:          tmpl.NotBefore,
		NotAfter:           tmpl.NotAfter,
		SANs:               []string{"*.*.example.com"},
	}
	// Populate PublicKey directly on template struct for unit testing AuditCertificate.
	tmpl.PublicKey = &priv.PublicKey
	AuditCertificate(info, tmpl)

	wantErrors := []string{
		"e_tls_deprecated_version:TLS 1.0",
		"e_tls_weak_cipher:",
		"e_cert_weak_ecdsa_key",
		"e_cert_weak_sig_alg:",
		"e_rfc6125_malformed_wildcard_san",
		"e_rfc5280_serial_number_not_positive",
		"e_rfc5280_cn_gt_64_chars",
		"e_rfc5280_leaf_key_usage_cert_sign",
		"e_rfc5280_leaf_key_usage_crl_sign",
		"e_cabf_ecdsa_unsupported_curve",
	}
	for _, code := range wantErrors {
		if !hasCode(info.LintErrors, code) {
			t.Errorf("expected lint error %q, got %v", code, info.LintErrors)
		}
	}
	wantWarnings := []string{
		"w_cabf_validity_gt_398d",
		"w_cert_localhost_cn",
		"w_cabf_missing_eku_server_auth",
		"w_cabf_missing_revocation_info",
	}
	for _, code := range wantWarnings {
		if !hasCode(info.LintWarnings, code) {
			t.Errorf("expected lint warning %q, got %v", code, info.LintWarnings)
		}
	}
}

func TestAuditValidWildcardAndPre2020Cert(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa keygen: %v", err)
	}
	leaf := &x509.Certificate{
		Version:               3,
		SerialNumber:          big.NewInt(12345),
		Subject:               pkix.Name{CommonName: "www.example.com"},
		NotBefore:             time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Now().UTC().Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		OCSPServer:            []string{"http://ocsp.example.com"},
		BasicConstraintsValid: true,
		PublicKey:             &priv.PublicKey,
	}
	info := &schema.TLSInfo{
		Version:            "TLS 1.3",
		CipherSuite:        "TLS_AES_256_GCM_SHA384",
		KeyAlgorithm:       "RSA",
		KeyBits:            2048,
		SignatureAlgorithm: "SHA256-RSA",
		Subject:            "CN=www.example.com,O=NotLocalhost Inc",
		NotBefore:          leaf.NotBefore,
		NotAfter:           leaf.NotAfter,
		SANs:               []string{"*.example.com", "example.com"},
	}
	AuditCertificate(info, leaf)
	if len(info.LintErrors) != 0 {
		t.Fatalf("expected 0 errors for valid cert, got %v", info.LintErrors)
	}
	if hasCode(info.LintWarnings, "w_cabf_validity_gt_398d") {
		t.Fatalf("pre-2020-09-01 cert should not trigger 398d warning: %v", info.LintWarnings)
	}
	if hasCode(info.LintWarnings, "w_cert_localhost_cn") {
		t.Fatalf("non-localhost CN should not trigger localhost warning: %v", info.LintWarnings)
	}
}
