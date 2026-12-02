package certlint

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestAuditRawDERZLintV3Integration(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	// Deliberately non-CABF leaf cert (missing SAN, missing KeyUsage, validity > 398d, no Org/Country)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "test.invalid"},
		NotBefore:             time.Now().UTC().Add(-24 * time.Hour),
		NotAfter:              time.Now().UTC().Add(800 * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	info := &schema.TLSInfo{}
	AuditRawDER(info, der)
	if len(info.LintErrors) == 0 {
		t.Fatalf("expected zmap/zlint/v3 to report RFC/CABF errors on malformed leaf cert, got none (warnings=%v)", info.LintWarnings)
	}
}

func TestPrivateEnterpriseCADowngradesWebPKIErrorsToWarnings(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca keygen: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Internal Corp Root CA", Organization: []string{"Corp"}},
		SubjectKeyId:          []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
		NotBefore:             time.Now().UTC().Add(-24 * time.Hour),
		NotAfter:              time.Now().UTC().Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf keygen: %v", err)
	}
	// RFC 5280 compliant internal leaf cert, but missing public WebPKI CABF fields (AIA/OCSP/CT/398d).
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(200),
		Subject:               pkix.Name{CommonName: "app.internal.corp"},
		DNSNames:              []string{"app.internal.corp"},
		NotBefore:             time.Now().UTC().Add(-24 * time.Hour),
		NotAfter:              time.Now().UTC().Add(800 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	der, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	// Private CA: SelfSigned=false, TrustedCA=false -> WebPKI CABF errors must downgrade to LintWarnings.
	privInfo := &schema.TLSInfo{SelfSigned: false, TrustedCA: false}
	AuditRawDER(privInfo, der)
	if len(privInfo.LintErrors) != 0 {
		t.Fatalf("expected 0 LintErrors on RFC5280-valid private CA leaf, got errors=%v warnings=%v", privInfo.LintErrors, privInfo.LintWarnings)
	}
	if len(privInfo.LintWarnings) == 0 {
		t.Fatalf("expected downgraded CABF/WebPKI LintWarnings on private CA leaf, got none")
	}

	// Same cert if marked TrustedCA=true MUST report CABF WebPKI LintErrors.
	pubInfo := &schema.TLSInfo{SelfSigned: false, TrustedCA: true}
	AuditRawDER(pubInfo, der)
	if len(pubInfo.LintErrors) == 0 {
		t.Fatalf("expected CABF WebPKI LintErrors when TrustedCA=true, got none (warnings=%v)", pubInfo.LintWarnings)
	}
}
