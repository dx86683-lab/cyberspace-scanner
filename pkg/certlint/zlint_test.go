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
