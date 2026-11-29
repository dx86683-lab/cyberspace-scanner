package certlint

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

var cabf398EffectiveDate = time.Date(2020, 9, 1, 0, 0, 0, 0, time.UTC)

// Audit runs Web PKI / RFC 5280 / CABForum compliance checks against TLSInfo (ZLint-style).
func Audit(info *schema.TLSInfo) {
	AuditCertificate(info, nil)
}

// AuditCertificate runs 25+ pure-Go RFC 5280 / CABForum / Mozilla compliance checks.
// When leaf (*x509.Certificate) is provided during probing, deep ASN.1/KeyUsage/EKU/Serial/Curve
// checks are also evaluated directly on the X.509 structure.
func AuditCertificate(info *schema.TLSInfo, leaf *x509.Certificate) {
	if info == nil {
		return
	}
	seenErr := make(map[string]bool)
	seenWarn := make(map[string]bool)
	for _, e := range info.LintErrors {
		seenErr[e] = true
	}
	for _, w := range info.LintWarnings {
		seenWarn[w] = true
	}
	addErr := func(code string) {
		if !seenErr[code] {
			seenErr[code] = true
			info.LintErrors = append(info.LintErrors, code)
		}
	}
	addWarn := func(code string) {
		if !seenWarn[code] {
			seenWarn[code] = true
			info.LintWarnings = append(info.LintWarnings, code)
		}
	}

	// 1. Protocol & cipher hygiene
	if info.Version == "SSL 3.0" || info.Version == "TLS 1.0" || info.Version == "TLS 1.1" {
		addErr("e_tls_deprecated_version:" + info.Version)
	}
	csUpper := strings.ToUpper(info.CipherSuite)
	if strings.Contains(csUpper, "RC4") || strings.Contains(csUpper, "3DES") ||
		strings.Contains(csUpper, "NULL") || strings.Contains(csUpper, "EXPORT") ||
		strings.Contains(csUpper, "_DES_") || strings.Contains(csUpper, "ANON") {
		addErr("e_tls_weak_cipher:" + info.CipherSuite)
	}

	// 2. Cryptographic key & signature strength
	if info.KeyAlgorithm == "RSA" && info.KeyBits > 0 && info.KeyBits < 2048 {
		addErr("e_cert_weak_rsa_key")
	}
	if info.KeyAlgorithm == "ECDSA" && info.KeyBits > 0 && info.KeyBits < 256 {
		addErr("e_cert_weak_ecdsa_key")
	}
	sigLower := strings.ToLower(info.SignatureAlgorithm)
	if strings.Contains(sigLower, "md2") || strings.Contains(sigLower, "md5") || strings.Contains(sigLower, "sha1") {
		addErr("e_cert_weak_sig_alg:" + info.SignatureAlgorithm)
	}

	// 3. X.509 validity & CABForum BR checks (computed cleanly against current UTC time)
	now := time.Now().UTC()
	if !info.NotBefore.IsZero() && now.Before(info.NotBefore) {
		addErr("e_cert_not_yet_valid")
	}
	isExpired := info.Expired
	if !info.NotAfter.IsZero() && now.After(info.NotAfter) {
		isExpired = true
		info.Expired = true
	}
	if isExpired {
		addErr("e_cert_expired")
	} else if !info.NotAfter.IsZero() {
		days := int(info.NotAfter.Sub(now).Hours() / 24)
		info.ExpiringDays = days
		if days >= 0 && days <= 30 {
			addWarn("w_cert_expiring_within_30d")
		}
	}
	// CABF BR 398-day max validity applies only to publicly-issued leaf certs issued on/after 2020-09-01.
	if !info.NotBefore.IsZero() && !info.NotAfter.IsZero() && !info.IsCA && !info.SelfSigned {
		if !info.NotBefore.Before(cabf398EffectiveDate) && info.NotAfter.Sub(info.NotBefore) > 398*24*time.Hour {
			addWarn("w_cabf_validity_gt_398d")
		}
	}

	// 4. Trust, CA Flag & Subject Alternative Name checks
	if info.IsCA && !info.SelfSigned {
		addErr("e_rfc5280_leaf_cert_is_ca")
	}
	if info.SelfSigned {
		addWarn("w_cert_self_signed")
	}
	if len(info.SANs) == 0 && info.Subject != "" {
		addWarn("w_rfc2818_missing_san")
	}
	if isLocalhostCN(info.Subject) {
		addWarn("w_cert_localhost_cn")
	}
	for _, san := range info.SANs {
		// Standard single-label wildcard (*.example.com) is valid; only flag malformed wildcards (*.*.x, foo*.x, *).
		if strings.Contains(san, "*") {
			if !strings.HasPrefix(san, "*.") || strings.Count(san, "*") > 1 || strings.Count(san, ".") < 2 {
				addErr("e_rfc6125_malformed_wildcard_san")
				break
			}
		}
	}

	// 5. Deep ASN.1 / X.509 Certificate Lints when *x509.Certificate is available (ZLint-inspired)
	if leaf != nil {
		if leaf.Version < 3 {
			addWarn("w_rfc5280_cert_version_lt_3")
		}
		if leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 {
			addErr("e_rfc5280_serial_number_not_positive")
		} else if len(leaf.SerialNumber.Bytes()) > 20 {
			addErr("e_rfc5280_serial_number_gt_20_octets")
		}
		if len(leaf.Subject.CommonName) > 64 {
			addErr("e_rfc5280_cn_gt_64_chars")
		}
		if leaf.NotAfter.Before(leaf.NotBefore) {
			addErr("e_rfc5280_not_after_before_not_before")
		}
		if !leaf.IsCA {
			if (leaf.KeyUsage & x509.KeyUsageCertSign) != 0 {
				addErr("e_rfc5280_leaf_key_usage_cert_sign")
			}
			if (leaf.KeyUsage & x509.KeyUsageCRLSign) != 0 {
				addErr("e_rfc5280_leaf_key_usage_crl_sign")
			}
			if len(leaf.ExtKeyUsage) > 0 {
				hasServerAuth := false
				for _, eku := range leaf.ExtKeyUsage {
					if eku == x509.ExtKeyUsageServerAuth || eku == x509.ExtKeyUsageAny {
						hasServerAuth = true
						break
					}
				}
				if !hasServerAuth {
					addWarn("w_cabf_missing_eku_server_auth")
				}
			}
		}
		if pub, ok := leaf.PublicKey.(*rsa.PublicKey); ok {
			if pub.E < 3 || pub.E%2 == 0 {
				addErr("e_cabf_rsa_invalid_exponent")
			} else if pub.E < 65537 {
				addWarn("w_cabf_rsa_small_exponent")
			}
		}
		if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); ok {
			if pub.Curve != elliptic.P256() && pub.Curve != elliptic.P384() && pub.Curve != elliptic.P521() {
				addErr("e_cabf_ecdsa_unsupported_curve")
			}
		}
		if !leaf.IsCA && !info.SelfSigned && len(leaf.OCSPServer) == 0 && len(leaf.CRLDistributionPoints) == 0 {
			addWarn("w_cabf_missing_revocation_info")
		}
	}
}

func isLocalhostCN(subject string) bool {
	for _, part := range strings.Split(subject, ",") {
		p := strings.TrimSpace(part)
		if len(p) >= 3 && strings.EqualFold(p[:3], "CN=") {
			cn := strings.TrimSpace(p[3:])
			if strings.EqualFold(cn, "localhost") || strings.EqualFold(cn, "localhost.localdomain") {
				return true
			}
		}
	}
	return false
}
