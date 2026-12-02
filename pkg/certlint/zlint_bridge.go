package certlint

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"sync"

	zx509 "github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3"
	"github.com/zmap/zlint/v3/lint"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

const maxZLintCacheEntries = 50000

type zlintCacheEntry struct {
	fatalErrs  []string
	rfcErrs    []string
	webPKIErrs []string
	warns      []string
}

func isWebPKIPolicySource(src lint.LintSource) bool {
	switch src {
	case lint.CABFBaselineRequirements,
		lint.CABFEVGuidelines,
		lint.MozillaRootStorePolicy,
		lint.AppleRootStorePolicy,
		lint.ChromeRootStorePolicy,
		lint.RFC6960,
		lint.RFC6962:
		return true
	default:
		return false
	}
}

var (
	zlintRegOnce sync.Once
	zlintWebReg  lint.Registry

	zlintCacheMu sync.RWMutex
	zlintCache   = make(map[string]zlintCacheEntry, 1024)
)

// webPKIRegistry filters zlint's global registry once to TLS server-auth / WebPKI sources
// (RFC 5280, CABF BR, Mozilla/Apple/Chrome Root Stores), avoiding irrelevant S/MIME & Code-Signing lints.
func webPKIRegistry() lint.Registry {
	zlintRegOnce.Do(func() {
		filtered, err := lint.GlobalRegistry().Filter(lint.FilterOptions{
			IncludeSources: lint.SourceList{
				lint.RFC3279,
				lint.RFC5280,
				lint.RFC5480,
				lint.RFC5891,
				lint.RFC6960,
				lint.RFC6962,
				lint.CABFBaselineRequirements,
				lint.CABFEVGuidelines,
				lint.MozillaRootStorePolicy,
				lint.AppleRootStorePolicy,
				lint.ChromeRootStorePolicy,
			},
		})
		if err == nil && filtered != nil {
			zlintWebReg = filtered
		} else {
			zlintWebReg = lint.GlobalRegistry()
		}
	})
	return zlintWebReg
}

// AuditRawDER parses rawDER with ZMap's tolerant zcrypto/x509 parser and runs cached WebPKI
// zmap/zlint/v3 checks, merging unique error and warning lint codes into info.
func AuditRawDER(info *schema.TLSInfo, rawDER []byte) {
	if info == nil || len(rawDER) == 0 {
		return
	}
	key := info.CertSHA256
	if key == "" {
		sum := sha256.Sum256(rawDER)
		key = hex.EncodeToString(sum[:])
	}
	if cached, ok := lookupZLintCache(key); ok {
		mergeZLintFindings(info, cached)
		return
	}
	zcert, err := zx509.ParseCertificate(rawDER)
	if err != nil || zcert == nil {
		return
	}
	AuditZCryptoCertificate(info, zcert)
}

// AuditZCryptoCertificate runs filtered & cached WebPKI zmap/zlint/v3 checks on zcert.
// WebPKI CABF/Root-Store policy errors apply only to publicly-trusted certs (info.TrustedCA);
// for untrusted private/internal enterprise CAs and self-signed certs they are downgraded to warnings,
// while fatal structural errors always remain errors.
func AuditZCryptoCertificate(info *schema.TLSInfo, zcert *zx509.Certificate) {
	if info == nil || zcert == nil {
		return
	}
	key := info.CertSHA256
	if key == "" && len(zcert.Raw) > 0 {
		sum := sha256.Sum256(zcert.Raw)
		key = hex.EncodeToString(sum[:])
	}
	if key != "" {
		if cached, ok := lookupZLintCache(key); ok {
			mergeZLintFindings(info, cached)
			return
		}
	}

	reg := webPKIRegistry()
	rs := zlint.LintCertificateEx(zcert, reg)
	if rs == nil || len(rs.Results) == 0 {
		return
	}
	var entry zlintCacheEntry
	for name, res := range rs.Results {
		if res == nil {
			continue
		}
		switch res.Status {
		case lint.Fatal:
			entry.fatalErrs = append(entry.fatalErrs, name)
		case lint.Error:
			if l := reg.ByName(name); l != nil && isWebPKIPolicySource(l.Source) {
				entry.webPKIErrs = append(entry.webPKIErrs, name)
			} else {
				entry.rfcErrs = append(entry.rfcErrs, name)
			}
		case lint.Warn:
			entry.warns = append(entry.warns, name)
		}
	}
	sort.Strings(entry.fatalErrs)
	sort.Strings(entry.rfcErrs)
	sort.Strings(entry.webPKIErrs)
	sort.Strings(entry.warns)
	if key != "" {
		storeZLintCache(key, entry)
	}
	mergeZLintFindings(info, entry)
}

func mergeZLintFindings(info *schema.TLSInfo, entry zlintCacheEntry) {
	seenErr := make(map[string]bool, len(info.LintErrors)+len(entry.fatalErrs)+len(entry.rfcErrs)+len(entry.webPKIErrs))
	seenWarn := make(map[string]bool, len(info.LintWarnings)+len(entry.warns)+len(entry.webPKIErrs))
	for _, e := range info.LintErrors {
		seenErr[e] = true
	}
	for _, w := range info.LintWarnings {
		seenWarn[w] = true
	}
	addErr := func(name string) {
		if !seenErr[name] {
			seenErr[name] = true
			info.LintErrors = append(info.LintErrors, name)
		}
	}
	addWarn := func(name string) {
		if !seenWarn[name] {
			seenWarn[name] = true
			info.LintWarnings = append(info.LintWarnings, name)
		}
	}

	// Fatal X.509/ASN.1 structural errors are always errors regardless of trust chain.
	for _, name := range entry.fatalErrs {
		addErr(name)
	}
	// Core RFC 5280/3279/5480/5891 errors apply to all non-self-signed certificates.
	for _, name := range entry.rfcErrs {
		if info.SelfSigned {
			addWarn(name)
		} else {
			addErr(name)
		}
	}
	// WebPKI CABF/Root-Store/CT policy errors apply strictly to certificates chaining to a publicly-trusted WebPKI CA
	// (even if expired or probed with a mismatched hostname/IP); private/enterprise CAs and self-signed certs get warnings (PR-10).
	for _, name := range entry.webPKIErrs {
		if info.TrustedCA || info.ChainTrusted {
			addErr(name)
		} else {
			addWarn(name)
		}
	}
	for _, name := range entry.warns {
		addWarn(name)
	}
}

func lookupZLintCache(key string) (zlintCacheEntry, bool) {
	zlintCacheMu.RLock()
	e, ok := zlintCache[key]
	zlintCacheMu.RUnlock()
	return e, ok
}

func storeZLintCache(key string, entry zlintCacheEntry) {
	zlintCacheMu.Lock()
	if len(zlintCache) >= maxZLintCacheEntries {
		drop := maxZLintCacheEntries / 5
		for k := range zlintCache {
			delete(zlintCache, k)
			drop--
			if drop <= 0 {
				break
			}
		}
	}
	zlintCache[key] = entry
	zlintCacheMu.Unlock()
}
