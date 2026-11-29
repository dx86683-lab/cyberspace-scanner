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
	errs  []string
	warns []string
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
		mergeZLintFindings(info, cached.errs, cached.warns)
		return
	}
	zcert, err := zx509.ParseCertificate(rawDER)
	if err != nil || zcert == nil {
		return
	}
	AuditZCryptoCertificate(info, zcert)
}

// AuditZCryptoCertificate runs filtered & cached WebPKI zmap/zlint/v3 checks on zcert.
// For self-signed internal/device certificates, WebPKI CABF/Root-Store errors are downgraded to warnings
// so internal self-signed certs do not flood high-severity compliance alerts.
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
			mergeZLintFindings(info, cached.errs, cached.warns)
			return
		}
	}

	rs := zlint.LintCertificateEx(zcert, webPKIRegistry())
	if rs == nil || len(rs.Results) == 0 {
		return
	}
	var errs, warns []string
	for name, res := range rs.Results {
		if res == nil {
			continue
		}
		switch res.Status {
		case lint.Error, lint.Fatal:
			errs = append(errs, name)
		case lint.Warn:
			warns = append(warns, name)
		}
	}
	sort.Strings(errs)
	sort.Strings(warns)
	if key != "" {
		storeZLintCache(key, zlintCacheEntry{errs: errs, warns: warns})
	}
	mergeZLintFindings(info, errs, warns)
}

func mergeZLintFindings(info *schema.TLSInfo, errs, warns []string) {
	seenErr := make(map[string]bool, len(info.LintErrors)+len(errs))
	seenWarn := make(map[string]bool, len(info.LintWarnings)+len(warns))
	for _, e := range info.LintErrors {
		seenErr[e] = true
	}
	for _, w := range info.LintWarnings {
		seenWarn[w] = true
	}
	for _, name := range errs {
		// Self-signed certs are not publicly issued WebPKI certs; keep RFC/CABF findings as warnings.
		if info.SelfSigned {
			if !seenWarn[name] {
				seenWarn[name] = true
				info.LintWarnings = append(info.LintWarnings, name)
			}
		} else if !seenErr[name] {
			seenErr[name] = true
			info.LintErrors = append(info.LintErrors, name)
		}
	}
	for _, name := range warns {
		if !seenWarn[name] {
			seenWarn[name] = true
			info.LintWarnings = append(info.LintWarnings, name)
		}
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
