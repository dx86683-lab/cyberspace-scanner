package storage

import (
	"fmt"
	"sort"
	"strings"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// FieldChange captures a single security-relevant field delta between two scans of the same asset.
type FieldChange struct {
	Field string `json:"field"`
	Old   string `json:"old,omitempty"`
	New   string `json:"new,omitempty"`
}

// DiffAssets computes deterministic, human- and machine-readable field-level changes between prev and curr.
func DiffAssets(prev, curr *schema.AssetRecord) []FieldChange {
	if prev == nil || curr == nil {
		return nil
	}
	var diffs []FieldChange
	add := func(field, oldVal, newVal string) {
		if oldVal != newVal {
			diffs = append(diffs, FieldChange{Field: field, Old: oldVal, New: newVal})
		}
	}

	add("protocol", prev.Protocol, curr.Protocol)
	add("sni", prev.SNI, curr.SNI)

	var pTitle, cTitle, pSrv, cSrv, pFav, cFav, pICP, cICP string
	var pStatus, cStatus int
	if prev.HTTP != nil {
		pStatus, pTitle, pSrv, pFav, pICP = prev.HTTP.StatusCode, prev.HTTP.Title, prev.HTTP.Server, prev.HTTP.FaviconHash, prev.HTTP.ICP
	}
	if curr.HTTP != nil {
		cStatus, cTitle, cSrv, cFav, cICP = curr.HTTP.StatusCode, curr.HTTP.Title, curr.HTTP.Server, curr.HTTP.FaviconHash, curr.HTTP.ICP
	}
	if pStatus != cStatus {
		add("http.status_code", fmt.Sprintf("%d", pStatus), fmt.Sprintf("%d", cStatus))
	}
	add("http.title", pTitle, cTitle)
	add("http.server", pSrv, cSrv)
	add("http.favicon_hash", pFav, cFav)
	add("http.icp", pICP, cICP)

	var pVer, cVer, pCert, cCert, pJARM, cJARM, pJA4S, cJA4S string
	if prev.TLS != nil {
		pVer, pCert, pJARM, pJA4S = prev.TLS.Version, prev.TLS.CertSHA256, prev.TLS.JARM, prev.TLS.JA4S
	}
	if curr.TLS != nil {
		cVer, cCert, cJARM, cJA4S = curr.TLS.Version, curr.TLS.CertSHA256, curr.TLS.JARM, curr.TLS.JA4S
	}
	add("tls.version", pVer, cVer)
	add("tls.cert_sha256", pCert, cCert)
	add("tls.jarm", pJARM, cJARM)
	add("tls.ja4s", pJA4S, cJA4S)

	var pHASSH, cHASSH string
	if prev.SSH != nil {
		pHASSH = prev.SSH.HASSH
	}
	if curr.SSH != nil {
		cHASSH = curr.SSH.HASSH
	}
	add("ssh.hassh", pHASSH, cHASSH)

	// Fingerprints delta
	pFPs := formatFPSet(prev.Fingerprints)
	cFPs := formatFPSet(curr.Fingerprints)
	add("fingerprints", pFPs, cFPs)

	// CVEs delta
	pCVEs := formatCVESet(prev.Vulns)
	cCVEs := formatCVESet(curr.Vulns)
	add("vulns", pCVEs, cCVEs)

	// Risk score/level delta
	pRisk, cRisk := "", ""
	if prev.Risk != nil {
		pRisk = fmt.Sprintf("%s(%d)", prev.Risk.Level, prev.Risk.Score)
	}
	if curr.Risk != nil {
		cRisk = fmt.Sprintf("%s(%d)", curr.Risk.Level, curr.Risk.Score)
	}
	add("risk", pRisk, cRisk)

	return diffs
}

// FormatDiffSummary renders field-level diffs into a concise single-line detail string for events.
func FormatDiffSummary(diffs []FieldChange) string {
	if len(diffs) == 0 {
		return ""
	}
	parts := make([]string, 0, len(diffs))
	for _, d := range diffs {
		oldV := truncateStr(d.Old, 48)
		newV := truncateStr(d.New, 48)
		parts = append(parts, fmt.Sprintf("%s: %q -> %q", d.Field, oldV, newV))
	}
	return strings.Join(parts, "; ")
}

func formatFPSet(fps []schema.FingerprintMatch) string {
	if len(fps) == 0 {
		return ""
	}
	items := make([]string, 0, len(fps))
	for _, f := range fps {
		if f.Version != "" {
			items = append(items, f.Product+"@"+f.Version)
		} else {
			items = append(items, f.Product)
		}
	}
	sort.Strings(items)
	return strings.Join(items, ",")
}

func formatCVESet(vulns []schema.VulnMatch) string {
	if len(vulns) == 0 {
		return ""
	}
	items := make([]string, 0, len(vulns))
	for _, v := range vulns {
		items = append(items, v.CVE)
	}
	sort.Strings(items)
	return strings.Join(items, ",")
}
