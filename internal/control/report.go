package control

import (
	"fmt"
	"html"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/query"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// ComplianceReport summarizes Enterprise ASM exposure, CVE risk posture, and TLS/X.509 compliance.
type ComplianceReport struct {
	GeneratedAt    time.Time            `json:"generated_at"`
	Query          string               `json:"query,omitempty"`
	TotalAssets    int                  `json:"total_assets"`
	UniqueHosts    int                  `json:"unique_hosts"`
	RiskBreakdown  map[string]int       `json:"risk_breakdown"`
	TopProducts    []NamedCount         `json:"top_products"`
	TopCVEs        []NamedCount         `json:"top_cves"`
	TopTLSLintErrs []NamedCount         `json:"top_tls_lint_errors"`
	CloudProviders []NamedCount         `json:"cloud_providers"`
	HighRiskAssets []schema.AssetRecord `json:"high_risk_assets"`
}

// NamedCount is a sorted key/count pair for executive reports.
type NamedCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// BuildComplianceReport computes a deterministic executive exposure & compliance summary over assets.
func BuildComplianceReport(q string, assets []schema.AssetRecord) ComplianceReport {
	hostSet := make(map[string]bool)
	riskMap := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	prodMap := make(map[string]int)
	cveMap := make(map[string]int)
	lintMap := make(map[string]int)
	cloudMap := make(map[string]int)
	var highRisk []schema.AssetRecord

	for i := range assets {
		a := &assets[i]
		hostSet[a.IP] = true
		lvl := "info"
		if a.Risk != nil && a.Risk.Level != "" {
			lvl = a.Risk.Level
			if a.Risk.Score >= 60 {
				highRisk = append(highRisk, *a)
			}
		}
		riskMap[lvl]++
		for _, fp := range a.Fingerprints {
			if fp.Product != "" {
				prodMap[fp.Product]++
			}
		}
		for _, v := range a.Vulns {
			cveMap[v.CVE]++
		}
		if a.TLS != nil {
			for _, e := range a.TLS.LintErrors {
				lintMap[e]++
			}
		}
		if a.Geo != nil && a.Geo.CloudProvider != "" {
			cloudMap[a.Geo.CloudProvider]++
		}
	}

	sort.Slice(highRisk, func(i, j int) bool {
		si, sj := 0, 0
		if highRisk[i].Risk != nil {
			si = highRisk[i].Risk.Score
		}
		if highRisk[j].Risk != nil {
			sj = highRisk[j].Risk.Score
		}
		return si > sj
	})
	if len(highRisk) > 100 {
		highRisk = highRisk[:100]
	}

	return ComplianceReport{
		GeneratedAt:    time.Now().UTC(),
		Query:          q,
		TotalAssets:    len(assets),
		UniqueHosts:    len(hostSet),
		RiskBreakdown:  riskMap,
		TopProducts:    topNamedCounts(prodMap, 15),
		TopCVEs:        topNamedCounts(cveMap, 15),
		TopTLSLintErrs: topNamedCounts(lintMap, 15),
		CloudProviders: topNamedCounts(cloudMap, 10),
		HighRiskAssets: highRisk,
	}
}

func topNamedCounts(m map[string]int, max int) []NamedCount {
	list := make([]NamedCount, 0, len(m))
	for k, v := range m {
		list = append(list, NamedCount{Name: k, Count: v})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Count != list[j].Count {
			return list[i].Count > list[j].Count
		}
		return list[i].Name < list[j].Name
	})
	if len(list) > max {
		list = list[:max]
	}
	return list
}

func (s *SearchServer) handleReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	q, err := extractQueryParam(r)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	expr, err := query.Parse(q)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	tenant := tenantFromRequest(r)
	var matched []schema.AssetRecord
	if s.os != nil {
		_, res, serr := s.os.SearchForTenant(r.Context(), expr, tenant, 1, 5000)
		if serr != nil {
			writeJSONStatus(w, http.StatusBadGateway, map[string]any{"error": serr.Error()})
			return
		}
		matched = res
	} else {
		assets := s.snapshotAssetsForTenant(tenant)
		for i := range assets {
			if expr.Eval(&assets[i]) {
				matched = append(matched, assets[i])
			}
		}
	}

	rep := BuildComplianceReport(q, matched)
	if strings.EqualFold(r.URL.Query().Get("format"), "json") {
		writeJSON(w, rep)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `inline; filename="cyberspace_asm_report.html"`)
	_, _ = w.Write([]byte(renderComplianceReportHTML(rep)))
}

func renderComplianceReportHTML(rep ComplianceReport) string {
	var sb strings.Builder
	sb.WriteString(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Cyberspace ASM Compliance Report</title><style>body{font-family:system-ui,-apple-system,sans-serif;max-width:1100px;margin:24px auto;padding:0 16px;color:#111827;background:#f9fafb}h1,h2{color:#0f172a}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:16px 0}.card{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:14px}.num{font-size:26px;font-weight:700}.crit{color:#b91c1c}.high{color:#c2410c}table{width:100%;border-collapse:collapse;background:#fff;margin:12px 0 24px;font-size:13px}th,td{border:1px solid #e5e7eb;padding:8px 10px;text-align:left}th{background:#f3f4f6}</style></head><body>`)
	fmt.Fprintf(&sb, "<h1>Cyberspace ASM Exposure &amp; Compliance Report</h1><p>Generated: %s | Scope Query: <code>%s</code></p>",
		html.EscapeString(rep.GeneratedAt.Format(time.RFC3339)), html.EscapeString(rep.Query))
	fmt.Fprintf(&sb, `<div class="cards"><div class="card"><div>Total Assets</div><div class="num">%d</div></div><div class="card"><div>Unique Hosts</div><div class="num">%d</div></div><div class="card"><div>Critical Risk</div><div class="num crit">%d</div></div><div class="card"><div>High Risk</div><div class="num high">%d</div></div><div class="card"><div>Medium Risk</div><div class="num">%d</div></div></div>`,
		rep.TotalAssets, rep.UniqueHosts, rep.RiskBreakdown["critical"], rep.RiskBreakdown["high"], rep.RiskBreakdown["medium"])

	writeCountTable := func(title string, items []NamedCount) {
		fmt.Fprintf(&sb, "<h2>%s</h2><table><thead><tr><th>Item</th><th>Count</th></tr></thead><tbody>", html.EscapeString(title))
		for _, it := range items {
			fmt.Fprintf(&sb, "<tr><td>%s</td><td>%d</td></tr>", html.EscapeString(it.Name), it.Count)
		}
		if len(items) == 0 {
			sb.WriteString("<tr><td colspan='2'>None</td></tr>")
		}
		sb.WriteString("</tbody></table>")
	}
	writeCountTable("Top CVEs", rep.TopCVEs)
	writeCountTable("Top TLS / X.509 ZLint Compliance Errors", rep.TopTLSLintErrs)
	writeCountTable("Top Products", rep.TopProducts)

	sb.WriteString("<h2>High &amp; Critical Risk Assets</h2><table><thead><tr><th>Endpoint</th><th>Protocol</th><th>Risk</th><th>Findings</th><th>CVEs</th></tr></thead><tbody>")
	for _, a := range rep.HighRiskAssets {
		var cves []string
		for _, v := range a.Vulns {
			cves = append(cves, v.CVE)
		}
		findings := ""
		lvl, score := "info", 0
		if a.Risk != nil {
			lvl, score = a.Risk.Level, a.Risk.Score
			findings = strings.Join(a.Risk.Findings, ", ")
		}
		fmt.Fprintf(&sb, "<tr><td>%s</td><td>%s</td><td>%s (%d)</td><td>%s</td><td>%s</td></tr>",
			html.EscapeString(net.JoinHostPort(a.IP, strconv.Itoa(int(a.Port)))), html.EscapeString(a.Protocol), html.EscapeString(lvl), score,
			html.EscapeString(findings), html.EscapeString(strings.Join(cves, ", ")))
	}
	if len(rep.HighRiskAssets) == 0 {
		sb.WriteString("<tr><td colspan='5'>No high or critical risk assets found.</td></tr>")
	}
	sb.WriteString("</tbody></table></body></html>")
	return sb.String()
}
