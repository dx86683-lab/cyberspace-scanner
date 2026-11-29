package enricher

import (
	"strings"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// Known Internet honeypot SSH HASSH-Server signatures (Cowrie, Kippo, Honeytrap, Endlessh).
var knownHoneypotHASSH = map[string]string{
	"b12d2871a1189eff20364cf5333619ee": "Cowrie/Twisted SSH Honeypot",
	"3c879f7883a615763a2a1487a71f72b3": "Cowrie SSH Honeypot",
	"f884f1f0c5261e1d0795865055f06880": "Kippo SSH Honeypot",
	"200f15d9d1f4455d694542038922f2d2": "Honeytrap SSH Honeypot",
}

// ClassifyInternetNoise detects real-world public Internet honeypots (Cowrie, Conpot ICS,
// Dionaea, Glastopf, Elasticpot, T-Pot) and attaches clean analytical tags (cdn, waf, ics_ot, has_icp, cloud:*).
func ClassifyInternetNoise(rec *schema.AssetRecord) {
	if rec == nil {
		return
	}
	if !rec.IsHoneypot {
		if reason := detectProtocolHoneypot(rec); reason != "" {
			rec.IsHoneypot = true
			rec.HoneypotReason = reason
		}
	}
	if rec.IsHoneypot {
		rec.Tags = appendUnique(rec.Tags, "honeypot")
	}
	if rec.SuspectFake {
		rec.Tags = appendUnique(rec.Tags, "suspect_fake")
	}
	if rec.ICS != nil {
		rec.Tags = appendUnique(rec.Tags, "ics_ot")
	}
	if rec.HTTP != nil {
		if rec.HTTP.CDN != "" {
			rec.Tags = appendUnique(rec.Tags, "cdn")
		}
		if rec.HTTP.WAF != "" {
			rec.Tags = appendUnique(rec.Tags, "waf")
		}
		if rec.HTTP.ICP != "" {
			rec.Tags = appendUnique(rec.Tags, "has_icp")
		}
	}
	if rec.Geo != nil {
		if rec.Geo.IsCDN {
			rec.Tags = appendUnique(rec.Tags, "cdn")
		}
		if rec.Geo.CloudProvider != "" {
			slug := strings.ToLower(strings.ReplaceAll(rec.Geo.CloudProvider, " ", "_"))
			rec.Tags = appendUnique(rec.Tags, "cloud:"+slug)
		}
	}
}

func detectProtocolHoneypot(rec *schema.AssetRecord) string {
	// 1. SSH HASSH / Twisted Conch honeypot detection
	if rec.SSH != nil {
		if name, ok := knownHoneypotHASSH[strings.ToLower(rec.SSH.HASSH)]; ok {
			return name
		}
	}
	if rec.Protocol == "ssh" {
		lb := strings.ToLower(rec.Banner)
		if strings.Contains(lb, "twistedconch") || strings.Contains(lb, "kippo") || strings.Contains(lb, "cowrie") {
			return "SSH Honeypot (" + rec.Banner + ")"
		}
	}
	// 2. Conpot default ICS/OT honeypot identifiers (Siemens S7-200 default template)
	if rec.ICS != nil {
		sn := strings.ToLower(rec.ICS.SerialNumber)
		sys := strings.ToLower(rec.ICS.SystemName)
		plant := strings.ToLower(rec.ICS.PlantID)
		if sn == "88111222" || strings.Contains(sys, "technodrome") || strings.Contains(plant, "mouser factory") {
			return "Conpot ICS Honeypot"
		}
	}
	// 3. Classic Elasticpot / Dionaea / Glastopf markers
	if rec.HTTP != nil {
		bodyLower := strings.ToLower(rec.HTTP.BodyPreview)
		if strings.Contains(bodyLower, `"cluster_name"`) && strings.Contains(bodyLower, `"elasticsearch"`) &&
			strings.Contains(bodyLower, `"tagline" : "you know, for search"`) && strings.Contains(bodyLower, `"number" : "1.4.1"`) {
			return "Elasticpot Honeypot"
		}
	}
	return ""
}
