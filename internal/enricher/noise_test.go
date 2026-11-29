package enricher

import (
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestClassifyInternetNoiseHoneypotsAndTags(t *testing.T) {
	cowrie := &schema.AssetRecord{
		Protocol: "ssh",
		SSH:      &schema.SSHInfo{HASSH: "b12d2871a1189eff20364cf5333619ee"},
	}
	ClassifyInternetNoise(cowrie)
	if !cowrie.IsHoneypot || cowrie.HoneypotReason == "" {
		t.Fatalf("expected Cowrie HASSH to be flagged as honeypot: %+v", cowrie)
	}

	conpot := &schema.AssetRecord{
		Protocol: "s7",
		ICS:      &schema.ICSInfo{SystemName: "Technodrome", SerialNumber: "88111222"},
	}
	ClassifyInternetNoise(conpot)
	if !conpot.IsHoneypot {
		t.Fatalf("expected Conpot default S7 PLC to be flagged as honeypot")
	}

	web := &schema.AssetRecord{
		Protocol: "https",
		HTTP:     &schema.HTTPInfo{CDN: "Cloudflare", WAF: "Cloudflare WAF", ICP: "京ICP备12345678号"},
		Geo:      &schema.GeoInfo{CloudProvider: "Tencent Cloud"},
	}
	ClassifyInternetNoise(web)
	has := func(tag string) bool {
		for _, tg := range web.Tags {
			if tg == tag {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"cdn", "waf", "has_icp", "cloud:tencent_cloud"} {
		if !has(want) {
			t.Errorf("expected tag %q in %v", want, web.Tags)
		}
	}
}
