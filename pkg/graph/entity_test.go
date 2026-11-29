package graph

import (
	"fmt"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestEntityGraphIDFAndSuperNodeSuppression(t *testing.T) {
	var assets []schema.AssetRecord
	// 2 distinct IPs sharing same ICP + SPKI -> MUST cluster into one entity.
	assets = append(assets,
		schema.AssetRecord{
			IP: "203.0.113.10", Port: 443, Transport: "tcp", Protocol: "https",
			HTTP: &schema.HTTPInfo{ICP: "京ICP备20260001号", FaviconHash: "111222333"},
			TLS:  &schema.TLSInfo{SPKISHA256: "deadbeef01", SANs: []string{"api.acme-corp.org", "cdn.cloudflare.net"}},
		},
		schema.AssetRecord{
			IP: "203.0.113.20", Port: 8443, Transport: "tcp", Protocol: "https",
			TLS: &schema.TLSInfo{SPKISHA256: "deadbeef01", SANs: []string{"portal.acme-corp.org"}},
		},
	)

	// 60 unrelated hosts sharing ONLY a default generic icon_hash AND cloudflare.net SAN ->
	// MUST NOT collapse into a giant cluster due to super-node & CDN suffix suppression!
	for i := 0; i < 60; i++ {
		assets = append(assets, schema.AssetRecord{
			IP: fmt.Sprintf("198.51.100.%d", i+1), Port: 443, Transport: "tcp", Protocol: "https",
			HTTP: &schema.HTTPInfo{FaviconHash: "default-nginx-icon"},
			TLS:  &schema.TLSInfo{SANs: []string{fmt.Sprintf("tenant%d.cloudflare.net", i)}},
		})
	}

	g := BuildEntityGraph(assets)
	piv := g.PivotByIP("203.0.113.10")
	if piv.Cluster == nil || piv.Cluster.Size != 2 || len(piv.Cluster.UniqueIPs) != 2 {
		t.Fatalf("expected 2-asset ACME cluster across 2 IPs, got %+v", piv)
	}

	// Verify none of the 60 generic-icon hosts got merged together.
	genPiv := g.PivotByIP("198.51.100.1")
	if genPiv.Cluster == nil || genPiv.Cluster.Size != 1 {
		t.Fatalf("expected super-node suppression to keep generic host isolated (size 1), got size=%d", genPiv.Cluster.Size)
	}

	// Verify pivot by SPKI attribute returns the ACME cluster.
	spkiPiv := g.PivotByAttr("spki:deadbeef01")
	if spkiPiv.EntityID != piv.EntityID {
		t.Fatalf("expected SPKI pivot entity %q == %q", spkiPiv.EntityID, piv.EntityID)
	}
}
