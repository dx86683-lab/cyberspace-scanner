package geoip

import "testing"

func TestGeoIPLookup(t *testing.T) {
	e := NewDefaultEnricher()

	priv := e.Lookup("192.168.1.10")
	if priv == nil || !priv.IsPrivate || priv.Country != "PRIVATE" {
		t.Fatalf("expected private classification, got %+v", priv)
	}

	tc := e.Lookup("150.158.0.1")
	if tc == nil || tc.CloudProvider != "Tencent Cloud" || tc.ASN != "AS45090" {
		t.Fatalf("expected Tencent Cloud AS45090, got %+v", tc)
	}

	cf := e.Lookup("104.16.10.5")
	if cf == nil || !cf.IsCDN || cf.CloudProvider != "Cloudflare" {
		t.Fatalf("expected Cloudflare CDN, got %+v", cf)
	}
}
