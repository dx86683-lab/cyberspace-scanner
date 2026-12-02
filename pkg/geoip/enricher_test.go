package geoip

import "testing"

func TestGeoIPLookup(t *testing.T) {
	e := NewDefaultEnricher()

	priv := e.Lookup("192.168.1.10")
	if priv == nil || !priv.IsPrivate || priv.Country != "PRIVATE" || priv.Location != nil {
		t.Fatalf("expected private classification without coordinates, got %+v", priv)
	}
	if e.HasCityMMDB() {
		t.Fatal("expected HasCityMMDB to be false without City MMDB loaded")
	}

	tc := e.Lookup("150.158.0.1")
	if tc == nil || tc.CloudProvider != "Tencent Cloud" || tc.ASN != "AS45090" {
		t.Fatalf("expected Tencent Cloud AS45090, got %+v", tc)
	}

	cf := e.Lookup("104.16.10.5")
	if cf == nil || !cf.IsCDN || cf.CloudProvider != "Cloudflare" {
		t.Fatalf("expected Cloudflare CDN, got %+v", cf)
	}

	// Verify MMDB database_type classification prevents loading ASN databases as City coordinate sources.
	if !isCityDatabaseType("GeoLite2-City") || !isCityDatabaseType("GeoIP2-City") || !isCityDatabaseType("DBIP-City-Lite") {
		t.Fatal("expected City database types to be accepted")
	}
	if isCityDatabaseType("GeoLite2-ASN") || isCityDatabaseType("GeoLite2-Country") || isCityDatabaseType("") {
		t.Fatal("expected ASN/Country/empty database types to be rejected as City sources")
	}
	if !isASNDatabaseType("GeoLite2-ASN") || isASNDatabaseType("GeoLite2-City") {
		t.Fatal("unexpected isASNDatabaseType classification")
	}
}
