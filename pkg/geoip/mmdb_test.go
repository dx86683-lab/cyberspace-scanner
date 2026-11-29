package geoip

import (
	"os"
	"testing"
)

func TestRealMaxMindMMDBIfPresent(t *testing.T) {
	cityPath := os.Getenv("GEOIP_CITY_MMDB")
	asnPath := os.Getenv("GEOIP_ASN_MMDB")
	if cityPath == "" {
		t.Skip("GEOIP_CITY_MMDB not set in CI environment")
	}
	if _, err := os.Stat(cityPath); err != nil {
		t.Skip("real GeoLite2-City.mmdb not present in CI environment")
	}

	e := NewDefaultEnricher()
	if err := e.LoadCityMMDB(cityPath); err != nil {
		t.Fatalf("LoadCityMMDB: %v", err)
	}
	if asnPath != "" {
		if _, err := os.Stat(asnPath); err == nil {
			if err := e.LoadASNMMDB(asnPath); err != nil {
				t.Fatalf("LoadASNMMDB: %v", err)
			}
		}
	}

	// Verify real binary MMDB lookup on well-known public DNS IPs (1.1.1.1 and 8.8.8.8)
	cf := e.Lookup("1.1.1.1")
	if cf == nil || cf.ASN == "" {
		t.Fatalf("expected MMDB ASN for 1.1.1.1, got %+v", cf)
	}
	t.Logf("MMDB 1.1.1.1 => %+v", cf)

	gg := e.Lookup("8.8.8.8")
	if gg == nil || gg.Country != "US" || gg.ASN != "AS15169" {
		t.Fatalf("expected US/AS15169 for 8.8.8.8, got %+v", gg)
	}
	t.Logf("MMDB 8.8.8.8 => %+v", gg)
}
