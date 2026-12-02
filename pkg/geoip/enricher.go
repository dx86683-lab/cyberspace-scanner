package geoip

import (
	"encoding/csv"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"strings"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

type cidrEntry struct {
	prefix   netip.Prefix
	country  string
	asn      string
	org      string
	provider string
	isCDN    bool
}

// Enricher provides zero-dependency IP intelligence (RFC1918/Public, Cloud/CDN, native MaxMind MMDB, optional CSV).
type Enricher struct {
	entries  []cidrEntry
	cityMMDB *MMDBReader
	asnMMDB  *MMDBReader
}

// LoadCityMMDB attaches a MaxMind GeoLite2-City.mmdb binary database.
// Rejects non-city databases (such as GeoLite2-ASN or Country-only files) so coordinate health checks remain accurate.
func (e *Enricher) LoadCityMMDB(path string) error {
	r, err := OpenMMDB(path)
	if err != nil {
		return err
	}
	if !isCityDatabaseType(r.DatabaseType()) {
		return fmt.Errorf("mmdb: %s has database_type %q, expected a City/location database", path, r.DatabaseType())
	}
	e.cityMMDB = r
	return nil
}

// HasCityMMDB reports whether a city-level MMDB with coordinate data is loaded.
func (e *Enricher) HasCityMMDB() bool {
	return e != nil && e.cityMMDB != nil
}

// LoadASNMMDB attaches a MaxMind GeoLite2-ASN.mmdb binary database.
func (e *Enricher) LoadASNMMDB(path string) error {
	r, err := OpenMMDB(path)
	if err != nil {
		return err
	}
	if !isASNDatabaseType(r.DatabaseType()) {
		return fmt.Errorf("mmdb: %s has database_type %q, expected an ASN/ISP database", path, r.DatabaseType())
	}
	e.asnMMDB = r
	return nil
}

func isCityDatabaseType(dt string) bool {
	low := strings.ToLower(strings.TrimSpace(dt))
	if low == "" {
		return false
	}
	if strings.Contains(low, "city") || strings.Contains(low, "enterprise") || strings.Contains(low, "location") {
		return true
	}
	return false
}

func isASNDatabaseType(dt string) bool {
	low := strings.ToLower(strings.TrimSpace(dt))
	if low == "" {
		return false
	}
	return strings.Contains(low, "asn") || strings.Contains(low, "isp") || strings.Contains(low, "enterprise")
}

// NewDefaultEnricher builds an IP enricher preloaded with well-known cloud and CDN ranges.
func NewDefaultEnricher() *Enricher {
	defaults := []struct {
		cidr, country, asn, org, provider string
		cdn                               bool
	}{
		// Cloudflare
		{"104.16.0.0/12", "US", "AS13335", "Cloudflare, Inc.", "Cloudflare", true},
		{"172.64.0.0/13", "US", "AS13335", "Cloudflare, Inc.", "Cloudflare", true},
		{"1.1.1.0/24", "US", "AS13335", "Cloudflare, Inc.", "Cloudflare", true},
		// Fastly
		{"151.101.0.0/16", "US", "AS54113", "Fastly, Inc.", "Fastly", true},
		// Tencent Cloud
		{"150.158.0.0/16", "CN", "AS45090", "Tencent Cloud Computing", "Tencent Cloud", false},
		{"43.128.0.0/11", "SG", "AS132203", "Tencent Cloud", "Tencent Cloud", false},
		{"119.29.0.0/16", "CN", "AS45090", "Tencent Cloud Computing", "Tencent Cloud", false},
		{"124.220.0.0/14", "CN", "AS45090", "Tencent Cloud Computing", "Tencent Cloud", false},
		// Alibaba Cloud
		{"47.92.0.0/14", "CN", "AS37963", "Alibaba Cloud", "Alibaba Cloud", false},
		{"47.100.0.0/14", "CN", "AS37963", "Alibaba Cloud", "Alibaba Cloud", false},
		{"120.24.0.0/14", "CN", "AS37963", "Alibaba Cloud", "Alibaba Cloud", false},
		// AWS (well-known blocks)
		{"3.0.0.0/8", "US", "AS16509", "Amazon.com, Inc.", "AWS", false},
		{"52.0.0.0/10", "US", "AS16509", "Amazon.com, Inc.", "AWS", false},
		{"54.144.0.0/12", "US", "AS16509", "Amazon.com, Inc.", "AWS", false},
		// Google Cloud
		{"34.64.0.0/10", "US", "AS15169", "Google LLC", "GCP", false},
		{"35.184.0.0/13", "US", "AS15169", "Google LLC", "GCP", false},
		{"8.8.8.0/24", "US", "AS15169", "Google LLC", "GCP", false},
		// Azure
		{"20.0.0.0/11", "US", "AS8075", "Microsoft Corporation", "Azure", false},
		{"40.64.0.0/10", "US", "AS8075", "Microsoft Corporation", "Azure", false},
	}

	e := &Enricher{entries: make([]cidrEntry, 0, len(defaults))}
	for _, d := range defaults {
		if p, err := netip.ParsePrefix(d.cidr); err == nil {
			e.entries = append(e.entries, cidrEntry{
				prefix:   p,
				country:  d.country,
				asn:      d.asn,
				org:      d.org,
				provider: d.provider,
				isCDN:    d.cdn,
			})
		}
	}
	return e
}

// LoadCSV appends custom CIDR intelligence rows: cidr,country,asn,org,provider,is_cdn.
func (e *Enricher) LoadCSV(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	cr := csv.NewReader(f)
	cr.FieldsPerRecord = -1
	cr.Comment = '#'
	for {
		parts, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(parts) < 4 {
			continue
		}
		p, err := netip.ParsePrefix(strings.TrimSpace(parts[0]))
		if err != nil {
			continue
		}
		entry := cidrEntry{
			prefix:  p,
			country: strings.TrimSpace(parts[1]),
			asn:     strings.TrimSpace(parts[2]),
			org:     strings.TrimSpace(parts[3]),
		}
		if len(parts) >= 5 {
			entry.provider = strings.TrimSpace(parts[4])
		}
		if len(parts) >= 6 {
			entry.isCDN = strings.EqualFold(strings.TrimSpace(parts[5]), "true")
		}
		e.entries = append(e.entries, entry)
	}
	return nil
}

// Lookup enriches an IPv4 or IPv6 address with scope, ASN, country, and cloud/CDN attribution.
func (e *Enricher) Lookup(ipStr string) *schema.GeoInfo {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return nil
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() || addr.IsMulticast() {
		return &schema.GeoInfo{
			Country:   "PRIVATE",
			Org:       "Internal Network",
			IsPrivate: true,
		}
	}
	// RFC 6598 CGNAT 100.64.0.0/10
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return &schema.GeoInfo{Country: "PRIVATE", Org: "CGNAT (RFC 6598)", IsPrivate: true}
		}
	}

	var best *cidrEntry
	for i := range e.entries {
		ent := &e.entries[i]
		if ent.prefix.Contains(addr) {
			if best == nil || ent.prefix.Bits() > best.prefix.Bits() {
				best = ent
			}
		}
	}
	info := &schema.GeoInfo{}
	if best != nil {
		info.Country = best.country
		info.ASN = best.asn
		info.Org = best.org
		info.CloudProvider = best.provider
		info.IsCDN = best.isCDN
	}
	if e.cityMMDB != nil {
		if rec := e.cityMMDB.Lookup(addr); rec != nil {
			if c := nestedString(rec, "country", "iso_code"); c != "" {
				info.Country = c
			} else if rc := nestedString(rec, "registered_country", "iso_code"); rc != "" {
				info.Country = rc
			}
			if city := nestedString(rec, "city", "names", "en"); city != "" {
				info.City = city
			}
			if subs, ok := rec["subdivisions"].([]any); ok && len(subs) > 0 {
				if sub0, ok := subs[0].(map[string]any); ok {
					if reg := nestedString(sub0, "names", "en"); reg != "" {
						info.Region = reg
					}
				}
			}
			if loc, ok := rec["location"].(map[string]any); ok {
				lat, okLat := toFloat64(loc["latitude"])
				lon, okLon := toFloat64(loc["longitude"])
				if okLat && okLon && !math.IsNaN(lat) && !math.IsInf(lat, 0) && !math.IsNaN(lon) && !math.IsInf(lon, 0) &&
					lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180 {
					info.Location = &schema.GeoPoint{Lat: lat, Lon: lon}
					if acc := toUint64(loc["accuracy_radius"]); acc > 0 {
						if acc > math.MaxUint16 {
							acc = math.MaxUint16
						}
						info.AccuracyRadius = uint16(acc)
					}
				}
			}
		}
	}
	if e.asnMMDB != nil {
		if rec := e.asnMMDB.Lookup(addr); rec != nil {
			if num := toUint64(rec["autonomous_system_number"]); num > 0 {
				info.ASN = fmt.Sprintf("AS%d", num)
			}
			if org, ok := rec["autonomous_system_organization"].(string); ok && org != "" {
				info.Org = org
			}
		}
	}
	if info.Country == "" {
		info.Country = "PUBLIC"
	}
	return info
}
