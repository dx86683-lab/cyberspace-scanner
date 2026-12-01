package version

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestActiveExtractorEnrichVersions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/health":
			_, _ = w.Write([]byte(`{"database":"ok","version":"10.4.2"}`))
		case "/api/v1/status/buildinfo":
			_, _ = w.Write([]byte(`{"status":"success","data":{"version":"2.51.0"}}`))
		case "/version":
			_, _ = w.Write([]byte(`{"etcdserver":"3.5.14","etcdcluster":"3.5.0"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	portNum, _ := strconv.Atoi(portStr)

	ext := NewActiveExtractor(2 * time.Second)

	rec := &schema.AssetRecord{
		IP:       host,
		Port:     uint16(portNum),
		Protocol: "http",
		Fingerprints: []schema.FingerprintMatch{
			{Product: "Grafana", Version: ""},
			{Product: "Prometheus", Version: ""},
			{Product: "etcd", Version: ""},
			{Product: "Kibana", Version: "8.11.0"}, // already versioned -> must be preserved
		},
	}

	ext.Enrich(context.Background(), rec)

	want := map[string]string{
		"Grafana":    "10.4.2",
		"Prometheus": "2.51.0",
		"etcd":       "3.5.14",
		"Kibana":     "8.11.0",
	}
	for _, fp := range rec.Fingerprints {
		if fp.Version != want[fp.Product] {
			t.Errorf("product %q version = %q, want %q", fp.Product, fp.Version, want[fp.Product])
		}
	}

	// Non-HTTP protocols and nil inputs must be no-ops without panicking.
	ext.Enrich(context.Background(), nil)
	sshRec := &schema.AssetRecord{IP: host, Port: uint16(portNum), Protocol: "ssh", Fingerprints: []schema.FingerprintMatch{{Product: "Grafana"}}}
	ext.Enrich(context.Background(), sshRec)
	if sshRec.Fingerprints[0].Version != "" {
		t.Fatalf("expected non-HTTP record to be skipped, got version %q", sshRec.Fingerprints[0].Version)
	}
}
