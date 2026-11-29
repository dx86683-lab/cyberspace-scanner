package vuln

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestCISAKEVAndOSVSyncPipeline(t *testing.T) {
	dir := t.TempDir()
	kevFile := filepath.Join(dir, "kev.json")
	osvFile := filepath.Join(dir, "osv.json")
	outYAML := filepath.Join(dir, "synced.yaml")

	kevJSON := `{
		"catalogVersion": "2026.11.28",
		"vulnerabilities": [
			{
				"cveID": "CVE-2025-99991",
				"vendorProject": "Acme",
				"product": "AcmeWidget",
				"vulnerabilityName": "AcmeWidget Authentication Bypass",
				"shortDescription": "Bypass in AcmeWidget",
				"knownRansomwareCampaignUse": "Known",
				"cwes": ["CWE-287"]
			}
		]
	}`
	osvJSON := `[
		{
			"id": "GHSA-xxxx-yyyy-zzzz",
			"aliases": ["CVE-2025-99991"],
			"summary": "AcmeWidget auth bypass prior to 3.2.0",
			"affected": [
				{
					"package": {"name": "acmewidget", "ecosystem": "Go"},
					"ranges": [
						{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "3.2.0"}]}
					]
				}
			]
		}
	]`
	_ = os.WriteFile(kevFile, []byte(kevJSON), 0o600)
	_ = os.WriteFile(osvFile, []byte(osvJSON), 0o600)

	rep, err := SyncFeeds(context.Background(), SyncConfig{
		KEVFile: kevFile,
		OSVFile: osvFile,
		OutPath: outYAML,
	})
	if err != nil {
		t.Fatalf("SyncFeeds: %v", err)
	}
	if rep.KEVEntries != 1 || rep.OSVRules != 1 || rep.WrittenRules == 0 {
		t.Fatalf("unexpected sync report: %+v", rep)
	}

	// Reload from written YAML to ensure YAML serialization round-trips cleanly.
	if _, err := LoadFile(outYAML); err != nil {
		t.Fatalf("LoadFile synced YAML: %v", err)
	}

	rec := &schema.AssetRecord{
		Fingerprints: []schema.FingerprintMatch{
			{Product: "AcmeWidget", Version: "2.4.1"},
		},
	}
	_, vulns := Enrich(rec)
	found := false
	for _, v := range vulns {
		if v.CVE == "CVE-2025-99991" {
			found = true
			if !v.KEV || !v.RansomwareUse || v.CWE != "CWE-287" {
				t.Fatalf("expected KEV=true RansomwareUse=true CWE-287, got %+v", v)
			}
		}
	}
	if !found {
		t.Fatalf("expected synced OSV+KEV rule CVE-2025-99991 to match AcmeWidget 2.4.1, got %+v", vulns)
	}
}

func TestSafeReadOnlyExposureVerifierAndSidecar(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/metrics":
			_, _ = w.Write([]byte("# HELP go_goroutines Number of goroutines\n# TYPE go_goroutines gauge\ngo_goroutines 42\n"))
		case "/actuator/health":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"UP"}`))
		case "/.git/HEAD":
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer targetSrv.Close()

	sidecarSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"check_id":"custom_policy_header","severity":"low","endpoint":"sidecar","evidence":"missing X-Content-Type-Options"}]}`))
	}))
	defer sidecarSrv.Close()

	host, portStr, _ := net.SplitHostPort(targetSrv.Listener.Addr().String())
	portNum, _ := strconv.Atoi(portStr)

	rec := &schema.AssetRecord{
		IP:       host,
		Port:     uint16(portNum),
		Protocol: "http",
		HTTP:     &schema.HTTPInfo{StatusCode: 200},
	}

	// 1. Built-in read-only checks + allowed local sidecar
	v := NewSafeVerifier(SafeVerifierConfig{
		EnableBuiltin:    true,
		SidecarEndpoint:  sidecarSrv.URL,
		AllowPrivateHook: true,
		Timeout:          2 * time.Second,
	})
	res := v.Verify(context.Background(), rec)
	got := make(map[string]bool)
	for _, r := range res {
		got[r.CheckID] = true
	}
	for _, want := range []string{"prometheus_metrics_exposed", "actuator_health_exposed", "git_head_exposed", "custom_policy_header"} {
		if !got[want] {
			t.Fatalf("expected verified read-only finding %q, got %+v", want, res)
		}
	}

	// 2. Sidecar SSRF guard blocks loopback when AllowPrivateHook=false
	vBlocked := NewSafeVerifier(SafeVerifierConfig{
		EnableBuiltin:    false,
		SidecarEndpoint:  sidecarSrv.URL,
		AllowPrivateHook: false,
		Timeout:          1 * time.Second,
	})
	if blocked := vBlocked.Verify(context.Background(), rec); len(blocked) != 0 {
		t.Fatalf("expected SSRF-blocked sidecar to return 0 results, got %+v", blocked)
	}
}
