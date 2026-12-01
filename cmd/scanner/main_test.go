package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadExcludesAndIPv6Seeds(t *testing.T) {
	tmp := t.TempDir()
	exFile := filepath.Join(tmp, "excludes.txt")
	if err := os.WriteFile(exFile, []byte("# comment\n198.51.100.0/24\n"), 0o644); err != nil {
		t.Fatalf("write excludes: %v", err)
	}
	el, err := loadExcludes("203.0.113.10", exFile, true)
	if err != nil {
		t.Fatalf("loadExcludes: %v", err)
	}
	if !el.ContainsString("203.0.113.10") || !el.ContainsString("198.51.100.42") || !el.ContainsString("127.0.0.1") {
		t.Fatal("expected inline, file, and bogon exclusions to all match")
	}

	seedFile := filepath.Join(tmp, "v6.txt")
	if err := os.WriteFile(seedFile, []byte("# seeds\n2001:db8::1\nnot-an-ip\n192.0.2.1\n2001:db8:1::2\n"), 0o644); err != nil {
		t.Fatalf("write seeds: %v", err)
	}
	seeds, err := loadIPv6Seeds(seedFile)
	if err != nil {
		t.Fatalf("loadIPv6Seeds: %v", err)
	}
	if len(seeds) != 2 {
		t.Fatalf("expected 2 valid IPv6 seeds, got %d (%v)", len(seeds), seeds)
	}
}

func TestBuildTaskValidationAndGPSPredictions(t *testing.T) {
	// Missing targets/domains/gps/ipv6 should fail for non-stdin engines.
	if _, err := buildTask(context.Background(), taskBuildOpts{Engine: "connect", Ports: "80"}); err == nil {
		t.Fatal("expected error when no targets supplied")
	}

	// Valid task with TCP preset + UDP preset.
	task, err := buildTask(context.Background(), taskBuildOpts{
		Engine:   "connect",
		Targets:  "203.0.113.10, 203.0.113.11",
		Ports:    "80,443",
		UDPPorts: "53,161",
		Profile:  "intranet",
		Rate:     500,
		Timeout:  time.Second,
	})
	if err != nil {
		t.Fatalf("buildTask valid: %v", err)
	}
	if len(task.Targets) != 2 || len(task.Ports) != 2 || len(task.UDPPorts) != 2 {
		t.Fatalf("unexpected task shape: %+v", task)
	}

	// GPS-Lite training from historical assets JSONL.
	tmp := t.TempDir()
	hist := filepath.Join(tmp, "history.jsonl")
	sample := `{"ip":"203.0.113.1","port":80,"protocol":"http","geo":{"asn":"AS64512"}}` + "\n" +
		`{"ip":"203.0.113.1","port":8080,"protocol":"http","geo":{"asn":"AS64512"}}` + "\n" +
		`{"ip":"203.0.113.2","port":80,"protocol":"http","geo":{"asn":"AS64512"}}` + "\n"
	if err := os.WriteFile(hist, []byte(sample), 0o644); err != nil {
		t.Fatalf("write history: %v", err)
	}
	pairs, err := buildGPSPredictions(hist, 10)
	if err != nil {
		t.Fatalf("buildGPSPredictions: %v", err)
	}
	if len(pairs) == 0 {
		t.Fatal("expected GPS-Lite predictor to emit at least 1 ranked pair")
	}
}

func TestEthicalInfoServerEscapesInput(t *testing.T) {
	srv := startEthicalInfoServer("127.0.0.1:0", "mailto:optout@example.test", "<script>alert(1)</script>")
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	rr := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rr.Body.String()
	if strings.Contains(body, "<script>") || !strings.Contains(body, "&lt;script&gt;") {
		t.Fatalf("expected ethical info page to HTML-escape vantageID, got:\n%s", body)
	}
	if !strings.Contains(body, "mailto:optout@example.test") {
		t.Fatalf("expected contact URL in disclosure page, got:\n%s", body)
	}
}
