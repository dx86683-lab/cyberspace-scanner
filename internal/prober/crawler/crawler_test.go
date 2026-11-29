package crawler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMurmurHash3AndFaviconHash(t *testing.T) {
	// Known reference check: empty input with seed 0 -> 0.
	if got := MurmurHash3_32(nil, 0); got != 0 {
		t.Fatalf("expected 0 for empty input, got %d", got)
	}
	// Deterministic MurmurHash3 icon_hash calculation on sample PNG header bytes.
	sample := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d}
	h1 := ComputeFaviconHash(sample)
	h2 := ComputeFaviconHash(sample)
	if h1 == "" || h1 != h2 {
		t.Fatalf("expected deterministic non-empty favicon hash, got %q vs %q", h1, h2)
	}
}

func TestDOMHashAndExtractors(t *testing.T) {
	html := []byte(`<!DOCTYPE html><html><head><title>  Admin   Console </title><meta name="generator" content="WordPress 6.5"><link rel="shortcut icon" href="/static/app.ico"><script src="/js/app.js"></script></head><body><h1>Hello</h1></body></html>`)
	if got := ExtractTitle(html); got != "Admin Console" {
		t.Fatalf("unexpected title: %q", got)
	}
	if got := ExtractMetaGenerator(html); got != "WordPress 6.5" {
		t.Fatalf("unexpected meta generator: %q", got)
	}
	if paths := ExtractJSPaths(html); len(paths) != 1 || paths[0] != "/js/app.js" {
		t.Fatalf("unexpected js paths: %v", paths)
	}
	dom1 := ComputeDOMHash(html)
	htmlSameStructure := []byte(`<!DOCTYPE html><html><head><title>Other Text</title><meta name="generator" content="Other"><link rel="icon" href="/x.ico"><script src="/b.js"></script></head><body><h1>World</h1></body></html>`)
	dom2 := ComputeDOMHash(htmlSameStructure)
	if dom1 == "" || dom1 != dom2 {
		t.Fatalf("expected identical DOM structure hash, got %q vs %q", dom1, dom2)
	}
}

func TestFetchFaviconHash(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/custom.ico" {
			_, _ = w.Write([]byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x00})
			return
		}
		_, _ = w.Write([]byte(`<html><head><link rel="icon" href="/custom.ico"></head></html>`))
	}))
	defer srv.Close()

	hash := FetchFaviconHash(context.Background(), srv.Client(), srv.URL, []byte(`<html><head><link rel="icon" href="/custom.ico"></head></html>`))
	if hash == "" {
		t.Fatal("expected non-empty favicon hash fetched from /custom.ico")
	}
}
