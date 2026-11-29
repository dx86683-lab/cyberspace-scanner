package crawler

import (
	"testing"
	"time"
)

func TestHoneypotAndJunkClassifier(t *testing.T) {
	hp, reason, junk := ClassifyPage(map[string]string{"server": "HFish-Web"}, "Login", []byte("ok"))
	if !hp || reason != "honeypot:hfish" || junk {
		t.Fatalf("expected hfish honeypot, got hp=%v reason=%q junk=%v", hp, reason, junk)
	}
	hp, _, junk = ClassifyPage(nil, "This domain is for sale", []byte("SedoParking"))
	if hp || !junk {
		t.Fatalf("expected junk page, got hp=%v junk=%v", hp, junk)
	}
}

func TestURLCanonicalizeAndDedup(t *testing.T) {
	u1 := Canonicalize("HTTP://Example.COM:80/api?b=2&a=1#frag")
	u2 := Canonicalize("http://example.com/api?a=1&b=2")
	if u1 != u2 {
		t.Fatalf("expected identical canonical URLs: %q vs %q", u1, u2)
	}
	d := NewURLDedup(1*time.Minute, 100)
	if !d.Allow(u1) {
		t.Fatal("first URL should be allowed")
	}
	if d.Allow(u2) {
		t.Fatal("duplicate canonical URL within cooldown should be blocked")
	}
}
