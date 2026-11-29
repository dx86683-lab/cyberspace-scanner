package enricher

import (
	"fmt"
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestMiddleboxSlash24Detector(t *testing.T) {
	mf := NewMiddleboxFilter()
	var lastFlagged bool
	for i := 1; i <= 18; i++ {
		rec := &schema.AssetRecord{
			IP:        fmt.Sprintf("198.51.100.%d", i),
			Port:      12345,
			Transport: "tcp",
			Protocol:  "unknown",
		}
		lastFlagged = mf.Observe(rec)
	}
	if !lastFlagged {
		t.Fatal("expected /24 with >=16 uniform blank unknown hits on same port to flag middlebox_slash24_suspect")
	}

	// Legitimate HTTP service in a clean /24 must never be flagged.
	legit := &schema.AssetRecord{
		IP: "203.0.113.5", Port: 443, Transport: "tcp", Protocol: "https",
		HTTP: &schema.HTTPInfo{StatusCode: 200, Title: "OK"},
	}
	if mf.Observe(legit) || legit.SuspectFake {
		t.Fatalf("legitimate HTTPS service falsely flagged: %+v", legit)
	}
}
