package tlsx

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestReviewJARMReferenceSuffix(t *testing.T) {
	raw := strings.Split("1301|0304|h2|002b-0033,"+strings.TrimSuffix(strings.Repeat("|||,", 9), ","), ",")
	want := fmt.Sprintf("%x", sha256.Sum256([]byte("h2002b-0033")))[:32]
	got := jarmFuzzyHash(raw)[30:]
	if got != want {
		t.Errorf("reference suffix %s, scanner suffix %s", want, got)
	}
}

func TestAuditJARMUnlistedCipherReturns46(t *testing.T) {
	// PR-11: Salesforce jarm.py maps any non-empty unlisted cipher suite to len(list)+1 ("46"), never "00".
	raw := strings.Split("ff01|0303||,"+strings.TrimSuffix(strings.Repeat("|||,", 9), ","), ",")
	got := jarmFuzzyHash(raw)
	if !strings.HasPrefix(got, "46d") {
		t.Fatalf("expected unlisted TLS 1.2 cipher prefix 46d, got %s", got)
	}
}
