package schema

import "testing"

func TestAssetRecordKeyAndStateHashDeterminism(t *testing.T) {
	base := &AssetRecord{
		IP:        "203.0.113.10",
		Port:      443,
		Transport: "tcp",
		Protocol:  "https",
		SNI:       "app.example.test",
		HTTP: &HTTPInfo{
			StatusCode:  200,
			Server:      "nginx/1.24.0",
			Title:       "Portal",
			FaviconHash: "-123456",
			ICP:         "ICP-001",
		},
		TLS: &TLSInfo{
			Version:     "TLS1.3",
			CipherSuite: "TLS_AES_128_GCM_SHA256",
			CertSHA256:  "abcd1234",
			JARM:        "jarm-sig",
			JA4S:        "t130200_1301_a56c5b993250",
		},
		SSH: &SSHInfo{HASSH: "hassh-1", HostKeySHA256: "ssh-fp-1"},
		SMB: &SMBInfo{Dialect: "SMB3.1.1", DNSDomain: "CORP", OSVersion: "10.0"},
		ICS: &ICSInfo{Vendor: "Siemens", Model: "S7-1200", SerialNumber: "SN001"},
		Fingerprints: []FingerprintMatch{
			{Product: "Nginx", Version: "1.24.0"},
			{Product: "Grafana", Version: "10.1.0"},
		},
		Vulns: []VulnMatch{
			{CVE: "CVE-2024-0001"},
			{CVE: "CVE-2024-0002"},
		},
	}

	if got, want := base.Key(), "203.0.113.10:443/tcp/app.example.test"; got != want {
		t.Fatalf("Key() = %q, want %q", got, want)
	}

	h1 := base.ComputeStateHash()
	if len(h1) != 32 {
		t.Fatalf("expected 32-hex-char state hash, got %q (len=%d)", h1, len(h1))
	}

	// Reordering Fingerprints and Vulns MUST produce the exact same state hash.
	reordered := *base
	reordered.Fingerprints = []FingerprintMatch{
		{Product: "Grafana", Version: "10.1.0"},
		{Product: "Nginx", Version: "1.24.0"},
	}
	reordered.Vulns = []VulnMatch{
		{CVE: "CVE-2024-0002"},
		{CVE: "CVE-2024-0001"},
	}
	if h2 := reordered.ComputeStateHash(); h2 != h1 {
		t.Fatalf("expected order-invariant state hash, got %q != %q", h2, h1)
	}

	// Mutating any security-relevant field MUST change the state hash.
	mutated := *base
	httpCopy := *base.HTTP
	httpCopy.Title = "Updated Title"
	mutated.HTTP = &httpCopy
	if h3 := mutated.ComputeStateHash(); h3 == h1 {
		t.Fatal("expected HTTP title drift to change ComputeStateHash")
	}

	mutatedTLS := *base
	tlsCopy := *base.TLS
	tlsCopy.CertSHA256 = "efgh5678"
	mutatedTLS.TLS = &tlsCopy
	if h4 := mutatedTLS.ComputeStateHash(); h4 == h1 {
		t.Fatal("expected TLS cert rotation to change ComputeStateHash")
	}
}

func TestAssetRecordKeyCanonicalization(t *testing.T) {
	a := &AssetRecord{IP: "2001:0db8:0000:0000::0001", Port: 443, Transport: "", SNI: "Example.COM."}
	b := &AssetRecord{IP: "2001:db8::1", Port: 443, Transport: "TCP", SNI: "example.com"}
	if a.Key() != b.Key() {
		t.Fatalf("expected canonical IPv6/transport/SNI keys to match: %q != %q", a.Key(), b.Key())
	}
	v4Mapped := &AssetRecord{IP: "::ffff:203.0.113.5", Port: 80, Transport: "tcp"}
	v4Plain := &AssetRecord{IP: "203.0.113.5", Port: 80}
	if v4Mapped.Key() != v4Plain.Key() {
		t.Fatalf("expected ::ffff: mapped IPv4 key to match plain IPv4: %q != %q", v4Mapped.Key(), v4Plain.Key())
	}
}
