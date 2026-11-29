package risk

import (
	"testing"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestRiskScoring(t *testing.T) {
	redis := &schema.AssetRecord{
		Protocol: "redis",
		Banner:   "# Server\nredis_version:7.2.4",
	}
	r := Evaluate(redis)
	if r.Level != "critical" || r.Score < 80 {
		t.Fatalf("expected critical risk for unauth redis, got %+v", r)
	}

	modbus := &schema.AssetRecord{Protocol: "modbus"}
	m := Evaluate(modbus)
	if m.Level != "critical" || m.Score < 80 {
		t.Fatalf("expected critical risk for exposed modbus, got %+v", m)
	}

	ssh := &schema.AssetRecord{Protocol: "ssh", Banner: "SSH-2.0-OpenSSH_9.6p1"}
	s := Evaluate(ssh)
	if s.Level != "info" || s.Score != 0 {
		t.Fatalf("expected info risk for standard ssh, got %+v", s)
	}
}
