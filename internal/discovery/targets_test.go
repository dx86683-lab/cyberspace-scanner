package discovery

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/netengine"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestExpandIPv4RangeOOMGuard(t *testing.T) {
	if _, err := ExpandIPv4Targets([]string{"0.0.0.0-255.255.255.255"}); err == nil {
		t.Fatalf("expected error for full IPv4 range exceeding MaxExpandedTargets")
	}
	if _, err := ExpandIPv4Targets([]string{"10.0.0.0/8"}); err == nil {
		t.Fatalf("expected error for /8 CIDR exceeding limit")
	}
	ips, err := ExpandIPv4Targets([]string{"192.0.2.1-192.0.2.4", "198.51.100.0/30"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ips) != 8 {
		t.Fatalf("expected 8 IPs, got %d", len(ips))
	}
}

func TestExpandDualStackIPv6AndExclude(t *testing.T) {
	excl, err := netengine.NewExcludeList([]string{"2001:db8::1/128", "192.0.2.2/32"})
	if err != nil {
		t.Fatalf("exclude list: %v", err)
	}
	v4, v6, excluded, err := ExpandDualStackTargets([]string{"192.0.2.1-192.0.2.3", "2001:db8::/126"}, excl)
	if err != nil {
		t.Fatalf("ExpandDualStackTargets: %v", err)
	}
	if len(v4) != 2 || len(v6) != 3 || excluded != 2 {
		t.Fatalf("got v4=%d v6=%d excluded=%d, want 2, 3, 2", len(v4), len(v6), excluded)
	}
	if _, _, _, err := ExpandDualStackTargets([]string{"2001:db8::/64"}, nil); err == nil {
		t.Fatalf("expected error for oversized IPv6 /64 CIDR")
	}
}

func TestParsePortsPresetsAndValidation(t *testing.T) {
	udpPorts, err := ParsePorts("udp-all")
	if err != nil || len(udpPorts) < 10 {
		t.Fatalf("udp-all preset failed: len=%d err=%v", len(udpPorts), err)
	}
	top, err := ParsePorts("top100")
	if err != nil || len(top) < 80 {
		t.Fatalf("top100 preset failed: len=%d err=%v", len(top), err)
	}
	if _, err := ParsePorts("80-70"); err == nil {
		t.Fatalf("expected error for inverted port range")
	}
}

func TestUDPCookieAndSSDPClassificationGuards(t *testing.T) {
	now := time.Now().UTC()
	tgt := ProbeTarget{IP: "203.0.113.10", Port: 123}
	const cookie uint64 = 0x1122334455667788

	ntp := &NTPProbe{}
	ntpResp := make([]byte, 48)
	ntpResp[0] = 0x1c
	ntpResp[1] = 2
	binary.BigEndian.PutUint64(ntpResp[24:32], 0xdeadbeef)
	if _, ok := ntp.Classify(tgt, ntpResp, cookie, now); ok {
		t.Fatal("expected NTP probe to reject mismatched cookie")
	}
	binary.BigEndian.PutUint64(ntpResp[24:32], cookie)
	if hit, ok := ntp.Classify(tgt, ntpResp, cookie, now); !ok || hit.ProtocolHint != "ntp" {
		t.Fatalf("expected NTP probe to accept matching cookie, got ok=%v hit=%+v", ok, hit)
	}

	coap := &CoAPProbe{}
	coapResp := []byte{0x60, 0x45, 0x00, 0x01, 0xff, 'o', 'k'}
	if _, ok := coap.Classify(ProbeTarget{IP: "203.0.113.10", Port: 5683}, coapResp, cookie, now); ok {
		t.Fatal("expected CoAP probe to reject mismatched cookie")
	}
	binary.BigEndian.PutUint16(coapResp[2:4], uint16(cookie&0xffff))
	if _, ok := coap.Classify(ProbeTarget{IP: "203.0.113.10", Port: 5683}, coapResp, cookie, now); !ok {
		t.Fatal("expected CoAP probe to accept matching cookie")
	}

	rad := &RADIUSProbe{}
	radResp := make([]byte, 20)
	radResp[0] = 3
	radResp[1] = 0x00
	if _, ok := rad.Classify(ProbeTarget{IP: "203.0.113.10", Port: 1812}, radResp, cookie, now); ok {
		t.Fatal("expected RADIUS probe to reject mismatched identifier")
	}
	radResp[1] = byte(cookie & 0xff)
	if _, ok := rad.Classify(ProbeTarget{IP: "203.0.113.10", Port: 1812}, radResp, cookie, now); !ok {
		t.Fatal("expected RADIUS probe to accept matching identifier")
	}

	ssdp := &SSDPProbe{}
	if _, ok := ssdp.Classify(ProbeTarget{IP: "203.0.113.10", Port: 1900}, []byte("random garbage bytes 123456"), 0, now); ok {
		t.Fatal("expected SSDP probe to reject non-SSDP garbage datagram")
	}
	if _, ok := ssdp.Classify(ProbeTarget{IP: "203.0.113.10", Port: 1900}, []byte("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nUSN: uuid:123\r\n\r\n"), 0, now); !ok {
		t.Fatal("expected SSDP probe to accept valid SSDP reply")
	}
}

func TestWorkerEffectiveExcludeMergesScanTaskExcludes(t *testing.T) {
	base, err := netengine.NewExcludeList([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatalf("NewExcludeList: %v", err)
	}
	w := NewWorker(nil, Config{Exclude: base})
	eff, err := w.effectiveExclude(&schema.ScanTask{
		TaskID:  "dist-1",
		Targets: []string{"198.51.100.0/24"},
		Exclude: []string{"198.51.100.42/32", "169.254.169.254/32"},
	})
	if err != nil {
		t.Fatalf("effectiveExclude: %v", err)
	}
	if !eff.ContainsString("10.1.2.3") || !eff.ContainsString("198.51.100.42") || !eff.ContainsString("169.254.169.254") {
		t.Fatal("expected merged ExcludeList to cover both worker and distributed ScanTask excludes")
	}
	if eff.ContainsString("198.51.100.43") {
		t.Fatal("did not expect non-excluded IP 198.51.100.43 to be blocked")
	}
}
