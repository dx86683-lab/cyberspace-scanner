package plugins

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[i*2:i*2+2], v)
	}
	return b
}

func TestParseSSHKexInitHASSH(t *testing.T) {
	// Build minimal RFC 4253 SSH_MSG_KEXINIT packet
	var payload []byte
	payload = append(payload, 20)                  // SSH_MSG_KEXINIT
	payload = append(payload, make([]byte, 16)...) // cookie
	addList := func(s string) {
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(s)))
		payload = append(payload, lb[:]...)
		payload = append(payload, []byte(s)...)
	}
	addList("curve25519-sha256,diffie-hellman-group14-sha256")
	addList("ssh-ed25519,rsa-sha2-512")
	addList("aes128-gcm@openssh.com")
	addList("aes128-gcm@openssh.com,chacha20-poly1305@openssh.com")
	addList("hmac-sha2-256")
	addList("hmac-sha2-256,umac-128-etm@openssh.com")
	addList("none")
	addList("none,zlib@openssh.com")
	addList("")
	addList("")
	payload = append(payload, 0, 0, 0, 0, 0) // first_kex_follows + reserved

	padLen := 8
	pktLen := 1 + len(payload) + padLen
	pkt := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(pkt[0:4], uint32(pktLen))
	pkt[4] = byte(padLen)
	copy(pkt[5:], payload)

	info := ParseSSHKexInit(pkt)
	if info == nil || len(info.HASSH) != 32 {
		t.Fatalf("ParseSSHKexInit failed: %+v", info)
	}
	if len(info.KexAlgorithms) != 2 || info.HostKeyAlgorithms[0] != "ssh-ed25519" {
		t.Fatalf("unexpected SSH algorithms: %+v", info)
	}
}

func TestParseNTLMSSPChallenge(t *testing.T) {
	// Build realistic NTLMSSP Type-2 Challenge blob with OS 10.0.20348 + AV_PAIRs
	targetName := encodeUTF16LE("CORP")
	var av []byte
	addAV := func(id uint16, s string) {
		val := encodeUTF16LE(s)
		var hdr [4]byte
		binary.LittleEndian.PutUint16(hdr[0:2], id)
		binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(val)))
		av = append(av, hdr[:]...)
		av = append(av, val...)
	}
	addAV(1, "DC01")
	addAV(2, "CORP")
	addAV(3, "dc01.corp.local")
	addAV(4, "corp.local")
	av = append(av, 0, 0, 0, 0) // MsvAvEOL

	blob := make([]byte, 56+len(targetName)+len(av))
	copy(blob[0:8], []byte("NTLMSSP\x00"))
	binary.LittleEndian.PutUint32(blob[8:12], 2)
	binary.LittleEndian.PutUint16(blob[12:14], uint16(len(targetName)))
	binary.LittleEndian.PutUint32(blob[16:20], 56)
	binary.LittleEndian.PutUint32(blob[20:24], 0x02000001) // NTLMSSP_NEGOTIATE_VERSION
	binary.LittleEndian.PutUint16(blob[40:42], uint16(len(av)))
	binary.LittleEndian.PutUint32(blob[44:48], uint32(56+len(targetName)))
	blob[48] = 10
	blob[49] = 0
	binary.LittleEndian.PutUint16(blob[50:52], 20348)
	copy(blob[56:], targetName)
	copy(blob[56+len(targetName):], av)

	info := &schema.SMBInfo{}
	if !ParseNTLMSSPChallenge(blob, info) {
		t.Fatalf("ParseNTLMSSPChallenge returned false")
	}
	if info.OSVersion != "10.0.20348" || info.DNSComputer != "dc01.corp.local" || info.DNSDomain != "corp.local" || info.NetBIOSDomain != "CORP" {
		t.Fatalf("unexpected SMBInfo: %+v", info)
	}
}

func TestParseS7ModbusMSSQLAndLDAP(t *testing.T) {
	// 1. Siemens S7 SZL 0x001C
	szl := []byte{0x03, 0x00, 0x00, 0x40, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x10, 0x00, 0x02}
	rec1 := make([]byte, 16)
	binary.BigEndian.PutUint16(rec1[0:2], 0x0001)
	copy(rec1[2:], []byte("SIMATIC-300"))
	rec2 := make([]byte, 16)
	binary.BigEndian.PutUint16(rec2[0:2], 0x0005)
	copy(rec2[2:], []byte("S C-X4U22190"))
	szl = append(szl, rec1...)
	szl = append(szl, rec2...)
	s7 := &schema.ICSInfo{}
	ParseS7SZL001C(szl, s7)
	if s7.SystemName != "SIMATIC-300" || s7.SerialNumber != "S C-X4U22190" {
		t.Fatalf("unexpected S7 SZL parse: %+v", s7)
	}

	// 2. Modbus MEI 0x2B/0x0E
	mb := []byte{
		0x12, 0x34, 0x00, 0x00, 0x00, 0x22, 0x01,
		0x2b, 0x0e, 0x01, 0x01, 0x00, 0x00, 0x02,
		0x00, 0x09, 'S', 'c', 'h', 'n', 'e', 'i', 'd', 'e', 'r',
		0x02, 0x04, 'v', '3', '.', '2',
	}
	mICS := ParseModbusMEI(mb)
	if mICS == nil || mICS.Vendor != "Schneider" || mICS.FirmwareVersion != "v3.2" {
		t.Fatalf("unexpected Modbus MEI: %+v", mICS)
	}

	// 3. MSSQL TDS PreLogin
	tds := []byte{
		0x04, 0x01, 0x00, 0x1c, 0x00, 0x00, 0x01, 0x00,
		0x00, 0x00, 0x0b, 0x00, 0x06, // VERSION at off 11, len 6
		0x01, 0x00, 0x11, 0x00, 0x01, // ENCRYPTION at off 17, len 1
		0xff,
		15, 0, 0x07, 0xd0, 0x00, 0x00, // 15.0.2000
		0x01, // ENCRYPTION=ON
	}
	msMeta := ParseMSSQLPreLogin(tds)
	if msMeta["mssql_version"] != "15.0.2000" || msMeta["mssql_encryption"] != "ON" {
		t.Fatalf("unexpected MSSQL PreLogin: %+v", msMeta)
	}

	// 4. LDAP RootDSE BER response
	ber := []byte{
		0x30, 0x38, 0x02, 0x01, 0x01, 0x64, 0x33, 0x04, 0x00, 0x30, 0x2f,
		0x30, 0x2d,
		0x04, 0x0b, 'd', 'n', 's', 'H', 'o', 's', 't', 'N', 'a', 'm', 'e',
		0x31, 0x1e, 0x04, 0x10, 'd', 'c', '0', '1', '.', 'c', 'o', 'r', 'p', '.', 'l', 'o', 'c', 'a', 'l', ' ',
	}
	lMeta := ParseLDAPRootDSE(ber)
	if lMeta["dnsHostName"] != "dc01.corp.local" {
		t.Fatalf("unexpected LDAP RootDSE: %+v", lMeta)
	}
}

func TestTelnetProbeIACNegotiation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Send IAC DO 0x18 (TERMINAL-TYPE) + IAC WILL 0x01 (ECHO)
		_, _ = conn.Write([]byte{0xff, 0xfd, 0x18, 0xff, 0xfb, 0x01})
		reply := make([]byte, 64)
		n, _ := conn.Read(reply)
		if n >= 6 && reply[0] == 0xff && reply[1] == 0xfc { // WONT
			_, _ = conn.Write([]byte("\r\nRouterOS 7.12 Login: "))
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port uint16
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	probe := &TelnetProbe{}
	rec, err := probe.Grab(context.Background(), Target{IP: host, Port: port, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("TelnetProbe: %v", err)
	}
	if !strings.Contains(rec.Banner, "RouterOS 7.12") || rec.Metadata["telnet_options"] == "" {
		t.Fatalf("unexpected TelnetProbe record: %+v", rec)
	}
}

func TestProbeSSHDeepOversizedLineNoOOM(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Flood non-newline bytes to try triggering OOM in an unbounded ReadString('\n').
		chunk := []byte(strings.Repeat("A", 4096))
		for i := 0; i < 16; i++ {
			if _, werr := conn.Write(chunk); werr != nil {
				return
			}
		}
	}()

	_, _, err = probeSSHDeep(context.Background(), ln.Addr().String(), 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "oversized pre-banner line") {
		t.Fatalf("expected oversized pre-banner line rejection, got err=%v", err)
	}
}
