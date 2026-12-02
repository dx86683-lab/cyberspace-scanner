package plugins

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/md5" //nolint:gosec // Salesforce HASSH-Server spec strictly mandates MD5
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/tlsx"
)

// ==================== 1. SSH RFC 4253 KEXINIT + HASSH-Server + HostKey SHA-256 ====================

// probeSSHDeep reads the SSH identification banner line-by-line (skipping RFC 4253 pre-banner
// comment lines and aborting Endlessh-style slow-drip tarpits), parses SSH_MSG_KEXINIT (skipping
// IGNORE/DEBUG packets) for Salesforce HASSH-Server, and optionally sends a minimal KEX_ECDH_INIT
// or KEXDH_INIT to capture the server's public host key type + SHA-256 fingerprint.
func probeSSHDeep(ctx context.Context, addr string, timeout time.Duration) (string, *schema.SSHInfo, error) {
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = conn.Close() }()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopCancel()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	br := bufio.NewReaderSize(conn, 1024)
	var banner string
	t0 := time.Now()
	const maxPreBannerLines = 32
	for lineIdx := 0; lineIdx < maxPreBannerLines; lineIdx++ {
		if time.Since(t0) > minDuration(timeout, 1500*time.Millisecond) && lineIdx > 0 {
			return "", nil, fmt.Errorf("ssh: slow-drip pre-banner tarpit detected")
		}
		// ReadSlice bounds memory strictly to br's 1024-byte buffer (prevents remote OOM on non-newline floods).
		rawLine, rerr := br.ReadSlice('\n')
		if rerr == bufio.ErrBufferFull || len(rawLine) > 512 {
			return "", nil, fmt.Errorf("ssh: oversized pre-banner line")
		}
		trimmed := strings.TrimSpace(string(rawLine))
		if strings.HasPrefix(trimmed, "SSH-") {
			banner = trimmed
			break
		}
		if rerr != nil {
			break
		}
	}
	if banner == "" {
		return "", nil, fmt.Errorf("ssh: no SSH- banner")
	}

	info := &schema.SSHInfo{ProtocolVersion: banner}
	// Send client identification to elicit server SSH_MSG_KEXINIT.
	if _, werr := conn.Write([]byte("SSH-2.0-CyberspaceScanner_1.2\r\n")); werr != nil {
		return banner, info, nil
	}

	// Read framed binary packets, skipping RFC 4253 SSH_MSG_IGNORE(2) and SSH_MSG_DEBUG(4).
	_ = conn.SetReadDeadline(time.Now().Add(minDuration(timeout, 900*time.Millisecond)))
	for skip := 0; skip < 6; skip++ {
		pkt, perr := readSSHPacket(br, 32768)
		if perr != nil {
			return banner, info, nil
		}
		payload := sshPacketPayload(pkt)
		if len(payload) == 0 {
			return banner, info, nil
		}
		if payload[0] == 2 || payload[0] == 4 { // IGNORE / DEBUG
			continue
		}
		if payload[0] == 20 { // SSH_MSG_KEXINIT
			if parsed := ParseSSHKexInit(pkt); parsed != nil {
				parsed.ProtocolVersion = banner
				info = parsed
				// Opportunistically exchange 1 KEX round-trip to extract SSH HostKey SHA-256.
				grabSSHHostKey(conn, br, info, minDuration(timeout, 600*time.Millisecond))
			}
		}
		break
	}
	return banner, info, nil
}

func readSSHPacket(r io.Reader, maxLen int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	pktLen := int(binary.BigEndian.Uint32(hdr[:]))
	if pktLen < 2 || pktLen > maxLen {
		return nil, fmt.Errorf("ssh: invalid packet length %d", pktLen)
	}
	pkt := make([]byte, 4+pktLen)
	copy(pkt[:4], hdr[:])
	if _, err := io.ReadFull(r, pkt[4:]); err != nil {
		return nil, err
	}
	return pkt, nil
}

func sshPacketPayload(pkt []byte) []byte {
	if len(pkt) < 6 {
		return nil
	}
	pktLen := int(binary.BigEndian.Uint32(pkt[0:4]))
	padLen := int(pkt[4])
	if 4+pktLen > len(pkt) || padLen >= pktLen-1 {
		return nil
	}
	return pkt[5 : 4+pktLen-padLen]
}

// grabSSHHostKey sends a matching client KEXINIT + KEX_ECDH_INIT (curve25519) or KEXDH_INIT
// and parses the server's KEX reply (msg 31) to extract HostKeyType and HostKeySHA256.
func grabSSHHostKey(conn net.Conn, br *bufio.Reader, info *schema.SSHInfo, timeout time.Duration) {
	if info == nil || len(info.KexAlgorithms) == 0 || len(info.HostKeyAlgorithms) == 0 {
		return
	}
	var chosenKex string
	useECDH := false
	for _, pref := range []string{"curve25519-sha256", "curve25519-sha256@libssh.org"} {
		if sliceContains(info.KexAlgorithms, pref) {
			chosenKex = pref
			useECDH = true
			break
		}
	}
	if chosenKex == "" {
		for _, pref := range []string{"diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1"} {
			if sliceContains(info.KexAlgorithms, pref) {
				chosenKex = pref
				break
			}
		}
	}
	if chosenKex == "" {
		return
	}

	hostKeyAlg := strings.Join(info.HostKeyAlgorithms, ",")
	cipherAlg := "aes128-ctr"
	if len(info.Ciphers) > 0 {
		cipherAlg = strings.Join(info.Ciphers, ",")
	}
	macAlg := "hmac-sha2-256"
	if len(info.MACs) > 0 {
		macAlg = strings.Join(info.MACs, ",")
	}
	compAlg := "none"
	if len(info.Compression) > 0 {
		compAlg = strings.Join(info.Compression, ",")
	}

	// Build client SSH_MSG_KEXINIT (20)
	var kexPayload bytes.Buffer
	kexPayload.WriteByte(20)
	var cookie [16]byte
	_, _ = rand.Read(cookie[:])
	kexPayload.Write(cookie[:])
	writeSSHString(&kexPayload, []byte(chosenKex))
	writeSSHString(&kexPayload, []byte(hostKeyAlg))
	writeSSHString(&kexPayload, []byte(cipherAlg))
	writeSSHString(&kexPayload, []byte(cipherAlg))
	writeSSHString(&kexPayload, []byte(macAlg))
	writeSSHString(&kexPayload, []byte(macAlg))
	writeSSHString(&kexPayload, []byte(compAlg))
	writeSSHString(&kexPayload, []byte(compAlg))
	writeSSHString(&kexPayload, nil) // lang c2s
	writeSSHString(&kexPayload, nil) // lang s2c
	kexPayload.WriteByte(0)          // first_kex_packet_follows = false
	kexPayload.Write([]byte{0, 0, 0, 0})

	// Build KEX_ECDH_INIT (30) or KEXDH_INIT (30)
	var initPayload bytes.Buffer
	initPayload.WriteByte(30)
	if useECDH {
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return
		}
		writeSSHString(&initPayload, priv.PublicKey().Bytes())
	} else {
		// Minimal valid DH mpint e = 2
		writeSSHString(&initPayload, []byte{0x02})
	}

	_ = conn.SetDeadline(time.Now().Add(timeout))
	frame := append(buildSSHPacket(kexPayload.Bytes()), buildSSHPacket(initPayload.Bytes())...)
	if _, err := conn.Write(frame); err != nil {
		return
	}

	for skip := 0; skip < 4; skip++ {
		pkt, err := readSSHPacket(br, 65536)
		if err != nil {
			return
		}
		payload := sshPacketPayload(pkt)
		if len(payload) < 5 {
			return
		}
		if payload[0] == 2 || payload[0] == 4 {
			continue
		}
		if payload[0] == 31 { // SSH_MSG_KEX_ECDH_REPLY / SSH_MSG_KEXDH_REPLY
			ksLen := int(binary.BigEndian.Uint32(payload[1:5]))
			if ksLen > 0 && 5+ksLen <= len(payload) {
				ks := payload[5 : 5+ksLen]
				info.HostKeyType, info.HostKeySHA256 = ParseSSHHostKeyBlob(ks)
			}
		}
		return
	}
}

// ParseSSHHostKeyBlob extracts the SSH key algorithm (e.g. "ssh-ed25519") and OpenSSH-standard
// "SHA256:<base64>" host key fingerprint from a raw RFC 4253 host key blob.
func ParseSSHHostKeyBlob(ks []byte) (string, string) {
	if len(ks) < 4 {
		return "", ""
	}
	algLen := int(binary.BigEndian.Uint32(ks[0:4]))
	var keyType string
	if algLen > 0 && algLen <= 64 && 4+algLen <= len(ks) {
		keyType = string(ks[4 : 4+algLen])
	}
	sum := sha256.Sum256(ks)
	return keyType, "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func writeSSHString(w *bytes.Buffer, b []byte) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(b)))
	w.Write(l[:])
	w.Write(b)
}

func buildSSHPacket(payload []byte) []byte {
	// RFC 4253: total (4 + 1 + len(payload) + padLen) must be multiple of 8, padLen >= 4.
	padLen := 8 - ((5 + len(payload)) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := 1 + len(payload) + padLen
	out := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(out[0:4], uint32(pktLen))
	out[4] = byte(padLen)
	copy(out[5:], payload)
	return out
}

func sliceContains(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// ParseSSHKexInit parses an RFC 4253 binary packet containing SSH_MSG_KEXINIT (20)
// and computes the exact Salesforce HASSH-Server MD5 digest.
func ParseSSHKexInit(pkt []byte) *schema.SSHInfo {
	if len(pkt) < 22 {
		return nil
	}
	pktLen := int(binary.BigEndian.Uint32(pkt[0:4]))
	padLen := int(pkt[4])
	if pktLen < 18 || 4+pktLen > len(pkt) || padLen >= pktLen {
		return nil
	}
	payload := pkt[5 : 4+pktLen-padLen]
	if len(payload) < 17 || payload[0] != 20 { // SSH_MSG_KEXINIT == 20
		return nil
	}
	// Skip 1B msg code + 16B random cookie
	off := 17
	readNameList := func() (string, []string, bool) {
		if off+4 > len(payload) {
			return "", nil, false
		}
		l := int(binary.BigEndian.Uint32(payload[off : off+4]))
		off += 4
		if l < 0 || off+l > len(payload) {
			return "", nil, false
		}
		raw := string(payload[off : off+l])
		off += l
		if raw == "" {
			return "", nil, true
		}
		return raw, strings.Split(raw, ","), true
	}

	kexRaw, kexList, ok := readNameList()
	if !ok {
		return nil
	}
	_, hostKeyList, ok := readNameList()
	if !ok {
		return nil
	}
	_, _, ok = readNameList() // encryption_algorithms_client_to_server
	if !ok {
		return nil
	}
	encS2CRaw, encS2CList, ok := readNameList()
	if !ok {
		return nil
	}
	_, _, ok = readNameList() // mac_algorithms_client_to_server
	if !ok {
		return nil
	}
	macS2CRaw, macS2CList, ok := readNameList()
	if !ok {
		return nil
	}
	_, _, ok = readNameList() // compression_algorithms_client_to_server
	if !ok {
		return nil
	}
	compS2CRaw, compS2CList, ok := readNameList()
	if !ok {
		return nil
	}

	// Salesforce HASSH-Server = MD5(kex;enc_s2c;mac_s2c;comp_s2c)
	hasshRaw := kexRaw + ";" + encS2CRaw + ";" + macS2CRaw + ";" + compS2CRaw
	sum := md5.Sum([]byte(hasshRaw))
	return &schema.SSHInfo{
		HASSH:             hex.EncodeToString(sum[:]),
		KexAlgorithms:     kexList,
		HostKeyAlgorithms: hostKeyList,
		Ciphers:           encS2CList,
		MACs:              macS2CList,
		Compression:       compS2CList,
	}
}

// ==================== 2. SMB2/3 Negotiate + NTLMSSP Type-2 Challenge ====================

func smbDialectName(d uint16) string {
	switch d {
	case 0x0202:
		return "SMB 2.0.2"
	case 0x0210:
		return "SMB 2.1"
	case 0x0300:
		return "SMB 3.0"
	case 0x0302:
		return "SMB 3.0.2"
	case 0x0311:
		return "SMB 3.1.1"
	case 0x02ff:
		return "SMB 2.?"
	default:
		return fmt.Sprintf("0x%04x", d)
	}
}

func readNetBIOSFrame(r io.Reader, maxLen int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	// RFC 1002 Direct TCP NetBIOS Session Service: 0x00 + 24-bit big-endian length.
	if hdr[0] != 0x00 {
		// Fall back if server omitted NetBIOS framing (e.g. raw simulator)
		rest := make([]byte, 4096)
		n, _ := r.Read(rest)
		return append(hdr[:], rest[:n]...), nil
	}
	msgLen := (int(hdr[1]) << 16) | (int(hdr[2]) << 8) | int(hdr[3])
	if msgLen <= 0 || msgLen > maxLen {
		return nil, fmt.Errorf("smb: invalid netbios frame size %d", msgLen)
	}
	buf := make([]byte, 4+msgLen)
	copy(buf[:4], hdr[:])
	if _, err := io.ReadFull(r, buf[4:]); err != nil {
		return nil, err
	}
	return buf, nil
}

func probeSMB2Deep(ctx context.Context, addr string, timeout time.Duration) (*schema.SMBInfo, string, error) {
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = conn.Close() }()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopCancel()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Round 1: SMB2 Negotiate capped at 0x0302 (SMB 3.0.2).
	// Advertising 0x0311 without Preauth Integrity Negotiate Contexts causes strict
	// Windows Server 2016+/Samba 4.11+ hosts to reject with STATUS_INVALID_PARAMETER.
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	bodyLen := 36 + len(dialects)*2
	neg := make([]byte, 4+64+bodyLen)
	binary.BigEndian.PutUint32(neg[0:4], uint32(64+bodyLen))
	copy(neg[4:8], []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(neg[8:10], 64)                     // Header StructureSize
	binary.LittleEndian.PutUint16(neg[16:18], 0)                     // Command = NEGOTIATE (0)
	binary.LittleEndian.PutUint16(neg[18:20], 1)                     // CreditRequest = 1
	binary.LittleEndian.PutUint64(neg[28:36], 0)                     // MessageId = 0
	binary.LittleEndian.PutUint16(neg[68:70], 36)                    // Body StructureSize
	binary.LittleEndian.PutUint16(neg[70:72], uint16(len(dialects))) // DialectCount
	binary.LittleEndian.PutUint16(neg[72:74], 0x0001)                // SecurityMode = signing enabled
	for i, d := range dialects {
		binary.LittleEndian.PutUint16(neg[104+i*2:106+i*2], d)
	}

	if _, err := conn.Write(neg); err != nil {
		return nil, "", err
	}
	raw, err := readNetBIOSFrame(conn, 65536)
	if err != nil || len(raw) < 8 {
		return nil, "", fmt.Errorf("smb: no negotiate response")
	}
	smbOff := bytes.Index(raw, []byte{0xfe, 'S', 'M', 'B'})
	if smbOff < 0 {
		if bytes.Contains(raw, []byte{0xff, 'S', 'M', 'B'}) {
			return &schema.SMBInfo{Dialect: "SMB 1.0"}, "SMB1 Negotiate OK", nil
		}
		return nil, "", fmt.Errorf("not smb response")
	}

	info := &schema.SMBInfo{Dialect: "SMB 2"}
	if smbOff+72 <= len(raw) {
		secMode := binary.LittleEndian.Uint16(raw[smbOff+66 : smbOff+68])
		dialect := binary.LittleEndian.Uint16(raw[smbOff+68 : smbOff+70])
		info.SigningEnabled = (secMode & 0x01) != 0
		info.SigningRequired = (secMode & 0x02) != 0
		if dialect != 0 {
			info.Dialect = smbDialectName(dialect)
		}
	}

	// Round 2: SMB2 SESSION_SETUP with valid 40-byte NTLMSSP_NEGOTIATE (Type 1) to elicit NTLM Type-2 Challenge.
	ntlmNeg := buildNTLMSSPNegotiate()
	ssBodyLen := 24 + len(ntlmNeg)
	ss := make([]byte, 4+64+ssBodyLen)
	binary.BigEndian.PutUint32(ss[0:4], uint32(64+ssBodyLen))
	copy(ss[4:8], []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(ss[8:10], 64)
	binary.LittleEndian.PutUint16(ss[16:18], 1) // Command = SESSION_SETUP (1)
	binary.LittleEndian.PutUint16(ss[18:20], 1) // CreditRequest
	binary.LittleEndian.PutUint64(ss[28:36], 1) // MessageId = 1
	binary.LittleEndian.PutUint16(ss[68:70], 25) // Body StructureSize = 25
	ss[71] = 0x01                                // SecurityMode = signing enabled
	binary.LittleEndian.PutUint16(ss[80:82], 64+24)
	binary.LittleEndian.PutUint16(ss[82:84], uint16(len(ntlmNeg)))
	copy(ss[4+64+24:], ntlmNeg)

	_ = conn.SetDeadline(time.Now().Add(minDuration(timeout, 900*time.Millisecond)))
	if _, werr := conn.Write(ss); werr == nil {
		if respFrame, rerr := readNetBIOSFrame(conn, 65536); rerr == nil && len(respFrame) > 32 {
			ParseNTLMSSPChallenge(respFrame, info)
		}
	}

	banner := fmt.Sprintf("%s signing_req=%v", info.Dialect, info.SigningRequired)
	if info.DNSComputer != "" {
		banner += " host=" + info.DNSComputer
	} else if info.NetBIOSComputer != "" {
		banner += " host=" + info.NetBIOSComputer
	}
	if info.DNSDomain != "" {
		banner += " domain=" + info.DNSDomain
	} else if info.NetBIOSDomain != "" {
		banner += " domain=" + info.NetBIOSDomain
	}
	if info.OSVersion != "" {
		banner += " os=" + info.OSVersion
	}
	return info, banner, nil
}

func buildNTLMSSPNegotiate() []byte {
	// MS-NLMP 2.2.1.1: When NTLMSSP_NEGOTIATE_VERSION (0x02000000) is set, the 8-byte Version
	// struct MUST follow the 32-byte header (total 40 bytes), otherwise strict Windows rejects it.
	ntlm := make([]byte, 40)
	copy(ntlm[0:8], []byte("NTLMSSP\x00"))
	binary.LittleEndian.PutUint32(ntlm[8:12], 1)          // MessageType = 1 (Negotiate)
	binary.LittleEndian.PutUint32(ntlm[12:16], 0xa2088207) // Unicode | OEM | RequestTarget | NTLM | TargetInfo | Version
	// Version field at offset 32..39: Windows 10.0.19041 NTLMSSP Revision 15
	ntlm[32] = 10
	ntlm[33] = 0
	binary.LittleEndian.PutUint16(ntlm[34:36], 19041)
	ntlm[39] = 15

	// SPNEGO ASN.1 NegTokenInit wrapper (OID 1.3.6.1.4.1.311.2.2.10)
	mechOID := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	mechList := append([]byte{0x30, byte(len(mechOID))}, mechOID...)
	mechField := append([]byte{0xa0, byte(len(mechList))}, mechList...)
	tokOctet := append([]byte{0x04, byte(len(ntlm))}, ntlm...)
	tokField := append([]byte{0xa2, byte(len(tokOctet))}, tokOctet...)
	negInitSeq := append([]byte{0x30, byte(len(mechField) + len(tokField))}, append(mechField, tokField...)...)
	negInitCtx := append([]byte{0xa0, byte(len(negInitSeq))}, negInitSeq...)
	spnegoOID := []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	inner := append(spnegoOID, negInitCtx...)
	return append([]byte{0x60, byte(len(inner))}, inner...)
}

// ParseNTLMSSPChallenge locates an NTLMSSP Type-2 Challenge blob anywhere inside data
// and extracts TargetName (respecting NTLMSSP_NEGOTIATE_UNICODE vs OEM), OSVersion, and AV_PAIRs.
func ParseNTLMSSPChallenge(data []byte, info *schema.SMBInfo) bool {
	idx := bytes.Index(data, []byte("NTLMSSP\x00"))
	if idx < 0 || idx+48 > len(data) {
		return false
	}
	blob := data[idx:]
	if binary.LittleEndian.Uint32(blob[8:12]) != 2 { // MessageType == 2 (Challenge)
		return false
	}
	flags := binary.LittleEndian.Uint32(blob[20:24])
	isUnicode := (flags & 0x00000001) != 0

	// TargetName
	tnLen := int(binary.LittleEndian.Uint16(blob[12:14]))
	tnOff := int(binary.LittleEndian.Uint32(blob[16:20]))
	if tnLen > 0 && tnOff >= 32 && tnOff+tnLen <= len(blob) {
		rawName := blob[tnOff : tnOff+tnLen]
		if isUnicode {
			info.NTLMTargetName = decodeUTF16LE(rawName)
		} else {
			info.NTLMTargetName = strings.TrimRight(cleanASCII(rawName), "\x00 ")
		}
	}
	// OS Version (8 bytes at offset 48 when NTLMSSP_NEGOTIATE_VERSION 0x02000000 is set)
	if (flags&0x02000000) != 0 && len(blob) >= 56 {
		major := blob[48]
		minor := blob[49]
		build := binary.LittleEndian.Uint16(blob[50:52])
		if major > 0 || build > 0 {
			info.OSVersion = fmt.Sprintf("%d.%d.%d", major, minor, build)
		}
	}
	// TargetInfo AV_PAIRs (always UTF-16LE per MS-NLMP)
	tiLen := int(binary.LittleEndian.Uint16(blob[40:42]))
	tiOff := int(binary.LittleEndian.Uint32(blob[44:48]))
	if tiLen > 0 && tiOff >= 48 && tiOff+tiLen <= len(blob) {
		av := blob[tiOff : tiOff+tiLen]
		p := 0
		for p+4 <= len(av) {
			avID := binary.LittleEndian.Uint16(av[p : p+2])
			avLen := int(binary.LittleEndian.Uint16(av[p+2 : p+4]))
			p += 4
			if avID == 0 || p+avLen > len(av) {
				break
			}
			val := decodeUTF16LE(av[p : p+avLen])
			switch avID {
			case 1: // MsvAvNbComputerName
				info.NetBIOSComputer = val
			case 2: // MsvAvNbDomainName
				info.NetBIOSDomain = val
			case 3: // MsvAvDnsComputerName
				info.DNSComputer = val
			case 4: // MsvAvDnsDomainName
				info.DNSDomain = val
			}
			p += avLen
		}
	}
	return true
}

func decodeUTF16LE(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return strings.TrimRight(string(utf16.Decode(u16)), "\x00 ")
}

// ==================== 3. Siemens S7 Multi-Round SZL Component/Module ID ====================

// readTPKT reads a complete RFC 1006 TPKT v3 frame (4B header + length-4 payload) using io.ReadFull.
func readTPKT(r io.Reader, maxLen int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x03 || hdr[1] != 0x00 {
		return nil, fmt.Errorf("tpkt: invalid header 0x%02x 0x%02x", hdr[0], hdr[1])
	}
	totalLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if totalLen < 4 || totalLen > maxLen {
		return nil, fmt.Errorf("tpkt: invalid length %d", totalLen)
	}
	pkt := make([]byte, totalLen)
	copy(pkt[:4], hdr[:])
	if totalLen > 4 {
		if _, err := io.ReadFull(r, pkt[4:]); err != nil {
			return nil, err
		}
	}
	return pkt, nil
}

func probeS7Deep(ctx context.Context, addr string, timeout time.Duration) (*schema.ICSInfo, string, error) {
	// Try common Siemens PLC destination TSAPs in priority order:
	// 0x0102 = S7-300/400 (Rack 0, Slot 2), 0x0101 = S7-1200/1500 (Rack 0, Slot 1), 0x0200 = S7-200/LOGO.
	tsaps := [][2]byte{
		{0x01, 0x02},
		{0x01, 0x01},
		{0x02, 0x00},
	}

	var conn net.Conn
	for _, tsap := range tsaps {
		c, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, "", err
		}
		_ = c.SetDeadline(time.Now().Add(minDuration(timeout, 1200*time.Millisecond)))
		cotpCR := []byte{
			0x03, 0x00, 0x00, 0x16,
			0x11, 0xe0, 0x00, 0x00, 0x00, 0x01, 0x00,
			0xc0, 0x01, 0x0a,
			0xc1, 0x02, 0x01, 0x00,
			0xc2, 0x02, tsap[0], tsap[1],
		}
		if _, werr := c.Write(cotpCR); werr != nil {
			_ = c.Close()
			continue
		}
		pkt, rerr := readTPKT(c, 2048)
		// ISO 8073 COTP CC PDU code is upper nibble 0xd0 (lower nibble is credit).
		if rerr == nil && len(pkt) >= 6 && (pkt[5]&0xf0) == 0xd0 {
			conn = c
			break
		}
		_ = c.Close()
	}
	if conn == nil {
		return nil, "", fmt.Errorf("not cotp cc")
	}
	defer func() { _ = conn.Close() }()

	ics := &schema.ICSInfo{Vendor: "Siemens", ProductName: "S7 PLC"}
	banner := "Siemens S7/COTP Connection Confirm"

	// Round 2: S7 Setup Communication
	s7Setup := []byte{
		0x03, 0x00, 0x00, 0x19, // TPKT len 25
		0x02, 0xf0, 0x80, // COTP Data
		0x32, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00, // S7 Job Header
		0xf0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0xe0, // Setup Comm (PDU 480)
	}
	_ = conn.SetDeadline(time.Now().Add(minDuration(timeout, 900*time.Millisecond)))
	if _, err := conn.Write(s7Setup); err == nil {
		if setupResp, rerr := readTPKT(conn, 2048); rerr == nil && len(setupResp) >= 19 && bytes.Contains(setupResp[7:], []byte{0x32, 0x03}) {
			// Round 3: Read SZL 0x001C (Component Identification)
			szl1C := []byte{
				0x03, 0x00, 0x00, 0x21,
				0x02, 0xf0, 0x80,
				0x32, 0x07, 0x00, 0x00, 0x00, 0x02, 0x00, 0x08, 0x00, 0x08,
				0x00, 0x01, 0x12, 0x04, 0x11, 0x44, 0x01, 0x00,
				0xff, 0x09, 0x00, 0x04, 0x00, 0x1c, 0x00, 0x00,
			}
			if _, werr := conn.Write(szl1C); werr == nil {
				if szlResp, serr := readTPKT(conn, 4096); serr == nil && len(szlResp) > 30 {
					ParseS7SZL001C(szlResp, ics)
				}
			}
		}
	}

	var parts []string
	if ics.SystemName != "" {
		parts = append(parts, "system="+ics.SystemName)
	}
	if ics.Module != "" {
		parts = append(parts, "module="+ics.Module)
	}
	if ics.PlantID != "" {
		parts = append(parts, "plant="+ics.PlantID)
	}
	if ics.SerialNumber != "" {
		parts = append(parts, "serial="+ics.SerialNumber)
	}
	if len(parts) > 0 {
		banner = "Siemens S7 " + strings.Join(parts, " ")
	}
	return ics, banner, nil
}

// ParseS7SZL001C extracts Component Identification records (0x0001..0x0007) from a Siemens S7 SZL 0x001C reply.
// Searches strictly after the S7 UserData header + parameter block so TPKT length 0x001c is never misread.
func ParseS7SZL001C(pkt []byte, ics *schema.ICSInfo) {
	searchStart := 0
	if s7Off := bytes.Index(pkt, []byte{0x32, 0x07}); s7Off >= 0 && s7Off+10 <= len(pkt) {
		paramLen := int(binary.BigEndian.Uint16(pkt[s7Off+6 : s7Off+8]))
		if s7Off+10+paramLen < len(pkt) {
			searchStart = s7Off + 10 + paramLen
		}
	}
	rel := bytes.Index(pkt[searchStart:], []byte{0x00, 0x1c})
	if rel < 0 {
		return
	}
	idx := searchStart + rel
	if idx+8 > len(pkt) {
		return
	}
	recLen := int(binary.BigEndian.Uint16(pkt[idx+4 : idx+6]))
	recCnt := int(binary.BigEndian.Uint16(pkt[idx+6 : idx+8]))
	if recLen < 4 || recLen > 64 || recCnt <= 0 || recCnt > 32 {
		return
	}
	off := idx + 8
	for i := 0; i < recCnt && off+recLen <= len(pkt); i++ {
		rec := pkt[off : off+recLen]
		off += recLen
		itemID := binary.BigEndian.Uint16(rec[0:2])
		val := strings.TrimSpace(cleanASCII(rec[2:]))
		if val == "" {
			continue
		}
		switch itemID {
		case 0x0001:
			ics.SystemName = val
		case 0x0002:
			ics.Module = val
		case 0x0003:
			ics.PlantID = val
		case 0x0004:
			ics.Copyright = val
		case 0x0005:
			ics.SerialNumber = val
		case 0x0007:
			ics.Model = val
		}
	}
}

// ==================== 4. Modbus TCP MEI 0x2B/0x0E Device Identification ====================

// ParseModbusMEI decodes Modbus FC 0x2B / MEI 0x0E Read Device Identification objects.
func ParseModbusMEI(raw []byte) *schema.ICSInfo {
	// MBAP (7B) + FC (1B == 0x2b) + MEI (1B == 0x0e) + ReadDevID(1B) + Conf(1B) + More(1B) + NextObj(1B) + NumObjs(1B)
	if len(raw) < 14 || raw[7] != 0x2b || raw[8] != 0x0e {
		return nil
	}
	numObjs := int(raw[13])
	if numObjs <= 0 || numObjs > 32 {
		return nil
	}
	ics := &schema.ICSInfo{}
	off := 14
	found := false
	for i := 0; i < numObjs && off+2 <= len(raw); i++ {
		objID := raw[off]
		objLen := int(raw[off+1])
		off += 2
		if off+objLen > len(raw) {
			break
		}
		val := strings.TrimSpace(cleanASCII(raw[off : off+objLen]))
		off += objLen
		if val == "" {
			continue
		}
		found = true
		switch objID {
		case 0x00:
			ics.Vendor = val
		case 0x01:
			ics.Model = val
		case 0x02:
			ics.FirmwareVersion = val
		case 0x04:
			ics.ProductName = val
		case 0x05:
			if ics.Model == "" {
				ics.Model = val
			}
		}
	}
	if !found {
		return nil
	}
	return ics
}

// ==================== 5. MSSQL TDS PreLogin Version & Encryption Parser ====================

// ParseMSSQLPreLogin decodes TDS 0x04 PreLogin option tokens (VERSION + ENCRYPTION).
func ParseMSSQLPreLogin(raw []byte) map[string]string {
	if len(raw) < 14 || raw[0] != 0x04 {
		return nil
	}
	payload := raw[8:]
	meta := make(map[string]string)
	p := 0
	for p+5 <= len(payload) {
		tok := payload[p]
		if tok == 0xff {
			break
		}
		off := int(binary.BigEndian.Uint16(payload[p+1 : p+3]))
		l := int(binary.BigEndian.Uint16(payload[p+3 : p+5]))
		p += 5
		if off+l > len(payload) {
			continue
		}
		val := payload[off : off+l]
		switch tok {
		case 0x00: // VERSION: 1B major, 1B minor, 2B build
			if len(val) >= 4 {
				build := binary.BigEndian.Uint16(val[2:4])
				meta["mssql_version"] = fmt.Sprintf("%d.%d.%d", val[0], val[1], build)
			}
		case 0x01: // ENCRYPTION
			if len(val) >= 1 {
				switch val[0] {
				case 0x00:
					meta["mssql_encryption"] = "OFF"
				case 0x01:
					meta["mssql_encryption"] = "ON"
				case 0x02:
					meta["mssql_encryption"] = "NOT_SUP"
				case 0x03:
					meta["mssql_encryption"] = "REQ"
				}
			}
		}
	}
	if len(meta) == 0 {
		return nil
	}
	return meta
}

// ==================== 6. Telnet Stateful RFC 854 IAC/SB Negotiation Probe ====================

// TelnetProbe runs a stateful RFC 854 Telnet option & subnegotiation (IAC SB ... IAC SE) state
// machine across TCP read boundaries so devices emit their real issue/login banner cleanly.
type TelnetProbe struct{}

func (p *TelnetProbe) Name() string      { return "telnet" }
func (p *TelnetProbe) Transport() string { return "tcp" }

const (
	tnData = iota
	tnIAC
	tnOptCmd
	tnSubneg
	tnSubnegIAC
)

func (p *TelnetProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	timeout := target.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopCancel()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	buf := make([]byte, 2048)
	var textOut bytes.Buffer
	var opts []string
	seenOpt := make(map[byte]bool)
	state := tnData
	var pendingCmd byte

	for round := 0; round < 6; round++ {
		if round > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		}
		n, rerr := conn.Read(buf)
		if n > 0 {
			var reply []byte
			for _, b := range buf[:n] {
				switch state {
				case tnData:
					if b == 0xff { // IAC
						state = tnIAC
					} else if (b >= 32 && b <= 126) || b == '\n' || b == '\r' || b == '\t' {
						textOut.WriteByte(b)
					}
				case tnIAC:
					switch b {
					case 0xff: // escaped literal 0xff
						state = tnData
					case 0xfb, 0xfc, 0xfd, 0xfe: // WILL, WONT, DO, DONT
						pendingCmd = b
						state = tnOptCmd
					case 0xfa: // SB (subnegotiation begin)
						state = tnSubneg
					default: // 2-byte command (NOP, GA, BRK, etc.)
						state = tnData
					}
				case tnOptCmd:
					switch pendingCmd {
					case 0xfd: // DO -> WONT
						reply = append(reply, 0xff, 0xfc, b)
					case 0xfb: // WILL -> DONT
						reply = append(reply, 0xff, 0xfe, b)
					}
					if !seenOpt[b] {
						seenOpt[b] = true
						opts = append(opts, fmt.Sprintf("0x%02x", b))
					}
					state = tnData
				case tnSubneg:
					if b == 0xff {
						state = tnSubnegIAC
					}
				case tnSubnegIAC:
					if b == 0xf0 { // SE (subnegotiation end)
						state = tnData
					} else if b != 0xff {
						state = tnSubneg
					}
				}
			}
			if len(reply) > 0 {
				_, _ = conn.Write(reply)
				continue
			}
		}
		if rerr != nil || textOut.Len() > 0 {
			break
		}
	}

	banner := strings.TrimSpace(textOut.String())
	if banner == "" && len(opts) == 0 {
		return nil, fmt.Errorf("telnet: empty response")
	}
	if banner == "" {
		banner = "Telnet IAC options=" + strings.Join(opts, ",")
	}
	var meta map[string]string
	if len(opts) > 0 {
		meta = map[string]string{"telnet_options": strings.Join(opts, ",")}
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "telnet",
		Banner:    banner,
		Metadata:  meta,
		Tags:      []string{"remote"},
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// ==================== 7. LDAP RootDSE Strict ASN.1 BER Probe ====================

// LDAPProbe sends an anonymous LDAPv3 RootDSE SearchRequest (base="", scope=baseObject, filter=(objectClass=*))
// and structurally parses BER SearchResultEntry PartialAttributes into RootDSE metadata.
type LDAPProbe struct{}

func (p *LDAPProbe) Name() string      { return "ldap" }
func (p *LDAPProbe) Transport() string { return "tcp" }

func (p *LDAPProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	timeout := target.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopCancel()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	ldapSearchRootDSE := []byte{
		0x30, 0x25, // SEQUENCE len 37
		0x02, 0x01, 0x01, // messageID = 1
		0x63, 0x20, // SearchRequest [APPLICATION 3] len 32
		0x04, 0x00, // baseObject ""
		0x0a, 0x01, 0x00, // scope baseObject(0)
		0x0a, 0x01, 0x00, // derefAliases neverDerefAliases(0)
		0x02, 0x01, 0x00, // sizeLimit 0
		0x02, 0x01, 0x00, // timeLimit 0
		0x01, 0x01, 0x00, // typesOnly false
		0x87, 0x0b, 'o', 'b', 'j', 'e', 'c', 't', 'C', 'l', 'a', 's', 's',
		0x30, 0x00, // attributes SEQUENCE (empty)
	}
	if _, err := conn.Write(ldapSearchRootDSE); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if n == 0 {
		return nil, err
	}
	raw := buf[:n]
	if !isValidLDAPSearchResponse(raw) {
		return nil, fmt.Errorf("ldap: invalid BER SearchResult PDU")
	}
	meta := ParseLDAPRootDSE(raw)
	banner := "LDAPv3 RootDSE"
	if len(meta) > 0 {
		var kv []string
		for _, k := range []string{"defaultNamingContext", "dnsHostName", "namingContexts", "vendorName", "vendorVersion", "supportedLDAPVersion"} {
			if v, ok := meta[k]; ok {
				kv = append(kv, k+"="+v)
			}
		}
		if len(kv) > 0 {
			banner = "LDAPv3 " + strings.Join(kv, " ")
		}
	} else if ascii := cleanASCII(raw); ascii != "" {
		banner = "LDAPv3 " + ascii
	}

	// Opportunistic RFC 4511 LDAP StartTLS ExtendedRequest (OID 1.3.6.1.4.1.1466.20037) on the same socket.
	var tlsInfo *schema.TLSInfo
	ldapStartTLS := []byte{
		0x30, 0x1d, // SEQUENCE len 29
		0x02, 0x01, 0x02, // messageID = 2
		0x77, 0x18, // ExtendedRequest [APPLICATION 23] len 24
		0x80, 0x16, // requestName [0] "1.3.6.1.4.1.1466.20037"
		'1', '.', '3', '.', '6', '.', '1', '.', '4', '.', '1', '.', '1', '4', '6', '6', '.', '2', '0', '0', '3', '7',
	}
	_ = conn.SetDeadline(time.Now().Add(minDuration(timeout, 900*time.Millisecond)))
	if _, werr := conn.Write(ldapStartTLS); werr == nil {
		if rn, rerr := conn.Read(buf); rerr == nil && rn >= 10 && buf[0] == 0x30 && bytes.Contains(buf[:rn], []byte{0x78}) && bytes.Contains(buf[:rn], []byte{0x0a, 0x01, 0x00}) {
			sni := target.SNI
			if sni == "" {
				sni = target.IP
			}
			sniff := tlsx.NewSniffJA4SConn(conn)
			tlsConn := tls.Client(sniff, &tls.Config{
				InsecureSkipVerify: true, //nolint:gosec
				ServerName:         sni,
				MinVersion:         tls.VersionTLS10,
				CipherSuites:       allTLSCipherSuites(),
			})
			_ = tlsConn.SetDeadline(time.Now().Add(minDuration(timeout, 1200*time.Millisecond)))
			if herr := tlsConn.HandshakeContext(ctx); herr == nil {
				cs := tlsConn.ConnectionState()
				tlsInfo = extractTLSInfo(cs, target.SNI)
				if ja4s := sniff.JA4S(cs.NegotiatedProtocol); ja4s != "" {
					tlsInfo.JA4S = ja4s
				}
			}
		}
	}

	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "ldap",
		Banner:    banner,
		TLS:       tlsInfo,
		Metadata:  meta,
		Tags:      []string{"directory"},
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// isValidLDAPSearchResponse verifies BER structure: SEQUENCE { INTEGER(msgID), [APP 4|5](SearchResultEntry/Done) }.
func isValidLDAPSearchResponse(raw []byte) bool {
	if len(raw) < 7 || raw[0] != 0x30 {
		return false
	}
	seqLen, hdrLen := readBERLength(raw[1:])
	if seqLen < 5 || hdrLen == 0 {
		return false
	}
	pos := 1 + hdrLen
	if pos >= len(raw) || raw[pos] != 0x02 { // messageID INTEGER
		return false
	}
	idLen, idHdr := readBERLength(raw[pos+1:])
	if idLen <= 0 || idHdr == 0 || pos+1+idHdr+idLen >= len(raw) {
		return false
	}
	pduTag := raw[pos+1+idHdr+idLen]
	return pduTag == 0x64 || pduTag == 0x65 // SearchResultEntry (0x64) or SearchResultDone (0x65)
}

// ParseLDAPRootDSE structurally decodes BER PartialAttribute SEQUENCE { type OCTET STRING, vals SET OF OCTET STRING }
// so unknown attributes reset cleanly and never bleed values into previous recognized keys.
func ParseLDAPRootDSE(raw []byte) map[string]string {
	known := map[string]bool{
		"namingContexts":          true,
		"defaultNamingContext":    true,
		"rootDomainNamingContext": true,
		"dnsHostName":             true,
		"ldapServiceName":         true,
		"supportedLDAPVersion":    true,
		"vendorName":              true,
		"vendorVersion":           true,
	}
	meta := make(map[string]string)

	// Walk LDAPMessage envelopes sequentially (SearchResultEntry followed by SearchResultDone).
	off := 0
	for off+4 < len(raw) {
		if raw[off] != 0x30 {
			break
		}
		msgLen, msgHdr := readBERLength(raw[off+1:])
		if msgLen <= 0 || msgHdr == 0 {
			break
		}
		msgEnd := off + 1 + msgHdr + msgLen
		if msgEnd > len(raw) {
			msgEnd = len(raw)
		}
		body := raw[off+1+msgHdr : msgEnd]
		off = msgEnd

		// Skip messageID INTEGER (0x02)
		if len(body) < 4 || body[0] != 0x02 {
			continue
		}
		idLen, idHdr := readBERLength(body[1:])
		if idLen <= 0 || idHdr == 0 || 1+idHdr+idLen >= len(body) {
			continue
		}
		pdu := body[1+idHdr+idLen:]
		if len(pdu) < 4 || pdu[0] != 0x64 { // SearchResultEntry
			continue
		}
		pduLen, pduHdr := readBERLength(pdu[1:])
		if pduLen <= 0 || pduHdr == 0 {
			continue
		}
		entry := pdu[1+pduHdr:]
		if len(entry) > pduLen {
			entry = entry[:pduLen]
		}
		// Skip objectName OCTET STRING (0x04)
		if len(entry) < 2 || entry[0] != 0x04 {
			continue
		}
		dnLen, dnHdr := readBERLength(entry[1:])
		if dnHdr == 0 || 1+dnHdr+dnLen >= len(entry) {
			continue
		}
		attrListWrap := entry[1+dnHdr+dnLen:]
		if len(attrListWrap) < 2 || attrListWrap[0] != 0x30 { // PartialAttributeList SEQUENCE
			continue
		}
		alLen, alHdr := readBERLength(attrListWrap[1:])
		if alHdr == 0 {
			continue
		}
		attrs := attrListWrap[1+alHdr:]
		if len(attrs) > alLen {
			attrs = attrs[:alLen]
		}

		// Parse each PartialAttribute: SEQUENCE { type OCTET STRING, vals SET OF OCTET STRING }
		p := 0
		for p+2 < len(attrs) {
			if attrs[p] != 0x30 {
				break
			}
			paLen, paHdr := readBERLength(attrs[p+1:])
			if paLen <= 0 || paHdr == 0 {
				break
			}
			paEnd := p + 1 + paHdr + paLen
			if paEnd > len(attrs) {
				paEnd = len(attrs)
			}
			pa := attrs[p+1+paHdr : paEnd]
			p = paEnd

			if len(pa) < 2 || pa[0] != 0x04 {
				continue
			}
			kLen, kHdr := readBERLength(pa[1:])
			if kLen <= 0 || kHdr == 0 || 1+kHdr+kLen > len(pa) {
				continue
			}
			key := strings.TrimSpace(string(pa[1+kHdr : 1+kHdr+kLen]))
			if !known[key] {
				continue // strictly ignored — never bleeds into previous key!
			}
			rest := pa[1+kHdr+kLen:]
			if len(rest) < 2 || rest[0] != 0x31 { // SET OF AttributeValue
				continue
			}
			sLen, sHdr := readBERLength(rest[1:])
			if sHdr == 0 {
				continue
			}
			vals := rest[1+sHdr:]
			if len(vals) > sLen {
				vals = vals[:sLen]
			}
			vp := 0
			for vp+2 <= len(vals) {
				if vals[vp] != 0x04 {
					break
				}
				vLen, vHdr := readBERLength(vals[vp+1:])
				if vHdr == 0 || vp+1+vHdr+vLen > len(vals) {
					break
				}
				str := strings.TrimSpace(string(vals[vp+1+vHdr : vp+1+vHdr+vLen]))
				vp += 1 + vHdr + vLen
				if len(str) > 0 && len(str) < 256 && isPrintableASCII(str) {
					if prev, exists := meta[key]; !exists {
						meta[key] = str
					} else if !strings.Contains(prev, str) && len(prev) < 200 {
						meta[key] = prev + "," + str
					}
				}
			}
		}
	}
	if len(meta) == 0 {
		return nil
	}
	return meta
}

func readBERLength(b []byte) (int, int) {
	if len(b) == 0 {
		return 0, 0
	}
	if b[0] < 0x80 {
		return int(b[0]), 1
	}
	numBytes := int(b[0] & 0x7f)
	if numBytes == 0 || numBytes > 4 || 1+numBytes > len(b) {
		return 0, 0
	}
	val := 0
	for i := 0; i < numBytes; i++ {
		val = (val << 8) | int(b[1+i])
	}
	if val < 0 || val > 1<<20 {
		return 0, 0
	}
	return val, 1 + numBytes
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 32 || s[i] > 126 {
			return false
		}
	}
	return true
}

func minDuration(a, b time.Duration) time.Duration {
	if a > 0 && a < b {
		return a
	}
	return b
}
