package tlsx

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // SHA-1 thumbprint is a standard X.509 certificate fingerprint
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/hkdf"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/certlint"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// RFC 9001 §5.2 QUIC v1 Initial Salt (version 0x00000001).
var quicV1InitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
	0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
	0xcc, 0xbb, 0x7f, 0x0a,
}

// QUICProbeResult holds full decrypted QUIC v1 handshake telemetry: version, negotiated ALPN,
// server QUIC transport parameters, q13 JA4S, and full X.509 certificate + ZLint audit.
type QUICProbeResult struct {
	Version         string
	Versions        []string
	ALPN            string
	TransportParams map[string]string
	TLS             *schema.TLSInfo
}

type quicKeys struct {
	key []byte
	iv  []byte
	hp  []byte
}

// ProbeQUIC performs a pure-Go RFC 9000 / RFC 9001 QUIC v1 Initial + Handshake exchange
// (zero external QUIC library deps!), handling Retry tokens, decrypting the server's Initial
// ServerHello (for q13 JA4S), deriving TLS 1.3 X25519 Handshake traffic keys, and decrypting
// EncryptedExtensions (ALPN + QUIC transport parameters) and the full X.509 Certificate chain.
func ProbeQUIC(ctx context.Context, addr, sni string, timeout time.Duration) (*QUICProbeResult, error) {
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopCancel()

	dl := time.Now().Add(timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)

	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dcid := make([]byte, 8)
	scid := make([]byte, 8)
	_, _ = rand.Read(dcid)
	_, _ = rand.Read(scid)

	clientHello := buildQUICClientHello(sni, scid, privKey.PublicKey().Bytes())
	initialPkt, err := buildQUICInitialPacket(dcid, scid, nil, clientHello, 0)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(initialPkt); err != nil {
		return nil, err
	}

	var (
		initCrypto     = newCryptoAssembler()
		hsCrypto       = newCryptoAssembler()
		rawHSPackets   [][]byte
		serverSH       *ParsedServerHello
		serverSHRaw    []byte
		serverX25519   []byte
		hsKeys         *quicKeys
		retryUsed      bool
		gotAnyQUIC     bool
		res            = &QUICProbeResult{Version: "QUICv1", TransportParams: make(map[string]string)}
	)

	srvInitKeys := deriveQUICInitialKeys(dcid, false)
	buf := make([]byte, 4096)

	// Read up to 12 coalesced/segmented UDP datagrams until Certificate is captured or short read timeout.
	for reads := 0; reads < 12; reads++ {
		if reads > 0 {
			shortDL := time.Now().Add(350 * time.Millisecond)
			if shortDL.After(dl) {
				shortDL = dl
			}
			_ = conn.SetReadDeadline(shortDL)
		}
		n, rerr := conn.Read(buf)
		if rerr != nil || n < 7 {
			break
		}
		datagram := buf[:n]

		// Walk coalesced QUIC long-header packets inside this UDP datagram.
		off := 0
		for off+7 <= len(datagram) {
			fb := datagram[off]
			if (fb & 0x80) == 0 {
				break // Short Header (1-RTT) — handshake packets are done
			}
			ver := binary.BigEndian.Uint32(datagram[off+1 : off+5])
			if ver == 0 {
				// QUIC Version Negotiation packet
				gotAnyQUIC = true
				res.Versions = parseQUICVersionNeg(datagram[off:])
				res.Version = "QUIC Version Negotiation"
				return res, nil
			}
			if ver != 0x00000001 {
				gotAnyQUIC = true
				res.Version = fmt.Sprintf("QUIC 0x%08x", ver)
				break
			}
			pktType := (fb & 0x30) >> 4
			if pktType == 3 { // Retry packet
				gotAnyQUIC = true
				if !retryUsed {
					newDCID, retryToken, ok := parseQUICRetry(datagram[off:])
					if ok && len(newDCID) > 0 && len(retryToken) > 0 {
						retryUsed = true
						dcid = newDCID
						srvInitKeys = deriveQUICInitialKeys(dcid, false)
						pkt2, perr := buildQUICInitialPacket(dcid, scid, retryToken, clientHello, 1)
						if perr == nil {
							_, _ = conn.Write(pkt2)
						}
					}
				}
				break
			}

			// Compute total packet length from QUIC long header fields.
			pktSlice, consumed, ok := sliceQUICLongPacket(datagram[off:])
			if !ok {
				break
			}
			off += consumed
			gotAnyQUIC = true

			switch pktType {
			case 0: // Initial
				plain, derr := decryptQUICLongPacket(pktSlice, srvInitKeys)
				if derr == nil {
					extractQUICCryptoFrames(plain, initCrypto)
				}
			case 2: // Handshake
				if hsKeys != nil {
					if plain, derr := decryptQUICLongPacket(pktSlice, hsKeys); derr == nil {
						extractQUICCryptoFrames(plain, hsCrypto)
					}
				} else {
					cp := append([]byte(nil), pktSlice...)
					rawHSPackets = append(rawHSPackets, cp)
				}
			}
		}

		// Once Initial CRYPTO yields ServerHello, derive TLS 1.3 Server Handshake keys & decrypt buffered Handshake packets.
		if serverSH == nil {
			if msgType, msgRaw, ok := initCrypto.NextHandshakeMessage(); ok && msgType == 0x02 {
				serverSHRaw = msgRaw
				if sh, pok := ParseServerHelloHandshake(msgRaw); pok {
					serverSH = sh
					serverX25519 = extractServerHelloX25519(msgRaw)
					if len(serverX25519) == 32 {
						if k := deriveQUICServerHandshakeKeys(privKey, serverX25519, sh.Cipher, clientHello, serverSHRaw); k != nil {
							hsKeys = k
							for _, hp := range rawHSPackets {
								if plain, derr := decryptQUICLongPacket(hp, hsKeys); derr == nil {
									extractQUICCryptoFrames(plain, hsCrypto)
								}
							}
							rawHSPackets = nil
						}
					}
				}
			}
		}

		// Parse decrypted Handshake CRYPTO messages (EncryptedExtensions=0x08, Certificate=0x0b).
		if hsKeys != nil {
			for {
				msgType, msgRaw, ok := hsCrypto.NextHandshakeMessage()
				if !ok {
					break
				}
				switch msgType {
				case 0x08: // EncryptedExtensions
					alpn, tp := parseQUICEncryptedExtensions(msgRaw[4:])
					if alpn != "" {
						res.ALPN = alpn
					}
					for k, v := range tp {
						res.TransportParams[k] = v
					}
				case 0x0b: // Certificate
					certs := parseTLS13CertificateMsg(msgRaw[4:])
					if len(certs) > 0 {
						res.TLS = buildQUICTLSInfo(serverSH, res.ALPN, sni, certs)
						return res, nil
					}
				}
			}
		}
	}

	if serverSH != nil {
		res.TLS = buildQUICTLSInfo(serverSH, res.ALPN, sni, nil)
		return res, nil
	}
	if !gotAnyQUIC {
		return nil, fmt.Errorf("quic: no valid QUIC response")
	}
	return res, nil
}

func buildQUICTLSInfo(sh *ParsedServerHello, alpn, sni string, certs []*x509.Certificate) *schema.TLSInfo {
	if sh == nil {
		return nil
	}
	cp := *sh
	if cp.ALPN == "" && alpn != "" {
		cp.ALPN = alpn
	}
	info := &schema.TLSInfo{
		Version:     VersionName(cp.Version),
		CipherSuite: tls.CipherSuiteName(cp.Cipher),
		ALPN:        cp.ALPN,
		SNI:         sni,
		JA4S:        FormatJA4SWithTransport(&cp, 'q'),
		ChainLength: len(certs),
	}
	if len(certs) > 0 {
		cert := certs[0]
		sum256 := sha256.Sum256(cert.Raw)
		sum1 := sha1.Sum(cert.Raw)
		spki256 := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		info.CertSHA256 = hex.EncodeToString(sum256[:])
		info.CertSHA1 = hex.EncodeToString(sum1[:])
		info.SPKISHA256 = hex.EncodeToString(spki256[:])
		if cert.SerialNumber != nil {
			info.SerialNumber = cert.SerialNumber.Text(16)
		}
		info.IsCA = cert.IsCA
		info.Subject = cert.Subject.String()
		info.Issuer = cert.Issuer.String()
		sans := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses)+len(cert.EmailAddresses)+len(cert.URIs))
		sans = append(sans, cert.DNSNames...)
		for _, ip := range cert.IPAddresses {
			sans = append(sans, ip.String())
		}
		sans = append(sans, cert.EmailAddresses...)
		for _, u := range cert.URIs {
			if u != nil {
				sans = append(sans, u.String())
			}
		}
		info.SANs = sans
		info.SignatureAlgorithm = cert.SignatureAlgorithm.String()
		info.KeyAlgorithm, info.KeyBits = publicKeyInfo(cert)
		info.NotBefore = cert.NotBefore.UTC()
		info.NotAfter = cert.NotAfter.UTC()
		info.SelfSigned = bytes.Equal(cert.RawSubject, cert.RawIssuer) &&
			cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
		info.TrustedCA, info.ChainTrusted, info.HostnameMismatch = verifySystemTrustDetailed(certs, sni)
		now := time.Now().UTC()
		info.Expired = now.After(cert.NotAfter)
		info.ExpiringDays = int(cert.NotAfter.Sub(now).Hours() / 24)
		certlint.AuditCertificate(info, cert)
		certlint.AuditRawDER(info, cert.Raw)
	}
	return info
}

func hkdfExpandLabel(h func() hash.Hash, secret []byte, label string, context []byte, length int) []byte {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1+len(context))
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	out := make([]byte, length)
	r := hkdf.Expand(h, secret, info)
	_, _ = io.ReadFull(r, out)
	return out
}

func deriveQUICInitialKeys(dcid []byte, isClient bool) *quicKeys {
	initialSecret := hkdf.Extract(sha256.New, dcid, quicV1InitialSalt)
	label := "server in"
	if isClient {
		label = "client in"
	}
	sec := hkdfExpandLabel(sha256.New, initialSecret, label, nil, 32)
	return &quicKeys{
		key: hkdfExpandLabel(sha256.New, sec, "quic key", nil, 16),
		iv:  hkdfExpandLabel(sha256.New, sec, "quic iv", nil, 12),
		hp:  hkdfExpandLabel(sha256.New, sec, "quic hp", nil, 16),
	}
}

func deriveQUICServerHandshakeKeys(priv *ecdh.PrivateKey, peerPubBytes []byte, cipherSuite uint16, ch, sh []byte) *quicKeys {
	// Support AES-128-GCM-SHA256 (0x1301) and AES-256-GCM-SHA384 (0x1302) -> AES-128-GCM is universal on QUIC.
	if cipherSuite != tls.TLS_AES_128_GCM_SHA256 {
		return nil
	}
	peerPub, err := ecdh.X25519().NewPublicKey(peerPubBytes)
	if err != nil {
		return nil
	}
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return nil
	}
	zeros := make([]byte, 32)
	earlySecret := hkdf.Extract(sha256.New, zeros, zeros)
	emptyHash := sha256.Sum256(nil)
	derived := hkdfExpandLabel(sha256.New, earlySecret, "derived", emptyHash[:], 32)
	hsSecret := hkdf.Extract(sha256.New, shared, derived)

	th := sha256.New()
	th.Write(ch)
	th.Write(sh)
	transcript := th.Sum(nil)

	srvHsTraffic := hkdfExpandLabel(sha256.New, hsSecret, "s hs traffic", transcript, 32)
	return &quicKeys{
		key: hkdfExpandLabel(sha256.New, srvHsTraffic, "quic key", nil, 16),
		iv:  hkdfExpandLabel(sha256.New, srvHsTraffic, "quic iv", nil, 12),
		hp:  hkdfExpandLabel(sha256.New, srvHsTraffic, "quic hp", nil, 16),
	}
}

func buildQUICClientHello(sni string, scid, x25519Pub []byte) []byte {
	var exts bytes.Buffer
	writeExt := func(typ uint16, data []byte) {
		_ = binary.Write(&exts, binary.BigEndian, typ)
		_ = binary.Write(&exts, binary.BigEndian, uint16(len(data)))
		exts.Write(data)
	}
	// SNI (0x0000)
	if sni != "" && net.ParseIP(sni) == nil {
		var b bytes.Buffer
		_ = binary.Write(&b, binary.BigEndian, uint16(len(sni)+3))
		b.WriteByte(0x00)
		_ = binary.Write(&b, binary.BigEndian, uint16(len(sni)))
		b.WriteString(sni)
		writeExt(0x0000, b.Bytes())
	}
	// supported_versions (0x002b): TLS 1.3 only (required by RFC 9001)
	writeExt(0x002b, []byte{0x02, 0x03, 0x04})
	// supported_groups (0x000a): x25519
	writeExt(0x000a, []byte{0x00, 0x02, 0x00, 0x1d})
	// signature_algorithms (0x000d)
	writeExt(0x000d, []byte{0x00, 0x0e, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x07})
	// ALPN (0x0010): h3, h3-29, hq-29
	alpnList := []byte{2, 'h', '3', 5, 'h', '3', '-', '2', '9', 5, 'h', 'q', '-', '2', '9'}
	var ab bytes.Buffer
	_ = binary.Write(&ab, binary.BigEndian, uint16(len(alpnList)))
	ab.Write(alpnList)
	writeExt(0x0010, ab.Bytes())
	// key_share (0x0033): X25519
	var ks bytes.Buffer
	_ = binary.Write(&ks, binary.BigEndian, uint16(4+len(x25519Pub)))
	_ = binary.Write(&ks, binary.BigEndian, uint16(0x001d))
	_ = binary.Write(&ks, binary.BigEndian, uint16(len(x25519Pub)))
	ks.Write(x25519Pub)
	writeExt(0x0033, ks.Bytes())
	// quic_transport_parameters (0x0039): initial_source_connection_id(0x0f), initial_max_data(0x04), max_idle_timeout(0x01)
	var tp bytes.Buffer
	tp.WriteByte(0x0f) // initial_source_connection_id
	tp.WriteByte(byte(len(scid)))
	tp.Write(scid)
	tp.Write([]byte{0x01, 0x02, 0x4b, 0xb8}) // max_idle_timeout = 3000ms
	tp.Write([]byte{0x04, 0x04, 0x80, 0x01, 0x00, 0x00}) // initial_max_data = 65536
	tp.Write([]byte{0x06, 0x02, 0x44, 0x00}) // initial_max_stream_data_bidi_remote
	tp.Write([]byte{0x07, 0x02, 0x44, 0x00}) // initial_max_stream_data_uni
	tp.Write([]byte{0x08, 0x01, 0x04})       // initial_max_streams_bidi = 4
	tp.Write([]byte{0x09, 0x01, 0x04})       // initial_max_streams_uni = 4
	writeExt(0x0039, tp.Bytes())

	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0303)) // legacy_version TLS 1.2
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body.Write(rnd)
	body.WriteByte(0x00)                                      // legacy_session_id empty
	_ = binary.Write(&body, binary.BigEndian, uint16(2))      // cipher_suites len (offer AES_128_GCM_SHA256)
	_ = binary.Write(&body, binary.BigEndian, uint16(0x1301)) // TLS_AES_128_GCM_SHA256
	body.Write([]byte{0x01, 0x00})                            // compression null
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	hsLen := body.Len()
	out := make([]byte, 4+hsLen)
	out[0] = 0x01 // ClientHello
	out[1] = byte(hsLen >> 16)
	out[2] = byte(hsLen >> 8)
	out[3] = byte(hsLen)
	copy(out[4:], body.Bytes())
	return out
}

func buildQUICInitialPacket(dcid, scid, token, clientHello []byte, pn uint64) ([]byte, error) {
	keys := deriveQUICInitialKeys(dcid, true)

	// CRYPTO frame: type=0x06, offset=0x00, varint(len(clientHello)), clientHello
	var frame bytes.Buffer
	frame.WriteByte(0x06)
	frame.WriteByte(0x00)
	writeQUICVarint(&frame, uint64(len(clientHello)))
	frame.Write(clientHello)

	// Build long header prefix (before Length + PN)
	var hdr bytes.Buffer
	hdr.WriteByte(0xc0) // Long Header, Fixed=1, Initial(00), PNLen=00 (1 byte)
	_ = binary.Write(&hdr, binary.BigEndian, uint32(0x00000001))
	hdr.WriteByte(byte(len(dcid)))
	hdr.Write(dcid)
	hdr.WriteByte(byte(len(scid)))
	hdr.Write(scid)
	writeQUICVarint(&hdr, uint64(len(token)))
	hdr.Write(token)

	// Pad plaintext so full UDP datagram >= 1200 bytes (RFC 9000 §14.1).
	// Length field uses 2-byte varint (supports up to 16383), PN is 1 byte, GCM tag is 16 bytes.
	const minDatagram = 1200
	overhead := hdr.Len() + 2 + 1 + 16
	plainLen := frame.Len()
	if overhead+plainLen < minDatagram {
		plainLen = minDatagram - overhead
	}
	plaintext := make([]byte, plainLen)
	copy(plaintext, frame.Bytes())

	// Encode 2-byte varint Length = 1(PN) + len(plaintext) + 16(tag)
	lengthVal := uint16(1 + len(plaintext) + 16)
	hdr.WriteByte(byte(0x40 | (lengthVal >> 8)))
	hdr.WriteByte(byte(lengthVal & 0xff))
	pnOffset := hdr.Len()
	hdr.WriteByte(byte(pn & 0xff))
	aad := hdr.Bytes()

	block, err := aes.NewCipher(keys.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	copy(nonce, keys.iv)
	nonce[11] ^= byte(pn & 0xff)

	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)
	pkt := make([]byte, len(aad)+len(ciphertext))
	copy(pkt, aad)
	copy(pkt[len(aad):], ciphertext)

	// Apply RFC 9001 §5.4.1 Header Protection (sample at pnOffset+4).
	if pnOffset+20 <= len(pkt) {
		hpBlock, err := aes.NewCipher(keys.hp)
		if err != nil {
			return nil, err
		}
		var mask [16]byte
		hpBlock.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])
		pkt[0] ^= mask[0] & 0x0f
		pkt[pnOffset] ^= mask[1]
	}
	return pkt, nil
}

func sliceQUICLongPacket(b []byte) (pkt []byte, consumed int, ok bool) {
	if len(b) < 7 || (b[0]&0x80) == 0 {
		return nil, 0, false
	}
	pktType := (b[0] & 0x30) >> 4
	off := 5
	dcidLen := int(b[off])
	off++
	if off+dcidLen >= len(b) {
		return nil, 0, false
	}
	off += dcidLen
	scidLen := int(b[off])
	off++
	if off+scidLen > len(b) {
		return nil, 0, false
	}
	off += scidLen
	if pktType == 0 { // Initial has Token Length + Token
		tokLen, n := readQUICVarint(b[off:])
		if n == 0 || tokLen > uint64(len(b)-off-n) {
			return nil, 0, false
		}
		off += n + int(tokLen)
	}
	remLen, n := readQUICVarint(b[off:])
	if n == 0 || remLen > uint64(len(b)-off-n) {
		return nil, 0, false
	}
	total := off + n + int(remLen)
	return b[:total], total, true
}

func decryptQUICLongPacket(raw []byte, keys *quicKeys) ([]byte, error) {
	if keys == nil || len(raw) < 24 {
		return nil, fmt.Errorf("short quic packet")
	}
	pkt := append([]byte(nil), raw...)
	pktType := (pkt[0] & 0x30) >> 4
	off := 5
	dcidLen := int(pkt[off])
	off += 1 + dcidLen
	if off >= len(pkt) {
		return nil, fmt.Errorf("truncated dcid")
	}
	scidLen := int(pkt[off])
	off += 1 + scidLen
	if off >= len(pkt) {
		return nil, fmt.Errorf("truncated scid")
	}
	if pktType == 0 {
		tokLen, n := readQUICVarint(pkt[off:])
		if n == 0 || tokLen >= uint64(len(pkt)-off-n) {
			return nil, fmt.Errorf("truncated token")
		}
		off += n + int(tokLen)
	}
	_, n := readQUICVarint(pkt[off:])
	if n == 0 {
		return nil, fmt.Errorf("truncated length")
	}
	pnOff := off + n
	if pnOff+20 > len(pkt) {
		return nil, fmt.Errorf("packet too short for hp sample")
	}

	hpBlock, err := aes.NewCipher(keys.hp)
	if err != nil {
		return nil, err
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	pnLen := int(pkt[0]&0x03) + 1
	if pnOff+pnLen+16 > len(pkt) {
		return nil, fmt.Errorf("invalid pn length")
	}
	var pn uint64
	for i := 0; i < pnLen; i++ {
		pkt[pnOff+i] ^= mask[1+i]
		pn = (pn << 8) | uint64(pkt[pnOff+i])
	}

	aad := pkt[:pnOff+pnLen]
	ciphertext := pkt[pnOff+pnLen:]
	block, err := aes.NewCipher(keys.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	copy(nonce, keys.iv)
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(pn >> (uint(i) * 8))
	}
	return gcm.Open(nil, nonce, ciphertext, aad)
}

func parseQUICVersionNeg(b []byte) []string {
	if len(b) < 7 {
		return nil
	}
	off := 5
	dcidLen := int(b[off])
	off += 1 + dcidLen
	if off >= len(b) {
		return nil
	}
	scidLen := int(b[off])
	off += 1 + scidLen
	var vers []string
	for off+4 <= len(b) && len(vers) < 16 {
		v := binary.BigEndian.Uint32(b[off : off+4])
		off += 4
		if (v & 0x0f0f0f0f) == 0x0a0a0a0a {
			continue // skip GREASE version
		}
		vers = append(vers, fmt.Sprintf("0x%08x", v))
	}
	return vers
}

func parseQUICRetry(b []byte) (scid, token []byte, ok bool) {
	if len(b) < 23 {
		return nil, nil, false
	}
	off := 5
	dcidLen := int(b[off])
	off += 1 + dcidLen
	if off >= len(b) {
		return nil, nil, false
	}
	scidLen := int(b[off])
	off++
	if off+scidLen+16 > len(b) {
		return nil, nil, false
	}
	scid = append([]byte(nil), b[off:off+scidLen]...)
	off += scidLen
	// Retry Integrity Tag is the trailing 16 bytes; everything between SCID and tag is the Retry Token.
	token = append([]byte(nil), b[off:len(b)-16]...)
	return scid, token, len(token) > 0
}

type cryptoAssembler struct {
	chunks map[uint64][]byte
	buf    []byte
	cursor uint64
}

func newCryptoAssembler() *cryptoAssembler {
	return &cryptoAssembler{chunks: make(map[uint64][]byte)}
}

func (a *cryptoAssembler) Add(offset uint64, data []byte) {
	if len(data) == 0 {
		return
	}
	if offset < a.cursor {
		trim := a.cursor - offset
		if trim >= uint64(len(data)) {
			return
		}
		data = data[trim:]
		offset = a.cursor
	}
	cp := append([]byte(nil), data...)
	a.chunks[offset] = cp
	for {
		chunk, ok := a.chunks[a.cursor]
		if !ok {
			break
		}
		delete(a.chunks, a.cursor)
		a.buf = append(a.buf, chunk...)
		a.cursor += uint64(len(chunk))
	}
}

func (a *cryptoAssembler) NextHandshakeMessage() (byte, []byte, bool) {
	if len(a.buf) < 4 {
		return 0, nil, false
	}
	msgLen := int(a.buf[1])<<16 | int(a.buf[2])<<8 | int(a.buf[3])
	if msgLen > 65536 || 4+msgLen > len(a.buf) {
		return 0, nil, false
	}
	msgType := a.buf[0]
	msg := append([]byte(nil), a.buf[:4+msgLen]...)
	a.buf = a.buf[4+msgLen:]
	return msgType, msg, true
}

func extractQUICCryptoFrames(plain []byte, asm *cryptoAssembler) {
	off := 0
	for off < len(plain) {
		ft := plain[off]
		off++
		switch ft {
		case 0x00, 0x01: // PADDING, PING
			continue
		case 0x02, 0x03: // ACK / ACK_ECN
			_, n1 := readQUICVarint(plain[off:])
			if n1 == 0 {
				return
			}
			off += n1
			_, n2 := readQUICVarint(plain[off:])
			if n2 == 0 {
				return
			}
			off += n2
			rangeCnt, n3 := readQUICVarint(plain[off:])
			if n3 == 0 {
				return
			}
			off += n3
			_, n4 := readQUICVarint(plain[off:])
			if n4 == 0 {
				return
			}
			off += n4
			if rangeCnt > uint64(len(plain)-off) {
				return
			}
			for i := uint64(0); i < rangeCnt && off < len(plain); i++ {
				_, ga := readQUICVarint(plain[off:])
				if ga == 0 {
					return
				}
				off += ga
				_, ra := readQUICVarint(plain[off:])
				if ra == 0 {
					return
				}
				off += ra
			}
			if ft == 0x03 {
				for i := 0; i < 3 && off < len(plain); i++ {
					_, ecn := readQUICVarint(plain[off:])
					if ecn == 0 {
						return
					}
					off += ecn
				}
			}
		case 0x06: // CRYPTO
			cOff, n1 := readQUICVarint(plain[off:])
			if n1 == 0 {
				return
			}
			off += n1
			cLen, n2 := readQUICVarint(plain[off:])
			if n2 == 0 || cLen > uint64(len(plain)-off-n2) {
				return
			}
			off += n2
			asm.Add(cOff, plain[off:off+int(cLen)])
			off += int(cLen)
		default:
			return
		}
	}
}

func extractServerHelloX25519(hs []byte) []byte {
	if len(hs) < 42 || hs[0] != 0x02 {
		return nil
	}
	body := hs[4:]
	pos := 34
	if pos >= len(body) {
		return nil
	}
	sessLen := int(body[pos])
	pos += 1 + sessLen + 3
	if pos+2 > len(body) {
		return nil
	}
	extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	end := pos + extLen
	if end > len(body) {
		end = len(body)
	}
	for pos+4 <= end {
		et := binary.BigEndian.Uint16(body[pos : pos+2])
		el := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+el > end {
			break
		}
		if et == 0x0033 && el >= 4 { // key_share: group(2) + keyLen(2) + key
			grp := binary.BigEndian.Uint16(body[pos : pos+2])
			kl := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
			if grp == 0x001d && kl == 32 && 4+kl <= el {
				return append([]byte(nil), body[pos+4:pos+4+32]...)
			}
		}
		pos += el
	}
	return nil
}

func parseQUICEncryptedExtensions(body []byte) (alpn string, tp map[string]string) {
	tp = make(map[string]string)
	if len(body) < 2 {
		return "", tp
	}
	extTotal := int(binary.BigEndian.Uint16(body[0:2]))
	pos := 2
	end := pos + extTotal
	if end > len(body) {
		end = len(body)
	}
	for pos+4 <= end {
		et := binary.BigEndian.Uint16(body[pos : pos+2])
		el := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+el > end {
			break
		}
		data := body[pos : pos+el]
		pos += el
		switch et {
		case 0x0010: // ALPN
			if len(data) >= 3 {
				pl := int(data[2])
				if 3+pl <= len(data) {
					alpn = string(data[3 : 3+pl])
				}
			}
		case 0x0039: // quic_transport_parameters
			p := 0
			for p < len(data) {
				id, n1 := readQUICVarint(data[p:])
				if n1 == 0 {
					break
				}
				p += n1
				vl, n2 := readQUICVarint(data[p:])
				if n2 == 0 || vl > uint64(len(data)-p-n2) {
					break
				}
				p += n2
				val := data[p : p+int(vl)]
				p += int(vl)
				switch id {
				case 0x01:
					if v, n := readQUICVarint(val); n > 0 {
						tp["quic_max_idle_timeout_ms"] = fmt.Sprintf("%d", v)
					}
				case 0x03:
					if v, n := readQUICVarint(val); n > 0 {
						tp["quic_max_udp_payload"] = fmt.Sprintf("%d", v)
					}
				case 0x04:
					if v, n := readQUICVarint(val); n > 0 {
						tp["quic_initial_max_data"] = fmt.Sprintf("%d", v)
					}
				case 0x0c:
					tp["quic_disable_active_migration"] = "true"
				}
			}
		}
	}
	return alpn, tp
}

func parseTLS13CertificateMsg(body []byte) []*x509.Certificate {
	if len(body) < 4 {
		return nil
	}
	ctxLen := int(body[0])
	pos := 1 + ctxLen
	if pos+3 > len(body) {
		return nil
	}
	listLen := int(body[pos])<<16 | int(body[pos+1])<<8 | int(body[pos+2])
	pos += 3
	end := pos + listLen
	if end > len(body) {
		end = len(body)
	}
	var certs []*x509.Certificate
	for entryIdx := 0; pos+3 <= end && len(certs) < 10; entryIdx++ {
		certLen := int(body[pos])<<16 | int(body[pos+1])<<8 | int(body[pos+2])
		pos += 3
		if certLen <= 0 || pos+certLen > end {
			break
		}
		c, err := x509.ParseCertificate(body[pos : pos+certLen])
		if err != nil {
			// Never silently promote an intermediate CA into certs[0] if the leaf fails to parse.
			if entryIdx == 0 {
				return nil
			}
		} else {
			certs = append(certs, c)
		}
		pos += certLen
		if pos+2 > end {
			break
		}
		extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2 + extLen
	}
	return certs
}

func writeQUICVarint(w *bytes.Buffer, v uint64) {
	switch {
	case v < 64:
		w.WriteByte(byte(v))
	case v < 16384:
		w.WriteByte(byte(0x40 | (v >> 8)))
		w.WriteByte(byte(v & 0xff))
	default:
		_ = binary.Write(w, binary.BigEndian, uint32(0x80000000|v))
	}
}

func readQUICVarint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	switch b[0] >> 6 {
	case 0:
		return uint64(b[0] & 0x3f), 1
	case 1:
		if len(b) < 2 {
			return 0, 0
		}
		return uint64(binary.BigEndian.Uint16(b[:2]) & 0x3fff), 2
	case 2:
		if len(b) < 4 {
			return 0, 0
		}
		return uint64(binary.BigEndian.Uint32(b[:4]) & 0x3fffffff), 4
	default:
		if len(b) < 8 {
			return 0, 0
		}
		return binary.BigEndian.Uint64(b[:8]) & 0x3fffffffffffffff, 8
	}
}

// FormatQUICBanner returns a concise summary banner for a QUICProbeResult.
func FormatQUICBanner(r *QUICProbeResult) string {
	if r == nil {
		return ""
	}
	var parts []string
	parts = append(parts, r.Version)
	if r.ALPN != "" {
		parts = append(parts, "alpn="+r.ALPN)
	}
	if len(r.Versions) > 0 {
		parts = append(parts, "versions="+strings.Join(r.Versions, ","))
	}
	if r.TLS != nil && r.TLS.JA4S != "" {
		parts = append(parts, "ja4s="+r.TLS.JA4S)
	}
	if r.TLS != nil && r.TLS.Subject != "" {
		parts = append(parts, "subj="+r.TLS.Subject)
	}
	return strings.Join(parts, " ")
}
