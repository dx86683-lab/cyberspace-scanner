package plugins

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/tlsx"
)

// QUICStateProbe performs a pure-Go RFC 9000/9001 TLS-in-QUIC Initial + Handshake probe over UDP
// to capture full TLSInfo (X.509 certificate, ZLint, q13 JA4S, HTTP/3 ALPN) and QUIC transport params.
type QUICStateProbe struct{}

func (p *QUICStateProbe) Name() string      { return "quic" }
func (p *QUICStateProbe) Transport() string { return "udp" }

func (p *QUICStateProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	timeout := target.Timeout
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	sni := target.SNI
	if sni == "" {
		sni = target.IP
	}
	qres, err := tlsx.ProbeQUIC(ctx, addr, sni, timeout)
	if err != nil {
		if len(target.InitialBanner) > 0 {
			return &schema.AssetRecord{
				TaskID:    target.TaskID,
				IP:        target.IP,
				Port:      target.Port,
				Transport: "udp",
				Protocol:  "quic",
				SNI:       target.SNI,
				Banner:    string(target.InitialBanner),
				Tags:      []string{"http3", "quic"},
				ProbedAt:  time.Now().UTC(),
			}, nil
		}
		return nil, err
	}
	meta := make(map[string]string, len(qres.TransportParams)+2)
	for k, v := range qres.TransportParams {
		meta[k] = v
	}
	meta["quic_version"] = qres.Version
	if qres.ALPN != "" {
		meta["quic_alpn"] = qres.ALPN
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "udp",
		Protocol:  "quic",
		SNI:       target.SNI,
		Banner:    tlsx.FormatQUICBanner(qres),
		TLS:       qres.TLS,
		Metadata:  meta,
		Tags:      []string{"http3", "quic"},
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// KerberosProbe sends a minimal RFC 4120 TCP-framed Kerberos v5 AS-REQ ([APPLICATION 10]) on port 88
// and parses the KDC's KRB-ERROR ([APPLICATION 30]) reply to identify Active Directory / MIT KDC
// realms and error codes cleanly without authentication.
type KerberosProbe struct{}

func (p *KerberosProbe) Name() string      { return "kerberos" }
func (p *KerberosProbe) Transport() string { return "tcp" }

func (p *KerberosProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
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
	_ = conn.SetDeadline(time.Now().Add(timeout))

	asReq := buildKerberosASReq("SCANNER.LOCAL", "krbtgt")
	framed := make([]byte, 4+len(asReq))
	binary.BigEndian.PutUint32(framed[0:4], uint32(len(asReq)))
	copy(framed[4:], asReq)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}

	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint32(lenBuf[:]))
	if respLen < 16 || respLen > 65536 {
		return nil, fmt.Errorf("kerberos: invalid TCP record length %d", respLen)
	}
	raw := make([]byte, respLen)
	if _, err := io.ReadFull(conn, raw); err != nil {
		return nil, err
	}
	// KRB-ERROR is [APPLICATION 30] = 0x7e; AS-REP is [APPLICATION 11] = 0x6b.
	if raw[0] != 0x7e && raw[0] != 0x6b {
		return nil, fmt.Errorf("kerberos: unexpected ASN.1 tag 0x%02x", raw[0])
	}
	realm, errCode := ParseKerberosError(raw)
	meta := map[string]string{"krb_version": "5"}
	banner := "Kerberos v5 KDC"
	if realm != "" {
		meta["krb_realm"] = realm
		banner += " realm=" + realm
	}
	if errCode >= 0 {
		meta["krb_error_code"] = fmt.Sprintf("%d", errCode)
		banner += fmt.Sprintf(" error_code=%d", errCode)
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "kerberos",
		Banner:    banner,
		Metadata:  meta,
		Tags:      []string{"auth", "directory", "kerberos"},
		ProbedAt:  time.Now().UTC(),
	}, nil
}

func derWrap(tag byte, content []byte) []byte {
	var lenBytes []byte
	l := len(content)
	if l < 0x80 {
		lenBytes = []byte{byte(l)}
	} else if l < 0x100 {
		lenBytes = []byte{0x81, byte(l)}
	} else {
		lenBytes = []byte{0x82, byte(l >> 8), byte(l & 0xff)}
	}
	out := make([]byte, 0, 1+len(lenBytes)+len(content))
	out = append(out, tag)
	out = append(out, lenBytes...)
	out = append(out, content...)
	return out
}

func buildKerberosASReq(realm, sname string) []byte {
	pvno := derWrap(0xa1, derWrap(0x02, []byte{0x05}))           // pvno = 5
	msgType := derWrap(0xa2, derWrap(0x02, []byte{0x0a}))        // msg-type = 10 (AS-REQ)
	kdcOpts := derWrap(0xa0, derWrap(0x03, []byte{0, 0x40, 0x80, 0x00, 0x00}))
	cname := derWrap(0xa1, derWrap(0x30, append(
		derWrap(0xa0, derWrap(0x02, []byte{0x01})),
		derWrap(0xa1, derWrap(0x30, derWrap(0x1b, []byte("probe"))))...,
	)))
	realmField := derWrap(0xa2, derWrap(0x1b, []byte(realm)))
	snameField := derWrap(0xa3, derWrap(0x30, append(
		derWrap(0xa0, derWrap(0x02, []byte{0x02})),
		derWrap(0xa1, derWrap(0x30, append(derWrap(0x1b, []byte(sname)), derWrap(0x1b, []byte(realm))...)))...,
	)))
	till := derWrap(0xa5, derWrap(0x18, []byte("20370913024805Z")))
	nonce := derWrap(0xa7, derWrap(0x02, []byte{0x12, 0x34, 0x56, 0x78}))
	etypes := derWrap(0xa8, derWrap(0x30, append(derWrap(0x02, []byte{0x12}), derWrap(0x02, []byte{0x11})...)))

	reqBodyInner := make([]byte, 0, 160)
	reqBodyInner = append(reqBodyInner, kdcOpts...)
	reqBodyInner = append(reqBodyInner, cname...)
	reqBodyInner = append(reqBodyInner, realmField...)
	reqBodyInner = append(reqBodyInner, snameField...)
	reqBodyInner = append(reqBodyInner, till...)
	reqBodyInner = append(reqBodyInner, nonce...)
	reqBodyInner = append(reqBodyInner, etypes...)
	reqBody := derWrap(0xa4, derWrap(0x30, reqBodyInner))

	seqInner := append(pvno, msgType...)
	seqInner = append(seqInner, reqBody...)
	return derWrap(0x6a, derWrap(0x30, seqInner)) // [APPLICATION 10] AS-REQ
}

// ParseKerberosError extracts the KDC realm (GeneralString 0x1b under context tag 0xa9)
// and numeric error-code (INTEGER 0x02 under context tag 0xa6) from a DER KRB-ERROR PDU.
func ParseKerberosError(raw []byte) (realm string, errCode int) {
	errCode = -1
	if len(raw) < 8 || (raw[0] != 0x7e && raw[0] != 0x6b) {
		return "", -1
	}
	l1, h1 := readBERLength(raw[1:])
	if h1 == 0 || 1+h1+l1 > len(raw) {
		return "", -1
	}
	inner := raw[1+h1 : 1+h1+l1]
	if len(inner) < 2 || inner[0] != 0x30 {
		return "", -1
	}
	l2, h2 := readBERLength(inner[1:])
	if h2 == 0 || 1+h2+l2 > len(inner) {
		return "", -1
	}
	fields := inner[1+h2 : 1+h2+l2]
	p := 0
	for p+2 <= len(fields) {
		tag := fields[p]
		fl, fh := readBERLength(fields[p+1:])
		if fh == 0 || p+1+fh+fl > len(fields) {
			break
		}
		val := fields[p+1+fh : p+1+fh+fl]
		p += 1 + fh + fl
		switch tag {
		case 0xa6: // error-code [6] INTEGER
			if len(val) >= 3 && val[0] == 0x02 {
				il, ih := readBERLength(val[1:])
				if ih > 0 && il > 0 && il <= 4 && 1+ih+il <= len(val) {
					v := 0
					for _, b := range val[1+ih : 1+ih+il] {
						v = (v << 8) | int(b)
					}
					errCode = v
				}
			}
		case 0xa9, 0xa7: // realm [9] (KRB-ERROR) or crealm [7]
			if len(val) >= 3 && val[0] == 0x1b {
				sl, sh := readBERLength(val[1:])
				if sh > 0 && sl > 0 && 1+sh+sl <= len(val) {
					cand := strings.TrimSpace(string(val[1+sh : 1+sh+sl]))
					if cand != "" && isPrintableASCII(cand) && (realm == "" || tag == 0xa9) {
						realm = cand
					}
				}
			}
		}
	}
	return realm, errCode
}
