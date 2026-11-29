package plugins

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/tlsx"
)

// RegisterExtendedProbes adds high-value enterprise, database, and ICS/OT Go probes.
func RegisterExtendedProbes(r *Registry) {
	r.Register(&MongoDBProbe{})
	r.Register(&MSSQLProbe{})
	r.Register(&SMBProbe{})
	r.Register(&RDPProbe{})
	r.Register(&S7Probe{})
	r.Register(&AMQPProbe{})
	r.Register(&SOCKS5Probe{})
	r.Register(&FastCGIProbe{})
	r.Register(&JDWPProbe{})
	r.Register(&AJPProbe{})
}

// MongoDBProbe sends a modern MongoDB OP_MSG {hello: 1, $db: "admin"} (2013),
// falling back to legacy OP_QUERY {isMaster: 1} (2004) for MongoDB < 5.0.
type MongoDBProbe struct{}

func (p *MongoDBProbe) Name() string      { return "mongodb" }
func (p *MongoDBProbe) Transport() string { return "tcp" }

func (p *MongoDBProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	// Modern OP_MSG (opCode=2013=0x07dd): flags(4) + kind0(1) + BSON {hello:1, $db:"admin"} (32B) => total 53B (0x35)
	bsonDoc := []byte{
		0x20, 0x00, 0x00, 0x00, // doc len = 32
		0x10, 'h', 'e', 'l', 'l', 'o', 0x00, 0x01, 0x00, 0x00, 0x00,
		0x02, '$', 'd', 'b', 0x00, 0x06, 0x00, 0x00, 0x00, 'a', 'd', 'm', 'i', 'n', 0x00,
		0x00,
	}
	opMsg := make([]byte, 16+5+len(bsonDoc))
	binary.LittleEndian.PutUint32(opMsg[0:4], uint32(len(opMsg)))
	binary.LittleEndian.PutUint32(opMsg[4:8], 1)
	binary.LittleEndian.PutUint32(opMsg[12:16], 2013) // OP_MSG
	opMsg[20] = 0x00                                  // payload type 0 (body)
	copy(opMsg[21:], bsonDoc)

	raw, err := readBanner(ctx, target, opMsg)
	if err != nil || len(raw) < 16 || (binary.LittleEndian.Uint32(raw[12:16]) != 2013 && binary.LittleEndian.Uint32(raw[12:16]) != 1) {
		// Fallback to legacy OP_QUERY (2004) for MongoDB <= 5.0 / ProtoSim
		opQuery := []byte{
			0x3a, 0x00, 0x00, 0x00,
			0x01, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00,
			0xd4, 0x07, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00,
			'a', 'd', 'm', 'i', 'n', '.', '$', 'c', 'm', 'd', 0x00,
			0x00, 0x00, 0x00, 0x00,
			0xff, 0xff, 0xff, 0xff,
			0x13, 0x00, 0x00, 0x00,
			0x10, 'i', 's', 'M', 'a', 's', 't', 'e', 'r', 0x00, 0x01, 0x00, 0x00, 0x00,
			0x00,
		}
		raw, err = readBanner(ctx, target, opQuery)
		if err != nil {
			return nil, err
		}
		if len(raw) < 16 {
			return nil, fmt.Errorf("short mongodb reply")
		}
		opCode := binary.LittleEndian.Uint32(raw[12:16])
		if opCode != 1 && opCode != 2013 {
			return nil, fmt.Errorf("not mongodb opcode %d", opCode)
		}
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "mongodb",
		Banner:    "MongoDB " + cleanASCII(raw),
		Tags:      []string{"database"},
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// MSSQLProbe sends a TDS Pre-Login packet (type 0x12) to detect Microsoft SQL Server.
type MSSQLProbe struct{}

func (p *MSSQLProbe) Name() string      { return "mssql" }
func (p *MSSQLProbe) Transport() string { return "tcp" }

// tdsTLSConn wraps TLS handshake bytes inside MS-TDS PreLogin (0x12) 8-byte packet headers so Go's
// crypto/tls can perform a standards-compliant MSSQL STARTTLS handshake and extract the SQL Server cert.
type tdsTLSConn struct {
	net.Conn
	rBuf []byte
}

func (c *tdsTLSConn) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		chunk := p
		eom := byte(0x01)
		if len(chunk) > 4088 {
			chunk = p[:4088]
			eom = 0x00
		}
		pkt := make([]byte, 8+len(chunk))
		pkt[0] = 0x12 // PreLogin
		pkt[1] = eom
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		copy(pkt[8:], chunk)
		if _, err := c.Conn.Write(pkt); err != nil {
			return 0, err
		}
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *tdsTLSConn) Read(p []byte) (int, error) {
	for len(c.rBuf) == 0 {
		var hdr [8]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		pktLen := int(binary.BigEndian.Uint16(hdr[2:4]))
		if pktLen < 8 || pktLen > 65535 {
			return 0, fmt.Errorf("tds: invalid packet len %d", pktLen)
		}
		payload := make([]byte, pktLen-8)
		if len(payload) > 0 {
			if _, err := io.ReadFull(c.Conn, payload); err != nil {
				return 0, err
			}
			c.rBuf = append(c.rBuf, payload...)
		}
		if hdr[1]&0x01 != 0 {
			break
		}
	}
	n := copy(p, c.rBuf)
	c.rBuf = c.rBuf[n:]
	return n, nil
}

func (p *MSSQLProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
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

	pkt := []byte{
		0x12, 0x01, 0x00, 0x2f, 0x00, 0x00, 0x01, 0x00,
		0x00, 0x00, 0x1a, 0x00, 0x06, 0x01, 0x00, 0x20,
		0x00, 0x01, 0x02, 0x00, 0x21, 0x00, 0x01, 0x03,
		0x00, 0x22, 0x00, 0x04, 0x04, 0x00, 0x26, 0x00,
		0x01, 0xff, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0xb8, 0x0d, 0x00, 0x00, 0x01,
	}
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil || n < 8 || buf[0] != 0x04 { // TDS Tabular Result (0x04)
		return nil, fmt.Errorf("not tds response")
	}
	raw := buf[:n]
	meta := ParseMSSQLPreLogin(raw)
	banner := "MSSQL/TDS " + hex.EncodeToString(raw[:min(len(raw), 48)])
	if v := meta["mssql_version"]; v != "" {
		banner = fmt.Sprintf("MSSQL/TDS version=%s encryption=%s", v, meta["mssql_encryption"])
	}

	// Opportunistic MSSQL TLS-in-TDS handshake when server supports/requires encryption.
	var tlsInfo *schema.TLSInfo
	if enc := meta["mssql_encryption"]; enc == "ON" || enc == "REQ" || enc == "OFF" {
		sni := target.SNI
		if sni == "" {
			sni = target.IP
		}
		sniff := tlsx.NewSniffJA4SConn(&tdsTLSConn{Conn: conn})
		tlsConn := tls.Client(sniff, &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec
			ServerName:         sni,
			MinVersion:         tls.VersionTLS10,
			CipherSuites:       allTLSCipherSuites(),
		})
		_ = conn.SetDeadline(time.Now().Add(minDuration(timeout, 1200*time.Millisecond)))
		if herr := tlsConn.HandshakeContext(ctx); herr == nil {
			cs := tlsConn.ConnectionState()
			tlsInfo = extractTLSInfo(cs, target.SNI)
			if ja4s := sniff.JA4S(cs.NegotiatedProtocol); ja4s != "" {
				tlsInfo.JA4S = ja4s
			}
		}
	}

	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "mssql",
		Banner:    banner,
		TLS:       tlsInfo,
		Metadata:  meta,
		Tags:      []string{"database"},
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// SMBProbe executes SMB2/3 multi-dialect negotiation + NTLMSSP Type-2 identity extraction (port 445).
type SMBProbe struct{}

func (p *SMBProbe) Name() string      { return "smb" }
func (p *SMBProbe) Transport() string { return "tcp" }

func (p *SMBProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	timeout := target.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	smbInfo, banner, err := probeSMB2Deep(ctx, addr, timeout)
	if err != nil {
		return nil, err
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "smb",
		Banner:    banner,
		SMB:       smbInfo,
		Tags:      []string{"file-sharing", "windows"},
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// RDPProbe sends an X.224 Connection Request with RDP Negotiation Request (port 3389).
type RDPProbe struct{}

func (p *RDPProbe) Name() string      { return "rdp" }
func (p *RDPProbe) Transport() string { return "tcp" }

func (p *RDPProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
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

	pkt := []byte{
		0x03, 0x00, 0x00, 0x13, // TPKT v3, len 19
		0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 CR
		0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, // RDP_NEG_REQ (TLS | CredSSP)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	buf, err := readTPKT(conn, 256)
	if err != nil || len(buf) < 11 || buf[0] != 0x03 || (buf[5]&0xf0) != 0xd0 {
		return nil, fmt.Errorf("not rdp x224 cc")
	}
	n := len(buf)
	banner := "RDP X.224 Connection Confirm"
	var tlsInfo *schema.TLSInfo
	// If server negotiated TLS (0x01) or CredSSP/HYBRID (0x02) in RDP_NEG_RSP, upgrade socket to grab Windows host cert.
	if n >= 19 && buf[11] == 0x02 && (buf[15]&0x03) != 0 {
		sniff := tlsx.NewSniffJA4SConn(conn)
		tlsConn := tls.Client(sniff, &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec
			ServerName:         target.IP,
			MinVersion:         tls.VersionTLS10,
			CipherSuites:       allTLSCipherSuites(),
		})
		_ = tlsConn.SetDeadline(time.Now().Add(timeout))
		if herr := tlsConn.HandshakeContext(ctx); herr == nil {
			cs := tlsConn.ConnectionState()
			tlsInfo = extractTLSInfo(cs, target.SNI)
			if ja4s := sniff.JA4S(cs.NegotiatedProtocol); ja4s != "" {
				tlsInfo.JA4S = ja4s
			}
			if tlsInfo != nil && tlsInfo.Subject != "" {
				banner = "RDP TLS Subject=" + tlsInfo.Subject
			}
		}
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "rdp",
		Banner:    banner,
		TLS:       tlsInfo,
		Tags:      []string{"remote", "windows"},
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// S7Probe executes ISO-TSAP COTP + S7 Setup Communication + SZL 0x001C PLC identification (port 102).
type S7Probe struct{}

func (p *S7Probe) Name() string      { return "s7" }
func (p *S7Probe) Transport() string { return "tcp" }

func (p *S7Probe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	timeout := target.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	ics, banner, err := probeS7Deep(ctx, addr, timeout)
	if err != nil {
		return nil, err
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "s7",
		Banner:    banner,
		ICS:       ics,
		Tags:      []string{"ics", "ot"},
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// AMQPProbe sends the AMQP 0-9-1 protocol header (port 5672).
type AMQPProbe struct{}

func (p *AMQPProbe) Name() string      { return "amqp" }
func (p *AMQPProbe) Transport() string { return "tcp" }

func (p *AMQPProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	raw, err := readBanner(ctx, target, []byte{'A', 'M', 'Q', 'P', 0, 0, 9, 1})
	if err != nil {
		return nil, err
	}
	if len(raw) < 8 || (raw[0] != 0x01 && !bytes.HasPrefix(raw, []byte("AMQP"))) {
		return nil, fmt.Errorf("not amqp response")
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "amqp",
		Banner:    "AMQP " + cleanASCII(raw),
		Tags:      []string{"messaging"},
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// SOCKS5Probe sends a SOCKS5 no-auth greeting (port 1080).
type SOCKS5Probe struct{}

func (p *SOCKS5Probe) Name() string      { return "socks5" }
func (p *SOCKS5Probe) Transport() string { return "tcp" }

func (p *SOCKS5Probe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	raw, err := readBanner(ctx, target, []byte{0x05, 0x01, 0x00})
	if err != nil {
		return nil, err
	}
	if len(raw) < 2 || raw[0] != 0x05 {
		return nil, fmt.Errorf("not socks5")
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "socks5",
		Banner:    fmt.Sprintf("SOCKS5 method=0x%02x", raw[1]),
		Tags:      []string{"proxy"},
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// FastCGIProbe sends an FCGI_GET_VALUES request (port 9000).
type FastCGIProbe struct{}

func (p *FastCGIProbe) Name() string      { return "fastcgi" }
func (p *FastCGIProbe) Transport() string { return "tcp" }

func (p *FastCGIProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	// FCGI v1, FCGI_GET_VALUES (9), reqID=0, contentLen=16 (0x10): nameLen=14 (0x0e) + valLen=0 + "FCGI_MAX_CONNS"
	pkt := []byte{
		0x01, 0x09, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00,
		0x0e, 0x00, 'F', 'C', 'G', 'I', '_', 'M', 'A', 'X', '_', 'C', 'O', 'N', 'N', 'S',
	}
	raw, err := readBanner(ctx, target, pkt)
	if err != nil {
		return nil, err
	}
	if len(raw) < 8 || raw[0] != 0x01 || raw[1] != 0x0a { // FCGI_GET_VALUES_RESULT (10)
		return nil, fmt.Errorf("not fastcgi")
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "fastcgi",
		Banner:    "FastCGI " + cleanASCII(raw[8:]),
		Tags:      []string{"web", "cgi"},
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// JDWPProbe sends the 14-byte "JDWP-Handshake" greeting (ports 5005, 8000).
type JDWPProbe struct{}

func (p *JDWPProbe) Name() string      { return "jdwp" }
func (p *JDWPProbe) Transport() string { return "tcp" }

func (p *JDWPProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	raw, err := readBanner(ctx, target, []byte("JDWP-Handshake"))
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(raw, []byte("JDWP-Handshake")) {
		return nil, fmt.Errorf("not jdwp")
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "jdwp",
		Banner:    "JDWP-Handshake",
		Tags:      []string{"java", "debug"},
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// AJPProbe sends an AJP13 CPing packet (port 8009).
type AJPProbe struct{}

func (p *AJPProbe) Name() string      { return "ajp" }
func (p *AJPProbe) Transport() string { return "tcp" }

func (p *AJPProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	// AJP13 CPing: 0x12 0x34 0x00 0x01 0x0a
	raw, err := readBanner(ctx, target, []byte{0x12, 0x34, 0x00, 0x01, 0x0a})
	if err != nil {
		return nil, err
	}
	// AJP13 CPong: 0x41 0x42 0x00 0x01 0x09
	if len(raw) < 5 || raw[0] != 0x41 || raw[1] != 0x42 || raw[4] != 0x09 {
		return nil, fmt.Errorf("not ajp13 cpong")
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "ajp",
		Banner:    "AJP13 CPong",
		Tags:      []string{"java", "web"},
		ProbedAt:  time.Now().UTC(),
	}, nil
}

func cleanASCII(b []byte) string {
	var out bytes.Buffer
	for _, c := range b {
		if c >= 32 && c <= 126 {
			out.WriteByte(c)
		} else if out.Len() > 0 && out.Bytes()[out.Len()-1] != ' ' {
			out.WriteByte(' ')
		}
	}
	s := string(bytes.TrimSpace(out.Bytes()))
	if len(s) > 256 {
		return s[:256]
	}
	return s
}
