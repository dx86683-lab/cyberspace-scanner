package plugins

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/tlsx"
)

// RegisterExtraProbes adds additional clean-room Go StatefulProbe implementations including STARTTLS support.
func RegisterExtraProbes(r *Registry) {
	r.Register(&PostgresProbe{})
	r.Register(&MQTTProbe{})
	r.Register(&ModbusProbe{})
	r.Register(&RawTLSProbe{})
	r.Register(&STARTTLSProbe{name: "smtp", ehlo: "EHLO scanner.local\r\n", starttls: "STARTTLS\r\n", readyPrefix: "220"})
	r.Register(&STARTTLSProbe{name: "ftp", starttls: "AUTH TLS\r\n", readyPrefix: "234"})
	r.Register(&STARTTLSProbe{name: "pop3", starttls: "STLS\r\n", readyPrefix: "+OK"})
	r.Register(&STARTTLSProbe{name: "imap", starttls: "a001 STARTTLS\r\n", readyPrefix: "a001 OK"})
	r.Register(&BannerProbe{name: "vnc"})
	r.Register(&BannerProbe{name: "nats"})
	r.Register(&BannerProbe{name: "rsync"})
	r.Register(&TelnetProbe{})
	r.Register(&LDAPProbe{})
}

// STARTTLSProbe grabs the initial text banner and opportunistically upgrades via STARTTLS/AUTH TLS/STLS
// on the same TCP connection to extract server certificates (matching ZGrab2 mail/FTP capabilities).
type STARTTLSProbe struct {
	name        string
	ehlo        string
	starttls    string
	readyPrefix string
}

func (p *STARTTLSProbe) Name() string      { return p.name }
func (p *STARTTLSProbe) Transport() string { return "tcp" }

func (p *STARTTLSProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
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
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return nil, fmt.Errorf("%s: no banner: %w", p.name, err)
	}
	banner := strings.TrimSpace(string(buf[:n]))
	if len(banner) > 512 {
		banner = banner[:512]
	}
	if !validateSTARTTLSGreeting(p.name, banner) {
		return nil, fmt.Errorf("%s: banner does not match protocol greeting: %q", p.name, banner)
	}

	var tlsInfo *schema.TLSInfo
	if p.ehlo != "" {
		_, _ = conn.Write([]byte(p.ehlo))
		_ = conn.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
		en, eerr := conn.Read(buf)
		ehloResp := strings.TrimSpace(string(buf[:en]))
		if p.name == "smtp" {
			// LZ-02: FTP also greets with "220 ". Require a real SMTP 250 reply to EHLO (or HELO fallback).
			if eerr != nil || !(strings.HasPrefix(ehloResp, "250 ") || strings.HasPrefix(ehloResp, "250-")) {
				_, _ = conn.Write([]byte("HELO scanner.local\r\n"))
				_ = conn.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
				hn, herr := conn.Read(buf)
				heloResp := strings.TrimSpace(string(buf[:hn]))
				if herr != nil || !(strings.HasPrefix(heloResp, "250 ") || strings.HasPrefix(heloResp, "250-")) {
					return nil, fmt.Errorf("smtp: server rejected EHLO/HELO (got %q / %q)", ehloResp, heloResp)
				}
			}
		}
	}
	ftpConfirmed := p.name != "ftp"
	if p.starttls != "" {
		_, _ = conn.Write([]byte(p.starttls))
		_ = conn.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
		rn, rerr := conn.Read(buf)
		authResp := strings.TrimSpace(string(buf[:rn]))
		if rerr == nil && rn > 0 && strings.HasPrefix(strings.ToUpper(authResp), strings.ToUpper(p.readyPrefix)) {
			if p.name == "ftp" {
				ftpConfirmed = true
			}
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
			_ = tlsConn.SetDeadline(time.Now().Add(timeout))
			if herr := tlsConn.HandshakeContext(ctx); herr == nil {
				cs := tlsConn.ConnectionState()
				tlsInfo = extractTLSInfo(cs, target.SNI)
				if ja4s := sniff.JA4S(cs.NegotiatedProtocol); ja4s != "" {
					tlsInfo.JA4S = ja4s
				}
			}
		} else if p.name == "ftp" {
			// LZ-02: SMTP servers also greet with "220 ". If AUTH TLS did not return 234, require
			// a live FTP command reply (NOOP -> 200 or SYST -> 215, never EOF or SMTP 250) before labeling ftp.
			if rerr != nil || rn == 0 {
				return nil, fmt.Errorf("ftp: no response to AUTH TLS (%v)", rerr)
			}
			_, _ = conn.Write([]byte("NOOP\r\n"))
			_ = conn.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
			nn, nerr := conn.Read(buf)
			if nerr != nil || nn == 0 {
				return nil, fmt.Errorf("ftp: no response to NOOP (%v)", nerr)
			}
			noopResp := strings.TrimSpace(string(buf[:nn]))
			if strings.HasPrefix(noopResp, "250 ") || strings.HasPrefix(noopResp, "250-") {
				return nil, fmt.Errorf("ftp: server replied with SMTP 250 to NOOP (%q)", noopResp)
			}
			if strings.HasPrefix(noopResp, "200 ") || strings.HasPrefix(noopResp, "200-") {
				ftpConfirmed = true
			} else {
				_, _ = conn.Write([]byte("SYST\r\n"))
				_ = conn.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
				sn, serr := conn.Read(buf)
				systResp := strings.TrimSpace(string(buf[:sn]))
				if serr == nil && sn > 0 && (strings.HasPrefix(systResp, "215 ") || strings.HasPrefix(systResp, "215-")) {
					ftpConfirmed = true
				} else if serr == nil && sn > 0 &&
					(strings.HasPrefix(systResp, "530 ") || strings.HasPrefix(systResp, "530-")) &&
					!strings.Contains(strings.ToUpper(banner), "SMTP") &&
					(strings.Contains(strings.ToLower(systResp), "login") || strings.Contains(strings.ToLower(systResp), "user")) {
					// FTP servers requiring authentication before SYST reply "530 Please login with USER and PASS."
					ftpConfirmed = true
				}
			}
		}
	}
	if !ftpConfirmed {
		return nil, fmt.Errorf("ftp: greeting %q did not pass live FTP command verification", banner)
	}

	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  p.name,
		SNI:       target.SNI,
		Banner:    banner,
		TLS:       tlsInfo,
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// validateSTARTTLSGreeting verifies protocol-specific greeting evidence before assigning
// smtp/ftp/pop3/imap labels so arbitrary text banners are never misclassified (LZ-02).
func validateSTARTTLSGreeting(proto, banner string) bool {
	if banner == "" {
		return false
	}
	up := strings.ToUpper(banner)
	switch proto {
	case "smtp":
		// LZ-02: Do not reject valid SMTP greetings whose hostname happens to contain "ftp";
		// live EHLO/HELO -> 250 protocol negotiation above arbitrates SMTP vs FTP.
		return strings.HasPrefix(up, "220 ") || strings.HasPrefix(up, "220-") ||
			strings.HasPrefix(up, "421 ") || strings.HasPrefix(up, "554 ")
	case "ftp":
		// LZ-02: Live AUTH TLS / NOOP / SYST verification above arbitrates FTP vs SMTP.
		return strings.HasPrefix(up, "220 ") || strings.HasPrefix(up, "220-") ||
			strings.HasPrefix(up, "421 ") || strings.HasPrefix(up, "530 ")
	case "pop3":
		return up == "+OK" || strings.HasPrefix(up, "+OK ") || strings.HasPrefix(up, "+OK\r") ||
			strings.HasPrefix(up, "+OK\n") || strings.HasPrefix(up, "-ERR ")
	case "imap":
		return strings.HasPrefix(up, "* OK") || strings.HasPrefix(up, "* PREAUTH") || strings.HasPrefix(up, "* BYE")
	default:
		return true
	}
}

// PostgresProbe sends a PostgreSQL SSLRequest packet (8 bytes) and upgrades to TLS on 'S'.
type PostgresProbe struct{}

func (p *PostgresProbe) Name() string      { return "postgres" }
func (p *PostgresProbe) Transport() string { return "tcp" }

func (p *PostgresProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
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

	// SSLRequest: length=8 (0x00000008), code=80877103 (0x04d2162f)
	sslReq := []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(sslReq); err != nil {
		return nil, err
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return nil, fmt.Errorf("postgres: no response")
	}
	// Strict validation: PostgreSQL SSLRequest reply is exact 1-byte 'S' or 'N' (or ErrorResponse 'E' with valid length).
	isPG := (n == 1 && (buf[0] == 'S' || buf[0] == 'N')) || (n >= 5 && buf[0] == 'E' && buf[1] == 0x00 && buf[2] == 0x00)
	if !isPG {
		return nil, fmt.Errorf("not postgres response: %x", buf[:min(n, 16)])
	}
	sslSupport := "no"
	var tlsInfo *schema.TLSInfo
	if n == 1 && buf[0] == 'S' {
		sslSupport = "yes"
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
		_ = tlsConn.SetDeadline(time.Now().Add(timeout))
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
		Protocol:  "postgres",
		Banner:    fmt.Sprintf("PostgreSQL SSLRequest=%s", sslSupport),
		TLS:       tlsInfo,
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// MQTTProbe sends an MQTT 3.1.1 CONNECT packet and validates CONNACK (0x20 0x02 ...).
type MQTTProbe struct{}

func (p *MQTTProbe) Name() string      { return "mqtt" }
func (p *MQTTProbe) Transport() string { return "tcp" }

func (p *MQTTProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	connectPkt := []byte{
		0x10, 0x10, // CONNECT, remaining length 16
		0x00, 0x04, 'M', 'Q', 'T', 'T', // Protocol Name
		0x04,       // Protocol Level 4 (3.1.1)
		0x02,       // Clean Session
		0x00, 0x1e, // Keep Alive 30s
		0x00, 0x04, 's', 'c', 'a', 'n', // Client ID
	}
	raw, err := readBanner(ctx, target, connectPkt)
	if err != nil {
		return nil, err
	}
	if len(raw) < 4 || raw[0] != 0x20 || raw[1] != 0x02 {
		return nil, fmt.Errorf("not mqtt connack: %x", raw)
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "mqtt",
		Banner:    fmt.Sprintf("MQTT/3.1.1 CONNACK return_code=%d", raw[3]),
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// ModbusProbe sends a Modbus TCP Read Device Identification (FC 0x2B / MEI 0x0E) probe.
type ModbusProbe struct{}

func (p *ModbusProbe) Name() string      { return "modbus" }
func (p *ModbusProbe) Transport() string { return "tcp" }

func (p *ModbusProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	pkt := []byte{0x12, 0x34, 0x00, 0x00, 0x00, 0x05, 0x01, 0x2b, 0x0e, 0x01, 0x00}
	raw, err := readBanner(ctx, target, pkt)
	if err != nil {
		return nil, err
	}
	if len(raw) < 8 || raw[0] != 0x12 || raw[1] != 0x34 || raw[2] != 0x00 || raw[3] != 0x00 {
		return nil, fmt.Errorf("not modbus tcp response")
	}
	ics := ParseModbusMEI(raw)
	banner := "Modbus/TCP " + hex.EncodeToString(raw)
	if ics != nil {
		var parts []string
		if ics.Vendor != "" {
			parts = append(parts, "vendor="+ics.Vendor)
		}
		if ics.Model != "" {
			parts = append(parts, "model="+ics.Model)
		}
		if ics.FirmwareVersion != "" {
			parts = append(parts, "fw="+ics.FirmwareVersion)
		}
		if len(parts) > 0 {
			banner = "Modbus/TCP " + strings.Join(parts, " ")
		}
	}
	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "modbus",
		Banner:    banner,
		ICS:       ics,
		Tags:      []string{"ics", "ot"},
		ProbedAt:  time.Now().UTC(),
	}, nil
}

// RawTLSProbe performs a raw TLS handshake (SMTPS/IMAPS/POP3S/FTPS/LDAPS/MQTTS) and extracts TLS+JARM+JA4S+banner,
// automatically falling back to zmap/zcrypto for SSLv3 / weak-cipher / malformed-ASN.1 servers.
type RawTLSProbe struct{}

func (p *RawTLSProbe) Name() string      { return "tls" }
func (p *RawTLSProbe) Transport() string { return "tcp" }

func (p *RawTLSProbe) Grab(ctx context.Context, target Target) (*schema.AssetRecord, error) {
	timeout := target.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	sni := target.SNI
	if sni == "" {
		sni = target.IP
	}
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	sniff := tlsx.NewSniffJA4SConn(rawConn)
	tlsConn := tls.Client(sniff, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec
		ServerName:         sni,
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       allTLSCipherSuites(),
	})
	defer func() { _ = tlsConn.Close() }()

	_ = tlsConn.SetDeadline(time.Now().Add(timeout))
	var tlsInfo *schema.TLSInfo
	var banner string
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		// Fall back to zmap/zcrypto tolerant TLS dialer only on TLS/X.509 handshake errors.
		if !tlsx.IsTLSHandshakeError(err) {
			return nil, err
		}
		legacyInfo, lerr := tlsx.GrabLegacyTLS(ctx, addr, sni, target.SNI, timeout)
		if lerr != nil || legacyInfo == nil {
			if lerr != nil {
				return nil, fmt.Errorf("tls handshake failed (%w); legacy tls fallback failed: %v", err, lerr)
			}
			return nil, err
		}
		tlsInfo = legacyInfo
		if ja4s := tlsx.ComputeRawJA4S(ctx, addr, sni, 900*time.Millisecond); ja4s != "" {
			tlsInfo.JA4S = ja4s
		}
		banner = fmt.Sprintf("LegacyTLS %s %s", tlsInfo.Version, tlsInfo.CipherSuite)
	} else {
		cs := tlsConn.ConnectionState()
		tlsInfo = extractTLSInfo(cs, target.SNI)
		if ja4s := sniff.JA4S(cs.NegotiatedProtocol); ja4s != "" {
			tlsInfo.JA4S = ja4s
		}
		_ = tlsConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 512)
		n, _ := tlsConn.Read(buf)
		banner = strings.TrimSpace(string(buf[:n]))
	}
	tlsInfo.JARM = tlsx.ComputeJARM(ctx, addr, sni, 900*time.Millisecond)

	return &schema.AssetRecord{
		TaskID:    target.TaskID,
		IP:        target.IP,
		Port:      target.Port,
		Transport: "tcp",
		Protocol:  "tls",
		SNI:       target.SNI,
		Banner:    banner,
		TLS:       tlsInfo,
		ProbedAt:  time.Now().UTC(),
	}, nil
}
