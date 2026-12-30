package probe

import (
	"bufio"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

// ErrCleartext indicates the server refused STARTTLS/TLS upgrade and operates in cleartext (NET-CLEARTEXT).
var ErrCleartext = errors.New("NET-CLEARTEXT: server refused TLS upgrade")

// STARTTLSResult records the outcome of a STARTTLS negotiation attempt.
type STARTTLSResult struct {
	Protocol          string `json:"protocol"`
	Upgraded          bool   `json:"upgraded"`
	Cleartext         bool   `json:"cleartext"`
	TrailingPlaintext bool   `json:"trailing_plaintext,omitempty"`
	TrailingBytes     int    `json:"trailing_bytes,omitempty"`
	DirectALPN        bool   `json:"direct_alpn,omitempty"`
	Detail            string `json:"detail,omitempty"`
}

// boundedLineReader reads lines capped at MaxSTARTTLSLineLen, MaxSTARTTLSLines,
// and MaxSTARTTLSBytes per spec 06 §9.
type boundedLineReader struct {
	br    *bufio.Reader
	lines int
	bytes int
}

func newBoundedLineReader(conn net.Conn) *boundedLineReader {
	return &boundedLineReader{br: bufio.NewReaderSize(conn, MaxSTARTTLSLineLen+2)}
}

func (r *boundedLineReader) readLine() (string, error) {
	if r.lines >= MaxSTARTTLSLines {
		return "", fmt.Errorf("STARTTLS line limit (%d) exceeded", MaxSTARTTLSLines)
	}
	var line []byte
	for {
		chunk, isPrefix, err := r.br.ReadLine()
		r.bytes += len(chunk) + 1
		if r.bytes > MaxSTARTTLSBytes {
			return "", fmt.Errorf("STARTTLS byte limit (%d) exceeded", MaxSTARTTLSBytes)
		}
		if len(line)+len(chunk) > MaxSTARTTLSLineLen {
			return "", fmt.Errorf("STARTTLS line exceeds %d bytes", MaxSTARTTLSLineLen)
		}
		line = append(line, chunk...)
		if err != nil {
			if len(line) > 0 && errors.Is(err, io.EOF) {
				r.lines++
				return string(line), nil
			}
			return "", err
		}
		if !isPrefix {
			r.lines++
			return string(line), nil
		}
	}
}

func (r *boundedLineReader) discardTrailing() (bool, int) {
	n := r.br.Buffered()
	if n > 0 {
		_, _ = r.br.Discard(n)
		return true, n
	}
	return false, 0
}

// IsSTARTTLSProtocol reports whether proto requires a STARTTLS upgrade before TLS probing.
func IsSTARTTLSProtocol(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "smtp", "imap", "pop3", "ldap", "postgresql", "postgres", "mysql", "ftp", "xmpp":
		return true
	}
	return false
}

// NegotiateSTARTTLS upgrades an established TCP connection using the protocol's
// STARTTLS command per spec 06 §9.1. On refusal it returns ErrCleartext and sets
// res.Cleartext = true. Trailing plaintext buffered after the go-ahead is
// discarded and noted in res.
func NegotiateSTARTTLS(conn net.Conn, proto, host string) (STARTTLSResult, error) {
	p := strings.ToLower(strings.TrimSpace(proto))
	res := STARTTLSResult{Protocol: p}
	switch p {
	case "smtp":
		return negotiateSMTP(conn, res)
	case "imap":
		return negotiateIMAP(conn, res)
	case "pop3":
		return negotiatePOP3(conn, res)
	case "ldap":
		return negotiateLDAP(conn, res)
	case "postgresql", "postgres":
		return negotiatePostgreSQL(conn, res)
	case "mysql":
		return negotiateMySQL(conn, res)
	case "ftp":
		return negotiateFTP(conn, res)
	case "xmpp":
		return negotiateXMPP(conn, host, res)
	default:
		return res, fmt.Errorf("unsupported STARTTLS protocol %q", proto)
	}
}

func readSMTPReply(lr *boundedLineReader) (string, string, error) {
	var last string
	for {
		line, err := lr.readLine()
		if err != nil {
			return "", "", err
		}
		last = line
		if len(line) < 3 {
			return "", line, fmt.Errorf("malformed SMTP reply")
		}
		code := line[:3]
		if len(line) == 3 || line[3] == ' ' {
			return code, last, nil
		}
	}
}

func negotiateSMTP(conn net.Conn, res STARTTLSResult) (STARTTLSResult, error) {
	lr := newBoundedLineReader(conn)
	code, line, err := readSMTPReply(lr)
	if err != nil {
		return res, err
	}
	if !strings.HasPrefix(code, "2") {
		res.Detail = line
		return res, fmt.Errorf("SMTP greeting rejected: %s", code)
	}
	if _, err := io.WriteString(conn, "EHLO lockshift.invalid\r\n"); err != nil {
		return res, err
	}
	code, line, err = readSMTPReply(lr)
	if err != nil {
		return res, err
	}
	if !strings.HasPrefix(code, "2") {
		res.Detail = line
		return res, fmt.Errorf("SMTP EHLO rejected: %s", code)
	}
	if _, err := io.WriteString(conn, "STARTTLS\r\n"); err != nil {
		return res, err
	}
	code, line, err = readSMTPReply(lr)
	if err != nil {
		return res, err
	}
	if code != "220" {
		res.Cleartext = true
		res.Detail = fmt.Sprintf("SMTP STARTTLS refused (%s)", code)
		return res, ErrCleartext
	}
	res.TrailingPlaintext, res.TrailingBytes = lr.discardTrailing()
	res.Upgraded = true
	res.Detail = line
	return res, nil
}

func negotiateIMAP(conn net.Conn, res STARTTLSResult) (STARTTLSResult, error) {
	lr := newBoundedLineReader(conn)
	// Read greeting (* OK ...)
	if _, err := lr.readLine(); err != nil {
		return res, err
	}
	if _, err := io.WriteString(conn, "a STARTTLS\r\n"); err != nil {
		return res, err
	}
	for {
		line, err := lr.readLine()
		if err != nil {
			return res, err
		}
		if strings.HasPrefix(line, "a ") {
			if strings.HasPrefix(strings.ToUpper(line), "A OK") {
				res.TrailingPlaintext, res.TrailingBytes = lr.discardTrailing()
				res.Upgraded = true
				res.Detail = line
				return res, nil
			}
			res.Cleartext = true
			res.Detail = "IMAP STARTTLS refused: " + line
			return res, ErrCleartext
		}
	}
}

func negotiatePOP3(conn net.Conn, res STARTTLSResult) (STARTTLSResult, error) {
	lr := newBoundedLineReader(conn)
	greet, err := lr.readLine()
	if err != nil {
		return res, err
	}
	if !strings.HasPrefix(greet, "+OK") {
		return res, fmt.Errorf("POP3 greeting rejected")
	}
	if _, err := io.WriteString(conn, "STLS\r\n"); err != nil {
		return res, err
	}
	line, err := lr.readLine()
	if err != nil {
		return res, err
	}
	if !strings.HasPrefix(line, "+OK") {
		res.Cleartext = true
		res.Detail = "POP3 STLS refused: " + line
		return res, ErrCleartext
	}
	res.TrailingPlaintext, res.TrailingBytes = lr.discardTrailing()
	res.Upgraded = true
	res.Detail = line
	return res, nil
}

// negotiateLDAP sends LDAP ExtendedRequest with OID 1.3.6.1.4.1.1466.20037 (RFC 4511/4513).
func negotiateLDAP(conn net.Conn, res STARTTLSResult) (STARTTLSResult, error) {
	// Pre-encoded BER LDAPv3 ExtendedRequest (msgID=1, requestName="1.3.6.1.4.1.1466.20037")
	oid := []byte("1.3.6.1.4.1.1466.20037")
	extReq := make([]byte, 0, 2+len(oid))
	extReq = append(extReq, 0x80, byte(len(oid))) // context [0] IMPLICIT LDAPOID
	extReq = append(extReq, oid...)

	msg := make([]byte, 0, 5+len(extReq))
	msg = append(msg, 0x02, 0x01, 0x01) // messageID = 1
	msg = append(msg, 0x77, byte(len(extReq)))
	msg = append(msg, extReq...)

	pkt := make([]byte, 0, 2+len(msg))
	pkt = append(pkt, 0x30, byte(len(msg)))
	pkt = append(pkt, msg...)

	if _, err := conn.Write(pkt); err != nil {
		return res, err
	}

	// Read BER response bounded by MaxSTARTTLSBytes.
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return res, err
	}
	if hdr[0] != 0x30 {
		return res, fmt.Errorf("unexpected LDAP response tag 0x%02x", hdr[0])
	}
	respLen, err := readBERLen(conn, hdr[1])
	if err != nil || respLen > MaxSTARTTLSBytes {
		return res, fmt.Errorf("invalid LDAP response length %d", respLen)
	}
	body := make([]byte, respLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		return res, err
	}
	resultCode, ok := parseLDAPResultCode(body)
	if !ok {
		return res, fmt.Errorf("could not parse LDAP ExtendedResponse")
	}
	if resultCode != 0 {
		res.Cleartext = true
		res.Detail = fmt.Sprintf("LDAP StartTLS refused (resultCode=%d)", resultCode)
		return res, ErrCleartext
	}
	res.Upgraded = true
	res.Detail = "LDAP StartTLS accepted"
	return res, nil
}

func readBERLen(r io.Reader, first byte) (int, error) {
	if first&0x80 == 0 {
		return int(first), nil
	}
	numBytes := int(first & 0x7f)
	if numBytes == 0 || numBytes > 4 {
		return 0, fmt.Errorf("unsupported BER length octets %d", numBytes)
	}
	buf := make([]byte, numBytes)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, err
	}
	var n int
	for _, b := range buf {
		n = (n << 8) | int(b)
	}
	return n, nil
}

func parseBERLenBytes(b []byte) (length int, consumed int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	if b[0]&0x80 == 0 {
		return int(b[0]), 1, true
	}
	n := int(b[0] & 0x7f)
	if n == 0 || n > 4 || 1+n > len(b) {
		return 0, 0, false
	}
	var l int
	for i := 0; i < n; i++ {
		l = (l << 8) | int(b[1+i])
	}
	return l, 1 + n, true
}

func parseLDAPResultCode(body []byte) (int, bool) {
	// Skip messageID INTEGER (0x02)
	pos := 0
	if pos >= len(body) || body[pos] != 0x02 {
		return 0, false
	}
	idLen, c, ok := parseBERLenBytes(body[pos+1:])
	if !ok {
		return 0, false
	}
	pos += 1 + c + idLen
	// Expect ExtendedResponse [APPLICATION 24] (0x78)
	if pos >= len(body) || body[pos] != 0x78 {
		return 0, false
	}
	extLen, c, ok := parseBERLenBytes(body[pos+1:])
	if !ok || pos+1+c+extLen > len(body) {
		return 0, false
	}
	ext := body[pos+1+c : pos+1+c+extLen]
	// First element inside ExtendedResponse is ENUMERATED resultCode (0x0a)
	if len(ext) < 3 || ext[0] != 0x0a {
		return 0, false
	}
	rcLen, rcC, ok := parseBERLenBytes(ext[1:])
	if !ok || rcLen != 1 || 1+rcC+rcLen > len(ext) {
		return 0, false
	}
	return int(ext[1+rcC]), true
}

// negotiatePostgreSQL sends SSLRequest (length 8, code 80877103) and reads 1-byte S/N.
func negotiatePostgreSQL(conn net.Conn, res STARTTLSResult) (STARTTLSResult, error) {
	var req [8]byte
	binary.BigEndian.PutUint32(req[0:4], 8)
	binary.BigEndian.PutUint32(req[4:8], 80877103)
	if _, err := conn.Write(req[:]); err != nil {
		return res, err
	}
	var resp [1]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return res, err
	}
	switch resp[0] {
	case 'S':
		res.Upgraded = true
		res.Detail = "PostgreSQL SSLRequest accepted"
		return res, nil
	case 'N':
		res.Cleartext = true
		res.Detail = "PostgreSQL SSLRequest refused (N)"
		return res, ErrCleartext
	default:
		return res, fmt.Errorf("unexpected PostgreSQL SSLRequest byte 0x%02x", resp[0])
	}
}

// PostgreSQLDirectALPN is the ALPN protocol identifier for PostgreSQL 17+ direct TLS.
const PostgreSQLDirectALPN = "postgresql"

// negotiateMySQL reads the initial server handshake greeting and sends a 32-byte
// SSLRequest packet if CLIENT_SSL (0x00000800) is advertised.
func negotiateMySQL(conn net.Conn, res STARTTLSResult) (STARTTLSResult, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return res, err
	}
	pktLen := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	if pktLen < 20 || pktLen > MaxSTARTTLSBytes {
		return res, fmt.Errorf("invalid MySQL greeting length %d", pktLen)
	}
	payload := make([]byte, pktLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return res, err
	}
	if payload[0] == 0xff {
		return res, fmt.Errorf("MySQL server returned error packet")
	}
	// Protocol v10: version(1), server_version(NUL-term), conn_id(4), auth_data_1(8), filler(1), cap_low(2)
	nul := -1
	for i := 1; i < len(payload); i++ {
		if payload[i] == 0 {
			nul = i
			break
		}
	}
	if nul < 0 || nul+1+4+8+1+2 > len(payload) {
		return res, fmt.Errorf("truncated MySQL greeting")
	}
	capLow := binary.LittleEndian.Uint16(payload[nul+1+4+8+1:])
	const clientSSL = uint16(0x0800)
	if capLow&clientSSL == 0 {
		res.Cleartext = true
		res.Detail = "MySQL server does not advertise CLIENT_SSL"
		return res, ErrCleartext
	}

	// Build 32-byte SSLRequest packet with seq=1.
	var sslReq [36]byte
	sslReq[0] = 32
	sslReq[3] = 1 // sequence_id
	caps := uint32(0x00000800 | 0x00000200 | 0x00008000 | 0x00080000) // SSL | PROTOCOL_41 | SECURE_CONN | PLUGIN_AUTH
	binary.LittleEndian.PutUint32(sslReq[4:8], caps)
	binary.LittleEndian.PutUint32(sslReq[8:12], 16*1024*1024) // max_packet_size
	sslReq[12] = 45                                           // utf8mb4
	if _, err := conn.Write(sslReq[:]); err != nil {
		return res, err
	}
	res.Upgraded = true
	res.Detail = "MySQL SSLRequest sent"
	return res, nil
}

func negotiateFTP(conn net.Conn, res STARTTLSResult) (STARTTLSResult, error) {
	lr := newBoundedLineReader(conn)
	code, line, err := readSMTPReply(lr)
	if err != nil {
		return res, err
	}
	if !strings.HasPrefix(code, "2") {
		return res, fmt.Errorf("FTP greeting rejected: %s", line)
	}
	if _, err := io.WriteString(conn, "AUTH TLS\r\n"); err != nil {
		return res, err
	}
	code, line, err = readSMTPReply(lr)
	if err != nil {
		return res, err
	}
	if code != "234" {
		res.Cleartext = true
		res.Detail = fmt.Sprintf("FTP AUTH TLS refused (%s)", code)
		return res, ErrCleartext
	}
	res.TrailingPlaintext, res.TrailingBytes = lr.discardTrailing()
	res.Upgraded = true
	res.Detail = line
	return res, nil
}

func negotiateXMPP(conn net.Conn, host string, res STARTTLSResult) (STARTTLSResult, error) {
	if err := ValidateHostOrSNI(host); err != nil {
		return res, err
	}
	var escBuf strings.Builder
	if err := xml.EscapeText(&escBuf, []byte(host)); err != nil {
		return res, err
	}
	streamOpen := fmt.Sprintf(
		`<?xml version='1.0'?><stream:stream to='%s' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`,
		escBuf.String(),
	)
	if _, err := io.WriteString(conn, streamOpen); err != nil {
		return res, err
	}
	// Read server stream header + features (bounded).
	resp, err := readUntilAny(conn, MaxSTARTTLSBytes, "</stream:features>", "<proceed", "<failure")
	if err != nil {
		return res, err
	}
	if !strings.Contains(resp, "starttls") && !strings.Contains(resp, "urn:ietf:params:xml:ns:xmpp-tls") {
		res.Cleartext = true
		res.Detail = "XMPP server does not offer starttls"
		return res, ErrCleartext
	}
	if _, err := io.WriteString(conn, "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"); err != nil {
		return res, err
	}
	resp2, err := readUntilAny(conn, MaxSTARTTLSBytes, "/>", "</proceed>", "</failure>")
	if err != nil {
		return res, err
	}
	if !strings.Contains(resp2, "<proceed") {
		res.Cleartext = true
		res.Detail = "XMPP starttls refused"
		return res, ErrCleartext
	}
	res.Upgraded = true
	res.Detail = "XMPP starttls proceed"
	return res, nil
}

func readUntilAny(conn net.Conn, maxBytes int, markers ...string) (string, error) {
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 512)
	for len(buf) < maxBytes {
		n, err := conn.Read(tmp)
		if n > 0 {
			remain := maxBytes - len(buf)
			if n > remain {
				n = remain
			}
			buf = append(buf, tmp[:n]...)
			s := string(buf)
			for _, m := range markers {
				if strings.Contains(s, m) {
					return s, nil
				}
			}
		}
		if err != nil {
			if len(buf) > 0 && errors.Is(err, io.EOF) {
				return string(buf), nil
			}
			return string(buf), err
		}
	}
	return string(buf), fmt.Errorf("STARTTLS response exceeded %d bytes", maxBytes)
}
