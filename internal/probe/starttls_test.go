package probe

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func runMockSTARTTLS(t *testing.T, proto, host string, serverFn func(net.Conn)) (STARTTLSResult, error) {
	t.Helper()
	c, s := net.Pipe()
	defer func() { _ = c.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = s.Close() }()
		_ = s.SetDeadline(time.Now().Add(3 * time.Second))
		serverFn(s)
	}()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	res, err := NegotiateSTARTTLS(c, proto, host)
	_ = c.Close()
	<-done
	return res, err
}

func TestSTARTTLS_SMTP_TrailingPlaintextAndRefusal(t *testing.T) {
	res, err := runMockSTARTTLS(t, "smtp", "mail.example.com", func(s net.Conn) {
		_, _ = io.WriteString(s, "220 mail ESMTP\r\n")
		br := bufio.NewReader(s)
		line, _ := br.ReadString('\n')
		if !strings.HasPrefix(line, "EHLO ") {
			return
		}
		_, _ = io.WriteString(s, "250-mail\r\n250 STARTTLS\r\n")
		_, _ = br.ReadString('\n')
		// Send 220 plus trailing injected plaintext command response.
		_, _ = io.WriteString(s, "220 Ready to start TLS\r\nINJECTED\r\n")
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !res.Upgraded || !res.TrailingPlaintext {
		t.Fatalf("expected upgraded + trailing plaintext, got %+v", res)
	}

	res2, err2 := runMockSTARTTLS(t, "smtp", "mail.example.com", func(s net.Conn) {
		_, _ = io.WriteString(s, "220 mail ESMTP\r\n")
		br := bufio.NewReader(s)
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(s, "250 mail\r\n")
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(s, "502 Not implemented\r\n")
	})
	if !errors.Is(err2, ErrCleartext) || !res2.Cleartext {
		t.Fatalf("expected ErrCleartext, got res=%+v err=%v", res2, err2)
	}
}

func TestSTARTTLS_PostgreSQL(t *testing.T) {
	res, err := runMockSTARTTLS(t, "postgresql", "db.example.com", func(s net.Conn) {
		var buf [8]byte
		_, _ = io.ReadFull(s, buf[:])
		if binary.BigEndian.Uint32(buf[0:4]) == 8 && binary.BigEndian.Uint32(buf[4:8]) == 80877103 {
			_, _ = s.Write([]byte{'S'})
		}
	})
	if err != nil || !res.Upgraded {
		t.Fatalf("expected PG upgrade, got %+v err=%v", res, err)
	}

	resN, errN := runMockSTARTTLS(t, "postgresql", "db.example.com", func(s net.Conn) {
		var buf [8]byte
		_, _ = io.ReadFull(s, buf[:])
		_, _ = s.Write([]byte{'N'})
	})
	if !errors.Is(errN, ErrCleartext) || !resN.Cleartext {
		t.Fatalf("expected PG cleartext refusal, got %+v err=%v", resN, errN)
	}
}

func TestSTARTTLS_IMAP_POP3_FTP_LDAP_MySQL_XMPP(t *testing.T) {
	// IMAP
	if r, e := runMockSTARTTLS(t, "imap", "imap.example.com", func(s net.Conn) {
		_, _ = io.WriteString(s, "* OK IMAP ready\r\n")
		br := bufio.NewReader(s)
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(s, "a OK Begin TLS\r\n")
	}); e != nil || !r.Upgraded {
		t.Fatalf("IMAP failed: %+v %v", r, e)
	}

	// POP3
	if r, e := runMockSTARTTLS(t, "pop3", "pop.example.com", func(s net.Conn) {
		_, _ = io.WriteString(s, "+OK POP3 ready\r\n")
		br := bufio.NewReader(s)
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(s, "+OK Begin TLS\r\n")
	}); e != nil || !r.Upgraded {
		t.Fatalf("POP3 failed: %+v %v", r, e)
	}

	// FTP
	if r, e := runMockSTARTTLS(t, "ftp", "ftp.example.com", func(s net.Conn) {
		_, _ = io.WriteString(s, "220 FTP ready\r\n")
		br := bufio.NewReader(s)
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(s, "234 Proceed with negotiation\r\n")
	}); e != nil || !r.Upgraded {
		t.Fatalf("FTP failed: %+v %v", r, e)
	}

	// LDAP
	if r, e := runMockSTARTTLS(t, "ldap", "ldap.example.com", func(s net.Conn) {
		buf := make([]byte, 64)
		_, _ = s.Read(buf)
		// LDAP ExtendedResponse resultCode=0 (success)
		resp := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}
		_, _ = s.Write(resp)
	}); e != nil || !r.Upgraded {
		t.Fatalf("LDAP failed: %+v %v", r, e)
	}

	// MySQL with CLIENT_SSL advertised
	if r, e := runMockSTARTTLS(t, "mysql", "mysql.example.com", func(s net.Conn) {
		var p []byte
		p = append(p, 10)
		p = append(p, []byte("8.0.0\x00")...)
		p = append(p, 1, 0, 0, 0) // conn id
		p = append(p, 1, 2, 3, 4, 5, 6, 7, 8)
		p = append(p, 0)          // filler
		p = append(p, 0x00, 0x08) // CLIENT_SSL
		hdr := []byte{byte(len(p)), byte(len(p) >> 8), byte(len(p) >> 16), 0}
		_, _ = s.Write(append(hdr, p...))
		var sslReq [36]byte
		_, _ = io.ReadFull(s, sslReq[:])
	}); e != nil || !r.Upgraded {
		t.Fatalf("MySQL failed: %+v %v", r, e)
	}

	// XMPP
	if r, e := runMockSTARTTLS(t, "xmpp", "xmpp.example.com", func(s net.Conn) {
		buf := make([]byte, 512)
		_, _ = s.Read(buf)
		_, _ = io.WriteString(s, `<stream:stream><stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>`)
		_, _ = s.Read(buf)
		_, _ = io.WriteString(s, `<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`)
	}); e != nil || !r.Upgraded {
		t.Fatalf("XMPP failed: %+v %v", r, e)
	}
}
