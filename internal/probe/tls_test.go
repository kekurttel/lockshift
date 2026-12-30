package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func selfSignedECDSA(t *testing.T, curve elliptic.Curve, isCA bool) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "lockshift-test.local"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"lockshift-test.local"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: cert}, cert
}

func selfSignedRSA(t *testing.T, bits int) tls.Certificate {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "lockshift-rsa.local"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func startTLSServer(t *testing.T, cfg *tls.Config) (int, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func TestLoopbackTLS_Verdicts(t *testing.T) {
	ctx := context.Background()
	loop := netip.MustParseAddr("127.0.0.1")
	p256Cert, parsedP256 := selfSignedECDSA(t, elliptic.P256(), true)
	rsaCert := selfSignedRSA(t, 2048)

	// 1. Go 1.27 default hybrid-preferred
	t.Run("hybrid-preferred", func(t *testing.T) {
		port, stop := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{p256Cert}})
		defer stop()
		sum, err := RunInstrumentR(ctx, loop, port, "localhost", 3*time.Second, newConnBudget(MaxConnsPerHost), nil)
		if err != nil {
			t.Fatal(err)
		}
		if sum.Verdict != "hybrid-preferred" {
			t.Fatalf("got verdict %q, want hybrid-preferred (probes=%+v)", sum.Verdict, sum.Probes)
		}
		if sum.ConnsUsed > MaxConnsPerHost {
			t.Fatalf("exceeded conns cap: %d", sum.ConnsUsed)
		}

		// Instrument G captures P-256 CA and recognizes root via checker.
		rootHash := sha256.Sum256(parsedP256.RawSubjectPublicKeyInfo)
		chain, err := RunInstrumentG(ctx, loop, port, "localhost", 3*time.Second, nil, newConnBudget(MaxConnsPerHost), nil, func(h [32]byte) bool {
			return h == rootHash
		}, true)
		if err != nil {
			t.Fatal(err)
		}
		if !chain.HasP256CA {
			t.Fatal("expected HasP256CA=true")
		}
		if len(chain.Certs) == 0 || chain.Certs[0].PublicRootScope != "public-pki" {
			t.Fatalf("expected public-pki scope, got %+v", chain.Certs)
		}
	})

	// 2. Classical-only
	t.Run("classical-only", func(t *testing.T) {
		port, stop := startTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{p256Cert},
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		})
		defer stop()
		sum, err := RunInstrumentR(ctx, loop, port, "localhost", 3*time.Second, newConnBudget(MaxConnsPerHost), nil)
		if err != nil {
			t.Fatal(err)
		}
		if sum.Verdict != "classical-only" {
			t.Fatalf("got verdict %q, want classical-only", sum.Verdict)
		}
	})

	// 3. Strict hybrid-only
	t.Run("hybrid-only", func(t *testing.T) {
		port, stop := startTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{p256Cert},
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		defer stop()
		sum, err := RunInstrumentR(ctx, loop, port, "localhost", 3*time.Second, newConnBudget(MaxConnsPerHost), nil)
		if err != nil {
			t.Fatal(err)
		}
		if sum.Verdict != "hybrid-only" {
			t.Fatalf("got verdict %q, want hybrid-only", sum.Verdict)
		}
	})

	// 4. TLS 1.2 RSAKT (mock TLS 1.2 server accepting TLS_RSA_WITH_AES_256_GCM_SHA384)
	t.Run("tls12-rsakt", func(t *testing.T) {
		_ = rsaCert
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
					hdr := make([]byte, 5)
					if _, err := io.ReadFull(conn, hdr); err != nil {
						return
					}
					l := int(binary.BigEndian.Uint16(hdr[3:5]))
					ch := make([]byte, l)
					if _, err := io.ReadFull(conn, ch); err != nil {
						return
					}
					// Always respond with TLS 1.2 ServerHello selecting 0x009d (TLS_RSA_WITH_AES_256_GCM_SHA384).
					shBody := make([]byte, 2+32+1+2+1)
					shBody[0], shBody[1] = 0x03, 0x03
					shBody[34] = 0
					shBody[35], shBody[36] = 0x00, 0x9d
					shBody[37] = 0
					hs := append([]byte{2, 0, 0, byte(len(shBody))}, shBody...)
					rec := []byte{22, 0x03, 0x03, byte(len(hs) >> 8), byte(len(hs))}
					_, _ = conn.Write(append(rec, hs...))
				}(c)
			}
		}()
		port := ln.Addr().(*net.TCPAddr).Port
		sum, err := RunInstrumentR(ctx, loop, port, "localhost", 3*time.Second, newConnBudget(MaxConnsPerHost), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !sum.RSAKTAccepted {
			t.Fatalf("expected RSAKTAccepted=true, got %+v", sum.Probes["T8"])
		}
	})
}

func TestSizeIntolerantMiddleboxProxy(t *testing.T) {
	p256Cert, _ := selfSignedECDSA(t, elliptic.P256(), false)
	backendPort, stop := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{p256Cert}})
	defer stop()

	// Proxy that drops ClientHellos larger than 1200 bytes (simulating broken middlebox).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			cli, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 4096)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				if n > 1200 {
					// Drop immediately without sending alert.
					return
				}
				up, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(backendPort)), time.Second)
				if err != nil {
					return
				}
				defer func() { _ = up.Close() }()
				_, _ = up.Write(buf[:n])
				go func() { _, _ = io.Copy(up, c) }()
				_, _ = io.Copy(c, up)
			}(cli)
		}
	}()

	proxyPort := ln.Addr().(*net.TCPAddr).Port
	sum, err := RunInstrumentR(context.Background(), netip.MustParseAddr("127.0.0.1"), proxyPort, "localhost", 3*time.Second, newConnBudget(MaxConnsPerHost), nil)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Verdict != "size-intolerant" {
		t.Fatalf("got verdict %q, want size-intolerant (T1=%+v T5=%+v T6=%+v)", sum.Verdict, sum.Probes["T1"], sum.Probes["T5"], sum.Probes["T6"])
	}
}

func TestConsistencyCheck_MixedLoadBalancer(t *testing.T) {
	p256Cert, _ := selfSignedECDSA(t, elliptic.P256(), false)
	hybridPort, stopH := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{p256Cert}})
	defer stopH()
	classPort, stopC := startTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{p256Cert},
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	defer stopC()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var counter atomic.Uint64
	go func() {
		for {
			cli, err := ln.Accept()
			if err != nil {
				return
			}
			idx := counter.Add(1)
			go func(c net.Conn, n uint64) {
				defer func() { _ = c.Close() }()
				target := hybridPort
				if n%2 == 0 {
					target = classPort
				}
				up, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(target)), time.Second)
				if err != nil {
					return
				}
				defer func() { _ = up.Close() }()
				go func() { _, _ = io.Copy(up, c) }()
				_, _ = io.Copy(c, up)
			}(cli, idx)
		}
	}()

	lbPort := ln.Addr().(*net.TCPAddr).Port
	stable, unstable, _, err := RunConsistencyCheck(context.Background(), netip.MustParseAddr("127.0.0.1"), lbPort, "localhost", 3*time.Second, 3, newConnBudget(MaxConnsPerHost), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if stable || len(unstable) == 0 {
		t.Fatalf("expected unstable mixed load balancer, got stable=%v unstable=%v", stable, unstable)
	}
}

func itoa(n int) string {
	var b [20]byte
	i := len(b)
	if n == 0 {
		return "0"
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
