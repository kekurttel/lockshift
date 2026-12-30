package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
)

func TestUnconfirmedHost_ZeroPacketsSent(t *testing.T) {
	// Open a listening TCP socket and fail if ANY connection is ever accepted.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var accepted atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()

	cfgDir := t.TempDir()
	store, err := model.OpenConfirmationStore(model.ConfirmationConfig{ConfigDir: cfgDir})
	if err != nil {
		t.Fatal(err)
	}
	wsKey := store.WorkspaceKey("ws-test", t.TempDir())
	prober := NewProber(store)

	port := ln.Addr().(*net.TCPAddr).Port
	host := model.Host{
		Address:  "127.0.0.1",
		Port:     port,
		Protocol: "tls",
		System:   "edge",
	}

	res, err := prober.ProbeHost(context.Background(), host, ProbeOptions{WorkspaceKey: wsKey})
	if !errors.Is(err, ErrUnconfirmedHost) {
		t.Fatalf("expected ErrUnconfirmedHost, got %v", err)
	}
	if res.PacketsSent {
		t.Fatal("expected PacketsSent=false")
	}
	if res.SkipReason != model.SkipUnconfirmed {
		t.Fatalf("expected SkipReason=unconfirmed, got %q", res.SkipReason)
	}

	// Give the listener a brief moment to prove zero packets arrived.
	time.Sleep(50 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Fatalf("ZERO-PACKET VIOLATION: listener accepted %d connection(s) for unconfirmed host!", n)
	}
}

func TestProber_SSRFMappedIPv6RefusedWithoutAllowPrivate(t *testing.T) {
	cfgDir := t.TempDir()
	store, err := model.OpenConfirmationStore(model.ConfirmationConfig{ConfigDir: cfgDir})
	if err != nil {
		t.Fatal(err)
	}
	wsKey := store.WorkspaceKey("ws-ssrf", t.TempDir())

	// Confirmed WITHOUT allow_private!
	if _, err := store.Confirm(wsKey, "/tmp/ws", "", "::ffff:127.0.0.1", 443, "tls", "", false, nil, "test"); err != nil {
		t.Fatal(err)
	}
	prober := NewProber(store)
	res, err := prober.ProbeHost(context.Background(), model.Host{
		Address:  "::ffff:127.0.0.1",
		Port:     443,
		Protocol: "tls",
		System:   "edge",
	}, ProbeOptions{WorkspaceKey: wsKey})
	if !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP for ::ffff:127.0.0.1 without allow_private, got %v", err)
	}
	if res.PacketsSent {
		t.Fatal("expected PacketsSent=false on SSRF rejection")
	}
}

func TestProber_ConfirmedLoopbackTLSProducesAssets(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9),
		Subject:               pkix.Name{CommonName: "lockshift-e2e.local"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	port, stop := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer stop()

	cfgDir := t.TempDir()
	store, err := model.OpenConfirmationStore(model.ConfirmationConfig{ConfigDir: cfgDir})
	if err != nil {
		t.Fatal(err)
	}
	wsKey := store.WorkspaceKey("ws-e2e", t.TempDir())
	if _, err := store.Confirm(wsKey, "/tmp/ws", "", "127.0.0.1", port, "tls", "", true, []string{"127.0.0.1"}, "local test"); err != nil {
		t.Fatal(err)
	}

	db, err := kb.Default()
	if err != nil {
		t.Fatal(err)
	}

	prober := NewProber(store)
	fixedNow := func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) }
	res, err := prober.ProbeHost(context.Background(), model.Host{
		Address:  "127.0.0.1",
		Port:     port,
		Protocol: "tls",
		System:   "edge",
	}, ProbeOptions{
		WorkspaceKey: wsKey,
		Clock:        fixedNow,
		WithCerts:    true,
		KB:           db,
	})
	if err != nil {
		t.Fatalf("ProbeHost failed: %v", err)
	}
	if !res.PacketsSent || res.PinnedIP != "127.0.0.1" {
		t.Fatalf("unexpected probe meta: %+v", res)
	}
	if res.ConnsUsed > MaxConnsPerHost {
		t.Fatalf("exceeded connection cap: %d", res.ConnsUsed)
	}
	if res.TLS == nil || res.TLS.Verdict != "hybrid-preferred" {
		t.Fatalf("expected hybrid-preferred TLS verdict, got %+v", res.TLS)
	}
	if len(res.Assets) < 2 {
		t.Fatalf("expected kex + cert assets, got %d", len(res.Assets))
	}
}
