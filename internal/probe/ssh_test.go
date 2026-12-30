package probe

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestSSHLoopbackServerAndPreBanner(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	authAttempted := false
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			authAttempted = true
			return nil, nil
		},
		ServerVersion: "SSH-2.0-OpenSSH_10.6",
	}
	srvCfg.AddHostKey(signer)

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
				// Emit 3 pre-banner lines before SSH identification string.
				_, _ = conn.Write([]byte("Welcome line 1\r\nWelcome line 2\r\nWelcome line 3\r\n"))
				_, _, _, _ = ssh.NewServerConn(conn, srvCfg)
			}(c)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	res, err := RunSSHProbe(context.Background(), netip.MustParseAddr("127.0.0.1"), port, 3*time.Second, newConnBudget(MaxConnsPerHost))
	if err != nil {
		t.Fatalf("RunSSHProbe failed: %v", err)
	}
	if res.PreBannerLines != 3 {
		t.Fatalf("expected 3 pre-banner lines, got %d", res.PreBannerLines)
	}
	if !strings.HasPrefix(res.Banner, "SSH-2.0-OpenSSH_10.6") {
		t.Fatalf("unexpected banner: %q", res.Banner)
	}
	if len(res.HostKeys) == 0 || res.HostKeys[0].KeyFamily != "EdDSA" {
		t.Fatalf("expected EdDSA host key, got %+v", res.HostKeys)
	}
	if authAttempted {
		t.Fatal("user authentication MUST NEVER be attempted")
	}
	if res.ConnsUsed > MaxConnsPerHost {
		t.Fatalf("exceeded connection cap: %d", res.ConnsUsed)
	}
	if res.ClientVerdicts["OpenSSH-8.9"] == "" || res.ClientVerdicts["PuTTY"] == "" {
		t.Fatalf("missing named-client verdicts: %+v", res.ClientVerdicts)
	}
}

func TestComputeSSHClientVerdicts(t *testing.T) {
	serverKex := []string{
		"curve25519-sha256",
		"mlkem768x25519-sha256",
		"ext-info-s",
		"kex-strict-s-v00@openssh.com",
	}
	alg, cls := ComputeSSHClientVerdicts(serverKex)
	if alg["OpenSSH-10.x"] != "mlkem768x25519-sha256" || cls["OpenSSH-10.x"] != "hybrid-pq" {
		t.Fatalf("OpenSSH-10.x verdict wrong: %s (%s)", alg["OpenSSH-10.x"], cls["OpenSSH-10.x"])
	}
	if alg["OpenSSH-9.6"] != "curve25519-sha256" || cls["OpenSSH-9.6"] != "classical" {
		t.Fatalf("OpenSSH-9.6 verdict wrong: %s (%s)", alg["OpenSSH-9.6"], cls["OpenSSH-9.6"])
	}
	if alg["OpenSSH-8.9"] != "curve25519-sha256" {
		t.Fatalf("OpenSSH-8.9 verdict wrong: %s", alg["OpenSSH-8.9"])
	}
}
