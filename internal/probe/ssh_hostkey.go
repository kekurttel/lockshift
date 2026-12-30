package probe

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// knownSSHHostKeyAlgs are probed sequentially (capped at MaxSSHHostKeyProbes = 8)
// within the per-host 16-connection budget (AT-15, spec 06 §9.3).
var knownSSHHostKeyAlgs = []string{
	"ssh-mldsa44-ed25519",
	"ssh-mldsa44-ed25519@openssh.com",
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256,
	ssh.KeyAlgoECDSA384,
	ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA256,
	ssh.KeyAlgoRSASHA512,
}

var errHostKeyRecorded = errors.New("lockshift: host key recorded, aborting before user auth")

// ProbeSSHHostKeys connects using golang.org/x/crypto/ssh with a recording
// HostKeyCallback that always returns an error so zero user authentication occurs.
// Probes at most MaxSSHHostKeyProbes distinct host-key algorithms advertised by the server
// (or the default list if advertised is empty), respecting the per-host connBudget.
func ProbeSSHHostKeys(
	ctx context.Context,
	pinned netip.Addr,
	port int,
	connTimeout time.Duration,
	advertised []string,
	budget *connBudget,
) ([]SSHHostKeyResult, error) {
	if connTimeout <= 0 {
		connTimeout = DefaultConnTimeout
	}
	if budget == nil {
		budget = newConnBudget(MaxConnsPerHost)
	}

	candidates := selectHostKeyCandidates(advertised)
	seenFP := make(map[string]struct{}, len(candidates))
	var results []SSHHostKeyResult

	for _, alg := range candidates {
		if ctx.Err() != nil {
			return results, ctx.Err()
		}
		if err := budget.take(); err != nil {
			break
		}
		hk, ok := probeOneSSHHostKey(ctx, pinned, port, connTimeout, alg)
		if !ok {
			continue
		}
		key := hk.Algorithm + ":" + hk.Fingerprint
		if _, dup := seenFP[key]; dup {
			continue
		}
		seenFP[key] = struct{}{}
		results = append(results, hk)
	}

	return results, nil
}

func selectHostKeyCandidates(advertised []string) []string {
	if len(advertised) == 0 {
		return knownSSHHostKeyAlgs
	}
	advSet := make(map[string]struct{}, len(advertised))
	for _, a := range advertised {
		advSet[a] = struct{}{}
	}
	var out []string
	for _, alg := range knownSSHHostKeyAlgs {
		if _, ok := advSet[alg]; ok {
			out = append(out, alg)
			if len(out) >= MaxSSHHostKeyProbes {
				return out
			}
		}
	}
	// If the server advertises ssh-rsa or rsa-sha2-* aliases not matched above, stop cleanly.
	return out
}

func probeOneSSHHostKey(ctx context.Context, pinned netip.Addr, port int, connTimeout time.Duration, hostKeyAlg string) (SSHHostKeyResult, bool) {
	conn, err := DialPinned(ctx, pinned, port, connTimeout)
	if err != nil {
		return SSHHostKeyResult{}, false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(connTimeout))

	var captured ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:              "lockshift-probe",
		ClientVersion:     LockshiftSSHBanner,
		HostKeyAlgorithms: []string{hostKeyAlg},
		Timeout:           connTimeout,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			captured = key
			return errHostKeyRecorded
		},
	}

	// Never attempts user authentication because HostKeyCallback always aborts before auth.
	c, _, _, _ := ssh.NewClientConn(conn, net.JoinHostPort(pinned.String(), "0"), cfg)
	if c != nil {
		_ = c.Close()
	}
	if captured == nil {
		return SSHHostKeyResult{}, false
	}
	return classifySSHPublicKey(captured), true
}

func classifySSHPublicKey(key ssh.PublicKey) SSHHostKeyResult {
	sum := sha256.Sum256(key.Marshal())
	fp := "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(sum[:]), "=")
	alg := key.Type()
	res := SSHHostKeyResult{
		Algorithm:   alg,
		KeyFamily:   "unknown",
		Fingerprint: fp,
	}
	switch alg {
	case ssh.KeyAlgoED25519:
		res.KeyFamily = "EdDSA"
		res.Curve = "Ed25519"
		res.Bits = 256
	case ssh.KeyAlgoECDSA256:
		res.KeyFamily = "ECDSA"
		res.Curve = "P-256"
		res.Bits = 256
	case ssh.KeyAlgoECDSA384:
		res.KeyFamily = "ECDSA"
		res.Curve = "P-384"
		res.Bits = 384
	case ssh.KeyAlgoECDSA521:
		res.KeyFamily = "ECDSA"
		res.Curve = "P-521"
		res.Bits = 521
	case ssh.KeyAlgoRSA, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512:
		res.KeyFamily = "RSA"
		if cp, ok := key.(ssh.CryptoPublicKey); ok {
			if pub, ok := cp.CryptoPublicKey().(interface{ Size() int }); ok {
				res.Bits = pub.Size() * 8
			}
		}
	case "ssh-mldsa44-ed25519":
		res.KeyFamily = "ML-DSA-44+Ed25519"
	case "ssh-mldsa44-ed25519@openssh.com":
		res.KeyFamily = "ML-DSA-44+Ed25519"
		res.Draft = true
	default:
		if strings.HasPrefix(alg, "ssh-mldsa-") {
			res.KeyFamily = "ML-DSA"
			res.Draft = true
		}
	}
	return res
}

// RunSSHProbe executes the full SSH probe (banner + KEXINIT + named-client verdicts
// + bounded host-key probing) against a pre-validated pinned IP.
func RunSSHProbe(ctx context.Context, pinned netip.Addr, port int, connTimeout time.Duration, budget *connBudget) (*SSHProbeResult, error) {
	if connTimeout <= 0 {
		connTimeout = DefaultConnTimeout
	}
	if budget == nil {
		budget = newConnBudget(MaxConnsPerHost)
	}
	if err := budget.take(); err != nil {
		return nil, err
	}
	startUsed := budget.used - 1

	conn, err := DialPinned(ctx, pinned, port, connTimeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(connTimeout))
	banner, preLines, ki, err := ExchangeSSHKexInit(conn)
	_ = conn.Close()
	if err != nil {
		return nil, err
	}

	algByClient, classByClient := ComputeSSHClientVerdicts(ki.KexAlgorithms)
	res := &SSHProbeResult{
		Banner:             banner,
		PreBannerLines:     preLines,
		KexInit:            ki,
		ClientVerdicts:     algByClient,
		ClientVerdictClass: classByClient,
		Verdict:            SummarizeSSHVerdict(ki, classByClient),
	}

	hks, _ := ProbeSSHHostKeys(ctx, pinned, port, connTimeout, ki.ServerHostKeyAlgorithms, budget)
	res.HostKeys = hks
	res.ConnsUsed = budget.used - startUsed
	return res, nil
}
