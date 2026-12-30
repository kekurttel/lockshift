package rehearse

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"net"
	"runtime"
	"sort"
	"time"

	"github.com/kekurttel/lockshift/internal/model"
)

// SpeedOptions controls warmup and iteration counts for RunSpeedBenchmark.
type SpeedOptions struct {
	WarmupOps  int
	Iterations int
	Clock      model.Clock
}

// RunSpeedBenchmark times real Go 1.27.5 crypto primitives and loopback TLS 1.3
// handshakes side by side, tagged with the exact machine tuple.
func RunSpeedBenchmark(opts SpeedOptions) (*SpeedReport, error) {
	if opts.WarmupOps <= 0 {
		opts.WarmupOps = 5
	}
	if opts.Iterations <= 0 {
		opts.Iterations = 50
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}

	rep := &SpeedReport{
		SchemaVersion: model.SchemaVersion,
		Machine: MachineTuple{
			OS:        runtime.GOOS,
			Arch:      runtime.GOARCH,
			NumCPU:    runtime.NumCPU(),
			GoVersion: runtime.Version(),
			Timestamp: clock().UTC().Format(time.RFC3339),
		},
	}

	msg := []byte("lockshift-rehearse-speed-benchmark-payload")
	digest := sha256.Sum256(msg)

	measure := func(alg, op string, iters int, fn func() error) error {
		if iters < 1 {
			iters = 1
		}
		for i := 0; i < opts.WarmupOps && i < 3; i++ {
			if err := fn(); err != nil {
				return fmt.Errorf("%s %s warmup: %w", alg, op, err)
			}
		}
		samples := make([]time.Duration, iters)
		for i := 0; i < iters; i++ {
			t0 := time.Now()
			if err := fn(); err != nil {
				return fmt.Errorf("%s %s: %w", alg, op, err)
			}
			samples[i] = time.Since(t0)
		}
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		med := samples[len(samples)/2]
		p95Idx := (len(samples)*95+99)/100 - 1
		if p95Idx < 0 {
			p95Idx = 0
		}
		if p95Idx >= len(samples) {
			p95Idx = len(samples) - 1
		}
		p95 := samples[p95Idx]
		var ops float64
		if med > 0 {
			ops = float64(time.Second) / float64(med)
		}
		rep.Ops = append(rep.Ops, OpTiming{
			Algorithm:  alg,
			Operation:  op,
			Iterations: iters,
			MedianUS:   float64(med.Microseconds()),
			P95US:      float64(p95.Microseconds()),
			OpsPerSec:  ops,
		})
		return nil
	}

	iters := opts.Iterations
	rsaKeygenIters := iters / 10
	if rsaKeygenIters < 3 {
		rsaKeygenIters = 3
	}

	// X25519
	xPeer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := measure("X25519", "keygen", iters, func() error {
		_, err := ecdh.X25519().GenerateKey(rand.Reader)
		return err
	}); err != nil {
		return nil, err
	}
	xPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if err := measure("X25519", "agree", iters, func() error {
		_, err := xPriv.ECDH(xPeer.PublicKey())
		return err
	}); err != nil {
		return nil, err
	}

	// ML-KEM-768
	dk768, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	ek768 := dk768.EncapsulationKey()
	_, ct768 := ek768.Encapsulate()
	if err := measure("ML-KEM-768", "keygen", iters, func() error {
		_, err := mlkem.GenerateKey768()
		return err
	}); err != nil {
		return nil, err
	}
	if err := measure("ML-KEM-768", "encap", iters, func() error {
		_, _ = ek768.Encapsulate()
		return nil
	}); err != nil {
		return nil, err
	}
	if err := measure("ML-KEM-768", "decap", iters, func() error {
		_, err := dk768.Decapsulate(ct768)
		return err
	}); err != nil {
		return nil, err
	}

	// ML-KEM-1024
	dk1024, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	ek1024 := dk1024.EncapsulationKey()
	_, ct1024 := ek1024.Encapsulate()
	if err := measure("ML-KEM-1024", "keygen", iters, func() error {
		_, err := mlkem.GenerateKey1024()
		return err
	}); err != nil {
		return nil, err
	}
	if err := measure("ML-KEM-1024", "encap", iters, func() error {
		_, _ = ek1024.Encapsulate()
		return nil
	}); err != nil {
		return nil, err
	}
	if err := measure("ML-KEM-1024", "decap", iters, func() error {
		_, err := dk1024.Decapsulate(ct1024)
		return err
	}); err != nil {
		return nil, err
	}

	// Ed25519
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	edSig := ed25519.Sign(edPriv, msg)
	if err := measure("Ed25519", "keygen", iters, func() error {
		_, _, err := ed25519.GenerateKey(rand.Reader)
		return err
	}); err != nil {
		return nil, err
	}
	if err := measure("Ed25519", "sign", iters, func() error {
		_ = ed25519.Sign(edPriv, msg)
		return nil
	}); err != nil {
		return nil, err
	}
	if err := measure("Ed25519", "verify", iters, func() error {
		if !ed25519.Verify(edPub, msg, edSig) {
			return fmt.Errorf("ed25519 verify failed")
		}
		return nil
	}); err != nil {
		return nil, err
	}

	// ECDSA P-256
	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	p256Sig, err := ecdsa.SignASN1(rand.Reader, p256Priv, digest[:])
	if err != nil {
		return nil, err
	}
	if err := measure("ECDSA-P256", "sign", iters, func() error {
		_, err := ecdsa.SignASN1(rand.Reader, p256Priv, digest[:])
		return err
	}); err != nil {
		return nil, err
	}
	if err := measure("ECDSA-P256", "verify", iters, func() error {
		if !ecdsa.VerifyASN1(&p256Priv.PublicKey, digest[:], p256Sig) {
			return fmt.Errorf("p256 verify failed")
		}
		return nil
	}); err != nil {
		return nil, err
	}

	// ECDSA P-384
	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	p384Sig, err := ecdsa.SignASN1(rand.Reader, p384Priv, digest[:])
	if err != nil {
		return nil, err
	}
	if err := measure("ECDSA-P384", "sign", iters, func() error {
		_, err := ecdsa.SignASN1(rand.Reader, p384Priv, digest[:])
		return err
	}); err != nil {
		return nil, err
	}
	if err := measure("ECDSA-P384", "verify", iters, func() error {
		if !ecdsa.VerifyASN1(&p384Priv.PublicKey, digest[:], p384Sig) {
			return fmt.Errorf("p384 verify failed")
		}
		return nil
	}); err != nil {
		return nil, err
	}

	// RSA-2048
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	rsaSig, err := rsa.SignPSS(rand.Reader, rsaPriv, 5 /* crypto.SHA256 */, digest[:], nil)
	if err != nil {
		return nil, err
	}
	if err := measure("RSA-2048", "keygen", rsaKeygenIters, func() error {
		_, err := rsa.GenerateKey(rand.Reader, 2048)
		return err
	}); err != nil {
		return nil, err
	}
	if err := measure("RSA-2048", "sign", iters, func() error {
		_, err := rsa.SignPSS(rand.Reader, rsaPriv, 5, digest[:], nil)
		return err
	}); err != nil {
		return nil, err
	}
	if err := measure("RSA-2048", "verify", iters, func() error {
		return rsa.VerifyPSS(&rsaPriv.PublicKey, 5, digest[:], rsaSig, nil)
	}); err != nil {
		return nil, err
	}

	// ML-DSA-44 / 65 / 87
	for _, spec := range []struct {
		name   string
		params mldsa.Parameters
	}{
		{"ML-DSA-44", mldsa.MLDSA44()},
		{"ML-DSA-65", mldsa.MLDSA65()},
		{"ML-DSA-87", mldsa.MLDSA87()},
	} {
		sk, err := mldsa.GenerateKey(spec.params)
		if err != nil {
			return nil, err
		}
		sig, err := sk.Sign(rand.Reader, msg, nil)
		if err != nil {
			return nil, err
		}
		if err := measure(spec.name, "keygen", iters, func() error {
			_, err := mldsa.GenerateKey(spec.params)
			return err
		}); err != nil {
			return nil, err
		}
		if err := measure(spec.name, "sign", iters, func() error {
			_, err := sk.Sign(rand.Reader, msg, nil)
			return err
		}); err != nil {
			return nil, err
		}
		if err := measure(spec.name, "verify", iters, func() error {
			return mldsa.Verify(sk.PublicKey(), msg, sig, nil)
		}); err != nil {
			return nil, err
		}
	}

	// Loopback TLS 1.3 handshakes side by side.
	hsIters := iters / 2
	if hsIters < 5 {
		hsIters = 5
	}
	for _, hs := range []struct {
		label string
		group GroupMode
		cert  CertProfile
		cliG  []tls.CurveID
	}{
		{"tls13-x25519-ecdsa-p384", GroupModeClassicalOnly, CertECDSAP384, []tls.CurveID{tls.X25519}},
		{"tls13-x25519mlkem768-ecdsa-p384", GroupModeHybridPreferred, CertECDSAP384, []tls.CurveID{tls.X25519MLKEM768}},
		{"tls13-x25519mlkem768-mldsa-65", GroupModeHybridPreferred, CertMLDSA65, []tls.CurveID{tls.X25519MLKEM768}},
	} {
		srv, err := StartLoopbackServer(ServerConfig{
			Label:       hs.label,
			GroupMode:   hs.group,
			MinVersion:  tls.VersionTLS13,
			MaxVersion:  tls.VersionTLS13,
			CertProfile: hs.cert,
			ChainLength: 2,
		})
		if err != nil {
			return nil, err
		}
		tc := &tls.Config{
			RootCAs:          srv.Chain.RootPool,
			ServerName:       "localhost",
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: hs.cliG,
		}
		samples := make([]time.Duration, hsIters)
		for i := 0; i < hsIters; i++ {
			t0 := time.Now()
			c, derr := net.DialTimeout("tcp", srv.Addr, 2*time.Second)
			if derr != nil {
				srv.Close()
				return nil, derr
			}
			tconn := tls.Client(c, tc)
			if herr := tconn.Handshake(); herr != nil {
				_ = tconn.Close()
				srv.Close()
				return nil, herr
			}
			_ = tconn.Close()
			samples[i] = time.Since(t0)
		}
		srv.Close()
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		med := samples[len(samples)/2]
		p95 := samples[(len(samples)*95+99)/100-1]
		var rps float64
		if med > 0 {
			rps = float64(time.Second) / float64(med)
		}
		rep.Handshakes = append(rep.Handshakes, HandshakeTiming{
			Label:      hs.label,
			Group:      string(hs.group),
			Cert:       string(hs.cert),
			Iterations: hsIters,
			MedianMS:   float64(med.Microseconds()) / 1000.0,
			P95MS:      float64(p95.Microseconds()) / 1000.0,
			RPS:        rps,
		})
	}

	return rep, nil
}
