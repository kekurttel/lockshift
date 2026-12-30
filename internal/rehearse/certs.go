package rehearse

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"time"
)

// EphemeralChain holds an in-memory TLS certificate chain generated strictly at runtime.
// Private keys are NEVER written to disk or the repository.
type EphemeralChain struct {
	Profile       CertProfile
	ChainLength   int
	TLSCert       tls.Certificate
	RootPool      *x509.CertPool
	LeafDERBytes  int
	TotalDERBytes int
}

// GenerateEphemeralChain builds a self-contained in-memory CA/intermediate/leaf chain.
func GenerateEphemeralChain(profile CertProfile, chainLength int) (*EphemeralChain, error) {
	if profile == "" {
		profile = CertECDSAP384
	}
	if chainLength <= 0 {
		chainLength = 2
	}
	if chainLength > 3 {
		chainLength = 3
	}

	caProfile := profile
	leafProfile := profile
	if profile == CertP384MLDSA65 {
		caProfile = CertECDSAP384
		leafProfile = CertMLDSA65
		if chainLength < 2 {
			chainLength = 2
		}
	}

	now := time.Now().UTC().Add(-time.Minute)
	notAfter := now.Add(24 * time.Hour)

	makeSerial := func(n int64) *big.Int {
		return big.NewInt(n)
	}

	if chainLength == 1 {
		pub, priv, sigAlg, err := generateKeyForProfile(leafProfile)
		if err != nil {
			return nil, fmt.Errorf("generate leaf key (%s): %w", leafProfile, err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          makeSerial(1),
			Subject:               pkix.Name{CommonName: "lockshift-rehearse.local"},
			NotBefore:             now,
			NotAfter:              notAfter,
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			IsCA:                  true,
			DNSNames:              []string{"localhost", "lockshift-rehearse.local"},
			IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
			SignatureAlgorithm:    sigAlg,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
		if err != nil {
			return nil, fmt.Errorf("create self-signed cert (%s): %w", leafProfile, err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("parse self-signed cert (%s): %w", leafProfile, err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(parsed)
		return &EphemeralChain{
			Profile:     profile,
			ChainLength: 1,
			TLSCert: tls.Certificate{
				Certificate: [][]byte{der},
				PrivateKey:  priv,
				Leaf:        parsed,
			},
			RootPool:      pool,
			LeafDERBytes:  len(der),
			TotalDERBytes: len(der),
		}, nil
	}

	// Root CA
	rootPub, rootPriv, rootSigAlg, err := generateKeyForProfile(caProfile)
	if err != nil {
		return nil, fmt.Errorf("generate root CA key (%s): %w", caProfile, err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          makeSerial(100),
		Subject:               pkix.Name{CommonName: "Lockshift Rehearsal Root CA"},
		NotBefore:             now,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            2,
		SignatureAlgorithm:    rootSigAlg,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootPub, rootPriv)
	if err != nil {
		return nil, fmt.Errorf("create root CA cert (%s): %w", caProfile, err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, fmt.Errorf("parse root CA cert (%s): %w", caProfile, err)
	}

	signerCert := rootCert
	signerPriv := rootPriv
	signerSigAlg := rootSigAlg
	var chainDER [][]byte
	var totalDER int

	// Optional intermediate CA when chainLength == 3.
	var interDER []byte
	if chainLength == 3 {
		intPub, intPriv, intSigAlg, err := generateKeyForProfile(caProfile)
		if err != nil {
			return nil, fmt.Errorf("generate intermediate key (%s): %w", caProfile, err)
		}
		intTmpl := &x509.Certificate{
			SerialNumber:          makeSerial(200),
			Subject:               pkix.Name{CommonName: "Lockshift Rehearsal Intermediate CA"},
			NotBefore:             now,
			NotAfter:              notAfter,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLen:            1,
			SignatureAlgorithm:    signerSigAlg,
		}
		interDER, err = x509.CreateCertificate(rand.Reader, intTmpl, signerCert, intPub, signerPriv)
		if err != nil {
			return nil, fmt.Errorf("create intermediate cert (%s): %w", caProfile, err)
		}
		intCert, err := x509.ParseCertificate(interDER)
		if err != nil {
			return nil, fmt.Errorf("parse intermediate cert (%s): %w", caProfile, err)
		}
		signerCert = intCert
		signerPriv = intPriv
		signerSigAlg = intSigAlg
	}

	// Leaf cert
	leafPub, leafPriv, _, err := generateKeyForProfile(leafProfile)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key (%s): %w", leafProfile, err)
	}
	leafKU := x509.KeyUsageDigitalSignature
	if leafProfile == CertRSA2048 {
		leafKU |= x509.KeyUsageKeyEncipherment
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          makeSerial(300),
		Subject:               pkix.Name{CommonName: "lockshift-rehearse.local"},
		NotBefore:             now,
		NotAfter:              notAfter,
		KeyUsage:              leafKU,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              []string{"localhost", "lockshift-rehearse.local"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		SignatureAlgorithm:    signerSigAlg,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, signerCert, leafPub, signerPriv)
	if err != nil {
		return nil, fmt.Errorf("create leaf cert (%s): %w", leafProfile, err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, fmt.Errorf("parse leaf cert (%s): %w", leafProfile, err)
	}

	chainDER = append(chainDER, leafDER)
	totalDER += len(leafDER)
	if len(interDER) > 0 {
		chainDER = append(chainDER, interDER)
		totalDER += len(interDER)
	}
	// Include root in TLS chain bytes only to match lab measurement (root+leaf) for 2-cert chains
	// or omit? Go 1.27.5 lab measured totalChainDER = leafDER + caDER. Including CA cert makes
	// server_flight_bytes faithfully reflect chain size over loopback!
	if chainLength == 2 {
		chainDER = append(chainDER, rootDER)
		totalDER += len(rootDER)
	}

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	return &EphemeralChain{
		Profile:     profile,
		ChainLength: chainLength,
		TLSCert: tls.Certificate{
			Certificate: chainDER,
			PrivateKey:  leafPriv,
			Leaf:        leafCert,
		},
		RootPool:      pool,
		LeafDERBytes:  len(leafDER),
		TotalDERBytes: totalDER,
	}, nil
}

func generateKeyForProfile(profile CertProfile) (crypto.PublicKey, crypto.Signer, x509.SignatureAlgorithm, error) {
	switch profile {
	case CertRSA2048:
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, nil, 0, err
		}
		return &k.PublicKey, k, x509.SHA256WithRSA, nil
	case CertECDSAP256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, 0, err
		}
		return &k.PublicKey, k, x509.ECDSAWithSHA256, nil
	case CertECDSAP384:
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, nil, 0, err
		}
		return &k.PublicKey, k, x509.ECDSAWithSHA384, nil
	case CertMLDSA44:
		k, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			return nil, nil, 0, err
		}
		return k.PublicKey(), k, x509.MLDSA44, nil
	case CertMLDSA65:
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return nil, nil, 0, err
		}
		return k.PublicKey(), k, x509.MLDSA65, nil
	case CertMLDSA87:
		k, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			return nil, nil, 0, err
		}
		return k.PublicKey(), k, x509.MLDSA87, nil
	default:
		return nil, nil, 0, fmt.Errorf("unsupported cert profile %q", profile)
	}
}

func isMLDSACertProfile(p CertProfile) bool {
	return p == CertMLDSA44 || p == CertMLDSA65 || p == CertMLDSA87 || p == CertP384MLDSA65
}
