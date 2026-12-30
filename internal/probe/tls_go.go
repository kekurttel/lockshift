package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// CertInfo captures safe public metadata for a certificate observed on the wire (T11/T12).
// Never fetches remote AIA/OCSP/CRL URLs (spec 06 §9).
type CertInfo struct {
	Position        int      `json:"position"`
	IsLeaf          bool     `json:"is_leaf"`
	IsCA            bool     `json:"is_ca"`
	IsSelfSigned    bool     `json:"is_self_signed"`
	Subject         string   `json:"subject"`
	Issuer          string   `json:"issuer"`
	Serial          string   `json:"serial"`
	NotBefore       string   `json:"not_before"`
	NotAfter        string   `json:"not_after"`
	KeyFamily       string   `json:"key_family"`
	KeyBits         int      `json:"key_bits,omitempty"`
	Curve           string   `json:"curve,omitempty"`
	SigAlg          string   `json:"sig_alg"`
	SigAlgOID       string   `json:"sig_alg_oid"`
	SPKISHA256      string   `json:"spki_sha256"`
	DERBytes        int      `json:"der_bytes"`
	DNSNamesCount   int      `json:"dns_names_count"`
	DNSNames        []string `json:"dns_names,omitempty"` // capped at MaxCertSANs
	EKUs            []string `json:"ekus,omitempty"`
	P256CA          bool     `json:"p256_ca,omitempty"`
	PublicRootScope string   `json:"public_root_scope,omitempty"` // public-pki | private-pki | unknown
}

// CertChainResult holds the Instrument G (crypto/tls) chain capture for T11/T12.
type CertChainResult struct {
	NegotiatedVersion uint16     `json:"negotiated_version"`
	NegotiatedCipher  uint16     `json:"negotiated_cipher"`
	NegotiatedALPN    string     `json:"negotiated_alpn,omitempty"`
	RootSent          bool       `json:"root_sent"`
	TotalDERBytes     int        `json:"total_der_bytes"`
	StapledOCSPBytes  int        `json:"stapled_ocsp_bytes,omitempty"`
	HasP256CA         bool       `json:"has_p256_ca"`
	Certs             []CertInfo `json:"certs"`
	DualCertECDSA     *CertInfo  `json:"dual_cert_ecdsa,omitempty"`
	DualCertRSA       *CertInfo  `json:"dual_cert_rsa,omitempty"`
	Truncated         bool       `json:"truncated,omitempty"`
	Warning           string     `json:"warning,omitempty"`
}

// PublicRootChecker reports whether a SHA-256 SPKI hash belongs to a bundled public root CA.
type PublicRootChecker func(spkiSHA256 [32]byte) bool

// RunInstrumentG performs T11 (default full crypto/tls handshake with zero verification,
// capturing chain metadata, root-sent flag, total DER bytes, and CERT-P256-CA classification)
// and optional T12 dual-cert probe (TLS 1.2 ECDSA-only and RSA-only suites).
func RunInstrumentG(
	ctx context.Context,
	pinned netip.Addr,
	port int,
	sni string,
	connTimeout time.Duration,
	alpn []string,
	budget *connBudget,
	wrapConn func(net.Conn) (net.Conn, error),
	isPublicRoot PublicRootChecker,
	probeDualCert bool,
) (*CertChainResult, error) {
	if connTimeout <= 0 {
		connTimeout = DefaultConnTimeout
	}
	if budget == nil {
		budget = newConnBudget(MaxConnsPerHost)
	}
	if err := budget.take(); err != nil {
		return nil, err
	}

	res, err := captureChainOnce(ctx, pinned, port, sni, connTimeout, alpn, 0, nil, wrapConn, isPublicRoot)
	if err != nil {
		return nil, err
	}

	if probeDualCert && budget.remaining() >= 2 {
		// T12a: TLS 1.2 ECDSA-only
		if err := budget.take(); err == nil {
			ecdsaSuites := []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			}
			if r, e := captureChainOnce(ctx, pinned, port, sni, connTimeout, alpn, tls.VersionTLS12, ecdsaSuites, wrapConn, isPublicRoot); e == nil && len(r.Certs) > 0 {
				c := r.Certs[0]
				res.DualCertECDSA = &c
			}
		}
		// T12b: TLS 1.2 RSA-only
		if err := budget.take(); err == nil {
			rsaSuites := []uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			}
			if r, e := captureChainOnce(ctx, pinned, port, sni, connTimeout, alpn, tls.VersionTLS12, rsaSuites, wrapConn, isPublicRoot); e == nil && len(r.Certs) > 0 {
				c := r.Certs[0]
				res.DualCertRSA = &c
			}
		}
	}

	return res, nil
}

// CaptureChainFingerprint returns the leaf SPKI SHA-256 fingerprint for T11 stability checks.
func CaptureChainFingerprint(
	ctx context.Context,
	pinned netip.Addr,
	port int,
	sni string,
	connTimeout time.Duration,
	alpn []string,
	wrapConn func(net.Conn) (net.Conn, error),
) (string, error) {
	res, err := captureChainOnce(ctx, pinned, port, sni, connTimeout, alpn, 0, nil, wrapConn, nil)
	if err != nil {
		return "", err
	}
	if len(res.Certs) == 0 {
		return "", nil
	}
	return res.Certs[0].SPKISHA256, nil
}

func captureChainOnce(
	ctx context.Context,
	pinned netip.Addr,
	port int,
	sni string,
	connTimeout time.Duration,
	alpn []string,
	maxVersion uint16,
	cipherSuites []uint16,
	wrapConn func(net.Conn) (net.Conn, error),
	isPublicRoot PublicRootChecker,
) (*CertChainResult, error) {
	rawConn, err := DialPinned(ctx, pinned, port, connTimeout)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rawConn.Close() }()

	if wrapConn != nil {
		wc, werr := wrapConn(rawConn)
		if werr != nil {
			return nil, fmt.Errorf("starttls: %w", werr)
		}
		rawConn = wc
	}

	serverName := sni
	if serverName == "" {
		if _, err := netip.ParseAddr(pinned.String()); err != nil {
			serverName = pinned.String()
		}
	}
	// Never send IP literal as SNI in ClientHello.
	if _, err := netip.ParseAddr(serverName); err == nil {
		serverName = ""
	}

	cfg := &tls.Config{
		InsecureSkipVerify: true, // Instrument G records wire chain without trusting/fetching AIA/OCSP/CRL.
		ServerName:         serverName,
		NextProtos:         alpn,
		MinVersion:         tls.VersionTLS10,
	}
	if maxVersion != 0 {
		cfg.MaxVersion = maxVersion
	}
	if len(cipherSuites) > 0 {
		cfg.CipherSuites = cipherSuites
	}

	tconn := tls.Client(rawConn, cfg)
	hctx, cancel := context.WithTimeout(ctx, connTimeout)
	defer cancel()
	if err := tconn.HandshakeContext(hctx); err != nil {
		return nil, err
	}
	defer func() { _ = tconn.Close() }()

	state := tconn.ConnectionState()
	out := &CertChainResult{
		NegotiatedVersion: state.Version,
		NegotiatedCipher:  state.CipherSuite,
		NegotiatedALPN:    state.NegotiatedProtocol,
	}
	if len(state.OCSPResponse) > 0 {
		if len(state.OCSPResponse) > MaxStapledOCSPBytes {
			out.StapledOCSPBytes = MaxStapledOCSPBytes
			out.Warning = fmt.Sprintf("stapled OCSP exceeded %d bytes cap", MaxStapledOCSPBytes)
		} else {
			out.StapledOCSPBytes = len(state.OCSPResponse)
		}
	}

	totalBytes := 0
	for i, cert := range state.PeerCertificates {
		if i >= MaxCertChainCount {
			out.Truncated = true
			out.Warning = fmt.Sprintf("certificate chain exceeded %d cert cap", MaxCertChainCount)
			break
		}
		totalBytes += len(cert.Raw)
		if totalBytes > MaxCertChainBytes {
			out.Truncated = true
			out.Warning = fmt.Sprintf("certificate chain exceeded %d bytes cap", MaxCertChainBytes)
			break
		}
		info := extractCertInfo(i, cert)
		if info.IsSelfSigned && (i > 0 || cert.IsCA) && i > 0 {
			out.RootSent = true
		}
		out.Certs = append(out.Certs, info)
	}
	out.TotalDERBytes = totalBytes

	// Determine chain root scope (public-pki | private-pki | unknown) for CERT-P256-CA.
	chainScope := classifyChainRootScope(state.PeerCertificates, isPublicRoot)
	for i := range out.Certs {
		out.Certs[i].PublicRootScope = chainScope
		if out.Certs[i].P256CA {
			out.HasP256CA = true
		}
	}

	return out, nil
}

func classifyChainRootScope(chain []*x509.Certificate, isPublicRoot PublicRootChecker) string {
	if len(chain) == 0 {
		return "unknown"
	}
	if isPublicRoot != nil {
		for _, c := range chain {
			h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
			if isPublicRoot(h) {
				return "public-pki"
			}
		}
	}
	last := chain[len(chain)-1]
	if isSelfSignedCert(last) {
		if isPublicRoot != nil {
			// Self-signed root sent on wire that is not in bundled public root store.
			return "private-pki"
		}
		return "unknown"
	}
	return "unknown"
}

func isSelfSignedCert(c *x509.Certificate) bool {
	if string(c.RawIssuer) != string(c.RawSubject) {
		return false
	}
	return c.CheckSignatureFrom(c) == nil
}

func extractCertInfo(pos int, c *x509.Certificate) CertInfo {
	spkiHash := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	info := CertInfo{
		Position:      pos,
		IsLeaf:        pos == 0,
		IsCA:          c.IsCA,
		IsSelfSigned:  isSelfSignedCert(c),
		Subject:       c.Subject.String(),
		Issuer:        c.Issuer.String(),
		Serial:        c.SerialNumber.Text(16),
		NotBefore:     c.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:      c.NotAfter.UTC().Format(time.RFC3339),
		SigAlg:        c.SignatureAlgorithm.String(),
		SPKISHA256:    hex.EncodeToString(spkiHash[:]),
		DERBytes:      len(c.Raw),
		DNSNamesCount: len(c.DNSNames),
	}

	if len(c.DNSNames) > 0 {
		capN := len(c.DNSNames)
		if capN > MaxCertSANs {
			capN = MaxCertSANs
		}
		info.DNSNames = append([]string(nil), c.DNSNames[:capN]...)
	}

	for _, eku := range c.ExtKeyUsage {
		switch eku {
		case x509.ExtKeyUsageServerAuth:
			info.EKUs = append(info.EKUs, "serverAuth")
		case x509.ExtKeyUsageClientAuth:
			info.EKUs = append(info.EKUs, "clientAuth")
		case x509.ExtKeyUsageCodeSigning:
			info.EKUs = append(info.EKUs, "codeSigning")
		case x509.ExtKeyUsageEmailProtection:
			info.EKUs = append(info.EKUs, "emailProtection")
		case x509.ExtKeyUsageOCSPSigning:
			info.EKUs = append(info.EKUs, "ocspSigning")
		case x509.ExtKeyUsageTimeStamping:
			info.EKUs = append(info.EKUs, "timeStamping")
		}
	}

	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		info.KeyFamily = "RSA"
		info.KeyBits = pub.N.BitLen()
	case *ecdsa.PublicKey:
		info.KeyFamily = "ECDSA"
		info.Curve = pub.Curve.Params().Name
		info.KeyBits = pub.Curve.Params().BitSize
		if info.IsCA && info.Curve == "P-256" {
			info.P256CA = true
		}
	case ed25519.PublicKey:
		info.KeyFamily = "EdDSA"
		info.Curve = "Ed25519"
		info.KeyBits = 256
	default:
		info.KeyFamily = "unknown"
	}

	return info
}
