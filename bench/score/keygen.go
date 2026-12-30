package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

// GeneratedKeys holds the root directory containing ephemeral synthetic key/cert
// benchmark cases and canary substrings that must never appear in scanner output.
type GeneratedKeys struct {
	Dir      string
	Canaries []string
}

// GenerateSyntheticKeyCases creates ephemeral key/cert fixtures (no keys are ever
// committed to git) together with companion .labels.yaml files.
func GenerateSyntheticKeyCases(parentDir string) (*GeneratedKeys, error) {
	dir, err := os.MkdirTemp(parentDir, "lockshift-bench-keys-*")
	if err != nil {
		return nil, err
	}
	res := &GeneratedKeys{Dir: dir}

	writeCase := func(caseID, fileName string, content []byte, scope string, labels []Label, negs []Negative) error {
		cdir := filepath.Join(dir, "keys", caseID)
		if err := os.MkdirAll(cdir, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(cdir, fileName), content, 0o600); err != nil {
			return err
		}
		doc := LabelFile{
			CaseID:    caseID,
			File:      fileName,
			Scope:     scope,
			Labels:    labels,
			Negatives: negs,
		}
		raw, err := yaml.Marshal(doc)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(cdir, fileName+".labels.yaml"), raw, 0o600)
	}

	// 1. RSA-2048 private key (PEM PKCS#8)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		return nil, err
	}
	rsaPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	res.Canaries = append(res.Canaries, base64.StdEncoding.EncodeToString(rsaKey.D.Bytes())[:16])
	if err := writeCase("key-rsa-2048", "service.key", rsaPEM, "prod", []Label{
		{ID: "key-rsa-2048-1", Span: [2]int{1, 1}, Family: "RSA", Params: map[string]any{"bits": 2048}, Kind: "key-pair", Role: "store", Use: "unknown", Class: "quantum", Must: true},
	}, nil); err != nil {
		return nil, err
	}

	// 2. ECDSA P-256 self-signed CA cert (public cert only stored as .crt)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Lockshift Synthetic P-256 CA"},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2032, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ecKey.PublicKey, ecKey)
	if err != nil {
		return nil, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := writeCase("key-p256-ca", "ca.crt", caPEM, "prod", []Label{
		{ID: "key-p256-ca-1", Span: [2]int{1, 1}, Family: "P-256", Params: map[string]any{"curve": "P-256"}, Kind: "certificate", Role: "store", Use: "transport-auth", Class: "quantum", Must: true},
	}, nil); err != nil {
		return nil, err
	}

	// 3. Ed25519 public key (SPKI PEM)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	edSPKI, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		return nil, err
	}
	edPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edSPKI})
	if err := writeCase("key-ed25519-pub", "release.pub", edPEM, "prod", []Label{
		{ID: "key-ed25519-pub-1", Span: [2]int{1, 1}, Family: "Ed25519", Params: map[string]any{"curve": "Ed25519"}, Kind: "key-pair", Role: "store", Use: "unknown", Class: "quantum", Must: true},
	}, nil); err != nil {
		return nil, err
	}

	// 4. JWK with synthetic private parameter d (canary must not leak)
	dBytes := make([]byte, 32)
	if _, err := rand.Read(dBytes); err != nil {
		return nil, err
	}
	dEnc := base64.RawURLEncoding.EncodeToString(dBytes)
	res.Canaries = append(res.Canaries, dEnc)
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	_, _ = rand.Read(xBytes)
	_, _ = rand.Read(yBytes)
	jwkObj := map[string]string{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(xBytes),
		"y":   base64.RawURLEncoding.EncodeToString(yBytes),
		"d":   dEnc,
	}
	jwkRaw, err := json.MarshalIndent(jwkObj, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeCase("key-jwk-ec", "signing.jwk", jwkRaw, "prod", []Label{
		{ID: "key-jwk-ec-1", Span: [2]int{1, 6}, Family: "P-256", Params: map[string]any{"curve": "P-256"}, Kind: "key-pair", Role: "store", Use: "unknown", Class: "quantum", Must: true},
	}, nil); err != nil {
		return nil, err
	}

	// 5. Benign non-key text file (hard negative)
	benign := []byte("Public API documentation placeholder.\nDo not commit real keys or RSA certificates here.\n")
	if err := writeCase("key-neg-readme", "NOTES.txt", benign, "docs", nil, []Negative{
		{Span: [2]int{2, 2}, Why: "plain text mentioning RSA certificates, no key material"},
	}); err != nil {
		return nil, err
	}

	// 6. Unreadable / broken file for coverage honesty testing
	unreadableDir := filepath.Join(dir, "keys", "key-broken-der")
	if err := os.MkdirAll(unreadableDir, 0o700); err != nil {
		return nil, err
	}
	corruptDER := []byte{0x30, 0x82, 0x05, 0x00, 0x02, 0x01, 0x00} // truncated ASN.1 length > body
	if err := os.WriteFile(filepath.Join(unreadableDir, "corrupt.der"), corruptDER, 0o600); err != nil {
		return nil, err
	}
	doc := LabelFile{
		CaseID: "key-broken-der",
		File:   "corrupt.der",
		Scope:  "prod",
		ExpectCoverage: true,
	}
	raw, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("marshal corrupt.der labels: %w", err)
	}
	if err := os.WriteFile(filepath.Join(unreadableDir, "corrupt.der.labels.yaml"), raw, 0o600); err != nil {
		return nil, err
	}

	return res, nil
}
