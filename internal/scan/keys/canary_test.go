package keys

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

// assertNoLeak checks that NONE of secret's encodings appear in haystack (14 §8).
func assertNoLeak(t *testing.T, label string, haystack string, secret []byte, wholeFile []byte) {
	t.Helper()
	if len(secret) >= 8 {
		// Raw bytes
		if strings.Contains(haystack, string(secret)) {
			t.Fatalf("%s: LEAKED raw bytes", label)
		}
		// Hex lower & upper (use 16-char windows if long)
		hLow := hex.EncodeToString(secret)
		hUp := strings.ToUpper(hLow)
		checkWindows(t, label+" hex-lower", haystack, hLow, 16)
		checkWindows(t, label+" hex-upper", haystack, hUp, 16)

		// Base64 at 3 alignments
		for shift := 0; shift < 3; shift++ {
			padded := make([]byte, shift+len(secret))
			copy(padded[shift:], secret)
			b64 := base64.StdEncoding.EncodeToString(padded)
			// Skip alignment prefix chars
			sub := b64[shift*2:]
			checkWindows(t, fmt.Sprintf("%s b64-align%d", label, shift), haystack, sub, 16)
		}
		// Base64url
		b64u := base64.RawURLEncoding.EncodeToString(secret)
		checkWindows(t, label+" b64url", haystack, b64u, 16)

		// Decimal representation (for big ints)
		dec := new(big.Int).SetBytes(secret).String()
		if len(dec) >= 16 {
			checkWindows(t, label+" decimal", haystack, dec, 16)
		}
	}

	// Whole-file hashes (SHA-1, SHA-256, SHA-512) must NEVER appear!
	if len(wholeFile) > 0 {
		s1 := sha1.Sum(wholeFile)
		s256 := sha256.Sum256(wholeFile)
		s512 := sha512.Sum512(wholeFile)
		for name, h := range map[string]string{
			"sha1":   hex.EncodeToString(s1[:]),
			"sha256": hex.EncodeToString(s256[:]),
			"sha512": hex.EncodeToString(s512[:]),
		} {
			if strings.Contains(strings.ToLower(haystack), strings.ToLower(h)) {
				t.Fatalf("%s: LEAKED whole-file %s hash", label, name)
			}
		}
	}
}

func checkWindows(t *testing.T, label, haystack, encoded string, win int) {
	t.Helper()
	if len(encoded) < win {
		return
	}
	for i := 0; i <= len(encoded)-win; i += 4 {
		w := encoded[i : i+win]
		if strings.Contains(haystack, w) {
			t.Fatalf("%s: LEAKED encoded window (len=%d)", label, win)
		}
	}
}

func TestKeyCanaryNoLeak(t *testing.T) {
	// 1. Ephemeral RSA-2048 private key (PKCS#1 & PKCS#8)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pkcs1DER := x509.MarshalPKCS1PrivateKey(rsaKey)
	pkcs1PEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: pkcs1DER})
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8PEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER})

	fs1 := ParseFile(bytes.NewReader(pkcs1PEM), "rsa.key", 0o644, true)
	if len(fs1) != 1 || fs1[0].Family != "RSA" || fs1[0].Bits != 2048 {
		t.Fatalf("unexpected PKCS#1 finding: %+v", fs1)
	}
	out1 := fmt.Sprintf("%+v\n%s", fs1, Redact(string(pkcs1PEM)))
	assertNoLeak(t, "RSA-PKCS1-d", out1, rsaKey.D.Bytes(), pkcs1PEM)
	assertNoLeak(t, "RSA-PKCS1-p", out1, rsaKey.Primes[0].Bytes(), pkcs1PEM)

	fs8 := ParseFile(bytes.NewReader(pkcs8PEM), "rsa8.key", 0o600, false)
	if len(fs8) != 1 || fs8[0].Family != "RSA" || fs8[0].Bits != 2048 {
		t.Fatalf("unexpected PKCS#8 finding: %+v", fs8)
	}
	out8 := fmt.Sprintf("%+v\n%s", fs8, Redact(string(pkcs8PEM)))
	assertNoLeak(t, "RSA-PKCS8-d", out8, rsaKey.D.Bytes(), pkcs8PEM)

	// 2. Ephemeral ECDSA P-256 private key (SEC1)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sec1DER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	sec1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER})
	fsec := ParseFile(bytes.NewReader(sec1PEM), "ec.key", 0o600, false)
	if len(fsec) != 1 || fsec[0].Curve != "P-256" {
		t.Fatalf("unexpected SEC1 finding: %+v", fsec)
	}
	outEC := fmt.Sprintf("%+v\n%s", fsec, Redact(string(sec1PEM)))
	assertNoLeak(t, "EC-P256-d", outEC, ecKey.D.Bytes(), sec1PEM)

	// 3. Ephemeral Ed25519 private key (PKCS#8)
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	edPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edDER})
	fed := ParseFile(bytes.NewReader(edPEM), "ed.key", 0o600, false)
	if len(fed) != 1 || fed[0].Curve != "Ed25519" {
		t.Fatalf("unexpected Ed25519 finding: %+v", fed)
	}
	outED := fmt.Sprintf("%+v\n%s", fed, Redact(string(edPEM)))
	assertNoLeak(t, "Ed25519-seed", outED, edPriv.Seed(), edPEM)

	// 4. JWK with RFC 9964 AKP 32-byte seed `priv` and classical `d`
	canarySeed := make([]byte, 32)
	_, _ = rand.Read(canarySeed)
	b64Seed := base64.RawURLEncoding.EncodeToString(canarySeed)
	jwkJSON := []byte(fmt.Sprintf(`{"kty":"AKP","alg":"ML-DSA-65","pub":"AAAA","priv":"%s"}`, b64Seed))
	fjwk := ParseBytes(jwkJSON, "mldsa.jwk")
	if len(fjwk) != 1 || !fjwk[0].PQC || !fjwk[0].HasPrivateFields {
		t.Fatalf("unexpected JWK AKP finding: %+v", fjwk)
	}
	outJWK := fmt.Sprintf("%+v\n%s", fjwk, Redact(string(jwkJSON)))
	assertNoLeak(t, "JWK-AKP-priv", outJWK, canarySeed, jwkJSON)

	// 5. age secret key & WireGuard PrivateKey
	ageSecret := "AGE-SECRET-KEY-1QYQSPQLQYQSPQLQYQSPQLQYQSPQLQYQSPQLQYQSPQLQYQSPQLQYQSPQ"
	fage := ParseBytes([]byte(ageSecret), "age.key")
	if len(fage) != 1 || fage[0].Curve != "X25519" {
		t.Fatalf("unexpected age finding: %+v", fage)
	}
	redAge := Redact(ageSecret)
	if strings.Contains(redAge, "QYQSPQLQYQSPQL") {
		t.Fatalf("Redact leaked age secret: %s", redAge)
	}

	wgSecret := "cGFzc3dvcmQtaXMtbm90LWEtcmVhbC13Zy1rZXktMTIzNDU="
	wgConf := "[Interface]\nPrivateKey = " + wgSecret + "\n[Peer]\nPresharedKey = " + wgSecret + "\n"
	fwg := ParseBytes([]byte(wgConf), "wg0.conf")
	if len(fwg) != 1 || fwg[0].RuleID != "KEY-WG" {
		t.Fatalf("unexpected WG finding: %+v", fwg)
	}
	redWG := Redact(wgConf)
	if strings.Contains(redWG, wgSecret) {
		t.Fatalf("Redact leaked WireGuard key: %s", redWG)
	}

	// 6. Redactor tokens (Vault, AWS, GitHub)
	for _, tok := range []string{
		"hvs.CAESIFakeSecretToken1234567890",
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_1234567890abcdefghij1234567890abcd",
	} {
		if strings.Contains(Redact("tok="+tok), tok) {
			t.Fatalf("Redact failed to scrub token %s", tok)
		}
	}

	// 7. Public X.509 P-256 CA certificate detection
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Private P-256 CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	fc := ParseFile(bytes.NewReader(certPEM), "ca.crt", 0o644, false)
	if len(fc) != 1 || fc[0].RuleID != "CERT-P256-CA" || !fc[0].IsCA || fc[0].Curve != "P-256" {
		t.Fatalf("unexpected P-256 CA cert finding: %+v", fc)
	}
}

func TestASN1TruncatedErrorsNeverQuoteBytes(t *testing.T) {
	bad := []byte{0x30, 0x82, 0xff, 0xff, 0x02, 0x01, 0x00, 'S', 'E', 'C', 'R', 'E', 'T'}
	_, err := readASN1Elem(bad, 0, len(bad))
	if err == nil {
		t.Fatal("expected error for truncated ASN.1")
	}
	if strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("ASN.1 error leaked raw bytes: %s", err.Error())
	}
}

func FuzzASN1Walker(f *testing.F) {
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	f.Add([]byte("-----BEGIN PRIVATE KEY-----\ninvalid\n-----END PRIVATE KEY-----"))
	f.Add([]byte(`{"kty":"RSA","d":"secret"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = ParseBytes(data, "fuzz.key")
		_ = Redact(string(data))
	})
}
