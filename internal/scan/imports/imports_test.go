package imports

import (
	"fmt"
	"strings"
	"testing"
)

func got(res Result) string {
	var out []string
	for _, f := range res.Findings {
		s := fmt.Sprintf("%s %s %s", f.Name, f.Kind, f.Family)
		if f.Bits > 0 {
			s += fmt.Sprintf(" %d", f.Bits)
		}
		if f.Curve != "" {
			s += " " + f.Curve
		}
		if f.Location != "" {
			s += fmt.Sprintf(" @%s:%d", f.Location, f.Line)
		}
		if f.PQC {
			s += " pqc"
		}
		if f.Broken {
			s += " broken"
		}
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

const canary = "CANARY-9f2e-not-a-real-secret"

func TestCycloneDX(t *testing.T) {
	// Shapes from the CycloneDX 1.6 CBOM guide (algorithm, certificate, protocol, related material).
	const doc16 = `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"app"}},
"components":[
 {"type":"library","name":"rsa-utils"},
 {"type":"cryptographic-asset","bom-ref":"alg-rsa","name":"RSA-PKCS1-1.5-SHA-256-2048","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature","parameterSetIdentifier":"2048","cryptoFunctions":["sign","verify"]},"oid":"1.2.840.113549.1.1.11"},
  "evidence":{"occurrences":[{"line":42,"location":"src/Sign.java"},{"line":7,"location":"src/Other.java"}]}},
 {"type":"cryptographic-asset","name":"AES-128-GCM","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"ae","parameterSetIdentifier":"128"}}},
 {"type":"cryptographic-asset","name":"ecdh","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"key-agree","curve":"secp256r1"}}},
 {"type":"cryptographic-asset","name":"google.com","cryptoProperties":{"assetType":"certificate","certificateProperties":{"subjectName":"CN=x","signatureAlgorithmRef":"alg-rsa"}}},
 {"type":"cryptographic-asset","name":"TLSv1.2","cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.2","cipherSuites":[{"name":"TLS_RSA"}]}}},
 {"type":"cryptographic-asset","name":"key-1","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"type":"private-key","algorithmRef":"alg-rsa","valu\u0065":"` + canary + `"}}}
]}`
	res, err := ImportCycloneDX(strings.NewReader(doc16), false)
	if err != nil {
		t.Fatal(err)
	}
	want := `RSA-PKCS1-1.5-SHA-256-2048 signature RSA 2048 @src/Sign.java:42
AES-128-GCM symmetric AES
ecdh key-exchange ECDH P-256
google.com certificate RSA 2048
TLSv1.2 protocol-config TLS
key-1 private-key RSA 2048`
	if g := got(res); g != want {
		t.Errorf("1.6 JSON:\n got  %s\n want %s", g, want)
	}
	if res.DroppedCount != 1 || strings.Contains(fmt.Sprintf("%+v", res), canary) {
		t.Errorf("secret value not dropped (dropped=%d)", res.DroppedCount)
	}

	const doc17 = `{"components":[{"type":"cryptographic-asset","name":"sig","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature","algorithmFamily":"ML-DSA","parameterSetIdentifier":"65"}}},
{"type":"cryptographic-asset","bom-ref":"k","name":"kx","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"key-agree","algorithmFamily":"ECDH","ellipticCurve":"nist/P-384"}}},
{"type":"cryptographic-asset","name":"c","cryptoProperties":{"assetType":"certificate","certificateProperties":{"relatedCryptographicAssets":[{"type":"publicKey","ref":"k"}]}}}],"bomFormat":"CycloneDX","specVersion":"1.7"}`
	res, err = ImportCycloneDX(strings.NewReader(doc17), false)
	if g := got(res); err != nil || g != "sig signature ML-DSA pqc\nkx key-exchange ECDH P-384\nc certificate ECDH P-384" {
		t.Errorf("1.7 JSON: err=%v got %s", err, g)
	}

	const xmlDoc = `<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6"><metadata><component type="application"><name>app</name></component></metadata><components>
<component type="library"><name>lib</name></component>
<component type="cryptographic-asset" bom-ref="r"><name>RSA-1024</name><cryptoProperties><assetType>algorithm</assetType><algorithmProperties><primitive>pke</primitive><parameterSetIdentifier>1024</parameterSetIdentifier></algorithmProperties></cryptoProperties>
<evidence><occurrences><occurrence><location>a/b.c</location><line>9</line></occurrence></occurrences></evidence></component>
<component type="cryptographic-asset"><name>s</name><cryptoProperties><assetType>related-crypto-material</assetType><relatedCryptoMaterialProperties><type>private-key</type><algorithmRef>r</algorithmRef><value>` + canary + `</value></relatedCryptoMaterialProperties></cryptoProperties></component>
</components></bom>`
	res, err = ImportCycloneDX(strings.NewReader(xmlDoc), true)
	if g := got(res); err != nil || g != "RSA-1024 public-key-encryption RSA 1024 @a/b.c:9\ns private-key RSA 1024" {
		t.Errorf("XML: err=%v got %s", err, g)
	}
	if res.DroppedCount != 1 || strings.Contains(fmt.Sprintf("%+v", res), canary) {
		t.Error("XML secret value not dropped")
	}

	for _, cut := range []string{doc16[:len(doc16)/2], xmlDoc[:len(xmlDoc)/2]} {
		if _, err := ImportCycloneDX(strings.NewReader(cut), cut[0] == '<'); err == nil {
			t.Error("a truncated BOM was accepted")
		}
	}
}

func TestSARIF(t *testing.T) {
	const doc = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL","semanticVersion":"2.15.0","rules":[
{"id":"py/weak-crypto-key","properties":{"tags":["security","external/cwe/cwe-326"]}},
{"id":"js/xss","properties":{"tags":["external/cwe/cwe-079"]}}]}},"results":[
{"ruleId":"py/weak-crypto-key","message":{"text":"Creation of an RSA key uses 1024 bits, which is below 2048."},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"my%20app/k.py"},"region":{"startLine":5}}}]},
{"ruleId":"js/xss","message":{"text":"A universal conversation parser on des_moines"}},
{"ruleIndex":0,"message":{"text":"Weak key"}},
{"ruleId":"py/weak-crypto-key","kind":"pass","message":{"text":"ok"}}]}]}`
	res, err := ImportSARIF([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if g := got(res); g != "py/weak-crypto-key library RSA 1024 @my app/k.py:5 broken\npy/weak-crypto-key library unknown" || res.IgnoredCount != 2 {
		t.Errorf("got %s, ignored %d", g, res.IgnoredCount)
	}
}

func TestCloudKeyLists(t *testing.T) {
	// Several describe-key answers appended to one file, as the docs suggest.
	kms := `{"KeyMetadata":{"KeyId":"11","KeySpec":"RSA_4096","KeyUsage":"SIGN_VERIFY","KeyState":"Enabled"}}
{"KeyMetadata":{"KeyId":"arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/2","KeySpec":"ECC_NIST_P384","KeyUsage":"KEY_AGREEMENT"}}
{"KeyMetadata":{"KeyId":"3","KeySpec":"SYMMETRIC_DEFAULT","KeyUsage":"ENCRYPT_DECRYPT"}}
{"KeyMetadata":{"KeyId":"4","KeySpec":"ML_DSA_65","KeyUsage":"SIGN_VERIFY"}}
`
	res, err := ImportAWSKMS([]byte(kms))
	want := "RSA_4096 signature RSA 4096 @11:1\nECC_NIST_P384 key-exchange ECDH P-384 @arn:aws-us-gov:kms:us-gov-west-1:************:key/2:2\nSYMMETRIC_DEFAULT symmetric AES @3:3\nML_DSA_65 signature ML-DSA @4:4 pqc"
	if g := got(res); err != nil || g != want {
		t.Errorf("KMS: err=%v\n got  %s\n want %s", err, g, want)
	}

	// `vault read -format=json transit/keys/x`: data.keys is an object, not a list.
	vault := `{"data":{"name":"orders","type":"rsa-2048","keys":{"1":{"public_key":"x","creation_time":"2024"}},"min_decryption_version":1}}
{"data":{"name":"aes","type":"aes256-gcm96","keys":{"1":1700000000}}}
{"data":{"name":"fw","type":"ml-dsa","parameter_set":"65","keys":{}}}
{"data":{"keys":["orders"]}}`
	res, err = ImportVaultTransit([]byte(vault))
	want = "rsa-2048 private-key RSA 2048 @orders:1\naes256-gcm96 symmetric AES @aes:2\nml-dsa 65 private-key ML-DSA @fw:3 pqc\nvault-key-list-only private-key unknown @orders:4"
	if g := got(res); err != nil || g != want {
		t.Errorf("Vault: err=%v\n got  %s\n want %s", err, g, want)
	}
}

func TestKeytoolAndCSV(t *testing.T) {
	res := ImportKeytool([]byte("Alias name: web\nSignature algorithm name: SHA1withRSA\nSubject Public Key Algorithm: 1024-bit RSA key\nAlias name: ec\nSubject Public Key Algorithm: 256-bit EC (secp256r1) key\n"))
	if g := got(res); g != "1024-bit RSA key certificate RSA 1024 @web:3\n256-bit EC (secp256r1) key certificate ECDSA P-256 @ec:5" {
		t.Errorf("keytool: %s", g)
	}
	res, err := ImportCSV([]byte("kind;family;name\nprivate-key;RSA;HSM slot 1\nshort\n"))
	if g := got(res); err != nil || g != "HSM slot 1 private-key RSA" || res.IgnoredCount != 1 {
		t.Errorf("csv: err=%v %s ignored=%d", err, g, res.IgnoredCount)
	}
}
