package lang

import (
	"testing"
)

func TestLexerCoverageInvariant(t *testing.T) {
	cases := map[string]string{
		"python": "import rsa\n# comment\nx = f\"hello {f'world'}\"\ny = '''triple\nline'''\nkey = rsa.newkeys(2048)\n",
		"js":     "#!/usr/bin/env node\nconst r = /abc[def]/gi;\nconst t = `a ${`b`} c`;\nconst x = 10 / 2;\n",
		"java":   "String s = \"\"\"\ntext block\n\"\"\";\n// line\nKeyPairGenerator.getInstance(\"RSA\");\n",
		"kotlin": "/* outer /* inner */ outer */\nval s = \"hello $name\"\n",
		"csharp": "var s = @\"verbatim \"\"quote\"\"\";\nvar i = $\"val {x}\";\n",
		"c":      "const char *s = R\"delim(hello)delim\";\n/* block */\nRSA_generate_key_ex(k, 2048, e, NULL);\n",
		"rust":   "fn f<'a>(x: &'a str) -> &'a str { let s = r#\"raw \"str\"\"#; /* /* nested */ */ s }\n",
		"php":    "<div>HTML</div><?php $x = <<<EOT\nhello\nEOT;\nopenssl_sign($d, $s, $k);\n?>\n",
		"ruby":   "=begin\ncomment\n=end\ns = %q(hello (nested))\n__END__\nignored data",
	}

	for langName, src := range cases {
		toks := Lex(langName, []byte(src))
		if len(toks) == 0 {
			t.Fatalf("%s: expected non-empty token list", langName)
		}
		prevEnd := 0
		for _, tok := range toks {
			if tok.Start < prevEnd {
				t.Fatalf("%s: overlapping token %q at %d < %d", langName, tok.Text, tok.Start, prevEnd)
			}
			if tok.End > len(src) || src[tok.Start:tok.End] != tok.Text {
				t.Fatalf("%s: token text mismatch: got %q, want %q", langName, tok.Text, src[tok.Start:tok.End])
			}
			prevEnd = tok.End
		}
	}
}

func TestGoScannerRules(t *testing.T) {
	src := []byte(`package main
import (
	"crypto/rand"
	r "crypto/rsa"
	"crypto/tls"
	"crypto/md5"
)
//go:debug tlsmlkem=0
func gen(bits int) {
	_, _ = r.GenerateKey(rand.Reader, 2048)
	_, _ = r.GenerateKey(rand.Reader, bits)
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
	_ = &tls.Config{MaxVersion: tls.VersionTLS12}
	_ = &tls.Config{CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_256_GCM_SHA384}}
	etag := md5.Sum([]byte("x"))
	_ = etag
}
`)
	fs, err, skipped := ScanGo(src, "main.go", GoModInfo{GoVersion: "1.23"})
	if err != nil || skipped {
		t.Fatalf("unexpected error=%v skipped=%v", err, skipped)
	}
	wantRules := map[string]bool{
		"GO-TLS-GODEBUG":    false,
		"GO-RSA-GEN":        false,
		"GO-TLS-GROUPS-OFF": false,
		"GO-TLS-MAX12":      false,
		"GO-TLS-RSAKT":      false,
	}
	for _, f := range fs {
		if _, ok := wantRules[f.RuleID]; ok {
			wantRules[f.RuleID] = true
		}
		if f.RuleID == "GO-HASH-WEAK" {
			t.Fatalf("expected MD5 ETag to be filtered as non-security, got %+v", f)
		}
	}
	for r, seen := range wantRules {
		if !seen {
			t.Errorf("missing expected Go rule %s in findings: %+v", r, fs)
		}
	}
}

func TestGoShadowingAndUnresolved(t *testing.T) {
	src := []byte(`package main
import "crypto/rsa"
func helper(rsa int) {
	_ = rsa
}
func comments() {
	// rsa.GenerateKey(rand.Reader, 2048)
	_ = "rsa.GenerateKey(rand.Reader, 2048)"
}
`)
	fs, err, _ := ScanGo(src, "neg.go", GoModInfo{GoVersion: "1.27"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("expected 0 findings for shadowed/comment/string negative, got %+v", fs)
	}
}

func TestPythonJSJavaCSharpCPHRuby(t *testing.T) {
	// Python alias + MD5 ETag suppression + unresolved
	py := []byte(`
from cryptography.hazmat.primitives.asymmetric import rsa as my_rsa
import hashlib
k = my_rsa.generate_private_key(public_exponent=65537, key_size=2048)
etag = hashlib.md5(b"body").hexdigest()
`)
	pyFs := ScanLexed("python", py, "a.py")
	if len(pyFs) != 1 || pyFs[0].RuleID != "PY-RSA-GEN" || pyFs[0].Bits != 2048 {
		t.Fatalf("unexpected python findings: %+v", pyFs)
	}

	// PHP missing 4th arg => PHP-SIG-SHA1-WEAK!
	php := []byte(`<?php openssl_sign($data, $sig, $pkey); ?>`)
	phpFs := ScanLexed("php", php, "sign.php")
	if len(phpFs) != 1 || phpFs[0].RuleID != "PHP-SIG-SHA1-WEAK" || !phpFs[0].Broken {
		t.Fatalf("expected PHP-SIG-SHA1-WEAK broken finding, got %+v", phpFs)
	}

	// JS RSA generateKeyPair
	js := []byte(`import crypto from 'node:crypto'; crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });`)
	jsFs := ScanLexed("js", js, "a.js")
	if len(jsFs) != 1 || jsFs[0].RuleID != "JS-RSA-GEN" || !jsFs[0].Broken {
		t.Fatalf("expected broken 1024-bit JS-RSA-GEN, got %+v", jsFs)
	}

	// Java KeyPairGenerator + initialize link
	jv := []byte(`KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); kpg.initialize(2048);`)
	jvFs := ScanLexed("java", jv, "A.java")
	if len(jvFs) != 1 || jvFs[0].RuleID != "JV-RSA-GEN" || jvFs[0].Bits != 2048 {
		t.Fatalf("expected linked JV-RSA-GEN 2048, got %+v", jvFs)
	}

	// C OpenSSL
	csrc := []byte(`#include <openssl/rsa.h>
void f() { RSA_generate_key_ex(k, 2048, e, NULL); }`)
	cFs := ScanLexed("c", csrc, "a.c")
	if len(cFs) != 1 || cFs[0].RuleID != "C-RSA-GEN" || cFs[0].Bits != 2048 {
		t.Fatalf("expected C-RSA-GEN 2048, got %+v", cFs)
	}
}

func TestUseInference(t *testing.T) {
	if r := InferUse(UseContext{RuleID: "GO-RSA-GEN", Role: "generate"}); r.Use != "unknown" {
		t.Fatalf("key gen alone must stay unknown, got %s", r.Use)
	}
	if r := InferUse(UseContext{AnnotationUse: "code-signing", Role: "generate"}); r.Use != "code-signing" {
		t.Fatalf("U1 must win, got %s", r.Use)
	}
	if r := InferUse(UseContext{RuleID: "GO-JWT-TOK", AlgName: "RSA-OAEP-256"}); r.Use != "data-encryption" {
		t.Fatalf("U3 JWE alg must override JWT to data-encryption, got %s", r.Use)
	}
	if r := InferUse(UseContext{RuleID: "GO-KMS-GEN", KMSKeyUsage: ""}); r.Use != "unknown" {
		t.Fatalf("KMS without KeyUsage must stay unknown, got %s", r.Use)
	}
	if r := InferUse(UseContext{RuleID: "GO-RSA-SIG", Role: "sign", Imports: []string{"github.com/example/pdf"}}); r.Use != "document-signing" {
		t.Fatalf("U8 PDF import should infer document-signing, got %s", r.Use)
	}
}

func TestPythonParamikoAndECDSACurve(t *testing.T) {
	if got := NormaliseCurve("SECP384R1"); got != "P-384" {
		t.Fatalf("NormaliseCurve(SECP384R1) = %q, want P-384", got)
	}

	paramikoSrc := []byte(`
import paramiko
def make_ssh_dsa_key():
    return paramiko.DSSKey.generate(1024)
`)
	pFs := ScanLexed("python", paramikoSrc, "ssh_keys.py")
	if len(pFs) != 1 || pFs[0].RuleID != "PY-DSA-GEN" || pFs[0].Family != "DSA" || pFs[0].Bits != 1024 || !pFs[0].Broken || pFs[0].Use != "transport-auth" {
		t.Fatalf("unexpected paramiko DSSKey findings: %+v", pFs)
	}

	ecSrc := []byte(`
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
def sign_digest(d):
    sk = ec.generate_private_key(ec.SECP256R1())
    return sk.sign(d, ec.ECDSA(hashes.SHA256()))
`)
	eFs := ScanLexed("python", ecSrc, "sign.py")
	if len(eFs) != 2 {
		t.Fatalf("expected 2 ECDSA findings, got %+v", eFs)
	}
	if eFs[0].RuleID != "PY-ECDSA-GEN" || eFs[0].Curve != "P-256" || eFs[0].ParamsUnresolved != "" {
		t.Fatalf("unexpected ECDSA gen finding: %+v", eFs[0])
	}
	if eFs[1].RuleID != "PY-ECDSA-SIG" || eFs[1].Curve != "P-256" || eFs[1].ParamsUnresolved != "" {
		t.Fatalf("unexpected ECDSA sign finding: %+v", eFs[1])
	}

	// Reassigning the variable with a different curve must clear the tracked curve.
	ecReassign := []byte(`
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
def sign_ambiguous(d, flag):
    sk = ec.generate_private_key(ec.SECP256R1())
    if flag:
        sk = ec.generate_private_key(ec.SECP384R1())
    return sk.sign(d, ec.ECDSA(hashes.SHA256()))
`)
	rFs := ScanLexed("python", ecReassign, "ambig.py")
	if len(rFs) != 3 || rFs[2].Curve != "" || rFs[2].ParamsUnresolved != "unknown" {
		t.Fatalf("expected reassigned key sign to remain unresolved, got %+v", rFs)
	}
}

func FuzzPythonLexer(f *testing.F) {
	f.Add("from cryptography import x509\nf'{1}'\n\"\"\"abc\"\"\"")
	f.Fuzz(func(t *testing.T, src string) {
		toks := LexPython(src)
		prev := 0
		for _, tok := range toks {
			if tok.Start < prev || tok.End > len(src) {
				t.Fatalf("invalid span [%d,%d) after %d", tok.Start, tok.End, prev)
			}
			prev = tok.End
		}
	})
}
