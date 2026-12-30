package lang

import (
	"strconv"
	"strings"
)

// lexedRuleEngine matches token streams produced by our non-backtracking lexers.
// It resolves imports/aliases, simple local constants, shadowing, and never matches
// inside comments or arbitrary strings (06 §1.2).
type callMatch struct {
	prefix   string // receiver/module/class name (resolved via alias map) or "" for free function
	name     string // function/method name
	ruleID   string
	kind     string
	family   string
	role     string
	use      string
	curveArg int // -1 if none
	bitsArg  int // -1 if none
	algArg   int // -1 if none
	weak     bool
	broken   bool
	pqc      bool
	note     string
	// requireImportSub checks that at least one import contains one of these substrings (if non-empty).
	requireImportSub []string
}

// ScanLexed tokenizes and matches rules for Python, JS/TS, Java, Kotlin, C#, C/C++, Rust, PHP, Ruby.
func ScanLexed(langName string, src []byte, relPath string) []Finding {
	pref := getPrefilter(langName)
	if pref != nil && !pref.Match(src, true) {
		return nil
	}
	rawToks := Lex(langName, src)
	if len(rawToks) == 0 {
		return nil
	}
	toks := FilterCodeTokens(rawToks)
	lines := strings.Split(string(src), "\n")

	switch langName {
	case "python":
		return scanPythonTokens(toks, lines)
	case "js", "ts":
		return scanJSTokens(toks, lines)
	case "java", "kotlin":
		return scanJavaTokens(toks, lines, langName)
	case "csharp":
		return scanCSharpTokens(toks, lines)
	case "c", "cpp":
		return scanCTokens(toks, lines, langName)
	case "rust":
		return scanRustTokens(toks, lines)
	case "php":
		return scanPHPTokens(toks, lines)
	case "ruby":
		return scanRubyTokens(toks, lines)
	default:
		return nil
	}
}

func getPrefilter(langName string) *Prefilter {
	switch langName {
	case "python":
		return pyPrefilter
	case "js", "ts":
		return jsPrefilter
	case "java", "kotlin":
		return jvPrefilter
	case "csharp":
		return csPrefilter
	case "c", "cpp":
		return cPrefilter
	case "rust":
		return rsPrefilter
	case "php":
		return phpPrefilter
	case "ruby":
		return rbPrefilter
	default:
		return nil
	}
}

var (
	pyPrefilter = NewPrefilter([]string{
		"cryptography", "crypto", "cryptodome", "rsa", "ecdsa", "nacl", "paramiko",
		"openssl", "m2crypto", "jwt", "jose", "authlib", "joserfc", "jwcrypto",
		"signxml", "saml", "sslcontext", "set_ecdh_curve", "set_groups", "tls",
		"mlkem", "mldsa", "hpke", "oqs", "hashlib", "tripledes", "des3", "arc4",
		"serialization", "pkcs12", "x509", "dh", "ed25519", "ed448", "x25519", "x448",
	}, true)
	jsPrefilter = NewPrefilter([]string{
		"crypto", "subtle", "forge", "nodersa", "jsrsasign", "elliptic", "noble",
		"tweetnacl", "libsodium", "jsonwebtoken", "jose", "express-jwt", "passport-jwt",
		"nestjs/jwt", "fast-jwt", "koa-jwt", "xml-crypto", "saml", "openpgp",
		"ecdhcurve", "maxversion", "minversion", "secureprotocol", "ssh2",
		"ml-kem", "ml-dsa", "slh-dsa", "mlkem", "encapsulate", "createhash",
		"crypto-js", "des-ede3", "rc4", "tls-max", "tls-min", "https",
	}, true)
	jvPrefilter = NewPrefilter([]string{
		"keypairgenerator", "rsakeygenerator", "cipher", "signature", "keyagreement",
		"keyfactory", "keystore", "pemparser", "ecgenparameterspec", "rsakeygenparameterspec",
		"jsonwebtoken", "jwts", "signaturealgorithm", "jwsalgorithm", "jwealgorithm",
		"algorithmidentifiers", "opensaml", "xmlsignaturefactory", "tink",
		"setnamedgroups", "jdk.tls.namedgroups", "sslcontext", "setprotocols",
		"setenabledprotocols", "kem", "ml-kem", "ml-dsa", "slh-dsa", "bouncycastle",
		"messagedigest", "desede", "rc4", "arcfour", "ecdsasigner", "ed25519signer",
		"jcacontentsignerbuilder", "iesengine",
	}, true)
	csPrefilter = NewPrefilter([]string{
		"rsa", "ecdsa", "ecdiffiehellman", "dsa", "certificaterequest", "x509certificate2",
		"signingcredentials", "encryptingcredentials", "securityalgorithms", "signedxml",
		"signedcms", "envelopedcms", "sslprotocols", "securityprotocoltype", "sslstream",
		"mlkem", "mldsa", "slhdsa", "compositemldsa", "bouncycastle", "md5", "sha1",
		"tripledes", "rc2", "cryptography",
	}, true)
	cPrefilter = NewPrefilter([]string{
		"rsa_generate", "evp_rsa_gen", "evp_pkey", "mbedtls_rsa", "wc_makersa",
		"psa_key_type_rsa", "bcryptopenalgorithmprovider", "ncryptcreatepersistedkey",
		"seckeycreaterandomkey", "rsa_public_encrypt", "rsa_private_decrypt",
		"evp_sealinit", "evp_digestsign", "evp_digestverify", "rsa_sign", "ecdsa_sign",
		"ed25519_sign", "mbedtls_pk_sign", "mbedtls_ecdsa", "wc_ecc_sign", "wc_rsassl",
		"gcry_pk_", "crypto_sign", "crypto_box", "crypto_scalarmult", "crypto_kx",
		"ec_key_new_by_curve_name", "evp_ec_gen", "ecdh_compute_key", "dh_generate",
		"dh_compute_key", "dh_get_2048", "ssl_ctx_set1_groups", "ssl_ctx_set1_curves",
		"ssl_ctx_set_tmp_ecdh", "mbedtls_ssl_conf_groups", "wolfssl_ctx_usesupportedcurve",
		"gnutls_priority_set_direct", "curlopt_ssl_ec_curves", "set_max_proto_version",
		"set_min_proto_version", "tlsv1_2_method", "tlsv1_method", "sslv3_method",
		"ssh_options_key_exchange", "libssh2_session_method_pref", "oqs_kem_new",
		"oqs_sig_new", "wc_mlkem", "wc_dilithium", "mlkem768", "mldsa65",
		"md5(", "sha1(", "evp_md5", "evp_sha1", "evp_des_ede3", "evp_rc4",
	}, true)
	rsPrefilter = NewPrefilter([]string{
		"rsaprivatekey", "rsapublickey", "openssl", "aws_lc_rs", "ring", "p256", "p384",
		"k256", "ed25519_dalek", "x25519_dalek", "crypto_box", "sodiumoxide", "dryoc",
		"hpke", "ecies", "jsonwebtoken", "josekit", "jwt_simple", "rustls", "russh",
		"ml_kem", "ml_dsa", "slh_dsa", "pqcrypto", "oqs", "md5", "md_5", "sha1",
		"tdesede3", "rc4", "set_groups_list", "set_curves_list", "kx_groups",
	}, true)
	phpPrefilter = NewPrefilter([]string{
		"openssl_pkey_new", "openssl_public_encrypt", "openssl_private_decrypt",
		"openssl_seal", "openssl_open", "openssl_sign", "openssl_verify",
		"openssl_private_encrypt", "openssl_pkey_derive", "openssl_dh_compute_key",
		"phpseclib", "sodium_crypto_", "paragonie_sodium", "jwt::encode", "new key(",
		"lcobucci", "web-token", "xmlsecuritykey", "signaturealgorithm",
		"crypto_method", "ecdh_curve", "curlopt_sslversion", "curlopt_ssl_ec_curves",
		"md5(", "sha1(", "hash(",
	}, true)
	rbPrefilter = NewPrefilter([]string{
		"openssl::pkey", "rbnacl", "ed25519", "x25519", "jwt.encode", "jwt.decode",
		"json-jwt", "jwe.encrypt", "ruby-saml", "xmlsecurity", "ecdh_curves",
		"groups=", "min_version=", "max_version=", "ssl_version=", "net::ssh",
		"encapsulate", "decapsulate", "ml-dsa", "digest::md5", "digest::sha1",
		"openssl::digest",
	}, true)
)

// Helper: extract simple int/string constants from `x = 2048` / `const x = "RS256"` / `#define X 2048`.
func collectSimpleConsts(toks []Token) (map[string]int, map[string]string) {
	ints := make(map[string]int)
	strs := make(map[string]string)
	for i := 0; i+2 < len(toks); i++ {
		if toks[i].Kind == TokIdent && toks[i+1].Text == "=" {
			val := toks[i+2]
			if val.Kind == TokNumber {
				clean := strings.ReplaceAll(val.Text, "_", "")
				if n, err := strconv.Atoi(clean); err == nil {
					ints[toks[i].Text] = n
				}
			} else if val.Kind == TokString {
				strs[toks[i].Text] = UnquoteTokenString(val.Text)
			}
		}
	}
	return ints, strs
}

// Helper: find closing ')' index matching openIdx (returns -1 if unmatched).
func findCloseParen(toks []Token, openIdx int) int {
	depth := 0
	for i := openIdx; i < len(toks) && i < openIdx+256; i++ {
		if toks[i].Text == "(" {
			depth++
		} else if toks[i].Text == ")" {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// Helper: split call argument token slices at top-level commas.
func splitArgs(toks []Token, openIdx, closeIdx int) [][]Token {
	if openIdx >= closeIdx-1 {
		return nil
	}
	var args [][]Token
	start := openIdx + 1
	depth := 0
	for i := openIdx + 1; i < closeIdx; i++ {
		t := toks[i].Text
		if t == "(" || t == "[" || t == "{" {
			depth++
		} else if t == ")" || t == "]" || t == "}" {
			if depth > 0 {
				depth--
			}
		} else if t == "," && depth == 0 {
			args = append(args, toks[start:i])
			start = i + 1
		}
	}
	if start < closeIdx {
		args = append(args, toks[start:closeIdx])
	}
	return args
}

func resolveArgInt(arg []Token, ints map[string]int) (int, bool, string) {
	if len(arg) == 0 {
		return 0, false, "missing-arg"
	}
	// Handle keyword arg: key_size=2048
	start := 0
	if len(arg) >= 3 && arg[0].Kind == TokIdent && (arg[1].Text == "=" || arg[1].Text == ":") {
		start = 2
	}
	if start >= len(arg) {
		return 0, false, "missing-arg"
	}
	tok := arg[start]
	if tok.Kind == TokNumber {
		clean := strings.ReplaceAll(tok.Text, "_", "")
		if n, err := strconv.Atoi(clean); err == nil {
			return n, true, ""
		}
	}
	if tok.Kind == TokIdent {
		if n, ok := ints[tok.Text]; ok {
			return n, true, ""
		}
		if strings.Contains(tok.Text, "env") || strings.Contains(tok.Text, "ENV") {
			return 0, false, "env"
		}
		return 0, false, "parameter"
	}
	return 0, false, "call"
}

func resolveArgStr(arg []Token, strs map[string]string) (string, bool, string) {
	if len(arg) == 0 {
		return "", false, "missing-arg"
	}
	start := 0
	if len(arg) >= 3 && arg[0].Kind == TokIdent && (arg[1].Text == "=" || arg[1].Text == ":") {
		start = 2
	}
	if start >= len(arg) {
		return "", false, "missing-arg"
	}
	tok := arg[start]
	if tok.Kind == TokString {
		return UnquoteTokenString(tok.Text), true, ""
	}
	if tok.Kind == TokIdent {
		if s, ok := strs[tok.Text]; ok {
			return s, true, ""
		}
		return "", false, "parameter"
	}
	return "", false, "call"
}

func findKwArg(args [][]Token, name string) ([]Token, bool) {
	for _, a := range args {
		if len(a) >= 3 && a[0].Kind == TokIdent && a[0].Text == name && (a[1].Text == "=" || a[1].Text == ":") {
			return a[2:], true
		}
	}
	return nil, false
}

func argsText(args [][]Token) string {
	var b strings.Builder
	for _, a := range args {
		for _, t := range a {
			b.WriteString(t.Text)
			b.WriteByte(' ')
		}
	}
	return b.String()
}

func lineContext(lines []string, line int) string {
	start := line - 4
	if start < 0 {
		start = 0
	}
	end := line + 1
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[start:end], " ")
}

func lineText(lines []string, line int) string {
	if line < 1 || line > len(lines) {
		return ""
	}
	s := strings.TrimSpace(lines[line-1])
	if len(s) > 160 {
		return s[:160]
	}
	return s
}

func hasImport(imports []string, subs ...string) bool {
	for _, imp := range imports {
		li := strings.ToLower(imp)
		for _, sub := range subs {
			if strings.Contains(li, strings.ToLower(sub)) {
				return true
			}
		}
	}
	return false
}

func hasPQGroupString(s string) bool {
	low := strings.ToLower(s)
	return strings.Contains(low, "mlkem") || strings.Contains(low, "ml-kem") ||
		strings.Contains(low, "4588") || strings.Contains(low, "4587") || strings.Contains(low, "4589")
}

// ---------- Python ----------

func scanPythonTokens(toks []Token, lines []string) []Finding {
	imports := make([]string, 0)
	aliases := make(map[string]string)
	shadowed := make(map[string]bool)
	ints, strs := collectSimpleConsts(toks)
	var out []Finding

	// Pass 1: imports & local def/class shadowing.
	for i := 0; i < len(toks); i++ {
		t := toks[i].Text
		if t == "def" || t == "class" {
			if i+1 < len(toks) && toks[i+1].Kind == TokIdent {
				shadowed[toks[i+1].Text] = true
			}
		}
		if t == "import" && (i == 0 || toks[i-1].Text != "from") {
			mod, j := readDottedName(toks, i+1)
			if mod != "" {
				imports = append(imports, mod)
				local := mod
				if dot := strings.LastIndexByte(mod, '.'); dot >= 0 {
					local = mod[dot+1:]
				}
				if j+1 < len(toks) && toks[j].Text == "as" && toks[j+1].Kind == TokIdent {
					local = toks[j+1].Text
				}
				aliases[local] = mod
			}
		} else if t == "from" {
			mod, j := readDottedName(toks, i+1)
			if mod != "" && j < len(toks) && toks[j].Text == "import" {
				imports = append(imports, mod)
				k := j + 1
				if k < len(toks) && toks[k].Text == "(" {
					k++
				}
				for k < len(toks) && toks[k].Kind == TokIdent {
					sym := toks[k].Text
					full := mod + "." + sym
					local := sym
					if k+2 < len(toks) && toks[k+1].Text == "as" && toks[k+2].Kind == TokIdent {
						local = toks[k+2].Text
						k += 2
					}
					aliases[local] = full
					k++
					if k < len(toks) && toks[k].Text == "," {
						k++
					} else {
						break
					}
				}
			}
		}
	}

	// Build file-level text for weak-hash context check.
	fileImports := strings.Join(imports, " ")
	hasCrypto := hasImport(imports, "cryptography", "Crypto", "Cryptodome", "rsa", "ecdsa", "nacl", "paramiko", "OpenSSL", "M2Crypto", "jwt", "jose", "authlib", "joserfc", "jwcrypto", "signxml", "saml", "ssl", "oqs", "hashlib")
	if !hasCrypto {
		return nil
	}

	// Pass 2: match calls.
	ecVars := make(map[string]string)
	for i := 0; i < len(toks); i++ {
		if toks[i].Text != "(" || i == 0 {
			continue
		}
		callee, line, col := extractCallee(toks, i-1)
		if callee == "" {
			continue
		}
		// Resolve leading alias if present.
		resolved := resolveAliasCallee(callee, aliases)
		firstIdent := callee
		if dot := strings.IndexByte(callee, '.'); dot >= 0 {
			firstIdent = callee[:dot]
		}
		if shadowed[firstIdent] && !strings.Contains(resolved, ".") {
			continue
		}
		closeIdx := findCloseParen(toks, i)
		if closeIdx < 0 {
			continue
		}
		args := splitArgs(toks, i, closeIdx)
		ev := lineText(lines, line)
		lowRes := strings.ToLower(resolved)

		// PY-RSA-GEN
		if strings.HasSuffix(lowRes, "rsa.generate_private_key") ||
			(strings.Contains(resolved, "Crypto") && strings.HasSuffix(lowRes, "rsa.generate")) ||
			strings.HasSuffix(lowRes, "rsa.newkeys") ||
			strings.HasSuffix(lowRes, "rsakey.generate") ||
			strings.HasSuffix(lowRes, "rsa.gen_key") {
			f := Finding{RuleID: "PY-RSA-GEN", Lang: "python", Kind: "private-key", Family: "RSA", Name: resolved, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev}
			if kw, ok := findKwArg(args, "key_size"); ok {
				if b, ok, reason := resolveArgInt(kw, ints); ok {
					f.Bits = b
					f.Broken = b > 0 && b < 2048
				} else {
					f.ParamsUnresolved = reason
				}
			} else if len(args) >= 2 && strings.Contains(lowRes, "generate_private_key") {
				if b, ok, reason := resolveArgInt(args[1], ints); ok {
					f.Bits = b
					f.Broken = b > 0 && b < 2048
				} else {
					f.ParamsUnresolved = reason
				}
			} else if len(args) >= 1 && !strings.Contains(lowRes, "generate_private_key") {
				if b, ok, reason := resolveArgInt(args[0], ints); ok {
					f.Bits = b
					f.Broken = b > 0 && b < 2048
				} else {
					f.ParamsUnresolved = reason
				}
			}
			out = append(out, f)
			continue
		}
		// PY-ECDSA-GEN
		if strings.HasSuffix(lowRes, "ec.generate_private_key") || strings.HasSuffix(lowRes, "signingkey.generate") || strings.HasSuffix(lowRes, "ecc.generate") {
			f := Finding{RuleID: "PY-ECDSA-GEN", Lang: "python", Kind: "signature", Family: "ECDSA", Name: resolved, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev}
			curveRaw := argsText(args)
			if c := findCurveInText(curveRaw); c != "" {
				f.Curve = c
			} else {
				f.ParamsUnresolved = "unknown"
			}
			// Track simple `sk = ec.generate_private_key(ec.SECP256R1())` for same-file sign calls.
			if lhsIdx := findAssignedIdentBeforeCall(toks, i-1); lhsIdx >= 0 {
				varName := toks[lhsIdx].Text
				if existing, seen := ecVars[varName]; seen && existing != f.Curve {
					ecVars[varName] = ""
				} else {
					ecVars[varName] = f.Curve
				}
			}
			out = append(out, f)
			continue
		}
		// PY-ED25519-GEN / PY-ECDH-KEX
		if strings.Contains(resolved, "Ed25519PrivateKey") || strings.Contains(resolved, "Ed448PrivateKey") || strings.Contains(resolved, "nacl.signing.SigningKey") {
			curve := "Ed25519"
			bits := 256
			if strings.Contains(resolved, "Ed448") {
				curve, bits = "Ed448", 448
			}
			out = append(out, Finding{RuleID: "PY-ED25519-GEN", Lang: "python", Kind: "signature", Family: "EdDSA", Name: resolved, Curve: curve, Bits: bits, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev})
			continue
		}
		if strings.Contains(resolved, "X25519PrivateKey") || strings.Contains(resolved, "X448PrivateKey") {
			curve := "X25519"
			bits := 256
			if strings.Contains(resolved, "X448") {
				curve, bits = "X448", 448
			}
			out = append(out, Finding{RuleID: "PY-ECDH-KEX", Lang: "python", Kind: "key-exchange", Family: "XDH", Name: resolved, Curve: curve, Bits: bits, Role: "agree", Confidence: "high", Line: line, Col: col, Evidence: ev})
			continue
		}
		// PY-DSA-GEN
		if strings.HasSuffix(lowRes, "dsa.generate_private_key") ||
			(strings.Contains(resolved, "Crypto") && strings.HasSuffix(lowRes, "dsa.generate")) ||
			(hasImport(imports, "paramiko") && strings.HasSuffix(lowRes, "dsskey.generate")) {
			f := Finding{RuleID: "PY-DSA-GEN", Lang: "python", Kind: "signature", Family: "DSA", Name: resolved, Role: "generate", Weak: true, Confidence: "high", Line: line, Col: col, Evidence: ev}
			if hasImport(imports, "paramiko") && strings.HasSuffix(lowRes, "dsskey.generate") {
				f.Kind = "private-key"
				f.Use = "transport-auth"
				f.UseReason = "U2: Paramiko SSH DSSKey API"
			}
			if kw, ok := findKwArg(args, "key_size"); ok {
				if b, ok, reason := resolveArgInt(kw, ints); ok {
					f.Bits = b
					f.Broken = b > 0 && b < 2048
				} else {
					f.ParamsUnresolved = reason
				}
			} else if len(args) >= 1 {
				if b, ok, reason := resolveArgInt(args[0], ints); ok {
					f.Bits = b
					f.Broken = b > 0 && b < 2048
				} else {
					f.ParamsUnresolved = reason
				}
			}
			out = append(out, f)
			continue
		}
		// PY-DH-GEN
		if strings.HasSuffix(lowRes, "dh.generate_parameters") {
			f := Finding{RuleID: "PY-DH-GEN", Lang: "python", Kind: "key-exchange", Family: "DH", Name: resolved, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev}
			if kw, ok := findKwArg(args, "key_size"); ok {
				if b, ok, reason := resolveArgInt(kw, ints); ok {
					f.Bits = b
					f.Broken = b > 0 && b < 2048
				} else {
					f.ParamsUnresolved = reason
				}
			}
			out = append(out, f)
			continue
		}
		// PY-RSA-ENC / DEC
		if strings.Contains(lowRes, "pkcs1_oaep.new") || strings.Contains(lowRes, "pkcs1_v1_5.new") || strings.HasSuffix(lowRes, "rsa.encrypt") {
			out = append(out, Finding{RuleID: "PY-RSA-ENC", Lang: "python", Kind: "public-key-encryption", Family: "RSA", Name: resolved, Role: "encrypt", Use: "data-encryption", Confidence: "high", Line: line, Col: col, Evidence: ev})
			continue
		}
		if strings.HasSuffix(lowRes, "rsa.decrypt") {
			out = append(out, Finding{RuleID: "PY-RSA-DEC", Lang: "python", Kind: "public-key-encryption", Family: "RSA", Name: resolved, Role: "decrypt", Use: "data-encryption", Confidence: "high", Line: line, Col: col, Evidence: ev})
			continue
		}
		if strings.HasSuffix(callee, ".encrypt") && strings.Contains(strings.ToLower(argsText(args)), "oaep") {
			out = append(out, Finding{RuleID: "PY-RSA-ENC", Lang: "python", Kind: "public-key-encryption", Family: "RSA", Name: callee, Role: "encrypt", Use: "data-encryption", Confidence: "medium", Line: line, Col: col, Evidence: ev})
			continue
		}
		// PY-RSA-SIG / VER
		if strings.HasSuffix(lowRes, "rsa.sign") || strings.Contains(lowRes, "pkcs1_15.new") || strings.Contains(lowRes, "signature.pss.new") {
			out = append(out, Finding{RuleID: "PY-RSA-SIG", Lang: "python", Kind: "signature", Family: "RSA", Name: resolved, Role: "sign", Confidence: "high", Line: line, Col: col, Evidence: ev})
			continue
		}
		if strings.HasSuffix(callee, ".sign") && strings.Contains(argsText(args), "ECDSA") {
			f := Finding{RuleID: "PY-ECDSA-SIG", Lang: "python", Kind: "signature", Family: "ECDSA", Name: callee, Role: "sign", ParamsUnresolved: "unknown", Confidence: "medium", Line: line, Col: col, Evidence: ev}
			if c := ecVars[firstIdent]; c != "" {
				f.Curve = c
				f.ParamsUnresolved = ""
			}
			out = append(out, f)
			continue
		}
		// PY-NACL-ENC
		if strings.Contains(resolved, "nacl.public.Box") || strings.Contains(resolved, "nacl.public.SealedBox") {
			out = append(out, Finding{RuleID: "PY-NACL-ENC", Lang: "python", Kind: "public-key-encryption", Family: "XDH", Curve: "X25519", Bits: 256, Name: resolved, Role: "encrypt", Use: "data-encryption", Confidence: "high", Line: line, Col: col, Evidence: ev})
			continue
		}
		// PY-KEY-LOAD
		if strings.Contains(lowRes, "load_pem_private_key") || strings.Contains(lowRes, "load_der_private_key") ||
			strings.Contains(lowRes, "load_ssh_private_key") || strings.Contains(lowRes, "load_key_and_certificates") ||
			strings.Contains(lowRes, "rsa.import_key") || strings.Contains(lowRes, "from_private_key_file") {
			out = append(out, Finding{RuleID: "PY-KEY-LOAD", Lang: "python", Kind: "private-key", Family: "unknown", Name: resolved, Role: "load", Confidence: "high", Line: line, Col: col, Evidence: ev})
			continue
		}
		// PY-X509-CERT
		if strings.Contains(resolved, "CertificateBuilder") || strings.Contains(resolved, "CertificateSigningRequestBuilder") {
			out = append(out, Finding{RuleID: "PY-X509-CERT", Lang: "python", Kind: "certificate", Family: "unknown", Name: resolved, Role: "issue", Use: "transport-auth", Confidence: "high", Line: line, Col: col, Evidence: ev})
			continue
		}
		// PY-JWT-TOK (only when jwt/jose/authlib imported!)
		if (strings.HasSuffix(lowRes, "jwt.encode") || strings.HasSuffix(lowRes, "jwt.decode")) && hasImport(imports, "jwt", "jose", "authlib", "joserfc") {
			alg := ""
			if kw, ok := findKwArg(args, "algorithm"); ok {
				alg, _, _ = resolveArgStr(kw, strs)
			} else if kw, ok := findKwArg(args, "algorithms"); ok {
				alg = findJWTAlgInText(argsText([][]Token{kw}))
			} else if len(args) >= 3 {
				alg, _, _ = resolveArgStr(args[2], strs)
				if alg == "" {
					alg = findJWTAlgInText(argsText([][]Token{args[2]}))
				}
			}
			if alg != "" && !strings.HasPrefix(strings.ToUpper(alg), "HS") {
				fam := jwtFamily(alg)
				out = append(out, Finding{RuleID: "PY-JWT-TOK", Lang: "python", Kind: "token", Family: fam, Name: alg, Role: "sign", Use: "token", Broken: strings.EqualFold(alg, "none"), Confidence: "high", Line: line, Col: col, Evidence: ev})
			}
			continue
		}
		// PY-SAML-TOK
		if strings.Contains(resolved, "XMLSigner") && hasImport(imports, "signxml") {
			out = append(out, Finding{RuleID: "PY-SAML-TOK", Lang: "python", Kind: "token", Family: "RSA", Name: resolved, Role: "sign", Use: "token", Confidence: "high", Line: line, Col: col, Evidence: ev})
			continue
		}
		// PY-TLS-GROUPS-OFF / ON
		if strings.HasSuffix(callee, ".set_ecdh_curve") {
			at := argsText(args)
			curve := findCurveInText(at)
			fam := "ECDH"
			if curve != "" {
				fam = curve
			}
			out = append(out, Finding{RuleID: "PY-TLS-GROUPS-OFF", Lang: "python", Kind: "protocol-config", Family: fam, Curve: curve, Name: callee, Role: "configure", Use: "transport-kex", Posture: "off-explicit", Confidence: "medium", Line: line, Col: col, Evidence: ev})
			continue
		}
		if strings.HasSuffix(callee, ".set_groups") {
			at := argsText(args)
			hasPQ := hasPQGroupString(at)
			rule, posture, fam := "PY-TLS-GROUPS-OFF", "off-explicit", "ECDH"
			if hasPQ {
				rule, posture, fam = "PY-TLS-GROUPS-ON", "on", "X25519MLKEM768"
			}
			out = append(out, Finding{RuleID: rule, Lang: "python", Kind: "protocol-config", Family: fam, Name: callee, Role: "configure", Use: "transport-kex", Posture: posture, PQC: hasPQ, Confidence: "medium", Line: line, Col: col, Evidence: ev})
			continue
		}
		// PY-MLKEM-PQC / PY-MLDSA-PQC
		if strings.Contains(lowRes, "asymmetric.mlkem") || strings.Contains(lowRes, "keyencapsulation") {
			out = append(out, Finding{RuleID: "PY-MLKEM-PQC", Lang: "python", Kind: "pqc", Family: "ML-KEM", Name: resolved, Role: "agree", PQC: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
			continue
		}
		if strings.Contains(lowRes, "asymmetric.mldsa") || strings.Contains(lowRes, "oqs.signature") {
			out = append(out, Finding{RuleID: "PY-MLDSA-PQC", Lang: "python", Kind: "pqc", Family: "ML-DSA", Name: resolved, Role: "sign", PQC: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
			continue
		}
		// PY-HASH-WEAK (with §3 non-security filter!)
		if strings.HasSuffix(lowRes, "hashlib.md5") || strings.HasSuffix(lowRes, "hashlib.sha1") ||
			(strings.HasSuffix(lowRes, "hashlib.new") && (strings.Contains(strings.ToLower(argsText(args)), "md5") || strings.Contains(strings.ToLower(argsText(args)), "sha1"))) {
			at := strings.ToLower(argsText(args))
			usedFalse := strings.Contains(at, "usedforsecurity") && strings.Contains(at, "false")
			purpose, reason := WeakHashPurpose(ev, lineContext(lines, line), usedFalse)
			if purpose != "non-security" {
				fam := "MD5"
				if strings.Contains(lowRes, "sha1") || strings.Contains(at, "sha1") {
					fam = "SHA-1"
				}
				conf := "medium"
				if purpose == "unknown" {
					conf = "low"
				}
				out = append(out, Finding{RuleID: "PY-HASH-WEAK", Lang: "python", Kind: "hash", Family: fam, Name: resolved, Role: "none", Use: "none", Weak: true, Confidence: conf, Line: line, Col: col, Evidence: ev, Note: reason})
			}
			continue
		}
		// PY-3DES-WEAK
		if strings.Contains(resolved, "TripleDES") || strings.Contains(resolved, "DES3") || strings.Contains(resolved, "ARC4") {
			fam := "3DES"
			broken := false
			if strings.Contains(resolved, "ARC4") {
				fam, broken = "RC4", true
			}
			out = append(out, Finding{RuleID: "PY-3DES-WEAK", Lang: "python", Kind: "symmetric", Family: fam, Name: resolved, Role: "none", Use: "none", Weak: !broken, Broken: broken, Confidence: "high", Line: line, Col: col, Evidence: ev})
			continue
		}
		_ = fileImports
	}
	// Pass 3: Python SSLContext version pins (minimum_version / maximum_version).
	for i := 0; i+2 < len(toks); i++ {
		if toks[i].Kind == TokIdent && toks[i+1].Text == "=" {
			k := toks[i].Text
			if k == "minimum_version" || k == "maximum_version" {
				rhs := ""
				for j := i + 2; j < len(toks) && j <= i+8 && toks[j].Line == toks[i].Line; j++ {
					rhs += toks[j].Text
				}
				ev := lineText(lines, toks[i].Line)
				if k == "minimum_version" && (strings.Contains(rhs, "TLSv1_1") || strings.Contains(rhs, "TLSv1_0") || strings.HasSuffix(rhs, "TLSv1") || strings.Contains(rhs, "SSLv3")) {
					out = append(out, Finding{RuleID: "PY-TLS-OLD-WEAK", Lang: "python", Kind: "protocol-config", Family: "TLS", Name: k + "=" + rhs, Role: "configure", Use: "transport-kex", Posture: "off-protocol", Broken: true, Confidence: "high", Line: toks[i].Line, Col: toks[i].Col, Evidence: ev})
				} else if k == "maximum_version" && strings.Contains(rhs, "TLSv1_2") {
					out = append(out, Finding{RuleID: "PY-TLS-MAX12", Lang: "python", Kind: "protocol-config", Family: "TLS", Name: k + "=" + rhs, Role: "configure", Use: "transport-kex", Posture: "off-protocol", Confidence: "high", Line: toks[i].Line, Col: toks[i].Col, Evidence: ev})
				}
			}
		}
	}
	return out
}

func findAssignedIdentBeforeCall(toks []Token, calleeEnd int) int {
	j := calleeEnd
	for j > 0 && toks[j-1].Text == "." {
		j -= 2
	}
	if j >= 2 && toks[j-1].Text == "=" && toks[j-2].Kind == TokIdent {
		return j - 2
	}
	return -1
}

// ---------- JavaScript / TypeScript ----------

func scanJSTokens(toks []Token, lines []string) []Finding {
	imports := make([]string, 0)
	aliases := make(map[string]string)
	shadowed := make(map[string]bool)
	ints, strs := collectSimpleConsts(toks)
	var out []Finding

	for i := 0; i < len(toks); i++ {
		t := toks[i].Text
		// Track local class/function shadowing (ignore `import type`).
		if t == "function" || t == "class" {
			if i+1 < len(toks) && toks[i+1].Kind == TokIdent {
				shadowed[toks[i+1].Text] = true
			}
		}
		if t == "import" && i+1 < len(toks) && toks[i+1].Text == "type" {
			// Type-only import binds nothing at runtime (06 §1.2).
			continue
		}
		if t == "import" {
			// Scan forward up to `from` to capture alias and module name.
			for j := i + 1; j < len(toks) && j < i+12; j++ {
				if toks[j].Text == "from" && j+1 < len(toks) && toks[j+1].Kind == TokString {
					mod := UnquoteTokenString(toks[j+1].Text)
					imports = append(imports, mod)
					if i+1 < j && toks[i+1].Kind == TokIdent {
						aliases[toks[i+1].Text] = mod
					}
					break
				}
			}
		}
		if t == "require" && i+2 < len(toks) && toks[i+1].Text == "(" && toks[i+2].Kind == TokString {
			mod := UnquoteTokenString(toks[i+2].Text)
			imports = append(imports, mod)
			if i >= 2 && toks[i-1].Text == "=" && toks[i-2].Kind == TokIdent {
				aliases[toks[i-2].Text] = mod
			}
		}
	}

	hasCrypto := hasImport(imports, "crypto", "node-forge", "node-rsa", "jsrsasign", "elliptic", "@noble", "tweetnacl", "libsodium", "jsonwebtoken", "jose", "express-jwt", "passport-jwt", "@nestjs/jwt", "fast-jwt", "koa-jwt", "xml-crypto", "saml", "openpgp", "ssh2", "mlkem", "crypto-js", "tls", "https")
	// Also allow globalThis.crypto.subtle or crypto.subtle without import.
	if !hasCrypto {
		for _, tok := range toks {
			if tok.Text == "subtle" {
				hasCrypto = true
				break
			}
		}
	}
	if !hasCrypto {
		return nil
	}

	for i := 0; i < len(toks); i++ {
		if toks[i].Text != "(" || i == 0 {
			continue
		}
		callee, line, col := extractCallee(toks, i-1)
		if callee == "" {
			continue
		}
		closeIdx := findCloseParen(toks, i)
		if closeIdx < 0 {
			continue
		}
		args := splitArgs(toks, i, closeIdx)
		at := argsText(args)
		lowAt := strings.ToLower(at)
		lowCal := strings.ToLower(callee)
		ev := lineText(lines, line)
		resolved := resolveAliasCallee(callee, aliases)

		// JS-RSA-GEN / JS-EC-GEN / JS-MLKEM-PQC / JS-MLDSA-PQC via generateKeyPair[Sync]
		if strings.HasSuffix(lowCal, "generatekeypair") || strings.HasSuffix(lowCal, "generatekeypairsync") {
			if len(args) >= 1 {
				alg, ok, _ := resolveArgStr(args[0], strs)
				if ok {
					la := strings.ToLower(alg)
					switch {
					case la == "rsa" || la == "rsa-pss":
						f := Finding{RuleID: "JS-RSA-GEN", Lang: "js", Kind: "private-key", Family: "RSA", Name: callee, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev}
						if b := extractJSOptInt(at, "modulusLength"); b > 0 {
							f.Bits = b
							f.Broken = b < 2048
						} else {
							f.ParamsUnresolved = "unknown"
						}
						out = append(out, f)
					case la == "ec":
						f := Finding{RuleID: "JS-EC-GEN", Lang: "js", Kind: "signature", Family: "ECDSA", Name: callee, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev}
						if c := findCurveInText(at); c != "" {
							f.Curve = c
						} else {
							f.ParamsUnresolved = "unknown"
						}
						out = append(out, f)
					case la == "ed25519" || la == "ed448":
						out = append(out, Finding{RuleID: "JS-EC-GEN", Lang: "js", Kind: "signature", Family: "EdDSA", Curve: NormaliseCurve(la), Bits: 256, Name: callee, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev})
					case la == "x25519" || la == "x448":
						out = append(out, Finding{RuleID: "JS-ECDH-KEX", Lang: "js", Kind: "key-exchange", Family: "XDH", Curve: NormaliseCurve(la), Bits: 256, Name: callee, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev})
					case la == "dsa":
						out = append(out, Finding{RuleID: "JS-EC-GEN", Lang: "js", Kind: "signature", Family: "DSA", Name: callee, Role: "generate", Weak: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
					case strings.HasPrefix(la, "ml-kem"):
						out = append(out, Finding{RuleID: "JS-MLKEM-PQC", Lang: "js", Kind: "pqc", Family: "ML-KEM", Name: alg, Role: "generate", PQC: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
					case strings.HasPrefix(la, "ml-dsa") || strings.HasPrefix(la, "slh-dsa"):
						fam := "ML-DSA"
						if strings.HasPrefix(la, "slh-dsa") {
							fam = "SLH-DSA"
						}
						out = append(out, Finding{RuleID: "JS-MLDSA-PQC", Lang: "js", Kind: "pqc", Family: fam, Name: alg, Role: "generate", PQC: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
					}
				}
			}
			continue
		}
		// JS-RSA-ENC / DEC
		if strings.HasSuffix(lowCal, "publicencrypt") || strings.HasSuffix(lowCal, "privatedecrypt") {
			role, rule := "encrypt", "JS-RSA-ENC"
			if strings.HasSuffix(lowCal, "privatedecrypt") {
				role, rule = "decrypt", "JS-RSA-DEC"
			}
			out = append(out, Finding{RuleID: rule, Lang: "js", Kind: "public-key-encryption", Family: "RSA", Name: callee, Role: role, Use: "data-encryption", Confidence: "high", Line: line, Col: col, Evidence: ev})
			continue
		}
		// JS-SIG / JS-VER
		if strings.HasSuffix(lowCal, "createsign") || strings.HasSuffix(lowCal, "createverify") {
			rule, role := "JS-SIG", "sign"
			if strings.HasSuffix(lowCal, "createverify") {
				rule, role = "JS-VER", "verify"
			}
			f := Finding{RuleID: rule, Lang: "js", Kind: "signature", Family: "unknown", Name: callee, Role: role, Confidence: "medium", Line: line, Col: col, Evidence: ev}
			if strings.Contains(lowAt, "sha1") || strings.Contains(lowAt, "md5") {
				f.Broken = true
			}
			out = append(out, f)
			continue
		}
		// JS-ECDH-KEX
		if strings.HasSuffix(lowCal, "createecdh") || strings.HasSuffix(lowCal, "creatediffiehellman") || strings.HasSuffix(lowCal, "getdiffiehellman") {
			fam := "ECDH"
			if strings.Contains(lowCal, "diffiehellman") {
				fam = "DH"
			}
			f := Finding{RuleID: "JS-ECDH-KEX", Lang: "js", Kind: "key-exchange", Family: fam, Name: callee, Role: "agree", Confidence: "high", Line: line, Col: col, Evidence: ev}
			if c := findCurveInText(at); c != "" {
				f.Curve = c
			}
			out = append(out, f)
			continue
		}
		// WebCrypto subtle.generateKey / encrypt / deriveBits
		if strings.Contains(lowCal, "subtle.") {
			if strings.Contains(lowAt, "rsa-oaep") || strings.Contains(lowAt, "rsassa") || strings.Contains(lowAt, "rsa-pss") {
				f := Finding{RuleID: "JS-RSA-GEN", Lang: "js", Kind: "private-key", Family: "RSA", Name: callee, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev}
				if b := extractJSOptInt(at, "modulusLength"); b > 0 {
					f.Bits = b
					f.Broken = b < 2048
				}
				out = append(out, f)
				continue
			}
			if strings.Contains(lowAt, "ecdh") || strings.Contains(lowAt, "x25519") {
				out = append(out, Finding{RuleID: "JS-ECDH-KEX", Lang: "js", Kind: "key-exchange", Family: "ECDH", Curve: findCurveInText(at), Name: callee, Role: "agree", Confidence: "high", Line: line, Col: col, Evidence: ev})
				continue
			}
		}
		// JS-JWT-TOK
		if (strings.HasSuffix(lowCal, "jwt.sign") || strings.HasSuffix(lowCal, "jwt.verify") || strings.HasSuffix(lowCal, "setprotectedheader")) && hasImport(imports, "jsonwebtoken", "jose") {
			alg := findJWTAlgInText(at)
			if alg != "" && !strings.HasPrefix(strings.ToUpper(alg), "HS") {
				out = append(out, Finding{RuleID: "JS-JWT-TOK", Lang: "js", Kind: "token", Family: jwtFamily(alg), Name: alg, Role: "sign", Use: "token", Broken: strings.EqualFold(alg, "none"), PQC: strings.HasPrefix(strings.ToUpper(alg), "ML-DSA"), Confidence: "high", Line: line, Col: col, Evidence: ev})
			}
			continue
		}
		// JS-JWE-ENC
		if strings.Contains(callee, "EncryptJWT") || strings.Contains(callee, "CompactEncrypt") || strings.Contains(callee, "GeneralEncrypt") {
			out = append(out, Finding{RuleID: "JS-JWE-ENC", Lang: "js", Kind: "public-key-encryption", Family: "RSA", Name: callee, Role: "encrypt", Use: "data-encryption", Confidence: "high", Line: line, Col: col, Evidence: ev})
			continue
		}
		// JS-HASH-WEAK
		if strings.HasSuffix(lowCal, "createhash") && (strings.Contains(lowAt, "'md5'") || strings.Contains(lowAt, `"md5"`) || strings.Contains(lowAt, "'sha1'") || strings.Contains(lowAt, `"sha1"`)) {
			purpose, reason := WeakHashPurpose(ev, lineContext(lines, line), false)
			if purpose != "non-security" {
				fam := "MD5"
				if strings.Contains(lowAt, "sha1") {
					fam = "SHA-1"
				}
				conf := "medium"
				if purpose == "unknown" {
					conf = "low"
				}
				out = append(out, Finding{RuleID: "JS-HASH-WEAK", Lang: "js", Kind: "hash", Family: fam, Name: callee, Role: "none", Use: "none", Weak: true, Confidence: conf, Line: line, Col: col, Evidence: ev, Note: reason})
			}
			continue
		}
		// JS-3DES-WEAK
		if strings.HasSuffix(lowCal, "createcipheriv") && (strings.Contains(lowAt, "des-ede3") || strings.Contains(lowAt, "rc4")) {
			fam := "3DES"
			broken := false
			if strings.Contains(lowAt, "rc4") {
				fam, broken = "RC4", true
			}
			out = append(out, Finding{RuleID: "JS-3DES-WEAK", Lang: "js", Kind: "symmetric", Family: fam, Name: callee, Role: "none", Use: "none", Weak: !broken, Broken: broken, Confidence: "high", Line: line, Col: col, Evidence: ev})
			continue
		}
		_ = ints
		_ = resolved
		_ = shadowed
	}

	// Scan object-literal TLS options: ecdhCurve: '...', maxVersion: 'TLSv1.2', minVersion: 'TLSv1'
	for i := 0; i+2 < len(toks); i++ {
		if toks[i].Kind != TokIdent || (toks[i+1].Text != ":" && toks[i+1].Text != "=") {
			continue
		}
		k := toks[i].Text
		vTok := toks[i+2]
		if vTok.Kind != TokString {
			continue
		}
		val := UnquoteTokenString(vTok.Text)
		ev := lineText(lines, toks[i].Line)
		switch k {
		case "ecdhCurve", "DEFAULT_ECDH_CURVE":
			hasPQ := hasPQGroupString(val)
			rule, posture, fam := "JS-TLS-GROUPS-OFF", "off-explicit", "ECDH"
			if hasPQ {
				rule, posture, fam = "JS-TLS-GROUPS-ON", "on", "X25519MLKEM768"
			}
			out = append(out, Finding{RuleID: rule, Lang: "js", Kind: "protocol-config", Family: fam, Name: k + "=" + val, Role: "configure", Use: "transport-kex", Posture: posture, PQC: hasPQ, Confidence: "high", Line: toks[i].Line, Col: toks[i].Col, Evidence: ev})
		case "maxVersion":
			if val == "TLSv1.2" || val == "TLSv1.1" || val == "TLSv1" {
				out = append(out, Finding{RuleID: "JS-TLS-MAX12", Lang: "js", Kind: "protocol-config", Family: "unknown", Name: "maxVersion=" + val, Role: "configure", Use: "transport-kex", Posture: "off-protocol", Broken: val != "TLSv1.2", Confidence: "high", Line: toks[i].Line, Col: toks[i].Col, Evidence: ev})
			}
		case "minVersion":
			if val == "TLSv1.1" || val == "TLSv1" || val == "SSLv3" {
				out = append(out, Finding{RuleID: "JS-TLS-OLD-WEAK", Lang: "js", Kind: "protocol-config", Family: "unknown", Name: "minVersion=" + val, Role: "configure", Use: "transport-kex", Posture: "off-protocol", Broken: true, Confidence: "high", Line: toks[i].Line, Col: toks[i].Col, Evidence: ev})
			}
		}
	}
	return out
}

func extractJSOptInt(text, key string) int {
	idx := strings.Index(text, key)
	if idx < 0 {
		return 0
	}
	rest := text[idx+len(key):]
	for i := 0; i < len(rest); i++ {
		if rest[i] >= '0' && rest[i] <= '9' {
			j := i
			for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
				j++
			}
			n, err := strconv.Atoi(rest[i:j])
			if err == nil {
				return n
			}
			break
		}
	}
	return 0
}
