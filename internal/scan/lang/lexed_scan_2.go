package lang

import "strings"

// ---------- Java / Kotlin ----------

func scanJavaTokens(toks []Token, lines []string, langName string) []Finding {
	ints, strs := collectSimpleConsts(toks)
	var out []Finding
	lastRSAKeyBits := 0
	_ = lastRSAKeyBits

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
		ev := lineText(lines, line)

		switch {
		case strings.HasSuffix(callee, "KeyPairGenerator.getInstance"):
			alg, ok, _ := resolveArgStr(firstArg(args), strs)
			if !ok {
				continue
			}
			up := strings.ToUpper(alg)
			switch {
			case up == "RSA":
				out = append(out, Finding{RuleID: "JV-RSA-GEN", Lang: langName, Kind: "private-key", Family: "RSA", Name: alg, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev})
			case strings.HasPrefix(up, "ML-DSA"):
				out = append(out, Finding{RuleID: "JV-MLDSA-PQC", Lang: langName, Kind: "pqc", Family: "ML-DSA", Name: alg, Role: "generate", PQC: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
			case up == "EC" || up == "ECDSA" || up == "ED25519" || up == "EDDSA" || up == "X25519" || up == "XDH" || up == "DSA" || up == "DH":
				fam := "ECDSA"
				if up == "DH" {
					fam = "DH"
				} else if up == "DSA" {
					fam = "DSA"
				} else if up == "X25519" || up == "XDH" {
					fam = "XDH"
				} else if up == "ED25519" || up == "EDDSA" {
					fam = "EdDSA"
				}
				out = append(out, Finding{RuleID: "JV-EC-GEN", Lang: langName, Kind: "signature", Family: fam, Name: alg, Curve: NormaliseCurve(alg), Role: "generate", Weak: fam == "DSA", Confidence: "high", Line: line, Col: col, Evidence: ev})
			}

		case strings.HasSuffix(callee, ".initialize") && len(args) >= 1:
			// Link bit size to preceding KeyPairGenerator finding in same file.
			if b, ok, _ := resolveArgInt(args[0], ints); ok && b >= 512 && len(out) > 0 && out[len(out)-1].RuleID == "JV-RSA-GEN" && out[len(out)-1].Bits == 0 {
				out[len(out)-1].Bits = b
				out[len(out)-1].Broken = b < 2048
			}

		case strings.HasSuffix(callee, "ECGenParameterSpec"):
			if c, ok, _ := resolveArgStr(firstArg(args), strs); ok {
				if norm := NormaliseCurve(c); norm != "" && len(out) > 0 && out[len(out)-1].RuleID == "JV-EC-GEN" {
					out[len(out)-1].Curve = norm
				}
			}

		case strings.HasSuffix(callee, "Cipher.getInstance"):
			alg, ok, _ := resolveArgStr(firstArg(args), strs)
			if !ok {
				continue
			}
			up := strings.ToUpper(alg)
			if strings.HasPrefix(up, "RSA") {
				out = append(out, Finding{RuleID: "JV-RSA-ENC", Lang: langName, Kind: "public-key-encryption", Family: "RSA", Name: alg, Role: "encrypt", Use: "data-encryption", Confidence: "high", Line: line, Col: col, Evidence: ev})
			} else if strings.HasPrefix(up, "DESEDE") || strings.HasPrefix(up, "RC4") || strings.HasPrefix(up, "ARCFOUR") || strings.HasPrefix(up, "DES/") || up == "DES" {
				fam := "3DES"
				broken := false
				if strings.HasPrefix(up, "RC4") || strings.HasPrefix(up, "ARCFOUR") {
					fam, broken = "RC4", true
				} else if strings.HasPrefix(up, "DES/") || up == "DES" {
					fam, broken = "DES", true
				}
				out = append(out, Finding{RuleID: "JV-3DES-WEAK", Lang: langName, Kind: "symmetric", Family: fam, Name: alg, Role: "none", Use: "none", Weak: !broken, Broken: broken, Confidence: "high", Line: line, Col: col, Evidence: ev})
			}

		case strings.HasSuffix(callee, "Signature.getInstance"):
			alg, ok, _ := resolveArgStr(firstArg(args), strs)
			if !ok {
				continue
			}
			up := strings.ToUpper(alg)
			if strings.HasPrefix(up, "ML-DSA") {
				out = append(out, Finding{RuleID: "JV-MLDSA-PQC", Lang: langName, Kind: "pqc", Family: "ML-DSA", Name: alg, Role: "sign", PQC: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
			} else {
				fam := "unknown"
				if strings.Contains(up, "RSA") {
					fam = "RSA"
				} else if strings.Contains(up, "ECDSA") {
					fam = "ECDSA"
				} else if strings.Contains(up, "DSA") {
					fam = "DSA"
				} else if strings.Contains(up, "ED25519") {
					fam = "EdDSA"
				}
				broken := strings.Contains(up, "SHA1") || strings.Contains(up, "MD5")
				out = append(out, Finding{RuleID: "JV-SIG", Lang: langName, Kind: "signature", Family: fam, Name: alg, Role: "sign", Broken: broken, Weak: fam == "DSA", Confidence: "high", Line: line, Col: col, Evidence: ev})
			}

		case strings.HasSuffix(callee, "KeyAgreement.getInstance"):
			alg, ok, reason := resolveArgStr(firstArg(args), strs)
			if !ok {
				out = append(out, Finding{RuleID: "JV-ECDH-KEX", Lang: langName, Kind: "key-exchange", Family: "ECDH", Name: "KeyAgreement", Role: "agree", ParamsUnresolved: reason, Confidence: "medium", Line: line, Col: col, Evidence: ev})
				continue
			}
			fam := "ECDH"
			if strings.EqualFold(alg, "DH") {
				fam = "DH"
			} else if strings.HasPrefix(strings.ToUpper(alg), "X") {
				fam = "XDH"
			}
			out = append(out, Finding{RuleID: "JV-ECDH-KEX", Lang: langName, Kind: "key-exchange", Family: fam, Name: alg, Curve: NormaliseCurve(alg), Role: "agree", Confidence: "high", Line: line, Col: col, Evidence: ev})

		case strings.HasSuffix(callee, "KEM.getInstance"):
			alg, _, _ := resolveArgStr(firstArg(args), strs)
			out = append(out, Finding{RuleID: "JV-MLKEM-PQC", Lang: langName, Kind: "pqc", Family: "ML-KEM", Name: alg, Role: "agree", PQC: true, Confidence: "high", Line: line, Col: col, Evidence: ev})

		case strings.HasSuffix(callee, "KeyFactory.getInstance"), strings.HasSuffix(callee, "KeyStore.getInstance"):
			alg, _, _ := resolveArgStr(firstArg(args), strs)
			out = append(out, Finding{RuleID: "JV-KEY-LOAD", Lang: langName, Kind: "private-key", Family: "unknown", Name: alg, Role: "load", Confidence: "high", Line: line, Col: col, Evidence: ev})

		case strings.HasSuffix(callee, "setNamedGroups"):
			hasPQ := hasPQGroupString(at)
			rule, posture, fam := "JV-TLS-GROUPS-OFF", "off-explicit", "ECDH"
			if hasPQ {
				rule, posture, fam = "JV-TLS-GROUPS-ON", "on", "X25519MLKEM768"
			}
			out = append(out, Finding{RuleID: rule, Lang: langName, Kind: "protocol-config", Family: fam, Name: callee, Role: "configure", Use: "transport-kex", Posture: posture, PQC: hasPQ, Confidence: "high", Line: line, Col: col, Evidence: ev})

		case strings.HasSuffix(callee, "setProperty") && strings.Contains(at, "jdk.tls.namedGroups"):
			hasPQ := hasPQGroupString(at)
			rule, posture := "JV-TLS-GROUPS-OFF", "off-explicit"
			if hasPQ {
				rule, posture = "JV-TLS-GROUPS-ON", "on"
			}
			out = append(out, Finding{RuleID: rule, Lang: langName, Kind: "protocol-config", Family: "ECDH", Name: "jdk.tls.namedGroups", Role: "configure", Use: "transport-kex", Posture: posture, PQC: hasPQ, Confidence: "high", Line: line, Col: col, Evidence: ev})

		case strings.HasSuffix(callee, "SSLContext.getInstance"):
			proto, ok, _ := resolveArgStr(firstArg(args), strs)
			if ok && (proto == "TLSv1" || proto == "TLSv1.0" || proto == "TLSv1.1" || proto == "SSLv3") {
				out = append(out, Finding{RuleID: "JV-TLS-OLD-WEAK", Lang: langName, Kind: "protocol-config", Family: "unknown", Name: proto, Role: "configure", Use: "transport-kex", Posture: "off-protocol", Broken: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
			} else if ok && proto == "TLSv1.2" {
				out = append(out, Finding{RuleID: "JV-TLS-MAX12", Lang: langName, Kind: "protocol-config", Family: "unknown", Name: proto, Role: "configure", Use: "transport-kex", Posture: "off-protocol", Confidence: "high", Line: line, Col: col, Evidence: ev})
			}

		case strings.HasSuffix(callee, ".signWith"):
			if alg := findJWTAlgInText(at); alg != "" && !strings.HasPrefix(strings.ToUpper(alg), "HS") {
				out = append(out, Finding{RuleID: "JV-JWT-TOK", Lang: langName, Kind: "token", Family: jwtFamily(alg), Name: alg, Role: "sign", Use: "token", Confidence: "high", Line: line, Col: col, Evidence: ev})
			}

		case strings.HasSuffix(callee, "MessageDigest.getInstance"):
			if strings.Contains(lowAt, "md5") || strings.Contains(lowAt, "sha-1") || strings.Contains(lowAt, "sha1") {
				purpose, reason := WeakHashPurpose(ev, lineContext(lines, line), false)
				if purpose != "non-security" {
					fam := "MD5"
					if strings.Contains(lowAt, "sha") {
						fam = "SHA-1"
					}
					out = append(out, Finding{RuleID: "JV-HASH-WEAK", Lang: langName, Kind: "hash", Family: fam, Name: callee, Role: "none", Use: "none", Weak: true, Confidence: "medium", Line: line, Col: col, Evidence: ev, Note: reason})
				}
			}
		}
	}
	return out
}

// ---------- C# ----------

func scanCSharpTokens(toks []Token, lines []string) []Finding {
	ints, _ := collectSimpleConsts(toks)
	var out []Finding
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
		ev := lineText(lines, line)

		switch {
		case callee == "RSA.Create" || strings.HasSuffix(callee, "RSACryptoServiceProvider") || strings.HasSuffix(callee, "RSACng"):
			f := Finding{RuleID: "CS-RSA-GEN", Lang: "csharp", Kind: "private-key", Family: "RSA", Name: callee, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev}
			if len(args) >= 1 {
				if b, ok, _ := resolveArgInt(args[0], ints); ok {
					f.Bits = b
					f.Broken = b > 0 && b < 2048
				}
			}
			out = append(out, f)
		case callee == "ECDsa.Create" || strings.HasSuffix(callee, "ECDsaCng"):
			out = append(out, Finding{RuleID: "CS-ECDSA-GEN", Lang: "csharp", Kind: "signature", Family: "ECDSA", Name: callee, Curve: findCurveInText(at), Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case callee == "ECDiffieHellman.Create":
			out = append(out, Finding{RuleID: "CS-ECDH-KEX", Lang: "csharp", Kind: "key-exchange", Family: "ECDH", Name: callee, Curve: findCurveInText(at), Role: "agree", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case callee == "DSA.Create" || strings.HasSuffix(callee, "DSACryptoServiceProvider"):
			out = append(out, Finding{RuleID: "CS-DSA-GEN", Lang: "csharp", Kind: "signature", Family: "DSA", Name: callee, Role: "generate", Weak: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
		case strings.HasSuffix(callee, "CertificateRequest"):
			out = append(out, Finding{RuleID: "CS-X509-CERT", Lang: "csharp", Kind: "certificate", Family: "unknown", Name: callee, Role: "issue", Use: "transport-auth", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case strings.HasSuffix(callee, "SigningCredentials"):
			alg := findJWTAlgInText(at)
			out = append(out, Finding{RuleID: "CS-JWT-TOK", Lang: "csharp", Kind: "token", Family: jwtFamily(alg), Name: alg, Role: "sign", Use: "token", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case strings.HasSuffix(callee, "EncryptingCredentials"):
			out = append(out, Finding{RuleID: "CS-JWE-ENC", Lang: "csharp", Kind: "public-key-encryption", Family: "RSA", Name: callee, Role: "encrypt", Use: "data-encryption", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case strings.HasPrefix(callee, "MLKem."):
			out = append(out, Finding{RuleID: "CS-MLKEM-PQC", Lang: "csharp", Kind: "pqc", Family: "ML-KEM", Name: callee, Role: "agree", PQC: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
		case strings.HasPrefix(callee, "MLDsa.") || strings.HasPrefix(callee, "SlhDsa.") || strings.HasPrefix(callee, "CompositeMLDsa."):
			fam := "ML-DSA"
			if strings.HasPrefix(callee, "SlhDsa") {
				fam = "SLH-DSA"
			}
			out = append(out, Finding{RuleID: "CS-MLDSA-PQC", Lang: "csharp", Kind: "pqc", Family: fam, Name: callee, Role: "sign", PQC: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
		case strings.HasPrefix(callee, "MD5.") || strings.HasPrefix(callee, "SHA1."):
			purpose, reason := WeakHashPurpose(ev, lineContext(lines, line), false)
			if purpose != "non-security" {
				fam := "MD5"
				if strings.HasPrefix(callee, "SHA1") {
					fam = "SHA-1"
				}
				out = append(out, Finding{RuleID: "CS-HASH-WEAK", Lang: "csharp", Kind: "hash", Family: fam, Name: callee, Role: "none", Use: "none", Weak: true, Confidence: "medium", Line: line, Col: col, Evidence: ev, Note: reason})
			}
		case strings.HasSuffix(callee, "SignData") || strings.HasSuffix(callee, "SignHash"):
			if strings.Contains(at, "HashAlgorithmName.SHA1") {
				out = append(out, Finding{RuleID: "CS-SIG-SHA1-WEAK", Lang: "csharp", Kind: "signature", Family: "SHA-1", Name: callee, Role: "sign", Broken: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
			}
		}
	}
	return out
}

// ---------- C / C++ ----------

func scanCTokens(toks []Token, lines []string, langName string) []Finding {
	ints, _ := collectSimpleConsts(toks)
	var out []Finding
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
		ev := lineText(lines, line)

		switch callee {
		case "RSA_generate_key_ex", "RSA_generate_key", "EVP_RSA_gen", "EVP_PKEY_CTX_set_rsa_keygen_bits", "mbedtls_rsa_gen_key", "wc_MakeRsaKey":
			f := Finding{RuleID: "C-RSA-GEN", Lang: langName, Kind: "private-key", Family: "RSA", Name: callee, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev}
			idx := 1
			if callee == "RSA_generate_key" || callee == "EVP_RSA_gen" {
				idx = 0
			} else if callee == "mbedtls_rsa_gen_key" {
				idx = 3
			}
			if len(args) > idx {
				if b, ok, reason := resolveArgInt(args[idx], ints); ok {
					f.Bits = b
					f.Broken = b > 0 && b < 2048
				} else {
					f.ParamsUnresolved = reason
				}
			}
			out = append(out, f)
		case "EVP_PKEY_Q_keygen":
			if strings.Contains(at, "ML-KEM") || strings.Contains(at, "X25519MLKEM768") {
				out = append(out, Finding{RuleID: "C-MLKEM-PQC", Lang: langName, Kind: "pqc", Family: "ML-KEM", Name: callee, Role: "generate", PQC: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
			} else if strings.Contains(at, "ML-DSA") {
				out = append(out, Finding{RuleID: "C-MLDSA-PQC", Lang: langName, Kind: "pqc", Family: "ML-DSA", Name: callee, Role: "generate", PQC: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
			} else if strings.Contains(at, "RSA") {
				out = append(out, Finding{RuleID: "C-RSA-GEN", Lang: langName, Kind: "private-key", Family: "RSA", Name: callee, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev})
			}
		case "RSA_public_encrypt", "RSA_private_decrypt", "EVP_SealInit":
			role, rule := "encrypt", "C-RSA-ENC"
			if callee == "RSA_private_decrypt" {
				role, rule = "decrypt", "C-RSA-DEC"
			}
			out = append(out, Finding{RuleID: rule, Lang: langName, Kind: "public-key-encryption", Family: "RSA", Name: callee, Role: role, Use: "data-encryption", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case "EC_KEY_new_by_curve_name", "EVP_EC_gen":
			out = append(out, Finding{RuleID: "C-EC-GEN", Lang: langName, Kind: "signature", Family: "ECDSA", Name: callee, Curve: findCurveInText(at), Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case "ECDH_compute_key", "EVP_PKEY_derive", "X25519", "crypto_scalarmult", "crypto_kx_client_session_keys":
			out = append(out, Finding{RuleID: "C-ECDH-KEX", Lang: langName, Kind: "key-exchange", Family: "ECDH", Name: callee, Curve: findCurveInText(at), Role: "agree", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case "DH_generate_parameters_ex", "DH_get_2048_256", "DH_compute_key":
			out = append(out, Finding{RuleID: "C-DH-GEN", Lang: langName, Kind: "key-exchange", Family: "DH", Name: callee, Role: "agree", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case "crypto_box", "crypto_box_seal":
			out = append(out, Finding{RuleID: "C-SODIUM-ENC", Lang: langName, Kind: "public-key-encryption", Family: "XDH", Curve: "X25519", Bits: 256, Name: callee, Role: "encrypt", Use: "data-encryption", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case "SSL_CTX_set1_groups_list", "SSL_CTX_set1_curves_list", "SSL_set1_groups_list", "SSL_set1_curves_list", "mbedtls_ssl_conf_groups", "gnutls_priority_set_direct":
			hasPQ := hasPQGroupString(at)
			rule, posture, fam := "C-TLS-GROUPS-OFF", "off-explicit", "ECDH"
			if hasPQ {
				rule, posture, fam = "C-TLS-GROUPS-ON", "on", "X25519MLKEM768"
			}
			out = append(out, Finding{RuleID: rule, Lang: langName, Kind: "protocol-config", Family: fam, Name: callee, Role: "configure", Use: "transport-kex", Posture: posture, PQC: hasPQ, Confidence: "high", Line: line, Col: col, Evidence: ev})
		case "SSL_CTX_set_max_proto_version", "TLSv1_2_method":
			out = append(out, Finding{RuleID: "C-TLS-MAX12", Lang: langName, Kind: "protocol-config", Family: "unknown", Name: callee, Role: "configure", Use: "transport-kex", Posture: "off-protocol", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case "TLSv1_method", "SSLv3_method":
			out = append(out, Finding{RuleID: "C-TLS-OLD-WEAK", Lang: langName, Kind: "protocol-config", Family: "unknown", Name: callee, Role: "configure", Use: "transport-kex", Posture: "off-protocol", Broken: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
		case "EVP_PKEY_encapsulate", "EVP_PKEY_decapsulate", "OQS_KEM_new":
			out = append(out, Finding{RuleID: "C-MLKEM-PQC", Lang: langName, Kind: "pqc", Family: "ML-KEM", Name: callee, Role: "agree", PQC: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
		case "OQS_SIG_new":
			out = append(out, Finding{RuleID: "C-MLDSA-PQC", Lang: langName, Kind: "pqc", Family: "ML-DSA", Name: callee, Role: "sign", PQC: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
		case "EVP_DigestSign", "EVP_DigestSignInit", "RSA_sign", "ECDSA_sign", "ED25519_sign":
			fam := "unknown"
			if callee == "RSA_sign" {
				fam = "RSA"
			} else if callee == "ECDSA_sign" {
				fam = "ECDSA"
			} else if callee == "ED25519_sign" {
				fam = "EdDSA"
			}
			out = append(out, Finding{RuleID: "C-SIG", Lang: langName, Kind: "signature", Family: fam, Name: callee, Role: "sign", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case "MD5", "SHA1", "EVP_md5", "EVP_sha1":
			purpose, reason := WeakHashPurpose(ev, lineContext(lines, line), false)
			if purpose != "non-security" {
				fam := "MD5"
				if strings.Contains(strings.ToLower(callee), "sha1") {
					fam = "SHA-1"
				}
				out = append(out, Finding{RuleID: "C-HASH-WEAK", Lang: langName, Kind: "hash", Family: fam, Name: callee, Role: "none", Use: "none", Weak: true, Confidence: "medium", Line: line, Col: col, Evidence: ev, Note: reason})
			}
		}
		_ = lowAt
	}
	return out
}

// ---------- Rust ----------

func scanRustTokens(toks []Token, lines []string) []Finding {
	ints, _ := collectSimpleConsts(toks)
	srcAll := strings.Join(lines, "\n")
	var out []Finding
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
		ev := lineText(lines, line)

		switch {
		case strings.Contains(callee, "RsaPrivateKey::new") || strings.Contains(callee, "Rsa::generate"):
			f := Finding{RuleID: "RS-RSA-GEN", Lang: "rust", Kind: "private-key", Family: "RSA", Name: callee, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev}
			idx := 1
			if strings.Contains(callee, "Rsa::generate") {
				idx = 0
			}
			if len(args) > idx {
				if b, ok, reason := resolveArgInt(args[idx], ints); ok {
					f.Bits = b
					f.Broken = b > 0 && b < 2048
				} else {
					f.ParamsUnresolved = reason
				}
			}
			out = append(out, f)
		case strings.HasSuffix(callee, ".encrypt") && strings.Contains(at, "Oaep"):
			out = append(out, Finding{RuleID: "RS-RSA-ENC", Lang: "rust", Kind: "public-key-encryption", Family: "RSA", Name: callee, Role: "encrypt", Use: "data-encryption", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case callee == "SigningKey::generate" && strings.Contains(srcAll, "ed25519_dalek"):
			out = append(out, Finding{RuleID: "RS-ED25519-SIG", Lang: "rust", Kind: "signature", Family: "EdDSA", Curve: "Ed25519", Bits: 256, Name: callee, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case callee == "SigningKey::random" && (strings.Contains(srcAll, "p256::") || strings.Contains(srcAll, "p384::") || strings.Contains(srcAll, "k256::")):
			curve := "P-256"
			if strings.Contains(srcAll, "p384::") {
				curve = "P-384"
			} else if strings.Contains(srcAll, "k256::") {
				curve = "secp256k1"
			}
			out = append(out, Finding{RuleID: "RS-EC-GEN", Lang: "rust", Kind: "signature", Family: "ECDSA", Curve: curve, Name: callee, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case strings.Contains(callee, "MlKem") && strings.Contains(callee, "::generate"):
			out = append(out, Finding{RuleID: "RS-MLKEM-PQC", Lang: "rust", Kind: "pqc", Family: "ML-KEM", Name: callee, Role: "generate", PQC: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
		case strings.Contains(callee, "ed25519_dalek") || strings.Contains(callee, "Ed25519KeyPair"):
			out = append(out, Finding{RuleID: "RS-ED25519-SIG", Lang: "rust", Kind: "signature", Family: "EdDSA", Curve: "Ed25519", Bits: 256, Name: callee, Role: "sign", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case strings.Contains(callee, "x25519_dalek") || strings.Contains(callee, "EphemeralSecret::random"):
			out = append(out, Finding{RuleID: "RS-ECDH-KEX", Lang: "rust", Kind: "key-exchange", Family: "XDH", Curve: "X25519", Bits: 256, Name: callee, Role: "agree", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case strings.Contains(callee, "set_groups_list") || strings.Contains(callee, "set_curves_list"):
			hasPQ := hasPQGroupString(at)
			rule, posture, fam := "RS-TLS-GROUPS-OFF", "off-explicit", "ECDH"
			if hasPQ {
				rule, posture, fam = "RS-TLS-GROUPS-ON", "on", "X25519MLKEM768"
			}
			out = append(out, Finding{RuleID: rule, Lang: "rust", Kind: "protocol-config", Family: fam, Name: callee, Role: "configure", Use: "transport-kex", Posture: posture, PQC: hasPQ, Confidence: "high", Line: line, Col: col, Evidence: ev})
		case strings.Contains(callee, "jsonwebtoken") || strings.Contains(callee, "Header::new"):
			if alg := findJWTAlgInText(at); alg != "" && !strings.HasPrefix(strings.ToUpper(alg), "HS") {
				out = append(out, Finding{RuleID: "RS-JWT-TOK", Lang: "rust", Kind: "token", Family: jwtFamily(alg), Name: alg, Role: "sign", Use: "token", Confidence: "high", Line: line, Col: col, Evidence: ev})
			}
		}
	}
	return out
}

// ---------- PHP ----------

func scanPHPTokens(toks []Token, lines []string) []Finding {
	ints, _ := collectSimpleConsts(toks)
	var out []Finding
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
		lowCal := strings.ToLower(callee)
		ev := lineText(lines, line)

		switch {
		case lowCal == "openssl_pkey_new":
			fam := "RSA"
			if strings.Contains(strings.ToUpper(at), "OPENSSL_KEYTYPE_EC") {
				fam = "ECDSA"
			} else if strings.Contains(strings.ToUpper(at), "OPENSSL_KEYTYPE_DSA") {
				fam = "DSA"
			}
			out = append(out, Finding{RuleID: "PHP-PKEY-GEN", Lang: "php", Kind: "private-key", Family: fam, Name: callee, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case lowCal == "openssl_public_encrypt" || lowCal == "openssl_private_decrypt" || lowCal == "openssl_seal" || lowCal == "openssl_open":
			role := "encrypt"
			if lowCal == "openssl_private_decrypt" || lowCal == "openssl_open" {
				role = "decrypt"
			}
			out = append(out, Finding{RuleID: "PHP-RSA-ENC", Lang: "php", Kind: "public-key-encryption", Family: "RSA", Name: callee, Role: role, Use: "data-encryption", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case lowCal == "openssl_sign" || lowCal == "openssl_verify":
			// CRITICAL TRAP (06 §5.8): missing 4th argument defaults to SHA-1!
			rule := "PHP-SIG"
			fam := "unknown"
			broken := false
			if len(args) < 4 {
				rule = "PHP-SIG-SHA1-WEAK"
				fam = "SHA-1"
				broken = true
			} else if strings.Contains(strings.ToUpper(argsText([][]Token{args[3]})), "SHA1") || strings.Contains(strings.ToUpper(argsText([][]Token{args[3]})), "MD5") {
				rule = "PHP-SIG-SHA1-WEAK"
				fam = "SHA-1"
				if strings.Contains(strings.ToUpper(argsText([][]Token{args[3]})), "MD5") {
					fam = "MD5"
				}
				broken = true
			}
			role := "sign"
			if lowCal == "openssl_verify" {
				role = "verify"
			}
			out = append(out, Finding{RuleID: rule, Lang: "php", Kind: "signature", Family: fam, Name: callee, Role: role, Broken: broken, Confidence: "high", Line: line, Col: col, Evidence: ev})
		case lowCal == "openssl_pkey_derive" || lowCal == "openssl_dh_compute_key":
			out = append(out, Finding{RuleID: "PHP-ECDH-KEX", Lang: "php", Kind: "key-exchange", Family: "ECDH", Name: callee, Role: "agree", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case strings.HasPrefix(lowCal, "sodium_crypto_box"):
			out = append(out, Finding{RuleID: "PHP-SODIUM-ENC", Lang: "php", Kind: "public-key-encryption", Family: "XDH", Curve: "X25519", Bits: 256, Name: callee, Role: "encrypt", Use: "data-encryption", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case strings.HasPrefix(lowCal, "sodium_crypto_sign"):
			out = append(out, Finding{RuleID: "PHP-SODIUM-SIG", Lang: "php", Kind: "signature", Family: "EdDSA", Curve: "Ed25519", Bits: 256, Name: callee, Role: "sign", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case strings.HasSuffix(lowCal, "jwt::encode"):
			if alg := findJWTAlgInText(at); alg != "" && !strings.HasPrefix(strings.ToUpper(alg), "HS") {
				out = append(out, Finding{RuleID: "PHP-JWT-TOK", Lang: "php", Kind: "token", Family: jwtFamily(alg), Name: alg, Role: "sign", Use: "token", Confidence: "high", Line: line, Col: col, Evidence: ev})
			}
		case lowCal == "md5" || lowCal == "sha1":
			purpose, reason := WeakHashPurpose(ev, lineContext(lines, line), false)
			if purpose != "non-security" {
				fam := strings.ToUpper(lowCal)
				if fam == "SHA1" {
					fam = "SHA-1"
				}
				conf := "medium"
				if purpose == "unknown" {
					conf = "low"
				}
				out = append(out, Finding{RuleID: "PHP-HASH-WEAK", Lang: "php", Kind: "hash", Family: fam, Name: callee, Role: "none", Use: "none", Weak: true, Confidence: conf, Line: line, Col: col, Evidence: ev, Note: reason})
			}
		}
		_ = ints
	}
	return out
}

// ---------- Ruby ----------

func scanRubyTokens(toks []Token, lines []string) []Finding {
	ints, _ := collectSimpleConsts(toks)
	var out []Finding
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
		ev := lineText(lines, line)

		switch {
		case callee == "OpenSSL::PKey::RSA.new" || callee == "OpenSSL::PKey::RSA.generate":
			f := Finding{RuleID: "RB-RSA-GEN", Lang: "ruby", Kind: "private-key", Family: "RSA", Name: callee, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev}
			if len(args) >= 1 {
				if args[0][0].Kind == TokString {
					f.RuleID = "RB-KEY-LOAD"
					f.Role = "load"
				} else if b, ok, _ := resolveArgInt(args[0], ints); ok {
					f.Bits = b
					f.Broken = b > 0 && b < 2048
				}
			}
			out = append(out, f)
		case callee == "OpenSSL::PKey::DSA.new" || callee == "OpenSSL::PKey::DSA.generate":
			f := Finding{RuleID: "RB-DSA-GEN", Lang: "ruby", Kind: "signature", Family: "DSA", Name: callee, Role: "generate", Weak: true, Confidence: "high", Line: line, Col: col, Evidence: ev}
			if len(args) >= 1 {
				if b, ok, _ := resolveArgInt(args[0], ints); ok {
					f.Bits = b
					f.Broken = b > 0 && b < 2048
				}
			}
			out = append(out, f)
		case callee == "OpenSSL::PKey::EC.generate":
			out = append(out, Finding{RuleID: "RB-EC-GEN", Lang: "ruby", Kind: "signature", Family: "ECDSA", Name: callee, Curve: findCurveInText(at), Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev})
		case callee == "OpenSSL::PKey.generate_key":
			if strings.Contains(at, "ML-DSA") {
				out = append(out, Finding{RuleID: "RB-MLKEM-PQC", Lang: "ruby", Kind: "pqc", Family: "ML-DSA", Name: callee, Role: "generate", PQC: true, Confidence: "high", Line: line, Col: col, Evidence: ev})
			} else if strings.Contains(at, "RSA") {
				out = append(out, Finding{RuleID: "RB-RSA-GEN", Lang: "ruby", Kind: "private-key", Family: "RSA", Name: callee, Role: "generate", Confidence: "high", Line: line, Col: col, Evidence: ev})
			}
		case callee == "JWT.encode" || callee == "JWT.decode":
			if alg := findJWTAlgInText(at); alg != "" && !strings.HasPrefix(strings.ToUpper(alg), "HS") {
				out = append(out, Finding{RuleID: "RB-JWT-TOK", Lang: "ruby", Kind: "token", Family: jwtFamily(alg), Name: alg, Role: "sign", Use: "token", Confidence: "high", Line: line, Col: col, Evidence: ev})
			}
		case strings.Contains(callee, "Digest::MD5") || strings.Contains(callee, "Digest::SHA1"):
			purpose, reason := WeakHashPurpose(ev, lineContext(lines, line), false)
			if purpose != "non-security" {
				fam := "MD5"
				if strings.Contains(callee, "SHA1") {
					fam = "SHA-1"
				}
				out = append(out, Finding{RuleID: "RB-HASH-WEAK", Lang: "ruby", Kind: "hash", Family: fam, Name: callee, Role: "none", Use: "none", Weak: true, Confidence: "medium", Line: line, Col: col, Evidence: ev, Note: reason})
			}
		}
	}
	// Ruby SSLContext property assignments: min_version = TLS1_1_VERSION, ecdh_curves = '...'
	for i := 0; i+2 < len(toks); i++ {
		if toks[i].Kind == TokIdent && toks[i+1].Text == "=" {
			k := toks[i].Text
			ev := lineText(lines, toks[i].Line)
			if k == "ecdh_curves" || k == "groups" {
				val := ""
				if toks[i+2].Kind == TokString {
					val = UnquoteTokenString(toks[i+2].Text)
				}
				hasPQ := hasPQGroupString(val)
				rule, posture, fam, curve := "RB-TLS-GROUPS-OFF", "off-explicit", "ECDH", findCurveInText(val)
				if curve != "" && !hasPQ {
					fam = curve
				}
				if hasPQ {
					rule, posture, fam = "RB-TLS-GROUPS-ON", "on", "X25519MLKEM768"
				}
				out = append(out, Finding{RuleID: rule, Lang: "ruby", Kind: "protocol-config", Family: fam, Curve: curve, Name: k, Role: "configure", Use: "transport-kex", Posture: posture, PQC: hasPQ, Confidence: "high", Line: toks[i].Line, Col: toks[i].Col, Evidence: ev})
			} else if k == "min_version" {
				rhs := ""
				for j := i + 2; j < len(toks) && j <= i+8 && toks[j].Line == toks[i].Line; j++ {
					rhs += toks[j].Text
				}
				if strings.Contains(rhs, "TLS1_1") || strings.Contains(rhs, "TLS1_VERSION") || strings.Contains(rhs, "SSL3") {
					out = append(out, Finding{RuleID: "RB-TLS-OLD-WEAK", Lang: "ruby", Kind: "protocol-config", Family: "TLS", Name: rhs, Role: "configure", Use: "transport-kex", Posture: "off-protocol", Broken: true, Confidence: "high", Line: toks[i].Line, Col: toks[i].Col, Evidence: ev})
				}
			}
		}
	}
	return out
}

// ---------- Shared token helpers ----------

func firstArg(args [][]Token) []Token {
	if len(args) == 0 {
		return nil
	}
	return args[0]
}

func readDottedName(toks []Token, start int) (string, int) {
	if start >= len(toks) || toks[start].Kind != TokIdent {
		return "", start
	}
	var b strings.Builder
	b.WriteString(toks[start].Text)
	j := start + 1
	for j+1 < len(toks) && toks[j].Text == "." && toks[j+1].Kind == TokIdent {
		b.WriteByte('.')
		b.WriteString(toks[j+1].Text)
		j += 2
	}
	return b.String(), j
}

func extractCallee(toks []Token, endIdx int) (string, int, int) {
	if endIdx < 0 || toks[endIdx].Kind != TokIdent {
		return "", 0, 0
	}
	parts := []string{toks[endIdx].Text}
	startIdx := endIdx
	j := endIdx - 1
	for j >= 1 && (toks[j].Text == "." || toks[j].Text == "::" || toks[j].Text == "->") && toks[j-1].Kind == TokIdent {
		parts = append(parts, toks[j].Text, toks[j-1].Text)
		startIdx = j - 1
		j -= 2
	}
	// Reverse parts.
	for l, r := 0, len(parts)-1; l < r; l, r = l+1, r-1 {
		parts[l], parts[r] = parts[r], parts[l]
	}
	return strings.Join(parts, ""), toks[startIdx].Line, toks[startIdx].Col
}

func resolveAliasCallee(callee string, aliases map[string]string) string {
	for alias, canonical := range aliases {
		if callee == alias {
			return canonical
		}
		if strings.HasPrefix(callee, alias+".") {
			return canonical + callee[len(alias):]
		}
	}
	return callee
}

func findCurveInText(text string) string {
	candidates := []string{
		"prime256v1", "secp256r1", "SECP256R1", "P-256", "P256", "nistp256",
		"secp384r1", "SECP384R1", "P-384", "P384", "nistp384",
		"secp521r1", "SECP521R1", "P-521", "P521", "nistp521",
		"secp256k1", "SECP256K1", "brainpoolP256r1", "brainpoolP384r1",
		"X25519", "x25519", "X448", "x448", "Ed25519", "ed25519", "Ed448", "ed448",
		"secp224r1", "P-224", "secp192r1", "prime192v1", "P-192",
	}
	for _, c := range candidates {
		if strings.Contains(text, c) {
			return NormaliseCurve(c)
		}
	}
	return ""
}

func findJWTAlgInText(text string) string {
	up := strings.ToUpper(text)
	for _, alg := range []string{
		"ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
		"RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
		"ES256K", "ES256", "ES384", "ES512", "EDDSA", "ED25519", "ED448",
		"HS256", "HS384", "HS512", "RSA-OAEP-256", "RSA-OAEP", "RSA1_5", "ECDH-ES",
		"RSASHA256", "RSASHA384", "RSASHA512", "RSASSAPSS", "ECDSASHA256", "ECDSASHA384", "ECDSASHA512",
	} {
		if strings.Contains(up, alg) {
			return alg
		}
	}
	if strings.Contains(up, `"NONE"`) || strings.Contains(up, `'NONE'`) {
		return "none"
	}
	return ""
}

func jwtFamily(alg string) string {
	up := strings.ToUpper(alg)
	switch {
	case strings.HasPrefix(up, "ML-DSA"):
		return "ML-DSA"
	case strings.HasPrefix(up, "RS"), strings.HasPrefix(up, "PS"), strings.HasPrefix(up, "RSA"):
		return "RSA"
	case strings.HasPrefix(up, "ES"), strings.HasPrefix(up, "ECDSA"):
		return "ECDSA"
	case strings.HasPrefix(up, "ECDH"):
		return "ECDH"
	case strings.HasPrefix(up, "ED"):
		return "EdDSA"
	case up == "NONE":
		return "none"
	default:
		return "unknown"
	}
}
