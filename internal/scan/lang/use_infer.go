package lang

import "strings"

// UseResult holds the inferred canonical `use` slug and its rule justification (06 §4).
type UseResult struct {
	Use    string
	Reason string
}

// UseContext supplies deterministic contextual signals from the enclosing file/function.
type UseContext struct {
	AnnotationUse string // U1: lockshift:use=<slug>
	RuleID        string
	Role          string
	AlgName       string
	Imports       []string
	FilePath      string
	FuncText      string // enclosing function text (lowercased by caller or here)
	IsReleaseCI   bool
	IsLibraryRepo bool
	EKUs          []string
	KMSKeyUsage   string
	IsKeyWrapMode bool
}

// InferUse applies U1–U10 strictly in order per spec/06-detection.md §4.
// When evidence is insufficient, it MUST return "unknown" (never guess from variable/path names!).
func InferUse(ctx UseContext) UseResult {
	// U1: explicit user annotation / workspace answer always wins.
	if ctx.AnnotationUse != "" {
		return UseResult{Use: ctx.AnnotationUse, Reason: "U1: explicit annotation"}
	}

	// Symmetric / hash / weak digest rules carry no clock.
	if strings.Contains(ctx.RuleID, "-HASH-WEAK") || strings.Contains(ctx.RuleID, "-3DES-WEAK") {
		return UseResult{Use: "none", Reason: "inventory/weak primitive has no quantum clock"}
	}

	// U2: API states the use unambiguously.
	switch {
	case strings.Contains(ctx.RuleID, "-TLS-") || strings.Contains(ctx.RuleID, "-SSH-KEX"):
		return UseResult{Use: "transport-kex", Reason: "U2: transport protocol config API"}
	case strings.Contains(ctx.RuleID, "-JWE-"):
		return UseResult{Use: "data-encryption", Reason: "U3: JOSE key management/encryption alg"}
	case strings.Contains(ctx.RuleID, "-JWT-"):
		// Check U3 override if alg is RSA-OAEP*, RSA1_5, ECDH-ES*
		alg := strings.ToUpper(ctx.AlgName)
		if strings.HasPrefix(alg, "RSA-OAEP") || strings.HasPrefix(alg, "RSA_OAEP") || alg == "RSA1_5" || strings.HasPrefix(alg, "ECDH-ES") || strings.HasPrefix(alg, "ECDH_ES") {
			return UseResult{Use: "data-encryption", Reason: "U3: JOSE encryption alg"}
		}
		return UseResult{Use: "token", Reason: "U2: JWT/JOSE signing API"}
	case strings.Contains(ctx.RuleID, "-SAML-"):
		return UseResult{Use: "token", Reason: "U10: SAML/WS-Security signature"}
	case strings.Contains(ctx.RuleID, "-AGE-") || strings.Contains(ctx.RuleID, "-NACL-ENC") || strings.Contains(ctx.RuleID, "-SODIUM-ENC") || strings.Contains(ctx.RuleID, "-HPKE-"):
		return UseResult{Use: "data-encryption", Reason: "U2: encryption/envelope API"}
	case strings.Contains(ctx.RuleID, "-ENC") || strings.Contains(ctx.RuleID, "-DEC"):
		if ctx.IsKeyWrapMode {
			return UseResult{Use: "data-encryption", Reason: "U5: key wrap mode"}
		}
		return UseResult{Use: "data-encryption", Reason: "U2: public-key encryption API"}
	}

	// KMS key without KeyUsage MUST stay unknown (06 §4).
	if strings.Contains(ctx.RuleID, "-KMS-") {
		switch strings.ToUpper(ctx.KMSKeyUsage) {
		case "ENCRYPT_DECRYPT":
			return UseResult{Use: "data-encryption", Reason: "U2: KMS KeyUsage=ENCRYPT_DECRYPT"}
		case "SIGN_VERIFY":
			return UseResult{Use: "unknown", Reason: "KMS SIGN_VERIFY does not distinguish code/doc/token"}
		case "KEY_AGREEMENT":
			return UseResult{Use: "unknown", Reason: "KMS KEY_AGREEMENT purpose not specified"}
		default:
			return UseResult{Use: "unknown", Reason: "KMS key without KeyUsage"}
		}
	}

	// U4: Certificate EKU.
	for _, eku := range ctx.EKUs {
		switch eku {
		case "serverAuth", "clientAuth":
			return UseResult{Use: "transport-auth", Reason: "U4: certificate EKU " + eku}
		case "codeSigning":
			return UseResult{Use: "code-signing", Reason: "U4: certificate EKU codeSigning"}
		case "emailProtection":
			return UseResult{Use: "document-signing", Reason: "U4: certificate EKU emailProtection"}
		}
	}

	// Must stay unknown: key generation or loading alone.
	if ctx.Role == "generate" || ctx.Role == "load" {
		return UseResult{Use: "unknown", Reason: "key generation/loading alone does not prove use"}
	}

	ft := strings.ToLower(ctx.FuncText)

	// U5: RSA encrypt wrapping a symmetric key generated in the same function, followed by AES/ChaCha.
	if (ctx.Role == "encrypt" || ctx.Role == "decrypt" || ctx.Role == "wrap" || ctx.Role == "unwrap") &&
		(strings.Contains(ft, "aes") || strings.Contains(ft, "chacha") || strings.Contains(ft, "fernet")) &&
		(strings.Contains(ft, "generate_key") || strings.Contains(ft, "randombytes") || strings.Contains(ft, "token_bytes") || strings.Contains(ft, "rand.read")) {
		return UseResult{Use: "data-encryption", Reason: "U5: RSA wraps symmetric key used with AEAD"}
	}

	// U6: ECIES pattern (ECDH/XDH → HKDF → AEAD).
	if (strings.Contains(ctx.RuleID, "ECDH") || strings.Contains(ctx.RuleID, "KEX")) &&
		strings.Contains(ft, "hkdf") &&
		(strings.Contains(ft, "aes") || strings.Contains(ft, "gcm") || strings.Contains(ft, "chacha")) {
		return UseResult{Use: "data-encryption", Reason: "U6: ECDH + HKDF + AEAD (ECIES pattern)"}
	}

	// U7: ECDH/XDH with socket/stream object in the same function/type.
	if (strings.Contains(ctx.RuleID, "ECDH") || strings.Contains(ctx.RuleID, "KEX")) &&
		(strings.Contains(ft, "net.conn") || strings.Contains(ft, "socket") || strings.Contains(ft, "stream")) {
		return UseResult{Use: "transport-kex", Reason: "U7: ECDH on socket/stream"}
	}

	// U8: Document signing libraries (PDF, CAdES, XAdES, PAdES, S/MIME).
	if ctx.Role == "sign" || ctx.Role == "verify" {
		for _, imp := range ctx.Imports {
			li := strings.ToLower(imp)
			if strings.Contains(li, "pdf") || strings.Contains(li, "cades") || strings.Contains(li, "xades") ||
				strings.Contains(li, "pades") || strings.Contains(li, "smime") || strings.Contains(li, "pyhanko") ||
				strings.Contains(li, "itext") || strings.Contains(li, "pdfbox") {
				return UseResult{Use: "document-signing", Reason: "U8: document signing library import"}
			}
		}
	}

	// U9: Code signing / firmware / update library or release workflow.
	if ctx.Role == "sign" || ctx.Role == "verify" {
		if ctx.IsReleaseCI {
			return UseResult{Use: "code-signing", Reason: "U9: release workflow signing"}
		}
		for _, imp := range ctx.Imports {
			li := strings.ToLower(imp)
			if strings.Contains(li, "tuf") || strings.Contains(li, "sigstore") || strings.Contains(li, "cosign") ||
				strings.Contains(li, "sparkle") || strings.Contains(li, "updater") || strings.Contains(li, "firmware") ||
				strings.Contains(li, "mcuboot") || strings.Contains(li, "codesign") {
				return UseResult{Use: "code-signing", Reason: "U9: update/firmware/code-signing library import"}
			}
		}
	}

	// U10: SAML / WS-Security imports.
	if ctx.Role == "sign" || ctx.Role == "verify" {
		for _, imp := range ctx.Imports {
			li := strings.ToLower(imp)
			if strings.Contains(li, "saml") || strings.Contains(li, "xmlsec") || strings.Contains(li, "opensaml") || strings.Contains(li, "ws-security") {
				return UseResult{Use: "token", Reason: "U10: SAML/WS-Security import"}
			}
		}
	}

	// Library repo: explicitly note "your users decide".
	if ctx.IsLibraryRepo {
		return UseResult{Use: "unknown", Reason: "library code: your users decide"}
	}

	return UseResult{Use: "unknown", Reason: "no decisive U1-U10 evidence"}
}

// WeakHashPurpose classifies an MD5/SHA-1 usage per spec/06-detection.md §3.
// Returns: "non-security" (suppress), "security" (finding, medium), or "unknown" (collapsed).
func WeakHashPurpose(lineText, surroundingText string, hasUsedForSecurityFalse bool) (string, string) {
	if hasUsedForSecurityFalse {
		return "non-security", "usedforsecurity=False"
	}
	low := strings.ToLower(lineText + " " + surroundingText)

	// Protocol fixed by others (not a finding).
	fixedProtocols := []string{
		"content-md5", "sec-websocket-accept", "uuid3", "uuid5",
		"uuid.uuid3", "uuid.uuid5", "totp", "hotp", "pbkdf2",
		"hmac", "nsec3", "ocsp", "certid", "s3_etag", "multipart",
	}
	for _, fp := range fixedProtocols {
		if strings.Contains(low, fp) {
			return "non-security", "protocol-fixed: " + fp
		}
	}

	// Non-security variable names (etag, cache, checksum, dedup, shard, etc.).
	nonSecNames := []string{
		"etag", "cache", "checksum", "cksum", "dedup", "shard",
		"bucket", "fingerprint_file", "content_hash", "contenthash",
		"asset", "revision", "filehash", "file_hash", "git_oid",
	}
	for _, ns := range nonSecNames {
		if strings.Contains(low, ns) {
			return "non-security", "non-security context: " + ns
		}
	}

	// Explicit security-relevant context (finding, medium).
	secNames := []string{"password", "token", "signature", "sign(", "passwd", "auth_hash", "digest_sign", "cert"}
	for _, sn := range secNames {
		if strings.Contains(low, sn) {
			return "security", "security context: " + sn
		}
	}

	return "unknown", "purpose not known"
}
