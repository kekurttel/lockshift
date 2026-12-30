package keys

import (
	"regexp"
	"strings"
)

// Redactor token inserted wherever potentially secret material is removed.
const Redacted = "[redacted]"

var (
	// Multi-line PEM / PGP / OpenSSH / Cosign private or sensitive blocks.
	pemPrivateBlockRe = regexp.MustCompile(`(?is)-----BEGIN\s+(?:[A-Z0-9 ]*\s+)?(?:PRIVATE\s+KEY|PGP\s+PRIVATE\s+KEY\s+BLOCK|ENCRYPTED\s+[A-Z0-9 ]*PRIVATE\s+KEY|OPENSSH\s+PRIVATE\s+KEY|RSA\s+PRIVATE\s+KEY|DSA\s+PRIVATE\s+KEY|EC\s+PRIVATE\s+KEY|PKCS8\s+PRIVATE\s+KEY|SSH2\s+ENCRYPTED\s+PRIVATE\s+KEY)-----.*?-----END\s+[A-Z0-9 ]+-----`)
	// Unterminated PEM private block (e.g. truncated snippet).
	pemPrivateStartRe = regexp.MustCompile(`(?is)(-----BEGIN\s+(?:[A-Z0-9 ]*\s+)?PRIVATE\s+KEY[A-Z0-9 ]*-----)[\s\S]*$`)
	// OpenVPN <tls-auth>, <tls-crypt>, <tls-crypt-v2>, <secret>, <key> blocks.
	ovpnSecretBlockRe = regexp.MustCompile(`(?is)<(key|secret|tls-auth|tls-crypt|tls-crypt-v2)>.*?</(key|secret|tls-auth|tls-crypt|tls-crypt-v2)>`)

	// JWK private/secret fields (RFC 7518 + RFC 9964 AKP 32-byte seed `priv`).
	jwkPrivateFieldRe = regexp.MustCompile(`(?i)"(d|p|q|dp|dq|qi|k|priv)"\s*:\s*"[^"]*"`)
	jwkOthArrayRe     = regexp.MustCompile(`(?is)"oth"\s*:\s*\[[^\]]*\]`)

	// age secret keys (classical and hybrid PQ).
	ageSecretRe = regexp.MustCompile(`AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Za-z]+`)

	// WireGuard PrivateKey / PresharedKey lines.
	wgKeyRe = regexp.MustCompile(`(?im)\b(PrivateKey|PresharedKey)\s*=\s*\S+`)

	// PuTTY Private-Lines section.
	puttyPrivLinesRe = regexp.MustCompile(`(?is)(Private-Lines:\s*\d+\s*\r?\n)([A-Za-z0-9+/=\r\n]+)`)

	// Common API / Vault / AWS / GitHub tokens.
	vaultTokenRe = regexp.MustCompile(`\b(?:hvs|hvb|hvr|s)\.[A-Za-z0-9_-]{12,}`)
	awsKeyRe     = regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`)
	githubTokRe  = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`)

	// Long contiguous base64 / base64url / hex runs (>= 40 chars).
	longEncodedRunRe = regexp.MustCompile(`[A-Za-z0-9+/=_-]{40,}`)

	// Multi-line base64/hex blocks (3+ lines of >= 20 encoded chars with no spaces).
	multiLineEncodedRe = regexp.MustCompile(`(?:(?:^|\n)[ \t]*[A-Za-z0-9+/=_-]{20,}[ \t]*){3,}`)
)

// Redact removes private keys, JWK secret members, age/WireGuard/PuTTY secrets,
// tokens, and long base64/hex runs from any evidence snippet or diagnostic text.
// It is safe to call on arbitrary untrusted strings and never panics.
func Redact(s string) string {
	if s == "" {
		return ""
	}

	out := pemPrivateBlockRe.ReplaceAllString(s, "[redacted private key block]")
	out = pemPrivateStartRe.ReplaceAllString(out, "$1\n"+Redacted)
	out = ovpnSecretBlockRe.ReplaceAllString(out, "<$1>\n"+Redacted+"\n</$2>")
	out = puttyPrivLinesRe.ReplaceAllString(out, "$1"+Redacted+"\n")

	out = jwkOthArrayRe.ReplaceAllString(out, `"oth": [`+Redacted+`]`)
	out = jwkPrivateFieldRe.ReplaceAllString(out, `"$1": "`+Redacted+`"`)

	out = ageSecretRe.ReplaceAllString(out, "AGE-SECRET-KEY-"+Redacted)
	out = wgKeyRe.ReplaceAllString(out, "$1 = "+Redacted)

	out = vaultTokenRe.ReplaceAllString(out, Redacted)
	out = awsKeyRe.ReplaceAllString(out, Redacted)
	out = githubTokRe.ReplaceAllString(out, Redacted)

	out = multiLineEncodedRe.ReplaceAllStringFunc(out, func(match string) string {
		// Preserve leading newline if matched at line boundary.
		if strings.HasPrefix(match, "\n") {
			return "\n" + Redacted
		}
		return Redacted
	})

	// Replace any remaining run >= 40 chars that looks encoded/secret (skip URLs & file paths with slashes only if clearly path).
	out = longEncodedRunRe.ReplaceAllStringFunc(out, func(tok string) string {
		if looksLikeEncodedSecret(tok) {
			return Redacted
		}
		return tok
	})

	return out
}

func looksLikeEncodedSecret(tok string) bool {
	if len(tok) < 40 {
		return false
	}
	// If it's a pure lowercase/hyphenated identifier with no digits or uppercase,
	// e.g. a very long snake_case config key name, leave it alone unless it's hex.
	if isPureHex(tok) {
		return true
	}
	var hasUpper, hasLower, hasDigit, hasB64Punct bool
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '+' || c == '/' || c == '=':
			hasB64Punct = true
		}
	}
	if hasB64Punct {
		return true
	}
	// High character-class mix indicates base64/base64url/random token.
	classes := 0
	if hasUpper {
		classes++
	}
	if hasLower {
		classes++
	}
	if hasDigit {
		classes++
	}
	if classes >= 2 {
		return true
	}
	// Very long single-class run >= 64 chars (e.g., decimal integer dump or all-caps key).
	return len(tok) >= 64
}

func isPureHex(s string) bool {
	if len(s) < 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// RedactBytes returns a redacted string without holding raw slices longer than needed.
func RedactBytes(b []byte) string {
	return Redact(string(b))
}

// ContainsPrivatePEMMarker reports whether raw bytes contain any private key PEM header.
func ContainsPrivatePEMMarker(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	return pemPrivateBlockRe.Match(b) || pemPrivateStartRe.Match(b)
}
