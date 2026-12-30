package evidence

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/kekurttel/lockshift/internal/scan/keys"
)

var (
	// Matches canonical digest strings that should NOT be clobbered by hex-run secret redaction.
	safeDigestRe = regexp.MustCompile(`^(?:(?:sha256|spki-sha256|sha384|sha512):)?[0-9a-fA-F]{64}$|^sha512:[0-9a-fA-F]{128}$`)

	// Keys whose string values are treated as sensitive credentials regardless of encoding format.
	secretKeyNameRe = regexp.MustCompile(`(?i)(?:^|[_-])(?:private[_-]?key|priv[_-]?key|secret|password|passwd|passphrase|api[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|bearer|client[_-]?secret|preshared[_-]?key|seed|mnemonic|ed25519[_-]?priv|mldsa65[_-]?seed|mldsa[_-]?priv)(?:$|[_-])`)

	// Exception: metadata keys referencing public key material or key IDs are safe to keep.
	publicOrIDKeyRe = regexp.MustCompile(`(?i)(?:^|[_-])(?:key[_-]?id|pub|public[_-]?key|ed25519[_-]?pub|mldsa65[_-]?pub|pub[_-]?b64|sha256|hash|digest|sig[_-]?b64)(?:$|[_-])`)
)

// redactFacts returns a deep-copied map with secret values redacted before writing to evidence.jsonl.
// It preserves structured JSON types and legitimate SHA-256/SPKI digest strings while reusing
// internal/scan/keys.Redact to strip PEM blocks, JWK secret fields, age/WireGuard/PuTTY keys,
// API tokens, and long high-entropy encoded secrets.
func redactFacts(facts map[string]any) map[string]any {
	if facts == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(facts))
	for k, v := range facts {
		out[k] = redactValue(k, v)
	}
	return out
}

func redactValue(key string, v any) any {
	if isSecretKeyName(key) {
		switch x := v.(type) {
		case nil:
			return nil
		case bool, float64, int, int64:
			return keys.Redacted
		case string:
			if x == "" {
				return ""
			}
			return keys.Redacted
		default:
			return keys.Redacted
		}
	}

	switch x := v.(type) {
	case string:
		return redactString(x)
	case map[string]any:
		cp := make(map[string]any, len(x))
		for k, val := range x {
			cp[k] = redactValue(k, val)
		}
		return cp
	case []any:
		cp := make([]any, len(x))
		for i, item := range x {
			cp[i] = redactValue(key, item)
		}
		return cp
	case []string:
		cp := make([]string, len(x))
		for i, item := range x {
			cp[i] = redactString(item)
		}
		return cp
	case nil, bool, float64, float32, int, int32, int64, uint, uint32, uint64, json.Number:
		return v
	default:
		// Typed structs, maps and slices reach the log as JSON, so redact them in that form.
		raw, err := json.Marshal(v)
		if err != nil {
			return v // encodeRecordLine reports the same error to the caller
		}
		var generic any
		if err := json.Unmarshal(raw, &generic); err != nil {
			return v
		}
		return redactValue(key, generic)
	}
}

func isSecretKeyName(key string) bool {
	if key == "" {
		return false
	}
	if publicOrIDKeyRe.MatchString(key) {
		return false
	}
	return secretKeyNameRe.MatchString(key)
}

func redactString(s string) string {
	if s == "" {
		return ""
	}
	if safeDigestRe.MatchString(strings.TrimSpace(s)) {
		return s
	}
	return keys.Redact(s)
}

// containsPrivateKeyMaterial reports whether raw bytes appear to contain private key material
// that must never be persisted inside evidence.jsonl.
func containsPrivateKeyMaterial(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	if keys.ContainsPrivatePEMMarker(raw) {
		return true
	}
	s := string(raw)
	if strings.Contains(s, "ed25519_priv_b64") || strings.Contains(s, "mldsa65_seed_b64") {
		return true
	}
	return false
}
