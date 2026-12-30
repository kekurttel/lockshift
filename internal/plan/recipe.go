package plan

import (
	"path"
	"strings"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/risk"
)

// Step phases that need their own step (and title) although they share a recipe.
const (
	phaseSchemaWiden   = "schema-widen"
	phaseCASwap        = "ca-swap"
	phaseRewrap        = "rewrap"
	phaseVerify        = "verify"
	phaseSign          = "sign"
	phaseRotateExposed = "rotate-exposed-key"
	phaseKeyFiles      = "key-files"
	phaseClassical     = "classical"
	phaseDropSHA1      = "drop-sha1"
	phaseEndpoint      = "endpoint"
)

// Recipes the KB has no detection rule for in their exact spelling, by the
// language prefix of the scanner rule (GO-RSA-SIG, PY-HASH-WEAK, DEP-NPM-C, ...).
var recipeByLanguage = map[string]string{
	"GO": "go-app-mlkem-hpke", "PY": "python-tls-pqc", "JS": "node-tls-pqc",
	"JV": "java-kotlin-tls-pqc", "CS": "dotnet-tls-pqc", "C": "c-cpp-tls-pqc",
	"RS": "rust-tls-pqc", "PHP": "php-tls-pqc", "RB": "ruby-tls-pqc",
}

var recipeByEcosystem = map[string]string{
	"GO": "go-app-mlkem-hpke", "GOMOD": "go-app-mlkem-hpke", "GOLANG": "go-app-mlkem-hpke",
	"PYPI": "python-tls-pqc", "NPM": "node-tls-pqc", "MAVEN": "java-kotlin-tls-pqc",
	"NUGET": "dotnet-tls-pqc", "CARGO": "rust-tls-pqc", "COMPOSER": "php-tls-pqc",
	"GEM": "ruby-tls-pqc", "BUNDLER": "ruby-tls-pqc", "RUBYGEMS": "ruby-tls-pqc",
}

// recipeByImage maps a word in a container image name to the software it runs.
var recipeByImage = []struct{ word, recipe string }{
	{"nginx", "nginx-tls-hybrid"}, {"httpd", "apache-tls-hybrid"}, {"apache", "apache-tls-hybrid"},
	{"haproxy", "haproxy-tls-hybrid"}, {"caddy", "caddy-tls-hybrid"}, {"traefik", "traefik-tls-hybrid"},
	{"envoy", "envoy-tls-hybrid"}, {"postgres", "postgres-tls-hybrid"},
	{"mysql", "mysql-mariadb-tls-hybrid"}, {"mariadb", "mysql-mariadb-tls-hybrid"},
	{"redis", "redis-tls-hybrid"}, {"valkey", "redis-tls-hybrid"},
	{"rabbitmq", "rabbitmq-tls-hybrid"}, {"kafka", "kafka-tls-hybrid"},
	{"python", "python-tls-pqc"}, {"node", "node-tls-pqc"}, {"php", "php-tls-pqc"},
	{"ruby", "ruby-tls-pqc"}, {"golang", "go-tls-hybrid"}, {"rust", "rust-tls-pqc"},
	{"dotnet", "dotnet-tls-pqc"}, {"jdk", "java-kotlin-tls-pqc"}, {"temurin", "java-kotlin-tls-pqc"},
	{"corretto", "java-kotlin-tls-pqc"}, {"tomcat", "java-kotlin-tls-pqc"},
}

var recipeByStartTLS = map[string]string{
	"smtp": "postfix-tls-hybrid", "imap": "mail-starttls-dovecot", "pop3": "mail-starttls-dovecot",
	"postgres": "postgres-tls-hybrid", "postgresql": "postgres-tls-hybrid", "mysql": "mysql-mariadb-tls-hybrid",
}

// isCrossCutting reports rules that describe a problem several servers share, so
// the rule alone does not say which recipe applies (the file it was found in does).
func isCrossCutting(rule string) bool {
	return strings.HasPrefix(rule, "X-GROUPS-") || rule == "X-BASE-CONFIG" || rule == "CFG-OSSL-DEFAULT-BUG"
}

// recipesByFile remembers which recipe owns each scanned file, for cross-cutting rules.
func recipesByFile(items []risk.Item, kdb *kb.DB) map[string]string {
	out := make(map[string]string)
	for _, it := range items {
		if it.LocatorFile == "" || it.Lane == risk.LaneOperationalDeadline {
			continue
		}
		key := it.System + "\x00" + it.LocatorFile
		if out[key] != "" {
			continue
		}
		for _, r := range it.RuleIDs {
			if strings.HasPrefix(r, "CFG-") && !isCrossCutting(r) {
				if id := recipeForRule(r, kdb); id != "" {
					out[key] = id
					break
				}
			}
		}
	}
	return out
}

// recipeForRule finds the KB recipe for a scanner rule: exact ID first, then the
// longest KB rule that is a whole-word prefix (CFG-HAPROXY covers
// CFG-HAPROXY-GROUPS-OFF), then KB wildcards (JS-RSA-*).
func recipeForRule(rule string, kdb *kb.DB) string {
	for _, rec := range kdb.Recipes {
		for _, pat := range rec.Rules {
			if pat == rule {
				return rec.ID
			}
		}
	}
	best, bestLen := "", 0
	for _, rec := range kdb.Recipes {
		for _, pat := range rec.Rules {
			if len(pat) > bestLen && strings.HasPrefix(rule, pat+"-") {
				best, bestLen = rec.ID, len(pat)
			}
		}
	}
	if best != "" {
		return best
	}
	for _, rec := range kdb.Recipes {
		for _, pat := range rec.Rules {
			if strings.HasSuffix(pat, "*") && strings.HasPrefix(rule, strings.TrimSuffix(pat, "*")) {
				return rec.ID
			}
		}
	}
	return ""
}

func selectRecipeAndPhase(it risk.Item, kdb *kb.DB, fileRecipes map[string]string) (recipeID, phase string) {
	// Special phase separation for SQL column widening vs envelope re-wrap!
	if hasRule(it.RuleIDs, "SQL-WRAPPED") {
		return "data-envelope-rewrap", phaseSchemaWiden
	}
	// Public P-256 CA operational deadline always maps to pki-exit-p256-ca.
	if it.Lane == risk.LaneOperationalDeadline {
		return "pki-exit-p256-ca", phaseCASwap
	}
	if hasRule(it.RuleIDs, "KEY-EXPOSED") {
		return "pki-acme-automation", phaseRotateExposed
	}
	for _, r := range it.RuleIDs {
		if id, ph, ok := recipeFromContext(r, it); ok {
			return id, ph
		}
	}
	for _, r := range it.RuleIDs {
		if isCrossCutting(r) {
			continue
		}
		if id := recipeForRule(r, kdb); id != "" {
			return id, phaseForRole(it.Role)
		}
	}
	for _, r := range it.RuleIDs {
		if !isCrossCutting(r) {
			continue
		}
		if id := fileRecipes[it.System+"\x00"+it.LocatorFile]; id != "" && it.LocatorFile != "" {
			return id, ""
		}
		where := strings.ToLower(it.LocatorFile + " " + it.LocatorCanonical + " " + it.Algorithm.Name)
		for _, m := range recipeByImage {
			if strings.Contains(where, m.word) {
				return m.recipe, ""
			}
		}
		if id := recipeForRule(r, kdb); id != "" {
			return id, ""
		}
	}
	for _, r := range it.RuleIDs {
		if id := languageRecipe(r); id != "" {
			if it.Lane == risk.LaneBrokenToday || it.Lane == risk.LaneClassicalWeak {
				return id, phaseClassical
			}
			return id, phaseForRole(it.Role)
		}
	}
	return recipeForUse(it)
}

// recipeFromContext settles rules that the KB lists under several recipes, by
// what the asset is: its use, its file, its image or its protocol.
func recipeFromContext(rule string, it risk.Item) (recipeID, phase string, ok bool) {
	switch {
	case rule == "CI-SIGN" && it.Use == model.UseCodeSigning:
		return "sig-packages-containers", phaseForRole(it.Role), true
	case rule == "SH-SIGN" && it.Use == model.UseCodeSigning:
		return "sig-firmware-hashbased", phaseForRole(it.Role), true
	case (rule == "SH-SIGN" || rule == "CS-CMS-SIG") && it.Use == model.UseDocumentSigning:
		return "sig-documents-ltv", phaseForRole(it.Role), true
	case strings.HasPrefix(rule, "CERT-"):
		return certificateRecipe(it), "", true
	case strings.HasPrefix(rule, "KEY-PEM-") || rule == "KEY-DER":
		file := strings.ToLower(it.LocatorFile)
		if strings.Contains(file, "openvpn") || path.Ext(file) == ".ovpn" {
			return "vpn-openvpn-hybrid", "", true
		}
		return "pki-acme-automation", phaseKeyFiles, true
	case rule == "SH-KEYGEN":
		name := strings.ToLower(it.Algorithm.Name)
		switch {
		case strings.Contains(name, "ssh-keygen"):
			return "ssh-host-user-keys", "", true
		case strings.Contains(name, "age-keygen"):
			return "data-age-pq", "", true
		case strings.Contains(name, "gpg"):
			return "mail-openpgp-pqc", "", true
		}
		return "pki-acme-automation", phaseKeyFiles, true
	case rule == "CFG-SSHD-SIG-SHA1-WEAK":
		return "ssh-host-user-keys", phaseDropSHA1, true
	case rule == "NET-SSH-KEX":
		return "ssh-kex-hybrid", "", true
	case rule == "NET-SSH-HOSTKEY":
		return "ssh-host-user-keys", "", true
	case strings.HasPrefix(rule, "NET-TLS-"):
		proto, _, _ := strings.Cut(strings.TrimPrefix(it.LocatorCanonical, "net:"), "://")
		if id := recipeByStartTLS[proto]; id != "" {
			return id, phaseEndpoint, true
		}
		return "cloud-cdn-lb-other", phaseEndpoint, true
	case rule == "DOCKER-BASE":
		image := strings.ToLower(it.Algorithm.Name)
		for _, m := range recipeByImage {
			if strings.Contains(image, m.word) {
				return m.recipe, "", true
			}
		}
		return "openssl-conf-hybrid", "", true
	case (rule == "IAC-GCP" || rule == "IAC-AZURE") && it.Use == model.UseDataEncryption:
		return "data-kms-pqc", "", true
	}
	return "", "", false
}

func certificateRecipe(it risk.Item) string {
	switch it.Use {
	case model.UseCodeSigning:
		return "sig-firmware-hashbased"
	case model.UseDocumentSigning:
		return "sig-documents-ltv"
	}
	// A P-256 CA whose root is unknown may still be public: the exit recipe
	// starts by finding that out, the internal CA recipe assumes it is private.
	if hasRule(it.RuleIDs, "CERT-P256-CA") && (it.Operational == nil || it.Operational.Scope != "private-pki") {
		return "pki-exit-p256-ca"
	}
	return "pki-internal-ca-pqc"
}

func languageRecipe(rule string) string {
	prefix, rest, ok := strings.Cut(rule, "-")
	if !ok {
		return ""
	}
	if prefix == "DEP" {
		eco, _, _ := strings.Cut(rest, "-")
		return recipeByEcosystem[eco]
	}
	return recipeByLanguage[prefix]
}

// recipeForUse is the last resort for imports and rules the KB does not know.
func recipeForUse(it risk.Item) (recipeID, phase string) {
	switch it.Use {
	case model.UseTransportKEX:
		if strings.Contains(strings.ToLower(it.LocatorCanonical), "nginx") {
			return "nginx-tls-hybrid", ""
		}
		if strings.Contains(strings.ToLower(it.Algorithm.Name), "wireguard") {
			return "vpn-wireguard-psk", ""
		}
		return "openssl-conf-hybrid", ""
	case model.UseDataEncryption:
		return "data-envelope-rewrap", phaseRewrap
	case model.UseCodeSigning:
		return "sig-firmware-hashbased", phaseForRole(it.Role)
	case model.UseDocumentSigning:
		return "sig-documents-ltv", phaseForRole(it.Role)
	case model.UseToken:
		return "jwt-jws-jwe-migration", phaseForRole(it.Role)
	case model.UseTransportAuth:
		return "pki-internal-ca-pqc", phaseForRole(it.Role)
	default:
		return "openssl-conf-hybrid", ""
	}
}

func phaseForRole(role model.Role) string {
	switch role {
	case model.RoleVerify:
		return phaseVerify
	case model.RoleSign, model.RoleIssue:
		return phaseSign
	default:
		return ""
	}
}

func buildStepTitle(it risk.Item, rec kb.RecipeEntry, hasRecipe bool, phase string) string {
	system := it.System + ": "
	if it.System == "default" { // the only system of a workspace nobody divided up
		system = ""
	}
	base := system + it.Algorithm.Name
	if hasRecipe && rec.Title != "" {
		base = system + rec.Title
	}
	switch phase {
	case phaseSchemaWiden:
		return system + "Widen SQL column before envelope re-wrap"
	case phaseRewrap:
		return system + "Re-wrap stored envelopes to hybrid PQ"
	case phaseVerify:
		return base + " (verify first)"
	case phaseSign:
		return base + " (sign after verify)"
	case phaseCASwap:
		return system + "Exit P-256 CA chain before browser cutoff"
	case phaseRotateExposed:
		return system + "Replace exposed private keys (tracked by git or world-readable)"
	case phaseKeyFiles:
		return system + "Private key files: say what each key is for, then plan its replacement"
	case phaseClassical:
		return system + "Replace classically broken or weak crypto in code"
	case phaseDropSHA1:
		return system + "Stop accepting SHA-1 signatures (ssh-rsa) in sshd"
	case phaseEndpoint:
		return system + "Live TLS endpoint: turn on hybrid key exchange where its TLS ends (server, proxy or CDN)"
	default:
		return base
	}
}
