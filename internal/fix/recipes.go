package fix

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

// recipeSpec defines metadata and the optional deterministic transformer for a recipe.
type recipeSpec struct {
	canonicalID      string
	title            string
	guidanceOnly     bool
	honestOutcome    string
	reloadCommand    string
	verifyCommand    string
	commitTitle      func(stage string) string
	externalRollback []ExternalRollbackAction
	transform        func(relPath string, content []byte, stage string) (newContent []byte, changed bool, notes []string)
}

func canonicalRecipeID(id string) string {
	switch strings.ToLower(strings.TrimSpace(id)) {
	case "openssl-cnf-hybrid", "openssl-conf-hybrid":
		return "openssl-conf-hybrid"
	case "go-mod-godebug", "go-tls-hybrid":
		return "go-tls-hybrid"
	case "node-tls-hybrid", "node-tls-pqc":
		return "node-tls-pqc"
	case "aws-elb-tls-policy", "cloud-aws-alb-cloudfront":
		return "cloud-aws-alb-cloudfront"
	case "sql-column-widen":
		return "sql-column-widen"
	default:
		return strings.ToLower(strings.TrimSpace(id))
	}
}

func lookupRecipe(id string) recipeSpec {
	canon := canonicalRecipeID(id)
	if spec, ok := recipeRegistry[canon]; ok {
		return spec
	}
	return recipeSpec{
		canonicalID:   canon,
		title:         "Manual / guidance-only migration recipe",
		guidanceOnly:  true,
		honestOutcome: "ask vendor / wait and monitor",
		verifyCommand: "lockshift prove <step-id> --expect post",
		commitTitle:   func(stage string) string { return fmt.Sprintf("chore(crypto): document %s migration notes", canon) },
	}
}

var recipeRegistry = map[string]recipeSpec{
	"nginx-tls-hybrid": {
		canonicalID:   "nginx-tls-hybrid",
		title:         "nginx TLS hybrid key exchange (strict tiered '/')",
		reloadCommand: "nginx -t && nginx -s reload",
		verifyCommand: "lockshift prove <step-id> --expect post && openssl s_client -connect 127.0.0.1:443 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null",
		commitTitle: func(stage string) string {
			switch stage {
			case StageObserve:
				return "chore(tls): add non-PII nginx TLS group observation log (stage 1: observe)"
			case StageDisable:
				return "security(tls): enforce hybrid-only nginx TLS key exchange (stage 4: disable)"
			default:
				return fmt.Sprintf("security(tls): enable X25519MLKEM768 hybrid kex in nginx (%s)", stage)
			}
		},
		transform: transformNginx,
	},
	"openssl-conf-hybrid": {
		canonicalID:   "openssl-conf-hybrid",
		title:         "OpenSSL configuration tiered hybrid Groups",
		reloadCommand: "restart daemons reading OPENSSL_CONF / openssl.cnf",
		verifyCommand: "lockshift prove <step-id> --expect post",
		commitTitle: func(stage string) string {
			return fmt.Sprintf("security(tls): configure tiered hybrid Groups in openssl.cnf (%s)", stage)
		},
		transform: transformOpenSSL,
	},
	"go-tls-hybrid": {
		canonicalID:   "go-tls-hybrid",
		title:         "Go crypto/tls hybrid key exchange and go.mod version gate",
		reloadCommand: "go test ./... && rebuild and restart Go service",
		verifyCommand: "go version -m ./bin/app | grep -E 'go1\\.|godebug|tlsmlkem|tlssecpmlkem'",
		commitTitle: func(stage string) string {
			return fmt.Sprintf("security(tls): enable Go crypto/tls X25519MLKEM768 hybrid kex (%s)", stage)
		},
		transform: transformGoTLS,
	},
	"ssh-kex-hybrid": {
		canonicalID:   "ssh-kex-hybrid",
		title:         "OpenSSH hybrid key exchange (^mlkem768x25519-sha256)",
		reloadCommand: "sshd -t && systemctl reload sshd",
		verifyCommand: "sshd -T | grep -i '^kexalgorithms'",
		commitTitle: func(stage string) string {
			return fmt.Sprintf("security(ssh): prepend mlkem768x25519-sha256 KexAlgorithms (%s)", stage)
		},
		transform: transformSSHD,
	},
	"postgres-tls-hybrid": {
		canonicalID:   "postgres-tls-hybrid",
		title:         "PostgreSQL 18+ ssl_groups tiered hybrid key exchange",
		reloadCommand: "psql -c \"SELECT pg_reload_conf();\" && psql -c \"SELECT name, error FROM pg_file_settings WHERE error IS NOT NULL;\"",
		verifyCommand: "lockshift probe --host 127.0.0.1:5432 --starttls postgres",
		commitTitle: func(stage string) string {
			return fmt.Sprintf("security(db): set PostgreSQL ssl_groups to tiered hybrid list (%s)", stage)
		},
		externalRollback: []ExternalRollbackAction{
			{
				Target: "PostgreSQL ALTER SYSTEM (postgresql.auto.conf)",
				Reason: "ALTER SYSTEM writes postgresql.auto.conf which silently shadows postgresql.conf; back.patch cannot revert it.",
				Check:  "ALTER SYSTEM RESET ssl_groups; SELECT pg_reload_conf(); and inspect server logs + live probe.",
			},
		},
		transform: transformPostgres,
	},
	"haproxy-tls-hybrid": {
		canonicalID:   "haproxy-tls-hybrid",
		title:         "HAProxy tiered hybrid ssl-default-bind-curves / server curves",
		reloadCommand: "haproxy -c -f haproxy.cfg && systemctl reload haproxy",
		verifyCommand: "lockshift prove <step-id> --expect post",
		commitTitle: func(stage string) string {
			return fmt.Sprintf("security(tls): configure tiered hybrid curves in HAProxy (%s)", stage)
		},
		transform: transformHAProxy,
	},
	"apache-tls-hybrid": {
		canonicalID:   "apache-tls-hybrid",
		title:         "Apache httpd mod_ssl tiered hybrid SSLOpenSSLConfCmd Groups",
		reloadCommand: "apachectl configtest && apachectl graceful",
		verifyCommand: "lockshift prove <step-id> --expect post (note: stock mod_ssl does not log negotiated TLS 1.3 group)",
		commitTitle: func(stage string) string {
			return fmt.Sprintf("security(tls): enable tiered hybrid Groups in Apache mod_ssl (%s)", stage)
		},
		transform: transformApache,
	},
	"node-tls-pqc": {
		canonicalID:   "node-tls-pqc",
		title:         "Node.js TLS tiered hybrid ecdhCurve",
		reloadCommand: "node -p 'process.versions.openssl' && restart Node.js service",
		verifyCommand: "lockshift prove <step-id> --expect post",
		commitTitle: func(stage string) string {
			return fmt.Sprintf("security(tls): set tiered hybrid ecdhCurve in Node.js (%s)", stage)
		},
		transform: transformNodeTLS,
	},
	"cloud-aws-alb-cloudfront": {
		canonicalID:   "cloud-aws-alb-cloudfront",
		title:         "AWS ALB/NLB listener post-quantum hybrid ssl_policy",
		reloadCommand: "terraform plan && terraform apply",
		verifyCommand: "lockshift prove <step-id> --expect post",
		commitTitle: func(stage string) string {
			return fmt.Sprintf("security(iac): set AWS ELB listener ssl_policy to PQ hybrid (%s)", stage)
		},
		externalRollback: []ExternalRollbackAction{
			{
				Target: "AWS ALB/NLB live listener policy",
				Reason: "Reverting Terraform HCL does not change the live listener until terraform apply is run.",
				Check:  "Run terraform apply on reverted config and verify live ssl_policy via AWS CLI or probe.",
			},
		},
		transform: transformAWSELB,
	},
	"sql-column-widen": {
		canonicalID:   "sql-column-widen",
		title:         "SQL additive column widening to VARBINARY(4096) for PQ envelopes/signatures",
		reloadCommand: "apply additive migration before enabling PQ writers",
		verifyCommand: "verify schema accepts >= 4096-byte wrapped DEKs / signatures",
		commitTitle: func(stage string) string {
			return "feat(db): add widened VARBINARY(4096) column for PQ wrapped keys"
		},
		externalRollback: []ExternalRollbackAction{
			{
				Target: "Live database schema & written rows",
				Reason: "Do not drop widened columns while Phase B/C readers or PQ-wrapped rows exist.",
				Check:  "Confirm zero PQ-format rows remain before executing any Phase D contract migration.",
			},
		},
		transform: transformSQLWiden,
	},
	// Guidance-only recipes (manual / vendor / wait-and-monitor).
	"ssh-host-user-keys": guidanceRecipe("ssh-host-user-keys", "OpenSSH host/user keys (ssh-mldsa44-ed25519)", "wait and monitor"),
	"ssh-git-commit-signing": guidanceRecipe("ssh-git-commit-signing", "Git commit signing with SSH ML-DSA", "wait and monitor"),
	"jwt-jws-jwe-migration": guidanceRecipe("jwt-jws-jwe-migration", "JWT / JWS / JWE migration (cookie/header budget aware)", "manual review"),
	"java-kotlin-tls-pqc": guidanceRecipe("java-kotlin-tls-pqc", "Java / Kotlin JDK TLS hybrid migration", "wait and monitor"),
	"php-tls-pqc": guidanceRecipe("php-tls-pqc", "PHP OpenSSL linkage & userland PQC", "wait and monitor"),
	"mail-smime-pqc": guidanceRecipe("mail-smime-pqc", "S/MIME (CMS) PQC readiness", "wait and monitor"),
	"mail-openpgp-pqc": guidanceRecipe("mail-openpgp-pqc", "OpenPGP RFC 9980 v6 composite readiness", "wait and monitor"),
	"vpn-wireguard-psk": guidanceRecipe("vpn-wireguard-psk", "WireGuard PSK mitigation (non-agile X25519)", "wait and monitor"),
	"sig-packages-containers": guidanceRecipe("sig-packages-containers", "Package & container signing (cosign/Sigstore/GPG)", "wait and monitor"),
	"sig-documents-ltv": guidanceRecipe("sig-documents-ltv", "Document signing LTV (PAdES/CAdES/XAdES + TSA)", "wait and monitor"),
	"pki-hsm-readiness": guidanceRecipe("pki-hsm-readiness", "HSM PKCS#11 v3.2 PQC readiness", "ask vendor"),
	"cloud-cdn-lb-other": guidanceRecipe("cloud-cdn-lb-other", "Cloudflare / GCP / Azure Front Door / App Gateway", "front with a hybrid edge / ask vendor"),
}

func guidanceRecipe(id, title, outcome string) recipeSpec {
	return recipeSpec{
		canonicalID:   id,
		title:         title,
		guidanceOnly:  true,
		honestOutcome: outcome,
		verifyCommand: "lockshift prove <step-id> --expect post",
		commitTitle: func(stage string) string {
			return fmt.Sprintf("docs(crypto): record %s migration guidance (%s)", id, outcome)
		},
	}
}

func detectEOL(data []byte) string {
	if strings.Contains(string(data), "\r\n") {
		return "\r\n"
	}
	return "\n"
}

func splitWithEOL(data []byte) ([]string, string, bool) {
	eol := detectEOL(data)
	s := string(data)
	endsWithNL := strings.HasSuffix(s, "\n")
	lines := strings.Split(s, "\n")
	if endsWithNL && len(lines) > 0 {
		lines = lines[:len(lines)-1]
	}
	return lines, eol, endsWithNL
}

func joinWithEOL(lines []string, endsWithNL bool) []byte {
	out := strings.Join(lines, "\n")
	if endsWithNL {
		out += "\n"
	}
	return []byte(out)
}

func lineEndingOf(line string) (body, cr string) {
	if strings.HasSuffix(line, "\r") {
		return line[:len(line)-1], "\r"
	}
	return line, ""
}

func leadingIndent(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] != ' ' && s[i] != '\t' {
			return s[:i]
		}
	}
	return s
}

// --- 1. nginx-tls-hybrid ---

var (
	reNginxCurve       = regexp.MustCompile(`^(\s*)ssl_ecdh_curve\s+([^;]+);(.*)$`)
	reNginxProtocols   = regexp.MustCompile(`^(\s*)ssl_protocols\s+([^;]+);(.*)$`)
	reNginxConfGroups  = regexp.MustCompile(`^\s*ssl_conf_command\s+Groups\s+[^;]+;\s*(?:#.*)?$`)
	reNginxHTTPOpen    = regexp.MustCompile(`^(\s*)http\s*\{\s*$`)
	reNginxLogFormatPQ = regexp.MustCompile(`log_format\s+tls_pqc\b`)
)

func transformNginx(relPath string, content []byte, stage string) ([]byte, bool, []string) {
	lines, _, endsNL := splitWithEOL(content)
	rawStr := string(content)
	var notes []string
	changed := false

	if stage == StageObserve {
		if reNginxLogFormatPQ.MatchString(rawStr) {
			return content, false, []string{"log_format tls_pqc already present"}
		}
		// Only inject log_format tls_pqc inside an http {} block (never inside conf.d/*.conf!).
		out := make([]string, 0, len(lines)+3)
		inserted := false
		for _, line := range lines {
			body, cr := lineEndingOf(line)
			out = append(out, line)
			if !inserted && reNginxHTTPOpen.MatchString(body) {
				indent := leadingIndent(body) + "    "
				out = append(out, indent+"# lockshift:nginx-tls-hybrid (stage 1: observe, non-PII)"+cr)
				out = append(out, indent+`log_format tls_pqc '$time_iso8601 tls=$ssl_protocol curve=$ssl_curve offered=$ssl_curves cipher=$ssl_cipher status=$status';`+cr)
				out = append(out, indent+`access_log /var/log/nginx/tls-groups.log tls_pqc buffer=32k flush=5s;`+cr)
				inserted = true
				changed = true
			}
		}
		if !inserted {
			notes = append(notes, "No http {} block in "+relPath+"; add log_format tls_pqc in main nginx.conf (not conf.d/*.conf).")
			return content, false, notes
		}
		notes = append(notes, "Stage 1 observe: added non-PII log_format tls_pqc (zero cryptographic change).")
		return joinWithEOL(out, endsNL), changed, notes
	}

	targetGroups := TieredGroups
	if stage == StageDisable {
		targetGroups = HybridOnlyGroup
	}

	out := make([]string, 0, len(lines)+2)
	sawCurve := false
	for _, line := range lines {
		body, cr := lineEndingOf(line)
		// Remove conflicting ssl_conf_command Groups directive.
		if reNginxConfGroups.MatchString(body) {
			changed = true
			notes = append(notes, "Removed conflicting ssl_conf_command Groups directive.")
			continue
		}
		if m := reNginxProtocols.FindStringSubmatch(body); m != nil {
			protos := m[2]
			if stage == StageDisable {
				newLine := m[1] + "ssl_protocols TLSv1.3;" + m[3] + cr
				if newLine != line {
					changed = true
				}
				out = append(out, newLine)
				continue
			}
			if !strings.Contains(protos, "TLSv1.3") {
				newLine := m[1] + "ssl_protocols " + strings.TrimSpace(protos) + " TLSv1.3;" + m[3] + cr
				out = append(out, newLine)
				changed = true
				continue
			}
		}
		if m := reNginxCurve.FindStringSubmatch(body); m != nil {
			sawCurve = true
			curVal := strings.TrimSpace(m[2])
			if curVal != targetGroups {
				comment := "# lockshift:nginx-tls-hybrid strict tiered '/' (no '?' so typos fail nginx -t)"
				if stage == StageDisable {
					comment = "# lockshift:nginx-tls-hybrid stage 4 hybrid-only (IRR-DISABLE-CLASSICAL)"
				}
				out = append(out, m[1]+comment+cr)
				out = append(out, m[1]+"ssl_ecdh_curve "+targetGroups+";"+m[3]+cr)
				changed = true
				continue
			}
		}
		out = append(out, line)
	}

	// If no ssl_ecdh_curve existed inside a server {} block, insert after ssl_protocols.
	if !sawCurve && changed {
		// Already modified ssl_protocols/removed conf_command; also ensure curve is inserted right after ssl_protocols.
		withCurve := make([]string, 0, len(out)+2)
		inserted := false
		for _, line := range out {
			body, cr := lineEndingOf(line)
			withCurve = append(withCurve, line)
			if !inserted {
				if m := reNginxProtocols.FindStringSubmatch(body); m != nil {
					withCurve = append(withCurve, m[1]+"# lockshift:nginx-tls-hybrid strict tiered '/' (no '?' so typos fail nginx -t)"+cr)
					withCurve = append(withCurve, m[1]+"ssl_ecdh_curve "+targetGroups+";"+cr)
					inserted = true
				}
			}
		}
		if inserted {
			out = withCurve
			sawCurve = true
		}
	} else if !sawCurve {
		withCurve := make([]string, 0, len(out)+2)
		inserted := false
		for _, line := range out {
			body, cr := lineEndingOf(line)
			withCurve = append(withCurve, line)
			if !inserted {
				if m := reNginxProtocols.FindStringSubmatch(body); m != nil {
					withCurve = append(withCurve, m[1]+"# lockshift:nginx-tls-hybrid strict tiered '/' (no '?' so typos fail nginx -t)"+cr)
					withCurve = append(withCurve, m[1]+"ssl_ecdh_curve "+targetGroups+";"+cr)
					inserted = true
					changed = true
				}
			}
		}
		if inserted {
			out = withCurve
		}
	}

	if !changed {
		return content, false, notes
	}
	return joinWithEOL(out, endsNL), true, notes
}

// --- 2. openssl-conf-hybrid / openssl-cnf-hybrid ---

var (
	reOpenSSLGroups  = regexp.MustCompile(`^(\s*)Groups\s*=\s*(.+)$`)
	reOpenSSLSection = regexp.MustCompile(`^\s*\[system_default_sect\]\s*$`)
)

func transformOpenSSL(relPath string, content []byte, stage string) ([]byte, bool, []string) {
	if stage == StageObserve {
		return content, false, []string{"Stage 1 observe: OpenSSL config does not expose HTTP access logs; use lockshift probe / edge telemetry."}
	}
	target := TieredGroups
	if stage == StageDisable {
		target = HybridOnlyGroup
	}

	lines, _, endsNL := splitWithEOL(content)
	out := make([]string, 0, len(lines)+3)
	sawGroups := false
	inSysDefault := false
	insertedInSection := false
	changed := false

	for _, line := range lines {
		body, cr := lineEndingOf(line)
		trimmed := strings.TrimSpace(body)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			if inSysDefault && !sawGroups && !insertedInSection {
				out = append(out, "# lockshift:openssl-conf-hybrid strict tiered '/' (no '?' or '*')"+cr)
				out = append(out, "Groups = "+target+cr)
				insertedInSection = true
				changed = true
			}
			inSysDefault = reOpenSSLSection.MatchString(body)
			out = append(out, line)
			continue
		}
		if m := reOpenSSLGroups.FindStringSubmatch(body); m != nil {
			sawGroups = true
			if strings.TrimSpace(m[2]) != target {
				out = append(out, m[1]+"# lockshift:openssl-conf-hybrid strict tiered '/' (no '?' or '*')"+cr)
				out = append(out, m[1]+"Groups = "+target+cr)
				changed = true
				continue
			}
		}
		out = append(out, line)
	}

	if inSysDefault && !sawGroups && !insertedInSection {
		out = append(out, "# lockshift:openssl-conf-hybrid strict tiered '/' (no '?' or '*')")
		out = append(out, "Groups = "+target)
		changed = true
	}

	if !changed {
		return content, false, nil
	}
	return joinWithEOL(out, endsNL), true, nil
}

// --- 3. go-tls-hybrid / go-mod-godebug ---

var (
	reGoModLine       = regexp.MustCompile(`^(\s*go\s+)1\.(\d+)(\.\d+)?(\s*)$`)
	reGoModGodebug    = regexp.MustCompile(`^(\s*godebug\s+)(.+)$`)
	reGoDebugComment  = regexp.MustCompile(`^(\s*//go:debug\s+)(.+)$`)
	reGoMaxVersion12  = regexp.MustCompile(`^\s*MaxVersion\s*:\s*tls\.VersionTLS12\s*,?\s*(?://.*)?$`)
	reGoCurvePrefs    = regexp.MustCompile(`^(\s*CurvePreferences\s*:\s*\[\]tls\.CurveID\{)([^}]*)(\}\s*,?\s*)$`)
)

func transformGoTLS(relPath string, content []byte, stage string) ([]byte, bool, []string) {
	if stage == StageObserve {
		return content, false, []string{"Stage 1 observe: record ConnectionState().NegotiatedCurve / TLS metrics (zero crypto change)."}
	}
	base := path.Base(relPath)
	lines, _, endsNL := splitWithEOL(content)
	out := make([]string, 0, len(lines)+2)
	changed := false
	var notes []string

	if base == "go.mod" {
		for _, line := range lines {
			body, cr := lineEndingOf(line)
			if m := reGoModLine.FindStringSubmatch(body); m != nil {
				minor := 0
				fmt.Sscanf(m[2], "%d", &minor)
				if minor < 24 {
					out = append(out, m[1]+"1.24"+m[4]+cr)
					changed = true
					notes = append(notes, "Bumped go directive to 1.24 (enables X25519MLKEM768 by default; upgrade CI/Docker FROM golang:1.24+ first).")
					continue
				}
			}
			if m := reGoModGodebug.FindStringSubmatch(body); m != nil {
				cleaned, removed := stripTLSMLKEMZero(m[2])
				if removed {
					changed = true
					notes = append(notes, "Removed tlsmlkem=0/tlssecpmlkem=0 from go.mod godebug directive.")
					if strings.TrimSpace(cleaned) == "" {
						continue
					}
					out = append(out, m[1]+cleaned+cr)
					continue
				}
			}
			out = append(out, line)
		}
		if !changed {
			return content, false, notes
		}
		return joinWithEOL(out, endsNL), true, notes
	}

	// Go source file (.go).
	for _, line := range lines {
		body, cr := lineEndingOf(line)
		if m := reGoDebugComment.FindStringSubmatch(body); m != nil {
			cleaned, removed := stripTLSMLKEMZero(m[2])
			if removed {
				changed = true
				notes = append(notes, "Removed //go:debug tlsmlkem=0/tlssecpmlkem=0.")
				if strings.TrimSpace(cleaned) == "" {
					continue
				}
				out = append(out, m[1]+cleaned+cr)
				continue
			}
		}
		if reGoMaxVersion12.MatchString(body) {
			changed = true
			notes = append(notes, "Removed MaxVersion: tls.VersionTLS12 cap.")
			continue
		}
		if m := reGoCurvePrefs.FindStringSubmatch(body); m != nil {
			inner := m[2]
			if !strings.Contains(inner, "tls.X25519MLKEM768") {
				var newInner string
				if stage == StageDisable {
					newInner = "tls.X25519MLKEM768"
				} else if strings.TrimSpace(inner) == "" {
					newInner = "tls.X25519MLKEM768, tls.X25519, tls.CurveP256"
				} else {
					newInner = "tls.X25519MLKEM768, " + strings.TrimSpace(inner)
				}
				out = append(out, m[1]+newInner+m[3]+cr)
				changed = true
				notes = append(notes, "Updated CurvePreferences to include tls.X25519MLKEM768 (lockshift:go-tls-hybrid).")
				continue
			}
		}
		// Remove GODEBUG=tlsmlkem=0 occurrences in generic env/config files.
		if strings.Contains(body, "tlsmlkem=0") || strings.Contains(body, "tlssecpmlkem=0") {
			cleaned, removed := stripTLSMLKEMZero(body)
			if removed {
				changed = true
				out = append(out, cleaned+cr)
				continue
			}
		}
		out = append(out, line)
	}
	if !changed {
		return content, false, notes
	}
	return joinWithEOL(out, endsNL), true, notes
}

func stripTLSMLKEMZero(s string) (string, bool) {
	removed := false
	for _, tok := range []string{"tlsmlkem=0", "tlssecpmlkem=0"} {
		if !strings.Contains(s, tok) {
			continue
		}
		removed = true
		s = strings.ReplaceAll(s, tok+",", "")
		s = strings.ReplaceAll(s, ","+tok, "")
		s = strings.ReplaceAll(s, tok, "")
	}
	return s, removed
}

// --- 4. ssh-kex-hybrid ---

var reSSHDKex = regexp.MustCompile(`^(\s*KexAlgorithms\s+)(.+)$`)

func transformSSHD(relPath string, content []byte, stage string) ([]byte, bool, []string) {
	if stage == StageObserve {
		return content, false, []string{"Stage 1 observe: enable sshd LogLevel VERBOSE to log client KEX algorithms."}
	}
	lines, _, endsNL := splitWithEOL(content)
	out := make([]string, 0, len(lines)+2)
	changed := false

	for _, line := range lines {
		body, cr := lineEndingOf(line)
		if m := reSSHDKex.FindStringSubmatch(body); m != nil {
			val := strings.TrimSpace(m[2])
			if stage == StageDisable {
				target := "mlkem768x25519-sha256"
				if val != target {
					out = append(out, leadingIndent(m[1])+"# lockshift:ssh-kex-hybrid stage 4 hybrid-only (IRR-DISABLE-CLASSICAL)"+cr)
					out = append(out, m[1]+target+cr)
					changed = true
					continue
				}
			} else if !strings.Contains(val, "mlkem768x25519-sha256") {
				// Prepend with '^' (never '+'), keeping classical P-256 fallback intact.
				items := []string{SSHKexHybridPrepend}
				if strings.HasPrefix(val, "^") || strings.HasPrefix(val, "+") {
					items = append(items, strings.TrimLeft(val, "^+"))
				} else {
					items = append(items, val)
				}
				if !strings.Contains(val, "ecdh-sha2-nistp256") {
					items = append(items, "ecdh-sha2-nistp256")
				}
				out = append(out, leadingIndent(m[1])+"# lockshift:ssh-kex-hybrid prepend with '^' (not '+') keeping P-256 fallback"+cr)
				out = append(out, m[1]+strings.Join(items, ",")+cr)
				changed = true
				continue
			}
		}
		out = append(out, line)
	}

	if !changed {
		return content, false, nil
	}
	return joinWithEOL(out, endsNL), true, nil
}

// --- 5. postgres-tls-hybrid ---

var (
	rePGSSLGroups = regexp.MustCompile(`^(\s*)#?\s*ssl_groups\s*=\s*['"]?([^'"#\s]*)['"]?(.*)$`)
	rePGSSLMinVer = regexp.MustCompile(`^(\s*)ssl_min_protocol_version\s*=`)
	rePGSSLOn     = regexp.MustCompile(`^(\s*)ssl\s*=\s*on\b`)
)

func transformPostgres(relPath string, content []byte, stage string) ([]byte, bool, []string) {
	if stage == StageObserve {
		return content, false, []string{"Stage 1 observe: enable log_connections and monitor TLS failures (zero crypto change)."}
	}
	target := TieredGroupsPG
	if stage == StageDisable {
		target = HybridOnlyGroup
	}
	lines, _, endsNL := splitWithEOL(content)
	out := make([]string, 0, len(lines)+2)
	sawSSLGroups := false
	changed := false

	for _, line := range lines {
		body, cr := lineEndingOf(line)
		if m := rePGSSLGroups.FindStringSubmatch(body); m != nil {
			sawSSLGroups = true
			if strings.TrimSpace(line) != m[1]+"ssl_groups = '"+target+"'" {
				out = append(out, m[1]+"# lockshift:postgres-tls-hybrid (PG 18/19 defaults ssl_groups to classical-only!)"+cr)
				out = append(out, m[1]+"ssl_groups = '"+target+"'"+cr)
				changed = true
				continue
			}
		}
		out = append(out, line)
	}

	if !sawSSLGroups {
		inserted := false
		withGUC := make([]string, 0, len(out)+2)
		for _, line := range out {
			body, cr := lineEndingOf(line)
			withGUC = append(withGUC, line)
			if !inserted && (rePGSSLMinVer.MatchString(body) || rePGSSLOn.MatchString(body)) {
				indent := leadingIndent(body)
				withGUC = append(withGUC, indent+"# lockshift:postgres-tls-hybrid (PG 18/19 defaults ssl_groups to classical-only!)"+cr)
				withGUC = append(withGUC, indent+"ssl_groups = '"+target+"'"+cr)
				inserted = true
				changed = true
			}
		}
		if !inserted {
			eol := detectEOL(content)
			cr := ""
			if eol == "\r\n" {
				cr = "\r"
			}
			withGUC = append(withGUC, "# lockshift:postgres-tls-hybrid (PG 18/19 defaults ssl_groups to classical-only!)"+cr)
			withGUC = append(withGUC, "ssl_groups = '"+target+"'"+cr)
			changed = true
		}
		out = withGUC
	}

	if !changed {
		return content, false, nil
	}
	return joinWithEOL(out, endsNL), true, nil
}

// --- 6. haproxy-tls-hybrid ---

var (
	reHAProxyBindCurves   = regexp.MustCompile(`^(\s*ssl-default-bind-curves\s+)(.+)$`)
	reHAProxyServerCurves = regexp.MustCompile(`^(\s*ssl-default-server-curves\s+)(.+)$`)
)

func transformHAProxy(relPath string, content []byte, stage string) ([]byte, bool, []string) {
	if stage == StageObserve {
		return content, false, []string{"Stage 1 observe: append tls=%[ssl_fc_protocol] curve=%[ssl_fc_curve] resumed=%[ssl_fc_is_resumed] to existing frontend log-format."}
	}
	target := TieredGroupsHAProxy
	if stage == StageDisable {
		target = HybridOnlyGroup
	}
	lines, _, endsNL := splitWithEOL(content)
	out := make([]string, 0, len(lines)+3)
	sawServer := false
	changed := false

	for _, line := range lines {
		body, cr := lineEndingOf(line)
		if m := reHAProxyServerCurves.FindStringSubmatch(body); m != nil {
			sawServer = true
			if strings.TrimSpace(m[2]) != target {
				out = append(out, m[1]+target+cr)
				changed = true
				continue
			}
		}
		if m := reHAProxyBindCurves.FindStringSubmatch(body); m != nil {
			if strings.TrimSpace(m[2]) != target {
				indent := leadingIndent(m[1])
				out = append(out, indent+"# lockshift:haproxy-tls-hybrid strict tiered '/' (no '?' or '*')"+cr)
				out = append(out, m[1]+target+cr)
				if !sawServer {
					out = append(out, indent+"ssl-default-server-curves "+target+cr)
					sawServer = true
				}
				changed = true
				continue
			}
		}
		out = append(out, line)
	}

	if !changed {
		return content, false, nil
	}
	return joinWithEOL(out, endsNL), true, nil
}

// --- 7. apache-tls-hybrid ---

var reApacheConfCmd = regexp.MustCompile(`^(\s*)SSLOpenSSLConfCmd\s+(Curves|Groups)\s+(.+)$`)

func transformApache(relPath string, content []byte, stage string) ([]byte, bool, []string) {
	if stage == StageObserve {
		return content, false, []string{"Stage 1 observe: stock Apache mod_ssl cannot log the negotiated TLS 1.3 group; rely on lockshift probe or front-edge telemetry."}
	}
	target := TieredGroups
	if stage == StageDisable {
		target = HybridOnlyGroup
	}
	lines, _, endsNL := splitWithEOL(content)
	out := make([]string, 0, len(lines)+2)
	changed := false

	for _, line := range lines {
		body, cr := lineEndingOf(line)
		if m := reApacheConfCmd.FindStringSubmatch(body); m != nil {
			wantLine := m[1] + "SSLOpenSSLConfCmd Groups " + target
			if body != wantLine {
				out = append(out, m[1]+"# lockshift:apache-tls-hybrid strict tiered '/' (no '?' so typos fail configtest)"+cr)
				out = append(out, wantLine+cr)
				changed = true
				continue
			}
		}
		out = append(out, line)
	}

	if !changed {
		return content, false, nil
	}
	return joinWithEOL(out, endsNL), true, nil
}

// --- 8. node-tls-pqc / node-tls-hybrid ---

var reNodeECDH = regexp.MustCompile(`^(\s*ecdhCurve\s*:\s*)(['"])([^'"]*)(['"])(,?.*)$`)

func transformNodeTLS(relPath string, content []byte, stage string) ([]byte, bool, []string) {
	if stage == StageObserve {
		return content, false, []string{"Stage 1 observe: log tlsSocket.getEphemeralKeyInfo() / negotiated group on Node 24+."}
	}
	target := TieredGroups
	if stage == StageDisable {
		target = HybridOnlyGroup
	}
	lines, _, endsNL := splitWithEOL(content)
	out := make([]string, 0, len(lines)+2)
	changed := false

	for _, line := range lines {
		body, cr := lineEndingOf(line)
		if m := reNodeECDH.FindStringSubmatch(body); m != nil {
			if m[3] != target {
				indent := leadingIndent(m[1])
				out = append(out, indent+"// lockshift:node-tls-pqc strict tiered '/' (requires OpenSSL >= 3.5.6)"+cr)
				out = append(out, m[1]+m[2]+target+m[4]+m[5]+cr)
				changed = true
				continue
			}
		}
		out = append(out, line)
	}

	if !changed {
		return content, false, nil
	}
	return joinWithEOL(out, endsNL), true, nil
}

// --- 9. cloud-aws-alb-cloudfront / aws-elb-tls-policy ---

var (
	reAWSPolicy       = regexp.MustCompile(`^(\s*ssl_policy\s*=\s*)"([^"]*)"(.*)$`)
	reAWSListenerOpen = regexp.MustCompile(`^\s*resource\s+"aws_lb_listener"\s+`)
	reAWSProtocolHTTPS = regexp.MustCompile(`^(\s*)protocol\s*=\s*"HTTPS"`)
)

func transformAWSELB(relPath string, content []byte, stage string) ([]byte, bool, []string) {
	if stage == StageObserve {
		return content, false, []string{"Stage 1 observe: enable ALB connection logs to S3 to inspect tls_protocol and tls_keyexchange."}
	}
	target := AWSELBPolicyPQ
	if stage == StageDisable {
		target = AWSELBPolicyPQOnly
	}
	lines, _, endsNL := splitWithEOL(content)
	out := make([]string, 0, len(lines)+2)
	changed := false
	inListener := false
	sawPolicy := false
	httpsIndent := ""
	insertIdx := -1

	for _, line := range lines {
		body, cr := lineEndingOf(line)
		if reAWSListenerOpen.MatchString(body) {
			inListener = true
			sawPolicy = false
			httpsIndent = ""
			insertIdx = -1
		}
		if inListener && strings.TrimSpace(body) == "}" {
			if !sawPolicy && insertIdx >= 0 {
				indent := httpsIndent
				if indent == "" {
					indent = "  "
				}
				entry := indent + `ssl_policy        = "` + target + `"` + cr
				out = append(out, "")
				copy(out[insertIdx+1:], out[insertIdx:])
				out[insertIdx] = entry
				changed = true
			}
			inListener = false
			out = append(out, line)
			continue
		}
		if m := reAWSPolicy.FindStringSubmatch(body); m != nil {
			sawPolicy = true
			if !strings.Contains(m[2], "-PQ-") || (stage == StageDisable && m[2] != target) {
				out = append(out, m[1]+`"`+target+`"`+m[3]+cr)
				changed = true
				continue
			}
		}
		out = append(out, line)
		if inListener {
			if m := reAWSProtocolHTTPS.FindStringSubmatch(body); m != nil {
				httpsIndent = m[1]
				insertIdx = len(out)
			}
		}
	}

	if !changed {
		return content, false, nil
	}
	return joinWithEOL(out, endsNL), true, nil
}

// --- 10. sql-column-widen ---

var reSQLBinaryCol = regexp.MustCompile(`(?i)\b(VARBINARY|BINARY)\s*\(\s*(\d+)\s*\)`)

func transformSQLWiden(relPath string, content []byte, stage string) ([]byte, bool, []string) {
	if stage == StageObserve {
		return content, false, []string{"Stage 1 observe: audit wrapped key/signature column byte lengths before widening."}
	}
	lines, _, endsNL := splitWithEOL(content)
	out := make([]string, 0, len(lines)+2)
	changed := false

	for _, line := range lines {
		body, cr := lineEndingOf(line)
		// Skip SQL comments.
		if strings.HasPrefix(strings.TrimSpace(body), "--") {
			out = append(out, line)
			continue
		}
		newBody := reSQLBinaryCol.ReplaceAllStringFunc(body, func(match string) string {
			sub := reSQLBinaryCol.FindStringSubmatch(match)
			if len(sub) != 3 {
				return match
			}
			width := 0
			fmt.Sscanf(sub[2], "%d", &width)
			if width > 0 && width < 4096 {
				changed = true
				return "VARBINARY(4096)"
			}
			return match
		})
		if newBody != body {
			out = append(out, newBody+cr)
		} else {
			out = append(out, line)
		}
	}

	if !changed {
		return content, false, nil
	}
	return joinWithEOL(out, endsNL), true, []string{"Widened BINARY/VARBINARY columns < 4096 to VARBINARY(4096) for PQ envelopes/signatures (lockshift:sql-column-widen). Prefer additive *_v2 columns in production zero-downtime migrations."}
}
