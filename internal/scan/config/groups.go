package config

import (
	"strconv"
	"strings"
)

// This file reads TLS/SSH group lists. Every server scanner uses it, so that the same list gets
// the same verdict whatever file it is written in.

// verdict is what one group list means for hybrid key exchange (posture table in 06 §7).
type verdict struct {
	family     string // what the line really gives: the hybrid group, or the first classical one
	posture    string
	confidence string
	note       string
	pqc        bool
	flags      []string
	fromBase   bool // posture was decided by the OpenSSL version of a base image
}

type groupClass int

const (
	groupUnknown groupClass = iota
	groupClassical
	groupPQ
	groupDraft // pre-standard Kyber: not ML-KEM, and no current peer offers it
)

var groupNames = map[string]struct {
	family string
	class  groupClass
}{
	"x25519mlkem768":                     {"X25519MLKEM768", groupPQ},
	"mlkem768x25519-sha256":              {"X25519MLKEM768", groupPQ},
	"secp256r1mlkem768":                  {"SecP256r1MLKEM768", groupPQ},
	"mlkem768nistp256-sha256":            {"SecP256r1MLKEM768", groupPQ},
	"secp384r1mlkem1024":                 {"SecP384r1MLKEM1024", groupPQ},
	"mlkem1024nistp384-sha384":           {"SecP384r1MLKEM1024", groupPQ},
	"mlkem512":                           {"ML-KEM", groupPQ},
	"mlkem768":                           {"ML-KEM", groupPQ},
	"mlkem1024":                          {"ML-KEM", groupPQ},
	"sntrup761x25519-sha512":             {"sntrup761x25519", groupPQ},
	"sntrup761x25519-sha512@openssh.com": {"sntrup761x25519", groupPQ},

	"x25519":                       {"X25519", groupClassical},
	"curve25519":                   {"X25519", groupClassical},
	"curve25519-sha256":            {"X25519", groupClassical},
	"curve25519-sha256@libssh.org": {"X25519", groupClassical},
	"x448":                         {"X448", groupClassical},
	"prime256v1":                   {"P-256", groupClassical},
	"secp256r1":                    {"P-256", groupClassical},
	"p-256":                        {"P-256", groupClassical},
	"p256":                         {"P-256", groupClassical},
	"curvep256":                    {"P-256", groupClassical},
	"nistp256":                     {"P-256", groupClassical},
	"ecp256":                       {"P-256", groupClassical},
	"ecdh-sha2-nistp256":           {"P-256", groupClassical},
	"secp384r1":                    {"P-384", groupClassical},
	"p-384":                        {"P-384", groupClassical},
	"p384":                         {"P-384", groupClassical},
	"curvep384":                    {"P-384", groupClassical},
	"nistp384":                     {"P-384", groupClassical},
	"ecp384":                       {"P-384", groupClassical},
	"ecdh-sha2-nistp384":           {"P-384", groupClassical},
	"secp521r1":                    {"P-521", groupClassical},
	"p-521":                        {"P-521", groupClassical},
	"p521":                         {"P-521", groupClassical},
	"curvep521":                    {"P-521", groupClassical},
	"nistp521":                     {"P-521", groupClassical},
	"ecp521":                       {"P-521", groupClassical},
	"ecdh-sha2-nistp521":           {"P-521", groupClassical},
}

func classifyGroup(tok string) (family string, class groupClass) {
	low := strings.ToLower(strings.Trim(tok, `'"`))
	if g, ok := groupNames[low]; ok {
		return g.family, g.class
	}
	switch {
	case strings.Contains(low, "kyber"):
		return tok, groupDraft
	case strings.HasPrefix(low, "ffdhe"), strings.HasPrefix(low, "modp"), strings.HasPrefix(low, "diffie-hellman-group"):
		return "DH", groupClassical
	case strings.HasPrefix(low, "brainpool"), strings.HasPrefix(low, "secp"), strings.HasPrefix(low, "sect"), strings.HasPrefix(low, "ecdh"):
		return "ECDH", groupClassical
	}
	return "", groupUnknown
}

// isTemplated reports values that are only known after rendering ({{ x }}, ${X}, <%= x %>).
func isTemplated(val string) bool {
	return strings.Contains(val, "{{") || strings.Contains(val, "{%") || strings.Contains(val, "${") || strings.Contains(val, "<%") ||
		strings.HasPrefix(strings.TrimLeft(val, `'" `), "$")
}

// defaultVerdict is the posture of a server that leaves the group list to its OpenSSL.
func defaultVerdict(base string) verdict {
	v := verdict{family: "TLS", posture: "depends", confidence: "medium", note: "no group list: depends on the OpenSSL version in use"}
	if base == "" {
		return v
	}
	v.confidence, v.fromBase = "high", true
	if isOpenSSLBelow35(base) {
		v.posture, v.note = "off-version", "base image OpenSSL "+base+" < 3.5 lacks hybrid ML-KEM"
	} else {
		v.posture, v.note = "on", "base image OpenSSL "+base+" >= 3.5 enables hybrid default"
	}
	return v
}

// judgeOpenSSLGroups reads a list in OpenSSL syntax: ':' joins groups of equal preference,
// '/' starts the next preference tier, '?' ignores an unknown name, '*' asks for a key share,
// '-' takes a group out and DEFAULT stands for the built-in list.
func judgeOpenSSLGroups(val, base string) verdict {
	val = strings.Trim(strings.TrimSpace(val), `'"`)
	if val == "" || strings.EqualFold(val, "auto") {
		return defaultVerdict(base)
	}
	if isTemplated(val) {
		return verdict{family: "TLS", posture: "depends", confidence: "low", note: "the group list comes from a template variable"}
	}

	var classical, pq, draft string
	pqTier, classicalTier, defaultTier := -1, -1, -1
	pqFatal, removedPQ := false, false
	sharesTier := false
	for t, tier := range strings.Split(val, "/") {
		tierPQ, tierClassical := false, false
		for _, raw := range strings.FieldsFunc(tier, func(r rune) bool { return r == ':' || r == ',' || r == ' ' || r == '\t' }) {
			tok := strings.TrimLeft(raw, "?*")
			if name, removed := strings.CutPrefix(tok, "-"); removed {
				if _, c := classifyGroup(name); c == groupPQ {
					removedPQ = true
				}
				continue
			}
			if tok == "DEFAULT" {
				tierClassical = true
				if defaultTier < 0 {
					defaultTier = t
				}
				continue
			}
			fam, class := classifyGroup(tok)
			switch class {
			case groupPQ:
				if pq == "" {
					pq = fam
				}
				tierPQ = true
				if !strings.Contains(raw[:len(raw)-len(tok)], "?") {
					pqFatal = true
				}
			case groupClassical:
				if classical == "" {
					classical = fam
				}
				tierClassical = true
			case groupDraft:
				draft = tok
			}
		}
		if tierPQ && pqTier < 0 {
			pqTier = t
			sharesTier = tierClassical
		}
		if tierClassical && classicalTier < 0 {
			classicalTier = t
		}
	}

	defaultBug := defaultTier >= 0 && (pqTier < 0 || defaultTier <= pqTier) && defaultBugPossible(base)
	if pq == "" {
		if defaultTier >= 0 && !removedPQ {
			v := defaultVerdict(base)
			if defaultBug && v.posture != "off-version" {
				v.flags = append(v.flags, "CFG-OSSL-DEFAULT-BUG")
			}
			return v
		}
		v := verdict{family: classical, posture: "off-explicit", confidence: "high"}
		if v.family == "" {
			v.family = "ECDH"
		}
		if draft != "" {
			v.note = draft + " is pre-standard Kyber, not ML-KEM"
		}
		return v
	}

	if base != "" && isOpenSSLBelow35(base) {
		v := verdict{family: classical, posture: "off-version", confidence: "high", fromBase: true,
			note: "base image OpenSSL " + base + " < 3.5 does not know " + pq}
		if v.family == "" {
			v.family = "TLS"
		}
		if pqFatal {
			v.flags = append(v.flags, "X-GROUPS-FATAL")
			v.note += ", and without '?' the server will not start"
		}
		return v
	}

	v := verdict{family: pq, posture: "on", confidence: "high", pqc: true}
	switch {
	case classicalTier < 0:
		v.flags = append(v.flags, "X-GROUPS-NOFALLBACK")
	case sharesTier:
		v.posture = "on-not-preferred"
		v.flags = append(v.flags, "X-GROUPS-FLAT")
		v.note = "groups joined by ':' have equal preference; put '/' after the hybrid group"
	case classicalTier < pqTier:
		v.posture = "on-not-preferred"
		v.note = "a classical group stands in an earlier tier than the hybrid one"
	}
	if defaultBug {
		v.flags = append(v.flags, "CFG-OSSL-DEFAULT-BUG")
	}
	return v
}

// judgeOrderedGroups reads a plain list in order of preference (Go, BoringSSL, JSSE).
func judgeOrderedGroups(names []string) verdict {
	joined := strings.Join(names, ",")
	if isTemplated(joined) {
		return verdict{family: "TLS", posture: "depends", confidence: "low", note: "the group list comes from a template variable"}
	}
	var classical, pq, draft string
	classicalFirst := false
	for _, n := range names {
		fam, class := classifyGroup(strings.TrimSpace(n))
		switch class {
		case groupPQ:
			if pq == "" {
				pq = fam
				classicalFirst = classical != ""
			}
		case groupClassical:
			if classical == "" {
				classical = fam
			}
		case groupDraft:
			draft = n
		}
	}
	if pq == "" {
		v := verdict{family: classical, posture: "off-explicit", confidence: "high"}
		if v.family == "" {
			v.family = "ECDH"
		}
		if draft != "" {
			v.note = draft + " is pre-standard Kyber, not ML-KEM"
		}
		return v
	}
	v := verdict{family: pq, posture: "on", confidence: "high", pqc: true}
	if classicalFirst {
		v.posture = "on-not-preferred"
		v.note = "a classical group is listed before the hybrid one"
	}
	if classical == "" {
		v.flags = append(v.flags, "X-GROUPS-NOFALLBACK")
	}
	return v
}

// withoutTLS13 corrects a verdict for a scope that switches TLS 1.3 off: hybrid groups exist only there.
func (v verdict) withoutTLS13() verdict {
	if v.pqc || v.posture == "depends" || v.posture == "on" {
		v.pqc = false
		v.posture = "off-protocol"
		v.family = "TLS"
		v.flags = nil
		v.fromBase = false
		v.confidence = "high"
		v.note = "TLS 1.3 is switched off here, so no hybrid group can be used"
	}
	return v
}

// finding turns a verdict into a finding; prefix is the rule family (CFG-NGINX, CFG-APACHE, ...).
func (v verdict) finding(prefix, directive, scope string, line int, evidence string) Finding {
	rule := prefix + "-GROUPS-OFF"
	if v.pqc {
		rule = prefix + "-GROUPS-ON"
	} else if v.posture == "depends" || v.posture == "on" {
		rule = prefix + "-GROUPS-DEFAULT"
	}
	return Finding{
		RuleID: rule, Kind: "protocol-config", Family: v.family, Name: directive, Directive: directive,
		Scope: scope, Posture: v.posture, Confidence: v.confidence, PQC: v.pqc, Flags: v.flags,
		Line: line, Evidence: trimLine(evidence), Note: v.note, FromBase: v.fromBase,
	}
}

// defaultBugPossible: CVE-2026-2673 affects OpenSSL 3.5.0-3.5.5 and 3.6.0-3.6.1.
func defaultBugPossible(base string) bool {
	if base == "" {
		return true
	}
	p := strings.Split(base, ".")
	if len(p) < 2 || p[0] != "3" || (p[1] != "5" && p[1] != "6") {
		return false
	}
	if len(p) < 3 {
		return true // series known, patch level not
	}
	patch, err := strconv.Atoi(p[2])
	return err != nil || (p[1] == "5" && patch <= 5) || (p[1] == "6" && patch <= 1)
}

func isOpenSSLBelow35(ver string) bool {
	p := strings.Split(ver, ".")
	major, err := strconv.Atoi(p[0])
	if err != nil {
		return false
	}
	minor := 0
	if len(p) > 1 {
		minor, _ = strconv.Atoi(p[1])
	}
	return major < 3 || (major == 3 && minor < 5)
}

// allowsStaticRSA reports an OpenSSL cipher string that names a suite with RSA key transport
// (AES128-SHA, kRSA, ...): no forward secrecy, so one key opens all recorded traffic.
// Aliases such as HIGH are not judged, because what they contain depends on the library.
func allowsStaticRSA(ciphers string) bool {
	found := false
	for _, tok := range strings.FieldsFunc(strings.Trim(ciphers, `'"`), func(r rune) bool { return r == ':' || r == ',' || r == ' ' || r == '\t' }) {
		up := strings.ToUpper(tok)
		if up == "!KRSA" || up == "!RSA" || up == "-KRSA" || up == "-RSA" {
			return false
		}
		if strings.ContainsAny(tok[:1], "!-@") {
			continue
		}
		up = strings.TrimPrefix(up, "+")
		if up == "KRSA" || up == "RSA" || strings.HasPrefix(up, "KRSA+") || strings.HasPrefix(up, "RSA+") {
			found = true
			continue
		}
		for _, p := range []string{"AES128-", "AES256-", "DES-", "RC4-", "CAMELLIA128-", "CAMELLIA256-", "SEED-", "IDEA-", "NULL-", "ARIA128-", "ARIA256-"} {
			if strings.HasPrefix(up, p) {
				found = true
			}
		}
	}
	return found
}

// Verdict is the reading of a group list that stands in another kind of file (Kubernetes, Terraform).
type Verdict struct {
	Family, Posture, Confidence, Note string
	PQC                               bool
	Flags                             []string
}

// JudgeOpenSSLGroups reads a group list that is handed to OpenSSL, such as ingress-nginx's
// ssl-ecdh-curve.
func JudgeOpenSSLGroups(val string) Verdict {
	v := judgeOpenSSLGroups(val, "")
	return Verdict{v.family, v.posture, v.confidence, v.note, v.pqc, v.flags}
}
