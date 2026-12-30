package rehearse

import (
	"path"
	"regexp"
	"strconv"
	"strings"
)

// groupDirectives lists the settings that carry a TLS key-exchange group list in the
// server and runtime files Lockshift writes patches for. The first group is the list.
var groupDirectives = []struct {
	name string
	re   *regexp.Regexp
}{
	{"ssl_groups", regexp.MustCompile(`(?im)^[ \t]*ssl_groups\s*=?\s*['"]?([^'"#;\n]+)`)},
	{"ssl_ecdh_curve", regexp.MustCompile(`(?im)(?:^|[{;])[ \t]*ssl_ecdh_curve\s*=?\s*['"]?([^'"#;\n]+)`)},
	{"SSLOpenSSLConfCmd", regexp.MustCompile(`(?im)^[ \t]*SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+['"]?([^'"#\s]+)`)},
	{"ssl-default-bind-curves", regexp.MustCompile(`(?im)^[ \t]*ssl-default-bind-curves\s+(\S+)`)},
	{"bind curves", regexp.MustCompile(`(?im)^[ \t]*bind\s[^#\n]*\scurves\s+(\S+)`)},
	{"ssl_curve_list", regexp.MustCompile(`(?im)^[ \t]*ssl_curve_list\s*=\s*([^#\n]+)`)},
	{"tls_eecdh_auto_curves", regexp.MustCompile(`(?im)^[ \t]*tls_eecdh_auto_curves\s*=\s*([^#\n]+)`)},
	{"Groups", regexp.MustCompile(`(?im)^[ \t]*(?:Groups|Curves)\s*=\s*([^#\n]+)`)},
	{"ecdhCurve", regexp.MustCompile(`\becdhCurve\s*:\s*['"\x60]([^'"\x60\n]+)`)},
}

var (
	goCurvePrefsRE = regexp.MustCompile(`(?s)CurvePreferences\s*:\s*\[\]tls\.CurveID\s*\{([^}]*)\}`)
	goModGoLineRE  = regexp.MustCompile(`(?m)^go\s+1\.(\d+)`)
	goMLKEMOffRE   = regexp.MustCompile(`tlsmlkem\s*=\s*0`)
)

// ApplyGroupConfig reads the key-exchange groups that a config file sets into cfg, and
// notes in cfg.GroupSource where they came from. Without such a setting cfg stays as it
// is, so a caller can tell a rehearsed configuration from an assumed one. When several
// files of one step set groups, the weakest counts: a rehearsal must not look better
// than the worst server.
func ApplyGroupConfig(cfg *ServerConfig, text, file string) {
	base := path.Base(strings.ReplaceAll(file, "\\", "/"))
	set := func(mode GroupMode, source string) {
		if cfg.GroupSource != "" && cfg.GroupSource != "go.mod" && modeStrength(cfg.GroupMode) <= modeStrength(mode) {
			return
		}
		cfg.GroupMode, cfg.GroupSource = mode, source
	}
	if base == "go.mod" {
		m := goModGoLineRE.FindStringSubmatch(text)
		if m == nil || cfg.GroupSource != "" {
			return // an explicit list in code overrides the go line
		}
		minor, _ := strconv.Atoi(m[1])
		mode := GroupModeClassicalOnly
		if minor >= 24 && !goMLKEMOffRE.MatchString(text) {
			mode = GroupModeHybridPreferred
		}
		set(mode, "go.mod")
		return
	}
	for _, m := range goCurvePrefsRE.FindAllStringSubmatch(text, -1) {
		// Go ignores the order and asks for the hybrid group whenever both sides know it.
		ids := strings.FieldsFunc(strings.ReplaceAll(m[1], "tls.", ""), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
		mode := groupListMode(strings.Join(ids, "/"))
		if mode == GroupModeHybridSupported {
			mode = GroupModeHybridPreferred
		}
		set(mode, "CurvePreferences in "+base)
	}
	for _, d := range groupDirectives {
		for _, m := range d.re.FindAllStringSubmatch(text, -1) {
			list := strings.Trim(strings.TrimSpace(m[1]), `"'`)
			if list == "" || strings.HasPrefix(list, "$") || strings.EqualFold(list, "auto") || strings.Contains(strings.ToUpper(list), "DEFAULT") {
				continue // what the library's own default means depends on its version
			}
			set(groupListMode(list), d.name+" in "+base)
		}
		if d.name == "ssl_groups" && strings.HasPrefix(cfg.GroupSource, d.name) {
			return // PostgreSQL 18+: ssl_groups replaces the older ssl_ecdh_curve line
		}
	}
}

// groupListMode classifies an OpenSSL-style list: '/' separates preference tiers, ':'
// (or a space in Postfix) separates groups of equal rank within a tier.
func groupListMode(list string) GroupMode {
	tiers := strings.Split(list, "/")
	var tierGroups [][]string
	total := 0
	for _, t := range tiers {
		gs := strings.FieldsFunc(t, func(r rune) bool { return r == ':' || r == ' ' || r == ',' || r == '\t' })
		for i := range gs {
			gs[i] = strings.ToUpper(strings.TrimLeft(gs[i], "?*-"))
		}
		if len(gs) > 0 {
			tierGroups = append(tierGroups, gs)
			total += len(gs)
		}
	}
	hybridTier, classicalTier := -1, -1
	for i, gs := range tierGroups {
		for _, g := range gs {
			if g == "X25519MLKEM768" || g == "4588" || g == "0X11EC" {
				if hybridTier < 0 {
					hybridTier = i
				}
			} else if !strings.Contains(g, "MLKEM") && classicalTier < 0 {
				classicalTier = i
			}
		}
	}
	switch {
	case hybridTier >= 0 && classicalTier < 0:
		return GroupModeHybridOnly
	case hybridTier >= 0 && hybridTier < classicalTier:
		return GroupModeHybridPreferred
	case hybridTier >= 0:
		return GroupModeHybridSupported
	case total == 1 && (tierGroups[0][0] == "SECP384R1MLKEM1024" || tierGroups[0][0] == "4589"):
		return GroupModeCNSAHybrid
	case total == 1 && (tierGroups[0][0] == "MLKEM1024" || tierGroups[0][0] == "514"):
		return GroupModeCNSAPure
	}
	return GroupModeClassicalOnly
}

func modeStrength(m GroupMode) int {
	switch m {
	case GroupModeClassicalOnly:
		return 0
	case GroupModeHybridSupported:
		return 1
	case GroupModeHybridPreferred:
		return 2
	default:
		return 3
	}
}

// tlsLabGap says what the TLS lab cannot show for a recipe, or "" when a TLS 1.3
// handshake is what the recipe changes.
func tlsLabGap(recipe string) string {
	switch {
	case recipe == "" || strings.Contains(recipe, "tls") || strings.HasPrefix(recipe, "openssl-") ||
		strings.HasPrefix(recipe, "cloud-") || strings.HasPrefix(recipe, "k8s-") || strings.HasPrefix(recipe, "mesh-") ||
		strings.HasPrefix(recipe, "terraform-") || recipe == "mail-starttls-dovecot":
		return ""
	case strings.HasPrefix(recipe, "ssh-"):
		return "SSH was not rehearsed: this lab runs TLS handshakes only; check with sshd -t and a second open session before you reload"
	case strings.HasPrefix(recipe, "vpn-"):
		return "the VPN was not rehearsed: this lab runs TLS handshakes only; try the change on one tunnel first"
	case strings.HasPrefix(recipe, "jwt-"), strings.HasPrefix(recipe, "data-"), strings.HasPrefix(recipe, "sql-"), strings.HasPrefix(recipe, "go-app-"):
		return "only size limits were checked for this step; the TLS handshakes below say nothing about stored data, tokens or application code"
	default:
		return "this step was not rehearsed: this lab runs TLS handshakes only, which say nothing about signatures, keys or certificates outside TLS"
	}
}
