package config

import (
	"path"
	"strings"
)

// textLine is one logical line: continuations joined, trailing comment removed.
type textLine struct {
	text string
	num  int // 1-based line where it starts
}

// logicalLines splits src into directives lines. '#' starts a comment at the beginning of a line
// and, with inline set, after white space outside quotes. With cont set, a trailing backslash
// joins the next line.
func logicalLines(src string, inline, cont bool) []textLine {
	var out []textLine
	raw := strings.Split(src, "\n")
	for i := 0; i < len(raw); i++ {
		num := i + 1
		s := strings.TrimSpace(raw[i])
		for cont && strings.HasSuffix(s, "\\") && !strings.HasPrefix(s, "#") && i+1 < len(raw) {
			i++
			s = strings.TrimSpace(strings.TrimSuffix(s, "\\")) + " " + strings.TrimSpace(raw[i])
		}
		if s == "" || s[0] == '#' || s[0] == ';' {
			continue
		}
		if inline {
			s = cutInlineComment(s)
		}
		if s != "" {
			out = append(out, textLine{s, num})
		}
	}
	return out
}

func cutInlineComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t'):
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

// cutSetting splits "name = value", "name value" and "name=value".
func cutSetting(s string) (name, value string) {
	i := strings.IndexAny(s, "= \t")
	if i < 0 {
		return s, ""
	}
	value = strings.TrimSpace(s[i:])
	value = strings.TrimSpace(strings.TrimPrefix(value, "="))
	return s[:i], unquote(value)
}

func unquote(s string) string { return strings.Trim(strings.TrimSpace(s), `'"`) }

func protocolFinding(rule, directive, scope string, l textLine) Finding {
	return Finding{RuleID: rule, Kind: "protocol-config", Family: "TLS", Name: directive, Directive: directive, Scope: scope,
		Posture: "off-protocol", Confidence: "high", Line: l.num, Evidence: trimLine(l.text)}
}

func scanApache(src, base string) []Finding {
	type scope struct {
		name             string
		sslOn, tls13     bool
		sslLine          textLine
		groups, declared bool
	}
	var out []Finding
	var pending []int // group findings of the current scope, corrected once its protocols are known
	server := &scope{name: "default", tls13: true}
	cur := server
	closeScope := func() {
		for _, i := range pending {
			if !cur.tls13 {
				v := verdict{family: out[i].Family, posture: out[i].Posture, pqc: out[i].PQC}.withoutTLS13()
				l := textLine{out[i].Evidence, out[i].Line}
				out[i] = v.finding("CFG-APACHE", "SSLOpenSSLConfCmd", cur.name, l.num, l.text)
			}
		}
		pending = nil
		if cur.sslOn && !cur.groups && !server.groups && cur.tls13 {
			out = append(out, defaultVerdict(base).finding("CFG-APACHE", "SSLOpenSSLConfCmd Groups (default)", cur.name, cur.sslLine.num, cur.sslLine.text))
		}
	}
	for _, l := range logicalLines(src, false, true) {
		name, val := cutSetting(l.text)
		switch strings.ToLower(name) {
		case "<virtualhost":
			closeScope()
			cur = &scope{name: "vhost[" + strings.TrimSuffix(val, ">") + "]", tls13: server.tls13}
		case "</virtualhost>":
			closeScope()
			cur = server
			cur.sslOn = false
		case "servername":
			if cur != server {
				cur.name = "vhost[" + val + "]"
			}
		case "sslengine":
			if strings.EqualFold(val, "on") {
				cur.sslOn, cur.sslLine = true, l
			}
		case "sslopensslconfcmd":
			cmd, list := cutSetting(val)
			if !strings.EqualFold(cmd, "Groups") && !strings.EqualFold(cmd, "Curves") && !strings.EqualFold(cmd, "ECDHParameters") {
				continue
			}
			cur.groups = true
			pending = append(pending, len(out))
			out = append(out, judgeOpenSSLGroups(list, base).finding("CFG-APACHE", "SSLOpenSSLConfCmd", cur.name, l.num, l.text))
		case "sslprotocol", "sslproxyprotocol":
			on := apacheProtocols(val)
			if !on["tlsv1.3"] {
				out = append(out, protocolFinding("CFG-APACHE-MAX12", name, cur.name, l))
			}
			if strings.EqualFold(name, "SSLProtocol") {
				cur.tls13 = on["tlsv1.3"]
			}
			if on["sslv2"] || on["sslv3"] || on["tlsv1"] || on["tlsv1.1"] {
				f := protocolFinding("CFG-APACHE-OLD-WEAK", name, cur.name, l)
				f.Broken = true
				if on["tlsv1.3"] {
					f.Posture = "n/a"
				}
				out = append(out, f)
			}
		case "sslciphersuite", "sslproxyciphersuite":
			if allowsStaticRSA(val) {
				out = append(out, Finding{RuleID: "CFG-APACHE-RSAKT", Kind: "protocol-config", Family: "RSA", Name: name + " allows static RSA (no forward secrecy)",
					Directive: name, Scope: cur.name, Posture: "off-explicit", Weak: true, Confidence: "high", Line: l.num, Evidence: trimLine(l.text)})
			}
		}
	}
	closeScope()
	return out
}

// apacheProtocols evaluates SSLProtocol from left to right the way mod_ssl does: "+x" adds, "-x"
// removes, and a bare name replaces everything before it ("TLSv1.2 TLSv1.3" leaves only 1.3).
func apacheProtocols(val string) map[string]bool {
	on := map[string]bool{}
	for _, tok := range strings.Fields(strings.ToLower(val)) {
		name := strings.TrimLeft(tok, "+-")
		names := []string{name}
		if name == "all" { // SSLv3 is not compiled into any current OpenSSL
			names = []string{"tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"}
		}
		if tok[0] != '+' && tok[0] != '-' {
			clear(on)
		}
		for _, n := range names {
			on[n] = tok[0] != '-'
		}
	}
	return on
}

func scanHAProxy(src, base string) []Finding {
	var out []Finding
	section := "default"
	bindOff13 := false // ssl-default-bind-options switches TLS 1.3 off for every bind line
	bindGroups := false
	limits12 := func(fields []string) bool {
		for i, f := range fields {
			if f == "no-tlsv13" || f == "force-tlsv12" || f == "force-tlsv11" || f == "force-tlsv10" {
				return true
			}
			if f == "ssl-max-ver" && i+1 < len(fields) && fields[i+1] != "TLSv1.3" {
				return true
			}
		}
		return false
	}
	for _, l := range logicalLines(src, true, true) {
		fields := strings.Fields(l.text)
		switch fields[0] {
		case "global", "defaults", "frontend", "backend", "listen", "crt-store", "peers", "resolvers", "userlist":
			section = strings.Join(fields[:min(len(fields), 2)], " ")
			continue
		case "ssl-default-bind-curves", "ssl-default-server-curves":
			bindGroups = bindGroups || fields[0] == "ssl-default-bind-curves"
			v := judgeOpenSSLGroups(strings.Join(fields[1:], " "), base)
			out = append(out, v.finding("CFG-HAPROXY", fields[0], section, l.num, l.text))
			continue
		case "ssl-default-bind-options", "ssl-default-server-options":
			if limits12(fields) {
				bindOff13 = bindOff13 || fields[0] == "ssl-default-bind-options"
				out = append(out, protocolFinding("CFG-HAPROXY-MAX12", fields[0], section, l))
			}
			continue
		case "ssl-default-bind-ciphers", "ssl-default-server-ciphers":
			if allowsStaticRSA(strings.Join(fields[1:], ":")) {
				out = append(out, Finding{RuleID: "CFG-HAPROXY-RSAKT", Kind: "protocol-config", Family: "RSA", Name: fields[0] + " allows static RSA (no forward secrecy)",
					Directive: fields[0], Scope: section, Posture: "off-explicit", Weak: true, Confidence: "high", Line: l.num, Evidence: trimLine(l.text)})
			}
			continue
		case "bind", "server", "default-server":
		default:
			continue
		}
		ssl := false
		list, hasList := "", false
		for i, f := range fields {
			ssl = ssl || f == "ssl"
			if (f == "curves" || f == "ecdhe") && i+1 < len(fields) && !hasList {
				list, hasList = fields[i+1], true
			}
		}
		off13 := limits12(fields)
		switch {
		case hasList:
			v := judgeOpenSSLGroups(list, base)
			if off13 || (fields[0] == "bind" && bindOff13) {
				v = v.withoutTLS13()
			}
			out = append(out, v.finding("CFG-HAPROXY", fields[0]+" curves", section, l.num, l.text))
		case off13:
			out = append(out, protocolFinding("CFG-HAPROXY-MAX12", fields[0], section, l))
		case fields[0] == "bind" && ssl && !bindGroups && !bindOff13:
			out = append(out, defaultVerdict(base).finding("CFG-HAPROXY", "bind curves (default)", section, l.num, l.text))
		}
	}
	if bindOff13 { // ssl-default-bind-curves may stand before or after the option
		for i, f := range out {
			if f.Directive == "ssl-default-bind-curves" {
				v := verdict{posture: f.Posture, pqc: f.PQC, family: f.Family, confidence: f.Confidence}.withoutTLS13()
				out[i] = v.finding("CFG-HAPROXY", f.Directive, f.Scope, f.Line, f.Evidence)
			}
		}
	}
	return out
}

func scanCaddy(src string) []Finding {
	var out []Finding
	site := "default"
	depth := 0
	for _, l := range logicalLines(src, true, true) {
		fields := strings.Fields(l.text)
		if depth == 0 && strings.HasSuffix(l.text, "{") && len(fields) > 1 {
			site = strings.TrimSuffix(fields[0], ",")
		}
		depth += strings.Count(l.text, "{") - strings.Count(l.text, "}")
		switch fields[0] {
		case "curves":
			out = append(out, judgeUnordered(fields[1:]).finding("CFG-CADDY", "curves", site, l.num, l.text))
		case "protocols":
			if len(fields) == 3 && fields[2] == "tls1.2" {
				out = append(out, protocolFinding("CFG-CADDY-MAX12", "protocols", site, l))
			}
		}
	}
	return out
}

// judgeUnordered is for Go servers (Caddy, Traefik): crypto/tls uses its own order of preference
// and takes the list only as "allowed", so a classical name in front changes nothing.
func judgeUnordered(names []string) verdict {
	v := judgeOrderedGroups(names)
	if v.posture == "on-not-preferred" {
		v.posture, v.note = "on", ""
	}
	return v
}

// yamlList reads the list that belongs to the key on line i of a YAML, JSON or TOML file:
// inline ([a, b], also over several lines) or as "- item" lines below it.
func yamlList(lines []string, i int) []string {
	strip := func(s string) string { return cutInlineComment(strings.TrimSpace(s)) }
	clean := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune("[]{}, \t\"'", r) })
	}
	_, val, _ := strings.Cut(strip(lines[i]), ":")
	if !strings.Contains(lines[i], ":") {
		_, val, _ = strings.Cut(strip(lines[i]), "=")
	}
	if val = strings.TrimSpace(val); val != "" {
		if strings.Contains(val, "{{") {
			return []string{val}
		}
		for j := i + 1; strings.HasPrefix(val, "[") && !strings.Contains(val, "]") && j < len(lines); j++ {
			val += " " + strip(lines[j])
		}
		val, _, _ = strings.Cut(val, "]")
		return clean(val)
	}
	var items []string
	for j := i + 1; j < len(lines); j++ {
		s := strip(lines[j])
		if s == "" {
			continue
		}
		if s[0] == '[' && len(items) == 0 { // JSON with the bracket on its own line
			for ; j < len(lines); j++ {
				items = append(items, clean(strip(lines[j]))...)
				if strings.Contains(lines[j], "]") {
					break
				}
			}
			return items
		}
		if !strings.HasPrefix(s, "-") {
			break
		}
		items = append(items, clean(strings.TrimPrefix(s, "-"))...)
	}
	return items
}

// scanYAMLGroups covers Traefik (curvePreferences) and Envoy/Istio (ecdh_curves).
func scanYAMLGroups(src, prefix string, keys []string, maxKey string, judge func([]string) verdict) []Finding {
	var out []Finding
	lines := strings.Split(src, "\n")
	max12 := false
	for i, raw := range lines {
		line := cutInlineComment(strings.TrimSpace(raw))
		name := strings.Trim(strings.TrimLeft(line, "- "), `"'`)
		if j := strings.IndexAny(name, ":= \"'"); j >= 0 {
			name = name[:j]
		}
		if name == maxKey && (strings.Contains(line, "TLS12") || strings.Contains(line, "TLSv1_2")) {
			max12 = true
			out = append(out, protocolFinding(prefix+"-MAX12", maxKey, "default", textLine{line, i + 1}))
		}
		for _, k := range keys {
			if name == k {
				out = append(out, judge(yamlList(lines, i)).finding(prefix, k, "default", i+1, line))
			}
		}
	}
	if max12 && len(out) == 2 { // one list and one limit: they belong together
		for i, f := range out {
			if f.PQC {
				v := verdict{posture: f.Posture, pqc: true}.withoutTLS13()
				out[i] = v.finding(prefix, f.Directive, f.Scope, f.Line, f.Evidence)
			}
		}
	}
	return out
}

// sshDefaultPQ are the hybrid names in the default list of OpenSSH 9.0 and later.
var sshDefaultPQ = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}

// scanSSHConfig reads sshd_config / ssh_config. In both, the first value for a keyword wins, and
// '+', '-' and '^' change the built-in list instead of replacing it.
func scanSSHConfig(cfgType, src string) []Finding {
	var out []Finding
	prefix := "CFG-SSHD"
	if cfgType == "ssh" {
		prefix = "CFG-SSH"
	}
	scope := "default"
	seen := map[string]bool{}
	for _, l := range logicalLines(src, true, false) {
		name, val := cutSetting(l.text)
		key := strings.ToLower(name)
		if key == "match" || key == "host" {
			scope = key + "[" + val + "]"
			continue
		}
		switch key {
		case "pubkeyacceptedkeytypes":
			key = "pubkeyacceptedalgorithms"
		case "hostbasedacceptedkeytypes", "hostbasedkeytypes":
			key = "hostbasedacceptedalgorithms"
		}
		if val == "" || seen[scope+"\x00"+key] {
			continue
		}
		seen[scope+"\x00"+key] = true

		mode := byte(0)
		if strings.IndexByte("+-^", val[0]) >= 0 {
			mode, val = val[0], val[1:]
		}
		algs := strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == ' ' })
		switch key {
		case "kexalgorithms":
			v, ok := judgeSSHKex(cfgType, mode, algs)
			if ok {
				out = append(out, v.finding(prefix, "KexAlgorithms", scope, l.num, l.text))
			}
			if mode == '-' {
				continue
			}
			for _, a := range algs {
				if strings.HasPrefix(a, "diffie-hellman-group") && strings.HasSuffix(a, "-sha1") {
					f := Finding{RuleID: prefix + "-KEX-SHA1-WEAK", Kind: "protocol-config", Family: "DH", Name: "KexAlgorithms allows " + a,
						Directive: "KexAlgorithms", Scope: scope, Posture: "n/a", Broken: true, Confidence: "high", Line: l.num, Evidence: trimLine(l.text)}
					out = append(out, f)
					break
				}
			}
		case "hostkeyalgorithms", "pubkeyacceptedalgorithms", "hostbasedacceptedalgorithms", "casignaturealgorithms":
			// `ssh-rsa` in a signature algorithm list is RSA with SHA-1, broken today (06 §3).
			for _, a := range algs {
				if mode != '-' && (a == "ssh-rsa" || strings.HasPrefix(a, "ssh-rsa-cert-v01")) {
					out = append(out, Finding{RuleID: prefix + "-SIG-SHA1-WEAK", Kind: "protocol-config", Family: "RSA", Name: name + " allows ssh-rsa (RSA with SHA-1)",
						Directive: name, Scope: scope, Posture: "off-explicit", Broken: true, Confidence: "high", Line: l.num, Evidence: trimLine(l.text)})
					break
				}
			}
		}
	}
	return out
}

func judgeSSHKex(cfgType string, mode byte, algs []string) (verdict, bool) {
	v := judgeOrderedGroups(algs)
	builtIn := verdict{family: "SSH", posture: "depends", confidence: "medium",
		note: "changes the built-in list: hybrid is in it from OpenSSH 9.0, preferred by default from 9.9 or 10.0; run ssh -Q kex and ssh -V"}
	switch mode {
	case 0:
		if cfgType == "sshd" && v.posture == "on-not-preferred" { // RFC 4253: the client's order decides
			v.posture, v.note = "on", ""
		}
		return v, true
	case '-':
		left := 0
		for _, name := range sshDefaultPQ {
			removed := false
			for _, pat := range algs {
				if ok, err := path.Match(pat, name); err == nil && ok {
					removed = true
				}
			}
			if !removed {
				left++
			}
		}
		switch left {
		case len(sshDefaultPQ):
			return verdict{}, false // hybrid untouched: nothing to report
		case 0:
			return verdict{family: "X25519", posture: "off-explicit", confidence: "high", note: "takes every hybrid name out of the built-in list"}, true
		}
		return builtIn, true
	}
	if !v.pqc { // '+' or '^' with classical names only: the built-in hybrid names stay
		if mode == '^' && cfgType == "ssh" {
			builtIn.note = "puts a classical algorithm in front of the built-in list; " + builtIn.note
		}
		return builtIn, true
	}
	v.flags = nil // the built-in classical names are the fallback
	if mode == '+' && cfgType == "ssh" {
		return builtIn, true
	}
	return v, true
}

// scanPostfix reads main.cf: a line that starts with white space continues the one before it, and
// '#' is a comment only at the start of a line. The last value for a name wins.
func scanPostfix(src, base string) []Finding {
	params := map[string]textLine{}
	var order []string
	last := ""
	for i, raw := range strings.Split(src, "\n") {
		t := strings.TrimSpace(raw)
		if t == "" || t[0] == '#' {
			continue
		}
		if (raw[0] == ' ' || raw[0] == '\t') && last != "" {
			l := params[last]
			l.text += " " + t
			params[last] = l
			continue
		}
		name, _, ok := strings.Cut(t, "=")
		if !ok {
			last = ""
			continue
		}
		last = strings.TrimSpace(name)
		if _, dup := params[last]; !dup {
			order = append(order, last)
		}
		params[last] = textLine{t, i + 1}
	}
	value := func(name string) string {
		_, v, _ := strings.Cut(params[name].text, "=")
		return strings.TrimSpace(v)
	}

	var out []Finding
	grade := strings.ToLower(value("smtpd_tls_eecdh_grade"))
	for _, name := range order {
		l, val := params[name], value(name)
		switch name {
		case "tls_eecdh_auto_curves":
			if grade == "strong" || grade == "ultra" || grade == "none" {
				continue // not in use
			}
			out = append(out, judgeOpenSSLGroups(val, base).finding("CFG-POSTFIX", name, "default", l.num, l.text))
		case "tls_eecdh_strong_curve", "tls_eecdh_ultra_curve":
			if grade == "auto" || (grade != "" && !strings.Contains(name, grade)) {
				continue
			}
			out = append(out, judgeOpenSSLGroups(val, base).finding("CFG-POSTFIX", name, "default", l.num, l.text))
		case "smtpd_tls_eecdh_grade":
			if (grade != "strong" && grade != "ultra") || params["tls_eecdh_"+grade+"_curve"].num > 0 {
				continue
			}
			v := verdict{family: "P-256", posture: "off-explicit", confidence: "high", note: "pins a single classical curve"}
			if grade == "ultra" {
				v.family = "P-384"
			}
			out = append(out, v.finding("CFG-POSTFIX", name, "default", l.num, l.text))
		case "smtpd_tls_protocols", "smtpd_tls_mandatory_protocols", "smtp_tls_protocols", "smtp_tls_mandatory_protocols":
			if postfixWithout13(val) {
				out = append(out, protocolFinding("CFG-POSTFIX-MAX12", name, "default", l))
			}
		}
	}
	return out
}

// postfixWithout13 reads "!SSLv3, !TLSv1.3", ">=TLSv1, <=TLSv1.2" and plain inclusion lists.
func postfixWithout13(val string) bool {
	include, has13 := false, false
	for _, tok := range strings.FieldsFunc(strings.ToLower(val), func(r rune) bool { return r == ',' || r == ' ' || r == ':' || r == '\t' }) {
		switch {
		case tok == "!tlsv1.3":
			return true
		case strings.HasPrefix(tok, "<="):
			if tok != "<=tlsv1.3" {
				return true
			}
		case strings.HasPrefix(tok, "!"), strings.HasPrefix(tok, ">="), strings.HasPrefix(tok, "$"):
		default:
			include = true
			has13 = has13 || tok == "tlsv1.3"
		}
	}
	return include && !has13
}

func scanDovecot(src, base string) []Finding {
	var out []Finding
	for _, l := range logicalLines(src, true, false) {
		if name, val := cutSetting(l.text); name == "ssl_curve_list" {
			out = append(out, judgeOpenSSLGroups(val, base).finding("CFG-DOVECOT", name, "default", l.num, l.text))
		}
	}
	return out
}

// scanPostgres reads postgresql.conf: '=' is optional, names ignore case, '#' starts a comment
// anywhere outside quotes and the last value wins. Without a group list PostgreSQL does not use
// the OpenSSL default: 18 sets X25519:prime256v1 and 17 and older prime256v1.
func scanPostgres(src, base string) []Finding {
	set := map[string]textLine{}
	for _, l := range logicalLines(src, true, false) {
		name, _ := cutSetting(cutPGComment(l.text))
		set[strings.ToLower(name)] = textLine{cutPGComment(l.text), l.num}
	}
	value := func(name string) string {
		_, v := cutSetting(set[name].text)
		return v
	}
	ssl := strings.ToLower(value("ssl"))
	if set["ssl"].num > 0 && (ssl == "off" || ssl == "false" || ssl == "no" || ssl == "0") {
		return nil
	}
	sslOn := ssl == "on" || ssl == "true" || ssl == "yes" || ssl == "1"
	max13 := value("ssl_max_protocol_version")
	off13 := max13 != "" && !strings.EqualFold(max13, "TLSv1.3")

	var out []Finding
	if off13 {
		out = append(out, protocolFinding("CFG-PG-MAX12", "ssl_max_protocol_version", "default", set["ssl_max_protocol_version"]))
	}
	name := "ssl_groups"
	if old := set["ssl_ecdh_curve"]; old.num > set[name].num { // 18 takes the old name as an alias
		name = "ssl_ecdh_curve"
	}
	l, given := set[name]
	switch {
	case given && value(name) != "":
		v := judgeOpenSSLGroups(value(name), base)
		if name == "ssl_ecdh_curve" && v.pqc && set["ssl_groups"].num == 0 && set["ssl_tls13_ciphers"].num == 0 {
			v = verdict{family: v.family, posture: "depends", confidence: "medium",
				note: "PostgreSQL 18 reads this as ssl_groups; 17 and older accept one curve OpenSSL knows as an EC curve and fail to start TLS with this value"}
		}
		if off13 {
			v = v.withoutTLS13()
		}
		out = append(out, v.finding("CFG-PG", name, "default", l.num, l.text))
	case sslOn:
		out = append(out, Finding{
			RuleID: "CFG-PG-GROUPS-DEFAULT-OFF", Kind: "protocol-config", Family: "TLS",
			Name: "PostgreSQL ssl=on without ssl_groups defaults to classical only", Directive: "ssl_groups (missing)",
			Posture: "off-explicit", Confidence: "high", Line: set["ssl"].num, Evidence: trimLine(set["ssl"].text),
			Note: "PostgreSQL 18 defaults to X25519:prime256v1 even on OpenSSL 3.5",
		})
	}
	return out
}

// cutPGComment also cuts a '#' that follows the value without a space ("ssl = on# note").
func cutPGComment(s string) string {
	quoted := false
	for i := 0; i < len(s); i++ {
		if s[i] == '\'' {
			quoted = !quoted
		} else if s[i] == '#' && !quoted {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

func scanMySQL(src, base string) []Finding {
	var out []Finding
	section := "default"
	for _, l := range logicalLines(src, true, false) {
		if strings.HasPrefix(l.text, "[") {
			section = strings.Trim(l.text, "[]")
			continue
		}
		name, val := cutSetting(l.text)
		name = strings.TrimPrefix(strings.ReplaceAll(name, "-", "_"), "loose_")
		switch {
		case strings.HasSuffix(name, "tls_kex"):
			out = append(out, judgeOpenSSLGroups(val, base).finding("CFG-MYSQL", name, section, l.num, l.text))
		case (name == "tls_version" || name == "admin_tls_version") && val != "" && !strings.Contains(strings.ToLower(val), "tlsv1.3"):
			out = append(out, protocolFinding("CFG-MYSQL-MAX12", name, section, l))
		}
	}
	return out
}

func scanOpenSSLCnf(src, base string) []Finding {
	var out []Finding
	section := "default"
	for _, l := range logicalLines(src, true, true) {
		if strings.HasPrefix(l.text, "[") {
			section = strings.TrimSpace(strings.Trim(l.text, "[]"))
			continue
		}
		name, val := cutSetting(l.text)
		switch name {
		case "Groups", "Curves":
			out = append(out, judgeOpenSSLGroups(val, base).finding("CFG-OPENSSL", "Groups", section, l.num, l.text))
		case "MaxProtocol":
			if val != "TLSv1.3" && val != "None" && !strings.HasPrefix(val, "DTLS") {
				out = append(out, protocolFinding("CFG-OPENSSL-MAX12", name, section, l))
			}
		}
	}
	return out
}

func scanJavaSecurity(src string) []Finding {
	var out []Finding
	for _, l := range logicalLines(src, false, true) {
		if name, val := cutSetting(l.text); name == "jdk.tls.namedGroups" && val != "" {
			out = append(out, judgeOrderedGroups(strings.Split(val, ",")).finding("CFG-JAVASEC", name, "default", l.num, l.text))
		}
	}
	return out
}

// scanStrongSwan reads swanctl.conf (proposals) and ipsec.conf (ike, esp). A proposal is hybrid
// only when it adds an ML-KEM exchange: aes256-sha384-x25519-ke1_mlkem768.
func scanStrongSwan(src string) []Finding {
	var out []Finding
	section := "default"
	for _, l := range logicalLines(src, true, false) {
		if s, ok := strings.CutSuffix(l.text, "{"); ok {
			section = strings.TrimSpace(s)
			continue
		}
		if s, ok := strings.CutPrefix(l.text, "conn "); ok {
			section = strings.TrimSpace(s)
			continue
		}
		name, val := cutSetting(l.text)
		if name != "proposals" && name != "esp_proposals" && name != "ike" && name != "esp" {
			continue
		}
		var groups []string
		weak := false
		hasDefault, hybridFirst, anyHybrid := false, false, false
		for i, proposal := range strings.Split(strings.TrimSuffix(val, "!"), ",") {
			if strings.TrimSpace(proposal) == "default" {
				hasDefault = true
			}
			for _, tok := range strings.Split(strings.TrimSpace(proposal), "-") {
				if strings.HasPrefix(tok, "ke") && strings.Contains(tok, "_mlkem") {
					anyHybrid = true
					hybridFirst = hybridFirst || i == 0
				} else if _, c := classifyGroup(tok); c == groupClassical {
					groups = append(groups, tok)
				}
				weak = weak || tok == "modp1024" || tok == "modp768"
			}
		}
		if len(groups) == 0 && !anyHybrid && !hasDefault {
			continue // no key exchange named (an ESP proposal without PFS)
		}
		v := judgeOrderedGroups(groups)
		switch {
		case anyHybrid:
			v = verdict{family: "ML-KEM", posture: "on", confidence: "high", pqc: true}
			if !hybridFirst {
				v.posture, v.note = "on-not-preferred", "a proposal without ML-KEM comes first"
			}
		case hasDefault:
			v = verdict{family: "ECDH", posture: "depends", confidence: "medium", note: "the default proposal has ML-KEM from strongSwan 6.0.2 when a plugin provides it"}
		}
		f := v.finding("CFG-STRONGSWAN", name, section, l.num, l.text)
		out = append(out, f)
		if weak {
			out = append(out, Finding{RuleID: "CFG-STRONGSWAN-DH-WEAK", Kind: "protocol-config", Family: "DH", Name: name + " allows modp1024 or smaller",
				Directive: name, Scope: section, Posture: "n/a", Broken: true, Confidence: "high", Line: l.num, Evidence: trimLine(l.text)})
		}
	}
	return out
}

func scanOpenVPN(src, base string) []Finding {
	var out []Finding
	for _, l := range logicalLines(src, true, false) {
		switch name, val := cutSetting(l.text); name {
		case "tls-groups", "ecdh-curve":
			out = append(out, judgeOpenSSLGroups(val, base).finding("CFG-OPENVPN", name, "default", l.num, l.text))
		case "tls-version-max":
			if !strings.HasPrefix(val, "1.3") {
				out = append(out, protocolFinding("CFG-OPENVPN-MAX12", name, "default", l))
			}
		}
	}
	return out
}

func scanWireGuard(src string) []Finding {
	line, peers, psks := 0, 0, 0
	for _, l := range logicalLines(src, true, false) {
		name, _ := cutSetting(l.text)
		switch strings.ToLower(name) {
		case "[interface]":
			line = l.num
		case "[peer]":
			peers++
		case "presharedkey":
			psks++
		}
	}
	if line == 0 && peers == 0 {
		return nil
	}
	note := "WireGuard uses X25519 (read-later quantum vulnerable)"
	if peers > 0 && psks >= peers {
		note = "every peer has a PresharedKey: that reduces the read-later risk if it was shared safely; never marked ok"
	} else if psks > 0 {
		note += "; only some peers have a PresharedKey"
	}
	return []Finding{{
		RuleID: "CFG-WG-KEX", Kind: "protocol-config", Family: "XDH", Name: "WireGuard X25519",
		Directive: "WireGuard", Posture: "off-explicit", Confidence: "high", Line: max(line, 1), Note: note,
	}}
}
