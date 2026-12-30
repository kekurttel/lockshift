package config

import (
	"path"
	"strings"
)

// ngxNode is one nginx directive; blocks have children. nginx lets a directive span lines and
// several share one line, so the file is read as tokens, not as lines.
type ngxNode struct {
	name     string
	args     []string
	line     int
	block    bool
	parent   *ngxNode
	children []*ngxNode
}

const maxNginxDepth = 64

func parseNginx(src string) *ngxNode {
	root := &ngxNode{block: true, line: 1}
	cur, depth := root, 0
	var words []string
	line, wordLine := 1, 1
	flush := func(block bool) {
		if len(words) == 0 && !block {
			return
		}
		n := &ngxNode{line: wordLine, block: block, parent: cur}
		if len(words) > 0 {
			n.name, n.args = words[0], words[1:]
		}
		words = nil
		cur.children = append(cur.children, n)
		if block && depth < maxNginxDepth {
			cur = n
			depth++
		}
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == ';':
			flush(false)
			i++
		case c == '{' && !strings.HasPrefix(src[i:], "{{") && !strings.HasPrefix(src[i:], "{%"):
			lua := len(words) > 0 && strings.HasSuffix(words[0], "_by_lua_block")
			flush(true)
			i++
			if lua { // foreign code: skip to the matching brace
				for d := 1; i < len(src) && d > 0; i++ {
					switch src[i] {
					case '{':
						d++
					case '}':
						d--
					case '\n':
						line++
					}
				}
				cur = cur.parent
				depth--
			}
		case c == '}':
			flush(false) // tolerate a missing ';' before the brace
			if cur.parent != nil {
				cur = cur.parent
				depth--
			}
			i++
		default:
			if len(words) == 0 {
				wordLine = line
			}
			var word string
			start := i
			word, i = ngxWord(src, i)
			line += strings.Count(src[start:i], "\n")
			words = append(words, word)
		}
	}
	flush(false)
	return root
}

// ngxWord reads one word: quoted, bare, or a template expression ({{ x }}, {% x %}, ${x}).
func ngxWord(src string, i int) (string, int) {
	if q := src[i]; q == '"' || q == '\'' {
		var b strings.Builder
		for i++; i < len(src); i++ {
			if src[i] == '\\' && i+1 < len(src) {
				i++
				b.WriteByte(src[i])
				continue
			}
			if src[i] == q {
				return b.String(), i + 1
			}
			b.WriteByte(src[i])
		}
		return b.String(), i
	}
	start := i
	for i < len(src) {
		for _, t := range [][2]string{{"{{", "}}"}, {"{%", "%}"}, {"${", "}"}} {
			if strings.HasPrefix(src[i:], t[0]) {
				if end := strings.Index(src[i:], t[1]); end >= 0 {
					i += end + len(t[1])
				} else {
					i = len(src)
				}
				break
			}
		}
		if i >= len(src) || strings.IndexByte(" \t\r\n;{}", src[i]) >= 0 {
			break
		}
		if src[i] == '\\' {
			i++
		}
		i++
	}
	if i > len(src) {
		i = len(src)
	}
	if i == start {
		i++
	}
	return src[start:i], i
}

func (n *ngxNode) walk(fn func(*ngxNode)) {
	for _, c := range n.children {
		fn(c)
		c.walk(fn)
	}
}

func (n *ngxNode) child(match func(*ngxNode) bool) *ngxNode {
	for _, c := range n.children {
		if !c.block && match(c) {
			return c
		}
	}
	return nil
}

// inherited finds the directive that is in force in block n: its own, or the nearest outer one.
func (n *ngxNode) inherited(match func(*ngxNode) bool) *ngxNode {
	for b := n; b != nil; b = b.parent {
		if d := b.child(match); d != nil {
			return d
		}
	}
	return nil
}

func ngxNamed(names ...string) func(*ngxNode) bool {
	return func(n *ngxNode) bool {
		for _, s := range names {
			if n.name == s {
				return true
			}
		}
		return false
	}
}

// ngxGroups matches the directives that set the server's own group list.
func ngxGroups(n *ngxNode) bool {
	return n.name == "ssl_ecdh_curve" || (n.name == "ssl_conf_command" && isGroupsCommand(n))
}

func isGroupsCommand(n *ngxNode) bool {
	return len(n.args) >= 2 && (strings.EqualFold(n.args[0], "Groups") || strings.EqualFold(n.args[0], "Curves"))
}

// scopeKey names the block a directive stands in, without line numbers, for the asset id.
func (n *ngxNode) scopeKey() string {
	var parts []string
	for b := n.parent; b != nil && b.name != ""; b = b.parent {
		key := b.name
		if b.name == "server" {
			if sn := b.child(ngxNamed("server_name")); sn != nil && len(sn.args) > 0 {
				key += "[" + sn.args[0] + "]"
			}
		} else if len(b.args) > 0 {
			key += "[" + strings.Join(b.args, " ") + "]"
		}
		parts = append([]string{key}, parts...)
	}
	if len(parts) == 0 {
		return "default"
	}
	return strings.Join(parts, "/")
}

func (n *ngxNode) text() string { return strings.TrimSpace(n.name + " " + strings.Join(n.args, " ")) }

func hasTLS13(protocols *ngxNode) bool {
	if protocols == nil {
		return true
	}
	for _, a := range protocols.args {
		if a == "TLSv1.3" || isTemplated(a) {
			return true
		}
	}
	return false
}

func scanNginx(src string, base string) []Finding {
	root := parseNginx(src)
	var out []Finding

	root.walk(func(n *ngxNode) {
		if n.block {
			return
		}
		val := strings.Join(n.args, " ")
		switch {
		case n.name == "ssl_ecdh_curve", strings.HasSuffix(n.name, "ssl_conf_command") && isGroupsCommand(n):
			protoDirective := "ssl_protocols"
			if n.name != "ssl_ecdh_curve" {
				protoDirective = strings.TrimSuffix(n.name, "ssl_conf_command") + "ssl_protocols"
				val = strings.Join(n.args[1:], " ")
			}
			v := judgeOpenSSLGroups(val, base)
			if !hasTLS13(n.parent.inherited(ngxNamed(protoDirective))) {
				v = v.withoutTLS13()
			}
			f := v.finding("CFG-NGINX", n.name, n.scopeKey(), n.line, n.text())
			if f.RuleID == "CFG-NGINX-GROUPS-DEFAULT" {
				f.RuleID = "X-BASE-CONFIG"
			}
			out = append(out, f)
			out = append(out, groupTraps(f)...)
		case strings.HasSuffix(n.name, "ssl_protocols") && len(n.args) > 0:
			if !hasTLS13(n) {
				out = append(out, Finding{
					RuleID: "CFG-NGINX-MAX12", Kind: "protocol-config", Family: "TLS", Name: n.name, Scope: n.scopeKey(),
					Directive: n.name, Posture: "off-protocol", Confidence: "high", Line: n.line, Evidence: trimLine(n.text()),
				})
			}
			for _, a := range n.args {
				if a == "TLSv1" || a == "TLSv1.1" || a == "SSLv3" || a == "SSLv2" {
					posture := "n/a"
					if !hasTLS13(n) {
						posture = "off-protocol"
					}
					out = append(out, Finding{
						RuleID: "CFG-NGINX-OLD-WEAK", Kind: "protocol-config", Family: "TLS", Name: n.name + " allows " + a, Scope: n.scopeKey(),
						Directive: n.name, Posture: posture, Broken: true, Confidence: "high", Line: n.line, Evidence: trimLine(n.text()),
					})
					break
				}
			}
		case strings.HasSuffix(n.name, "ssl_ciphers"):
			if allowsStaticRSA(val) {
				out = append(out, Finding{
					RuleID: "CFG-NGINX-RSAKT", Kind: "protocol-config", Family: "RSA", Name: "ssl_ciphers allows static RSA (no forward secrecy)", Scope: n.scopeKey(),
					Directive: n.name, Posture: "off-explicit", Weak: true, Confidence: "high", Line: n.line, Evidence: trimLine(n.text()),
				})
			}
		}
	})

	if at := ngxDefaultGroups(root); at != nil {
		f := defaultVerdict(base).finding("CFG-NGINX", "ssl_ecdh_curve (default)", at.scopeKey(), at.line, "")
		f.RuleID = "X-BASE-CONFIG"
		if base == "" {
			f.Note = "no ssl_ecdh_curve: depends on the OpenSSL nginx uses; run nginx -V"
		}
		if ngxHasInclude(root) {
			f.Note += "; included files were not followed"
			f.Confidence = "medium"
		}
		out = append(out, f)
	}
	return out
}

// ngxDefaultGroups returns the line to show for the first TLS server that names no groups
// (X-BASE-CONFIG), or nil when every server has a list or is limited to TLS 1.2.
func ngxDefaultGroups(root *ngxNode) *ngxNode {
	var servers []*ngxNode
	tlsDirective := ngxNamed("ssl_certificate", "ssl_certificate_key", "ssl_protocols", "ssl_ciphers")
	root.walk(func(n *ngxNode) {
		if n.name != "server" || !n.block {
			return
		}
		if n.child(tlsDirective) != nil || n.child(func(c *ngxNode) bool {
			if c.name != "listen" {
				return false
			}
			for _, a := range c.args {
				if a == "ssl" || a == "quic" {
					return true
				}
			}
			return false
		}) != nil {
			servers = append(servers, n)
		}
	})
	if len(servers) == 0 { // a snippet, or an nginx.conf whose servers live in conf.d/
		var at *ngxNode
		root.walk(func(n *ngxNode) {
			if at == nil && !n.block && tlsDirective(n) {
				at = n
			}
		})
		if at == nil {
			return nil
		}
		servers = append(servers, at.parent)
	}
	for _, s := range servers {
		protocols := s.inherited(ngxNamed("ssl_protocols"))
		if s.inherited(ngxGroups) != nil || !hasTLS13(protocols) {
			continue
		}
		if protocols != nil {
			return protocols
		}
		if d := s.child(tlsDirective); d != nil {
			return d
		}
		if d := s.child(ngxNamed("listen")); d != nil {
			return d
		}
		return s
	}
	return nil
}

func ngxHasInclude(root *ngxNode) bool {
	found := false
	root.walk(func(n *ngxNode) {
		if n.name != "include" || len(n.args) != 1 {
			return
		}
		switch path.Base(n.args[0]) {
		case "mime.types", "fastcgi_params", "uwsgi_params", "scgi_params", "proxy_params", "fastcgi.conf": // no TLS in these
		default:
			found = true
		}
	})
	return found
}

// groupTraps repeats the traps of a group list as findings of their own.
func groupTraps(f Finding) []Finding {
	var out []Finding
	for _, fl := range f.Flags {
		t := Finding{
			RuleID: fl, Kind: "protocol-config", Family: f.Family, PQC: f.PQC, Directive: f.Directive + "[" + fl + "]", Scope: f.Scope,
			Posture: f.Posture, Confidence: "high", Line: f.Line, Evidence: f.Evidence,
		}
		switch fl {
		case "CFG-OSSL-DEFAULT-BUG":
			t.Name = "DEFAULT flattens preference tiers (CVE-2026-2673)"
			t.Note = "only OpenSSL 3.5.0-3.5.5 and 3.6.0-3.6.1"
			t.Confidence = "medium"
		case "X-GROUPS-FLAT":
			t.Name = "flat colon-joined group list (use / for preference tier)"
		case "X-GROUPS-NOFALLBACK":
			t.Name = "single PQ group cuts off older clients"
			t.Confidence = "medium"
		case "X-GROUPS-FATAL":
			t.Name = "the linked OpenSSL does not know this group: the server will not start"
		}
		out = append(out, t)
	}
	return out
}
