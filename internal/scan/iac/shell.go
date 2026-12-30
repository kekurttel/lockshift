package iac

import (
	"strconv"
	"strings"
)

// stripShellComment cuts a comment: '#' at the start of a word outside quotes.
func stripShellComment(s string) string {
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			i++
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			q = c
		case c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t' || s[i-1] == ';'):
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

// shellCommands splits one logical line into commands and words. Quotes are honoured, so a
// command named inside an echo or a message is not one that runs.
func shellCommands(s string) [][]string {
	var cmds [][]string
	var words []string
	var w strings.Builder
	has := false
	endWord := func() {
		if has {
			words = append(words, w.String())
		}
		w.Reset()
		has = false
	}
	endCmd := func() {
		endWord()
		if len(words) > 0 {
			cmds = append(cmds, words)
		}
		words = nil
	}
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && q != '\'':
			i++
			w.WriteByte(s[i])
			has = true
		case q != 0:
			if c == q {
				q = 0
			} else {
				w.WriteByte(c)
			}
		case c == '"' || c == '\'':
			q = c
			has = true
		case c == ' ' || c == '\t':
			endWord()
		case c == ';' || c == '|' || c == '&' || c == '`' || c == '(' || c == ')':
			endCmd()
		default:
			w.WriteByte(c)
			has = true
		}
	}
	endCmd()
	return cmds
}

// scanShell finds commands that create keys in shell scripts, Makefiles, CI steps and Dockerfile
// RUN lines (SH-KEYGEN, 06 §7.1).
func scanShell(src string) []Finding {
	var out []Finding
	lines := strings.Split(src, "\n")
	for i := 0; i < len(lines); i++ {
		num := i + 1
		line := stripShellComment(lines[i])
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
			i++
			line = strings.TrimSuffix(line, "\\") + " " + stripShellComment(lines[i])
		}
		for _, words := range shellCommands(line) {
			if f, ok := keygenCommand(words); ok {
				f.RuleID, f.Kind, f.Line, f.Evidence = "SH-KEYGEN", "private-key", num, line
				if f.Confidence == "" {
					f.Confidence = "high"
				}
				f.Broken = f.Broken || ((f.Family == "RSA" || f.Family == "DSA" || f.Family == "DH") && f.Bits > 0 && f.Bits < 2048)
				out = append(out, f)
			}
		}
	}
	return out
}

func keygenCommand(words []string) (Finding, bool) {
	// Skip what stands in front of a command: RUN, "- run:", make's @, sudo, VAR=x, if, then ...
	for len(words) > 0 {
		w := strings.TrimLeft(words[0], "@-")
		if w == "" || w == "RUN" || strings.HasSuffix(w, ":") || w == "sudo" || w == "exec" || w == "env" || w == "time" || w == "if" || w == "then" ||
			w == "do" || w == "else" || w == "!" || w == "{" || w == "command" || strings.HasPrefix(words[0], "--mount") || strings.HasPrefix(words[0], "$") && len(words[0]) == 1 ||
			(strings.Contains(w, "=") && !strings.HasPrefix(words[0], "-")) {
			words = words[1:]
			continue
		}
		words[0] = w
		break
	}
	if len(words) == 0 {
		return Finding{}, false
	}
	name, args := words[0][strings.LastIndex(words[0], "/")+1:], words[1:]
	opt := func(names ...string) (string, bool) {
		for i, a := range args {
			for _, n := range names {
				if a == n {
					if i+1 < len(args) {
						return args[i+1], true
					}
					return "", true
				}
				if v, ok := strings.CutPrefix(a, n+"="); ok {
					return v, true
				}
			}
		}
		return "", false
	}
	has := func(names ...string) bool { _, ok := opt(names...); return ok }
	set := func(f *Finding, spec string) {
		a := parseSpec(spec)
		f.Family, f.PQC = a.family, a.pqc
		if a.bits > 0 {
			f.Bits = a.bits
		}
		if a.curve != "" {
			f.Curve = a.curve
		}
		f.Weak = a.family == "DSA"
		if strings.Contains(spec, "$") {
			f.Unresolved = "variable"
		}
	}
	size := func(f *Finding, s string, dflt int) {
		if s == "" {
			f.Bits = dflt
		} else if n, err := strconv.Atoi(s); err == nil {
			f.Bits = n
		} else {
			f.Bits, f.Unresolved = 0, "variable"
		}
	}

	f := Finding{Name: name}
	switch name {
	case "openssl":
		if len(args) == 0 {
			return f, false
		}
		sub := args[0]
		args = args[1:]
		f.Name = "openssl " + sub
		switch sub {
		case "genrsa", "dhparam", "gendsa":
			f.Family = map[string]string{"genrsa": "RSA", "dhparam": "DH", "gendsa": "DSA"}[sub]
			if sub == "gendsa" {
				f.Weak = true
				return f, true
			}
			// The size is the one bare argument: genrsa -out server.key 1024
			bits, takesValue := "", false
			for _, a := range args {
				if takesValue {
					takesValue = false
					continue
				}
				if strings.HasPrefix(a, "-") {
					switch a {
					case "-out", "-passout", "-in", "-rand", "-writerand", "-engine", "-primes", "-provider", "-provider-path", "-propquery", "-inform", "-outform":
						takesValue = true
					}
					continue
				}
				if strings.HasPrefix(a, ">") || strings.HasPrefix(a, "2>") {
					break
				}
				if bits == "" {
					bits = a
				}
			}
			if sub == "dhparam" && (has("-in") || bits == "") {
				return f, false // reads or prints parameters
			}
			size(&f, bits, 2048)
			return f, true
		case "req":
			spec, ok := opt("-newkey")
			if !ok {
				return f, false
			}
			f.Name = "openssl req -newkey"
			alg, bits, _ := strings.Cut(spec, ":")
			set(&f, alg)
			switch f.Family {
			case "RSA":
				size(&f, bits, 2048)
			case "ECDSA":
				f.Curve = curveOf(strings.Join(args, " "))
			}
			return f, true
		case "genpkey":
			alg, ok := opt("-algorithm")
			if !ok {
				return f, false
			}
			set(&f, alg)
			f.Name = "openssl genpkey " + alg
			joined := strings.Join(args, " ")
			switch f.Family {
			case "RSA":
				bits := ""
				if _, v, ok := strings.Cut(joined, "rsa_keygen_bits:"); ok {
					bits, _, _ = strings.Cut(v, " ")
				}
				size(&f, bits, 2048)
			case "ECDSA":
				f.Curve = curveOf(joined)
			}
			return f, true
		case "ecparam":
			if !has("-genkey") {
				return f, false
			}
			curve, _ := opt("-name")
			f.Family, f.Curve = "ECDSA", curveOf(curve)
			if f.Curve == "" {
				f.Curve = curve
			}
			return f, true
		}
	case "ssh-keygen":
		for _, a := range args { // forms that read, sign, convert or remove keys
			if len(a) >= 2 && a[0] == '-' && strings.IndexByte("lyRFHspeickQBLDYr", a[1]) >= 0 {
				return f, false
			}
		}
		if has("-A") {
			f.Name, f.Family, f.Bits, f.Note = "ssh-keygen -A", "RSA", 3072, "creates one host key of every default type"
			return f, true
		}
		kt, given := opt("-t")
		bits, _ := opt("-b")
		if !given {
			kt = "ed25519"
			f.Confidence, f.Note = "medium", "no -t: Ed25519 from OpenSSH 9.5, RSA before"
		}
		f.Name = "ssh-keygen -t " + kt
		set(&f, kt)
		switch {
		case kt == "dsa":
			f.Bits = 1024
		case f.Family == "RSA":
			size(&f, bits, 3072)
		case f.Family == "ECDSA":
			f.Curve = map[string]string{"": "P-256", "256": "P-256", "384": "P-384", "521": "P-521"}[bits]
		}
		return f, true
	case "age-keygen":
		if has("-y") {
			return f, false
		}
		f.Family, f.Curve, f.Use = "X25519", "X25519", "data-encryption"
		if has("-pq") {
			f.Family, f.Curve, f.PQC = "X25519MLKEM768", "", true
		}
		return f, true
	case "keytool":
		if !has("-genkeypair", "-genkey") {
			return f, false
		}
		alg, ok := opt("-keyalg")
		if !ok {
			return f, false // the default changed between JDK releases
		}
		f.Name = "keytool -genkeypair " + alg
		set(&f, alg)
		bits, _ := opt("-keysize")
		if f.Family == "RSA" || f.Family == "DSA" {
			if n, err := strconv.Atoi(bits); err == nil {
				f.Bits = n
			}
		} else if f.Family == "ECDSA" {
			g, _ := opt("-groupname")
			f.Curve = curveOf(g + " P" + bits)
		}
		return f, true
	case "gpg", "gpg2":
		if !has("--quick-gen-key", "--quick-generate-key") {
			return f, false
		}
		f.Name = "gpg --quick-gen-key"
		var pos []string // user id, algorithm
		for i, a := range args {
			if (a == "--quick-gen-key" || a == "--quick-generate-key") && i+1 < len(args) {
				pos = args[i+1:]
			}
		}
		if len(pos) < 2 || pos[1] == "default" || pos[1] == "-" {
			f.Family, f.Unresolved, f.Confidence = "unknown", "default", "medium"
			return f, true
		}
		set(&f, pos[1])
		return f, true
	case "certbot":
		kt, ok := opt("--key-type")
		if !ok {
			return f, false
		}
		f.Name, f.Use = "certbot --key-type "+kt, "transport-auth"
		set(&f, kt)
		if f.Family == "RSA" {
			bits, _ := opt("--rsa-key-size")
			size(&f, bits, 2048)
		} else if f.Family == "ECDSA" {
			c, _ := opt("--elliptic-curve")
			if f.Curve = curveOf(c); c == "" {
				f.Curve = "P-256"
			}
		}
		return f, true
	}
	return f, false
}
