package sql

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Finding describes one SQL DDL/migration column finding per 06 §10.
type Finding struct {
	RuleID     string // SQL-SIG | SQL-PUBKEY | SQL-WRAPPED | SQL-CERT | SQL-TOKEN
	Table      string
	Column     string
	ColType    string
	Length     int
	Confidence string // "low" | "medium"
	Line       int
	Note       string
	Evidence   string
}

const ident = "[`\"\\[]?[A-Za-z_][\\w$]*[`\"\\]]?"

var (
	createTableRe = regexp.MustCompile(`(?i)\bCREATE\s+(?:GLOBAL\s+|LOCAL\s+)?(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:` + ident + `\s*\.\s*)*(` + ident + `)\s*\(`)
	alterTableRe  = regexp.MustCompile(`(?i)\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:` + ident + `\s*\.\s*)*(` + ident + `)\s+`)
	alterColRe    = regexp.MustCompile(`(?i)^\s*(?:ADD|MODIFY|ALTER|CHANGE)\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?`)
	alterTypeRe   = regexp.MustCompile(`(?i)^(\s*` + ident + `)\s+(?:SET\s+DATA\s+)?TYPE\s+`)
	changeRe      = regexp.MustCompile(`(?i)^\s*CHANGE\b`)
	colDefRe      = regexp.MustCompile(`(?i)^\s*(` + ident + `)\s+(\[?(?:character\s+varying|varying\s+character|(?:var)?binary|(?:n?var)?char(?:acter)?2?|nchar|nvarchar2|n?text|(?:tiny|medium|long)(?:text|blob)|citext|string|bytes|bytea|blob|n?clob|raw)\b\]?)(?:\s*\(\s*(\d+|max)\b)?`)
	constraintRe  = regexp.MustCompile(`(?i)^\s*(?:PRIMARY|FOREIGN|UNIQUE|KEY|INDEX|CONSTRAINT|CHECK|EXCLUDE|FULLTEXT|LIKE)\b`)

	// Words of the table, column or comment that show a value is not cryptographic.
	fpSigWords   = wordSet("email", "emails", "mail", "mails", "footer", "image", "img", "url", "hand", "handwritten", "draw", "drawn", "drawing", "scan", "scanned", "html", "bio", "forum", "profile", "profiles", "avatar", "delivery")
	fpTokenWords = wordSet("csrf", "xsrf", "push", "fcm", "apns", "device", "reset", "invite")
	fpCertWords  = wordSet("course", "courses", "student", "students", "training", "award", "awards", "gift", "birth", "diploma", "exam", "medical", "employee")

	// A last word that names something about the value, not the value: public_key_id, cert_url.
	aboutWords = wordSet("id", "ids", "url", "uri", "link", "name", "date", "at", "count", "type", "status", "state", "path", "file", "filename", "hash", "fingerprint", "thumbprint", "alg", "algo", "algorithm", "number", "no", "version", "length", "size", "image", "img", "html", "title", "expiry", "expires", "issuer", "subject", "serial", "usage", "scope", "scopes", "label", "format", "comment", "note", "by", "provider")
)

func wordSet(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

// blank overwrites comments and, in the second result, also string contents with spaces. Offsets
// and line breaks stay, so a position in one text is the same position in the other.
func blank(src string) (noComments, noStrings string) {
	a, b := []byte(src), []byte(src)
	wipe := func(from, to int, both bool) {
		for i := from; i < to; i++ {
			if src[i] != '\n' {
				b[i] = ' '
				if both {
					a[i] = ' '
				}
			}
		}
	}
	until := func(i int, end string) int {
		if n := strings.Index(src[i:], end); n >= 0 {
			return i + n
		}
		return len(src)
	}
	for i := 0; i < len(src); i++ {
		switch {
		case strings.HasPrefix(src[i:], "--"), src[i] == '#':
			end := until(i, "\n")
			wipe(i, end, true)
			i = end
		case strings.HasPrefix(src[i:], "/*!"): // MySQL runs the content of these
		case strings.HasPrefix(src[i:], "/*"):
			end := min(until(i+2, "*/")+2, len(src))
			wipe(i, end, true)
			i = end - 1
		case src[i] == '\'':
			end := i + 1
			for ; end < len(src) && src[end] != '\''; end++ {
				if src[end] == '\\' {
					end++
				}
			}
			end = min(end, len(src))
			wipe(i+1, end, false)
			i = end
		}
	}
	return string(a), string(b)
}

// Scan parses SQL DDL and simple migration column definitions (06 §10).
// It never reads row data and never executes anything.
func Scan(src []byte) []Finding {
	text, code := blank(string(src))
	var out []Finding
	column := func(table string, from, to int) {
		if f, ok := classifyColumn(trimIdent(table), text[from:to], code[from:to]); ok {
			lead := len(code[from:to]) - len(strings.TrimLeft(code[from:to], " \t\r\n"))
			f.Line = 1 + strings.Count(code[:from+lead], "\n")
			out = append(out, f)
		}
	}
	for _, m := range createTableRe.FindAllStringSubmatchIndex(code, -1) {
		for _, p := range splitTopLevel(code, m[1], true) {
			column(code[m[2]:m[3]], p[0], p[1])
		}
	}
	for _, m := range alterTableRe.FindAllStringSubmatchIndex(code, -1) {
		table := code[m[2]:m[3]]
		adding := false // "ADD a TEXT, b TEXT" and "ADD (a TEXT, b TEXT)"
		for _, p := range splitTopLevel(code, m[1], false) {
			from, to := p[0], p[1]
			clause := code[from:to]
			verb := alterColRe.FindStringIndex(clause)
			if verb == nil {
				if adding {
					column(table, from, to)
				}
				continue
			}
			adding = strings.HasPrefix(strings.ToUpper(strings.TrimSpace(clause)), "ADD")
			from += verb[1]
			if changeRe.MatchString(clause) { // CHANGE old new type
				if f := strings.Fields(code[from:to]); len(f) > 1 {
					from += strings.Index(code[from:to], f[0]) + len(f[0])
				}
			}
			if tm := alterTypeRe.FindStringSubmatchIndex(code[from:to]); tm != nil {
				if f, ok := classifyColumn(trimIdent(table), text[from:from+tm[3]]+" "+text[from+tm[1]:to], code[from:from+tm[3]]+" "+code[from+tm[1]:to]); ok {
					f.Line = 1 + strings.Count(code[:from+tm[2]], "\n")
					out = append(out, f)
				}
				continue
			}
			if strings.HasPrefix(strings.TrimSpace(code[from:to]), "(") {
				for _, q := range splitTopLevel(code, from+strings.Index(code[from:to], "(")+1, true) {
					column(table, q[0], q[1])
				}
				continue
			}
			column(table, from, to)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

// splitTopLevel cuts code from pos at commas outside parentheses, up to the closing parenthesis
// (inParen) or the end of the statement.
func splitTopLevel(code string, pos int, inParen bool) [][2]int {
	var parts [][2]int
	depth, start := 0, pos
	for i := pos; i <= len(code); i++ {
		if i == len(code) || (code[i] == ';' && !inParen) || (code[i] == ')' && depth == 0) {
			return append(parts, [2]int{start, i})
		}
		switch code[i] {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, [2]int{start, i})
				start = i + 1
			}
		}
	}
	return parts
}

func trimIdent(s string) string { return strings.Trim(s, "`\"[]") }

func classifyColumn(table, text, code string) (Finding, bool) {
	m := colDefRe.FindStringSubmatch(code)
	if m == nil || constraintRe.MatchString(code) {
		return Finding{}, false
	}
	length := 0
	if m[3] != "" {
		length, _ = strconv.Atoi(m[3]) // "max" stays 0: no fixed size
	}
	colType := strings.ToUpper(strings.Join(strings.Fields(strings.Trim(m[2], "[]")), " "))
	return buildFinding(table, trimIdent(m[1]), colType, length, strings.Join(strings.Fields(text), " "))
}

func buildFinding(table, col, colType string, length int, line string) (Finding, bool) {
	lowCol := strings.ToLower(camelRe.ReplaceAllString(col, "${1}_${2}"))
	parts := strings.Split(lowCol, "_")
	if aboutWords[parts[len(parts)-1]] {
		return Finding{}, false
	}
	words := wordSet(parts...)
	about := func(fp map[string]bool) bool {
		for _, w := range strings.FieldsFunc(strings.ToLower(table+" "+line), func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') }) {
			if fp[w] {
				return true
			}
		}
		return false
	}

	// Rule 1: SQL-WRAPPED
	if matchesAny(lowCol, words, "encrypted_key", "wrapped_key", "enc_dek", "dek_cipher") ||
		(matchesAny(lowCol, words, "session_key", "data_key") && isBinaryType(colType)) { // as text, a session id or a map key
		conf := "low"
		note := "wrapped key column; size budget check for PQ KEM ciphertext (ML-KEM-768 = 1088 B)"
		if isBinaryType(colType) && (length == 256 || length == 384 || length == 512) {
			conf = "medium"
			note = "BINARY(" + strconv.Itoa(length) + ") strongly hints at RSA-" + strconv.Itoa(length*8) + " wrapped key"
		}
		return Finding{
			RuleID: "SQL-WRAPPED", Table: table, Column: col, ColType: colType,
			Length: length, Confidence: conf, Note: note, Evidence: trimEvidence(line),
		}, true
	}

	// Rule 2: SQL-SIG (with email footer / image false-positive filtering!)
	if matchesAny(lowCol, words, "signature", "sig", "signed_payload", "jws") {
		if about(fpSigWords) {
			return Finding{}, false
		}
		note := "signature column; ML-DSA-65 is 3309 B (4412 B base64), ML-DSA-44 is 2420 B"
		return Finding{
			RuleID: "SQL-SIG", Table: table, Column: col, ColType: colType,
			Length: length, Confidence: "low", Note: note, Evidence: trimEvidence(line),
		}, true
	}

	// Rule 3: SQL-PUBKEY
	if matchesAny(lowCol, words, "public_key", "pubkey", "host_key", "credential_public_key") {
		note := "public key column; ML-DSA-65 is 1952 B, ML-KEM-768 is 1184 B"
		return Finding{
			RuleID: "SQL-PUBKEY", Table: table, Column: col, ColType: colType,
			Length: length, Confidence: "low", Note: note, Evidence: trimEvidence(line),
		}, true
	}

	// Rule 4: SQL-CERT
	if matchesAny(lowCol, words, "certificate", "cert") && !about(fpCertWords) {
		return Finding{
			RuleID: "SQL-CERT", Table: table, Column: col, ColType: colType,
			Length: length, Confidence: "low", Note: "certificate column; PQ chains are significantly larger", Evidence: trimEvidence(line),
		}, true
	}

	// Rule 5: SQL-TOKEN (filter CSRF/push tokens!)
	if matchesAny(lowCol, words, "jwt", "access_token", "id_token", "refresh_token") {
		if about(fpTokenWords) || strings.Contains(lowCol, "verify_email") {
			return Finding{}, false
		}
		return Finding{
			RuleID: "SQL-TOKEN", Table: table, Column: col, ColType: colType,
			Length: length, Confidence: "low", Note: "token column; ML-DSA JWT exceeds 4096 B cookie limit", Evidence: trimEvidence(line),
		}, true
	}

	return Finding{}, false
}

var camelRe = regexp.MustCompile(`([a-z0-9])([A-Z])`)

func matchesAny(lowCol string, words map[string]bool, candidates ...string) bool {
	for _, c := range candidates {
		if strings.Contains(c, "_") {
			if strings.Contains(lowCol, c) {
				return true
			}
		} else if words[c] {
			return true
		}
	}
	return false
}

func isBinaryType(colType string) bool {
	return colType == "BINARY" || colType == "VARBINARY" || colType == "RAW" || colType == "BYTEA" || colType == "BYTES" || strings.HasSuffix(colType, "BLOB")
}

func trimEvidence(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 120 {
		return s[:120]
	}
	return s
}
