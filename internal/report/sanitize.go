package report

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// isBidiControl reports whether r is a Unicode bidirectional formatting control
// character that can visually reorder text in terminals, Markdown, or HTML.
func isBidiControl(r rune) bool {
	switch r {
	case 0x061C, // Arabic Letter Mark
		0x200E, // Left-to-Right Mark
		0x200F, // Right-to-Left Mark
		0x202A, // Left-to-Right Embedding
		0x202B, // Right-to-Left Embedding
		0x202C, // Pop Directional Formatting
		0x202D, // Left-to-Right Override
		0x202E, // Right-to-Left Override
		0x2066, // Left-to-Right Isolate
		0x2067, // Right-to-Left Isolate
		0x2068, // First Strong Isolate
		0x2069: // Pop Directional Isolate
		return true
	}
	return false
}

// isTerminalControl reports whether r must be escaped before writing untrusted
// data to a terminal (C0, DEL, C1 U+0080..U+009F, and bidi controls).
func isTerminalControl(r rune) bool {
	if r <= 0x1F || r == 0x7F || (r >= 0x80 && r <= 0x9F) || isBidiControl(r) {
		return true
	}
	return false
}

// SanitizeTerminal renders C0, DEL, C1 (U+0080-U+009F), ANSI/OSC/DCS/APC escape
// sequences, and Unicode bidi control characters visibly as <U+XXXX>.
// Valid printable Unicode (including Turkish characters) is preserved unchanged.
func SanitizeTerminal(s string) string {
	return sanitizeTerminal(s, false)
}

// SanitizeTerminalMultiline behaves like SanitizeTerminal while preserving '\n'
// (LF) for multi-line display contexts. '\r' and all other controls remain escaped.
func SanitizeTerminalMultiline(s string) string {
	return sanitizeTerminal(s, true)
}

func sanitizeTerminal(s string, allowLF bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, "<0x%02X>", s[i])
			i++
			continue
		}
		i += size
		if allowLF && r == '\n' {
			b.WriteByte('\n')
			continue
		}
		if isTerminalControl(r) {
			fmt.Fprintf(&b, "<U+%04X>", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// isCSVFormulaTrigger reports whether r can trigger formula evaluation in
// spreadsheet software (including fullwidth variants used to bypass ASCII checks).
func isCSVFormulaTrigger(r rune) bool {
	switch r {
	case '=', '+', '-', '@', '|', '\t', '\r',
		0xFF1D, // fullwidth ＝
		0xFF0B, // fullwidth ＋
		0xFF0D, // fullwidth －
		0xFF20: // fullwidth ＠
		return true
	}
	return false
}

// isCSVLeadingSkip reports whether r is skipped when Excel/Calc scans past
// leading whitespace or control characters for a formula trigger.
func isCSVLeadingSkip(r rune) bool {
	return r == ' ' || r == '\n' || r == '\v' || r == '\f' || unicode.IsSpace(r)
}

// SanitizeCSVCell neutralizes spreadsheet formula injection in a CSV cell value.
// It checks trigger characters (=, +, -, @, |, \t, \r, and fullwidth variants)
// both after leading whitespace/control characters at the start of the cell AND
// immediately following '\n', '\r', or ';' (European/Turkish Excel delimiter).
func SanitizeCSVCell(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s) + 4)

	// We are in "segment start" at index 0 and immediately after ';', '\n', or '\r'.
	atStart := true
	prefixed := false
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b.WriteByte(s[i])
			atStart = false
			i++
			continue
		}
		i += size

		// Neutralize triggers at start of cell or immediately after delimiter/newline.
		if atStart && !prefixed {
			if isCSVFormulaTrigger(r) {
				b.WriteByte('\'')
				prefixed = true
				atStart = false
				b.WriteRune(r)
				if r == '\r' {
					atStart = true
					prefixed = false
				}
				continue
			}
			if r == ';' {
				b.WriteRune(r)
				atStart = true
				prefixed = false
				continue
			}
			if isCSVLeadingSkip(r) {
				b.WriteRune(r)
				if r == '\n' {
					atStart = true
					prefixed = false
				}
				continue
			}
			atStart = false
		}

		b.WriteRune(r)
		if r == ';' || r == '\n' || r == '\r' {
			atStart = true
			prefixed = false
		}
	}
	return b.String()
}

// EscapeCSVField applies formula neutralization and RFC 4180 quoting.
func EscapeCSVField(s string) string {
	safe := SanitizeCSVCell(s)
	if strings.ContainsAny(safe, ",;\"\r\n") {
		return `"` + strings.ReplaceAll(safe, `"`, `""`) + `"`
	}
	return safe
}

// EscapeGitHubMessage escapes untrusted text for GitHub Actions workflow command
// messages per spec 12 §4.18 / AT-14: '%' -> '%25', '\r' -> '%0D', '\n' -> '%0A'.
// Terminal/bidi control characters are also sanitized visibly.
func EscapeGitHubMessage(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, "<0x%02X>", s[i])
			i++
			continue
		}
		i += size
		switch r {
		case '%':
			b.WriteString("%25")
		case '\r':
			b.WriteString("%0D")
		case '\n':
			b.WriteString("%0A")
		default:
			if isTerminalControl(r) {
				fmt.Fprintf(&b, "<U+%04X>", r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// EscapeGitHubProperty escapes untrusted text for GitHub Actions workflow command
// property values: '%' -> '%25', '\r' -> '%0D', '\n' -> '%0A', ':' -> '%3A', ',' -> '%2C'.
func EscapeGitHubProperty(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, "<0x%02X>", s[i])
			i++
			continue
		}
		i += size
		switch r {
		case '%':
			b.WriteString("%25")
		case '\r':
			b.WriteString("%0D")
		case '\n':
			b.WriteString("%0A")
		case ':':
			b.WriteString("%3A")
		case ',':
			b.WriteString("%2C")
		default:
			if isTerminalControl(r) {
				fmt.Fprintf(&b, "<U+%04X>", r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// EscapeMarkdown escapes untrusted repository/vendor strings before embedding
// into Markdown text or table cells (spec 11 §5, AT-14).
// Newlines are folded to spaces; Markdown/HTML metacharacters are escaped;
// HTML comments and control/bidi characters are neutralized.
func EscapeMarkdown(s string) string {
	s = strings.ReplaceAll(s, "<!--", "&lt;!--")
	s = strings.ReplaceAll(s, "-->", "--&gt;")
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, "<0x%02X>", s[i])
			i++
			continue
		}
		i += size
		switch r {
		case '\r', '\n':
			b.WriteByte(' ')
		case '\\', '|', '`', '[', ']':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		default:
			if isTerminalControl(r) {
				fmt.Fprintf(&b, "<U+%04X>", r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// IsSafeHTTPSURL returns true only for well-formed https:// URLs with a host.
// Rejects javascript:, data:, file://, and http:// links (spec 12 §5.5).
func IsSafeHTTPSURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, "https") && u.Host != ""
}
