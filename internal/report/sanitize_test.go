package report

import (
	"strings"
	"testing"
)

func TestSanitizeTerminal(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "plain and turkish preserved",
			in:   "café ğüşıöçĞÜŞİÖÇ ok",
			want: "café ğüşıöçĞÜŞİÖÇ ok",
		},
		{
			name: "ANSI CSI and OSC-52 escaped",
			in:   "\x1b[31mred\x1b[0m \x1b]52;c;ZXZpbA==\x07",
			want: "<U+001B>[31mred<U+001B>[0m <U+001B>]52;c;ZXZpbA==<U+0007>",
		},
		{
			name: "C1 and DEL escaped",
			in:   "a\u0085b\u009bc\x7fd",
			want: "a<U+0085>b<U+009B>c<U+007F>d",
		},
		{
			name: "bidi controls escaped",
			in:   "safe\u202Etxt\u2066\u2069",
			want: "safe<U+202E>txt<U+2066><U+2069>",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeTerminal(tc.in)
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if strings.ContainsRune(got, 0x1b) || strings.ContainsRune(got, 0x202e) {
				t.Fatalf("raw control leaked in %q", got)
			}
		})
	}
}

func TestSanitizeCSVCell(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "RSA-2048", "RSA-2048"},
		{"eq", "=CMD|'/C calc'!A0", "'=CMD|'/C calc'!A0"},
		{"plus", "+1+1", "'+1+1"},
		{"minus", "-2+3", "'-2+3"},
		{"at", "@SUM(1+1)", "'@SUM(1+1)"},
		{"tab", "\t=1", "'\t=1"},
		{"cr", "\r=1", "'\r'=1"},
		{"leading whitespace before eq", "  \v\f=cmd()", "  \v\f'=cmd()"},
		{"semicolon delimiter trigger", "ok;=HYPERLINK(\"evil\")", "ok;'=HYPERLINK(\"evil\")"},
		{"newline trigger", "ok\n=cmd()", "ok\n'=cmd()"},
		{"fullwidth equals", "\uFF1D1+1", "'\uFF1D1+1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := SanitizeCSVCell(tc.in); got != tc.want {
				t.Fatalf("SanitizeCSVCell(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestGitHubEscaping(t *testing.T) {
	msg := "bad 100%\r\n::error::injected"
	got := EscapeGitHubMessage(msg)
	want := "bad 100%25%0D%0A::error::injected"
	if got != want {
		t.Fatalf("EscapeGitHubMessage = %q, want %q", got, want)
	}

	prop := "a:b,c%d\re\nf"
	gotP := EscapeGitHubProperty(prop)
	wantP := "a%3Ab%2Cc%25d%0De%0Af"
	if gotP != wantP {
		t.Fatalf("EscapeGitHubProperty = %q, want %q", gotP, wantP)
	}
}

func TestEscapeMarkdownAndURL(t *testing.T) {
	got := EscapeMarkdown("a|b\n<script><!--x-->[l](u)`c`")
	if strings.Contains(got, "\n") || strings.Contains(got, "<script>") || strings.Contains(got, "<!--") {
		t.Fatalf("unsafe markdown output: %q", got)
	}
	if !IsSafeHTTPSURL("https://www.rfc-editor.org/rfc/rfc10024.html") {
		t.Fatal("expected https URL to be safe")
	}
	for _, bad := range []string{"javascript:alert(1)", "data:text/html,hi", "http://example.com", "file:///etc/passwd"} {
		if IsSafeHTTPSURL(bad) {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}
