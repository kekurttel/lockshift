package lang

import "strings"

// TokenKind classifies lexer tokens per 06 §1.2.
type TokenKind uint8

const (
	TokIdent TokenKind = iota + 1
	TokString
	TokNumber
	TokPunct
	TokComment
	TokNewline
)

func (k TokenKind) String() string {
	switch k {
	case TokIdent:
		return "ident"
	case TokString:
		return "string"
	case TokNumber:
		return "number"
	case TokPunct:
		return "punct"
	case TokComment:
		return "comment"
	case TokNewline:
		return "newline"
	default:
		return "unknown"
	}
}

// Token holds a single lexed token with byte offsets and 1-based line/column.
// Invariant: tokens are strictly ordered, non-overlapping, and cover every non-whitespace byte.
type Token struct {
	Kind  TokenKind
	Text  string
	Start int
	End   int
	Line  int
	Col   int
}

// lexerState tracks position and 1-based line/col cleanly over a byte slice.
type lexerState struct {
	src  string
	pos  int
	line int
	col  int
	toks []Token
}

func newLexerState(src string) *lexerState {
	return &lexerState{
		src:  src,
		pos:  0,
		line: 1,
		col:  1,
		toks: make([]Token, 0, len(src)/8+4),
	}
}

func (l *lexerState) eof() bool {
	return l.pos >= len(l.src)
}

func (l *lexerState) peek() byte {
	if l.pos >= len(l.src) {
		return 0
	}
	return l.src[l.pos]
}

func (l *lexerState) peekAt(offset int) byte {
	idx := l.pos + offset
	if idx < 0 || idx >= len(l.src) {
		return 0
	}
	return l.src[idx]
}

func (l *lexerState) hasPrefix(p string) bool {
	return strings.HasPrefix(l.src[l.pos:], p)
}

func (l *lexerState) advance(n int) {
	for i := 0; i < n && l.pos < len(l.src); i++ {
		c := l.src[l.pos]
		l.pos++
		if c == '\n' {
			l.line++
			l.col = 1
		} else {
			l.col++
		}
	}
}

func (l *lexerState) emit(kind TokenKind, start, startLine, startCol int) {
	if l.pos <= start {
		return
	}
	l.toks = append(l.toks, Token{
		Kind:  kind,
		Text:  l.src[start:l.pos],
		Start: start,
		End:   l.pos,
		Line:  startLine,
		Col:   startCol,
	})
}

func (l *lexerState) skipHorizWS() {
	for !l.eof() {
		c := l.src[l.pos]
		if c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v' {
			l.advance(1)
		} else {
			break
		}
	}
}

func (l *lexerState) scanNewline() {
	s, sl, sc := l.pos, l.line, l.col
	if l.peek() == '\r' && l.peekAt(1) == '\n' {
		l.advance(2)
	} else {
		l.advance(1)
	}
	l.emit(TokNewline, s, sl, sc)
}

func (l *lexerState) scanLineComment() {
	s, sl, sc := l.pos, l.line, l.col
	for !l.eof() && l.peek() != '\n' {
		l.advance(1)
	}
	l.emit(TokComment, s, sl, sc)
}

func (l *lexerState) scanBlockComment(nested bool) {
	s, sl, sc := l.pos, l.line, l.col
	l.advance(2) // skip /*
	depth := 1
	for !l.eof() && depth > 0 {
		if nested && l.peek() == '/' && l.peekAt(1) == '*' {
			depth++
			l.advance(2)
			continue
		}
		if l.peek() == '*' && l.peekAt(1) == '/' {
			depth--
			l.advance(2)
			continue
		}
		l.advance(1)
	}
	l.emit(TokComment, s, sl, sc)
}

func (l *lexerState) scanIdent(allowDollar bool) {
	s, sl, sc := l.pos, l.line, l.col
	for !l.eof() {
		c := l.peek()
		if isIdentPart(c) || (allowDollar && c == '$') {
			l.advance(1)
		} else {
			break
		}
	}
	l.emit(TokIdent, s, sl, sc)
}

func (l *lexerState) scanNumber() {
	s, sl, sc := l.pos, l.line, l.col
	for !l.eof() {
		c := l.peek()
		if isAlphaNum(c) || c == '_' || (c == '.' && isDigit(l.peekAt(1))) {
			l.advance(1)
		} else if (c == '+' || c == '-') && (l.src[l.pos-1] == 'e' || l.src[l.pos-1] == 'E' || l.src[l.pos-1] == 'p' || l.src[l.pos-1] == 'P') {
			l.advance(1)
		} else {
			break
		}
	}
	l.emit(TokNumber, s, sl, sc)
}

func (l *lexerState) scanQuotedString(quote byte, allowEscape bool) {
	s, sl, sc := l.pos, l.line, l.col
	l.advance(1)
	for !l.eof() {
		c := l.peek()
		if allowEscape && c == '\\' {
			l.advance(1)
			if !l.eof() {
				l.advance(1)
			}
			continue
		}
		if c == quote {
			l.advance(1)
			break
		}
		if c == '\n' && !allowEscape {
			break
		}
		l.advance(1)
	}
	l.emit(TokString, s, sl, sc)
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c >= 0x80
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || isDigit(c)
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// Lex dispatches to the language-specific hand-written non-backtracking lexer.
func Lex(langName string, src []byte) []Token {
	s := string(src)
	switch langName {
	case "python":
		return LexPython(s)
	case "js", "ts":
		return LexJS(s)
	case "java":
		return LexJava(s)
	case "kotlin":
		return LexKotlin(s)
	case "csharp":
		return LexCSharp(s)
	case "c", "cpp":
		return LexC(s)
	case "rust":
		return LexRust(s)
	case "php":
		return LexPHP(s)
	case "ruby":
		return LexRuby(s)
	default:
		return LexC(s)
	}
}

// UnquoteTokenString removes outer quotes/raw wrappers from a TokString token.
func UnquoteTokenString(raw string) string {
	if len(raw) < 2 {
		return raw
	}
	// Strip Python prefixes (r, b, f, u, rb, fr, etc.)
	i := 0
	for i < len(raw) && i < 3 {
		c := raw[i]
		if c == 'r' || c == 'R' || c == 'b' || c == 'B' || c == 'f' || c == 'F' || c == 'u' || c == 'U' || c == '@' || c == '$' {
			i++
		} else {
			break
		}
	}
	s := raw[i:]
	if len(s) >= 6 && (strings.HasPrefix(s, `"""`) && strings.HasSuffix(s, `"""`) || strings.HasPrefix(s, `'''`) && strings.HasSuffix(s, `'''`)) {
		return s[3 : len(s)-3]
	}
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '`' && s[len(s)-1] == '`')) {
		return s[1 : len(s)-1]
	}
	return raw
}

// FilterCodeTokens returns tokens excluding comments and newlines for easier structural matching.
func FilterCodeTokens(toks []Token) []Token {
	out := make([]Token, 0, len(toks))
	for _, t := range toks {
		if t.Kind != TokComment && t.Kind != TokNewline {
			out = append(out, t)
		}
	}
	return out
}
