package lang

// LexPython tokenizes Python source handling triple quotes, r/b/f/u prefixes,
// nested f-strings (3.12+), # comments, and backslash continuations (06 §1.2).
func LexPython(src string) []Token {
	l := newLexerState(src)
	for !l.eof() {
		l.skipHorizWS()
		if l.eof() {
			break
		}
		c := l.peek()
		if c == '\n' {
			l.scanNewline()
			continue
		}
		if c == '#' {
			l.scanLineComment()
			continue
		}
		// Check string prefixes: r, b, f, u (up to 2 letters before quote).
		if isPyStringStart(src, l.pos) {
			scanPyString(l)
			continue
		}
		if isIdentStart(c) {
			l.scanIdent(false)
			continue
		}
		if isDigit(c) {
			l.scanNumber()
			continue
		}
		s, sl, sc := l.pos, l.line, l.col
		// Two/three-char punctuators.
		if l.hasPrefix("...") || l.hasPrefix("<<=") || l.hasPrefix(">>=") || l.hasPrefix("**=") || l.hasPrefix("//=") {
			l.advance(3)
		} else if isTwoCharPunct(l.peek(), l.peekAt(1)) {
			l.advance(2)
		} else {
			l.advance(1)
		}
		l.emit(TokPunct, s, sl, sc)
	}
	return l.toks
}

func isPyStringStart(src string, pos int) bool {
	if pos >= len(src) {
		return false
	}
	c := src[pos]
	if c == '\'' || c == '"' {
		return true
	}
	isPref := func(b byte) bool {
		return b == 'r' || b == 'R' || b == 'b' || b == 'B' || b == 'f' || b == 'F' || b == 'u' || b == 'U'
	}
	if isPref(c) && pos+1 < len(src) {
		c1 := src[pos+1]
		if c1 == '\'' || c1 == '"' {
			return true
		}
		if isPref(c1) && pos+2 < len(src) && (src[pos+2] == '\'' || src[pos+2] == '"') {
			return true
		}
	}
	return false
}

func scanPyString(l *lexerState) {
	s, sl, sc := l.pos, l.line, l.col
	raw := false
	isF := false
	for !l.eof() && l.peek() != '\'' && l.peek() != '"' {
		ch := l.peek()
		if ch == 'r' || ch == 'R' {
			raw = true
		}
		if ch == 'f' || ch == 'F' {
			isF = true
		}
		l.advance(1)
	}
	if l.eof() {
		l.emit(TokString, s, sl, sc)
		return
	}
	q := l.peek()
	triple := l.peekAt(1) == q && l.peekAt(2) == q
	if triple {
		l.advance(3)
	} else {
		l.advance(1)
	}
	scanPyStringBody(l, q, triple, raw, isF)
	l.emit(TokString, s, sl, sc)
}

func scanPyStringBody(l *lexerState, q byte, triple, raw, isF bool) {
	for !l.eof() {
		c := l.peek()
		if !raw && c == '\\' {
			l.advance(1)
			if !l.eof() {
				l.advance(1)
			}
			continue
		}
		if isF && c == '{' {
			if l.peekAt(1) == '{' {
				l.advance(2)
				continue
			}
			// Nested f-string expression (Python 3.12+ allows same quote inside {}).
			l.advance(1)
			depth := 1
			for !l.eof() && depth > 0 {
				ec := l.peek()
				if ec == '{' {
					depth++
					l.advance(1)
				} else if ec == '}' {
					depth--
					l.advance(1)
				} else if ec == '#' {
					for !l.eof() && l.peek() != '\n' {
						l.advance(1)
					}
				} else if isPyStringStart(l.src, l.pos) {
					// Nested string inside f-string expression.
					innerRaw, innerF := false, false
					for !l.eof() && l.peek() != '\'' && l.peek() != '"' {
						if l.peek() == 'r' || l.peek() == 'R' {
							innerRaw = true
						}
						if l.peek() == 'f' || l.peek() == 'F' {
							innerF = true
						}
						l.advance(1)
					}
					if !l.eof() {
						iq := l.peek()
						itrip := l.peekAt(1) == iq && l.peekAt(2) == iq
						if itrip {
							l.advance(3)
						} else {
							l.advance(1)
						}
						scanPyStringBody(l, iq, itrip, innerRaw, innerF)
					}
				} else {
					l.advance(1)
				}
			}
			continue
		}
		if triple {
			if c == q && l.peekAt(1) == q && l.peekAt(2) == q {
				l.advance(3)
				return
			}
		} else {
			if c == q {
				l.advance(1)
				return
			}
			if c == '\n' {
				return
			}
		}
		l.advance(1)
	}
}

func isTwoCharPunct(a, b byte) bool {
	switch a {
	case '=':
		return b == '=' || b == '>'
	case '!':
		return b == '='
	case '<':
		return b == '=' || b == '<'
	case '>':
		return b == '=' || b == '>'
	case '+':
		return b == '=' || b == '+'
	case '-':
		return b == '=' || b == '>' || b == '-'
	case '*':
		return b == '=' || b == '*'
	case '/':
		return b == '=' || b == '/'
	case ':':
		return b == '=' || b == ':'
	case '&':
		return b == '&' || b == '='
	case '|':
		return b == '|' || b == '='
	case '?':
		return b == '.' || b == '?'
	case '.':
		return b == '.'
	}
	return false
}
