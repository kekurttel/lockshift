package lang

// LexJS tokenizes JavaScript/TypeScript handling regex vs division heuristic,
// nested template literals `${}`, optional chaining, shebangs, and comments (06 §1.2).
func LexJS(src string) []Token {
	l := newLexerState(src)
	// Handle #! shebang on line 1.
	if l.hasPrefix("#!") {
		l.scanLineComment()
	}
	allowRegex := true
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
		if c == '/' && l.peekAt(1) == '/' {
			l.scanLineComment()
			continue
		}
		if c == '/' && l.peekAt(1) == '*' {
			l.scanBlockComment(false)
			continue
		}
		if c == '"' || c == '\'' {
			l.scanQuotedString(c, true)
			allowRegex = false
			continue
		}
		if c == '`' {
			scanJSTemplate(l)
			allowRegex = false
			continue
		}
		if c == '/' && allowRegex {
			scanJSRegex(l)
			allowRegex = false
			continue
		}
		if isIdentStart(c) || c == '$' {
			l.scanIdent(true)
			last := l.toks[len(l.toks)-1].Text
			switch last {
			case "return", "throw", "case", "in", "of", "typeof", "void", "delete", "new", "await", "yield", "else", "do":
				allowRegex = true
			default:
				allowRegex = false
			}
			continue
		}
		if isDigit(c) {
			l.scanNumber()
			allowRegex = false
			continue
		}
		s, sl, sc := l.pos, l.line, l.col
		if l.hasPrefix("===") || l.hasPrefix("!==") || l.hasPrefix("...") || l.hasPrefix(">>>") || l.hasPrefix("??=") || l.hasPrefix("&&=") || l.hasPrefix("||=") {
			l.advance(3)
		} else if isTwoCharPunct(c, l.peekAt(1)) {
			l.advance(2)
		} else {
			l.advance(1)
		}
		l.emit(TokPunct, s, sl, sc)
		p := l.toks[len(l.toks)-1].Text
		allowRegex = p != ")" && p != "]" && p != "++" && p != "--"
	}
	return l.toks
}

func scanJSTemplate(l *lexerState) {
	s, sl, sc := l.pos, l.line, l.col
	advanceJSTemplate(l)
	l.emit(TokString, s, sl, sc)
}

func advanceJSTemplate(l *lexerState) {
	l.advance(1) // opening `
	for !l.eof() {
		c := l.peek()
		if c == '\\' {
			l.advance(1)
			if !l.eof() {
				l.advance(1)
			}
			continue
		}
		if c == '`' {
			l.advance(1)
			break
		}
		if c == '$' && l.peekAt(1) == '{' {
			l.advance(2)
			depth := 1
			for !l.eof() && depth > 0 {
				ec := l.peek()
				if ec == '{' {
					depth++
					l.advance(1)
				} else if ec == '}' {
					depth--
					l.advance(1)
				} else if ec == '`' {
					advanceJSTemplate(l)
				} else if ec == '"' || ec == '\'' {
					q := ec
					l.advance(1)
					for !l.eof() {
						if l.peek() == '\\' {
							l.advance(1)
							if !l.eof() {
								l.advance(1)
							}
							continue
						}
						if l.peek() == q {
							l.advance(1)
							break
						}
						l.advance(1)
					}
				} else if ec == '/' && l.peekAt(1) == '/' {
					for !l.eof() && l.peek() != '\n' {
						l.advance(1)
					}
				} else if ec == '/' && l.peekAt(1) == '*' {
					l.advance(2)
					for !l.eof() && !(l.peek() == '*' && l.peekAt(1) == '/') {
						l.advance(1)
					}
					if !l.eof() {
						l.advance(2)
					}
				} else {
					l.advance(1)
				}
			}
			continue
		}
		l.advance(1)
	}
}

func scanJSRegex(l *lexerState) {
	s, sl, sc := l.pos, l.line, l.col
	l.advance(1) // opening /
	inClass := false
	for !l.eof() {
		c := l.peek()
		if c == '\\' {
			l.advance(1)
			if !l.eof() {
				l.advance(1)
			}
			continue
		}
		if c == '[' {
			inClass = true
			l.advance(1)
			continue
		}
		if c == ']' {
			inClass = false
			l.advance(1)
			continue
		}
		if c == '/' && !inClass {
			l.advance(1)
			// flags
			for !l.eof() && isAlphaNum(l.peek()) {
				l.advance(1)
			}
			break
		}
		if c == '\n' {
			break
		}
		l.advance(1)
	}
	l.emit(TokString, s, sl, sc)
}
