package lang

// LexJava tokenizes Java source handling text blocks ("""), annotations, comments, and strings.
func LexJava(src string) []Token {
	return lexCLike(src, cLikeOpts{
		nestedComments: false,
		tripleQuotes:   true,
		allowDollar:    true,
	})
}

// LexKotlin tokenizes Kotlin source handling nested block comments, raw strings ("""), and templates.
func LexKotlin(src string) []Token {
	return lexCLike(src, cLikeOpts{
		nestedComments: true,
		tripleQuotes:   true,
		allowDollar:    false,
	})
}

// LexCSharp tokenizes C# source handling verbatim @"", interpolated $"", raw """ strings.
func LexCSharp(src string) []Token {
	return lexCLike(src, cLikeOpts{
		nestedComments: false,
		tripleQuotes:   true,
		csharpStrings:  true,
		allowDollar:    false,
	})
}

// LexC tokenizes C/C++ source handling raw strings R"delim(...)delim", line splices, and comments.
func LexC(src string) []Token {
	return lexCLike(src, cLikeOpts{
		nestedComments: false,
		cRawStrings:    true,
		hashPreproc:    true,
	})
}

// LexRust tokenizes Rust source handling lifetimes vs chars, nested comments, and raw strings r#"..."#.
func LexRust(src string) []Token {
	return lexCLike(src, cLikeOpts{
		nestedComments: true,
		rustRawStrings: true,
		rustLifetimes:  true,
	})
}

type cLikeOpts struct {
	nestedComments bool
	tripleQuotes   bool
	csharpStrings  bool
	cRawStrings    bool
	hashPreproc    bool
	rustRawStrings bool
	rustLifetimes  bool
	allowDollar    bool
}

func lexCLike(src string, opts cLikeOpts) []Token {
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
		if c == '/' && l.peekAt(1) == '/' {
			l.scanLineComment()
			continue
		}
		if c == '/' && l.peekAt(1) == '*' {
			l.scanBlockComment(opts.nestedComments)
			continue
		}
		// C# verbatim / interpolated strings.
		if opts.csharpStrings && ((c == '@' && l.peekAt(1) == '"') || (c == '$' && l.peekAt(1) == '"') || (c == '@' && l.peekAt(1) == '$' && l.peekAt(2) == '"') || (c == '$' && l.peekAt(1) == '@' && l.peekAt(2) == '"')) {
			scanCSharpString(l)
			continue
		}
		// Triple-quoted strings (Java/Kotlin/C#).
		if opts.tripleQuotes && l.hasPrefix(`"""`) {
			s, sl, sc := l.pos, l.line, l.col
			l.advance(3)
			for !l.eof() {
				if l.peek() == '\\' {
					l.advance(1)
					if !l.eof() {
						l.advance(1)
					}
					continue
				}
				if l.hasPrefix(`"""`) {
					l.advance(3)
					break
				}
				l.advance(1)
			}
			l.emit(TokString, s, sl, sc)
			continue
		}
		// C++ raw string R"delim(...)delim".
		if opts.cRawStrings && c == 'R' && l.peekAt(1) == '"' {
			if scanCRawString(l) {
				continue
			}
		}
		// Rust raw string r#"..."# or br#"..."#.
		if opts.rustRawStrings && ((c == 'r' || (c == 'b' && l.peekAt(1) == 'r')) && isRustRawStart(src, l.pos)) {
			scanRustRawString(l)
			continue
		}
		if c == '"' {
			l.scanQuotedString('"', true)
			continue
		}
		if c == '\'' {
			if opts.rustLifetimes && isRustLifetime(src, l.pos) {
				s, sl, sc := l.pos, l.line, l.col
				l.advance(1)
				for !l.eof() && isIdentPart(l.peek()) {
					l.advance(1)
				}
				l.emit(TokIdent, s, sl, sc)
				continue
			}
			l.scanQuotedString('\'', true)
			continue
		}
		if isIdentStart(c) || (opts.allowDollar && c == '$') {
			l.scanIdent(opts.allowDollar)
			continue
		}
		if isDigit(c) {
			l.scanNumber()
			continue
		}
		s, sl, sc := l.pos, l.line, l.col
		if l.hasPrefix("::") || l.hasPrefix("->") || l.hasPrefix("=>") || isTwoCharPunct(c, l.peekAt(1)) {
			l.advance(2)
		} else {
			l.advance(1)
		}
		l.emit(TokPunct, s, sl, sc)
	}
	return l.toks
}

func scanCSharpString(l *lexerState) {
	s, sl, sc := l.pos, l.line, l.col
	verbatim := false
	for !l.eof() && (l.peek() == '@' || l.peek() == '$') {
		if l.peek() == '@' {
			verbatim = true
		}
		l.advance(1)
	}
	if l.peek() != '"' {
		l.emit(TokPunct, s, sl, sc)
		return
	}
	l.advance(1)
	for !l.eof() {
		c := l.peek()
		if verbatim {
			if c == '"' {
				if l.peekAt(1) == '"' {
					l.advance(2)
					continue
				}
				l.advance(1)
				break
			}
		} else {
			if c == '\\' {
				l.advance(1)
				if !l.eof() {
					l.advance(1)
				}
				continue
			}
			if c == '"' {
				l.advance(1)
				break
			}
		}
		l.advance(1)
	}
	l.emit(TokString, s, sl, sc)
}

func scanCRawString(l *lexerState) bool {
	s, sl, sc := l.pos, l.line, l.col
	// Find opening '('
	p := l.pos + 2
	for p < len(l.src) && l.src[p] != '(' && l.src[p] != '\n' && p-l.pos < 24 {
		p++
	}
	if p >= len(l.src) || l.src[p] != '(' {
		return false
	}
	delim := l.src[l.pos+2 : p]
	closing := ")" + delim + `"`
	l.advance((p + 1) - l.pos)
	for !l.eof() {
		if l.hasPrefix(closing) {
			l.advance(len(closing))
			break
		}
		l.advance(1)
	}
	l.emit(TokString, s, sl, sc)
	return true
}

func isRustRawStart(src string, pos int) bool {
	if pos < len(src) && src[pos] == 'b' {
		pos++
	}
	if pos >= len(src) || src[pos] != 'r' {
		return false
	}
	pos++
	for pos < len(src) && src[pos] == '#' {
		pos++
	}
	return pos < len(src) && src[pos] == '"'
}

func scanRustRawString(l *lexerState) {
	s, sl, sc := l.pos, l.line, l.col
	if l.peek() == 'b' {
		l.advance(1)
	}
	l.advance(1) // 'r'
	hashes := 0
	for !l.eof() && l.peek() == '#' {
		hashes++
		l.advance(1)
	}
	if l.peek() != '"' {
		l.emit(TokIdent, s, sl, sc)
		return
	}
	l.advance(1) // '"'
	closing := "\""
	for i := 0; i < hashes; i++ {
		closing += "#"
	}
	for !l.eof() {
		if l.hasPrefix(closing) {
			l.advance(len(closing))
			break
		}
		l.advance(1)
	}
	l.emit(TokString, s, sl, sc)
}

func isRustLifetime(src string, pos int) bool {
	// Char literals are 'a' or '\x' or '\n'; lifetimes are 'a not followed by '.
	if pos+1 >= len(src) {
		return false
	}
	next := src[pos+1]
	if next == '\\' {
		return false
	}
	if !isIdentStart(next) {
		return false
	}
	// If closed immediately by a quote after one char, it's a char literal.
	if pos+2 < len(src) && src[pos+2] == '\'' {
		return false
	}
	return true
}
