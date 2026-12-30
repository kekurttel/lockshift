package lang

import "strings"

// LexPHP tokenizes PHP source skipping inline HTML outside <?php ... ?>,
// handling heredoc/nowdoc, //, #, /* */ comments, and strings (06 §1.2).
func LexPHP(src string) []Token {
	l := newLexerState(src)
	inPHP := false
	for !l.eof() {
		if !inPHP {
			idx := strings.Index(src[l.pos:], "<?")
			if idx < 0 {
				l.advance(len(src) - l.pos)
				break
			}
			l.advance(idx)
			// Match <?php or <?= or <?
			if l.hasPrefix("<?php") || l.hasPrefix("<?PHP") {
				l.advance(5)
				inPHP = true
			} else if l.hasPrefix("<?=") {
				l.advance(3)
				inPHP = true
			} else {
				l.advance(2)
				inPHP = true
			}
			continue
		}
		l.skipHorizWS()
		if l.eof() {
			break
		}
		if l.hasPrefix("?>") {
			l.advance(2)
			inPHP = false
			continue
		}
		c := l.peek()
		if c == '\n' {
			l.scanNewline()
			continue
		}
		if (c == '/' && l.peekAt(1) == '/') || c == '#' {
			l.scanLineComment()
			continue
		}
		if c == '/' && l.peekAt(1) == '*' {
			l.scanBlockComment(false)
			continue
		}
		// Heredoc / nowdoc: <<<LABEL or <<<'LABEL'
		if l.hasPrefix("<<<") {
			if scanPHPHeredoc(l) {
				continue
			}
		}
		if c == '"' {
			l.scanQuotedString('"', true)
			continue
		}
		if c == '\'' {
			l.scanQuotedString('\'', true)
			continue
		}
		if isIdentStart(c) || c == '$' {
			l.scanIdent(true)
			continue
		}
		if isDigit(c) {
			l.scanNumber()
			continue
		}
		s, sl, sc := l.pos, l.line, l.col
		if l.hasPrefix("::") || l.hasPrefix("->") || l.hasPrefix("=>") || l.hasPrefix("===") || l.hasPrefix("!==") || isTwoCharPunct(c, l.peekAt(1)) {
			if l.hasPrefix("===") || l.hasPrefix("!==") {
				l.advance(3)
			} else {
				l.advance(2)
			}
		} else {
			l.advance(1)
		}
		l.emit(TokPunct, s, sl, sc)
	}
	return l.toks
}

func scanPHPHeredoc(l *lexerState) bool {
	s, sl, sc := l.pos, l.line, l.col
	p := l.pos + 3
	for p < len(l.src) && (l.src[p] == ' ' || l.src[p] == '\t') {
		p++
	}
	if p >= len(l.src) {
		return false
	}
	quote := byte(0)
	if l.src[p] == '\'' || l.src[p] == '"' {
		quote = l.src[p]
		p++
	}
	labelStart := p
	for p < len(l.src) && isIdentPart(l.src[p]) {
		p++
	}
	label := l.src[labelStart:p]
	if label == "" {
		return false
	}
	if quote != 0 {
		if p >= len(l.src) || l.src[p] != quote {
			return false
		}
		p++
	}
	if p >= len(l.src) || (l.src[p] != '\n' && l.src[p] != '\r') {
		return false
	}
	l.advance(p - l.pos)
	for !l.eof() {
		// Check start of line for label.
		if l.peek() == '\n' {
			l.advance(1)
			lineStart := l.pos
			for !l.eof() && (l.peek() == ' ' || l.peek() == '\t') {
				l.advance(1)
			}
			if l.hasPrefix(label) {
				after := l.pos + len(label)
				if after >= len(l.src) || !isIdentPart(l.src[after]) {
					l.advance(len(label))
					l.emit(TokString, s, sl, sc)
					return true
				}
			}
			_ = lineStart
			continue
		}
		l.advance(1)
	}
	l.emit(TokString, s, sl, sc)
	return true
}

// LexRuby tokenizes Ruby source handling # comments, =begin/=end blocks,
// __END__, symbols, strings, %q/%w literals, and regex heuristic (06 §1.2).
func LexRuby(src string) []Token {
	l := newLexerState(src)
	atLineStart := true
	allowRegex := true
	for !l.eof() {
		l.skipHorizWS()
		if l.eof() {
			break
		}
		c := l.peek()
		if c == '\n' {
			l.scanNewline()
			atLineStart = true
			continue
		}
		if atLineStart && l.hasPrefix("__END__") {
			after := l.pos + 7
			if after == len(l.src) || l.src[after] == '\n' || l.src[after] == '\r' {
				break
			}
		}
		if atLineStart && l.hasPrefix("=begin") {
			s, sl, sc := l.pos, l.line, l.col
			for !l.eof() {
				if l.peek() == '\n' {
					l.advance(1)
					if l.hasPrefix("=end") {
						for !l.eof() && l.peek() != '\n' {
							l.advance(1)
						}
						break
					}
					continue
				}
				l.advance(1)
			}
			l.emit(TokComment, s, sl, sc)
			atLineStart = true
			continue
		}
		atLineStart = false
		if c == '#' {
			l.scanLineComment()
			continue
		}
		if c == '"' || c == '\'' {
			l.scanQuotedString(c, true)
			allowRegex = false
			continue
		}
		if c == ':' && l.peekAt(1) != ':' && isIdentStart(l.peekAt(1)) {
			s, sl, sc := l.pos, l.line, l.col
			l.advance(1)
			for !l.eof() && isIdentPart(l.peek()) {
				l.advance(1)
			}
			l.emit(TokString, s, sl, sc)
			allowRegex = false
			continue
		}
		if c == '%' && l.pos+2 < len(l.src) {
			nxt := l.peekAt(1)
			if nxt == 'q' || nxt == 'Q' || nxt == 'w' || nxt == 'W' || nxt == 'i' || nxt == 'I' || nxt == 'r' {
				open := l.peekAt(2)
				closeCh := matchDelim(open)
				if closeCh != 0 {
					s, sl, sc := l.pos, l.line, l.col
					l.advance(3)
					depth := 1
					for !l.eof() && depth > 0 {
						ec := l.peek()
						if ec == '\\' {
							l.advance(1)
							if !l.eof() {
								l.advance(1)
							}
							continue
						}
						if open != closeCh && ec == open {
							depth++
						} else if ec == closeCh {
							depth--
						}
						l.advance(1)
					}
					l.emit(TokString, s, sl, sc)
					allowRegex = false
					continue
				}
			}
		}
		if c == '/' && allowRegex {
			scanJSRegex(l)
			allowRegex = false
			continue
		}
		if isIdentStart(c) || c == '@' || c == '$' {
			s, sl, sc := l.pos, l.line, l.col
			l.advance(1)
			for !l.eof() && (isIdentPart(l.peek()) || l.peek() == '?' || l.peek() == '!') {
				l.advance(1)
			}
			l.emit(TokIdent, s, sl, sc)
			allowRegex = false
			continue
		}
		if isDigit(c) {
			l.scanNumber()
			allowRegex = false
			continue
		}
		s, sl, sc := l.pos, l.line, l.col
		if l.hasPrefix("::") || l.hasPrefix("=>") || isTwoCharPunct(c, l.peekAt(1)) {
			l.advance(2)
		} else {
			l.advance(1)
		}
		l.emit(TokPunct, s, sl, sc)
		p := l.toks[len(l.toks)-1].Text
		allowRegex = p != ")" && p != "]" && p != "}"
	}
	return l.toks
}

func matchDelim(open byte) byte {
	switch open {
	case '(':
		return ')'
	case '[':
		return ']'
	case '{':
		return '}'
	case '<':
		return '>'
	case '/', '|', '!', '#':
		return open
	default:
		return 0
	}
}
