package scan

import (
	"path"
	"strings"
)

// IgnoreRule represents one line from .gitignore, .lockshiftignore, or --exclude.
type IgnoreRule struct {
	pattern  string
	negated  bool
	dirOnly  bool
	anchored bool
}

// IgnoreMatcher evaluates gitignore-style glob patterns without regex backtracking.
type IgnoreMatcher struct {
	rules []IgnoreRule
}

// NewIgnoreMatcher parses gitignore-style pattern lines.
func NewIgnoreMatcher(lines []string) *IgnoreMatcher {
	m := &IgnoreMatcher{}
	for _, raw := range lines {
		m.Add(raw)
	}
	return m
}

// ParseIgnoreFile parses the contents of a .gitignore or .lockshiftignore file.
func ParseIgnoreFile(content []byte) *IgnoreMatcher {
	return NewIgnoreMatcher(strings.Split(string(content), "\n"))
}

// Add appends one gitignore-style pattern.
func (m *IgnoreMatcher) Add(raw string) {
	line := strings.TrimRight(raw, "\r")
	if line == "" || strings.HasPrefix(line, "#") {
		return
	}
	// Strip trailing unescaped spaces.
	for len(line) > 0 && line[len(line)-1] == ' ' {
		if len(line) >= 2 && line[len(line)-2] == '\\' {
			break
		}
		line = line[:len(line)-1]
	}
	if line == "" {
		return
	}
	r := IgnoreRule{}
	if strings.HasPrefix(line, "!") {
		r.negated = true
		line = line[1:]
	} else if strings.HasPrefix(line, `\#`) || strings.HasPrefix(line, `\!`) {
		line = line[1:]
	}
	if strings.HasSuffix(line, "/") {
		r.dirOnly = true
		line = strings.TrimSuffix(line, "/")
	}
	if strings.HasPrefix(line, "/") {
		r.anchored = true
		line = line[1:]
	} else if strings.Contains(line, "/") {
		r.anchored = true
	}
	if line == "" {
		return
	}
	r.pattern = strings.ReplaceAll(line, "[!", "[^") // path.Match spells a negated class [^...]
	m.rules = append(m.rules, r)
}

// Match returns true if the POSIX relative path relPath is ignored.
func (m *IgnoreMatcher) Match(relPath string, isDir bool) bool {
	ignored, _ := m.decide(relPath, isDir)
	return ignored
}

// decide follows gitignore: the last matching rule wins, and nothing below an ignored directory
// can be brought back. decided is false when no rule says anything about the path.
func (m *IgnoreMatcher) decide(relPath string, isDir bool) (ignored, decided bool) {
	if m == nil || len(m.rules) == 0 {
		return false, false
	}
	relPath = strings.TrimPrefix(relPath, "./")
	for i := 0; i < len(relPath); i++ { // parent directories, outermost first
		if relPath[i] == '/' {
			if ig, ok := m.lastRule(relPath[:i], true); ok {
				if ig {
					return true, true
				}
				decided = true
			}
		}
	}
	if ig, ok := m.lastRule(relPath, isDir); ok {
		return ig, true
	}
	return false, decided
}

func (m *IgnoreMatcher) lastRule(relPath string, isDir bool) (ignored, matched bool) {
	for i := len(m.rules) - 1; i >= 0; i-- {
		r := m.rules[i]
		if (!r.dirOnly || isDir) && matchRule(r, relPath) {
			return !r.negated, true
		}
	}
	return false, false
}

func matchRule(r IgnoreRule, relPath string) bool {
	if r.anchored {
		return matchGlob(r.pattern, relPath)
	}
	// Unanchored matches basename or any path suffix.
	base := path.Base(relPath)
	if matchGlob(r.pattern, base) {
		return true
	}
	return matchGlob("**/"+r.pattern, relPath)
}

// matchGlob matches simple gitignore globs including ** without exponential backtracking.
func matchGlob(pat, s string) bool {
	if !strings.Contains(pat, "**") {
		ok, err := path.Match(pat, s)
		return err == nil && ok
	}
	// Iterative segment matching for ** patterns.
	pSegs := strings.Split(pat, "/")
	sSegs := strings.Split(s, "/")
	if n := len(pSegs); n > 1 && pSegs[n-1] == "**" { // "dir/**" is what is inside dir, not dir itself
		pSegs = append(pSegs, "*")
	}
	return matchSegs(pSegs, sSegs)
}

func matchSegs(p, s []string) bool {
	// Dynamic programming table: linear O(len(p)*len(s)) time, zero backtracking risk.
	n, m := len(p), len(s)
	prev := make([]bool, m+1)
	curr := make([]bool, m+1)
	prev[0] = true
	for i := 1; i <= n; i++ {
		if p[i-1] == "**" {
			curr[0] = prev[0]
		} else {
			curr[0] = false
		}
		for j := 1; j <= m; j++ {
			if p[i-1] == "**" {
				curr[j] = prev[j] || curr[j-1]
			} else {
				ok, err := path.Match(p[i-1], s[j-1])
				curr[j] = prev[j-1] && err == nil && ok
			}
		}
		prev, curr = curr, prev
	}
	return prev[m]
}
