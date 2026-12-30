package lang

// Prefilter is a fast, deterministic Aho-Corasick multi-pattern byte matcher.
// It may only skip files that contain zero anchors; it never decides a finding.
type Prefilter struct {
	nodes []acNode
}

type acNode struct {
	next map[byte]int
	fail int
	out  bool
}

// NewPrefilter builds an Aho-Corasick automaton for the given anchor byte strings.
// Matching is ASCII case-insensitive if lowerCase is true.
func NewPrefilter(patterns []string, lowerCase bool) *Prefilter {
	p := &Prefilter{
		nodes: []acNode{{next: make(map[byte]int)}},
	}
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		cur := 0
		for i := 0; i < len(pat); i++ {
			b := pat[i]
			if lowerCase && b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			nxt, ok := p.nodes[cur].next[b]
			if !ok {
				nxt = len(p.nodes)
				p.nodes[cur].next[b] = nxt
				p.nodes = append(p.nodes, acNode{next: make(map[byte]int)})
			}
			cur = nxt
		}
		p.nodes[cur].out = true
	}

	// Build failure links via BFS.
	queue := make([]int, 0, len(p.nodes))
	for _, nxt := range p.nodes[0].next {
		p.nodes[nxt].fail = 0
		queue = append(queue, nxt)
	}
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		for b, v := range p.nodes[u].next {
			f := p.nodes[u].fail
			for f != 0 {
				if fn, ok := p.nodes[f].next[b]; ok {
					f = fn
					break
				}
				f = p.nodes[f].fail
			}
			if fn, ok := p.nodes[f].next[b]; ok && fn != v {
				p.nodes[v].fail = fn
			} else {
				p.nodes[v].fail = 0
			}
			if p.nodes[p.nodes[v].fail].out {
				p.nodes[v].out = true
			}
			queue = append(queue, v)
		}
	}
	return p
}

// Match returns true if data contains at least one anchor string.
func (p *Prefilter) Match(data []byte, lowerCase bool) bool {
	if p == nil || len(p.nodes) == 0 || len(data) == 0 {
		return false
	}
	state := 0
	for i := 0; i < len(data); i++ {
		b := data[i]
		if lowerCase && b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		for state != 0 {
			if _, ok := p.nodes[state].next[b]; ok {
				break
			}
			state = p.nodes[state].fail
		}
		if nxt, ok := p.nodes[state].next[b]; ok {
			state = nxt
		}
		if p.nodes[state].out {
			return true
		}
	}
	return false
}

// HasObfuscationIndicator checks prefilter-skipped files for secondary obfuscation
// markers that warrant logging in not_looked_at (06 §12, AT-12).
func HasObfuscationIndicator(data []byte, langName string) (string, bool) {
	// Check raw byte sequences without regex backtracking.
	switch langName {
	case "python":
		if containsAny(data, "importlib", "__import__(", "eval(", "exec(", "getattr(") {
			return "dynamic import or eval", true
		}
	case "js", "ts":
		if containsAny(data, "\\u00", "eval(", "new Function(") {
			return "unicode escape or dynamic eval", true
		}
	case "java", "kotlin":
		if containsAny(data, "\\u00", "Class.forName(") {
			return "unicode escape or reflection", true
		}
	case "c", "cpp":
		if containsAny(data, "##") && containsAny(data, "#define") {
			return "macro token-pasting", true
		}
	}
	return "", false
}

func containsAny(data []byte, subs ...string) bool {
	for _, s := range subs {
		sb := []byte(s)
		if indexBytes(data, sb) >= 0 {
			return true
		}
	}
	return false
}

func indexBytes(haystack, needle []byte) int {
	n := len(needle)
	if n == 0 || n > len(haystack) {
		return -1
	}
	first := needle[0]
	for i := 0; i <= len(haystack)-n; i++ {
		if haystack[i] != first {
			continue
		}
		matched := true
		for j := 1; j < n; j++ {
			if haystack[i+j] != needle[j] {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}
	return -1
}
