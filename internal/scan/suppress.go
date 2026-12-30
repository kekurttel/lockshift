package scan

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// DirectiveKind distinguishes inline suppression and use-annotation comments.
type DirectiveKind int

const (
	DirectiveIgnore DirectiveKind = iota + 1
	DirectiveIgnoreFile
	DirectiveUse
)

// Directive represents a parsed lockshift:* comment directive (06 §12).
type Directive struct {
	Kind    DirectiveKind
	RuleID  string
	Reason  string
	Until   string // YYYY-MM-DD (optional)
	UseSlug string
	Line    int
	Raw     string
}

// SuppressionFile holds all valid and rejected directives parsed from one file.
type SuppressionFile struct {
	Directives []Directive
	Rejected   []RejectedDirective
}

// RejectedDirective records a malformed or forbidden suppression directive.
type RejectedDirective struct {
	Line   int
	Reason string
	Raw    string
}

var (
	ignoreRe     = regexp.MustCompile(`lockshift:ignore(-file)?\b([^\n\r]*)`)
	useRe        = regexp.MustCompile(`lockshift:use=([a-z0-9-]+)`)
	ruleIDRe     = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+$`)
	reasonAttrRe = regexp.MustCompile(`reason="([^"]*)"`)
	untilAttrRe  = regexp.MustCompile(`until=(\d{4}-\d{2}-\d{2})`)
)

// ValidUseSlugs lists the canonical use values accepted in lockshift:use=<slug>.
var ValidUseSlugs = map[string]bool{
	"transport-kex":    true,
	"data-encryption":  true,
	"transport-auth":   true,
	"code-signing":     true,
	"document-signing": true,
	"token":            true,
	"unknown":          true,
	"none":             true,
}

// ParseDirectives extracts lockshift:ignore, lockshift:ignore-file, and lockshift:use= directives
// from source comment lines. It rejects blanket ignores and directives missing rule IDs or reasons.
func ParseDirectives(src []byte) SuppressionFile {
	var sf SuppressionFile
	lines := strings.Split(string(src), "\n")
	for i, line := range lines {
		lineNum := i + 1
		if !strings.Contains(line, "lockshift:") {
			continue
		}
		// Only inspect comment portion of the line.
		comment := extractCommentPart(line)
		if comment == "" {
			continue
		}

		if m := ignoreRe.FindStringSubmatch(comment); m != nil {
			isFile := m[1] == "-file"
			if isFile && lineNum > 20 {
				sf.Rejected = append(sf.Rejected, RejectedDirective{
					Line:   lineNum,
					Reason: "lockshift:ignore-file must appear in the first 20 lines",
					Raw:    strings.TrimSpace(comment),
				})
				continue
			}
			rest := strings.TrimSpace(m[2])
			// Strip trailing block-comment closer.
			rest = strings.TrimSpace(strings.TrimSuffix(rest, "*/"))
			rest = strings.TrimSpace(strings.TrimSuffix(rest, "-->"))

			fields := strings.Fields(rest)
			if len(fields) == 0 {
				sf.Rejected = append(sf.Rejected, RejectedDirective{
					Line:   lineNum,
					Reason: "blanket ignore forbidden: rule id required",
					Raw:    strings.TrimSpace(comment),
				})
				continue
			}
			ruleID := fields[0]
			if ruleID == "*" || strings.EqualFold(ruleID, "all") || !ruleIDRe.MatchString(ruleID) {
				sf.Rejected = append(sf.Rejected, RejectedDirective{
					Line:   lineNum,
					Reason: fmt.Sprintf("invalid or blanket rule id %q", ruleID),
					Raw:    strings.TrimSpace(comment),
				})
				continue
			}

			rm := reasonAttrRe.FindStringSubmatch(rest)
			if rm == nil || strings.TrimSpace(rm[1]) == "" {
				sf.Rejected = append(sf.Rejected, RejectedDirective{
					Line:   lineNum,
					Reason: "reason=\"...\" is mandatory for lockshift:ignore",
					Raw:    strings.TrimSpace(comment),
				})
				continue
			}

			until := ""
			if um := untilAttrRe.FindStringSubmatch(rest); um != nil {
				if _, err := time.Parse("2006-01-02", um[1]); err != nil {
					sf.Rejected = append(sf.Rejected, RejectedDirective{
						Line:   lineNum,
						Reason: fmt.Sprintf("invalid until date %q", um[1]),
						Raw:    strings.TrimSpace(comment),
					})
					continue
				}
				until = um[1]
			}

			kind := DirectiveIgnore
			if isFile {
				kind = DirectiveIgnoreFile
			}
			sf.Directives = append(sf.Directives, Directive{
				Kind:   kind,
				RuleID: ruleID,
				Reason: strings.TrimSpace(rm[1]),
				Until:  until,
				Line:   lineNum,
				Raw:    strings.TrimSpace(comment),
			})
		}

		if m := useRe.FindStringSubmatch(comment); m != nil {
			slug := m[1]
			if !ValidUseSlugs[slug] {
				sf.Rejected = append(sf.Rejected, RejectedDirective{
					Line:   lineNum,
					Reason: fmt.Sprintf("unknown use slug %q", slug),
					Raw:    strings.TrimSpace(comment),
				})
				continue
			}
			sf.Directives = append(sf.Directives, Directive{
				Kind:    DirectiveUse,
				UseSlug: slug,
				Line:    lineNum,
				Raw:     strings.TrimSpace(comment),
			})
		}
	}
	return sf
}

// MatchIgnore returns the matching active ignore directive for ruleID at lineNum, if any.
// Note: callers MUST NOT suppress classical: broken findings via inline directives (06 §12 / spec brief).
func (sf SuppressionFile) MatchIgnore(ruleID string, lineNum int, classical string, now time.Time) (Directive, bool, bool) {
	if classical == "broken" {
		// Inline suppression of classical: broken is forbidden.
		return Directive{}, false, false
	}
	today := now.UTC().Format("2006-01-02")
	for _, d := range sf.Directives {
		if d.RuleID != ruleID {
			continue
		}
		if d.Kind == DirectiveIgnoreFile || (d.Kind == DirectiveIgnore && (d.Line == lineNum || d.Line == lineNum-1)) {
			expired := d.Until != "" && d.Until < today
			return d, true, expired
		}
	}
	return Directive{}, false, false
}

// MatchUse returns a lockshift:use=<slug> annotation on lineNum or lineNum-1.
func (sf SuppressionFile) MatchUse(lineNum int) (string, bool) {
	for _, d := range sf.Directives {
		if d.Kind == DirectiveUse && (d.Line == lineNum || d.Line == lineNum-1) {
			return d.UseSlug, true
		}
	}
	return "", false
}

// extractCommentPart returns the comment suffix on a line, ignoring lockshift: inside plain string literals.
func extractCommentPart(line string) string {
	// Check markers outside simple quotes.
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if (inSingle || inDouble) && c == '\\' {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}
		if c == '#' {
			return line[i:]
		}
		if c == '/' && i+1 < len(line) && (line[i+1] == '/' || line[i+1] == '*') {
			return line[i:]
		}
		if c == '-' && i+1 < len(line) && line[i+1] == '-' {
			return line[i:]
		}
		if c == ';' {
			return line[i:]
		}
		if c == '<' && strings.HasPrefix(line[i:], "<!--") {
			return line[i:]
		}
	}
	return ""
}
