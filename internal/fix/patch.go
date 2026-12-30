package fix

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

type rawLine struct {
	text       string // line body excluding trailing '\n' (preserves trailing '\r' if CRLF)
	hasNewline bool
}

func splitLinesPreserveEOL(data []byte) []rawLine {
	if len(data) == 0 {
		return nil
	}
	var out []rawLine
	start := 0
	for i := 0; i < len(data); i++ {
		if data[i] == '\n' {
			out = append(out, rawLine{text: string(data[start:i]), hasNewline: true})
			start = i + 1
		}
	}
	if start < len(data) {
		out = append(out, rawLine{text: string(data[start:]), hasNewline: false})
	}
	return out
}

func joinLinesPreserveEOL(lines []rawLine) []byte {
	var buf bytes.Buffer
	for _, l := range lines {
		buf.WriteString(l.text)
		if l.hasNewline {
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes()
}

type diffOp struct {
	kind byte // ' ', '-', '+'
	line rawLine
}

// computeDiffOps computes a minimal deterministic diff between a and b using
// prefix/suffix trimming plus standard O(N*M) DP LCS (falling back to single
// replace hunk if the differing middle exceeds a safe size cap).
func computeDiffOps(a, b []rawLine) []diffOp {
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	var ops []diffOp
	for i := 0; i < prefix; i++ {
		ops = append(ops, diffOp{kind: ' ', line: a[i]})
	}

	am := a[prefix : len(a)-suffix]
	bm := b[prefix : len(b)-suffix]

	if len(am)*len(bm) <= 250000 {
		// Standard LCS table over middle section.
		n, m := len(am), len(bm)
		dp := make([][]int, n+1)
		for i := range dp {
			dp[i] = make([]int, m+1)
		}
		for i := n - 1; i >= 0; i-- {
			for j := m - 1; j >= 0; j-- {
				if am[i] == bm[j] {
					dp[i][j] = dp[i+1][j+1] + 1
				} else if dp[i+1][j] >= dp[i][j+1] {
					dp[i][j] = dp[i+1][j]
				} else {
					dp[i][j] = dp[i][j+1]
				}
			}
		}
		i, j := 0, 0
		for i < n && j < m {
			if am[i] == bm[j] {
				ops = append(ops, diffOp{kind: ' ', line: am[i]})
				i++
				j++
			} else if dp[i+1][j] >= dp[i][j+1] {
				ops = append(ops, diffOp{kind: '-', line: am[i]})
				i++
			} else {
				ops = append(ops, diffOp{kind: '+', line: bm[j]})
				j++
			}
		}
		for ; i < n; i++ {
			ops = append(ops, diffOp{kind: '-', line: am[i]})
		}
		for ; j < m; j++ {
			ops = append(ops, diffOp{kind: '+', line: bm[j]})
		}
	} else {
		for _, l := range am {
			ops = append(ops, diffOp{kind: '-', line: l})
		}
		for _, l := range bm {
			ops = append(ops, diffOp{kind: '+', line: l})
		}
	}

	for i := len(a) - suffix; i < len(a); i++ {
		ops = append(ops, diffOp{kind: ' ', line: a[i]})
	}
	return ops
}

// GenerateUnifiedDiff creates a deterministic -u3 unified diff with
// "diff --git a/<path> b/<path>" headers and zero timestamps/randomness.
func GenerateUnifiedDiff(relPath string, oldBytes, newBytes []byte) string {
	if bytes.Equal(oldBytes, newBytes) {
		return ""
	}
	const ctx = 3
	a := splitLinesPreserveEOL(oldBytes)
	b := splitLinesPreserveEOL(newBytes)
	ops := computeDiffOps(a, b)

	// Find changed op indices and group into hunks separated by > 2*ctx unchanged lines.
	type span struct{ start, end int }
	var spans []span
	for i := 0; i < len(ops); i++ {
		if ops[i].kind == ' ' {
			continue
		}
		s := i - ctx
		if s < 0 {
			s = 0
		}
		e := i + 1 + ctx
		if e > len(ops) {
			e = len(ops)
		}
		if len(spans) > 0 && s <= spans[len(spans)-1].end {
			spans[len(spans)-1].end = e
		} else {
			spans = append(spans, span{start: s, end: e})
		}
	}
	if len(spans) == 0 {
		return ""
	}

	// Precompute 1-based line offsets for each op.
	oldLine := make([]int, len(ops)+1)
	newLine := make([]int, len(ops)+1)
	ol, nl := 1, 1
	for i, op := range ops {
		oldLine[i] = ol
		newLine[i] = nl
		if op.kind == ' ' || op.kind == '-' {
			ol++
		}
		if op.kind == ' ' || op.kind == '+' {
			nl++
		}
	}
	oldLine[len(ops)] = ol
	newLine[len(ops)] = nl

	var out strings.Builder
	fmt.Fprintf(&out, "diff --git a/%s b/%s\n", relPath, relPath)
	fmt.Fprintf(&out, "--- a/%s\n", relPath)
	fmt.Fprintf(&out, "+++ b/%s\n", relPath)

	for _, sp := range spans {
		oc, nc := 0, 0
		for i := sp.start; i < sp.end; i++ {
			if ops[i].kind == ' ' || ops[i].kind == '-' {
				oc++
			}
			if ops[i].kind == ' ' || ops[i].kind == '+' {
				nc++
			}
		}
		osIdx := oldLine[sp.start]
		nsIdx := newLine[sp.start]
		if oc == 0 {
			osIdx--
		}
		if nc == 0 {
			nsIdx--
		}
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", osIdx, oc, nsIdx, nc)
		for i := sp.start; i < sp.end; i++ {
			op := ops[i]
			out.WriteByte(op.kind)
			out.WriteString(op.line.text)
			out.WriteByte('\n')
			if !op.line.hasNewline {
				out.WriteString("\\ No newline at end of file\n")
			}
		}
	}
	return out.String()
}

// ParseUnifiedDiff is Lockshift's single strict internal patch parser (spec/10 §1.1, §1.2).
// It rejects binary diffs, renames, copies, symlink modes (120000), setuid/setgid,
// world-writable modes, mode loosening, exec-bit escalation, duplicate/case-colliding
// paths, path traversal, and denylisted targets.
func ParseUnifiedDiff(patchBytes []byte) ([]PatchFile, error) {
	if bytes.IndexByte(patchBytes, 0) >= 0 {
		return nil, fmt.Errorf("%w: NUL byte in patch", ErrBinaryPatch)
	}
	lines := strings.Split(string(patchBytes), "\n")
	// Drop single trailing empty element from final '\n'.
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	var files []PatchFile
	seenLower := make(map[string]string)
	var cur *PatchFile
	var curHunk *PatchHunk

	flushHunk := func() {
		if cur != nil && curHunk != nil {
			cur.Hunks = append(cur.Hunks, *curHunk)
			curHunk = nil
		}
	}
	flushFile := func() error {
		flushHunk()
		if cur == nil {
			return nil
		}
		if cur.OldPath == "" || cur.NewPath == "" {
			return fmt.Errorf("fix: incomplete patch header for %q", SanitizeTerminal(cur.RelPath))
		}
		if cur.OldPath == "/dev/null" || cur.NewPath == "/dev/null" {
			return fmt.Errorf("fix: file creation/deletion via patch is rejected (%s -> %s)",
				SanitizeTerminal(cur.OldPath), SanitizeTerminal(cur.NewPath))
		}
		if cur.OldPath != cur.NewPath {
			return fmt.Errorf("fix: mismatched patch paths %q vs %q",
				SanitizeTerminal(cur.OldPath), SanitizeTerminal(cur.NewPath))
		}
		norm, err := NormalizeRepoPath(cur.OldPath)
		if err != nil {
			return err
		}
		if denied, reason := IsDenylisted(norm); denied {
			return fmt.Errorf("%w: %s (%s)", ErrDenylisted, SanitizeTerminal(norm), reason)
		}
		lower := strings.ToLower(norm)
		if prev, exists := seenLower[lower]; exists {
			return fmt.Errorf("%w: duplicate or case-colliding target %q (conflicts with %q)",
				ErrPathTraversal, SanitizeTerminal(norm), SanitizeTerminal(prev))
		}
		seenLower[lower] = norm
		cur.RelPath = norm
		files = append(files, *cur)
		cur = nil
		return nil
	}

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if curHunk != nil {
			if strings.HasPrefix(line, `\ No newline at end of file`) {
				if len(curHunk.Lines) > 0 {
					curHunk.Lines[len(curHunk.Lines)-1].NoNewline = true
				}
				continue
			}
			// Check if we've finished this hunk's expected line counts.
			oldSeen, newSeen := hunkCounts(curHunk)
			if oldSeen >= curHunk.OldCount && newSeen >= curHunk.NewCount {
				flushHunk()
			} else {
				if len(line) == 0 {
					return nil, fmt.Errorf("fix: unexpected empty line inside hunk at line %d", i+1)
				}
				kind := line[0]
				if kind != ' ' && kind != '-' && kind != '+' {
					return nil, fmt.Errorf("fix: invalid hunk prefix %q at line %d", kind, i+1)
				}
				curHunk.Lines = append(curHunk.Lines, PatchLine{
					Kind:    kind,
					Content: line[1:],
				})
				continue
			}
		}

		// Outside a hunk (header or between hunks).
		if strings.HasPrefix(line, "GIT binary patch") || strings.HasPrefix(line, "Binary files ") {
			return nil, fmt.Errorf("%w: line %d", ErrBinaryPatch, i+1)
		}
		if strings.HasPrefix(line, "rename from ") || strings.HasPrefix(line, "rename to ") ||
			strings.HasPrefix(line, "copy from ") || strings.HasPrefix(line, "copy to ") {
			return nil, fmt.Errorf("fix: rename/copy patches are rejected (line %d)", i+1)
		}
		if strings.HasPrefix(line, "diff --git ") {
			if err := flushFile(); err != nil {
				return nil, err
			}
			cur = &PatchFile{}
			continue
		}
		if strings.HasPrefix(line, "old mode ") {
			if cur == nil {
				cur = &PatchFile{}
			}
			m, err := parseMode(strings.TrimPrefix(line, "old mode "))
			if err != nil {
				return nil, err
			}
			cur.OldMode = m
			cur.HasMode = true
			if err := checkSingleMode(m); err != nil {
				return nil, err
			}
			continue
		}
		if strings.HasPrefix(line, "new mode ") {
			if cur == nil {
				cur = &PatchFile{}
			}
			m, err := parseMode(strings.TrimPrefix(line, "new mode "))
			if err != nil {
				return nil, err
			}
			cur.NewMode = m
			cur.HasMode = true
			if err := checkModeTransition(cur.OldMode, cur.NewMode); err != nil {
				return nil, err
			}
			continue
		}
		if strings.HasPrefix(line, "new file mode ") || strings.HasPrefix(line, "deleted file mode ") {
			m, err := parseMode(strings.TrimSpace(line[strings.LastIndexByte(line, ' ')+1:]))
			if err != nil {
				return nil, err
			}
			if err := checkSingleMode(m); err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("fix: file creation/deletion mode headers are rejected (line %d)", i+1)
		}
		if strings.HasPrefix(line, "index ") {
			continue
		}
		if strings.HasPrefix(line, "--- ") {
			if cur == nil {
				cur = &PatchFile{}
			} else if cur.OldPath != "" {
				if err := flushFile(); err != nil {
					return nil, err
				}
				cur = &PatchFile{}
			}
			p, err := stripDiffPrefix(strings.TrimPrefix(line, "--- "), "a/")
			if err != nil {
				return nil, err
			}
			cur.OldPath = p
			continue
		}
		if strings.HasPrefix(line, "+++ ") {
			if cur == nil {
				return nil, fmt.Errorf("fix: +++ without --- at line %d", i+1)
			}
			p, err := stripDiffPrefix(strings.TrimPrefix(line, "+++ "), "b/")
			if err != nil {
				return nil, err
			}
			cur.NewPath = p
			continue
		}
		if strings.HasPrefix(line, "@@ ") {
			if cur == nil {
				return nil, fmt.Errorf("fix: hunk header without file header at line %d", i+1)
			}
			h, err := parseHunkHeader(line)
			if err != nil {
				return nil, fmt.Errorf("fix: line %d: %w", i+1, err)
			}
			curHunk = &h
			continue
		}
		if line == "" {
			continue
		}
		return nil, fmt.Errorf("fix: unexpected line in patch at line %d: %q", i+1, SanitizeTerminal(line))
	}
	if err := flushFile(); err != nil {
		return nil, err
	}
	// Verify every hunk line count matches header.
	for _, pf := range files {
		for hi, h := range pf.Hunks {
			osCnt, nsCnt := hunkCounts(&h)
			if osCnt != h.OldCount || nsCnt != h.NewCount {
				return nil, fmt.Errorf("fix: hunk %d in %s count mismatch (got -%d/+%d, want -%d/+%d)",
					hi+1, SanitizeTerminal(pf.RelPath), osCnt, nsCnt, h.OldCount, h.NewCount)
			}
		}
	}
	return files, nil
}

func hunkCounts(h *PatchHunk) (oldCount, newCount int) {
	for _, l := range h.Lines {
		if l.Kind == ' ' || l.Kind == '-' {
			oldCount++
		}
		if l.Kind == ' ' || l.Kind == '+' {
			newCount++
		}
	}
	return oldCount, newCount
}

func stripDiffPrefix(raw, prefix string) (string, error) {
	// Strip optional tab timestamp if present (we still reject paths outside root).
	if tab := strings.IndexByte(raw, '\t'); tab >= 0 {
		raw = raw[:tab]
	}
	raw = strings.TrimSpace(raw)
	if raw == "/dev/null" {
		return raw, nil
	}
	if strings.HasPrefix(raw, prefix) {
		return strings.TrimPrefix(raw, prefix), nil
	}
	return raw, nil
}

func parseMode(raw string) (uint32, error) {
	val, err := strconv.ParseUint(strings.TrimSpace(raw), 8, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid mode %q", ErrModeEscalation, SanitizeTerminal(raw))
	}
	return uint32(val), nil
}

func checkSingleMode(mode uint32) error {
	fileType := mode & 0o170000
	if fileType == 0o120000 {
		return fmt.Errorf("%w: symlink mode 120000 forbidden", ErrModeEscalation)
	}
	if fileType != 0 && fileType != 0o100000 {
		return fmt.Errorf("%w: non-regular mode %o forbidden", ErrModeEscalation, mode)
	}
	if mode&0o06000 != 0 {
		return fmt.Errorf("%w: setuid/setgid bit forbidden (%o)", ErrModeEscalation, mode)
	}
	if mode&0o00002 != 0 {
		return fmt.Errorf("%w: world-writable bit forbidden (%o)", ErrModeEscalation, mode)
	}
	return nil
}

func checkModeTransition(oldMode, newMode uint32) error {
	if err := checkSingleMode(newMode); err != nil {
		return err
	}
	if oldMode == 0 {
		return nil
	}
	if err := checkSingleMode(oldMode); err != nil {
		return err
	}
	oldPerm := oldMode & 0o777
	newPerm := newMode & 0o777
	// Reject any executable bit escalation (e.g. 0644 -> 0755).
	if (newPerm&0o111) & ^(oldPerm&0o111) != 0 {
		return fmt.Errorf("%w: executable bit escalation %o -> %o forbidden", ErrModeEscalation, oldPerm, newPerm)
	}
	// Reject loosening group/other permissions (e.g. 0600 -> 0644).
	if (newPerm&0o077) & ^(oldPerm&0o077) != 0 {
		return fmt.Errorf("%w: permission loosening %o -> %o forbidden", ErrModeEscalation, oldPerm, newPerm)
	}
	return nil
}

func parseHunkHeader(line string) (PatchHunk, error) {
	// Format: @@ -oldStart[,oldCount] +newStart[,newCount] @@ [optional section]
	end := strings.Index(line[3:], " @@")
	if end < 0 {
		return PatchHunk{}, fmt.Errorf("malformed hunk header %q", SanitizeTerminal(line))
	}
	spec := strings.TrimSpace(line[3 : 3+end])
	parts := strings.Fields(spec)
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "-") || !strings.HasPrefix(parts[1], "+") {
		return PatchHunk{}, fmt.Errorf("malformed hunk range %q", SanitizeTerminal(line))
	}
	osIdx, oc, err := parseRange(parts[0][1:])
	if err != nil {
		return PatchHunk{}, err
	}
	nsIdx, nc, err := parseRange(parts[1][1:])
	if err != nil {
		return PatchHunk{}, err
	}
	return PatchHunk{
		OldStart: osIdx,
		OldCount: oc,
		NewStart: nsIdx,
		NewCount: nc,
	}, nil
}

func parseRange(s string) (start, count int, err error) {
	if comma := strings.IndexByte(s, ','); comma >= 0 {
		start, err = strconv.Atoi(s[:comma])
		if err != nil {
			return 0, 0, err
		}
		count, err = strconv.Atoi(s[comma+1:])
		if err != nil {
			return 0, 0, err
		}
		return start, count, nil
	}
	start, err = strconv.Atoi(s)
	if err != nil {
		return 0, 0, err
	}
	return start, 1, nil
}

// ApplyUnifiedDiffInMemory applies pf strictly to orig without fuzzy offsets.
// If any context or removal line differs byte-for-byte, returns ErrPatchNotApplicable.
func ApplyUnifiedDiffInMemory(orig []byte, pf PatchFile) ([]byte, error) {
	src := splitLinesPreserveEOL(orig)
	var out []rawLine
	srcIdx := 0

	for hi, h := range pf.Hunks {
		targetStart := h.OldStart - 1
		if h.OldCount == 0 {
			targetStart = h.OldStart
		}
		if targetStart < srcIdx || targetStart > len(src) {
			return nil, fmt.Errorf("%w: %s hunk %d start %d out of range (cursor=%d, len=%d)",
				ErrPatchNotApplicable, SanitizeTerminal(pf.RelPath), hi+1, h.OldStart, srcIdx, len(src))
		}
		// Copy untouched lines before hunk.
		out = append(out, src[srcIdx:targetStart]...)
		srcIdx = targetStart

		for li, l := range h.Lines {
			wantNL := !l.NoNewline
			switch l.Kind {
			case ' ':
				if srcIdx >= len(src) || src[srcIdx].text != l.Content || src[srcIdx].hasNewline != wantNL {
					return nil, fmt.Errorf("%w: %s hunk %d line %d context mismatch",
						ErrPatchNotApplicable, SanitizeTerminal(pf.RelPath), hi+1, li+1)
				}
				out = append(out, src[srcIdx])
				srcIdx++
			case '-':
				if srcIdx >= len(src) || src[srcIdx].text != l.Content || src[srcIdx].hasNewline != wantNL {
					return nil, fmt.Errorf("%w: %s hunk %d line %d removal mismatch",
						ErrPatchNotApplicable, SanitizeTerminal(pf.RelPath), hi+1, li+1)
				}
				srcIdx++
			case '+':
				out = append(out, rawLine{text: l.Content, hasNewline: wantNL})
			default:
				return nil, fmt.Errorf("%w: invalid op %q", ErrPatchNotApplicable, l.Kind)
			}
		}
	}

	out = append(out, src[srcIdx:]...)
	return joinLinesPreserveEOL(out), nil
}

// VerifySymmetry parses both forward and back patches, applies forward to orig,
// then back to the intermediate result, and asserts byte-for-byte equality with orig.
// It also asserts applying forward twice fails when the patch actually modifies bytes.
func VerifySymmetry(orig []byte, fwdBytes, backBytes []byte, relPath string) ([]byte, error) {
	fwdFiles, err := ParseUnifiedDiff(fwdBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse forward: %v", ErrSymmetryFailed, err)
	}
	backFiles, err := ParseUnifiedDiff(backBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse back: %v", ErrSymmetryFailed, err)
	}
	if len(fwdFiles) != 1 || fwdFiles[0].RelPath != relPath {
		return nil, fmt.Errorf("%w: forward patch target mismatch for %s", ErrSymmetryFailed, relPath)
	}
	if len(backFiles) != 1 || backFiles[0].RelPath != relPath {
		return nil, fmt.Errorf("%w: back patch target mismatch for %s", ErrSymmetryFailed, relPath)
	}

	mid, err := ApplyUnifiedDiffInMemory(orig, fwdFiles[0])
	if err != nil {
		return nil, fmt.Errorf("%w: apply forward: %v", ErrSymmetryFailed, err)
	}
	restored, err := ApplyUnifiedDiffInMemory(mid, backFiles[0])
	if err != nil {
		return nil, fmt.Errorf("%w: apply back: %v", ErrSymmetryFailed, err)
	}
	if !bytes.Equal(orig, restored) {
		return nil, fmt.Errorf("%w: %s round-trip bytes differ (orig=%d, restored=%d)",
			ErrSymmetryFailed, relPath, len(orig), len(restored))
	}
	if !bytes.Equal(orig, mid) {
		if _, err2 := ApplyUnifiedDiffInMemory(mid, fwdFiles[0]); err2 == nil {
			return nil, fmt.Errorf("%w: forward patch for %s unexpectedly applied twice", ErrSymmetryFailed, relPath)
		}
	}
	return mid, nil
}
