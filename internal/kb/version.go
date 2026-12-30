package kb

import (
	"strconv"
	"strings"
	"unicode"
)

// parsedVersion holds epoch + upstream numeric/alpha segments + Debian revision.
type parsedVersion struct {
	epoch    int
	upstream string
	revision string
}

// CompareVersions compares two software version strings with support for:
//   - optional dpkg/rpm epochs (`1:3.0.13`)
//   - Go prefixes (`go1.24.1`, `v0.23.27`)
//   - distro suffixes (`3.0.13-0ubuntu3`, `3.5.4-1~deb13u1`, `10.6p2`)
//   - pre-release tilde (`~` sorts before empty/end, e.g., `3.5.0~rc1 < 3.5.0`)
//   - pre-release tags (`alpha`, `beta`, `rc` sort before final release)
//
// Returns -1 if a < b, 0 if equal, +1 if a > b.
func CompareVersions(a, b string) int {
	pa := splitVersion(a)
	pb := splitVersion(b)
	if pa.epoch != pb.epoch {
		if pa.epoch < pb.epoch {
			return -1
		}
		return 1
	}
	if c := compareSegment(pa.upstream, pb.upstream); c != 0 {
		return c
	}
	return compareSegment(pa.revision, pb.revision)
}

func splitVersion(raw string) parsedVersion {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "go")
	s = strings.TrimPrefix(s, "v")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx] // ignore build metadata
	}
	var pv parsedVersion
	if idx := strings.IndexByte(s, ':'); idx > 0 {
		if ep, err := strconv.Atoi(s[:idx]); err == nil && ep >= 0 {
			pv.epoch = ep
			s = s[idx+1:]
		}
	}
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pv.upstream = s[:idx]
		pv.revision = s[idx+1:]
	} else {
		pv.upstream = s
	}
	return pv
}

func compareSegment(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		// Handle tilde (`~`) first: it sorts before EVERYTHING, including end-of-string.
		if ia < len(a) && a[ia] == '~' && (ib >= len(b) || b[ib] != '~') {
			return -1
		}
		if ib < len(b) && b[ib] == '~' && (ia >= len(a) || a[ia] != '~') {
			return 1
		}
		if ia < len(a) && ib < len(b) && a[ia] == '~' && b[ib] == '~' {
			ia++
			ib++
			continue
		}

		// Handle pre-release tag vs end-of-string: e.g. `3.5.0rc1` < `3.5.0` or `3.5.0-rc1` < `3.5.0`.
		if ia < len(a) && ib >= len(b) {
			if isPreReleasePrefix(a[ia:]) {
				return -1
			}
			if allZeroNumericSegments(a[ia:]) {
				return 0
			}
			return 1
		}
		if ib < len(b) && ia >= len(a) {
			if isPreReleasePrefix(b[ib:]) {
				return 1
			}
			if allZeroNumericSegments(b[ib:]) {
				return 0
			}
			return -1
		}

		// Skip matching dot separators.
		if a[ia] == '.' && b[ib] == '.' {
			ia++
			ib++
			continue
		}

		// If both start with digits, compare numerically.
		if isDigit(a[ia]) && isDigit(b[ib]) {
			na, nextA := nextDigit(a, ia)
			nb, nextB := nextDigit(b, ib)
			if c := compareNumericStrings(na, nb); c != 0 {
				return c
			}
			ia, ib = nextA, nextB
			continue
		}

		// Compare non-digit tokens (e.g. rc, alpha, beta, p, ubuntu, deb).
		ta, nextA := nextNonDigit(a, ia)
		tb, nextB := nextNonDigit(b, ib)
		if ta == tb {
			ia, ib = nextA, nextB
			continue
		}
		// Pre-release tag sorts below non-prerelease separator/letter.
		pa := preReleaseRank(ta)
		pb := preReleaseRank(tb)
		if pa != pb {
			if pa < pb {
				return -1
			}
			return 1
		}
		if ta < tb {
			return -1
		}
		return 1
	}
	return 0
}

func allZeroNumericSegments(s string) bool {
	if s == "" {
		return true
	}
	if s[0] != '.' {
		return false
	}
	parts := strings.Split(s[1:], ".")
	for _, p := range parts {
		if p == "" {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] != '0' {
				return false
			}
		}
	}
	return true
}

func isPreReleasePrefix(s string) bool {
	low := strings.ToLower(strings.TrimLeft(s, ".-_"))
	return strings.HasPrefix(low, "rc") ||
		strings.HasPrefix(low, "alpha") ||
		strings.HasPrefix(low, "beta") ||
		strings.HasPrefix(low, "pre") ||
		strings.HasPrefix(low, "dev")
}

func preReleaseRank(tok string) int {
	low := strings.ToLower(strings.TrimLeft(tok, ".-_"))
	switch {
	case strings.HasPrefix(low, "dev"):
		return -4
	case strings.HasPrefix(low, "alpha"):
		return -3
	case strings.HasPrefix(low, "beta"):
		return -2
	case strings.HasPrefix(low, "pre"), strings.HasPrefix(low, "rc"):
		return -1
	default:
		return 0
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func nextDigit(s string, i int) (string, int) {
	j := i
	for j < len(s) && isDigit(s[j]) {
		j++
	}
	return s[i:j], j
}

func nextNonDigit(s string, i int) (string, int) {
	j := i
	for j < len(s) && !isDigit(s[j]) && s[j] != '~' {
		r := rune(s[j])
		if r == '.' && j > i {
			break
		}
		if unicode.IsSpace(r) {
			break
		}
		j++
	}
	return s[i:j], j
}

func compareNumericStrings(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if a == "" {
		a = "0"
	}
	if b == "" {
		b = "0"
	}
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
