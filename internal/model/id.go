package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// slugPattern enforces lowercase safe identifiers without path traversal characters (AT-04).
var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// IsValidSlug reports whether s satisfies `^[a-z0-9][a-z0-9_-]{0,63}$`.
func IsValidSlug(s string) bool {
	return slugPattern.MatchString(s)
}

// ValidateSlug returns a contextual error if s is not a valid Lockshift slug.
func ValidateSlug(field, s string) error {
	if !IsValidSlug(s) {
		return fmt.Errorf("invalid %s %q: must match ^[a-z0-9][a-z0-9_-]{0,63}$", field, s)
	}
	return nil
}

// CodeLocator builds a line-number-free canonical locator for code/IaC/SQL/shell assets.
func CodeLocator(repoID, posixRelPath, enclosingSymbol string, ordinal int) string {
	p := strings.TrimPrefix(strings.ReplaceAll(posixRelPath, "\\", "/"), "./")
	return fmt.Sprintf("%s:%s#%s#%d", repoID, p, enclosingSymbol, ordinal)
}

// DepLocator builds a canonical locator for dependency lockfile/manifest assets.
func DepLocator(repoID, lockOrManifestPath, eco, pkgName string) string {
	p := strings.TrimPrefix(strings.ReplaceAll(lockOrManifestPath, "\\", "/"), "./")
	return fmt.Sprintf("%s:%s#pkg:%s:%s", repoID, p, eco, pkgName)
}

// ConfigLocator builds a canonical locator for config directive assets.
func ConfigLocator(repoID, posixRelPath, scopeKey, directive string) string {
	p := strings.TrimPrefix(strings.ReplaceAll(posixRelPath, "\\", "/"), "./")
	return fmt.Sprintf("%s:%s#cfg:%s:%s", repoID, p, scopeKey, directive)
}

// NetLocator builds a canonical locator for live TLS/STARTTLS/SSH endpoints.
func NetLocator(protocol, address string, port int, sni string) string {
	base := fmt.Sprintf("net:%s://%s:%d", strings.ToLower(protocol), strings.ToLower(address), port)
	if sni != "" && !strings.EqualFold(sni, address) {
		base += "#sni:" + strings.ToLower(strings.TrimSuffix(sni, "."))
	}
	return base
}

// KeyLocator builds a canonical locator for private key files (never hashes private keys).
func KeyLocator(repoID, posixRelPath string) string {
	p := strings.TrimPrefix(strings.ReplaceAll(posixRelPath, "\\", "/"), "./")
	return fmt.Sprintf("%s:%s#key", repoID, p)
}

// CertLocator builds a canonical locator for certificate files/chains using public SPKI prefix.
func CertLocator(repoID, posixRelPath, spkiSHA256Prefix string) string {
	p := strings.TrimPrefix(strings.ReplaceAll(posixRelPath, "\\", "/"), "./")
	return fmt.Sprintf("%s:%s#cert:%s", repoID, p, strings.ToLower(spkiSHA256Prefix))
}

// fullAssetHash computes the full 64-char lowercase hex SHA-256 of the canonical ID input.
func fullAssetHash(kind, system, canonicalLocator, algFamily, role string) string {
	input := kind + "\x00" + system + "\x00" + canonicalLocator + "\x00" + algFamily + "\x00" + role
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:])
}

// ComputeAssetID returns the stable deterministic 12-hex Asset ID (spec/05 §2.1).
func ComputeAssetID(kind, system, canonicalLocator, algFamily, role string) string {
	return fullAssetHash(kind, system, canonicalLocator, algFamily, role)[:12]
}

// ComputeAssetIDFor returns the stable deterministic 12-hex ID for an Asset.
func ComputeAssetIDFor(a Asset) string {
	return ComputeAssetID(string(a.Kind), a.System, a.Locator.Canonical, a.Algorithm.Family, string(a.Role))
}

// ResolveCollisions assigns deterministic IDs to all assets and extends colliding
// prefixes to the shortest even length (16, 20, 24, ..., 64) that separates them.
// It returns a sorted copy (by ID, then canonical locator) without mutating input slice order.
func ResolveCollisions(assets []Asset) []Asset {
	out := make([]Asset, len(assets))
	hashes := make([]string, len(assets))
	for i, a := range assets {
		out[i] = a
		hashes[i] = fullAssetHash(string(a.Kind), a.System, a.Locator.Canonical, a.Algorithm.Family, string(a.Role))
		out[i].ID = hashes[i][:12]
		out[i].IDExtended = false
	}

	// Iteratively extend any group sharing an ID prefix.
	for length := 12; length <= 64; length += 4 {
		groups := make(map[string][]int, len(out))
		for i := range out {
			groups[out[i].ID] = append(groups[out[i].ID], i)
		}
		extended := false
		for _, idxs := range groups {
			if len(idxs) <= 1 {
				continue
			}
			// Check if all entries in the collision group have distinct full hashes.
			nextLen := length + 4
			if nextLen > 64 {
				nextLen = 64
			}
			allSame := true
			for j := 1; j < len(idxs); j++ {
				if hashes[idxs[j]] != hashes[idxs[0]] {
					allSame = false
					break
				}
			}
			if allSame {
				continue
			}
			for _, idx := range idxs {
				out[idx].ID = hashes[idx][:nextLen]
				out[idx].IDExtended = true
			}
			extended = true
		}
		if !extended || length == 64 {
			break
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Locator.Canonical < out[j].Locator.Canonical
	})
	return out
}

// MatchOptions supplies optional content-hash and git-rename hints for Tier 2 matching.
type MatchOptions struct {
	// DeletedFiles lists repo-relative POSIX paths removed since the previous scan.
	DeletedFiles map[string]bool
	// AddedFiles lists repo-relative POSIX paths added since the previous scan.
	AddedFiles map[string]bool
	// FileSHA256 maps `repoID:posixPath` to content SHA-256 hex (never used for private keys).
	FileSHA256 map[string]string
	// GitRenames maps old `repoID:posixPath` to new `repoID:posixPath` (pure-Go parsed, no exec).
	GitRenames map[string]string
}

// MatchRenames performs the deterministic 4-tier matcher defined in spec/05 §2.2.
// Governance safety invariant (AT-12): heuristic tiers (2 & 3) NEVER auto-transfer
// `excepted`, `suppressed`, or `proved` states; such assets are reset to `open` with
// `RequiresReReview = true`.
func MatchRenames(prev, curr []Asset) (matched []RenamePair, remainingPrev, remainingCurr []Asset) {
	return MatchRenamesWithOptions(prev, curr, MatchOptions{})
}

type renameCandidate struct {
	pi    int
	ci    int
	tier  int
	score float64
	note  string
}

// MatchRenamesWithOptions is MatchRenames with optional Tier 2 file-move hints.
func MatchRenamesWithOptions(prev, curr []Asset, opts MatchOptions) (matched []RenamePair, remainingPrev, remainingCurr []Asset) {
	usedPrev := make([]bool, len(prev))
	usedCurr := make([]bool, len(curr))

	// Sort indices deterministically by ID so tie-breaking is order-independent.
	prevOrder := sortedAssetIndices(prev)
	currOrder := sortedAssetIndices(curr)

	// Tier 1: Exact ID match.
	currByID := make(map[string][]int, len(curr))
	for _, ci := range currOrder {
		currByID[curr[ci].ID] = append(currByID[curr[ci].ID], ci)
	}
	for _, pi := range prevOrder {
		if idxs := currByID[prev[pi].ID]; len(idxs) > 0 {
			for _, ci := range idxs {
				if usedCurr[ci] {
					continue
				}
				usedPrev[pi] = true
				usedCurr[ci] = true
				c := curr[ci]
				if c.FirstSeen == "" || (prev[pi].FirstSeen != "" && prev[pi].FirstSeen < c.FirstSeen) {
					c.FirstSeen = prev[pi].FirstSeen
				}
				matched = append(matched, RenamePair{
					Tier:             1,
					Score:            1.0,
					Prev:             prev[pi],
					Curr:             c,
					RequiresReReview: false,
				})
				break
			}
		}
	}

	// Build unmatched file sets to support Tier 2 detection when opts.DeletedFiles/AddedFiles not provided.
	prevFiles := make(map[string]bool)
	currFiles := make(map[string]bool)
	for _, a := range prev {
		if a.Locator.File != "" {
			prevFiles[a.RepoID+":"+a.Locator.File] = true
		}
	}
	for _, a := range curr {
		if a.Locator.File != "" {
			currFiles[a.RepoID+":"+a.Locator.File] = true
		}
	}
	fileDisappeared := func(a Asset) bool {
		if a.Locator.File == "" {
			return false
		}
		key := a.RepoID + ":" + a.Locator.File
		if opts.DeletedFiles != nil {
			return opts.DeletedFiles[a.Locator.File] || opts.DeletedFiles[key]
		}
		return !currFiles[key]
	}
	fileAppeared := func(a Asset) bool {
		if a.Locator.File == "" {
			return false
		}
		key := a.RepoID + ":" + a.Locator.File
		if opts.AddedFiles != nil {
			return opts.AddedFiles[a.Locator.File] || opts.AddedFiles[key]
		}
		return !prevFiles[key]
	}

	// Tier 2: File move.
	var t2 []renameCandidate
	for _, pi := range prevOrder {
		if usedPrev[pi] || !fileDisappeared(prev[pi]) {
			continue
		}
		for _, ci := range currOrder {
			if usedCurr[ci] || !fileAppeared(curr[ci]) {
				continue
			}
			p, c := prev[pi], curr[ci]
			if p.RepoID != c.RepoID || p.Kind != c.Kind || p.Algorithm.Family != c.Algorithm.Family ||
				p.Role != c.Role || p.Locator.Symbol != c.Locator.Symbol || p.Locator.Ordinal != c.Locator.Ordinal {
				continue
			}
			if p.Locator.File == c.Locator.File {
				continue
			}
			pKey := p.RepoID + ":" + p.Locator.File
			cKey := c.RepoID + ":" + c.Locator.File
			score := 0.0
			note := ""
			if opts.GitRenames != nil && (opts.GitRenames[pKey] == cKey || opts.GitRenames[p.Locator.File] == c.Locator.File) {
				score = 1.0
				note = "git rename metadata"
			} else if opts.FileSHA256 != nil && p.Kind != KindPrivateKey && c.Kind != KindPrivateKey &&
				opts.FileSHA256[pKey] != "" && opts.FileSHA256[pKey] == opts.FileSHA256[cKey] {
				score = 0.99
				note = "identical file content SHA-256"
			} else if j := evidenceJaccard(p, c); j >= 0.85 {
				score = j
				note = fmt.Sprintf("evidence-token Jaccard %.2f", j)
			}
			if score > 0 {
				t2 = append(t2, renameCandidate{pi: pi, ci: ci, tier: 2, score: score, note: note})
			}
		}
	}
	matched = append(matched, applyGreedyCandidates(prev, curr, t2, usedPrev, usedCurr)...)

	// Tier 3: Symbol rename (same repo & file, same kind/family/role/bits/curve, symbol changed).
	var t3 []renameCandidate
	for _, pi := range prevOrder {
		if usedPrev[pi] {
			continue
		}
		var cands []renameCandidate
		for _, ci := range currOrder {
			if usedCurr[ci] {
				continue
			}
			p, c := prev[pi], curr[ci]
			if p.Locator.File == "" || p.RepoID != c.RepoID || p.Locator.File != c.Locator.File {
				continue
			}
			if p.Kind != c.Kind || p.Algorithm.Family != c.Algorithm.Family || p.Role != c.Role {
				continue
			}
			if !sameIntPtr(p.Algorithm.Bits, c.Algorithm.Bits) || !sameStrPtr(p.Algorithm.Curve, c.Algorithm.Curve) {
				continue
			}
			if p.Locator.Symbol == c.Locator.Symbol {
				continue
			}
			lineDelta := absInt(p.Locator.Line - c.Locator.Line)
			sim := evidenceJaccard(p, c)
			score := 0.0
			note := ""
			if lineDelta <= 5 {
				// Score closer lines higher, keeping >= 0.80.
				score = 0.95 - float64(lineDelta)*0.02
				if sim > score {
					score = sim
				}
				note = fmt.Sprintf("symbol rename (line delta %d)", lineDelta)
			} else if sim >= 0.80 {
				score = sim
				note = fmt.Sprintf("symbol rename (token similarity %.2f)", sim)
			}
			if score >= 0.80 {
				cands = append(cands, renameCandidate{pi: pi, ci: ci, tier: 3, score: score, note: note})
			}
		}
		// Tier 4 ambiguity check: multiple candidates tying within 0.05 are NOT merged silently.
		if len(cands) > 1 {
			sort.Slice(cands, func(i, j int) bool {
				if cands[i].score != cands[j].score {
					return cands[i].score > cands[j].score
				}
				return curr[cands[i].ci].ID < curr[cands[j].ci].ID
			})
			if cands[0].score-cands[1].score < 0.05 {
				continue
			}
			cands = cands[:1]
		}
		t3 = append(t3, cands...)
	}
	matched = append(matched, applyGreedyCandidates(prev, curr, t3, usedPrev, usedCurr)...)

	// Collect remaining unmatched; attach Tier 4 suggested_match hints when candidates tie or score weakly.
	for _, pi := range prevOrder {
		if !usedPrev[pi] {
			remainingPrev = append(remainingPrev, prev[pi])
		}
	}
	for _, ci := range currOrder {
		if usedCurr[ci] {
			continue
		}
		c := curr[ci]
		var suggestions []string
		for _, p := range remainingPrev {
			if p.RepoID == c.RepoID && p.Kind == c.Kind && p.Algorithm.Family == c.Algorithm.Family && p.Role == c.Role {
				if p.Locator.File == c.Locator.File || evidenceJaccard(p, c) >= 0.40 {
					suggestions = append(suggestions, p.ID)
				}
			}
		}
		if len(suggestions) > 0 {
			sort.Strings(suggestions)
			c.SuggestedMatch = appendUniqueStrings(c.SuggestedMatch, suggestions...)
		}
		remainingCurr = append(remainingCurr, c)
	}
	return matched, remainingPrev, remainingCurr
}

func applyGreedyCandidates(prev, curr []Asset, cands []renameCandidate, usedPrev, usedCurr []bool) []RenamePair {
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		if prev[cands[i].pi].ID != prev[cands[j].pi].ID {
			return prev[cands[i].pi].ID < prev[cands[j].pi].ID
		}
		return curr[cands[i].ci].ID < curr[cands[j].ci].ID
	})

	// Detect reverse ambiguity for same curr asset tying within 0.05.
	bestForCurr := make(map[int][]float64)
	for _, cd := range cands {
		bestForCurr[cd.ci] = append(bestForCurr[cd.ci], cd.score)
	}

	var pairs []RenamePair
	for _, cd := range cands {
		if usedPrev[cd.pi] || usedCurr[cd.ci] {
			continue
		}
		if scores := bestForCurr[cd.ci]; len(scores) > 1 && scores[0]-scores[1] < 0.05 {
			continue
		}
		usedPrev[cd.pi] = true
		usedCurr[cd.ci] = true
		p := prev[cd.pi]
		c := curr[cd.ci]
		c.PreviousIDs = appendUniqueStrings(c.PreviousIDs, p.PreviousIDs...)
		c.PreviousIDs = appendUniqueStrings(c.PreviousIDs, p.ID)
		if p.FirstSeen != "" && (c.FirstSeen == "" || p.FirstSeen < c.FirstSeen) {
			c.FirstSeen = p.FirstSeen
		}
		// Never auto-transfer governance states across heuristic renames (AT-12).
		requiresReview := true
		note := cd.note
		switch p.State {
		case StateExcepted, StateSuppressed, StateProved:
			c.State = StateOpen
			c.ExceptionID = nil
			c.Suppression = nil
			note += fmt.Sprintf("; previous state %q NOT auto-transferred (review required)", p.State)
		}
		pairs = append(pairs, RenamePair{
			Tier:             cd.tier,
			Score:            cd.score,
			Prev:             p,
			Curr:             c,
			RequiresReReview: requiresReview,
			Note:             note,
		})
	}
	return pairs
}

func sortedAssetIndices(assets []Asset) []int {
	idxs := make([]int, len(assets))
	for i := range assets {
		idxs[i] = i
	}
	sort.Slice(idxs, func(i, j int) bool {
		if assets[idxs[i]].ID != assets[idxs[j]].ID {
			return assets[idxs[i]].ID < assets[idxs[j]].ID
		}
		return assets[idxs[i]].Locator.Canonical < assets[idxs[j]].Locator.Canonical
	})
	return idxs
}

func evidenceJaccard(a, b Asset) float64 {
	ta := evidenceTokens(a)
	tb := evidenceTokens(b)
	if len(ta) == 0 && len(tb) == 0 {
		return 0
	}
	inter := 0
	for k := range ta {
		if tb[k] {
			inter++
		}
	}
	union := len(ta) + len(tb) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

var tokenSplitRe = regexp.MustCompile(`[^a-zA-Z0-9_]+`)

func evidenceTokens(a Asset) map[string]bool {
	set := make(map[string]bool)
	for _, s := range a.Sources {
		for _, tok := range tokenSplitRe.Split(strings.ToLower(s.Evidence), -1) {
			if tok != "" {
				set[tok] = true
			}
		}
	}
	return set
}

func appendUniqueStrings(dst []string, items ...string) []string {
	seen := make(map[string]bool, len(dst))
	for _, s := range dst {
		seen[s] = true
	}
	for _, s := range items {
		if s != "" && !seen[s] {
			seen[s] = true
			dst = append(dst, s)
		}
	}
	return dst
}

func sameIntPtr(a, b *int) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func sameStrPtr(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
