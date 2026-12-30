package scan

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/kekurttel/lockshift/internal/scan/config"
)

// Limits holds resource limits matching spec/06-detection.md §13.
type Limits struct {
	MaxSourceBytes int64
	MaxLockBytes   int64
	MaxImportBytes int64
	MaxFiles       int
	MaxFindingsPer int // findings per file and rule
	PerFileTimeout int64
}

// DefaultLimits returns the canonical limits from 06 §13.
func DefaultLimits() Limits {
	return Limits{
		MaxSourceBytes: 2 << 20,   // 2 MiB
		MaxLockBytes:   64 << 20,  // 64 MiB
		MaxImportBytes: 256 << 20, // 256 MiB
		MaxFiles:       1_000_000,
		MaxFindingsPer: 200,
		PerFileTimeout: 2, // seconds
	}
}

// WalkEntry represents one regular file discovered inside os.Root.
type WalkEntry struct {
	RelPath    string // POSIX relative path
	Size       int64
	Mode       uint32
	IsHardlink bool
	SkipWhy    string // non-empty if skipped during walk (symlink-out, hardlink, unreadable, etc.)
	SkipDetail string
	Incomplete bool // a part of the tree could not be read, so the scan is not complete
}

// WalkResult holds deterministically sorted discovered entries and ignored counts.
type WalkResult struct {
	Entries       []WalkEntry
	Skipped       []WalkEntry
	Archives      int
	TotalSeen     int
	HitFileLimit  bool
	GitIgnoredSet map[string]bool
}

// WalkRoot traverses root safely via Go's os.Root (Go 1.24+), rejecting symlinks
// escaping root, non-regular files (FIFOs/sockets/devices), and Unix hardlinks (nlink > 1, AT-16).
func WalkRoot(rootPath string, maxFiles int, lockshiftIgnore, gitIgnore, cliExclude *IgnoreMatcher) (WalkResult, *os.Root, error) {
	return walkRoot(rootPath, maxFiles, lockshiftIgnore, gitIgnore, cliExclude, nil)
}

// walkRoot also takes the files git tracks: a committed file is scanned even when a .gitignore
// pattern matches it, as git itself treats it.
func walkRoot(rootPath string, maxFiles int, lockshiftIgnore, gitIgnore, cliExclude *IgnoreMatcher, tracked map[string]bool) (WalkResult, *os.Root, error) {
	var res WalkResult
	res.GitIgnoredSet = make(map[string]bool)

	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return res, nil, err
	}

	absRoot, err := filepath.Abs(rootPath)
	if err != nil {
		root.Close()
		return res, nil, err
	}
	if real, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = real
	}
	rootPath = absRoot // WalkDir does not enter a root that is a symlink itself

	if maxFiles <= 0 {
		maxFiles = DefaultLimits().MaxFiles
	}

	var nested []nestedIgnore
	err = filepath.WalkDir(rootPath, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			rel, rerr := filepath.Rel(rootPath, fullPath)
			if rerr == nil && rel != "." {
				res.Skipped = append(res.Skipped, WalkEntry{
					RelPath:    filepath.ToSlash(rel),
					SkipWhy:    "unreadable",
					SkipDetail: "walk error",
					Incomplete: true,
				})
			}
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		rel, err := filepath.Rel(rootPath, fullPath)
		if err != nil || rel == "." {
			return nil
		}
		posixRel := filepath.ToSlash(rel)

		// Skip .git and .lockshift internal control directories.
		if base := path.Base(posixRel); base == ".git" || posixRel == ".lockshift" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		// Handle symlinks strictly: reject any symlink pointing outside root (AT-02).
		if d.Type()&fs.ModeSymlink != 0 {
			target, terr := os.Readlink(fullPath)
			if terr != nil {
				res.Skipped = append(res.Skipped, WalkEntry{RelPath: posixRel, SkipWhy: "symlink-out", SkipDetail: "unreadable symlink"})
				return nil
			}
			resolved := target
			if !filepath.IsAbs(resolved) {
				resolved = filepath.Join(filepath.Dir(fullPath), target)
			}
			if eval, eerr := filepath.EvalSymlinks(resolved); eerr == nil {
				resolved = eval
			} else {
				resolved = filepath.Clean(resolved)
			}
			if !isWithinRoot(absRoot, resolved) {
				res.Skipped = append(res.Skipped, WalkEntry{RelPath: posixRel, SkipWhy: "symlink-out", SkipDetail: "target escapes root"})
			}
			// Never follow symlinks during scan traversal.
			return nil
		}

		if d.IsDir() {
			if lockshiftIgnore.Match(posixRel, true) || cliExclude.Match(posixRel, true) {
				res.Skipped = append(res.Skipped, WalkEntry{RelPath: posixRel + "/", SkipWhy: "excluded", SkipDetail: "ignore rule; directory not entered"})
				return filepath.SkipDir
			}
			// Nested .gitignore files apply below their own directory.
			if m := loadIgnoreFile(fullPath, ".gitignore"); m != nil {
				nested = append(nested, nestedIgnore{posixRel + "/", m})
			}
			return nil
		}

		res.TotalSeen++
		if res.TotalSeen > maxFiles {
			res.HitFileLimit = true
			return fs.SkipAll
		}

		// Apply .lockshiftignore and --exclude.
		if (lockshiftIgnore != nil && lockshiftIgnore.Match(posixRel, false)) ||
			(cliExclude != nil && cliExclude.Match(posixRel, false)) {
			res.Skipped = append(res.Skipped, WalkEntry{RelPath: posixRel, SkipWhy: "excluded", SkipDetail: "ignore rule"})
			return nil
		}

		// Apply .gitignore — EXCEPT still scan keys and config files (06 §12)!
		if !tracked[posixRel] && gitIgnored(gitIgnore, nested, posixRel) {
			if !isKeyOrConfigName(posixRel) {
				res.GitIgnoredSet[posixRel] = true
				res.Skipped = append(res.Skipped, WalkEntry{RelPath: posixRel, SkipWhy: "ignored-by-git"})
				return nil
			}
		}

		// Archives are never opened (06 §13).
		if isArchiveExt(posixRel) {
			res.Archives++
			res.Skipped = append(res.Skipped, WalkEntry{RelPath: posixRel, SkipWhy: "archive"})
			return nil
		}

		info, ierr := d.Info()
		if ierr != nil {
			res.Skipped = append(res.Skipped, WalkEntry{RelPath: posixRel, SkipWhy: "unreadable", SkipDetail: "stat failed", Incomplete: true})
			return nil
		}
		// Regular files only (reject FIFOs, sockets, device nodes).
		if !info.Mode().IsRegular() {
			res.Skipped = append(res.Skipped, WalkEntry{RelPath: posixRel, SkipWhy: "unreadable", SkipDetail: "non-regular file"})
			return nil
		}
		// Reject Unix hardlinks (nlink > 1, AT-16).
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
			res.Skipped = append(res.Skipped, WalkEntry{RelPath: posixRel, SkipWhy: "hardlink", SkipDetail: "nlink > 1"})
			return nil
		}

		res.Entries = append(res.Entries, WalkEntry{
			RelPath: posixRel,
			Size:    info.Size(),
			Mode:    uint32(info.Mode().Perm()),
		})
		return nil
	})
	if err != nil {
		root.Close()
		return res, nil, err
	}

	// Deterministic lexicographical sorting regardless of filesystem directory order.
	sort.Slice(res.Entries, func(i, j int) bool {
		return res.Entries[i].RelPath < res.Entries[j].RelPath
	})
	sort.Slice(res.Skipped, func(i, j int) bool {
		return res.Skipped[i].RelPath < res.Skipped[j].RelPath
	})
	return res, root, nil
}

type nestedIgnore struct {
	dir     string // with a trailing slash
	matcher *IgnoreMatcher
}

// gitIgnored asks the deepest .gitignore that has a rule for the file.
func gitIgnored(rootRules *IgnoreMatcher, nested []nestedIgnore, relPath string) bool {
	for i := len(nested) - 1; i >= 0; i-- {
		if rel, ok := strings.CutPrefix(relPath, nested[i].dir); ok {
			if ignored, decided := nested[i].matcher.decide(rel, false); decided {
				return ignored
			}
		}
	}
	return rootRules.Match(relPath, false)
}

func isWithinRoot(absRoot, candidate string) bool {
	absRoot = filepath.Clean(absRoot)
	candidate = filepath.Clean(candidate)
	if absRoot == candidate {
		return true
	}
	return strings.HasPrefix(candidate, absRoot+string(filepath.Separator))
}

func isArchiveExt(posixRel string) bool {
	ext := strings.ToLower(path.Ext(posixRel))
	switch ext {
	case ".zip", ".jar", ".war", ".ear", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".whl", ".egg", ".gem", ".nupkg", ".iso":
		return true
	}
	return false
}

func isKeyOrConfigName(posixRel string) bool {
	low := strings.ToLower(path.Base(posixRel))
	ext := path.Ext(low)
	switch ext {
	case ".pem", ".key", ".der", ".p12", ".pfx", ".jks", ".jceks", ".crt", ".cer", ".csr", ".crl", ".jwk", ".jwks", ".ppk", ".gpg", ".pgp", ".ovpn", ".pub", ".env":
		return true
	}
	if strings.HasPrefix(low, "id_rsa") || strings.HasPrefix(low, "id_ecdsa") || strings.HasPrefix(low, "id_ed25519") || strings.HasPrefix(low, "id_dsa") ||
		strings.HasPrefix(low, "wg") && strings.HasSuffix(low, ".conf") ||
		low == ".env" || strings.HasPrefix(low, ".env.") ||
		low == "nginx.conf" || low == "httpd.conf" || low == "sshd_config" || low == "postgresql.conf" || low == "openssl.cnf" || low == "java.security" {
		return true
	}
	t := config.DetectConfigType(posixRel)
	return t != "" && t != "docker" && ClassifyScope(posixRel, nil) != "vendor"
}
