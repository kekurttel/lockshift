package fix

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

// NormalizeRepoPath validates and normalizes a repository-relative POSIX path.
// Rejects absolute paths, parent traversal, NUL bytes, trailing dots/spaces,
// NTFS ADS colons, and Windows 8.3 short-name aliases (~).
func NormalizeRepoPath(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: empty path", ErrPathTraversal)
	}
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("%w: NUL byte in path", ErrPathTraversal)
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "\\") {
		return "", fmt.Errorf("%w: absolute path %q", ErrPathTraversal, SanitizeTerminal(raw))
	}
	// Reject Windows drive letters or NTFS alternate data streams (':').
	if strings.Contains(raw, ":") {
		return "", fmt.Errorf("%w: colon not allowed in path %q", ErrPathTraversal, SanitizeTerminal(raw))
	}
	p := strings.ReplaceAll(raw, "\\", "/")
	parts := strings.Split(p, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: invalid segment in %q", ErrPathTraversal, SanitizeTerminal(raw))
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return "", fmt.Errorf("%w: trailing dot or space in %q", ErrPathTraversal, SanitizeTerminal(raw))
		}
		if strings.Contains(seg, "~") && isWindowsShortAlias(seg) {
			return "", fmt.Errorf("%w: Windows 8.3 alias pattern in %q", ErrPathTraversal, SanitizeTerminal(raw))
		}
	}
	clean := path.Clean(p)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("%w: %q", ErrPathTraversal, SanitizeTerminal(raw))
	}
	return clean, nil
}

func isWindowsShortAlias(seg string) bool {
	idx := strings.IndexByte(seg, '~')
	if idx < 0 || idx+1 >= len(seg) {
		return false
	}
	// Match ~ followed by digit(s), optionally followed by extension.
	rest := seg[idx+1:]
	if dot := strings.IndexByte(rest, '.'); dot >= 0 {
		rest = rest[:dot]
	}
	if rest == "" {
		return false
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return false
		}
	}
	return true
}

// IsDenylisted enforces the hard denylist from spec/10 §1.2 rule 5 (AT-06).
// Matched case-insensitively and never overridable.
func IsDenylisted(relPath string) (bool, string) {
	lower := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	lower = strings.TrimPrefix(lower, "./")
	base := path.Base(lower)

	// Directory prefix rules.
	prefixRules := []struct {
		prefix string
		reason string
	}{
		{".git/", ".git directory is forbidden"},
		{".githooks/", ".githooks directory is forbidden"},
		{".github/workflows/", "CI/CD workflow files are forbidden"},
		{".github/actions/", "CI/CD action files are forbidden"},
		{".buildkite/", "CI/CD config directory is forbidden"},
		{".husky/", "git hook manager directory is forbidden"},
		{".vscode/", "editor config directory is forbidden"},
		{".lockshift/", "Lockshift control directory cannot be patched"},
	}
	for _, r := range prefixRules {
		if strings.HasPrefix(lower, r.prefix) || lower == strings.TrimSuffix(r.prefix, "/") {
			return true, r.reason
		}
	}

	// Exact relative path rules.
	exactPaths := map[string]string{
		".circleci/config.yml": "CI/CD config is forbidden",
		".circleci/config.yaml": "CI/CD config is forbidden",
	}
	if reason, ok := exactPaths[lower]; ok {
		return true, reason
	}

	// Exact basename rules.
	exactBases := map[string]string{
		".gitmodules":            "git metadata file is forbidden",
		".gitattributes":         "git attributes file is forbidden",
		".gitlab-ci.yml":         "CI/CD config is forbidden",
		".gitlab-ci.yaml":        "CI/CD config is forbidden",
		"azure-pipelines.yml":    "CI/CD config is forbidden",
		"azure-pipelines.yaml":   "CI/CD config is forbidden",
		"jenkinsfile":            "CI/CD config is forbidden",
		"codeowners":             "governance file is forbidden",
		".pre-commit-config.yaml": "hook config is forbidden",
		".pre-commit-config.yml": "hook config is forbidden",
		"makefile":               "build-time code execution file is forbidden",
		"setup.py":               "build-time code execution file is forbidden",
		"build.rs":               "build-time code execution file is forbidden",
		"build.gradle":           "build-time code execution file is forbidden",
		"build.gradle.kts":       "build-time code execution file is forbidden",
		".env":                   "credential file is forbidden",
	}
	if reason, ok := exactBases[base]; ok {
		return true, reason
	}

	if strings.HasPrefix(base, ".env.") {
		return true, "environment credential file is forbidden"
	}
	if strings.HasPrefix(base, "secrets.") || strings.HasPrefix(base, "credentials.") {
		return true, "credential filename is forbidden"
	}

	ext := path.Ext(base)
	switch ext {
	case ".secret", ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".pkcs12", ".tfstate":
		return true, "key/credential/state file extension is forbidden"
	case ".exe", ".dll", ".so", ".dylib", ".a", ".o", ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".wasm", ".bin":
		return true, "binary or archive file extension is forbidden"
	}
	if strings.HasSuffix(lower, ".tfstate.backup") {
		return true, "terraform state backup file is forbidden"
	}

	return false, ""
}

var (
	rePEMPrivateKey = regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	rePGPPrivateKey = regexp.MustCompile(`(?i)-----BEGIN PGP PRIVATE KEY BLOCK-----`)
	reOpenVPNTag    = regexp.MustCompile(`(?i)<(key|tls-auth|tls-crypt|tls-crypt-v2)>`)
	reWireGuardKey  = regexp.MustCompile(`(?im)^\s*(PrivateKey|PresharedKey)\s*=\s*\S+`)
	reAgeSecretKey  = regexp.MustCompile(`AGE-SECRET-KEY-[0-9A-Z]+`)
	reJWKPrivate    = regexp.MustCompile(`"(d|p|q|dp|dq|qi|oth|k|priv)"\s*:`)
	reJWKKty        = regexp.MustCompile(`"kty"\s*:`)
	reK8sKindSecret = regexp.MustCompile(`(?im)(^\s*kind\s*:\s*["']?Secret["']?\s*$|\"kind\"\s*:\s*\"Secret\")`)
	reK8sDataField  = regexp.MustCompile(`(?im)(^\s*(data|stringData|binaryData)\s*:|\"(\\u0064ata|data|stringData|binaryData)\"\s*:)`)
)

// DetectEmbeddedSecret checks whether content contains embedded private key or
// secret material per spec/10 §1.2 rule 8 (AT-09). It returns ONLY a safe label,
// NEVER any secret bytes.
func DetectEmbeddedSecret(content []byte) (bool, string) {
	if len(content) == 0 {
		return false, ""
	}
	// Check raw and unescaped \u0064ata forms.
	if rePEMPrivateKey.Match(content) {
		return true, "pem-private-key"
	}
	if rePGPPrivateKey.Match(content) {
		return true, "pgp-private-key"
	}
	if reOpenVPNTag.Match(content) {
		return true, "openvpn-embedded-secret"
	}
	if reWireGuardKey.Match(content) {
		return true, "wireguard-private-or-psk"
	}
	if reAgeSecretKey.Match(content) {
		return true, "age-secret-key"
	}
	if reJWKKty.Match(content) && reJWKPrivate.Match(content) {
		return true, "jwk-private-member"
	}
	if reK8sKindSecret.Match(content) && reK8sDataField.Match(content) {
		return true, "k8s-secret-data"
	}
	return false, ""
}

// IsBinaryContent reports whether data appears to be binary (contains NUL byte
// or invalid UTF-8 ratio exceeding a conservative threshold).
func IsBinaryContent(data []byte) bool {
	if bytes.IndexByte(data, 0) >= 0 {
		return true
	}
	if len(data) == 0 {
		return false
	}
	sample := data
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	if !utf8.Valid(sample) {
		// Allow trailing partial rune at truncation boundary.
		if len(data) > 8192 {
			for trim := 1; trim <= 3 && len(sample)-trim > 0; trim++ {
				if utf8.Valid(sample[:len(sample)-trim]) {
					return false
				}
			}
		}
		return true
	}
	return false
}

// SHA256Hex returns the lowercase hex SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// OpenRootConfined opens repoRoot as a confined os.Root handle, refusing if
// repoRoot itself is a symlink or not a directory.
func OpenRootConfined(repoRoot string) (*os.Root, error) {
	if repoRoot == "" {
		return nil, fmt.Errorf("%w: empty repository root", ErrPathTraversal)
	}
	abs, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("fix: resolve repo root: %w", err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return nil, fmt.Errorf("fix: stat repo root: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: repository root is a symlink", ErrSymlink)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: repository root is not a directory", ErrNonRegular)
	}
	return os.OpenRoot(abs)
}

// OpenLockshiftRoot ensures .lockshift/ (and optionally creates it) is a real
// directory (never a symlink) and returns a confined os.Root handle for it.
func OpenLockshiftRoot(repoRoot *os.Root, create bool) (*os.Root, error) {
	info, err := repoRoot.Lstat(".lockshift")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && create {
			if err := repoRoot.Mkdir(".lockshift", 0o755); err != nil && !errors.Is(err, os.ErrExist) {
				return nil, fmt.Errorf("fix: create .lockshift: %w", err)
			}
			info, err = repoRoot.Lstat(".lockshift")
		}
		if err != nil {
			return nil, fmt.Errorf("fix: stat .lockshift: %w", err)
		}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: .lockshift is a symlink", ErrSymlink)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: .lockshift is not a directory", ErrNonRegular)
	}
	return repoRoot.OpenRoot(".lockshift")
}

// EnsureDirNoFollow verifies each path segment under root is a real directory
// (never a symlink), creating missing directories with perm.
func EnsureDirNoFollow(root *os.Root, relDir string, perm os.FileMode) error {
	clean, err := NormalizeRepoPath(relDir)
	if err != nil {
		return err
	}
	parts := strings.Split(clean, "/")
	cur := ""
	for _, seg := range parts {
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		info, err := root.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if mkErr := root.Mkdir(cur, perm); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
					return fmt.Errorf("fix: mkdir %q: %w", cur, mkErr)
				}
				info, err = root.Lstat(cur)
			}
			if err != nil {
				return fmt.Errorf("fix: lstat %q: %w", cur, err)
			}
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: directory component %q is a symlink", ErrSymlink, cur)
		}
		if !info.IsDir() {
			return fmt.Errorf("%w: directory component %q is not a directory", ErrNonRegular, cur)
		}
	}
	return nil
}

// OpenReadRegularNoFollow reads a regular non-symlink, non-hardlink file inside root.
func OpenReadRegularNoFollow(root *os.Root, relPath string) ([]byte, os.FileInfo, error) {
	clean, err := NormalizeRepoPath(relPath)
	if err != nil {
		return nil, nil, err
	}
	// Check every parent directory component is not a symlink.
	if dir := path.Dir(clean); dir != "." {
		parts := strings.Split(dir, "/")
		cur := ""
		for _, seg := range parts {
			if cur == "" {
				cur = seg
			} else {
				cur = cur + "/" + seg
			}
			di, err := root.Lstat(cur)
			if err != nil {
				return nil, nil, err
			}
			if di.Mode()&os.ModeSymlink != 0 {
				return nil, nil, fmt.Errorf("%w: parent %q is a symlink", ErrSymlink, SanitizeTerminal(cur))
			}
			if !di.IsDir() {
				return nil, nil, fmt.Errorf("%w: parent %q is not a directory", ErrNonRegular, SanitizeTerminal(cur))
			}
		}
	}

	linfo, err := root.Lstat(clean)
	if err != nil {
		return nil, nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("%w: %s", ErrSymlink, SanitizeTerminal(clean))
	}
	if !linfo.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: %s", ErrNonRegular, SanitizeTerminal(clean))
	}

	f, err := root.OpenFile(clean, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, fmt.Errorf("%w: %s", ErrSymlink, SanitizeTerminal(clean))
		}
		return nil, nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: %s", ErrNonRegular, SanitizeTerminal(clean))
	}
	if err := checkNoHardlink(info, clean); err != nil {
		return nil, nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, 32*1024*1024+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > 32*1024*1024 {
		return nil, nil, fmt.Errorf("fix: file %s exceeds 32 MiB patch limit", SanitizeTerminal(clean))
	}
	return data, info, nil
}

func checkNoHardlink(info os.FileInfo, relPath string) error {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if st.Nlink > 1 {
			return fmt.Errorf("%w: %s (nlink=%d)", ErrHardlink, SanitizeTerminal(relPath), st.Nlink)
		}
	}
	return nil
}

// CheckCleanTree validates that repoRoot is a clean git repository with no
// hostile git config/attributes and no in-progress merge/rebase (AT-01, spec/10 §2).
func CheckCleanTree(repoRoot string) error {
	abs, err := filepath.Abs(repoRoot)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDirtyTree, err)
	}
	root, err := OpenRootConfined(abs)
	if err != nil {
		return err
	}
	defer root.Close()

	gitInfo, err := root.Lstat(".git")
	if err != nil {
		return fmt.Errorf("%w: %s", ErrNotGitRepo, SanitizeTerminal(abs))
	}
	if gitInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: .git is a symlink", ErrSymlink)
	}
	if !gitInfo.IsDir() {
		return fmt.Errorf("%w: .git is not a directory (external gitdir redirection rejected)", ErrDirtyTree)
	}

	gitRoot, err := root.OpenRoot(".git")
	if err != nil {
		return fmt.Errorf("%w: open .git: %v", ErrDirtyTree, err)
	}
	defer gitRoot.Close()

	// Reject in-progress git operations.
	for _, marker := range []string{"MERGE_HEAD", "REBASE_HEAD", "CHERRY_PICK_HEAD", "BISECT_LOG"} {
		if _, err := gitRoot.Lstat(marker); err == nil {
			return fmt.Errorf("%w: git operation in progress (%s exists)", ErrDirtyTree, marker)
		}
	}

	// Pre-flight allowlist check on .git/config (spec/10 §2.2 rule 2).
	if cfgData, _, err := OpenReadRegularNoFollow(gitRoot, "config"); err == nil {
		if err := validateGitConfig(cfgData); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: inspect .git/config: %v", ErrDirtyTree, err)
	}

	// Scan .gitattributes and .git/info/attributes for filter= or diff= drivers.
	if attrData, _, err := OpenReadRegularNoFollow(root, ".gitattributes"); err == nil {
		if err := validateGitAttributes(attrData, ".gitattributes"); err != nil {
			return err
		}
	}
	if attrData, _, err := OpenReadRegularNoFollow(gitRoot, "info/attributes"); err == nil {
		if err := validateGitAttributes(attrData, ".git/info/attributes"); err != nil {
			return err
		}
	}

	// Hardened git status with empty env, empty read-only hooksPath, fsmonitor=false.
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return fmt.Errorf("%w: git binary not found for clean-tree check", ErrDirtyTree)
	}
	emptyHooks, err := os.MkdirTemp("", "lockshift-empty-hooks-*")
	if err != nil {
		return fmt.Errorf("%w: create empty hooks dir: %v", ErrDirtyTree, err)
	}
	defer os.RemoveAll(emptyHooks)
	_ = os.Chmod(emptyHooks, 0o555)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	safePath := "/usr/local/bin:/usr/bin:/bin"
	if dir := filepath.Dir(gitBin); !strings.Contains(safePath, dir) {
		safePath = dir + ":" + safePath
	}

	gitDir := filepath.Join(abs, ".git")
	cmd := exec.CommandContext(ctx, gitBin,
		"--no-optional-locks",
		"--git-dir="+gitDir,
		"--work-tree="+abs,
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath="+emptyHooks,
		"-c", "core.pager=cat",
		"-c", "core.autocrlf=false",
		"-c", "diff.external=",
		"-c", "protocol.allow=never",
		"status", "--porcelain=v2", "--untracked-files=no",
	)
	cmd.Dir = abs
	cmd.Env = []string{
		"PATH=" + safePath,
		"HOME=/nonexistent",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_PAGER=cat",
		"LC_ALL=C",
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: git status failed: %s", ErrDirtyTree, SanitizeTerminal(string(out)))
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed != "" {
		return fmt.Errorf("%w: working tree has uncommitted tracked changes:\n%s", ErrDirtyTree, SanitizeTerminalMultiline(trimmed))
	}
	return nil
}

func validateGitConfig(data []byte) error {
	section := ""
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			baseSec := section
			if sp := strings.IndexAny(section, " \t\""); sp >= 0 {
				baseSec = section[:sp]
			}
			switch baseSec {
			case "filter", "diff", "alias", "include", "includeif", "credential":
				return fmt.Errorf("%w: forbidden .git/config section [%s]", ErrDirtyTree, SanitizeTerminal(baseSec))
			}
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		fullKey := section + "." + key
		switch {
		case fullKey == "core.worktree",
			fullKey == "core.fsmonitor",
			fullKey == "core.hookspath",
			fullKey == "core.sshcommand",
			fullKey == "core.gitproxy",
			fullKey == "core.askpass",
			fullKey == "core.alternaterefscommand",
			fullKey == "gpg.program",
			fullKey == "credential.helper":
			return fmt.Errorf("%w: forbidden .git/config directive %s", ErrDirtyTree, SanitizeTerminal(fullKey))
		case strings.HasPrefix(section, "extensions") && key != "objectformat":
			return fmt.Errorf("%w: unexpected .git/config extension %s", ErrDirtyTree, SanitizeTerminal(key))
		}
	}
	return nil
}

func validateGitAttributes(data []byte, name string) error {
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		for _, tok := range strings.Fields(lower) {
			if strings.HasPrefix(tok, "filter=") || strings.HasPrefix(tok, "diff=") || strings.HasPrefix(tok, "merge=") {
				return fmt.Errorf("%w: forbidden driver attribute in %s: %s", ErrDirtyTree, name, SanitizeTerminal(tok))
			}
		}
	}
	return nil
}

func isBidiControl(r rune) bool {
	switch r {
	case 0x061C, 0x200E, 0x200F,
		0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
		0x2066, 0x2067, 0x2068, 0x2069:
		return true
	}
	return false
}

// SanitizeTerminal renders C0 controls, DEL, C1 (U+0080..U+009F), ANSI/OSC/DCS
// escape sequences, and bidi controls visibly as <U+XXXX> (AT-19).
func SanitizeTerminal(s string) string {
	return sanitizeTerminalInternal(s, false)
}

// SanitizeTerminalMultiline behaves like SanitizeTerminal while keeping '\n' and '\t'.
func SanitizeTerminalMultiline(s string) string {
	return sanitizeTerminalInternal(s, true)
}

func sanitizeTerminalInternal(s string, allowLFAndTab bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, "<0x%02X>", s[i])
			i++
			continue
		}
		i += size
		if allowLFAndTab && (r == '\n' || r == '\t') {
			b.WriteRune(r)
			continue
		}
		if r <= 0x1F || r == 0x7F || (r >= 0x80 && r <= 0x9F) || isBidiControl(r) {
			fmt.Fprintf(&b, "<U+%04X>", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// SanitizeMarkdown neutralizes Markdown/HTML/prompt-injection payloads from
// untrusted repository text before embedding in README.md (AT-14, spec/10 §1.3).
func SanitizeMarkdown(s string) string {
	s = strings.ReplaceAll(s, "<!--", "&lt;!--")
	s = strings.ReplaceAll(s, "-->", "--&gt;")
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, "<0x%02X>", s[i])
			i++
			continue
		}
		i += size
		switch r {
		case '\r', '\n':
			b.WriteByte(' ')
		case '\\', '|', '`', '[', ']':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		default:
			if r <= 0x1F || r == 0x7F || (r >= 0x80 && r <= 0x9F) || isBidiControl(r) {
				fmt.Fprintf(&b, "<U+%04X>", r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// HasMixedEOL reports whether content mixes CRLF and bare LF line endings.
func HasMixedEOL(content []byte) bool {
	hasCRLF := bytes.Contains(content, []byte("\r\n"))
	if !hasCRLF {
		return false
	}
	stripped := bytes.ReplaceAll(content, []byte("\r\n"), nil)
	return bytes.Contains(stripped, []byte("\n"))
}

// FreeSpaceCheck verifies dir has at least 3*neededBytes + 1 MiB available.
func FreeSpaceCheck(dir string, neededBytes uint64) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return nil // non-fatal on exotic filesystems where Statfs is unsupported
	}
	avail := st.Bavail * uint64(st.Bsize)
	req := 3*neededBytes + 1024*1024
	if avail < req {
		return fmt.Errorf("fix: insufficient disk space (%d B available, need %d B)", avail, req)
	}
	return nil
}

// ValidatePatchScope checks that every file in patches is present in allowed (if non-empty).
func ValidatePatchScope(patches []PatchFile, allowed []string) error {
	if len(allowed) == 0 {
		return nil
	}
	allowSet := make(map[string]bool, len(allowed))
	for _, f := range allowed {
		norm, err := NormalizeRepoPath(f)
		if err != nil {
			return err
		}
		allowSet[norm] = true
	}
	for _, pf := range patches {
		if !allowSet[pf.RelPath] {
			return fmt.Errorf("%w: %s", ErrScopeViolation, SanitizeTerminal(pf.RelPath))
		}
	}
	return nil
}
