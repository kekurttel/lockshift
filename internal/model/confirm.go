package model

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/idna"
)

const (
	confirmationsFileName = "confirmations.json"
	localSaltFileName     = "local-salt"
	maxConfirmBytes       = 8 << 20 // 8 MiB
)

// ConfirmationConfig controls how the per-user confirmation store path is resolved and validated.
type ConfirmationConfig struct {
	// ConfigDir overrides resolved config dir (primarily for testing).
	ConfigDir string
	// IgnoreXDG forces os.UserHomeDir()/.config/lockshift instead of $XDG_CONFIG_HOME (CI flag --ignore-xdg).
	IgnoreXDG bool
	// ForbiddenRoots are repo/workspace roots that $XDG_CONFIG_HOME must NOT reside inside.
	ForbiddenRoots []string
	// Clock supplies timestamps for confirmed_at / revoked_at.
	Clock Clock
}

// ConfirmationStore manages user-bound local host probe confirmations outside git (AT-03).
type ConfirmationStore struct {
	dir     string
	file    string
	salt    []byte
	clock   Clock
	uid     int
	osUser  string
	entries []LocalConfirmation
}

// ResolveSafeConfigDir validates $XDG_CONFIG_HOME (or falls back to ~/.config/lockshift).
// It rejects relative paths, symlinks, non-owned dirs, group/world-writable dirs,
// or any path nested inside a scanned repository/workspace root (spec/05 §1.1, AT-03).
func ResolveSafeConfigDir(ignoreXDG bool, forbiddenRoots []string) (string, error) {
	var base string
	if !ignoreXDG {
		if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
			if !filepath.IsAbs(xdg) {
				return "", fmt.Errorf("XDG_CONFIG_HOME %q must be an absolute path", xdg)
			}
			base = filepath.Clean(xdg)
			if err := checkSafeDir(base, forbiddenRoots, "XDG_CONFIG_HOME"); err != nil {
				return "", err
			}
		}
	}
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
		base = filepath.Join(home, ".config")
	}
	dir := filepath.Join(base, "lockshift")
	if err := ensureNotInsideRoots(dir, forbiddenRoots); err != nil {
		return "", fmt.Errorf("config dir rejected: %w", err)
	}
	return dir, nil
}

func checkSafeDir(dir string, forbiddenRoots []string, label string) error {
	if err := ensureNotInsideRoots(dir, forbiddenRoots); err != nil {
		return fmt.Errorf("%s rejected: %w", label, err)
	}
	st, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", label, err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s %q must not be a symlink", label, dir)
	}
	if !st.IsDir() {
		return fmt.Errorf("%s %q is not a directory", label, dir)
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		if int(sys.Uid) != os.Getuid() {
			return fmt.Errorf("%s %q must be owned by uid %d (got %d)", label, dir, os.Getuid(), sys.Uid)
		}
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s %q must not be group/world-writable (mode %o)", label, dir, st.Mode().Perm())
	}
	return nil
}

func ensureNotInsideRoots(candidate string, roots []string) error {
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return err
	}
	evalCand := absCand
	if p, err := filepath.EvalSymlinks(absCand); err == nil {
		evalCand = p
	}
	for _, r := range roots {
		if r == "" {
			continue
		}
		absRoot, err := filepath.Abs(r)
		if err != nil {
			continue
		}
		evalRoot := absRoot
		if p, err := filepath.EvalSymlinks(absRoot); err == nil {
			evalRoot = p
		}
		if isWithin(absCand, absRoot) || isWithin(evalCand, evalRoot) {
			return fmt.Errorf("path %q is inside workspace/repository root %q", candidate, r)
		}
	}
	return nil
}

func isWithin(path, root string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// OpenConfirmationStore opens and hardens confirmations.json and local-salt.
func OpenConfirmationStore(cfg ConfirmationConfig) (*ConfirmationStore, error) {
	dir := cfg.ConfigDir
	if dir == "" {
		var err error
		dir, err = ResolveSafeConfigDir(cfg.IgnoreXDG, cfg.ForbiddenRoots)
		if err != nil {
			return nil, err
		}
	} else {
		if err := ensureNotInsideRoots(dir, cfg.ForbiddenRoots); err != nil {
			return nil, fmt.Errorf("config dir rejected: %w", err)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create confirmation dir: %w", err)
	}
	if err := checkSafeDir(dir, cfg.ForbiddenRoots, "confirmation dir"); err != nil {
		return nil, err
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	uid := os.Getuid()
	osUserName := fmt.Sprintf("uid-%d", uid)
	if u, err := user.Current(); err == nil && u.Username != "" {
		osUserName = u.Username
	}
	s := &ConfirmationStore{
		dir:    dir,
		file:   filepath.Join(dir, confirmationsFileName),
		clock:  clock,
		uid:    uid,
		osUser: osUserName,
	}
	salt, err := s.loadOrCreateSalt()
	if err != nil {
		return nil, err
	}
	s.salt = salt
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *ConfirmationStore) loadOrCreateSalt() ([]byte, error) {
	p := filepath.Join(s.dir, localSaltFileName)
	data, err := readHardenedUserFile(p, 128, s.uid)
	if err == nil {
		raw, derr := hex.DecodeString(strings.TrimSpace(string(data)))
		if derr != nil || len(raw) != 32 {
			return nil, fmt.Errorf("corrupt local-salt file %s", p)
		}
		return raw, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate local salt: %w", err)
	}
	if err := writeAtomicNoFollow(p, []byte(hex.EncodeToString(salt)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return salt, nil
}

func (s *ConfirmationStore) load() error {
	data, err := readHardenedUserFile(s.file, maxConfirmBytes, s.uid)
	if err != nil {
		if os.IsNotExist(err) {
			s.entries = nil
			return nil
		}
		return err
	}
	var store ConfirmationStoreFile
	if err := json.Unmarshal(data, &store); err != nil {
		return fmt.Errorf("decode confirmations.json: %w", err)
	}
	if store.SchemaVersion != "" && store.SchemaVersion != SchemaVersion {
		if err := checkSchemaMajor(store.SchemaVersion); err != nil {
			return err
		}
	}
	s.entries = store.Entries
	return nil
}

func (s *ConfirmationStore) save() error {
	payload := ConfirmationStoreFile{
		SchemaVersion: SchemaVersion,
		Entries:       s.entries,
	}
	if payload.Entries == nil {
		payload.Entries = []LocalConfirmation{}
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeAtomicNoFollow(s.file, data, 0o600)
}

// readHardenedUserFile opens path with O_NOFOLLOW and enforces regular file,
// current OS UID ownership, and strict 0600 permissions (no group/other bits).
func readHardenedUserFile(path string, maxBytes int64, expectUID int) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		if int(sys.Uid) != expectUID {
			return nil, fmt.Errorf("%s owner uid %d does not match current uid %d", path, sys.Uid, expectUID)
		}
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s permissions %04o are too permissive; must be 0600", path, st.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s exceeds max size %d bytes", path, maxBytes)
	}
	return data, nil
}

// WorkspaceKey derives the locally salted workspace key:
// sha256(local_salt + "\x00" + workspace.id + "\x00" + canonical_repo_root).
func (s *ConfirmationStore) WorkspaceKey(workspaceID, canonicalRepoRoot string) string {
	cleanRoot := canonicalRepoRoot
	if abs, err := filepath.Abs(canonicalRepoRoot); err == nil {
		cleanRoot = abs
	}
	if eval, err := filepath.EvalSymlinks(cleanRoot); err == nil {
		cleanRoot = eval
	}
	h := sha256.New()
	h.Write(s.salt)
	h.Write([]byte{0})
	h.Write([]byte(workspaceID))
	h.Write([]byte{0})
	h.Write([]byte(cleanRoot))
	return hex.EncodeToString(h.Sum(nil))
}

// CanonicalHost normalizes a hostname or IP address: lowercase, trailing dot stripped,
// punycode-normalized (RFC 3492/5891), and IP-normalized (Unmap + canonical compressed IPv6).
func CanonicalHost(addr string) (string, error) {
	a := strings.TrimSpace(addr)
	if a == "" {
		return "", errors.New("empty host address")
	}
	// Strip optional IPv6 brackets.
	a = strings.TrimPrefix(strings.TrimSuffix(a, "]"), "[")
	if ip, err := netip.ParseAddr(a); err == nil {
		return ip.Unmap().String(), nil
	}
	a = strings.TrimSuffix(strings.ToLower(a), ".")
	ascii, err := idna.Lookup.ToASCII(a)
	if err != nil {
		return "", fmt.Errorf("invalid hostname %q: %w", addr, err)
	}
	return strings.TrimSuffix(strings.ToLower(ascii), "."), nil
}

// Confirm records or updates an active confirmation for the normalized 7-tuple.
func (s *ConfirmationStore) Confirm(workspaceKey, workspacePath, remoteURL, address string, port int, protocol, sni string, allowPrivate bool, resolvedIPs []string, note string) (LocalConfirmation, error) {
	if port < 1 || port > 65535 {
		return LocalConfirmation{}, fmt.Errorf("invalid port %d", port)
	}
	canonAddr, err := CanonicalHost(address)
	if err != nil {
		return LocalConfirmation{}, err
	}
	canonSNI := ""
	if sni != "" {
		canonSNI, err = CanonicalHost(sni)
		if err != nil {
			return LocalConfirmation{}, err
		}
	}
	proto := strings.ToLower(strings.TrimSpace(protocol))
	var remPtr *string
	if remoteURL != "" {
		r := remoteURL
		remPtr = &r
	}
	nowStr := s.clock().UTC().Format(time.RFC3339)
	entry := LocalConfirmation{
		WorkspaceKey:  workspaceKey,
		WorkspacePath: workspacePath,
		RemoteURL:     remPtr,
		Address:       canonAddr,
		Port:          port,
		Protocol:      proto,
		SNI:           canonSNI,
		OSUser:        s.osUser,
		OSUID:         s.uid,
		ConfirmedAt:   nowStr,
		AllowPrivate:  allowPrivate,
		ResolvedIPs:   append([]string(nil), resolvedIPs...),
		Note:          note,
	}

	replaced := false
	for i := range s.entries {
		if s.matchesTuple(s.entries[i], workspaceKey, canonAddr, port, proto, canonSNI, s.osUser, s.uid) && s.entries[i].RevokedAt == nil {
			s.entries[i] = entry
			replaced = true
			break
		}
	}
	if !replaced {
		s.entries = append(s.entries, entry)
	}
	if err := s.save(); err != nil {
		return LocalConfirmation{}, err
	}
	return entry, nil
}

// IsConfirmed checks for an active confirmation matching the normalized 7-tuple for the current OS UID.
func (s *ConfirmationStore) IsConfirmed(workspaceKey, address string, port int, protocol, sni string) (LocalConfirmation, bool) {
	canonAddr, err := CanonicalHost(address)
	if err != nil {
		return LocalConfirmation{}, false
	}
	canonSNI := ""
	if sni != "" {
		canonSNI, err = CanonicalHost(sni)
		if err != nil {
			return LocalConfirmation{}, false
		}
	}
	proto := strings.ToLower(strings.TrimSpace(protocol))
	for _, e := range s.entries {
		if e.RevokedAt != nil {
			continue
		}
		if s.matchesTuple(e, workspaceKey, canonAddr, port, proto, canonSNI, s.osUser, s.uid) {
			return e, true
		}
	}
	return LocalConfirmation{}, false
}

// Confirmed lists the active confirmations of the current OS user for one workspace.
func (s *ConfirmationStore) Confirmed(workspaceKey string) []LocalConfirmation {
	var out []LocalConfirmation
	for _, e := range s.entries {
		if e.RevokedAt == nil && e.WorkspaceKey == workspaceKey && e.OSUser == s.osUser && e.OSUID == s.uid {
			out = append(out, e)
		}
	}
	return out
}

// Revoke marks matching active confirmations as revoked.
func (s *ConfirmationStore) Revoke(workspaceKey, address string, port int, protocol, sni string) (bool, error) {
	canonAddr, err := CanonicalHost(address)
	if err != nil {
		return false, err
	}
	canonSNI := ""
	if sni != "" {
		canonSNI, err = CanonicalHost(sni)
		if err != nil {
			return false, err
		}
	}
	proto := strings.ToLower(strings.TrimSpace(protocol))
	revoked := false
	nowStr := s.clock().UTC().Format(time.RFC3339)
	for i := range s.entries {
		if s.entries[i].RevokedAt == nil && s.matchesTuple(s.entries[i], workspaceKey, canonAddr, port, proto, canonSNI, s.osUser, s.uid) {
			ts := nowStr
			s.entries[i].RevokedAt = &ts
			revoked = true
		}
	}
	if revoked {
		if err := s.save(); err != nil {
			return false, err
		}
	}
	return revoked, nil
}

// HasIPDrift reports whether any observedIP falls outside the confirmed ResolvedIPs list.
func (c LocalConfirmation) HasIPDrift(observedIPs []string) bool {
	if len(c.ResolvedIPs) == 0 || len(observedIPs) == 0 {
		return false
	}
	allowed := make(map[string]bool, len(c.ResolvedIPs))
	for _, ip := range c.ResolvedIPs {
		if a, err := netip.ParseAddr(ip); err == nil {
			allowed[a.Unmap().String()] = true
		} else {
			allowed[ip] = true
		}
	}
	for _, ip := range observedIPs {
		key := ip
		if a, err := netip.ParseAddr(ip); err == nil {
			key = a.Unmap().String()
		}
		if !allowed[key] {
			return true
		}
	}
	return false
}

func (s *ConfirmationStore) matchesTuple(e LocalConfirmation, workspaceKey, canonAddr string, port int, proto, canonSNI, osUser string, osUID int) bool {
	return e.WorkspaceKey == workspaceKey &&
		e.Address == canonAddr &&
		e.Port == port &&
		e.Protocol == proto &&
		e.SNI == canonSNI &&
		e.OSUser == osUser &&
		e.OSUID == osUID
}
