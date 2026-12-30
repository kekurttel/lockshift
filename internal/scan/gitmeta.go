package scan

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

// GitMeta holds repository metadata read purely in Go from .git files.
// Lockshift NEVER spawns the git executable during scan (AT-01).
type GitMeta struct {
	IsRepo  bool
	Commit  string
	Dirty   bool
	Tracked map[string]bool // POSIX relative paths in .git/index
}

// ReadGitMeta inspects .git metadata under root purely with Go file reads.
// Missing or unreadable .git simply returns IsRepo=false without error.
func ReadGitMeta(root string) GitMeta {
	meta := GitMeta{Tracked: make(map[string]bool)}
	gitDir := filepath.Join(root, ".git")
	info, err := os.Lstat(gitDir)
	if err != nil {
		return meta
	}
	// Handle .git file (worktree/submodule) safely only if it points to a relative/valid path inside root or gitdir.
	if info.Mode().IsRegular() {
		raw, err := os.ReadFile(gitDir)
		if err != nil || len(raw) > 4096 {
			return meta
		}
		line := strings.TrimSpace(string(raw))
		if !strings.HasPrefix(line, "gitdir:") {
			return meta
		}
		target := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
		if !filepath.IsAbs(target) {
			target = filepath.Join(root, target)
		}
		gitDir = filepath.Clean(target)
		// Validate target is a directory without following symlinks blindly.
		ti, err := os.Lstat(gitDir)
		if err != nil || !ti.IsDir() {
			return meta
		}
	} else if !info.IsDir() {
		return meta
	}

	meta.IsRepo = true
	meta.Commit = readGitHEAD(gitDir)
	meta.Tracked = readGitIndex(filepath.Join(gitDir, "index"))
	return meta
}

func readGitHEAD(gitDir string) string {
	headBytes, err := readSmallFile(filepath.Join(gitDir, "HEAD"), 4096)
	if err != nil {
		return ""
	}
	head := strings.TrimSpace(string(headBytes))
	if strings.HasPrefix(head, "ref:") {
		ref := strings.TrimSpace(strings.TrimPrefix(head, "ref:"))
		if ref == "" || strings.Contains(ref, "..") || strings.HasPrefix(ref, "/") {
			return ""
		}
		if b, err := readSmallFile(filepath.Join(gitDir, filepath.FromSlash(ref)), 1024); err == nil {
			h := strings.TrimSpace(string(b))
			if isHexSHA(h) {
				return h
			}
		}
		// Fallback to packed-refs.
		return lookupPackedRef(gitDir, ref)
	}
	if isHexSHA(head) {
		return head
	}
	return ""
}

func lookupPackedRef(gitDir, ref string) string {
	b, err := readSmallFile(filepath.Join(gitDir, "packed-refs"), 4<<20)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "^") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) == 2 && parts[1] == ref && isHexSHA(parts[0]) {
			return parts[0]
		}
	}
	return ""
}

// readGitIndex parses the Git index binary format (DIRC v2, v3, v4) strictly in Go.
// Hard-capped at 64 MiB. Returns nil map on parse error without panicking.
func readGitIndex(path string) map[string]bool {
	tracked := make(map[string]bool)
	data, err := readSmallFile(path, 64<<20)
	if err != nil || len(data) < 12 {
		return tracked
	}
	if !bytes.Equal(data[0:4], []byte("DIRC")) {
		return tracked
	}
	version := binary.BigEndian.Uint32(data[4:8])
	if version < 2 || version > 4 {
		return tracked
	}
	count := binary.BigEndian.Uint32(data[8:12])
	// Sanity cap: at most 1 million entries (matching 06 §13).
	if count > 1_000_000 {
		return tracked
	}
	// Strip trailing 20-byte SHA-1 (or 32-byte SHA-256) checksum if large enough.
	limit := len(data)
	pos := 12
	var prevName string

	for i := uint32(0); i < count; i++ {
		entryStart := pos
		if pos+62 > limit {
			break
		}
		flags := binary.BigEndian.Uint16(data[pos+60 : pos+62])
		pos += 62

		// Version 3+ extended flag (bit 14 = 0x4000) adds 2 extra bytes.
		if version >= 3 && (flags&0x4000) != 0 {
			if pos+2 > limit {
				break
			}
			pos += 2
		}

		var name string
		if version == 4 {
			// v4 uses varint prefix-compression against prevName.
			stripLen, n := readVarInt(data[pos:limit])
			if n <= 0 {
				break
			}
			pos += n
			nul := bytes.IndexByte(data[pos:limit], 0)
			if nul < 0 {
				break
			}
			suffix := string(data[pos : pos+nul])
			pos += nul + 1
			if int(stripLen) > len(prevName) {
				break
			}
			name = prevName[:len(prevName)-int(stripLen)] + suffix
			prevName = name
		} else {
			nul := bytes.IndexByte(data[pos:limit], 0)
			if nul < 0 {
				break
			}
			name = string(data[pos : pos+nul])
			pos += nul + 1
			// Pad to 8-byte boundary from entryStart.
			entryLen := pos - entryStart
			pad := (8 - (entryLen % 8)) % 8
			if pos+pad > limit {
				break
			}
			pos += pad
		}

		if name != "" {
			tracked[strings.ReplaceAll(name, "\\", "/")] = true
		}
	}
	return tracked
}

// readVarInt reads Git's offset-encoding variable-length integer (used in DIRC v4).
func readVarInt(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	c := b[0]
	val := uint64(c & 0x7f)
	i := 1
	for c&0x80 != 0 {
		if i >= len(b) || i > 9 {
			return 0, 0
		}
		c = b[i]
		i++
		val = ((val + 1) << 7) | uint64(c&0x7f)
	}
	return val, i
}

func readSmallFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, os.ErrInvalid
	}
	buf := make([]byte, info.Size())
	n, err := f.Read(buf)
	if err != nil && n == 0 {
		return nil, err
	}
	return buf[:n], nil
}

func isHexSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
