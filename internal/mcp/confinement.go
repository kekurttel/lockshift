package mcp

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/kekurttel/lockshift/internal/model"
)

const (
	maxWorkspaceFileBytes = 16 << 20 // 16 MiB
	maxConfigFileBytes    = 4 << 20  // 4 MiB
)

var (
	errPathEscape = errors.New("path escapes workspace root")
	errSymlink    = errors.New("refusing to follow symlink")
)

// resolveWorkspaceRoot validates and canonicalizes the workspace root directory.
func resolveWorkspaceRoot(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", errors.New("workspace directory is required")
	}
	if strings.ContainsRune(dir, 0) {
		return "", errors.New("workspace directory contains NUL byte")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolve workspace root: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("workspace root %s: %w", abs, err)
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("workspace root %s: %w", resolved, err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("workspace root %s is not a directory", resolved)
	}
	return resolved, nil
}

// confinePath verifies that userPath (relative to root, or absolute inside root) stays strictly
// within root after cleaning and symlink resolution.
func confinePath(root, userPath string) (absPath, relSlash string, err error) {
	if strings.ContainsRune(userPath, 0) {
		return "", "", fmt.Errorf("%w: NUL byte in path", errPathEscape)
	}
	raw := strings.TrimSpace(userPath)
	if raw == "" || raw == "." {
		return root, ".", nil
	}
	var candidate string
	if filepath.IsAbs(raw) {
		candidate = filepath.Clean(raw)
	} else {
		candidate = filepath.Clean(filepath.Join(root, filepath.FromSlash(raw)))
	}
	if !isWithinRoot(root, candidate) {
		return "", "", fmt.Errorf("%w: %s", errPathEscape, userPath)
	}

	// Check symlinks along existing components so a symlink inside the workspace cannot escape.
	resolved, err := evalDeepestExisting(candidate)
	if err != nil {
		return "", "", err
	}
	if !isWithinRoot(root, resolved) {
		return "", "", fmt.Errorf("%w (symlink target outside workspace): %s", errPathEscape, userPath)
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("%w: %s", errPathEscape, userPath)
	}
	return resolved, filepath.ToSlash(rel), nil
}

func isWithinRoot(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// evalDeepestExisting resolves symlinks on the deepest existing prefix of path, then re-joins
// any non-existent trailing segments.
func evalDeepestExisting(path string) (string, error) {
	clean := filepath.Clean(path)
	var tail []string
	cur := clean
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !os.IsNotExist(err) {
			// A dangling symlink inside workspace should still be rejected cleanly.
			if lst, lerr := os.Lstat(cur); lerr == nil && lst.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("%w: %s", errSymlink, cur)
			}
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

// readFileConfined opens a regular file strictly inside root with O_NOFOLLOW and caps bytes read.
func readFileConfined(root, relOrAbs string, maxBytes int64) ([]byte, error) {
	_, relSlash, err := confinePath(root, relOrAbs)
	if err != nil {
		return nil, err
	}
	if relSlash == "." {
		return nil, errors.New("path refers to directory, not file")
	}
	osRoot, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = osRoot.Close() }()

	relOS := filepath.FromSlash(relSlash)
	f, err := osRoot.OpenFile(relOS, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", relSlash)
	}
	if maxBytes > 0 && fi.Size() > maxBytes {
		return nil, fmt.Errorf("%s exceeds %d byte read limit", relSlash, maxBytes)
	}
	if maxBytes <= 0 {
		maxBytes = maxWorkspaceFileBytes
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s exceeds %d byte read limit", relSlash, maxBytes)
	}
	return data, nil
}

func ensureLockshiftDir(root string) (string, error) {
	dir := filepath.Join(root, ".lockshift")
	if lst, err := os.Lstat(dir); err == nil {
		if lst.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: .lockshift", errSymlink)
		}
		if !lst.IsDir() {
			return "", errors.New(".lockshift exists and is not a directory")
		}
		return dir, nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

func insideDir(root, candidate string) bool {
	if root == "" || candidate == "" {
		return false
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return false
	}
	if r, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = r
	}
	if c, err := evalDeepestExisting(absCand); err == nil {
		absCand = c
	}
	return isWithinRoot(absRoot, absCand)
}

func loadWorkspaceIfExists(root string) (*model.Workspace, []string, error) {
	wsPath := filepath.Join(root, ".lockshift", "workspace.yaml")
	if _, err := os.Lstat(wsPath); os.IsNotExist(err) {
		return nil, nil, nil
	} else if err != nil {
		return nil, nil, err
	}
	data, err := readFileConfined(root, ".lockshift/workspace.yaml", maxWorkspaceFileBytes)
	if err != nil {
		return nil, nil, err
	}
	ws, doc, err := model.ParseWorkspaceBytes(data)
	if err != nil {
		return nil, nil, err
	}
	var warns []string
	if doc != nil {
		warns = doc.Warnings
	}
	return ws, warns, nil
}

func workspaceIDFromRoot(root string) string {
	ws, _, err := loadWorkspaceIfExists(root)
	if err == nil && ws != nil && ws.Workspace.ID != "" {
		return ws.Workspace.ID
	}
	return "local"
}

func loadInventoryConfined(root string) (*model.Inventory, error) {
	data, err := readFileConfined(root, ".lockshift/inventory.json", maxWorkspaceFileBytes)
	if err != nil {
		return nil, err
	}
	return model.UnmarshalInventory(data)
}

func loadExceptionsIfExists(root string) (*model.ExceptionsFile, error) {
	excPath := filepath.Join(root, ".lockshift", "exceptions.yaml")
	if _, err := os.Lstat(excPath); os.IsNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	data, err := readFileConfined(root, ".lockshift/exceptions.yaml", maxWorkspaceFileBytes)
	if err != nil {
		return nil, err
	}
	exc, _, err := model.ParseExceptionsBytes(data)
	if err != nil {
		return nil, err
	}
	return exc, nil
}

func findPlanStep(root, stepID string) (*model.Plan, *model.Step, error) {
	data, err := readFileConfined(root, ".lockshift/plan.yaml", maxWorkspaceFileBytes)
	if err != nil {
		return nil, nil, err
	}
	p, _, err := model.ParsePlanBytes(data)
	if err != nil {
		return nil, nil, err
	}
	for i := range p.Steps {
		if p.Steps[i].ID == stepID {
			return p, &p.Steps[i], nil
		}
	}
	return p, nil, fmt.Errorf("step %q not found in .lockshift/plan.yaml", stepID)
}

func stepRepoFilesFromInventory(root string, step *model.Step, inv *model.Inventory) []string {
	if step == nil || inv == nil {
		return nil
	}
	assetSet := make(map[string]bool, len(step.Assets))
	for _, id := range step.Assets {
		assetSet[id] = true
	}
	seen := make(map[string]bool)
	var files []string
	for _, a := range inv.Assets {
		if !assetSet[a.ID] || a.Locator.File == "" {
			continue
		}
		rel := a.Locator.File
		if filepath.IsAbs(rel) {
			if r, err := filepath.Rel(root, rel); err == nil && !strings.HasPrefix(r, "..") {
				rel = r
			}
		}
		rel = filepath.ToSlash(filepath.Clean(rel))
		if !seen[rel] {
			seen[rel] = true
			files = append(files, rel)
		}
	}
	sort.Strings(files)
	return files
}

func mergeAssetsByID(existing, incoming []model.Asset) []model.Asset {
	byID := make(map[string]model.Asset, len(existing)+len(incoming))
	for _, a := range existing {
		byID[a.ID] = a
	}
	for _, a := range incoming {
		byID[a.ID] = a
	}
	out := make([]model.Asset, 0, len(byID))
	for _, a := range byID {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func keepImportedAndProbed(root string, inv *model.Inventory) int {
	prev, err := loadInventoryConfined(root)
	if err != nil {
		return 0
	}
	var kept []model.Asset
	for _, a := range prev.Assets {
		fromImportOrProbe := false
		for _, s := range a.Sources {
			if s.Source == model.SourceImport || s.Source == model.SourceTLS || s.Source == model.SourceStartTLS || s.Source == model.SourceSSH {
				fromImportOrProbe = true
				break
			}
		}
		if fromImportOrProbe {
			kept = append(kept, a)
		}
	}
	if len(kept) == 0 {
		return 0
	}
	inv.Assets = mergeAssetsByID(inv.Assets, kept)
	inv.Coverage.AssetsFound = len(inv.Assets)
	return len(kept)
}

func writeFileConfinedAtomic(root, relSlash string, data []byte, perm os.FileMode) error {
	_, cleanRel, err := confinePath(root, relSlash)
	if err != nil {
		return err
	}
	dirRel := filepath.Dir(filepath.FromSlash(cleanRel))
	base := filepath.Base(filepath.FromSlash(cleanRel))
	if dirRel != "." {
		if err := os.MkdirAll(filepath.Join(root, dirRel), 0o755); err != nil {
			return err
		}
	}
	osRoot, err := os.OpenRoot(filepath.Join(root, dirRel))
	if err != nil {
		return err
	}
	defer func() { _ = osRoot.Close() }()

	if lst, err := osRoot.Lstat(base); err == nil && lst.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", errSymlink, cleanRel)
	}
	tmp := fmt.Sprintf(".%s.tmp.%d", base, os.Getpid())
	f, err := osRoot.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = osRoot.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = osRoot.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = osRoot.Remove(tmp)
		return err
	}
	if err := osRoot.Rename(tmp, base); err != nil {
		_ = osRoot.Remove(tmp)
		return err
	}
	return nil
}
