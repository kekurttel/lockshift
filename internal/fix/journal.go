package fix

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"syscall"

	"github.com/kekurttel/lockshift/internal/model"
)

const (
	stateDirRel          = "state"
	lockFileRel          = "state/apply.lock"
	needsRecoveryFileRel = "state/needs-recovery"
	journalFileRel       = "state/journal.jsonl"
	backupsDirRel        = "state/backups"
)

// LockHandle holds an active advisory flock on .lockshift/state/apply.lock.
type LockHandle struct {
	file *os.File
	Meta LockMeta
}

// AcquireLock takes an exclusive non-blocking flock on .lockshift/state/apply.lock
// and writes lock metadata including a cryptographic nonce (spec/10 §7.1).
func AcquireLock(lockshiftRoot *os.Root, stepID, command string, clock model.Clock) (*LockHandle, error) {
	if err := EnsureDirNoFollow(lockshiftRoot, stateDirRel, 0o755); err != nil {
		return nil, err
	}
	f, err := lockshiftRoot.OpenFile(lockFileRel, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: apply.lock is a symlink", ErrSymlink)
		}
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrLockHeld
		}
		return nil, fmt.Errorf("fix: flock apply.lock: %w", err)
	}

	nonceBytes := make([]byte, 16)
	_, _ = rand.Read(nonceBytes)
	hostname, _ := os.Hostname()
	bootID := ""
	if b, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		bootID = strings.TrimSpace(string(b))
	}
	meta := LockMeta{
		PID:      os.Getpid(),
		BootID:   bootID,
		Hostname: hostname,
		Nonce:    hex.EncodeToString(nonceBytes),
		Command:  command,
		StepID:   stepID,
		StartedAt: nowTime(clock).Format("2006-01-02T15:04:05Z"),
	}
	encoded, _ := json.Marshal(meta)
	if err := f.Truncate(0); err == nil {
		_, _ = f.Seek(0, 0)
		_, _ = f.Write(append(encoded, '\n'))
		_ = f.Sync()
	}
	return &LockHandle{file: f, Meta: meta}, nil
}

// Release releases the advisory flock and closes the descriptor.
func (l *LockHandle) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	err := l.file.Close()
	l.file = nil
	return err
}

// HasNeedsRecovery reports whether .lockshift/state/needs-recovery exists.
func HasNeedsRecovery(lockshiftRoot *os.Root) (bool, string) {
	data, _, err := OpenReadRegularNoFollow(lockshiftRoot, needsRecoveryFileRel)
	if err != nil {
		return false, ""
	}
	return true, strings.TrimSpace(string(data))
}

// WriteNeedsRecovery persists the needs-recovery sentinel blocking new applies.
func WriteNeedsRecovery(lockshiftRoot *os.Root, stepID, journalID, reason string) error {
	if err := EnsureDirNoFollow(lockshiftRoot, stateDirRel, 0o755); err != nil {
		return err
	}
	payload := map[string]string{
		"step_id":    stepID,
		"journal_id": journalID,
		"reason":     reason,
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	return AtomicWriteFile(lockshiftRoot, needsRecoveryFileRel, append(b, '\n'), 0o644)
}

// ClearNeedsRecovery removes .lockshift/state/needs-recovery if present.
func ClearNeedsRecovery(lockshiftRoot *os.Root) error {
	err := lockshiftRoot.Remove(needsRecoveryFileRel)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// JournalWriter appends fsynced JSONL entries to .lockshift/state/journal.jsonl.
type JournalWriter struct {
	file      *os.File
	journalID string
	stepID    string
	command   string
	seq       int
	clock     model.Clock
}

// OpenJournal creates/appends to .lockshift/state/journal.jsonl with a new journal ID.
func OpenJournal(lockshiftRoot *os.Root, stepID, command string, clock model.Clock) (*JournalWriter, error) {
	if err := EnsureDirNoFollow(lockshiftRoot, stateDirRel, 0o755); err != nil {
		return nil, err
	}
	f, err := lockshiftRoot.OpenFile(journalFileRel, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: journal.jsonl is a symlink", ErrSymlink)
		}
		return nil, err
	}
	idBytes := make([]byte, 8)
	_, _ = rand.Read(idBytes)
	return &JournalWriter{
		file:      f,
		journalID: "jrn-" + hex.EncodeToString(idBytes),
		stepID:    stepID,
		command:   command,
		clock:     clock,
	}, nil
}

// ID returns the unique journal operation ID.
func (j *JournalWriter) ID() string { return j.journalID }

// Append writes and fsyncs one journal transition record.
func (j *JournalWriter) Append(entry JournalEntry) error {
	j.seq++
	entry.JournalID = j.journalID
	entry.Seq = j.seq
	entry.StepID = j.stepID
	if entry.Command == "" {
		entry.Command = j.command
	}
	if entry.Time == "" {
		entry.Time = nowTime(j.clock).Format("2006-01-02T15:04:05Z")
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if _, err := j.file.Write(append(raw, '\n')); err != nil {
		return err
	}
	return j.file.Sync()
}

// Close closes the underlying journal file descriptor.
func (j *JournalWriter) Close() error {
	if j == nil || j.file == nil {
		return nil
	}
	err := j.file.Close()
	j.file = nil
	return err
}

// ReadLatestJournalForStep reads .lockshift/state/journal.jsonl and returns all
// entries belonging to the most recent journal operation for stepID that
// recorded an intent file list (so repeated --recover/--resume calls stay idempotent).
func ReadLatestJournalForStep(lockshiftRoot *os.Root, stepID string) ([]JournalEntry, error) {
	data, _, err := OpenReadRegularNoFollow(lockshiftRoot, journalFileRel)
	if err != nil {
		return nil, err
	}
	var all []JournalEntry
	latestID := ""
	latestIntentID := ""
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e JournalEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			continue
		}
		if e.StepID == stepID {
			latestID = e.JournalID
			if e.State == "intent" && len(e.Files) > 0 {
				latestIntentID = e.JournalID
			}
			all = append(all, e)
		}
	}
	chosenID := latestIntentID
	if chosenID == "" {
		chosenID = latestID
	}
	if chosenID == "" {
		return nil, fmt.Errorf("fix: no journal entry found for step %s", SanitizeTerminal(stepID))
	}
	var out []JournalEntry
	for _, e := range all {
		if e.JournalID == chosenID {
			out = append(out, e)
		}
	}
	return out, nil
}

// AtomicWriteFile writes data to relPath inside root via a temp file
// (.lockshift-tmp-<hex>.tmp), preserves perm (and uid:gid when permitted), fsyncs
// the temp file, atomically renames it over relPath, and fsyncs the parent dir.
func AtomicWriteFile(root *os.Root, relPath string, data []byte, perm os.FileMode) error {
	clean, err := NormalizeRepoPath(relPath)
	if err != nil {
		return err
	}
	dir := path.Dir(clean)
	if dir != "." {
		if err := EnsureDirNoFollow(root, dir, 0o755); err != nil {
			return err
		}
	}

	// Capture existing uid/gid if target exists (best effort chown when permitted).
	var hasOwner bool
	var uid, gid int
	if existing, err := root.Lstat(clean); err == nil {
		if existing.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: refusing atomic write over symlink %s", ErrSymlink, SanitizeTerminal(clean))
		}
		if !existing.Mode().IsRegular() {
			return fmt.Errorf("%w: refusing atomic write over non-regular %s", ErrNonRegular, SanitizeTerminal(clean))
		}
		if err := checkNoHardlink(existing, clean); err != nil {
			return err
		}
		if st, ok := existing.Sys().(*syscall.Stat_t); ok {
			hasOwner = true
			uid = int(st.Uid)
			gid = int(st.Gid)
		}
	}

	randBuf := make([]byte, 8)
	_, _ = rand.Read(randBuf)
	tmpName := ".lockshift-tmp-" + hex.EncodeToString(randBuf) + ".tmp"
	tmpRel := tmpName
	if dir != "." {
		tmpRel = path.Join(dir, tmpName)
	}

	f, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return fmt.Errorf("fix: create temp file %s: %w", tmpRel, err)
	}
	cleanup := func() {
		_ = f.Close()
		_ = root.Remove(tmpRel)
	}

	if _, err := f.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("fix: write temp file %s: %w", tmpRel, err)
	}
	if err := f.Chmod(perm); err != nil {
		cleanup()
		return fmt.Errorf("fix: chmod temp file %s: %w", tmpRel, err)
	}
	if hasOwner {
		_ = f.Chown(uid, gid) // best-effort when running as root; ignore EPERM for non-root
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("fix: fsync temp file %s: %w", tmpRel, err)
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return fmt.Errorf("fix: close temp file %s: %w", tmpRel, err)
	}
	if err := root.Rename(tmpRel, clean); err != nil {
		_ = root.Remove(tmpRel)
		return fmt.Errorf("fix: rename %s -> %s: %w", tmpRel, clean, err)
	}
	// Best-effort parent dir fsync via root.Open.
	dirPath := "."
	if dir != "." {
		dirPath = dir
	}
	if df, err := root.Open(dirPath); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

// WriteBackup persists a non-secret pre-change byte snapshot under
// .lockshift/state/backups/<step-id>/<relPath>. Refuses secret-bearing content.
func WriteBackup(lockshiftRoot *os.Root, stepID, relPath string, data []byte, perm os.FileMode) (string, error) {
	if hasSecret, label := DetectEmbeddedSecret(data); hasSecret {
		return "", fmt.Errorf("%w: refusing backup of %s (%s)", ErrSecretBearing, SanitizeTerminal(relPath), label)
	}
	backupRel := path.Join(backupsDirRel, stepID, relPath)
	if err := AtomicWriteFile(lockshiftRoot, backupRel, data, perm&0o600); err != nil {
		return "", err
	}
	return backupRel, nil
}
