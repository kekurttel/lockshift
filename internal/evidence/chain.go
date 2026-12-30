package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/kekurttel/lockshift/internal/model"
)

// rawEntry pairs a parsed Record with its exact raw JSONL line bytes (without trailing LF).
type rawEntry struct {
	LineNumber int64
	Raw        []byte
	Hash       string
	Record     Record
}

// Append appends a new canonical evidence record to logPath using the injected clock.
// Any secret material inside input.Facts is redacted prior to persistence.
func Append(logPath string, input AppendInput, clock model.Clock) (Record, string, error) {
	return appendInternal(logPath, input, clock, nil)
}

// AppendSigned appends a new canonical evidence record dual-signed by signer over its canonical unsigned bytes.
func AppendSigned(logPath string, input AppendInput, signer *PrivateKeyFile, clock model.Clock) (Record, string, error) {
	if signer == nil {
		return Record{}, "", errors.New("evidence: nil signer")
	}
	return appendInternal(logPath, input, clock, signer)
}

func appendInternal(logPath string, input AppendInput, clock model.Clock, signer *PrivateKeyFile) (Record, string, error) {
	if clock == nil {
		return Record{}, "", ErrMissingClock
	}
	if strings.TrimSpace(logPath) == "" {
		return Record{}, "", errors.New("evidence: empty log path")
	}
	if strings.TrimSpace(input.WorkspaceID) == "" {
		return Record{}, "", errors.New("evidence: empty workspace_id")
	}
	if !ValidEventType(input.Type) {
		return Record{}, "", fmt.Errorf("%w: %q", ErrInvalidEventType, input.Type)
	}
	if !ValidActorKind(input.ActorKind) {
		return Record{}, "", fmt.Errorf("%w: %q", ErrInvalidActorKind, input.ActorKind)
	}
	if strings.TrimSpace(input.Actor) == "" {
		return Record{}, "", errors.New("evidence: empty actor")
	}

	ts := clock().UTC().Format(time.RFC3339)
	return appendLocked(logPath, input.WorkspaceID, func(seq int64, prevHash string) (Record, error) {
		rec := Record{
			SchemaVersion: SchemaVersion,
			WorkspaceID:   input.WorkspaceID,
			Seq:           seq,
			PrevHash:      prevHash,
			Time:          ts,
			Actor:         input.Actor,
			ActorKind:     input.ActorKind,
			Type:          input.Type,
			Subject:       input.Subject,
			Facts:         redactFacts(input.Facts),
		}
		if signer != nil {
			unsignedHash, err := hashUnsignedRecord(rec)
			if err != nil {
				return Record{}, err
			}
			env, err := signPayload(signer, rec.WorkspaceID, rec.Seq, unsignedHash, rec.Time)
			if err != nil {
				return Record{}, err
			}
			rec.Signature = env
		}
		return rec, nil
	})
}

// appendLocked holds an exclusive lock on the log from reading its head to writing the new
// line, so two lockshift processes can never build on the same head and fork the chain.
func appendLocked(logPath, workspaceID string, build func(seq int64, prevHash string) (Record, error)) (Record, string, error) {
	f, err := openLogLocked(logPath)
	if err != nil {
		return Record{}, "", err
	}
	defer f.Close() // also releases the lock

	data, err := io.ReadAll(f)
	if err != nil {
		return Record{}, "", fmt.Errorf("evidence: read %s: %w", logPath, err)
	}
	entries, err := parseRawEntries(data)
	if err != nil {
		return Record{}, "", err
	}

	seq, prevHash := int64(1), GenesisPrevHash(workspaceID)
	if len(entries) > 0 {
		last := entries[len(entries)-1]
		if last.Record.WorkspaceID != workspaceID {
			return Record{}, "", fmt.Errorf("evidence: workspace_id mismatch (log has %q, input has %q)", last.Record.WorkspaceID, workspaceID)
		}
		seq, prevHash = last.Record.Seq+1, last.Hash
	}

	rec, err := build(seq, prevHash)
	if err != nil {
		return Record{}, "", err
	}
	line, err := encodeRecordLine(rec)
	if err != nil {
		return Record{}, "", err
	}

	payload := make([]byte, 0, len(line)+2)
	if len(data) > 0 && data[len(data)-1] != '\n' {
		// An editor or a copy dropped the final LF of a complete record: put it back,
		// otherwise the new record would be glued onto that line and break both.
		payload = append(payload, '\n')
	}
	payload = append(payload, line...)
	payload = append(payload, '\n')
	if _, err := f.Write(payload); err != nil {
		// Never leave half a record behind (e.g. disk full).
		_ = f.Truncate(int64(len(data)))
		return Record{}, "", fmt.Errorf("evidence: write %s: %w", logPath, err)
	}
	if err := f.Sync(); err != nil {
		return Record{}, "", fmt.Errorf("evidence: fsync %s: %w", logPath, err)
	}
	if err := syncDir(filepath.Dir(logPath)); err != nil {
		return Record{}, "", err
	}
	return rec, HashLine(line), nil
}

// encodeRecordLine renders rec as one JSONL line and refuses anything the strict reader would
// later reject (oversized, too deep) or that carries private keys: writing such a line would
// make the whole log unreadable.
func encodeRecordLine(rec Record) ([]byte, error) {
	line, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("evidence: marshal record: %w", err)
	}
	if containsPrivateKeyMaterial(line) {
		return nil, errors.New("evidence: refused to write private key material into evidence log")
	}
	if _, err := decodeStrictRecord(line); err != nil {
		return nil, fmt.Errorf("evidence: refused to write a record that could not be read back: %w", err)
	}
	return line, nil
}

// openLogLocked opens (or creates) the log and takes an exclusive advisory lock on it.
func openLogLocked(logPath string) (*os.File, error) {
	dir := filepath.Dir(logPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("evidence: mkdir %s: %w", dir, err)
	}
	for {
		f, err := os.OpenFile(logPath, os.O_RDWR|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o644)
		if err != nil {
			return nil, fmt.Errorf("evidence: open append %s: %w", logPath, err)
		}
		info, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("evidence: stat %s: %w", logPath, err)
		}
		if !info.Mode().IsRegular() {
			_ = f.Close()
			return nil, fmt.Errorf("evidence: %s is not a regular file", logPath)
		}
		for {
			err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
			if !errors.Is(err, syscall.EINTR) {
				break
			}
		}
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("evidence: lock %s: %w", logPath, err)
		}
		// Merge replaces the log by rename; make sure we locked the file that is there now.
		if cur, err := os.Lstat(logPath); err == nil && os.SameFile(info, cur) {
			return f, nil
		}
		_ = f.Close()
	}
}

// Head returns the current head sequence number, exact head hash, and workspace ID of logPath.
// For a missing or empty file, Head returns (0, "", "", nil).
func Head(logPath string) (seq int64, headHash string, workspaceID string, err error) {
	entries, err := readRawEntriesIfExists(logPath)
	if err != nil {
		return 0, "", "", err
	}
	if len(entries) == 0 {
		return 0, "", "", nil
	}
	last := entries[len(entries)-1]
	return last.Record.Seq, last.Hash, last.Record.WorkspaceID, nil
}

// ReadAll reads and strictly decodes all records from logPath.
func ReadAll(logPath string) ([]Record, error) {
	entries, err := readRawEntries(logPath)
	if err != nil {
		return nil, err
	}
	out := make([]Record, len(entries))
	for i, e := range entries {
		out[i] = e.Record
	}
	return out, nil
}

// DefaultSigPath returns the canonical detached signature path for an evidence log.
func DefaultSigPath(logPath string) string {
	dir := filepath.Dir(logPath)
	base := filepath.Base(logPath)
	if base == "evidence.jsonl" {
		return filepath.Join(dir, "evidence.sig.json")
	}
	return logPath + ".sig.json"
}

func hashUnsignedRecord(rec Record) (string, error) {
	facts := rec.Facts
	if facts == nil {
		facts = map[string]any{}
	}
	// Canonicalize facts through a generic JSON round-trip so signing (with typed Go
	// structs/ints) and verification (decoded into map[string]any) ALWAYS hash exact
	// identical bytes with sorted nested object keys.
	factsRaw, err := json.Marshal(facts)
	if err != nil {
		return "", fmt.Errorf("evidence: marshal unsigned facts: %w", err)
	}
	var normFacts map[string]any
	if err := json.Unmarshal(factsRaw, &normFacts); err != nil {
		return "", fmt.Errorf("evidence: normalize unsigned facts: %w", err)
	}
	if normFacts == nil {
		normFacts = map[string]any{}
	}
	u := unsignedRecord{
		SchemaVersion: rec.SchemaVersion,
		WorkspaceID:   rec.WorkspaceID,
		Seq:           rec.Seq,
		PrevHash:      rec.PrevHash,
		Time:          rec.Time,
		Actor:         rec.Actor,
		ActorKind:     rec.ActorKind,
		Type:          rec.Type,
		Subject:       rec.Subject,
		Facts:         normFacts,
	}
	raw, err := json.Marshal(u)
	if err != nil {
		return "", fmt.Errorf("evidence: marshal unsigned record: %w", err)
	}
	return HashLine(raw), nil
}

func readRawEntriesIfExists(logPath string) ([]rawEntry, error) {
	if _, err := os.Lstat(logPath); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("evidence: stat %s: %w", logPath, err)
	}
	return readRawEntries(logPath)
}

func readRawEntries(logPath string) ([]rawEntry, error) {
	f, err := os.OpenFile(logPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("evidence: open %s: %w", logPath, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("evidence: stat %s: %w", logPath, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("evidence: %s is not a regular file", logPath)
	}

	var buf bytes.Buffer
	if _, err := buf.ReadFrom(f); err != nil {
		return nil, fmt.Errorf("evidence: read %s: %w", logPath, err)
	}
	return parseRawEntries(buf.Bytes())
}

func parseRawEntries(data []byte) ([]rawEntry, error) {
	if len(data) == 0 {
		return nil, nil
	}
	// Reject CRLF globally before splitting.
	if bytes.IndexByte(data, '\r') >= 0 {
		return nil, errors.New("evidence: CRLF line ending forbidden (strict LF required)")
	}
	// Split on LF. If the file ends with LF, strip the single final empty element.
	parts := bytes.Split(data, []byte{'\n'})
	endsWithLF := len(parts[len(parts)-1]) == 0
	if endsWithLF {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 {
		return nil, errors.New("evidence: blank line forbidden")
	}

	entries := make([]rawEntry, 0, len(parts))
	for i, raw := range parts {
		lineNum := int64(i + 1)
		if len(raw) == 0 {
			return nil, fmt.Errorf("evidence: line %d: blank line forbidden", lineNum)
		}
		rec, err := decodeStrictRecord(raw)
		if err != nil {
			if i == len(parts)-1 && !endsWithLF {
				return nil, fmt.Errorf("evidence: line %d is cut off in the middle (interrupted write or truncated file); keep a copy of the log, remove that partial line and run `lockshift evidence verify` again: %w", lineNum, err)
			}
			return nil, fmt.Errorf("evidence: line %d: %w", lineNum, err)
		}
		rawCopy := make([]byte, len(raw))
		copy(rawCopy, raw)
		entries = append(entries, rawEntry{
			LineNumber: lineNum,
			Raw:        rawCopy,
			Hash:       HashLine(rawCopy),
			Record:     rec,
		})
	}
	return entries, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("evidence: mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".lockshift-tmp-*")
	if err != nil {
		return fmt.Errorf("evidence: create temp in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("evidence: chmod temp: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("evidence: write temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("evidence: fsync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("evidence: close temp: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("evidence: rename %s -> %s: %w", tmpPath, path, err)
	}
	cleanup = false
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return nil // non-fatal on filesystems disallowing dir fsync
	}
	_ = d.Sync()
	return d.Close()
}
