package fix

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
)

type preparedTarget struct {
	relPath    string
	preBytes   []byte
	postBytes  []byte
	preHash    string
	postHash   string
	mode       os.FileMode
	backupRel  string
}

// Apply validates preconditions, parses forward.patch strictly, optionally previews
// (--dry-run), acquires flock, journals transitions, backs up non-secret targets,
// and swaps files atomically. On partial failure it auto-rolls back; if rollback
// fails it writes the persistent needs-recovery sentinel and returns ErrNeedsRecovery.
func Apply(opts ApplyOptions) (*ApplyResult, error) {
	if err := ValidateSlug(opts.StepID); err != nil {
		return nil, err
	}
	res := &ApplyResult{
		StepID:     opts.StepID,
		DryRun:     opts.DryRun,
		FileStates: make(map[string]string),
	}

	// Irreversible-step guard (AT-26): --yes NEVER satisfies irreversible: true.
	if opts.Irreversible {
		code := opts.IrreversibleCode
		if code == "" {
			code = IrrDisableClassical
		}
		wantToken := IrreversibleToken(opts.StepID, code)
		if opts.ConfirmIrreversible != wantToken {
			return res, fmt.Errorf("%w: expected %q", ErrIrreversibleConfirm, wantToken)
		}
	}

	repoRoot, err := OpenRootConfined(opts.RepoRoot)
	if err != nil {
		return res, err
	}
	defer repoRoot.Close()

	lockshiftRoot, err := OpenLockshiftRoot(repoRoot, false)
	if err != nil {
		return res, err
	}
	defer lockshiftRoot.Close()

	// Block new applies whenever needs-recovery sentinel is present (spec/10 §7.1).
	if dirty, detail := HasNeedsRecovery(lockshiftRoot); dirty {
		res.NeedsRecovery = true
		res.Banner = fmt.Sprintf("NEEDS-RECOVERY: working tree is partially modified — do NOT retry blindly; run lockshift back %s --recover", opts.StepID)
		return res, fmt.Errorf("%w: %s", ErrNeedsRecovery, SanitizeTerminal(detail))
	}

	// Clean working tree precondition (AT-01, spec/10 §2).
	if !opts.SkipCleanTreeCheck {
		if err := CheckCleanTree(opts.RepoRoot); err != nil {
			return res, err
		}
	}

	bundleDir := "patches/" + opts.StepID
	fwdBytes, _, err := OpenReadRegularNoFollow(lockshiftRoot, path.Join(bundleDir, "forward.patch"))
	if err != nil {
		return res, fmt.Errorf("fix: read forward.patch: %w", err)
	}
	res.PatchSHA256 = SHA256Hex(fwdBytes)
	res.SanitizedPreview = SanitizeTerminalMultiline(string(fwdBytes))

	// If README marks IRREVERSIBLE even when caller didn't set opts.Irreversible, enforce token.
	if readmeBytes, _, rErr := OpenReadRegularNoFollow(lockshiftRoot, path.Join(bundleDir, "README.md")); rErr == nil {
		if !opts.Irreversible && strings.Contains(string(readmeBytes), "IRREVERSIBLE (IRR-DISABLE-CLASSICAL)") {
			wantToken := IrreversibleToken(opts.StepID, IrrDisableClassical)
			if opts.ConfirmIrreversible != wantToken {
				return res, fmt.Errorf("%w: bundle is marked IRREVERSIBLE; pass --confirm-irreversible %q", ErrIrreversibleConfirm, wantToken)
			}
		}
	}

	if len(bytes.TrimSpace(fwdBytes)) == 0 {
		res.Warnings = append(res.Warnings, "forward.patch is empty (guidance-only bundle); nothing to apply.")
		return res, nil
	}

	patchFiles, err := ParseUnifiedDiff(fwdBytes)
	if err != nil {
		return res, err
	}
	if err := ValidatePatchScope(patchFiles, opts.AllowedFiles); err != nil {
		return res, err
	}

	// Pre-check every target strictly in memory before touching disk.
	var targets []preparedTarget
	var totalBytes uint64
	for _, pf := range patchFiles {
		if denied, reason := IsDenylisted(pf.RelPath); denied {
			return res, fmt.Errorf("%w: %s (%s)", ErrDenylisted, SanitizeTerminal(pf.RelPath), reason)
		}
		preBytes, info, err := OpenReadRegularNoFollow(repoRoot, pf.RelPath)
		if err != nil {
			return res, err
		}
		if IsBinaryContent(preBytes) {
			return res, fmt.Errorf("%w: %s", ErrBinaryPatch, SanitizeTerminal(pf.RelPath))
		}
		if hasSecret, label := DetectEmbeddedSecret(preBytes); hasSecret {
			return res, fmt.Errorf("%w: %s (%s)", ErrSecretBearing, SanitizeTerminal(pf.RelPath), label)
		}
		preHash := SHA256Hex(preBytes)
		if wantHash, ok := opts.ExpectedPreHashes[pf.RelPath]; ok && wantHash != "" && preHash != wantHash {
			return res, fmt.Errorf("%w: %s pre-hash %s != expected %s", ErrHashMismatch, SanitizeTerminal(pf.RelPath), preHash, wantHash)
		}
		postBytes, err := ApplyUnifiedDiffInMemory(preBytes, pf)
		if err != nil {
			return res, err
		}
		if hasSecret, label := DetectEmbeddedSecret(postBytes); hasSecret {
			return res, fmt.Errorf("%w: patched output for %s contains secret (%s)", ErrSecretBearing, SanitizeTerminal(pf.RelPath), label)
		}
		totalBytes += uint64(len(postBytes))
		targets = append(targets, preparedTarget{
			relPath:   pf.RelPath,
			preBytes:  preBytes,
			postBytes: postBytes,
			preHash:   preHash,
			postHash:  SHA256Hex(postBytes),
			mode:      info.Mode().Perm(),
		})
	}

	if err := FreeSpaceCheck(opts.RepoRoot, totalBytes); err != nil {
		return res, err
	}

	if opts.DryRun {
		for _, t := range targets {
			res.ModifiedFiles = append(res.ModifiedFiles, t.relPath)
			res.FileStates[t.relPath] = "would-apply"
		}
		return res, nil
	}

	// Acquire exclusive flock before writing backups/journal/targets.
	lock, err := AcquireLock(lockshiftRoot, opts.StepID, "apply", opts.Clock)
	if err != nil {
		return res, err
	}
	defer lock.Release()

	jrn, err := OpenJournal(lockshiftRoot, opts.StepID, "apply", opts.Clock)
	if err != nil {
		return res, err
	}
	defer jrn.Close()
	res.JournalID = jrn.ID()

	// Record intent with full pre/post hashes for recovery.
	var jFiles []JournalFileMeta
	for i := range targets {
		t := &targets[i]
		bRel, err := WriteBackup(lockshiftRoot, opts.StepID, t.relPath, t.preBytes, t.mode)
		if err != nil {
			return res, err
		}
		t.backupRel = bRel
		jFiles = append(jFiles, JournalFileMeta{
			Path:       t.relPath,
			PreSHA256:  t.preHash,
			PostSHA256: t.postHash,
			Mode:       uint32(t.mode),
			BackupRel:  bRel,
		})
	}
	if err := jrn.Append(JournalEntry{State: "intent", Files: jFiles}); err != nil {
		return res, err
	}
	for _, t := range targets {
		if err := jrn.Append(JournalEntry{
			State:      "backup-written",
			File:       t.relPath,
			PreSHA256:  t.preHash,
			PostSHA256: t.postHash,
			Mode:       uint32(t.mode),
			BackupRel:  t.backupRel,
		}); err != nil {
			return res, err
		}
	}

	// Atomic swap loop with partial-failure auto-rollback (spec/10 §7.2).
	swappedCount := 0
	for i, t := range targets {
		if err := jrn.Append(JournalEntry{State: "file-staged", File: t.relPath}); err != nil {
			return res, err
		}
		var swapErr error
		if opts.FaultAfterFile > 0 && (i+1) == opts.FaultAfterFile {
			swapErr = fmt.Errorf("simulated crash/swap failure at file %d (%s)", i+1, t.relPath)
		} else {
			swapErr = AtomicWriteFile(repoRoot, t.relPath, t.postBytes, t.mode)
		}
		if swapErr != nil {
			res.FailedFile = t.relPath
			res.ErrorCode = "swap-failed"
			_ = jrn.Append(JournalEntry{State: "auto-rolling-back", File: t.relPath, Error: swapErr.Error()})

			// Reverse-restore already swapped files (swappedCount-1 down to 0).
			rollbackOK := true
			for j := swappedCount - 1; j >= 0; j-- {
				prev := targets[j]
				if opts.FailRollbackOnFile > 0 && (j+1) == opts.FailRollbackOnFile {
					rollbackOK = false
					res.FileStates[prev.relPath] = "post"
					continue
				}
				if rErr := AtomicWriteFile(repoRoot, prev.relPath, prev.preBytes, prev.mode); rErr != nil {
					rollbackOK = false
					res.FileStates[prev.relPath] = "post"
					continue
				}
				afterBytes, _, vErr := OpenReadRegularNoFollow(repoRoot, prev.relPath)
				if vErr != nil || SHA256Hex(afterBytes) != prev.preHash {
					rollbackOK = false
					res.FileStates[prev.relPath] = "unknown-diverged"
					continue
				}
				res.FileStates[prev.relPath] = "pre"
			}
			for j := i; j < len(targets); j++ {
				res.FileStates[targets[j].relPath] = "pre"
			}

			if rollbackOK {
				res.AutoRolledBack = true
				_ = jrn.Append(JournalEntry{State: "rolled-back", Error: swapErr.Error()})
				return res, fmt.Errorf("fix: apply failed on %s (cleanly auto-rolled back): %w", SanitizeTerminal(t.relPath), swapErr)
			}

			// Unrecoverable dirty-partial: persist needs-recovery sentinel!
			res.NeedsRecovery = true
			res.ErrorCode = "dirty-partial"
			res.Banner = fmt.Sprintf("NEEDS-RECOVERY: working tree is partially modified — do NOT retry blindly; run lockshift back %s --recover", opts.StepID)
			_ = jrn.Append(JournalEntry{State: "dirty-partial", File: t.relPath, Error: swapErr.Error()})
			_ = WriteNeedsRecovery(lockshiftRoot, opts.StepID, jrn.ID(), swapErr.Error())
			return res, fmt.Errorf("%w: %s (%v)", ErrNeedsRecovery, res.Banner, swapErr)
		}

		swappedCount++
		res.ModifiedFiles = append(res.ModifiedFiles, t.relPath)
		res.FileStates[t.relPath] = "post"
		if err := jrn.Append(JournalEntry{
			State:      "file-swapped",
			File:       t.relPath,
			PreSHA256:  t.preHash,
			PostSHA256: t.postHash,
			Mode:       uint32(t.mode),
		}); err != nil {
			return res, err
		}
	}

	if err := jrn.Append(JournalEntry{State: "completed"}); err != nil {
		return res, err
	}
	res.Applied = true
	return res, nil
}

// Rollback reverts a step's files to exact pre-change state, rehearses rollback
// in memory (--rehearse), idempotently recovers from dirty-partial (--recover),
// or completes an interrupted post-swap operation (--resume).
func Rollback(opts RollbackOptions) (*RollbackResult, error) {
	if err := ValidateSlug(opts.StepID); err != nil {
		return nil, err
	}
	res := &RollbackResult{
		StepID:     opts.StepID,
		Mode:       "normal",
		FileStates: make(map[string]string),
	}

	repoRoot, err := OpenRootConfined(opts.RepoRoot)
	if err != nil {
		return res, err
	}
	defer repoRoot.Close()

	lockshiftRoot, err := OpenLockshiftRoot(repoRoot, false)
	if err != nil {
		return res, err
	}
	defer lockshiftRoot.Close()

	if opts.Rehearse {
		res.Mode = "rehearse"
		return rollbackRehearse(repoRoot, lockshiftRoot, opts, res)
	}
	if opts.Recover {
		res.Mode = "recover"
		return rollbackRecover(repoRoot, lockshiftRoot, opts, res)
	}
	if opts.Resume {
		res.Mode = "resume"
		return rollbackResume(repoRoot, lockshiftRoot, opts, res)
	}

	// Normal rollback via back.patch.
	if dirty, detail := HasNeedsRecovery(lockshiftRoot); dirty {
		return res, fmt.Errorf("%w: use --recover or --resume (%s)", ErrNeedsRecovery, SanitizeTerminal(detail))
	}
	if !opts.SkipCleanTreeCheck {
		if err := CheckCleanTree(opts.RepoRoot); err != nil {
			return res, err
		}
	}

	bundleDir := "patches/" + opts.StepID
	backBytes, _, err := OpenReadRegularNoFollow(lockshiftRoot, path.Join(bundleDir, "back.patch"))
	if err != nil {
		return res, fmt.Errorf("fix: read back.patch: %w", err)
	}
	res.SanitizedPreview = SanitizeTerminalMultiline(string(backBytes))
	if len(bytes.TrimSpace(backBytes)) == 0 {
		res.RestoredMatch = true
		res.TreeClean = true
		res.Warnings = append(res.Warnings, "back.patch is empty (guidance-only bundle); nothing to revert.")
		return res, nil
	}

	patchFiles, err := ParseUnifiedDiff(backBytes)
	if err != nil {
		return res, err
	}

	var targets []preparedTarget
	for _, pf := range patchFiles {
		curBytes, info, err := OpenReadRegularNoFollow(repoRoot, pf.RelPath)
		if err != nil {
			return res, err
		}
		if hasSecret, label := DetectEmbeddedSecret(curBytes); hasSecret {
			return res, fmt.Errorf("%w: %s (%s)", ErrSecretBearing, SanitizeTerminal(pf.RelPath), label)
		}
		restored, err := ApplyUnifiedDiffInMemory(curBytes, pf)
		if err != nil {
			return res, err
		}
		targets = append(targets, preparedTarget{
			relPath:   pf.RelPath,
			preBytes:  curBytes,
			postBytes: restored,
			preHash:   SHA256Hex(curBytes),
			postHash:  SHA256Hex(restored),
			mode:      info.Mode().Perm(),
		})
	}

	lock, err := AcquireLock(lockshiftRoot, opts.StepID, "back", opts.Clock)
	if err != nil {
		return res, err
	}
	defer lock.Release()

	jrn, err := OpenJournal(lockshiftRoot, opts.StepID, "back", opts.Clock)
	if err != nil {
		return res, err
	}
	defer jrn.Close()

	_ = jrn.Append(JournalEntry{State: "intent"})
	for _, t := range targets {
		if err := AtomicWriteFile(repoRoot, t.relPath, t.postBytes, t.mode); err != nil {
			_ = jrn.Append(JournalEntry{State: "dirty-partial", File: t.relPath, Error: err.Error()})
			_ = WriteNeedsRecovery(lockshiftRoot, opts.StepID, jrn.ID(), err.Error())
			return res, fmt.Errorf("%w: %v", ErrNeedsRecovery, err)
		}
		verify, _, vErr := OpenReadRegularNoFollow(repoRoot, t.relPath)
		if vErr != nil || SHA256Hex(verify) != t.postHash {
			return res, fmt.Errorf("%w: post-rollback hash mismatch on %s", ErrHashMismatch, SanitizeTerminal(t.relPath))
		}
		res.RestoredFiles = append(res.RestoredFiles, t.relPath)
		res.FileStates[t.relPath] = "pre-state"
		_ = jrn.Append(JournalEntry{State: "file-swapped", File: t.relPath, PostSHA256: t.postHash})
	}
	_ = jrn.Append(JournalEntry{State: "rolled-back"})
	res.RestoredMatch = true
	res.TreeClean = true
	return res, nil
}

func rollbackRehearse(repoRoot, lockshiftRoot *os.Root, opts RollbackOptions, res *RollbackResult) (*RollbackResult, error) {
	bundleDir := "patches/" + opts.StepID
	fwdBytes, _, err := OpenReadRegularNoFollow(lockshiftRoot, path.Join(bundleDir, "forward.patch"))
	if err != nil {
		return res, fmt.Errorf("fix: read forward.patch: %w", err)
	}
	backBytes, _, err := OpenReadRegularNoFollow(lockshiftRoot, path.Join(bundleDir, "back.patch"))
	if err != nil {
		return res, fmt.Errorf("fix: read back.patch: %w", err)
	}
	res.SanitizedPreview = SanitizeTerminalMultiline(string(backBytes))

	if len(bytes.TrimSpace(fwdBytes)) == 0 && len(bytes.TrimSpace(backBytes)) == 0 {
		res.RestoredMatch = true
		res.TreeClean = true
		res.Warnings = append(res.Warnings, "guidance-only bundle; zero files to rehearse rollback")
		return res, nil
	}

	fwdFiles, err := ParseUnifiedDiff(fwdBytes)
	if err != nil {
		return res, err
	}
	backFiles, err := ParseUnifiedDiff(backBytes)
	if err != nil {
		return res, err
	}
	if len(fwdFiles) != len(backFiles) {
		return res, fmt.Errorf("%w: forward file count %d != back file count %d", ErrSymmetryFailed, len(fwdFiles), len(backFiles))
	}
	backByPath := make(map[string]PatchFile, len(backFiles))
	for _, bf := range backFiles {
		backByPath[bf.RelPath] = bf
	}
	for _, ff := range fwdFiles {
		bf, ok := backByPath[ff.RelPath]
		if !ok {
			return res, fmt.Errorf("%w: missing back patch for %s", ErrSymmetryFailed, SanitizeTerminal(ff.RelPath))
		}
		orig, _, err := OpenReadRegularNoFollow(repoRoot, ff.RelPath)
		if err != nil {
			return res, err
		}
		mid, err := ApplyUnifiedDiffInMemory(orig, ff)
		if err != nil {
			return res, fmt.Errorf("%w: rehearse forward on %s: %v", ErrSymmetryFailed, SanitizeTerminal(ff.RelPath), err)
		}
		restored, err := ApplyUnifiedDiffInMemory(mid, bf)
		if err != nil {
			return res, fmt.Errorf("%w: rehearse back on %s: %v", ErrSymmetryFailed, SanitizeTerminal(ff.RelPath), err)
		}
		if !bytes.Equal(orig, restored) {
			return res, fmt.Errorf("%w: %s restored bytes do not match original", ErrSymmetryFailed, SanitizeTerminal(ff.RelPath))
		}
		res.RestoredFiles = append(res.RestoredFiles, ff.RelPath)
		res.FileStates[ff.RelPath] = "matched"
	}
	res.RestoredMatch = true
	res.TreeClean = true
	return res, nil
}

func extractJournalIntentFiles(entries []JournalEntry) ([]JournalFileMeta, error) {
	for _, e := range entries {
		if e.State == "intent" && len(e.Files) > 0 {
			return e.Files, nil
		}
	}
	return nil, errors.New("fix: journal intent entry missing target file list")
}

func rollbackRecover(repoRoot, lockshiftRoot *os.Root, opts RollbackOptions, res *RollbackResult) (*RollbackResult, error) {
	lock, err := AcquireLock(lockshiftRoot, opts.StepID, "back-recover", opts.Clock)
	if err != nil {
		return res, err
	}
	defer lock.Release()

	entries, err := ReadLatestJournalForStep(lockshiftRoot, opts.StepID)
	if err != nil {
		return res, err
	}
	jFiles, err := extractJournalIntentFiles(entries)
	if err != nil {
		return res, err
	}

	// Classify every file first — NEVER clobber unknown-diverged files!
	for _, jf := range jFiles {
		curBytes, _, err := OpenReadRegularNoFollow(repoRoot, jf.Path)
		if err != nil {
			res.DivergedFiles = append(res.DivergedFiles, jf.Path)
			res.FileStates[jf.Path] = "unknown-diverged"
			continue
		}
		h := SHA256Hex(curBytes)
		switch h {
		case jf.PreSHA256:
			res.FileStates[jf.Path] = "pre-state"
			res.SkippedFiles = append(res.SkippedFiles, jf.Path)
		case jf.PostSHA256:
			res.FileStates[jf.Path] = "post-state"
		default:
			res.FileStates[jf.Path] = "unknown-diverged"
			res.DivergedFiles = append(res.DivergedFiles, jf.Path)
		}
	}

	if len(res.DivergedFiles) > 0 {
		return res, fmt.Errorf("%w: refusing to overwrite manually modified/damaged file(s): %s",
			ErrDivergedFile, SanitizeTerminal(strings.Join(res.DivergedFiles, ", ")))
	}

	// Restore every file currently in post-state from its verified backup snapshot.
	for _, jf := range jFiles {
		if res.FileStates[jf.Path] == "pre-state" {
			continue
		}
		backupBytes, _, err := OpenReadRegularNoFollow(lockshiftRoot, jf.BackupRel)
		if err != nil {
			return res, fmt.Errorf("fix: read backup %s: %w", SanitizeTerminal(jf.BackupRel), err)
		}
		if SHA256Hex(backupBytes) != jf.PreSHA256 {
			return res, fmt.Errorf("%w: backup digest mismatch for %s", ErrHashMismatch, SanitizeTerminal(jf.Path))
		}
		if err := AtomicWriteFile(repoRoot, jf.Path, backupBytes, os.FileMode(jf.Mode)); err != nil {
			return res, err
		}
		verifyBytes, _, err := OpenReadRegularNoFollow(repoRoot, jf.Path)
		if err != nil || SHA256Hex(verifyBytes) != jf.PreSHA256 {
			return res, fmt.Errorf("%w: failed verifying restored %s", ErrHashMismatch, SanitizeTerminal(jf.Path))
		}
		res.FileStates[jf.Path] = "pre-state"
		res.RestoredFiles = append(res.RestoredFiles, jf.Path)
	}

	jrn, err := OpenJournal(lockshiftRoot, opts.StepID, "back-recover", opts.Clock)
	if err == nil {
		_ = jrn.Append(JournalEntry{State: "rolled-back"})
		_ = jrn.Close()
	}
	if err := ClearNeedsRecovery(lockshiftRoot); err != nil {
		return res, err
	}
	res.RestoredMatch = true
	res.TreeClean = true
	return res, nil
}

func rollbackResume(repoRoot, lockshiftRoot *os.Root, opts RollbackOptions, res *RollbackResult) (*RollbackResult, error) {
	lock, err := AcquireLock(lockshiftRoot, opts.StepID, "back-resume", opts.Clock)
	if err != nil {
		return res, err
	}
	defer lock.Release()

	entries, err := ReadLatestJournalForStep(lockshiftRoot, opts.StepID)
	if err != nil {
		return res, err
	}
	jFiles, err := extractJournalIntentFiles(entries)
	if err != nil {
		return res, err
	}

	for _, jf := range jFiles {
		curBytes, _, err := OpenReadRegularNoFollow(repoRoot, jf.Path)
		if err != nil {
			res.FileStates[jf.Path] = "unknown-diverged"
			res.DivergedFiles = append(res.DivergedFiles, jf.Path)
			continue
		}
		h := SHA256Hex(curBytes)
		if h == jf.PostSHA256 {
			res.FileStates[jf.Path] = "post-state"
		} else if h == jf.PreSHA256 {
			res.FileStates[jf.Path] = "pre-state"
			res.DivergedFiles = append(res.DivergedFiles, jf.Path)
		} else {
			res.FileStates[jf.Path] = "unknown-diverged"
			res.DivergedFiles = append(res.DivergedFiles, jf.Path)
		}
	}

	if len(res.DivergedFiles) > 0 {
		return res, fmt.Errorf("fix: cannot --resume because not all files are in post-state: %s",
			SanitizeTerminal(strings.Join(res.DivergedFiles, ", ")))
	}

	jrn, err := OpenJournal(lockshiftRoot, opts.StepID, "back-resume", opts.Clock)
	if err == nil {
		_ = jrn.Append(JournalEntry{State: "completed"})
		_ = jrn.Close()
	}
	if err := ClearNeedsRecovery(lockshiftRoot); err != nil {
		return res, err
	}
	res.Resumed = true
	res.RestoredMatch = true
	res.TreeClean = true
	return res, nil
}
