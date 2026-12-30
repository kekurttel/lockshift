package evidence

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/kekurttel/lockshift/internal/model"
)

// Verify checks hash-chain continuity, exact raw byte hashes, genesis binding, workspace_id
// consistency, strict JSON formatting (duplicate key rejection), dual Ed25519 + ML-DSA-65
// signatures, key-rotation cross-signatures, downgrade protection, external head anchors,
// backwards/forward clock anomalies, and fork conditions.
//
// Verify ALWAYS populates res.Limitation with the honest documented-limit notice.
func Verify(logPath string, opts VerifyOptions) VerifyResult {
	res := VerifyResult{
		SignatureSource: "none",
		EventCounts:     make(map[model.EvidenceType]int),
	}

	if opts.PinnedKeyPath != "" && IsInsideLockshiftDir(opts.PinnedKeyPath) {
		res.Warnings = append(res.Warnings, fmt.Sprintf("pinned public key %s lives inside .lockshift/; external key pinning is required to detect whole-file substitution (CR-06, AU-08)", opts.PinnedKeyPath))
	}

	entries, err := readRawEntries(logPath)
	if err != nil {
		res.Error = err.Error()
		res.Limitation = LimitationNotice("")
		return res
	}
	if len(entries) == 0 {
		if opts.MinSeq > 0 {
			res.Error = fmt.Sprintf("evidence log is empty, below min_seq %d", opts.MinSeq)
			res.Limitation = LimitationNotice("")
			return res
		}
		if opts.ExpectedHead != "" {
			res.Error = fmt.Sprintf("evidence log is empty, does not match expected head %s", opts.ExpectedHead)
			res.Limitation = LimitationNotice("")
			return res
		}
		if opts.RequireSigned {
			res.Error = "evidence log is empty; signed head required"
			res.Limitation = LimitationNotice("")
			return res
		}
		res.Valid = true
		res.Warnings = append(res.Warnings, "the log is empty: nothing has been verified; if records existed before, they were removed")
		res.Limitation = LimitationNotice("")
		return res
	}

	// Track active trusted public key across key-rotation events.
	activePin := opts.PinnedKey
	if activePin != nil {
		res.ActiveKeyID = activePin.KeyID
	}

	var (
		workspaceID   = opts.WorkspaceID
		prevTime      time.Time
		hasPrevTime   bool
		seenSeq       = make(map[int64]int64, len(entries))
		inlineHeadSig bool
		uncheckedMsg  string // first signature that could not be checked for lack of a pinned key
		pinAtSeq      = make([]*PublicKeyPin, 0, len(entries))
		nowTime       time.Time
		hasClock      bool
	)
	if opts.Clock != nil {
		nowTime = opts.Clock().UTC()
		hasClock = true
	}

	for i, entry := range entries {
		rec := entry.Record
		lineNum := entry.LineNumber
		wantSeq := int64(i + 1)

		// Detect workspace_id consistency and cross-workspace substitution.
		if rec.WorkspaceID == "" {
			return failVerify(res, lineNum, entries[len(entries)-1].Hash, "missing workspace_id")
		}
		if workspaceID == "" {
			workspaceID = rec.WorkspaceID
		} else if rec.WorkspaceID != workspaceID {
			return failVerify(res, lineNum, entries[len(entries)-1].Hash, fmt.Sprintf("workspace_id mismatch (got %q, want %q)", rec.WorkspaceID, workspaceID))
		}
		res.WorkspaceID = workspaceID

		// Detect duplicate or forked seq numbers explicitly before generic chain checks.
		if firstLine, exists := seenSeq[rec.Seq]; exists {
			res.ForkDetected = true
			return failVerify(res, lineNum, entries[len(entries)-1].Hash, fmt.Sprintf("fork detected: duplicate seq %d (first seen at line %d, repeated at line %d)", rec.Seq, firstLine, lineNum))
		}
		seenSeq[rec.Seq] = lineNum

		if rec.Seq != wantSeq {
			if i == 0 && rec.Seq > 1 {
				return failVerify(res, lineNum, entries[len(entries)-1].Hash, fmt.Sprintf("genesis mismatch: prefix truncated (expected seq 1, got seq %d)", rec.Seq))
			}
			return failVerify(res, lineNum, entries[len(entries)-1].Hash, fmt.Sprintf("sequence mismatch (expected seq %d, got seq %d)", wantSeq, rec.Seq))
		}

		// Verify genesis or exact raw previous-line SHA-256 hash.
		if i == 0 {
			wantGenesis := GenesisPrevHash(workspaceID)
			if rec.PrevHash != wantGenesis {
				return failVerify(res, lineNum, entries[len(entries)-1].Hash, fmt.Sprintf("genesis prev_hash mismatch (got %s, want %s)", rec.PrevHash, wantGenesis))
			}
		} else {
			wantPrev := entries[i-1].Hash
			if rec.PrevHash != wantPrev {
				return failVerify(res, lineNum, entries[len(entries)-1].Hash, fmt.Sprintf("prev_hash mismatch at line %d (line %d bytes altered, deleted, inserted, or swapped: got %s, want %s)", lineNum, lineNum-1, rec.PrevHash, wantPrev))
			}
		}

		// Validate canonical event type and actor kind.
		if !ValidEventType(rec.Type) {
			return failVerify(res, lineNum, entries[len(entries)-1].Hash, fmt.Sprintf("invalid event type %q", rec.Type))
		}
		if !ValidActorKind(rec.ActorKind) {
			return failVerify(res, lineNum, entries[len(entries)-1].Hash, fmt.Sprintf("invalid actor_kind %q", rec.ActorKind))
		}
		if rec.ActorKind == model.ActorMachine {
			res.HasMachineEntries = true
		}

		// Validate RFC3339 timestamp + backwards/forward clock checks.
		ts, err := time.Parse(time.RFC3339, rec.Time)
		if err != nil {
			return failVerify(res, lineNum, entries[len(entries)-1].Hash, fmt.Sprintf("invalid RFC3339 time %q: %v", rec.Time, err))
		}
		ts = ts.UTC()
		if hasPrevTime && ts.Before(prevTime) {
			res.Notes = append(res.Notes, fmt.Sprintf("line %d (seq %d): time runs backwards (%s < %s)", lineNum, rec.Seq, rec.Time, prevTime.Format(time.RFC3339)))
		}
		if hasClock && ts.After(nowTime.Add(ForwardClockSkew)) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("line %d (seq %d): time runs ahead of verification clock (%s > %s)", lineNum, rec.Seq, rec.Time, nowTime.Format(time.RFC3339)))
		}
		prevTime = ts
		hasPrevTime = true

		// Refuse accidental private key material embedded inside evidence.jsonl.
		if containsPrivateKeyMaterial(entry.Raw) {
			return failVerify(res, lineNum, entries[len(entries)-1].Hash, "private key material detected inside evidence log")
		}

		// Handle key-rotation cross-signature validation (AT-11).
		if rec.Type == model.EvidenceKeyRotation && activePin == nil {
			if uncheckedMsg == "" {
				uncheckedMsg = fmt.Sprintf("key-rotation at line %d requires a pinned public key to verify the old key signature", lineNum)
			}
		} else if rec.Type == model.EvidenceKeyRotation {
			newPin, err := verifyKeyRotation(rec, activePin)
			if err != nil {
				return failVerify(res, lineNum, entries[len(entries)-1].Hash, fmt.Sprintf("key-rotation verification failed: %v", err))
			}
			activePin = newPin
			res.ActiveKeyID = activePin.KeyID
			res.KeyRotations++
		}

		// Verify inline signature envelope if present on this record.
		if rec.Signature != nil && activePin == nil {
			if uncheckedMsg == "" {
				uncheckedMsg = fmt.Sprintf("record at line %d carries inline signature but no pinned public key was provided", lineNum)
			}
		} else if rec.Signature != nil {
			unsignedHash, err := hashUnsignedRecord(rec)
			if err != nil {
				return failVerify(res, lineNum, entries[len(entries)-1].Hash, err.Error())
			}
			if err := VerifyEnvelope(rec.Signature, activePin, rec.WorkspaceID, rec.Seq, unsignedHash); err != nil {
				return failVerify(res, lineNum, entries[len(entries)-1].Hash, fmt.Sprintf("inline signature invalid at line %d: %v", lineNum, err))
			}
			res.Signed = true
			res.SignedSeq = rec.Seq
			res.SignatureSource = "inline"
			if i == len(entries)-1 {
				inlineHeadSig = true
			}
		}

		pinAtSeq = append(pinAtSeq, activePin)
		res.EventCounts[rec.Type]++
	}

	last := entries[len(entries)-1]
	res.Count = int64(len(entries))
	res.HeadSeq = last.Record.Seq
	res.HeadHash = last.Hash
	res.Limitation = LimitationNotice(res.HeadHash)

	if res.HasMachineEntries {
		res.Notes = append(res.Notes, "actor_kind values (including \"machine\") are self-asserted unless distinct CI and human signing keys are externally pinned (AU-08)")
	}

	// Verify detached signature if explicitly requested or auto-discovered.
	sigPath := opts.SigPath
	explicitSig := sigPath != ""
	if !explicitSig && !opts.DisableAutoSig {
		candidate := DefaultSigPath(logPath)
		if _, statErr := os.Lstat(candidate); statErr == nil {
			sigPath = candidate
		}
	}

	detachedHeadValid := false
	staleSig := ""
	if sigPath != "" {
		env, err := LoadSignatureEnvelope(sigPath)
		if err != nil {
			return failVerify(res, last.LineNumber, last.Hash, fmt.Sprintf("load detached signature %s: %v", sigPath, err))
		}
		switch {
		case activePin == nil:
			uncheckedMsg = "detached signature present but no pinned public key was provided"
		case env.Seq >= 1 && env.Seq < res.HeadSeq:
			// The log grew after it was signed. The signature still vouches for the records up
			// to env.Seq, checked with the key that was active at that point.
			signedEntry := entries[env.Seq-1]
			if err := VerifyEnvelope(env, pinAtSeq[env.Seq-1], res.WorkspaceID, env.Seq, signedEntry.Hash); err != nil {
				return failVerify(res, signedEntry.LineNumber, last.Hash, fmt.Sprintf("detached signature over seq %d invalid: %v", env.Seq, err))
			}
			staleSig = fmt.Sprintf("the signature covers records 1-%d only; %s written after it, not covered by any signature", env.Seq, laterRecords(res.HeadSeq-env.Seq))
			res.Signed = true
			if env.Seq >= res.SignedSeq {
				res.SignedSeq = env.Seq
				res.SignatureSource = "detached"
			}
		default:
			if err := VerifyEnvelope(env, activePin, res.WorkspaceID, res.HeadSeq, res.HeadHash); err != nil {
				return failVerify(res, last.LineNumber, last.Hash, fmt.Sprintf("detached head signature invalid: %v", err))
			}
			res.Signed = true
			res.SignedSeq = env.Seq
			res.SignatureSource = "detached"
			detachedHeadValid = true
		}
	} else if explicitSig {
		return failVerify(res, last.LineNumber, last.Hash, fmt.Sprintf("required detached signature file missing: %s", opts.SigPath))
	}

	if uncheckedMsg != "" {
		res.SignatureUnchecked = true
		return failVerify(res, last.LineNumber, last.Hash, uncheckedMsg)
	}

	// Downgrade protection: RequireSigned demands a valid dual signature covering the exact head.
	if opts.RequireSigned && !(detachedHeadValid || inlineHeadSig) {
		if activePin == nil {
			return failVerify(res, last.LineNumber, last.Hash, "signature required (--require-signed) but no pinned public key provided")
		}
		if staleSig != "" {
			return failVerify(res, last.LineNumber, last.Hash, "signature required (--require-signed): "+staleSig+"; sign the current head again")
		}
		return failVerify(res, last.LineNumber, last.Hash, "signature required (--require-signed): head entry is unsigned (possible signature stripping downgrade)")
	}
	if res.Signed && res.SignedSeq < res.HeadSeq {
		if staleSig == "" {
			staleSig = fmt.Sprintf("the last signed record is seq %d; %s written after it, not covered by any signature", res.SignedSeq, laterRecords(res.HeadSeq-res.SignedSeq))
		}
		res.Warnings = append(res.Warnings, staleSig)
	}

	// External anchor checks (tail truncation & whole-file replacement defense).
	if opts.MinSeq > 0 && res.HeadSeq < opts.MinSeq {
		return failVerify(res, last.LineNumber, last.Hash, fmt.Sprintf("head seq %d is below anchored min_seq %d (possible tail truncation)", res.HeadSeq, opts.MinSeq))
	}
	if opts.ExpectedHead != "" {
		normExpected, err := NormalizeHash(opts.ExpectedHead)
		if err != nil {
			return failVerify(res, last.LineNumber, last.Hash, fmt.Sprintf("invalid expected head anchor: %v", err))
		}
		if res.HeadHash != normExpected {
			return failVerify(res, last.LineNumber, last.Hash, fmt.Sprintf("head hash mismatch against external anchor (got %s, want %s)", res.HeadHash, normExpected))
		}
	}

	res.Valid = true
	return res
}

// verifyKeyRotation verifies that a key-rotation record is dual-signed by BOTH the currently
// active old key and the embedded new key (AT-11), returning the new PublicKeyPin.
func verifyKeyRotation(rec Record, activePin *PublicKeyPin) (*PublicKeyPin, error) {
	if activePin == nil {
		return nil, errors.New("key-rotation requires a pinned public key to verify the old key signature")
	}
	oldEnv, err := decodeEnvelopeFromAny(rec.Facts["old_signature"])
	if err != nil {
		return nil, fmt.Errorf("missing or invalid old_signature: %w", err)
	}
	newEnv, err := decodeEnvelopeFromAny(rec.Facts["new_signature"])
	if err != nil {
		return nil, fmt.Errorf("missing or invalid new_signature: %w", err)
	}
	newPin, err := decodePublicPinFromAny(rec.Facts["new_public_key"])
	if err != nil {
		return nil, fmt.Errorf("missing or invalid new_public_key: %w", err)
	}

	// Rebuild the exact core facts signed by old and new keys (excluding the signature fields).
	baseFacts := map[string]any{
		"old_key_id":     rec.Facts["old_key_id"],
		"new_key_id":     rec.Facts["new_key_id"],
		"new_public_key": newPin,
		"reason":         rec.Facts["reason"],
	}
	baseRec := Record{
		SchemaVersion: rec.SchemaVersion,
		WorkspaceID:   rec.WorkspaceID,
		Seq:           rec.Seq,
		PrevHash:      rec.PrevHash,
		Time:          rec.Time,
		Actor:         rec.Actor,
		ActorKind:     rec.ActorKind,
		Type:          rec.Type,
		Subject:       rec.Subject,
		Facts:         baseFacts,
	}
	rotationHash, err := hashUnsignedRecord(baseRec)
	if err != nil {
		return nil, err
	}

	if err := VerifyEnvelope(oldEnv, activePin, rec.WorkspaceID, rec.Seq, rotationHash); err != nil {
		return nil, fmt.Errorf("old key signature failed: %w", err)
	}
	if err := VerifyEnvelope(newEnv, newPin, rec.WorkspaceID, rec.Seq, rotationHash); err != nil {
		return nil, fmt.Errorf("new key signature failed: %w", err)
	}
	if rec.Signature != nil {
		unsignedHash, err := hashUnsignedRecord(rec)
		if err != nil {
			return nil, err
		}
		if err := VerifyEnvelope(rec.Signature, newPin, rec.WorkspaceID, rec.Seq, unsignedHash); err != nil {
			return nil, fmt.Errorf("top-level rotation signature failed: %w", err)
		}
	}
	return newPin, nil
}

func laterRecords(n int64) string {
	if n == 1 {
		return "1 record was"
	}
	return fmt.Sprintf("%d records were", n)
}

func decodeEnvelopeFromAny(v any) (*SignatureEnvelope, error) {
	if v == nil {
		return nil, errors.New("nil value")
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var env SignatureEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	return &env, nil
}

func decodePublicPinFromAny(v any) (*PublicKeyPin, error) {
	if v == nil {
		return nil, errors.New("nil value")
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var pin PublicKeyPin
	if err := json.Unmarshal(raw, &pin); err != nil {
		return nil, err
	}
	if _, _, err := parsePublicKeys(&pin); err != nil {
		return nil, err
	}
	return &pin, nil
}

func failVerify(res VerifyResult, line int64, headHash, msg string) VerifyResult {
	res.Valid = false
	res.FailedLine = line
	res.HeadHash = headHash
	res.Error = msg
	res.Limitation = LimitationNotice(headHash)
	return res
}

// VerifyFork independently verifies two evidence logs and reports whether they share a common
// prefix and diverged (parallel appends in git, spec/11-organisation.md §4.3).
func VerifyFork(oursPath, theirsPath string, opts VerifyOptions) (*ForkReport, error) {
	oursRes := Verify(oursPath, VerifyOptions{
		WorkspaceID:    opts.WorkspaceID,
		PinnedKey:      opts.PinnedKey,
		DisableAutoSig: true,
		Clock:          opts.Clock,
	})
	if !oursRes.Valid {
		return nil, fmt.Errorf("evidence: ours log invalid (line %d): %s", oursRes.FailedLine, oursRes.Error)
	}
	theirsRes := Verify(theirsPath, VerifyOptions{
		WorkspaceID:    opts.WorkspaceID,
		PinnedKey:      opts.PinnedKey,
		DisableAutoSig: true,
		Clock:          opts.Clock,
	})
	if !theirsRes.Valid {
		return nil, fmt.Errorf("evidence: theirs log invalid (line %d): %s", theirsRes.FailedLine, theirsRes.Error)
	}
	if oursRes.WorkspaceID != "" && theirsRes.WorkspaceID != "" && oursRes.WorkspaceID != theirsRes.WorkspaceID {
		return nil, fmt.Errorf("evidence: cannot compare logs from different workspaces (%q vs %q)", oursRes.WorkspaceID, theirsRes.WorkspaceID)
	}

	ours, err := readRawEntries(oursPath)
	if err != nil {
		return nil, err
	}
	theirs, err := readRawEntries(theirsPath)
	if err != nil {
		return nil, err
	}

	common := 0
	limit := len(ours)
	if len(theirs) < limit {
		limit = len(theirs)
	}
	for i := 0; i < limit; i++ {
		if ours[i].Hash != theirs[i].Hash {
			break
		}
		common = i + 1
	}

	report := &ForkReport{
		WorkspaceID:     firstNonEmpty(oursRes.WorkspaceID, theirsRes.WorkspaceID),
		CommonSeq:       int64(common),
		OursHeadSeq:     oursRes.HeadSeq,
		OursHeadHash:    oursRes.HeadHash,
		OursTailCount:   len(ours) - common,
		TheirsHeadSeq:   theirsRes.HeadSeq,
		TheirsHeadHash:  theirsRes.HeadHash,
		TheirsTailCount: len(theirs) - common,
	}
	if common > 0 {
		report.CommonHash = ours[common-1].Hash
	}

	switch {
	case len(ours) == common && len(theirs) == common:
		// Identical logs.
		return report, nil
	case len(ours) == common:
		report.FastForward = true
		report.FastForwardSide = "theirs"
		return report, nil
	case len(theirs) == common:
		report.FastForward = true
		report.FastForwardSide = "ours"
		return report, nil
	default:
		report.Forked = true
		report.Conflicts = detectGovernanceConflicts(ours[common:], theirs[common:])
		return report, nil
	}
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
