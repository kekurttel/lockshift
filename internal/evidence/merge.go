package evidence

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/kekurttel/lockshift/internal/model"
)

var governanceEventTypes = map[model.EvidenceType]bool{
	model.EvidenceApproval:          true,
	model.EvidenceException:         true,
	model.EvidenceExceptionRevoked:  true,
	model.EvidenceOverride:          true,
	model.EvidenceRehearsalOverride: true,
	model.EvidenceProfileChange:     true,
}

// Merge validates both parent evidence chains independently, verifies their common prefix,
// detects conflicting governance events across divergent branches, and writes a merged
// append-only log to outPath WITHOUT silently re-sorting entries (spec/11-organisation.md §4.3).
//
// Design:
//   - All entries from oursPath remain byte-identical (preserving all existing hashes & signatures).
//   - If theirsPath diverged after common_seq, a canonical `merge` event is appended after ours'
//     head carrying the common prefix anchor, both branch heads, any governance conflicts, and
//     the verbatim `theirs` divergent tail records with their original seq, prev_hash, and raw hash.
//   - In signed workspaces (opts.RequireSigned), opts.Signer is mandatory and dual-signs the merge event.
func Merge(oursPath, theirsPath, outPath string, opts MergeOptions) (*MergeResult, error) {
	if opts.Clock == nil {
		return nil, ErrMissingClock
	}
	if strings.TrimSpace(outPath) == "" {
		return nil, errors.New("evidence: empty outPath")
	}
	if opts.RequireSigned && opts.Signer == nil {
		return nil, errors.New("evidence: signing key required to merge in signed workspace")
	}

	// Hold the target's append lock so a record written meanwhile is not lost by the rename.
	if _, err := os.Lstat(outPath); err == nil {
		lock, err := openLogLocked(outPath)
		if err != nil {
			return nil, err
		}
		defer lock.Close()
	}

	pinned := opts.PinnedKey
	if pinned == nil && opts.Signer != nil {
		pinned = opts.Signer.PublicPin()
	}

	fork, err := VerifyFork(oursPath, theirsPath, VerifyOptions{
		PinnedKey: pinned,
		Clock:     opts.Clock,
	})
	if err != nil {
		return nil, err
	}

	ours, err := readRawEntries(oursPath)
	if err != nil {
		return nil, err
	}
	theirs, err := readRawEntries(theirsPath)
	if err != nil {
		return nil, err
	}

	if err := refuseLosingRecords(outPath, ours, theirs); err != nil {
		return nil, err
	}

	// Fast-forward or identical logs need no synthetic merge event.
	if !fork.Forked {
		chosen := ours
		headSeq := fork.OursHeadSeq
		headHash := fork.OursHeadHash
		if fork.FastForward && fork.FastForwardSide == "theirs" {
			chosen = theirs
			headSeq = fork.TheirsHeadSeq
			headHash = fork.TheirsHeadHash
		}
		if err := writeEntriesRaw(outPath, chosen); err != nil {
			return nil, err
		}
		return &MergeResult{
			Fork:       *fork,
			Merged:     false,
			OutPath:    outPath,
			HeadSeq:    headSeq,
			HeadHash:   headHash,
			Limitation: LimitationNotice(headHash),
		}, nil
	}

	actor := strings.TrimSpace(opts.Actor)
	if actor == "" {
		return nil, errors.New("evidence: actor is required for merge event")
	}
	actorKind := opts.ActorKind
	if actorKind == "" {
		actorKind = model.ActorHuman
	}
	if !ValidActorKind(actorKind) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidActorKind, actorKind)
	}
	subject := strings.TrimSpace(opts.Subject)
	if subject == "" {
		subject = fmt.Sprintf("fork-seq-%d", fork.CommonSeq)
	}

	// Preserve verbatim `theirs` divergent tail records inside the merge event facts.
	theirsTail := theirs[fork.CommonSeq:]
	embedded := make([]map[string]any, 0, len(theirsTail))
	for _, e := range theirsTail {
		embedded = append(embedded, map[string]any{
			"seq":        e.Record.Seq,
			"prev_hash":  e.Record.PrevHash,
			"raw_hash":   e.Hash,
			"time":       e.Record.Time,
			"actor":      e.Record.Actor,
			"actor_kind": e.Record.ActorKind,
			"type":       e.Record.Type,
			"subject":    e.Record.Subject,
			"facts":      redactFacts(e.Record.Facts),
			"signed":     e.Record.Signature != nil,
		})
	}

	lastOurs := ours[len(ours)-1]
	ts := opts.Clock().UTC().Format(time.RFC3339)
	mergeRec := Record{
		SchemaVersion: SchemaVersion,
		WorkspaceID:   fork.WorkspaceID,
		Seq:           lastOurs.Record.Seq + 1,
		PrevHash:      lastOurs.Hash,
		Time:          ts,
		Actor:         actor,
		ActorKind:     actorKind,
		Type:          model.EvidenceMerge,
		Subject:       subject,
		Facts: map[string]any{
			"common_seq":        fork.CommonSeq,
			"common_hash":       fork.CommonHash,
			"ours_head_seq":     fork.OursHeadSeq,
			"ours_head_hash":    fork.OursHeadHash,
			"theirs_head_seq":   fork.TheirsHeadSeq,
			"theirs_head_hash":  fork.TheirsHeadHash,
			"ours_tail_count":   fork.OursTailCount,
			"theirs_tail_count": fork.TheirsTailCount,
			"theirs_entries":    embedded,
			"conflicts":         fork.Conflicts,
			"sorted":            false,
		},
	}

	signed := false
	if opts.Signer != nil {
		unsignedHash, err := hashUnsignedRecord(mergeRec)
		if err != nil {
			return nil, err
		}
		env, err := signPayload(opts.Signer, mergeRec.WorkspaceID, mergeRec.Seq, unsignedHash, mergeRec.Time)
		if err != nil {
			return nil, err
		}
		mergeRec.Signature = env
		signed = true
	}

	mergeLine, err := encodeRecordLine(mergeRec)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	for _, e := range ours {
		buf.Write(e.Raw)
		buf.WriteByte('\n')
	}
	buf.Write(mergeLine)
	buf.WriteByte('\n')

	if err := writeFileAtomic(outPath, buf.Bytes(), 0o644); err != nil {
		return nil, err
	}
	headHash := HashLine(mergeLine)
	return &MergeResult{
		Fork:       *fork,
		Merged:     true,
		OutPath:    outPath,
		HeadSeq:    mergeRec.Seq,
		HeadHash:   headHash,
		MergeSeq:   mergeRec.Seq,
		Signed:     signed,
		Limitation: LimitationNotice(headHash),
	}, nil
}

// refuseLosingRecords stops a merge from replacing a valid log at outPath that holds records
// found in neither input. A log that no longer parses (git conflict markers) may be replaced.
func refuseLosingRecords(outPath string, ours, theirs []rawEntry) error {
	existing, err := readRawEntriesIfExists(outPath)
	if err != nil {
		return nil
	}
	if isEntryPrefix(existing, ours) || isEntryPrefix(existing, theirs) {
		return nil
	}
	return fmt.Errorf("evidence: %s holds records that are in neither input log; merging would erase them (write to another file with --out)", outPath)
}

func isEntryPrefix(prefix, log []rawEntry) bool {
	if len(prefix) > len(log) {
		return false
	}
	for i := range prefix {
		if prefix[i].Hash != log[i].Hash {
			return false
		}
	}
	return true
}

func writeEntriesRaw(outPath string, entries []rawEntry) error {
	var buf bytes.Buffer
	for _, e := range entries {
		buf.Write(e.Raw)
		buf.WriteByte('\n')
	}
	return writeFileAtomic(outPath, buf.Bytes(), 0o644)
}

func detectGovernanceConflicts(oursTail, theirsTail []rawEntry) []GovernanceConflict {
	var conflicts []GovernanceConflict
	for _, oe := range oursTail {
		if !governanceEventTypes[oe.Record.Type] {
			continue
		}
		for _, te := range theirsTail {
			if !governanceEventTypes[te.Record.Type] {
				continue
			}
			if oe.Record.Subject == te.Record.Subject {
				conflicts = append(conflicts, GovernanceConflict{
					Subject:     oe.Record.Subject,
					OursSeq:     oe.Record.Seq,
					OursType:    oe.Record.Type,
					OursActor:   oe.Record.Actor,
					TheirsSeq:   te.Record.Seq,
					TheirsType:  te.Record.Type,
					TheirsActor: te.Record.Actor,
				})
			}
		}
	}
	return conflicts
}
