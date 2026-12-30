package evidence

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kekurttel/lockshift/internal/model"
)

func fixedClock(start time.Time, step time.Duration) model.Clock {
	cur := start.UTC()
	return func() time.Time {
		t := cur
		cur = cur.Add(step)
		return t
	}
}

func build200LineLog(t *testing.T, logPath, wsID string, signer *PrivateKeyFile, signLastInline bool) (lastHash string, lines [][]byte) {
	t.Helper()
	clk := fixedClock(time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC), time.Minute)
	types := []model.EvidenceType{
		model.EvidenceScan,
		model.EvidenceProbe,
		model.EvidenceRehearsal,
		model.EvidenceApproval,
		model.EvidencePatchCreated,
		model.EvidenceApplied,
		model.EvidenceProof,
		model.EvidenceVendorAnswer,
		model.EvidenceProfileChange,
		model.EvidenceException,
	}

	for i := 1; i <= 200; i++ {
		evType := types[(i-1)%len(types)]
		kind := model.ActorMachine
		actor := "lockshift-ci"
		if evType == model.EvidenceApproval || evType == model.EvidenceException || evType == model.EvidenceProfileChange || evType == model.EvidenceVendorAnswer {
			kind = model.ActorHuman
			actor = "alice.chen"
		}
		in := AppendInput{
			WorkspaceID: wsID,
			Actor:       actor,
			ActorKind:   kind,
			Type:        evType,
			Subject:     "step-nginx-hybrid",
			Facts: map[string]any{
				"index":           i,
				"artifact_sha256": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			},
		}
		var (
			h   string
			err error
		)
		if signer != nil && (signLastInline && i == 200) {
			_, h, err = AppendSigned(logPath, in, signer, clk)
		} else {
			_, h, err = Append(logPath, in, clk)
		}
		if err != nil {
			t.Fatalf("append line %d: %v", i, err)
		}
		lastHash = h
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	parts := bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
	if len(parts) != 200 {
		t.Fatalf("expected 200 lines, got %d", len(parts))
	}
	return lastHash, parts
}

func writeLines(t *testing.T, path string, lines [][]byte) {
	t.Helper()
	var buf bytes.Buffer
	for _, l := range lines {
		buf.Write(l)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func cloneLines(lines [][]byte) [][]byte {
	out := make([][]byte, len(lines))
	for i, l := range lines {
		cp := make([]byte, len(l))
		copy(cp, l)
		out[i] = cp
	}
	return out
}

func flipBase64Byte(t *testing.T, b64 string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("decode b64: %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("empty base64 payload")
	}
	raw[len(raw)/2] ^= 0x01
	return base64.StdEncoding.EncodeToString(raw)
}

func assertLimitationNotice(t *testing.T, res VerifyResult) {
	t.Helper()
	if !strings.Contains(res.Limitation, "This verifies integrity and order of recorded entries up to head ") {
		t.Fatalf("missing required limitation prefix: %q", res.Limitation)
	}
	if !strings.Contains(res.Limitation, "does NOT prove unrecorded events did not occur") {
		t.Fatalf("missing required unrecorded-events caveat: %q", res.Limitation)
	}
	if !strings.Contains(res.Limitation, "externally anchored report or signed git tag") {
		t.Fatalf("missing required external anchor caveat: %q", res.Limitation)
	}
}

func TestTamperingSuite200Lines_AllRows(t *testing.T) {
	const wsID = "5d3c2b1e-8c4a-4b9a-a2d1-0f8f7e6d5c4b"
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "keys")
	otherKeyDir := filepath.Join(dir, "other-keys")

	clk := fixedClock(time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC), time.Second)
	priv, pub, privPath, pubPath, err := Keygen(keyDir, clk)
	if err != nil {
		t.Fatalf("Keygen: %v", err)
	}
	otherPriv, _, _, _, err := Keygen(otherKeyDir, clk)
	if err != nil {
		t.Fatalf("Keygen other: %v", err)
	}

	// Verify 0600 permissions on private key file.
	info, err := os.Stat(privPath)
	if err != nil {
		t.Fatalf("stat priv: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("private key permissions = %o, want 0600", perm)
	}

	// Build baseline 200-line unsigned log + detached signature.
	baseLog := filepath.Join(dir, "evidence.jsonl")
	headHash, baseLines := build200LineLog(t, baseLog, wsID, nil, false)
	sigEnv, err := SignHead(baseLog, priv, SignOptions{Clock: clk})
	if err != nil {
		t.Fatalf("SignHead: %v", err)
	}
	baseSigPath := DefaultSigPath(baseLog)

	// Verify zero private key bytes appear in evidence.jsonl, evidence.sig.json, or pub.json.
	for _, p := range []string{baseLog, baseSigPath, pubPath} {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		s := string(data)
		if strings.Contains(s, priv.Ed25519Priv) {
			t.Fatalf("ed25519 private key leaked in %s", p)
		}
		if strings.Contains(s, priv.MLDSA65Seed) {
			t.Fatalf("mldsa65 private seed leaked in %s", p)
		}
	}

	// Sanity check: untouched baseline passes unsigned AND signed AND anchored.
	vr := Verify(baseLog, VerifyOptions{PinnedKey: pub, RequireSigned: true, ExpectedHead: headHash, MinSeq: 200})
	if !vr.Valid {
		t.Fatalf("baseline verify failed: line %d: %s", vr.FailedLine, vr.Error)
	}
	if vr.Count != 200 || vr.HeadSeq != 200 || vr.HeadHash != headHash || !vr.Signed {
		t.Fatalf("unexpected baseline verify result: %+v", vr)
	}
	assertLimitationNotice(t, vr)
	if !strings.Contains(strings.Join(vr.Notes, "\n"), "self-asserted") {
		t.Fatalf("expected actor_kind self-asserted caveat note, got %v", vr.Notes)
	}

	// Bare hex ExpectedHead (without sha256: prefix) also accepted.
	vrBare := Verify(baseLog, VerifyOptions{ExpectedHead: strings.TrimPrefix(headHash, HashPrefix), DisableAutoSig: true})
	if !vrBare.Valid {
		t.Fatalf("bare hex anchor failed: %s", vrBare.Error)
	}

	// Row 1: 1-byte edit in line k (interior line 73).
	t.Run("Row1_OneByteEditLineK", func(t *testing.T) {
		p := filepath.Join(dir, "row1.jsonl")
		lines := cloneLines(baseLines)
		lines[72] = bytes.Replace(lines[72], []byte(`"step-nginx-hybrid"`), []byte(`"step-nginX-hybrid"`), 1)
		writeLines(t, p, lines)

		res := Verify(p, VerifyOptions{DisableAutoSig: true})
		if res.Valid {
			t.Fatal("expected 1-byte edit to fail")
		}
		if res.FailedLine != 74 || !strings.Contains(res.Error, "line 73") {
			t.Fatalf("expected failure naming line 73/74, got line=%d err=%q", res.FailedLine, res.Error)
		}
		assertLimitationNotice(t, res)
	})

	// Row 2: delete, insert, swap, duplicate line.
	t.Run("Row2_DeleteInsertSwapDuplicate", func(t *testing.T) {
		// Delete interior line 50.
		del := append(cloneLines(baseLines[:49]), cloneLines(baseLines[50:])...)
		pDel := filepath.Join(dir, "row2-del.jsonl")
		writeLines(t, pDel, del)
		if r := Verify(pDel, VerifyOptions{DisableAutoSig: true}); r.Valid || r.FailedLine != 50 {
			t.Fatalf("delete: expected fail at line 50, got %+v", r)
		}

		// Insert copy of line 10 at index 10.
		ins := make([][]byte, 0, len(baseLines)+1)
		ins = append(ins, cloneLines(baseLines[:10])...)
		ins = append(ins, append([]byte(nil), baseLines[9]...))
		ins = append(ins, cloneLines(baseLines[10:])...)
		pIns := filepath.Join(dir, "row2-ins.jsonl")
		writeLines(t, pIns, ins)
		if r := Verify(pIns, VerifyOptions{DisableAutoSig: true}); r.Valid || !r.ForkDetected {
			t.Fatalf("insert duplicate: expected fork/fail, got %+v", r)
		}

		// Swap lines 40 and 41.
		swp := cloneLines(baseLines)
		swp[39], swp[40] = swp[40], swp[39]
		pSwp := filepath.Join(dir, "row2-swap.jsonl")
		writeLines(t, pSwp, swp)
		if r := Verify(pSwp, VerifyOptions{DisableAutoSig: true}); r.Valid || r.FailedLine != 40 {
			t.Fatalf("swap: expected fail at line 40, got %+v", r)
		}

		// Duplicate last line.
		dup := append(cloneLines(baseLines), append([]byte(nil), baseLines[199]...))
		pDup := filepath.Join(dir, "row2-dup.jsonl")
		writeLines(t, pDup, dup)
		if r := Verify(pDup, VerifyOptions{DisableAutoSig: true}); r.Valid || !r.ForkDetected {
			t.Fatalf("duplicate: expected fail+fork, got %+v", r)
		}
	})

	// Row 3: delete oldest prefix lines (before genesis) -> genesis mismatch (AT-11).
	t.Run("Row3_DeleteOldestPrefixLines", func(t *testing.T) {
		p := filepath.Join(dir, "row3.jsonl")
		writeLines(t, p, cloneLines(baseLines[5:]))
		r := Verify(p, VerifyOptions{DisableAutoSig: true})
		if r.Valid || !strings.Contains(r.Error, "genesis") {
			t.Fatalf("expected genesis mismatch, got %+v", r)
		}
	})

	// Row 4: tail truncation -> documented limit printed; caught when anchored.
	t.Run("Row4_TailTruncation", func(t *testing.T) {
		p := filepath.Join(dir, "row4.jsonl")
		writeLines(t, p, cloneLines(baseLines[:180]))

		// Unsigned unanchored: chain alone cannot detect tail truncation, MUST print limit.
		rUnanchored := Verify(p, VerifyOptions{DisableAutoSig: true})
		if !rUnanchored.Valid {
			t.Fatalf("expected unanchored truncated chain to verify with documented limit, got %+v", rUnanchored)
		}
		assertLimitationNotice(t, rUnanchored)

		// Anchored by ExpectedHead.
		rHead := Verify(p, VerifyOptions{ExpectedHead: headHash, DisableAutoSig: true})
		if rHead.Valid {
			t.Fatal("expected ExpectedHead anchor to catch tail truncation")
		}

		// Anchored by MinSeq.
		rSeq := Verify(p, VerifyOptions{MinSeq: 200, DisableAutoSig: true})
		if rSeq.Valid || !strings.Contains(rSeq.Error, "truncation") {
			t.Fatalf("expected MinSeq anchor to catch tail truncation, got %+v", rSeq)
		}
	})

	// Row 5: rewrite everything from line k with fresh valid hashes.
	t.Run("Row5_RewriteFromKWithFreshHashes", func(t *testing.T) {
		p := filepath.Join(dir, "row5.jsonl")
		writeLines(t, p, cloneLines(baseLines[:100]))
		clk2 := fixedClock(time.Date(2026, 12, 26, 15, 0, 0, 0, time.UTC), time.Minute)
		for i := 101; i <= 200; i++ {
			_, _, err := Append(p, AppendInput{
				WorkspaceID: wsID,
				Actor:       "mallory",
				ActorKind:   model.ActorHuman,
				Type:        model.EvidenceApproval,
				Subject:     "forged-step",
				Facts:       map[string]any{"index": i},
			}, clk2)
			if err != nil {
				t.Fatalf("append forged %d: %v", i, err)
			}
		}

		// Unsigned unanchored chain alone cannot catch fresh rewrite.
		if r := Verify(p, VerifyOptions{DisableAutoSig: true}); !r.Valid {
			t.Fatalf("expected unsigned fresh rewrite to look chain-valid, got %+v", r)
		}

		// Caught when detached signature verified with pinned key.
		rSigned := Verify(p, VerifyOptions{PinnedKey: pub, SigPath: baseSigPath, RequireSigned: true})
		if rSigned.Valid {
			t.Fatal("expected pinned signature to catch rewrite from line k")
		}

		// Caught when anchored.
		rAnchor := Verify(p, VerifyOptions{ExpectedHead: headHash, DisableAutoSig: true})
		if rAnchor.Valid {
			t.Fatal("expected anchored head to catch rewrite from line k")
		}
	})

	// Row 6: whole-file replacement with another valid log signed by another key.
	t.Run("Row6_WholeFileReplacementOtherKey", func(t *testing.T) {
		p := filepath.Join(dir, "row6.jsonl")
		build200LineLog(t, p, wsID, nil, false)
		if _, err := SignHead(p, otherPriv, SignOptions{Clock: clk}); err != nil {
			t.Fatalf("SignHead other: %v", err)
		}
		r := Verify(p, VerifyOptions{PinnedKey: pub, RequireSigned: true})
		if r.Valid || !strings.Contains(r.Error, "key_id mismatch") {
			t.Fatalf("expected key_id mismatch against pinned key, got %+v", r)
		}
	})

	// Row 6b: verification public key inside .lockshift/ triggers explicit warning.
	t.Run("Row6b_InRepoPublicKeyWarning", func(t *testing.T) {
		lockshiftDir := filepath.Join(dir, ".lockshift")
		if err := os.MkdirAll(lockshiftDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		inRepoPub := filepath.Join(lockshiftDir, "pub.json")
		if err := SavePublicKeyPin(inRepoPub, pub); err != nil {
			t.Fatalf("save in-repo pub: %v", err)
		}
		r := Verify(baseLog, VerifyOptions{PinnedKey: pub, PinnedKeyPath: inRepoPub, RequireSigned: true})
		if !r.Valid {
			t.Fatalf("unexpected invalid: %+v", r)
		}
		if !strings.Contains(strings.Join(r.Warnings, "\n"), "inside .lockshift/") {
			t.Fatalf("expected warning about pinned key inside .lockshift/, got %v", r.Warnings)
		}
	})

	// Row 7: strip signatures (downgrade) -> caught when RequireSigned.
	t.Run("Row7_StripSignaturesDowngrade", func(t *testing.T) {
		// Detached signature stripped (DisableAutoSig simulates deleted .sig.json).
		p := filepath.Join(dir, "row7-unsigned.jsonl")
		writeLines(t, p, baseLines)
		r := Verify(p, VerifyOptions{PinnedKey: pub, RequireSigned: true})
		if r.Valid || !strings.Contains(r.Error, "downgrade") {
			t.Fatalf("expected downgrade rejection on stripped detached sig, got %+v", r)
		}

		// Inline signature stripped from line 200.
		inlineDir := filepath.Join(dir, "row7-inline")
		_ = os.MkdirAll(inlineDir, 0o755)
		pInline := filepath.Join(inlineDir, "evidence.jsonl")
		_, inlineLines := build200LineLog(t, pInline, wsID, priv, true)
		if rOK := Verify(pInline, VerifyOptions{PinnedKey: pub, RequireSigned: true}); !rOK.Valid {
			t.Fatalf("expected valid inline-signed log, got %+v", rOK)
		}
		var m map[string]any
		_ = json.Unmarshal(inlineLines[199], &m)
		delete(m, "signature")
		stripped, _ := json.Marshal(m)
		inlineLines[199] = stripped
		writeLines(t, pInline, inlineLines)
		rStripped := Verify(pInline, VerifyOptions{PinnedKey: pub, RequireSigned: true})
		if rStripped.Valid || !strings.Contains(rStripped.Error, "unsigned") {
			t.Fatalf("expected stripped inline signature to fail RequireSigned, got %+v", rStripped)
		}
	})

	// Row 8: AND-combined dual signature — dropping OR forging EITHER leg MUST fail!
	t.Run("Row8_DualSignatureANDCombined", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*SignatureEnvelope)
			want   string
		}{
			{"drop_mldsa65", func(e *SignatureEnvelope) { e.MLDSA65Sig = "" }, "ML-DSA-65"},
			{"forge_mldsa65", func(e *SignatureEnvelope) { e.MLDSA65Sig = flipBase64Byte(t, e.MLDSA65Sig) }, "ML-DSA-65"},
			{"drop_ed25519", func(e *SignatureEnvelope) { e.Ed25519Sig = "" }, "Ed25519"},
			{"forge_ed25519", func(e *SignatureEnvelope) { e.Ed25519Sig = flipBase64Byte(t, e.Ed25519Sig) }, "Ed25519"},
		}
		for _, tc := range cases {
			t.Run("detached_"+tc.name, func(t *testing.T) {
				envCopy := *sigEnv
				tc.mutate(&envCopy)
				badSig := filepath.Join(dir, "bad-"+tc.name+".sig.json")
				if err := SaveSignatureEnvelope(badSig, &envCopy); err != nil {
					t.Fatalf("save bad sig: %v", err)
				}
				r := Verify(baseLog, VerifyOptions{PinnedKey: pub, SigPath: badSig, RequireSigned: true})
				if r.Valid || !strings.Contains(r.Error, tc.want) {
					t.Fatalf("%s: expected fail mentioning %q, got %+v", tc.name, tc.want, r)
				}
			})
		}

		// Build a single inline-signed 200-line baseline and clone per mutation case.
		inlineBaseDir := filepath.Join(dir, "inline-base")
		_ = os.MkdirAll(inlineBaseDir, 0o755)
		inlineBaseLog := filepath.Join(inlineBaseDir, "evidence.jsonl")
		_, inlineBaseLines := build200LineLog(t, inlineBaseLog, wsID, priv, true)

		// Also verify inline dual-sig AND enforcement.
		for _, tc := range cases {
			t.Run("inline_"+tc.name, func(t *testing.T) {
				il := cloneLines(inlineBaseLines)
				p := filepath.Join(dir, "inline-"+tc.name+".jsonl")
				var rec Record
				if err := json.Unmarshal(il[199], &rec); err != nil {
					t.Fatalf("unmarshal: %v", err)
				}
				tc.mutate(rec.Signature)
				badLine, _ := json.Marshal(rec)
				il[199] = badLine
				writeLines(t, p, il)
				r := Verify(p, VerifyOptions{PinnedKey: pub, RequireSigned: true})
				if r.Valid || !strings.Contains(r.Error, tc.want) {
					t.Fatalf("inline %s: expected fail mentioning %q, got %+v", tc.name, tc.want, r)
				}
			})
		}
	})

	// Row 9: reorder JSON keys, add whitespace, CRLF, blank line, duplicate JSON key (AT-11).
	t.Run("Row9_KeyOrderWhitespaceDupKey", func(t *testing.T) {
		// Reorder JSON keys in line 10 (by re-marshaling through map[string]any which sorts keys alphabetically).
		reord := cloneLines(baseLines)
		var m map[string]any
		_ = json.Unmarshal(reord[9], &m)
		altBytes, _ := json.Marshal(m)
		if bytes.Equal(altBytes, reord[9]) {
			t.Fatal("expected map marshal to change key order from struct marshal")
		}
		reord[9] = altBytes
		pReord := filepath.Join(dir, "row9-reorder.jsonl")
		writeLines(t, pReord, reord)
		if r := Verify(pReord, VerifyOptions{DisableAutoSig: true}); r.Valid || r.FailedLine != 11 {
			t.Fatalf("reordered keys: expected fail at line 11, got %+v", r)
		}

		// Add whitespace on last line (caught even without next line!).
		wsLines := cloneLines(baseLines)
		wsLines[199] = bytes.Replace(wsLines[199], []byte(`":`), []byte(`": `), 1)
		pWS := filepath.Join(dir, "row9-ws.jsonl")
		writeLines(t, pWS, wsLines)
		if r := Verify(pWS, VerifyOptions{DisableAutoSig: true}); r.Valid || !strings.Contains(r.Error, "whitespace") {
			t.Fatalf("whitespace edit: expected fail, got %+v", r)
		}

		// CRLF line ending.
		pCRLF := filepath.Join(dir, "row9-crlf.jsonl")
		raw := bytes.ReplaceAll(bytes.Join(baseLines, []byte("\n")), []byte("\n"), []byte("\r\n"))
		_ = os.WriteFile(pCRLF, append(raw, '\r', '\n'), 0o644)
		if r := Verify(pCRLF, VerifyOptions{DisableAutoSig: true}); r.Valid || !strings.Contains(r.Error, "CRLF") {
			t.Fatalf("CRLF: expected fail, got %+v", r)
		}

		// Blank line inserted.
		pBlank := filepath.Join(dir, "row9-blank.jsonl")
		var bbuf bytes.Buffer
		for i, l := range baseLines {
			bbuf.Write(l)
			bbuf.WriteByte('\n')
			if i == 10 {
				bbuf.WriteByte('\n')
			}
		}
		_ = os.WriteFile(pBlank, bbuf.Bytes(), 0o644)
		if r := Verify(pBlank, VerifyOptions{DisableAutoSig: true}); r.Valid || !strings.Contains(r.Error, "blank line") {
			t.Fatalf("blank line: expected fail, got %+v", r)
		}

		// Duplicate JSON key at top level and nested inside facts (even on last line).
		dupLine := bytes.Replace(baseLines[199], []byte(`"subject":"step-nginx-hybrid"`), []byte(`"subject":"step-nginx-hybrid","subject":"evil"`), 1)
		dupLines := cloneLines(baseLines)
		dupLines[199] = dupLine
		pDupKey := filepath.Join(dir, "row9-dupkey.jsonl")
		writeLines(t, pDupKey, dupLines)
		if r := Verify(pDupKey, VerifyOptions{DisableAutoSig: true}); r.Valid || !strings.Contains(r.Error, "duplicate JSON key") {
			t.Fatalf("duplicate top-level key: expected fail, got %+v", r)
		}

		dupNested := bytes.Replace(baseLines[199], []byte(`"index":200`), []byte(`"index":200,"index":999`), 1)
		dupNestedLines := cloneLines(baseLines)
		dupNestedLines[199] = dupNested
		pDupNested := filepath.Join(dir, "row9-dupnested.jsonl")
		writeLines(t, pDupNested, dupNestedLines)
		if r := Verify(pDupNested, VerifyOptions{DisableAutoSig: true}); r.Valid || !strings.Contains(r.Error, "duplicate JSON key") {
			t.Fatalf("duplicate nested key: expected fail, got %+v", r)
		}
	})

	// Row 10: clock set back -> "time runs backwards" note; forward clock -> warning.
	t.Run("Row10_ClockBackwardsAndAhead", func(t *testing.T) {
		p := filepath.Join(dir, "row10.jsonl")
		t1 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
		tBack := time.Date(2026, 12, 26, 11, 0, 0, 0, time.UTC)
		tAhead := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)

		_, _, err := Append(p, AppendInput{WorkspaceID: wsID, Actor: "alice", ActorKind: model.ActorHuman, Type: model.EvidenceScan, Subject: "s1"}, func() time.Time { return t1 })
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = Append(p, AppendInput{WorkspaceID: wsID, Actor: "alice", ActorKind: model.ActorHuman, Type: model.EvidenceApproval, Subject: "s1"}, func() time.Time { return tBack })
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = Append(p, AppendInput{WorkspaceID: wsID, Actor: "alice", ActorKind: model.ActorHuman, Type: model.EvidenceProof, Subject: "s1"}, func() time.Time { return tAhead })
		if err != nil {
			t.Fatal(err)
		}

		checkClock := func() time.Time { return time.Date(2026, 12, 26, 12, 30, 0, 0, time.UTC) }
		r := Verify(p, VerifyOptions{DisableAutoSig: true, Clock: checkClock})
		if !r.Valid {
			t.Fatalf("expected valid chain with clock notes, got %+v", r)
		}
		if !strings.Contains(strings.Join(r.Notes, "\n"), "time runs backwards") {
			t.Fatalf("expected 'time runs backwards' note, got %v", r.Notes)
		}
		if !strings.Contains(strings.Join(r.Warnings, "\n"), "time runs ahead") {
			t.Fatalf("expected 'time runs ahead' warning, got %v", r.Warnings)
		}
	})

	// Row 11: parallel fork detected + Merge resolves cleanly and verifies (unsigned & signed).
	t.Run("Row11_ParallelForkAndMerge", func(t *testing.T) {
		ours := filepath.Join(dir, "fork-ours.jsonl")
		theirs := filepath.Join(dir, "fork-theirs.jsonl")
		merged := filepath.Join(dir, "fork-merged.jsonl")

		// Common prefix of 20 lines.
		writeLines(t, ours, cloneLines(baseLines[:20]))
		writeLines(t, theirs, cloneLines(baseLines[:20]))

		clkOurs := fixedClock(time.Date(2026, 12, 26, 11, 0, 0, 0, time.UTC), time.Minute)
		clkTheirs := fixedClock(time.Date(2026, 12, 26, 11, 0, 30, 0, time.UTC), time.Minute)

		if _, _, err := Append(ours, AppendInput{
			WorkspaceID: wsID, Actor: "alice.chen", ActorKind: model.ActorHuman,
			Type: model.EvidenceApproval, Subject: "step-ssh-hybrid", Facts: map[string]any{"decision": "go"},
		}, clkOurs); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Append(theirs, AppendInput{
			WorkspaceID: wsID, Actor: "bob.lee", ActorKind: model.ActorHuman,
			Type: model.EvidenceOverride, Subject: "step-ssh-hybrid", Facts: map[string]any{"reason": "urgent"},
		}, clkTheirs); err != nil {
			t.Fatal(err)
		}

		// VerifyFork flags the fork AND the conflicting governance events on step-ssh-hybrid.
		fr, err := VerifyFork(ours, theirs, VerifyOptions{Clock: clkOurs})
		if err != nil {
			t.Fatalf("VerifyFork: %v", err)
		}
		if !fr.Forked || fr.CommonSeq != 20 || len(fr.Conflicts) != 1 || fr.Conflicts[0].Subject != "step-ssh-hybrid" {
			t.Fatalf("unexpected fork report: %+v", fr)
		}

		// Merge in signed mode must fail without signer.
		if _, err := Merge(ours, theirs, merged, MergeOptions{Actor: "alice.chen", Clock: clkOurs, RequireSigned: true}); err == nil {
			t.Fatal("expected Merge with RequireSigned and nil signer to fail")
		}

		// Signed Merge succeeds, preserves ours verbatim, appends signed merge event, and verifies cleanly.
		mr, err := Merge(ours, theirs, merged, MergeOptions{
			Actor:         "alice.chen",
			ActorKind:     model.ActorHuman,
			Clock:         clkOurs,
			Signer:        priv,
			RequireSigned: true,
		})
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		if !mr.Merged || !mr.Signed || mr.HeadSeq != 22 {
			t.Fatalf("unexpected merge result: %+v", mr)
		}

		vrMerged := Verify(merged, VerifyOptions{PinnedKey: pub, RequireSigned: true})
		if !vrMerged.Valid || !vrMerged.Signed || vrMerged.HeadSeq != 22 {
			t.Fatalf("merged log verify failed: %+v", vrMerged)
		}
		if vrMerged.EventCounts[model.EvidenceMerge] != 1 {
			t.Fatalf("expected 1 merge event, got %+v", vrMerged.EventCounts)
		}

		// Confirm ours bytes are preserved verbatim as prefix of merged file.
		oursRaw, _ := os.ReadFile(ours)
		mergedRaw, _ := os.ReadFile(merged)
		if !bytes.HasPrefix(mergedRaw, oursRaw) {
			t.Fatal("merged log did not preserve ours bytes verbatim")
		}
	})
}

func TestKeyRotationCrossSigned(t *testing.T) {
	const wsID = "ws-rotation-01"
	dir := t.TempDir()
	clk := fixedClock(time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC), time.Minute)

	oldPriv, oldPub, _, _, err := Keygen(filepath.Join(dir, "old-key"), clk)
	if err != nil {
		t.Fatal(err)
	}
	newPriv, _, _, _, err := Keygen(filepath.Join(dir, "new-key"), clk)
	if err != nil {
		t.Fatal(err)
	}
	roguePriv, _, _, _, err := Keygen(filepath.Join(dir, "rogue-key"), clk)
	if err != nil {
		t.Fatal(err)
	}

	logPath := filepath.Join(dir, "evidence.jsonl")
	if _, _, err := AppendSigned(logPath, AppendInput{
		WorkspaceID: wsID, Actor: "alice", ActorKind: model.ActorHuman,
		Type: model.EvidenceScan, Subject: "init",
	}, oldPriv, clk); err != nil {
		t.Fatal(err)
	}

	// Valid cross-signed rotation old -> new.
	if _, _, err := RotateKeys(logPath, wsID, "alice", model.ActorHuman, oldPriv, newPriv, "annual rotation", clk); err != nil {
		t.Fatal(err)
	}
	// Subsequent entry signed with new key.
	if _, _, err := AppendSigned(logPath, AppendInput{
		WorkspaceID: wsID, Actor: "alice", ActorKind: model.ActorHuman,
		Type: model.EvidenceProof, Subject: "post-rotation",
	}, newPriv, clk); err != nil {
		t.Fatal(err)
	}

	vr := Verify(logPath, VerifyOptions{PinnedKey: oldPub, RequireSigned: true})
	if !vr.Valid || vr.KeyRotations != 1 || vr.ActiveKeyID != newPriv.KeyID {
		t.Fatalf("expected valid rotation to new key %s, got %+v", newPriv.KeyID, vr)
	}

	// Forged rotation signed by rogue instead of old key MUST fail.
	badLog := filepath.Join(dir, "bad-rot.jsonl")
	if _, _, err := AppendSigned(badLog, AppendInput{
		WorkspaceID: wsID, Actor: "alice", ActorKind: model.ActorHuman,
		Type: model.EvidenceScan, Subject: "init",
	}, oldPriv, clk); err != nil {
		t.Fatal(err)
	}
	if _, _, err := RotateKeys(badLog, wsID, "mallory", model.ActorHuman, roguePriv, newPriv, "hijack", clk); err != nil {
		t.Fatal(err)
	}
	if rBad := Verify(badLog, VerifyOptions{PinnedKey: oldPub, RequireSigned: true}); rBad.Valid {
		t.Fatal("expected forged key-rotation without old key signature to fail")
	}
}

func TestKeygenSecurityAndSecretRedaction(t *testing.T) {
	dir := t.TempDir()
	clk := fixedClock(time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC), time.Second)

	// Refuse storing private key inside .lockshift/.
	if _, _, _, _, err := Keygen(filepath.Join(dir, ".lockshift", "keys"), clk); err == nil {
		t.Fatal("expected Keygen inside .lockshift/ to fail")
	}

	// Refuse symlink at key.json destination (O_NOFOLLOW/O_EXCL).
	symDir := filepath.Join(dir, "sym-keys")
	_ = os.MkdirAll(symDir, 0o700)
	target := filepath.Join(dir, "victim")
	_ = os.WriteFile(target, []byte("keep"), 0o600)
	_ = os.Symlink(target, filepath.Join(symDir, "key.json"))
	if _, _, _, _, err := Keygen(symDir, clk); err == nil {
		t.Fatal("expected Keygen to refuse symlink key.json")
	}

	// Redact secrets accidentally passed in facts while preserving SHA-256 digests.
	logPath := filepath.Join(dir, "redact.jsonl")
	fakePEM := "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEAsupersecret\n-----END PRIVATE KEY-----"
	fakeAge := "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
	fakeWG := "PrivateKey = dGVzdHByaXZhdGVrZXkxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ="
	fakeJWK := `{"kty":"AKP","priv":"supersecretakpseed1234567890"}`
	fakeDigest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	rec, _, err := Append(logPath, AppendInput{
		WorkspaceID: "ws-redact",
		Actor:       "alice",
		ActorKind:   model.ActorHuman,
		Type:        model.EvidenceScan,
		Subject:     "scan-1",
		Facts: map[string]any{
			"artifact_sha256": fakeDigest,
			"password":        "hunter2-super-secret",
			"note":            fakePEM + "\n" + fakeAge + "\n" + fakeWG + "\n" + fakeJWK,
		},
	}, clk)
	if err != nil {
		t.Fatalf("Append with secrets: %v", err)
	}
	raw, _ := os.ReadFile(logPath)
	s := string(raw)
	for _, secret := range []string{"supersecret", "hunter2", "AGE-SECRET-KEY-1QQQ", "dGVzdHByaXZhdGVrZXk", "supersecretakpseed"} {
		if strings.Contains(s, secret) {
			t.Fatalf("secret %q leaked into evidence log: %s", secret, s)
		}
	}
	if rec.Facts["artifact_sha256"] != fakeDigest {
		t.Fatalf("expected sha256 digest to be preserved, got %v", rec.Facts["artifact_sha256"])
	}
}

func TestNoTimeNowInEvidencePackage(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if ok && id.Name == "time" && sel.Sel.Name == "Now" {
				t.Errorf("forbidden time.Now() call at %s", fset.Position(call.Pos()))
			}
			return true
		})
	}
}
