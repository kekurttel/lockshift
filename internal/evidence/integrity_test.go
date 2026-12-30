package evidence

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kekurttel/lockshift/internal/model"
)

const testWS = "ws-integrity-01"

func steadyClock() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) }

func mustAppend(t *testing.T, path, subject string) {
	t.Helper()
	if _, _, err := Append(path, AppendInput{
		WorkspaceID: testWS, Actor: "alice", ActorKind: model.ActorHuman, Type: model.EvidenceScan, Subject: subject,
	}, steadyClock); err != nil {
		t.Fatalf("append %s: %v", subject, err)
	}
}

func mustKeygen(t *testing.T) (*PrivateKeyFile, *PublicKeyPin, string) {
	t.Helper()
	priv, pub, privPath, _, err := Keygen(t.TempDir(), steadyClock)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub, privPath
}

func TestAppend_LastLineWithoutLFIsNotGlued(t *testing.T) {
	log := filepath.Join(t.TempDir(), "evidence.jsonl")
	mustAppend(t, log, "one")
	raw, _ := os.ReadFile(log)
	if err := os.WriteFile(log, bytes.TrimSuffix(raw, []byte("\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	mustAppend(t, log, "two")
	if vr := Verify(log, VerifyOptions{}); !vr.Valid || vr.Count != 2 {
		t.Fatalf("log damaged by append after a missing final LF: %+v", vr)
	}
}

func TestAppend_InterruptedWriteIsNamedAndNotBuiltOn(t *testing.T) {
	log := filepath.Join(t.TempDir(), "evidence.jsonl")
	mustAppend(t, log, "one")
	intact, _ := os.ReadFile(log)
	torn := append(bytes.Clone(intact), []byte(`{"schema_version":"1.0.0","workspace_id":"ws-in`)...)
	if err := os.WriteFile(log, torn, 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := Append(log, AppendInput{WorkspaceID: testWS, Actor: "a", ActorKind: model.ActorHuman, Type: model.EvidenceScan}, steadyClock)
	if err == nil || !strings.Contains(err.Error(), "line 2 is cut off") {
		t.Fatalf("want an error that names the partial line, got %v", err)
	}
	if after, _ := os.ReadFile(log); !bytes.Equal(after, torn) {
		t.Fatal("a refused append changed the log")
	}
	if vr := Verify(log, VerifyOptions{}); vr.Valid || !strings.Contains(vr.Error, "line 2 is cut off") {
		t.Fatalf("verify: %+v", vr)
	}
}

func TestAppend_ManyWritersKeepOneChain(t *testing.T) {
	log := filepath.Join(t.TempDir(), "evidence.jsonl")
	const writers, each = 8, 15
	var wg sync.WaitGroup
	errs := make(chan error, writers*each)
	for w := range writers {
		wg.Go(func() {
			for i := range each {
				_, _, err := Append(log, AppendInput{
					WorkspaceID: testWS, Actor: "ci", ActorKind: model.ActorMachine,
					Type: model.EvidenceScan, Subject: fmt.Sprintf("%d-%d", w, i),
				}, steadyClock)
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if vr := Verify(log, VerifyOptions{}); !vr.Valid || vr.Count != writers*each {
		t.Fatalf("two writers forked the chain: valid=%v count=%d err=%s", vr.Valid, vr.Count, vr.Error)
	}
}

func TestAppend_RefusesRecordItCouldNotReadBack(t *testing.T) {
	log := filepath.Join(t.TempDir(), "evidence.jsonl")
	mustAppend(t, log, "one")
	facts := map[string]any{}
	for range MaxJSONDepth {
		facts = map[string]any{"nested": facts}
	}
	_, _, err := Append(log, AppendInput{
		WorkspaceID: testWS, Actor: "a", ActorKind: model.ActorHuman, Type: model.EvidenceVendorAnswer, Facts: facts,
	}, steadyClock)
	if err == nil {
		t.Fatal("a too deeply nested record was written; the whole log is unreadable afterwards")
	}
	if vr := Verify(log, VerifyOptions{}); !vr.Valid || vr.Count != 1 {
		t.Fatalf("log damaged: %+v", vr)
	}
}

func TestVerify_RejectsSecondSpellingOfAField(t *testing.T) {
	priv, pub, _ := mustKeygen(t)
	log := filepath.Join(t.TempDir(), "evidence.jsonl")
	if _, _, err := AppendSigned(log, AppendInput{
		WorkspaceID: testWS, Actor: "alice", ActorKind: model.ActorHuman, Type: model.EvidenceApproval, Subject: "s",
	}, priv, steadyClock); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(log)
	forged := bytes.Replace(raw, []byte(`"actor":"alice"`), []byte(`"Actor":"mallory","actor":"alice"`), 1)
	if err := os.WriteFile(log, forged, 0o644); err != nil {
		t.Fatal(err)
	}
	if vr := Verify(log, VerifyOptions{PinnedKey: pub, RequireSigned: true}); vr.Valid {
		t.Fatal(`a signed record with both "Actor" and "actor" passed verification`)
	}
}

func TestVerify_SignatureOverOlderHead(t *testing.T) {
	priv, pub, _ := mustKeygen(t)
	_, otherPub, _ := mustKeygen(t)
	log := filepath.Join(t.TempDir(), "evidence.jsonl")
	mustAppend(t, log, "one")
	mustAppend(t, log, "two")
	if _, err := SignHead(log, priv, SignOptions{Clock: steadyClock}); err != nil {
		t.Fatal(err)
	}
	mustAppend(t, log, "three")

	vr := Verify(log, VerifyOptions{PinnedKey: pub})
	if !vr.Valid || !vr.Signed || vr.SignedSeq != 2 || vr.HeadSeq != 3 {
		t.Fatalf("honest log that grew after signing: %+v", vr)
	}
	if len(vr.Warnings) != 1 || !strings.Contains(vr.Warnings[0], "covers records 1-2 only; 1 record was written after it") {
		t.Fatalf("the uncovered record is not named: %q", vr.Warnings)
	}
	if vr := Verify(log, VerifyOptions{PinnedKey: pub, RequireSigned: true}); vr.Valid || !strings.Contains(vr.Error, "sign the current head again") {
		t.Fatalf("--require-signed must not accept an old signature: %+v", vr)
	}
	if vr := Verify(log, VerifyOptions{PinnedKey: otherPub}); vr.Valid {
		t.Fatal("old signature accepted under another key")
	}

	// Rewriting a signed record with fresh hashes must still be found.
	forged := filepath.Join(filepath.Dir(log), "forged.jsonl")
	mustAppend(t, forged, "one")
	mustAppend(t, forged, "changed")
	mustAppend(t, forged, "three")
	if vr := Verify(forged, VerifyOptions{PinnedKey: pub, SigPath: DefaultSigPath(log)}); vr.Valid {
		t.Fatal("rewritten history accepted with the old signature")
	}
}

func TestVerify_MissingPinIsNotTampering(t *testing.T) {
	priv, _, _ := mustKeygen(t)
	log := filepath.Join(t.TempDir(), "evidence.jsonl")
	if _, _, err := AppendSigned(log, AppendInput{
		WorkspaceID: testWS, Actor: "alice", ActorKind: model.ActorHuman, Type: model.EvidenceApproval,
	}, priv, steadyClock); err != nil {
		t.Fatal(err)
	}
	mustAppend(t, log, "two")
	vr := Verify(log, VerifyOptions{})
	if vr.Valid || !vr.SignatureUnchecked || vr.Count != 2 {
		t.Fatalf("want an intact chain with an unchecked signature, got %+v", vr)
	}

	// A broken chain must win over the missing key.
	raw, _ := os.ReadFile(log)
	if err := os.WriteFile(log, bytes.Replace(raw, []byte("alice"), []byte("mally"), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	if vr := Verify(log, VerifyOptions{}); vr.Valid || vr.SignatureUnchecked || !strings.Contains(vr.Error, "prev_hash mismatch") {
		t.Fatalf("tampering hidden behind the missing key: %+v", vr)
	}
}

func TestLoadPrivateKey_RefusesLoosePermissions(t *testing.T) {
	_, _, privPath := mustKeygen(t)
	if _, err := LoadPrivateKey(privPath); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o666} {
		if err := os.Chmod(privPath, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPrivateKey(privPath); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Fatalf("mode %o accepted: %v", mode, err)
		}
	}
}

func TestKeygen_RefusesSymlinkIntoLockshiftDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".lockshift"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "keys")
	if err := os.Symlink(filepath.Join(dir, ".lockshift"), link); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := Keygen(filepath.Join(link, "mine"), steadyClock); err == nil {
		t.Fatal("private key written inside .lockshift/ through a symlink")
	}
}

func TestMerge_DoesNotEraseUnrelatedRecords(t *testing.T) {
	dir := t.TempDir()
	ours, theirs, target := filepath.Join(dir, "ours.jsonl"), filepath.Join(dir, "theirs.jsonl"), filepath.Join(dir, "evidence.jsonl")
	mustAppend(t, ours, "base")
	base, _ := os.ReadFile(ours)
	for _, p := range []string{theirs, target} {
		if err := os.WriteFile(p, base, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustAppend(t, ours, "ours")
	mustAppend(t, theirs, "theirs")
	mustAppend(t, target, "only-here")
	before, _ := os.ReadFile(target)

	opts := MergeOptions{Actor: "alice", Clock: steadyClock}
	if _, err := Merge(ours, theirs, target, opts); err == nil {
		t.Fatal("merge replaced a log that held records of its own")
	}
	if after, _ := os.ReadFile(target); !bytes.Equal(before, after) {
		t.Fatal("refused merge changed the target")
	}

	// The usual case: the target is a git conflict file, or one of the inputs.
	if err := os.WriteFile(target, []byte("<<<<<<< HEAD\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{target, ours} {
		res, err := Merge(ours, theirs, out, opts)
		if err != nil || !res.Merged {
			t.Fatalf("merge into %s: %v", out, err)
		}
		if vr := Verify(out, VerifyOptions{}); !vr.Valid {
			t.Fatalf("merged log invalid: %s", vr.Error)
		}
	}
}

func TestRedact_TypedFacts(t *testing.T) {
	log := filepath.Join(t.TempDir(), "evidence.jsonl")
	if _, _, err := Append(log, AppendInput{
		WorkspaceID: testWS, Actor: "a", ActorKind: model.ActorHuman, Type: model.EvidenceScan,
		Facts: map[string]any{
			"env":   map[string]string{"password": "hunter2-super-secret"},
			"items": []map[string]any{{"api_key": "hunter2-super-secret"}},
		},
	}, steadyClock); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(log); bytes.Contains(raw, []byte("hunter2")) {
		t.Fatal("secret inside a typed map reached the evidence log")
	}
}
