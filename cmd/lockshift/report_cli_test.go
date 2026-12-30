package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/kekurttel/lockshift/internal/model"
)

// reportWorkspace returns a runner for a small workspace with one RSA finding.
func reportWorkspace(t *testing.T) (dir string, lockshift func(args ...string) (int, string, string)) {
	t.Helper()
	dir = t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	lockshift = func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := run(append([]string{"--workspace", dir}, args...), &out, &errOut)
		return code, out.String(), errOut.String()
	}
	src := "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
	if err := os.WriteFile(filepath.Join(dir, "a.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init", "--path", "company", "--name", "acme"}, {"scan"}} {
		if code, _, errOut := lockshift(args...); code != ExitOK {
			t.Fatalf("%v: exit %d: %s", args, code, errOut)
		}
	}
	return dir, lockshift
}

func TestVendorCommandsKeepCommentsAndUnknownFields(t *testing.T) {
	dir, lockshift := reportWorkspace(t)
	wsPath := filepath.Join(dir, ".lockshift", "workspace.yaml")
	raw, err := os.ReadFile(wsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wsPath, []byte("# reviewed by alice\n"+string(raw)+"x_ticket: SEC-12 # keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"vendor", "add", "waf"},
		{"vendor", "record", "waf", "--answer", "Q2 2027", "--evidence", "reply.pdf"},
		{"vendor", "record", "waf", "--answer", "Q3 2027"},
	} {
		if code, _, errOut := lockshift(args...); code != ExitOK {
			t.Fatalf("%v: exit %d: %s", args, code, errOut)
		}
	}
	after, _ := os.ReadFile(wsPath)
	for _, want := range []string{"# reviewed by alice", "x_ticket: SEC-12 # keep", "evidence: reply.pdf", "answer: Q3 2027"} {
		if !strings.Contains(string(after), want) {
			t.Errorf("workspace.yaml lost %q:\n%s", want, after)
		}
	}
}

func TestVendorAdd_DueDate(t *testing.T) {
	_, lockshift := reportWorkspace(t)
	if code, _, errOut := lockshift("vendor", "add", "waf", "--due", "31.12.2026"); code != ExitUsage || !strings.Contains(errOut, "YYYY-MM-DD") {
		t.Fatalf("unreadable date accepted: exit %d %s", code, errOut)
	}
	if code, _, errOut := lockshift("--as-of", "2026-12-01", "vendor", "add", "waf"); code != ExitOK {
		t.Fatal(errOut)
	}
	if _, out, _ := lockshift("--as-of", "2026-12-31", "vendor", "overdue"); strings.Contains(out, "waf") {
		t.Errorf("overdue on the due day itself: %s", out)
	}
	if _, out, _ := lockshift("--as-of", "2027-01-01", "vendor", "overdue"); !strings.Contains(out, "waf") {
		t.Errorf("a vendor added without --due never becomes overdue: %s", out)
	}
}

func TestVendorRecord_RefusesBadInput(t *testing.T) {
	dir, lockshift := reportWorkspace(t)
	if code, _, _ := lockshift("vendor", "record", "waf", "--answer", "ok", "--status", "overdu"); code != ExitUsage {
		t.Errorf("unknown status accepted (exit %d)", code)
	}
	key := "-----BEGIN PRIVATE KEY-----\nQUJDRA==\n-----END PRIVATE KEY-----"
	if code, _, _ := lockshift("vendor", "record", "waf", "--answer", key); code == ExitOK {
		t.Error("an answer holding a private key was recorded")
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, ".lockshift", "workspace.yaml")); bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Error("private key written to workspace.yaml")
	}
}

func TestReport_EvidenceStateIsHonest(t *testing.T) {
	dir, lockshift := reportWorkspace(t)
	keyDir := t.TempDir()
	pin := filepath.Join(keyDir, "pub.json")
	must := func(args ...string) string {
		t.Helper()
		code, out, errOut := lockshift(args...)
		if code != ExitOK {
			t.Fatalf("%v: exit %d: %s", args, code, errOut)
		}
		return out
	}
	if code, _, _ := lockshift("evidence", "keygen", "--out", filepath.Join(dir, "keys")); code != ExitUsage {
		t.Error("private key written into the workspace")
	}
	must("vendor", "record", "waf", "--answer", "first")
	must("evidence", "keygen", "--out", keyDir)
	must("evidence", "sign", "--key", filepath.Join(keyDir, "key.json"))

	expect := func(state string, args ...string) {
		t.Helper()
		if out := must(append([]string{"report", "--type", "assessor"}, args...)...); !strings.Contains(out, "| Evidence signature | `"+state) {
			t.Errorf("want evidence signature %q in:\n%.900s", state, out)
		}
	}
	expect("PRESENT, NOT CHECKED")
	expect("VALID (Ed25519 + ML-DSA-65, pinned key)", "--key", pin)

	if code, _, errOut := lockshift("evidence", "verify"); code != ExitFindings || !strings.Contains(errOut, "signature NOT CHECKED") || strings.Contains(errOut, "failed at line") {
		t.Errorf("a missing key reads like tampering: exit %d %s", code, errOut)
	}

	must("vendor", "record", "waf", "--answer", "second")
	expect("VALID FOR EARLIER RECORDS ONLY", "--key", pin)
	if out := must("evidence", "verify", "--key", pin); !strings.Contains(out, "signed up to seq 1") {
		t.Errorf("verify: %s", out)
	}

	logPath := filepath.Join(dir, ".lockshift", "evidence.jsonl")
	raw, _ := os.ReadFile(logPath)
	if err := os.WriteFile(logPath, bytes.Replace(raw, []byte(`"answer":"first"`), []byte(`"answer":"forged"`), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	expect("INVALID")
	if out := must("report", "--type", "management"); !strings.Contains(out, "FAILED verification") {
		t.Error("management page is silent about a tampered evidence log")
	}
}

func TestReport_StatusIsRedactedByDefault(t *testing.T) {
	dir, lockshift := reportWorkspace(t)
	wsPath := filepath.Join(dir, ".lockshift", "workspace.yaml")
	raw, _ := os.ReadFile(wsPath)
	if err := os.WriteFile(wsPath, bytes.Replace(raw, []byte("name: acme"), []byte("name: acme (/home/ayse/acme)"), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, out, _ := lockshift("report", "--type", "status"); strings.Contains(out, "ayse") {
		t.Error("the public status page leaks a local path unless --redacted is given")
	}
	if _, _, errOut := lockshift("report", "--type", "assessor", "--redacted"); !strings.Contains(errOut, "do not publish it") {
		t.Error("--redacted is silently ignored for the assessor package")
	}
}

func TestReport_UnreadableExceptionsStopTheReport(t *testing.T) {
	dir, lockshift := reportWorkspace(t)
	if err := os.WriteFile(filepath.Join(dir, ".lockshift", "exceptions.yaml"), []byte("exceptions: [oops\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := lockshift("report", "--type", "management"); code == ExitOK || !strings.Contains(errOut, "exceptions.yaml") {
		t.Errorf("broken exceptions.yaml reported as 0 exceptions: exit %d\n%.400s", code, out)
	}
}

func TestReport_CSVFlags(t *testing.T) {
	_, lockshift := reportWorkspace(t)
	if _, out, _ := lockshift("report", "--type", "csv", "--delimiter", ";"); !strings.HasPrefix(out, "\ufeffasset_id;system") {
		t.Errorf("Turkish Excel needs a BOM: %.40q", out)
	}
	for _, args := range [][]string{{"--delimiter", ";;"}, {"--delimiter", "x"}, {"--csv-target", "plans"}} {
		if code, _, _ := lockshift(append([]string{"report", "--type", "csv"}, args...)...); code != ExitUsage {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestInit_KeepsExistingWorkspaceAndEvidence(t *testing.T) {
	dir, lockshift := reportWorkspace(t)
	if code, _, errOut := lockshift("vendor", "record", "waf", "--answer", "first"); code != ExitOK {
		t.Fatal(errOut)
	}
	wsPath := filepath.Join(dir, ".lockshift", "workspace.yaml")
	before, _ := os.ReadFile(wsPath)
	// A plain second init writes nothing; one with a flag changes only what was asked.
	if code, _, errOut := lockshift("init"); code != ExitOK {
		t.Fatal(errOut)
	}
	if after, _ := os.ReadFile(wsPath); !bytes.Equal(before, after) {
		t.Fatal("a plain second init changed workspace.yaml")
	}
	old, _, err := model.LoadWorkspaceDoc(wsPath)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := lockshift("init", "--name", "again"); code != ExitOK {
		t.Fatal(errOut)
	}
	now, _, err := model.LoadWorkspaceDoc(wsPath)
	if err != nil {
		t.Fatal(err)
	}
	if now.Workspace.Name != "again" || now.Workspace.ID != old.Workspace.ID || !reflect.DeepEqual(now.Vendors, old.Vendors) {
		t.Fatalf("second init lost data: %+v / %+v", now.Workspace, now.Vendors)
	}

	// A new workspace.yaml must fit the evidence log that is already there.
	if err := os.Remove(wsPath); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init"}, {"vendor", "record", "waf", "--answer", "second"}, {"evidence", "verify"}} {
		if code, _, errOut := lockshift(args...); code != ExitOK {
			t.Fatalf("%v: exit %d: %s", args, code, errOut)
		}
	}
}

func TestVendorRecord_ParallelRunsKeepEveryAnswer(t *testing.T) {
	dir, lockshift := reportWorkspace(t)
	const n = 12
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			if code, _, errOut := lockshift("vendor", "record", fmt.Sprintf("v%d", i), "--answer", "ok"); code != ExitOK {
				t.Errorf("exit %d: %s", code, errOut)
			}
		})
	}
	wg.Wait()
	raw, _ := os.ReadFile(filepath.Join(dir, ".lockshift", "workspace.yaml"))
	if got := strings.Count(string(raw), "- id: v"); got != n {
		t.Errorf("%d of %d vendors survived parallel runs", got, n)
	}
}
