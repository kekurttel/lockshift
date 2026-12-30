package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kekurttel/lockshift/internal/model"
)

// TestMain keeps the developer's own locale out of the tests: without --lang the
// output language follows LC_ALL, LC_MESSAGES and LANG.
func TestMain(m *testing.M) {
	_ = os.Setenv("LC_ALL", "C")
	os.Exit(m.Run())
}

const pyRSA = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func lockshiftIn(t *testing.T, dir string, args ...string) (int, string, string) {
	t.Helper()
	t.Chdir(dir)
	var out, errBuf bytes.Buffer
	code := run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func wantExit(t *testing.T, want, got int, out, errOut string) {
	t.Helper()
	if got != want {
		t.Fatalf("exit=%d, want %d\nstdout: %s\nstderr: %s", got, want, out, errOut)
	}
}

func TestInit_KeepsExistingWorkspace(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, ".lockshift", "workspace.yaml")
	writeTestFile(t, ws, `# our crypto workspace, ask Ayşe before editing
schema_version: "1.0.0"
workspace:
  id: 11111111-2222-4333-8444-555555555555
  name: Acme
  path: company
  profiles: [baseline-nist]
systems:
  - id: portal
    name: Portal
vendors:
  - id: acme-hsm
    name: Acme HSM
    status: contacted
`)
	code, out, errOut := lockshiftIn(t, dir, "init", "--path", "community")
	wantExit(t, ExitOK, code, out, errOut)
	got, err := os.ReadFile(ws)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ask Ayşe before editing", "11111111-2222-4333-8444-555555555555", "name: Acme", "path: community", "id: portal", "acme-hsm"} {
		if !strings.Contains(string(got), want) {
			t.Errorf("init lost %q; file is now:\n%s", want, got)
		}
	}

	// Vendor edits keep the same comments.
	code, out, errOut = lockshiftIn(t, dir, "vendor", "add", "other")
	wantExit(t, ExitOK, code, out, errOut)
	if got, _ = os.ReadFile(ws); !strings.Contains(string(got), "ask Ayşe before editing") {
		t.Errorf("vendor add lost the comments:\n%s", got)
	}

	// A file that cannot be read is reported and left alone.
	broken := "workspace: [not: valid\n"
	writeTestFile(t, ws, broken)
	code, out, errOut = lockshiftIn(t, dir, "init")
	wantExit(t, ExitUsage, code, out, errOut)
	if got, _ = os.ReadFile(ws); string(got) != broken {
		t.Errorf("init rewrote an unreadable workspace.yaml:\n%s", got)
	}
}

func TestCI_NeverPassesSilently(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "a.py"), "print(1)\n")
	code, out, errOut := lockshiftIn(t, dir, "ci", "--write-baseline")
	wantExit(t, ExitOK, code, out, errOut)
	code, out, errOut = lockshiftIn(t, dir, "ci")
	wantExit(t, ExitOK, code, out, errOut)

	// The baseline of a clean repository is empty; the first finding is still new.
	writeTestFile(t, filepath.Join(dir, "k.py"), pyRSA)
	code, out, errOut = lockshiftIn(t, dir, "ci")
	wantExit(t, ExitFindings, code, out, errOut)
	if !strings.Contains(out, "k.py:2") || !strings.Contains(out, "reason=new") {
		t.Errorf("finding without place or reason: %s", out)
	}

	base := filepath.Join(dir, ".lockshift", "baseline.json")
	writeTestFile(t, base, "{half a file")
	code, out, errOut = lockshiftIn(t, dir, "ci")
	wantExit(t, ExitUsage, code, out, errOut)
	code, out, errOut = lockshiftIn(t, dir, "ci", "--baseline", "typo.json")
	wantExit(t, ExitUsage, code, out, errOut)
	if err := os.Remove(base); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = lockshiftIn(t, dir, "ci")
	wantExit(t, ExitFindings, code, out, errOut)
	if !strings.Contains(errOut, "lockshift ci --write-baseline") {
		t.Errorf("missing baseline without the next step: %s", errOut)
	}
	code, out, errOut = lockshiftIn(t, dir, "ci", "--format", "xml")
	wantExit(t, ExitUsage, code, out, errOut)
}

func TestCI_MovedLineSuppressionsAndExceptions(t *testing.T) {
	dir := t.TempDir()
	k := filepath.Join(dir, "k.py")
	writeTestFile(t, k, pyRSA)
	code, out, errOut := lockshiftIn(t, dir, "ci", "--write-baseline")
	wantExit(t, ExitOK, code, out, errOut)
	writeTestFile(t, k, "# comment\n\n"+pyRSA)
	code, out, errOut = lockshiftIn(t, dir, "ci")
	wantExit(t, ExitOK, code, out, errOut)

	var doc struct {
		Failing []struct {
			ID         string `json:"id"`
			FailReason string `json:"fail_reason"`
			Sources    []struct {
				RuleID string `json:"rule_id"`
			} `json:"sources"`
		} `json:"failing"`
		NewSuppressions []json.RawMessage `json:"new_suppressions"`
	}
	ciJSON := func(want int, args ...string) {
		t.Helper()
		code, out, errOut := lockshiftIn(t, dir, append([]string{"ci", "--json"}, args...)...)
		wantExit(t, want, code, out, errOut)
		doc.Failing, doc.NewSuppressions = nil, nil
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("ci --json: %v\n%s", err, out)
		}
	}
	n := filepath.Join(dir, "n.py")
	writeTestFile(t, n, pyRSA)
	ciJSON(ExitFindings)
	if len(doc.Failing) != 1 || doc.Failing[0].FailReason != "new" {
		t.Fatalf("failing=%+v", doc.Failing)
	}
	id, rule := doc.Failing[0].ID, doc.Failing[0].Sources[0].RuleID

	suppressed := func(until string) string {
		return strings.Replace(pyRSA, "key_size=2048)\n", "key_size=2048)  # lockshift:ignore "+rule+` reason="partner decides"`+until+"\n", 1)
	}
	writeTestFile(t, n, suppressed(""))
	ciJSON(ExitOK)
	if len(doc.NewSuppressions) != 1 {
		t.Errorf("a new lockshift:ignore slipped by: %s", out)
	}
	code, out, errOut = lockshiftIn(t, dir, "ci", "--write-baseline")
	wantExit(t, ExitOK, code, out, errOut)
	ciJSON(ExitOK)
	if len(doc.NewSuppressions) != 0 {
		t.Errorf("an accepted lockshift:ignore is reported as new")
	}
	writeTestFile(t, n, suppressed(" until=2026-06-30"))
	ciJSON(ExitFindings, "--as-of", "2026-12-26")
	if doc.Failing[0].FailReason != "expired" {
		t.Errorf("fail_reason=%q, want expired", doc.Failing[0].FailReason)
	}

	writeTestFile(t, n, pyRSA)
	ciJSON(ExitOK)
	exc := filepath.Join(dir, ".lockshift", "exceptions.yaml")
	writeTestFile(t, exc, "schema_version: \"1.0.0\"\nexceptions:\n  - id: exc-1\n    asset_id: "+id+"\n    system: default\n    until: \"2026-10-01\"\n    state: active\n")
	ciJSON(ExitFindings, "--as-of", "2026-12-26")
	if doc.Failing[0].ID != id || doc.Failing[0].FailReason != "expired" {
		t.Errorf("expired exception: %+v", doc.Failing)
	}
}

func TestScan_ArgumentsAndIncompleteFiles(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "a", "k.py"), pyRSA)
	writeTestFile(t, filepath.Join(dir, "b", "k.py"), pyRSA)

	// A second path used to be dropped with exit 0.
	code, out, errOut := lockshiftIn(t, dir, "scan", "a", "b")
	wantExit(t, ExitUsage, code, out, errOut)
	if !strings.Contains(errOut, `"b"`) {
		t.Errorf("error does not name the extra path: %s", errOut)
	}
	// Flags count after the path too.
	code, out, errOut = lockshiftIn(t, dir, "scan", ".", "--exclude", "b/**")
	wantExit(t, ExitOK, code, out, errOut)
	if !strings.Contains(out, "assets=1") {
		t.Errorf("--exclude after the path was ignored: %s", out)
	}
	code, out, errOut = lockshiftIn(t, dir, "scan", "--exlude", "b/**")
	wantExit(t, ExitUsage, code, out, errOut)
	if !strings.Contains(errOut, "did you mean --exclude?") {
		t.Errorf("no suggestion for a mistyped flag: %s", errOut)
	}
	writeTestFile(t, filepath.Join(dir, "broken.go"), "package main\nimport \"crypto/rsa\"\nfunc broken( {\n")
	code, out, errOut = lockshiftIn(t, dir, "scan")
	wantExit(t, ExitIncomplete, code, out, errOut)
	if !strings.Contains(errOut, "broken.go") {
		t.Errorf("incomplete scan does not name the file: %s", errOut)
	}
}

func TestMap_RejectsMistypedFilter(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "k.py"), pyRSA)
	code, out, errOut := lockshiftIn(t, dir, "scan")
	wantExit(t, ExitOK, code, out, errOut)
	for _, args := range [][]string{
		{"map", "--filter", "clasical=broken"}, {"map", "--filter", "broken"},
		{"map", "--group-by", "owner"}, {"map", "--format", "dot"},
		{"map", "--scope", "prd"}, {"risk", "--scope", "test"},
	} {
		code, out, errOut = lockshiftIn(t, dir, args...)
		if code != ExitUsage || out != "" {
			t.Errorf("%v: exit=%d stdout=%q, want exit 2 and no result", args, code, out)
		}
	}
}

func TestHelp_EveryCommandInBothLanguages(t *testing.T) {
	dir := t.TempDir()
	for _, lang := range []string{"en", "tr"} {
		code, usage, errOut := lockshiftIn(t, dir, "--lang", lang, "--help")
		wantExit(t, ExitOK, code, usage, errOut)
		for _, c := range commandDocs {
			if !strings.Contains(usage, "\n  "+c.name+" ") {
				t.Errorf("%s usage misses %s", lang, c.name)
			}
			for _, args := range [][]string{{c.name, "--help", "--lang", lang}, {"help", c.name, "--lang", lang}} {
				code, out, errOut := lockshiftIn(t, dir, args...)
				desc := c.en
				if lang == "tr" {
					desc = c.tr
				}
				if code != ExitOK || errOut != "" || !strings.Contains(out, desc) {
					t.Errorf("%v: exit=%d stderr=%q stdout=%q", args, code, errOut, out)
				}
			}
		}
	}
	code, out, errOut := lockshiftIn(t, dir, "scna")
	wantExit(t, ExitUsage, code, out, errOut)
	if !strings.Contains(errOut, "did you mean scan?") {
		t.Errorf("no suggestion: %s", errOut)
	}
}

func TestLanguage_FollowsLocale(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{ all, lang, want string }{
		{"", "tr_TR.UTF-8", "Kullanım:"}, {"C", "tr_TR.UTF-8", "Usage:"}, {"", "de_DE", "Usage:"}, {"tr_TR", "C", "Kullanım:"},
	} {
		t.Setenv("LC_ALL", tc.all)
		t.Setenv("LC_MESSAGES", "")
		t.Setenv("LANG", tc.lang)
		_, out, _ := lockshiftIn(t, dir, "help")
		if !strings.HasPrefix(out, tc.want) {
			t.Errorf("LC_ALL=%q LANG=%q: got %.20q, want %s", tc.all, tc.lang, out, tc.want)
		}
	}
}

func TestWorkspace_FoundFromSubdirectoryOfTheRepositoryOnly(t *testing.T) {
	dir := t.TempDir()
	repo := filepath.Join(dir, "p ğüşıöç")
	sub := filepath.Join(repo, "src", "deep")
	writeTestFile(t, filepath.Join(sub, "k.py"), pyRSA)
	writeTestFile(t, filepath.Join(repo, ".git", "HEAD"), "ref: refs/heads/main\n")
	code, out, errOut := lockshiftIn(t, repo, "scan")
	wantExit(t, ExitOK, code, out, errOut)
	code, out, errOut = lockshiftIn(t, sub, "map")
	wantExit(t, ExitOK, code, out, errOut)
	if !strings.Contains(errOut, repo) {
		t.Errorf("does not say which workspace is used: %s", errOut)
	}
	// Never adopt a workspace that lies above the repository.
	writeTestFile(t, filepath.Join(dir, ".lockshift", "inventory.json"), "{}")
	other := filepath.Join(dir, "other", "src")
	writeTestFile(t, filepath.Join(dir, "other", ".git", "HEAD"), "ref: refs/heads/main\n")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := discoverWorkspace(other); got != other {
		t.Errorf("discoverWorkspace left the repository: %s", got)
	}
	plain := filepath.Join(dir, "plain")
	if err := os.MkdirAll(plain, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := discoverWorkspace(plain); got != plain {
		t.Errorf("discoverWorkspace climbed without a git repository: %s", got)
	}
}

func TestGuided_JSONStaysJSONWhenItAsks(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "k.py"), pyRSA)
	withGuidedInput(t, "\n\n\n")
	code, out, errOut := lockshiftIn(t, dir, "--json")
	wantExit(t, ExitOK, code, out, errOut)
	if !json.Valid([]byte(out)) {
		t.Fatalf("stdout is not JSON:\n%s", out)
	}
	if !strings.Contains(errOut, "Question 1/3") {
		t.Errorf("questions are gone from stderr: %s", errOut)
	}
}

func TestProbe_DeadHostAndScanTruth(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "broken.go"), "package main\nimport \"crypto/rsa\"\nfunc broken( {\n")
	writeTestFile(t, filepath.Join(dir, "k.py"), pyRSA)
	code, out, errOut := lockshiftIn(t, dir, "scan")
	wantExit(t, ExitIncomplete, code, out, errOut)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()

	// The printed command confirms exactly the host, protocol and SNI that was asked for.
	code, out, errOut = lockshiftIn(t, dir, "probe", "--host", addr, "--starttls", "smtp", "--sni", "mail.example.com")
	wantExit(t, ExitIncomplete, code, out, errOut)
	if want := "Run: lockshift probe --host " + addr + " --starttls smtp --sni mail.example.com --confirm --allow-private\n"; !strings.HasSuffix(errOut, want) {
		t.Errorf("next step = %q, want suffix %q", errOut, want)
	}

	code, out, errOut = lockshiftIn(t, dir, "probe", "--host", addr, "--confirm", "--allow-private")
	wantExit(t, ExitOK, code, out, errOut)
	code, out, errOut = lockshiftIn(t, dir, "probe", "--list-confirmed")
	wantExit(t, ExitOK, code, out, errOut)
	if !strings.Contains(out, addr) {
		t.Errorf("--list-confirmed hides a confirmed host: %q", out)
	}

	// Nobody listens any more: not a finished probe.
	_ = ln.Close()
	code, out, errOut = lockshiftIn(t, dir, "probe", "--host", addr)
	wantExit(t, ExitIncomplete, code, out, errOut)
	inv, err := model.LoadInventory(filepath.Join(dir, ".lockshift", "inventory.json"))
	if err != nil {
		t.Fatal(err)
	}
	if inv.Coverage.HostsProbed != 0 || inv.Coverage.Complete {
		t.Errorf("dead host counted: hosts_probed=%d complete=%v", inv.Coverage.HostsProbed, inv.Coverage.Complete)
	}

	code, out, errOut = lockshiftIn(t, dir, "probe", "--revoke", addr, "--sni", "typo")
	wantExit(t, ExitFindings, code, out, errOut)
	code, out, errOut = lockshiftIn(t, dir, "probe", "--revoke", addr)
	wantExit(t, ExitOK, code, out, errOut)
	code, out, errOut = lockshiftIn(t, dir, "probe")
	wantExit(t, ExitUsage, code, out, errOut)
}

func TestScan_KeepsImportedAssetsAndProbeKeepsIncompleteScan(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "k.py"), pyRSA)
	csv := filepath.Join(t.TempDir(), "hsm.csv")
	writeTestFile(t, csv, "kind,name,family,bits\nprivate-key,hsm-1,RSA,2048\n")
	code, out, errOut := lockshiftIn(t, dir, "import", csv, "--format", "csv")
	wantExit(t, ExitOK, code, out, errOut)
	for range 2 {
		code, out, errOut = lockshiftIn(t, dir, "scan")
		wantExit(t, ExitOK, code, out, errOut)
	}
	if !strings.Contains(out, "assets=2") {
		t.Errorf("scan forgot the imported asset: %s", out)
	}

	// An inventory nobody can read is not replaced by the import.
	inv := filepath.Join(dir, ".lockshift", "inventory.json")
	writeTestFile(t, inv, "{half")
	code, out, errOut = lockshiftIn(t, dir, "import", "csv", csv)
	wantExit(t, ExitUsage, code, out, errOut)
	if got, _ := os.ReadFile(inv); string(got) != "{half" {
		t.Errorf("import overwrote an unreadable inventory: %s", got)
	}
}

// serveInTest starts `lockshift serve` and returns its launch address and a stop function.
func serveInTest(t *testing.T, args ...string) (base string, stop func() (int, string, time.Duration)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	prev := serveContextFactory
	serveContextFactory = func() (context.Context, context.CancelFunc) { return ctx, cancel }
	t.Cleanup(func() { cancel(); serveContextFactory = prev })
	pr, pw := io.Pipe()
	var errBuf bytes.Buffer
	done := make(chan int, 1)
	go func() {
		code := run(append([]string{"--json", "serve"}, args...), pw, &errBuf)
		_ = pw.Close()
		done <- code
	}()
	var doc struct {
		BaseURL string `json:"base_url"`
	}
	if err := json.NewDecoder(pr).Decode(&doc); err != nil {
		t.Fatalf("serve --json: %v (exit %d, %s)", err, <-done, errBuf.String())
	}
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	return strings.TrimPrefix(doc.BaseURL, "http://"), func() (int, string, time.Duration) {
		start := time.Now()
		cancel()
		code := <-done
		return code, errBuf.String(), time.Since(start)
	}
}

func TestServe_StopsWithOpenBrowserConnections(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(t.TempDir(), "tok")
	addr, stop := serveInTest(t, "--workspace", dir, "--token-file", tok)
	// A browser's spare connection (never used) and a half-sent request header.
	for _, sent := range []string{"", "GET / HTTP/1.1\r\nHost: 127"} {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = io.WriteString(c, sent)
	}
	time.Sleep(50 * time.Millisecond)
	code, errOut, took := stop()
	wantExit(t, ExitOK, code, "", errOut)
	if took > 2*time.Second {
		t.Errorf("Ctrl+C took %s with an unused connection open", took)
	}
	if _, err := os.Stat(tok); !os.IsNotExist(err) {
		t.Errorf("token file of a stopped server is left behind: %v", err)
	}

	// A request that never ends is cut off; the server still stops, with exit 0.
	addr, stop = serveInTest(t, "--workspace", dir)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "POST /api/exceptions HTTP/1.1\r\nHost: "+addr+"\r\nContent-Length: 100\r\n\r\nab")
	time.Sleep(50 * time.Millisecond)
	code, errOut, _ = stop()
	wantExit(t, ExitOK, code, "", errOut)
	if c2, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		_ = c2.Close()
		t.Error("server still accepts connections after shutdown")
	}
}

func TestServe_PortInUseAndExistingTokenFile(t *testing.T) {
	dir := t.TempDir()
	addr, stop := serveInTest(t, "--workspace", dir)
	_, port, _ := net.SplitHostPort(addr)
	code, out, errOut := lockshiftIn(t, dir, "serve", "--port", port)
	wantExit(t, ExitUsage, code, out, errOut)
	if !strings.Contains(errOut, "already in use") || !strings.Contains(errOut, "--port") {
		t.Errorf("port in use: %s", errOut)
	}
	tok := filepath.Join(dir, "tok")
	writeTestFile(t, tok, "mine")
	code, out, errOut = lockshiftIn(t, dir, "serve", "--token-file", tok)
	wantExit(t, ExitUsage, code, out, errOut)
	if got, _ := os.ReadFile(tok); string(got) != "mine" {
		t.Errorf("token file was overwritten: %q", got)
	}
	_, _, _ = stop()
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/a/b-c.d": "/a/b-c.d", "/p ğ": "'/p ğ'", "it's": `'it'\''s'`, "": "''", "$(id)": "'$(id)'",
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q)=%s, want %s", in, got, want)
		}
	}
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

func TestOutput_FullDiskIsNotSuccess(t *testing.T) {
	t.Chdir(t.TempDir())
	var errBuf bytes.Buffer
	if code := runChecked([]string{"version"}, fullDisk{}, &errBuf); code != ExitUsage || !strings.Contains(errBuf.String(), "no space left") {
		t.Errorf("exit=%d stderr=%q", code, errBuf.String())
	}
}

func TestMistypedNamesAreErrors(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "nginx.conf"), "server {\n  listen 443 ssl;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n")
	for _, c := range []string{"scan", "plan"} {
		code, out, errOut := lockshiftIn(t, dir, c)
		wantExit(t, ExitOK, code, out, errOut)
	}
	for _, args := range [][]string{
		{"rehearse", "default-nginx-tls-hybird"}, {"risk", "--lane", "nope"}, {"risk", "--band", "soon"},
		{"risk", "--profile", "nope"}, {"report", "--type", "csv", "--csv-target", "foo"},
		{"report", "--type", "csv", "--delimiter", "ab"}, {"report", "--type", "cbom", "--format", "html"},
		{"serve", "--workspace", filepath.Join(dir, "nope")}, {"import", "spdx", "nginx.conf"},
	} {
		code, out, errOut := lockshiftIn(t, dir, args...)
		if code != ExitUsage || out != "" || errOut == "" {
			t.Errorf("%v: exit=%d stdout=%.80q stderr=%q", args, code, out, errOut)
		}
	}
	_, _, errOut := lockshiftIn(t, dir, "map", "--system", "nope")
	if !strings.Contains(errOut, `system "nope"`) {
		t.Errorf("an unknown system looks like a clean one: %q", errOut)
	}
}

func TestPasteable_KeepsWorkspaceAndLanguage(t *testing.T) {
	t.Chdir(t.TempDir())
	ws := filepath.Join(t.TempDir(), "p ğ")
	got := pasteable(globalOpts{workspace: ws, lang: "tr"}, "lockshift fix a && lockshift plan --lang tr")
	want := "lockshift fix a --workspace '" + ws + "' --lang tr && lockshift plan --lang tr --workspace '" + ws + "'"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got := pasteable(globalOpts{lang: "en"}, "lockshift risk"); got != "lockshift risk" {
		t.Errorf("got %s", got)
	}
}
