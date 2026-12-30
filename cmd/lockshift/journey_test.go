package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kekurttel/lockshift/internal/model"
)

// A server that is not nginx has to get its own recipe, a rehearsal of its own file, and
// its step has to survive scan + plan after apply, or prove and back cannot find it.
func TestHAProxyJourneyFromScanToRollback(t *testing.T) {
	ws := t.TempDir()
	cfg := filepath.Join(ws, "haproxy.cfg")
	before := "global\n  ssl-default-bind-curves X25519\nfrontend a\n  bind :443 ssl crt /etc/ssl/a.pem\n"
	if err := os.WriteFile(cfg, []byte(before), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	runGit(t, ws, "init", "-q")
	runGit(t, ws, "add", "-A")
	runGit(t, ws, "commit", "-qm", "x")

	cmd := func(want int, args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		if code := run(append([]string{"--workspace", ws}, args...), &out, &errBuf); code != want {
			t.Fatalf("%v: exit %d, want %d\n%s%s", args, code, want, out.String(), errBuf.String())
		}
		return out.String()
	}
	const step = "default-haproxy-tls-hybrid"
	cmd(ExitOK, "scan")
	if out := cmd(ExitOK, "plan"); !strings.Contains(out, step) {
		t.Fatalf("no HAProxy step:\n%s", out)
	}
	if out := cmd(ExitOK, "rehearse", step, "--no-middlebox"); !strings.Contains(out, "go with conditions") || !strings.Contains(out, "no patch is drafted") {
		t.Errorf("rehearsal before fix must say that it ran the target settings:\n%s", out)
	}
	if out := cmd(ExitFindings, "rehearse", "--config", cfg, "--no-middlebox"); !strings.Contains(out, "hybrid is not on") {
		t.Errorf("classical-only haproxy.cfg was not stopped:\n%s", out)
	}
	cmd(ExitOK, "fix", step, "--stage", "allow")
	if out := cmd(ExitOK, "rehearse", step, "--no-middlebox"); !strings.Contains(out, "Verdict: go (") || !strings.Contains(out, "ssl-default-bind-curves in haproxy.cfg") || !strings.Contains(out, "byte for byte") {
		t.Errorf("rehearsal of the drafted patch:\n%s", out)
	}
	if out := cmd(ExitFindings, "prove", step, "--expect", "post"); !strings.Contains(out, "[FAIL]") {
		t.Errorf("an unpatched file was proved:\n%s", out)
	}
	cmd(ExitOK, "apply", step, "--yes")
	cmd(ExitOK, "scan")
	cmd(ExitOK, "plan")
	p, _, err := model.LoadPlanDoc(filepath.Join(ws, ".lockshift", "plan.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Steps) != 1 || p.Steps[0].ID != step || p.Steps[0].State != model.StepApplied {
		t.Fatalf("applied step is gone from the plan: %+v", p.Steps)
	}
	cmd(ExitOK, "prove", step, "--expect", "post")
	cmd(ExitOK, "back", step, "--yes")
	if after, _ := os.ReadFile(cfg); string(after) != before {
		t.Fatalf("rollback changed the file:\n%s", after)
	}
}

func TestProofNeedsAJudgedFile(t *testing.T) {
	for _, tc := range []struct {
		file, text   string
		post, judged bool
	}{
		{"sshd_config", "KexAlgorithms curve25519-sha256\n", false, true},
		{"sshd_config", "KexAlgorithms ^mlkem768x25519-sha256\n", true, true},
		{"httpd.conf", "SSLOpenSSLConfCmd Groups X25519MLKEM768/X25519\n", true, true},
		{"postgresql.conf", "ssl_groups = 'X25519'\n", false, true},
		{"main.tf", "  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n", false, true},
		{"main.tf", "  ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"\n", true, true},
		{"traefik.yml", "tls: {}\n", true, false},
	} {
		ok, posture, _ := evaluateFilePostureForProof(tc.file, []byte(tc.text), "post")
		if ok != tc.post || (posture != postureUnclassified) != tc.judged {
			t.Errorf("%s %q: passed=%v posture=%q", tc.file, tc.text, ok, posture)
		}
	}
}
