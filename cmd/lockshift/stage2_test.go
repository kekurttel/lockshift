package main

import (
	"fmt"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/rehearse"
)

func TestStage2CLI_EndToEnd_ScanRiskPlanRehearse(t *testing.T) {
	ws := t.TempDir()
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)

	// Workspace with Go source (go.mod + RSA-2048 + X25519), tiered hybrid nginx config, and broken flat nginx config.
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/app\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	goSrc := `package main
import (
	"crypto/rand"
	"crypto/rsa"
)
func main() {
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
}
`
	if err := os.WriteFile(filepath.Join(ws, "main.go"), []byte(goSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	nginxTiered := filepath.Join(ws, "nginx.conf")
	if err := os.WriteFile(nginxTiered, []byte(`server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768 / X25519;
    ssl_ciphers HIGH:!aNULL:!MD5;
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	nginxFlat := filepath.Join(ws, "nginx-flat.conf")
	if err := os.WriteFile(nginxFlat, []byte(`server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519;
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	brokenOversized := filepath.Join(ws, "broken-oversized.conf")
	if err := os.WriteFile(brokenOversized, []byte(`# Set-Cookie JWT signed with ML-DSA-65
CREATE TABLE sessions (
    id BINARY(16) PRIMARY KEY,
    auth_signature BINARY(256),
    wrapped_kem_key VARBINARY(256)
);
server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768 / X25519;
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer

	// init + scan
	if code := run([]string{"--workspace", ws, "init", "--path", "company", "--profile", "baseline-nist"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("init exit=%d stderr=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "scan"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("scan exit=%d stderr=%s", code, errBuf.String())
	}

	// risk (text EN, text TR, json, --explain-order, stale KB warning)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "risk", "--profile", "baseline-nist", "--lang", "en", "--as-of", "2026-12-26"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("risk en exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Lockshift Risk Report") || !strings.Contains(out.String(), "Disclaimer:") {
		t.Fatalf("unexpected risk en output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "risk", "--lang", "tr", "--as-of", "2027-03-01"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("risk tr stale exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Lockshift Risk Raporu") || !strings.Contains(out.String(), "UYARI:") {
		t.Fatalf("expected TR report with stale KB warning, got:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "risk", "--format", "json", "--as-of", "2026-12-26"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("risk json exit=%d stderr=%s", code, errBuf.String())
	}
	var riskJSON map[string]any
	if err := json.Unmarshal(out.Bytes(), &riskJSON); err != nil {
		t.Fatalf("invalid risk JSON: %v\n%s", err, out.String())
	}
	if items, ok := riskJSON["items"].([]any); !ok || len(items) == 0 {
		t.Fatalf("expected non-empty risk items, got %v", riskJSON["items"])
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "risk", "--explain-order"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("risk --explain-order exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "broken-today") || !strings.Contains(out.String(), "operational-deadline") {
		t.Fatalf("unexpected explain-order:\n%s", out.String())
	}

	// plan (md, md-issues, --out, writes .lockshift/plan.yaml)
	mdOut := filepath.Join(ws, "PLAN.md")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "plan", "--format", "md", "--profile", "baseline-nist", "--out", mdOut, "--as-of", "2026-12-26"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("plan md exit=%d stderr=%s", code, errBuf.String())
	}
	mdBytes, err := os.ReadFile(mdOut)
	if err != nil || !strings.Contains(string(mdBytes), "Waves and Steps") {
		t.Fatalf("expected markdown plan, err=%v content=%s", err, string(mdBytes))
	}
	if _, err := os.Stat(filepath.Join(ws, ".lockshift", "plan.yaml")); err != nil {
		t.Fatalf("expected .lockshift/plan.yaml to be written: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "plan", "--format", "md-issues", "--as-of", "2026-12-26"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("plan md-issues exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "#### Checklist") || !strings.Contains(out.String(), "lockshift rehearse") {
		t.Fatalf("unexpected md-issues output:\n%s", out.String())
	}

	// rehearse: tiered hybrid nginx config -> go (exit 0)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "rehearse", "step-nginx-tiered", "--stage", "prefer", "--config", nginxTiered, "--no-middlebox", "--format", "json"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("rehearse tiered exit=%d, want 0 stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	var goRep rehearse.RehearsalReport
	if err := json.Unmarshal(out.Bytes(), &goRep); err != nil {
		t.Fatalf("invalid rehearse json: %v", err)
	}
	if goRep.Verdict != rehearse.VerdictGo {
		t.Fatalf("tiered verdict=%q, want %q (stops=%v conds=%v)", goRep.Verdict, rehearse.VerdictGo, goRep.StopReasons, goRep.Conditions)
	}
	if !goRep.RollbackVerified {
		t.Fatalf("expected rollback_verified=true")
	}
	savedGoPath := filepath.Join(ws, ".lockshift", "rehearsals", "step-nginx-tiered.json")
	if _, err := os.Stat(savedGoPath); err != nil {
		t.Fatalf("expected rehearsal report persisted at %s: %v", savedGoPath, err)
	}

	// rehearse: flat ':' nginx config at --stage allow -> go with conditions (exit 0)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "rehearse", "step-nginx-flat-allow", "--stage", "allow", "--config", nginxFlat, "--no-middlebox", "--format", "json"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("rehearse flat allow exit=%d, want 0 stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	var condRep rehearse.RehearsalReport
	if err := json.Unmarshal(out.Bytes(), &condRep); err != nil {
		t.Fatalf("invalid rehearse json: %v", err)
	}
	if condRep.Verdict != rehearse.VerdictGoWithConditions {
		t.Fatalf("flat allow verdict=%q, want %q", condRep.Verdict, rehearse.VerdictGoWithConditions)
	}

	// rehearse: flat ':' nginx config at --stage prefer -> stop (exit 1)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "rehearse", "step-nginx-flat-prefer", "--stage", "prefer", "--config", nginxFlat, "--no-middlebox", "--format", "text"}, &out, &errBuf); code != ExitFindings {
		t.Fatalf("rehearse flat prefer exit=%d, want %d stdout=%s stderr=%s", code, ExitFindings, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "Verdict: stop") || !strings.Contains(out.String(), "STOP:") {
		t.Fatalf("expected stop verdict output, got:\n%s", out.String())
	}

	// rehearse: broken oversized SQL BINARY(256) + ML-DSA-65 JWT cookie -> stop (exit 1)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "rehearse", "step-oversized", "--stage", "allow", "--config", brokenOversized, "--no-middlebox", "--format", "json"}, &out, &errBuf); code != ExitFindings {
		t.Fatalf("rehearse oversized exit=%d, want %d stdout=%s stderr=%s", code, ExitFindings, out.String(), errBuf.String())
	}
	var overRep rehearse.RehearsalReport
	if err := json.Unmarshal(out.Bytes(), &overRep); err != nil {
		t.Fatalf("invalid rehearse json: %v", err)
	}
	if overRep.Verdict != rehearse.VerdictStop || len(overRep.StopReasons) == 0 {
		t.Fatalf("oversized verdict=%q stops=%v, want stop", overRep.Verdict, overRep.StopReasons)
	}

	// rehearse: disallowed legacy flags (--recipe, --phase, --repo, --schema) and path traversal -> exit 2
	for _, bad := range [][]string{
		{"--workspace", ws, "rehearse", "s1", "--recipe", "nginx-tls-hybrid"},
		{"--workspace", ws, "rehearse", "s1", "--phase", "kex"},
		{"--workspace", ws, "rehearse", "s1", "--repo", "foo"},
		{"--workspace", ws, "rehearse", "s1", "--schema", "v1"},
		{"--workspace", ws, "rehearse", "../escape"},
		{"--workspace", ws, "rehearse", "s1", "--stage", "invalid"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(bad, &out, &errBuf); code != ExitUsage {
			t.Fatalf("expected ExitUsage (2) for %v, got %d stderr=%s", bad, code, errBuf.String())
		}
	}
}

func TestStage2CLI_RehearseSpeed(t *testing.T) {
	ws := t.TempDir()
	var out, errBuf bytes.Buffer

	if code := run([]string{"--workspace", ws, "rehearse", "--speed", "--format", "json", "--as-of", "2026-12-26"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("rehearse --speed json exit=%d stderr=%s", code, errBuf.String())
	}
	var sp rehearse.SpeedReport
	if err := json.Unmarshal(out.Bytes(), &sp); err != nil {
		t.Fatalf("invalid speed JSON: %v\n%s", err, out.String())
	}
	if len(sp.Ops) == 0 || len(sp.Handshakes) == 0 || sp.Machine.GoVersion == "" {
		t.Fatalf("incomplete speed report: ops=%d hs=%d machine=%+v", len(sp.Ops), len(sp.Handshakes), sp.Machine)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "rehearse", "--speed", "--format", "text"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("rehearse --speed text exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Speed benchmark") || !strings.Contains(out.String(), "ML-KEM-768") {
		t.Fatalf("unexpected speed text output:\n%s", out.String())
	}
}

func TestStage2CLI_Explain_EN_And_TR(t *testing.T) {
	cases := []struct {
		id         string
		wantEN     string
		wantTR     string
		wantSource string
	}{
		{"X25519MLKEM768", "TLS Group ID: 4588", "Kuantum:", "https://"},
		{"4588", "X25519MLKEM768", "X25519MLKEM768", "https://"},
		{"nginx-tls-hybrid", "nginx TLS termination", "Tarif nginx-tls-hybrid", "https://nginx.org"},
		{"X-GROUPS-FLAT", "Flat ':' TLS group list trap", "Düz ':' TLS grup listesi tuzağı", "https://docs.openssl.org"},
		{"GO-TLS-GODEBUG", "go.mod go-line trap", "go.mod sürüm satırı tuzağı", "https://go.dev"},
		{"tr-advisory", "Profile tr-advisory", "Profil tr-advisory", "https://"},
		{"chrome-p256-ca-block", "Google Chrome", "Operasyonel son tarih", "https://blog.google"},
		{"mosca", "Read-later slack", "Sonra-oku payı", "https://"},
		{"hndl", "Harvest Now, Decrypt Later", "Şimdi Kaydet, Sonra Çöz", "https://"},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			if code := run([]string{"explain", tc.id, "--lang", "en"}, &out, &errBuf); code != ExitOK {
				t.Fatalf("explain %s en exit=%d stderr=%s", tc.id, code, errBuf.String())
			}
			en := out.String()
			if !strings.Contains(en, tc.wantEN) || !strings.Contains(en, tc.wantSource) || !strings.Contains(en, "checked ") {
				t.Fatalf("explain %s en missing expected fields:\n%s", tc.id, en)
			}

			out.Reset()
			errBuf.Reset()
			if code := run([]string{"explain", tc.id, "--lang", "tr"}, &out, &errBuf); code != ExitOK {
				t.Fatalf("explain %s tr exit=%d stderr=%s", tc.id, code, errBuf.String())
			}
			tr := out.String()
			if !strings.Contains(tr, tc.wantTR) || !strings.Contains(tr, tc.wantSource) || !strings.Contains(tr, "Kaynaklar:") {
				t.Fatalf("explain %s tr missing expected fields:\n%s", tc.id, tr)
			}
		})
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"explain", "no-such-kb-entry-xyz"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("unknown explain exit=%d, want %d", code, ExitUsage)
	}
}

func TestStage2CLI_PlanPreservesCommentsAndHandEdits(t *testing.T) {
	ws := t.TempDir()
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)

	goSrc := `package main
import (
	"crypto/rand"
	"crypto/rsa"
)
func main() { _, _ = rsa.GenerateKey(rand.Reader, 2048) }
`
	if err := os.WriteFile(filepath.Join(ws, "main.go"), []byte(goSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"--workspace", ws, "init", "--path", "company", "--profile", "baseline-nist"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("init exit=%d stderr=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "scan"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("scan exit=%d stderr=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "plan", "--format", "yaml", "--as-of", "2026-12-26"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("first plan exit=%d stderr=%s", code, errBuf.String())
	}

	planPath := filepath.Join(ws, ".lockshift", "plan.yaml")
	raw, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := model.ParsePlanBytes(raw)
	if err != nil || len(p.Steps) == 0 {
		t.Fatalf("expected generated plan steps, err=%v len=%d\n%s", err, len(p.Steps), string(raw))
	}

	// Inject a hand-written comment and edit owner, due, notes on the first step.
	edited := "# TEAM-KEEP-COMMENT: owned by platform security\n" + string(raw)
	insertBlock := "    state: " + string(p.Steps[0].State) + "\n    owner: deniz\n    due: \"2027-02-01\"\n    notes: \"Schedule with Tuesday maintenance window\""
	if strings.Contains(edited, "    state: "+string(p.Steps[0].State)) {
		edited = strings.Replace(edited, "    state: "+string(p.Steps[0].State), insertBlock, 1)
	} else {
		t.Fatalf("could not find step state line in plan.yaml:\n%s", edited)
	}
	if err := os.WriteFile(planPath, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}

	// Re-run plan and confirm comment + hand-edited owner/due/notes survive.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "plan", "--format", "yaml", "--as-of", "2026-12-26"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("second plan exit=%d stderr=%s", code, errBuf.String())
	}
	afterRaw, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatal(err)
	}
	afterStr := string(afterRaw)
	if !strings.Contains(afterStr, "# TEAM-KEEP-COMMENT: owned by platform security") {
		t.Fatalf("comment lost after plan re-run:\n%s", afterStr)
	}
	afterPlan, _, err := model.ParsePlanBytes(afterRaw)
	if err != nil {
		t.Fatalf("parse updated plan.yaml: %v\n%s", err, afterStr)
	}
	var got *model.Step
	for i := range afterPlan.Steps {
		if afterPlan.Steps[i].ID == p.Steps[0].ID {
			got = &afterPlan.Steps[i]
			break
		}
	}
	if got == nil {
		t.Fatalf("step %s disappeared after re-run", p.Steps[0].ID)
	}
	if got.Owner != "deniz" || got.Due != "2027-02-01" || got.Notes != "Schedule with Tuesday maintenance window" {
		t.Fatalf("hand-edited fields lost: owner=%q due=%q notes=%q\n%s", got.Owner, got.Due, got.Notes, afterStr)
	}
}

func TestRehearsalSQLColumnsByWholeWord(t *testing.T) {
	var planned rehearse.ServerConfig
	var budget rehearse.BudgetRequest
	applyConfigTextToRehearsal("CREATE TABLE p (product VARCHAR(100), stage VARCHAR(20), active CHAR(1), tag BINARY(16),\n wrapped_key BINARY(256),\n doc_signature VARBINARY(512),\n enc_dek BINARY(256));", "schema.sql", &planned, &budget)
	got := map[string]string{}
	for _, c := range budget.SQLColumns {
		got[c.Column] = c.Algorithm
	}
	want := map[string]string{"wrapped_key": "ML-KEM-768", "doc_signature": "ML-DSA-65", "enc_dek": "ML-KEM-768"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("columns checked: %v, want %v", got, want)
	}
}
