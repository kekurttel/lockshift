package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/kekurttel/lockshift/internal/evidence"
	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
)

func seedSampleRepo(t *testing.T, dir string) {
	t.Helper()
	goSrc := `package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
)

func main() {
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(goSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	nginxCfg := `server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1;
}
`
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(nginxCfg), 0o644); err != nil {
		t.Fatal(err)
	}
}

func withGuidedInput(t *testing.T, input string) {
	t.Helper()
	prev := guidedStdin
	guidedStdin = strings.NewReader(input)
	t.Cleanup(func() { guidedStdin = prev })
}

func TestStage4_VersionBumpAndDynamicKB(t *testing.T) {
	db, err := kb.Default()
	if err != nil {
		t.Fatalf("kb.Default: %v", err)
	}
	wantKBDate := db.CheckedDate().Format("2006-01-02")

	var out, errBuf bytes.Buffer
	if code := run([]string{"--json", "--as-of", wantKBDate, "version"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("version exit=%d stderr=%s", code, errBuf.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal version json: %v\nout=%s", err, out.String())
	}
	if got := doc["version"]; got != "0.6.0" {
		t.Fatalf("version = %v, want 0.6.0", got)
	}
	if got := doc["kb_date"]; got != wantKBDate {
		t.Fatalf("kb_date = %v, want embedded %s", got, wantKBDate)
	}
}

func TestStage4_Guided_AllThreePathsAndReRun(t *testing.T) {
	t.Run("solo_interactive_en_nongit", func(t *testing.T) {
		wsDir := t.TempDir()
		seedSampleRepo(t, wsDir)
		// Q1=1 (solo), Q2=2 (1-5y -> 5y), Q3=1 (baseline-nist)
		withGuidedInput(t, "1\n2\n1\n")

		var out, errBuf bytes.Buffer
		code := run([]string{"--workspace", wsDir, "--lang", "en", "--as-of", "2026-12-26"}, &out, &errBuf)
		if code != ExitOK {
			t.Fatalf("guided solo exit=%d stderr=%s stdout=%s", code, errBuf.String(), out.String())
		}
		txt := out.String()
		for _, want := range []string{
			"Coverage:",
			"Question 1/3:",
			"Question 2/3:",
			"Question 3/3:",
			"Two-clock summary:",
			"Steal-now, read-later",
			"Forge-later",
			"P-256 CA operational deadlines",
			"No .git folder found",
			"Your 3 next steps:",
			"lockshift fix",
			"lockshift map --not-covered",
			"lockshift ci --write-baseline",
		} {
			if !strings.Contains(txt, want) {
				t.Errorf("solo output missing %q\nfull output:\n%s", want, txt)
			}
		}

		// Verify all expected .lockshift files were created.
		for _, f := range []string{"workspace.yaml", "inventory.json", "plan.yaml", "evidence.jsonl"} {
			if _, err := os.Stat(filepath.Join(wsDir, ".lockshift", f)); err != nil {
				t.Fatalf("missing .lockshift/%s: %v", f, err)
			}
		}
		ws, _, err := model.LoadWorkspaceDoc(filepath.Join(wsDir, ".lockshift", "workspace.yaml"))
		if err != nil {
			t.Fatalf("load workspace.yaml: %v", err)
		}
		if ws.Workspace.Path != model.PathSolo {
			t.Fatalf("path=%q, want solo", ws.Workspace.Path)
		}
		if ws.DataClasses[0].SecretFor != "5y" {
			t.Fatalf("secret_for=%q, want 5y", ws.DataClasses[0].SecretFor)
		}

		// Verify evidence.jsonl logged scan event.
		recs, err := evidence.ReadAll(filepath.Join(wsDir, ".lockshift", "evidence.jsonl"))
		if err != nil || len(recs) == 0 {
			t.Fatalf("expected evidence records, got len=%d err=%v", len(recs), err)
		}
		if recs[0].Type != model.EvidenceScan {
			t.Fatalf("evidence[0].Type = %q, want scan", recs[0].Type)
		}

		// Re-running must NOT ask any of the 3 already-answered questions.
		withGuidedInput(t, "")
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"--workspace", wsDir, "--lang", "en", "--as-of", "2026-12-26"}, &out, &errBuf); code != ExitOK {
			t.Fatalf("guided rerun exit=%d stderr=%s", code, errBuf.String())
		}
		if strings.Contains(out.String(), "Question 1/3:") || strings.Contains(out.String(), "Question 2/3:") || strings.Contains(out.String(), "Question 3/3:") {
			t.Fatalf("re-run should skip already-answered questions, got:\n%s", out.String())
		}
	})

	t.Run("community_with_tr_advisory", func(t *testing.T) {
		wsDir := t.TempDir()
		seedSampleRepo(t, wsDir)
		// --path community skips Q1; Q2=2 (5y), Q3=7 (tr-advisory)
		withGuidedInput(t, "2\n7\n")

		var out, errBuf bytes.Buffer
		code := run([]string{"--workspace", wsDir, "--path", "community", "--lang", "en", "--as-of", "2026-12-26"}, &out, &errBuf)
		if code != ExitOK {
			t.Fatalf("guided community exit=%d stderr=%s", code, errBuf.String())
		}
		txt := out.String()
		for _, want := range []string{
			"advisory-only",
			"no official binding text found",
			"STATUS",
			"md-issues",
			"Path: community",
			"tr-advisory, baseline-nist",
		} {
			if !strings.Contains(txt, want) {
				t.Errorf("community output missing %q\nfull output:\n%s", want, txt)
			}
		}
		ws, _, err := model.LoadWorkspaceDoc(filepath.Join(wsDir, ".lockshift", "workspace.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if len(ws.Workspace.Profiles) != 2 || ws.Workspace.Profiles[0] != "tr-advisory" || ws.Workspace.Profiles[1] != "baseline-nist" {
			t.Fatalf("profiles=%v, want [tr-advisory baseline-nist]", ws.Workspace.Profiles)
		}
	})

	t.Run("company_turkish", func(t *testing.T) {
		wsDir := t.TempDir()
		seedSampleRepo(t, wsDir)
		// Q1=3 (company), Q2=4 (10+ -> 15y), Q3=2 (eu-roadmap)
		withGuidedInput(t, "3\n4\n2\n")

		var out, errBuf bytes.Buffer
		code := run([]string{"--workspace", wsDir, "--lang", "tr", "--as-of", "2026-12-26"}, &out, &errBuf)
		if code != ExitOK {
			t.Fatalf("guided company tr exit=%d stderr=%s", code, errBuf.String())
		}
		txt := out.String()
		for _, want := range []string{
			"Soru 1/3:",
			"Soru 2/3:",
			"Soru 3/3:",
			"İki saat özeti:",
			"Sıradaki 3 adımınız:",
			"Değerlendirme Kanıt Paketi",
			"tedarikçi",
			"eu-roadmap",
			"15y",
			"lockshift evidence verify",
		} {
			if !strings.Contains(txt, want) {
				t.Errorf("company tr output missing %q\nfull output:\n%s", want, txt)
			}
		}
	})
}

func TestStage4_Guided_IDontKnowFallbackAndJSON(t *testing.T) {
	t.Run("non_interactive_defaults_assumed", func(t *testing.T) {
		wsDir := t.TempDir()
		seedSampleRepo(t, wsDir)

		var out, errBuf bytes.Buffer
		code := run([]string{"--workspace", wsDir, "--non-interactive", "--json", "--as-of", "2026-12-26"}, &out, &errBuf)
		if code != ExitOK {
			t.Fatalf("guided non-interactive exit=%d stderr=%s", code, errBuf.String())
		}
		var sum guidedSummary
		if err := json.Unmarshal(out.Bytes(), &sum); err != nil {
			t.Fatalf("unmarshal guided json: %v\nout=%s", err, out.String())
		}
		if sum.Path != model.PathSolo {
			t.Fatalf("path=%q, want solo", sum.Path)
		}
		if sum.SecretFor != "10y" {
			t.Fatalf("secret_for=%q, want conservative 10y", sum.SecretFor)
		}
		if !sum.Assumed || len(sum.AssumedFields) != 3 {
			t.Fatalf("expected all 3 fields assumed, got assumed=%v fields=%v", sum.Assumed, sum.AssumedFields)
		}
		if len(sum.Profiles) != 1 || sum.Profiles[0] != "baseline-nist" {
			t.Fatalf("profiles=%v, want [baseline-nist]", sum.Profiles)
		}
		if len(sum.NextSteps) != 3 {
			t.Fatalf("next_steps len=%d, want 3", len(sum.NextSteps))
		}
		if sum.IsGitRepo {
			t.Fatalf("temp dir should be reported as non-git")
		}
	})

	t.Run("interactive_enter_tr_with_tr_advisory", func(t *testing.T) {
		wsDir := t.TempDir()
		seedSampleRepo(t, wsDir)
		// Enter (unknown path -> solo assumed), Enter (unknown secrecy -> 10y assumed), 7 (tr-advisory)
		withGuidedInput(t, "\n\n7\n")

		var out, errBuf bytes.Buffer
		code := run([]string{"--workspace", wsDir, "--lang", "tr", "--as-of", "2026-12-26"}, &out, &errBuf)
		if code != ExitOK {
			t.Fatalf("guided tr fallback exit=%d stderr=%s", code, errBuf.String())
		}
		txt := out.String()
		for _, want := range []string{
			"assumed: solo",
			"assumed: S = 10y",
			"resmî metin bulunamadı",
			"[assumed: path, secret_for]",
		} {
			if !strings.Contains(txt, want) {
				t.Errorf("tr fallback output missing %q\nfull output:\n%s", want, txt)
			}
		}
	})
}

func TestStage4_Serve_LoopbackAuthTokenFileAndShutdown(t *testing.T) {
	wsDir := t.TempDir()
	seedSampleRepo(t, wsDir)
	withGuidedInput(t, "")
	var initOut, initErr bytes.Buffer
	if code := run([]string{"--workspace", wsDir, "--non-interactive", "--as-of", "2026-12-26"}, &initOut, &initErr); code != ExitOK {
		t.Fatalf("setup guided exit=%d stderr=%s", code, initErr.String())
	}

	// Reject privileged port < 1024.
	var badOut, badErr bytes.Buffer
	if code := run([]string{"--workspace", wsDir, "serve", "--port", "80"}, &badOut, &badErr); code != ExitUsage {
		t.Fatalf("privileged port exit=%d, want %d", code, ExitUsage)
	}

	// Reject symlink token-file (O_NOFOLLOW / O_EXCL).
	tokDir := t.TempDir()
	realTarget := filepath.Join(tokDir, "real.txt")
	if err := os.WriteFile(realTarget, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(tokDir, "tok.link")
	if err := os.Symlink(realTarget, symPath); err != nil {
		t.Fatal(err)
	}
	badOut.Reset()
	badErr.Reset()
	if code := run([]string{"--workspace", wsDir, "serve", "--port", "0", "--token-file", symPath}, &badOut, &badErr); code != ExitUsage {
		t.Fatalf("symlink token-file exit=%d, want %d stderr=%s", code, ExitUsage, badErr.String())
	}

	// Start real loopback server with fresh token-file and controlled shutdown context.
	tokPath := filepath.Join(tokDir, "dashboard.token")
	ctx, cancel := context.WithCancel(context.Background())
	prevFactory := serveContextFactory
	serveContextFactory = func() (context.Context, context.CancelFunc) { return ctx, cancel }
	defer func() { serveContextFactory = prevFactory }()

	pr, pw := io.Pipe()
	var errBuf bytes.Buffer
	done := make(chan int, 1)
	go func() {
		defer pw.Close()
		done <- run([]string{"--workspace", wsDir, "serve", "--port", "0", "--token-file", tokPath}, pw, &errBuf)
	}()

	// Read stdout until the base URL and security notice appear (channel-synchronized for -race).
	urlCh := make(chan string, 1)
	var outBuf bytes.Buffer
	authURLRe := regexp.MustCompile(`http://127\.0\.0\.1:\d+/auth\?code=[A-Za-z0-9_-]+`)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		chunk := make([]byte, 4096)
		sent := false
		for {
			n, err := pr.Read(chunk)
			if n > 0 {
				outBuf.Write(chunk[:n])
				if !sent {
					if m := authURLRe.FindString(outBuf.String()); m != "" {
						sent = true
						urlCh <- m
					}
				}
			}
			if err != nil {
				return
			}
		}
	}()

	var launchURL string
	select {
	case launchURL = <-urlCh:
	case <-time.After(5 * time.Second):
		cancel()
		<-readDone
		code := <-done
		t.Fatalf("did not receive loopback launch URL (exit=%d stderr=%s stdout=%s)", code, errBuf.String(), outBuf.String())
	}

	// Verify token-file exists with strict 0600 permissions.
	info, err := os.Stat(tokPath)
	if err != nil {
		cancel()
		t.Fatalf("stat token-file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		cancel()
		t.Fatalf("token-file perm = %o, want 0600", perm)
	}
	tokBytes, err := os.ReadFile(tokPath)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	bearer := strings.TrimSpace(string(tokBytes))
	if len(bearer) < 32 {
		cancel()
		t.Fatalf("unexpectedly short bearer token: %d chars", len(bearer))
	}

	parsed, err := url.Parse(launchURL)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	baseURL := parsed.Scheme + "://" + parsed.Host

	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Unauthenticated GET / -> 401.
	resp, err := client.Get(baseURL + "/")
	if err != nil {
		cancel()
		t.Fatalf("unauth GET /: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		cancel()
		t.Fatalf("unauth GET / status=%d, want 401", resp.StatusCode)
	}

	// 2. Single-use /auth?code=... -> 303 redirect to / with session cookie.
	resp, err = client.Get(launchURL)
	if err != nil {
		cancel()
		t.Fatalf("auth exchange: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		cancel()
		t.Fatalf("auth exchange status=%d location=%q, want 303 /", resp.StatusCode, resp.Header.Get("Location"))
	}
	if len(resp.Cookies()) == 0 {
		cancel()
		t.Fatalf("expected session cookie on auth exchange")
	}

	// 3. Replaying the same one-time code -> 401.
	resp, err = client.Get(launchURL)
	if err != nil {
		cancel()
		t.Fatalf("auth replay: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		cancel()
		t.Fatalf("replayed auth code status=%d, want 401", resp.StatusCode)
	}

	// 4. Bearer token from --token-file grants access to /api/session.
	req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/session", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err = client.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("bearer GET /api/session: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("bearer GET /api/session status=%d, want 200", resp.StatusCode)
	}

	// 5. Graceful shutdown.
	cancel()
	<-readDone
	if code := <-done; code != ExitOK {
		t.Fatalf("serve shutdown exit=%d stderr=%s", code, errBuf.String())
	}
	if _, err := client.Get(baseURL + "/"); err == nil {
		t.Fatalf("expected server to stop accepting connections after shutdown")
	}
}
