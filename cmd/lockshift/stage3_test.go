package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kekurttel/lockshift/internal/model"
)

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + dir,
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"LC_ALL=C",
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func makeInMemoryTLSCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

type switchableTLSServer struct {
	mu     sync.RWMutex
	hybrid bool
	ln     net.Listener
	cert   tls.Certificate
	port   int
}

func startSwitchableTLSServer(t *testing.T) *switchableTLSServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &switchableTLSServer{
		ln:   ln,
		cert: makeInMemoryTLSCert(t),
		port: ln.Addr().(*net.TCPAddr).Port,
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				s.mu.RLock()
				hyb := s.hybrid
				s.mu.RUnlock()
				curves := []tls.CurveID{tls.X25519, tls.CurveP256}
				if hyb {
					curves = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
				}
				tc := tls.Server(c, &tls.Config{
					Certificates:     []tls.Certificate{s.cert},
					MinVersion:       tls.VersionTLS12,
					MaxVersion:       tls.VersionTLS13,
					CurvePreferences: curves,
				})
				_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
				if err := tc.Handshake(); err == nil {
					_, _ = tc.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
				}
			}(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *switchableTLSServer) SetHybrid(v bool) {
	s.mu.Lock()
	s.hybrid = v
	s.mu.Unlock()
}

func TestStage3CLI_FullVerticalJourney(t *testing.T) {
	ws := t.TempDir()
	xdg := t.TempDir()
	keyDir := t.TempDir() // strictly outside .lockshift/
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("USER", "tester")

	srv := startSwitchableTLSServer(t)
	addr := fmt.Sprintf("127.0.0.1:%d", srv.port)

	origNginx := `server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1;
    ssl_ciphers HIGH:!aNULL:!MD5;
}
`
	origGoMod := "module example.com/pqcservice\n\ngo 1.23\n"
	origGoMain := `package main

import "crypto/tls"

func serverTLS() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	}
}
`
	nginxPath := filepath.Join(ws, "nginx.conf")
	goModPath := filepath.Join(ws, "go.mod")
	goMainPath := filepath.Join(ws, "main.go")

	if err := os.WriteFile(nginxPath, []byte(origNginx), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(goModPath, []byte(origGoMod), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(goMainPath, []byte(origGoMain), 0o644); err != nil {
		t.Fatal(err)
	}

	// Initialize git repository with a clean commit.
	runGit(t, ws, "init", "-b", "main")
	runGit(t, ws, "add", "nginx.conf", "go.mod", "main.go")
	runGit(t, ws, "commit", "-m", "initial")

	var out, errBuf bytes.Buffer
	execCLI := func(args ...string) int {
		out.Reset()
		errBuf.Reset()
		full := append([]string{"--workspace", ws}, args...)
		return run(full, &out, &errBuf)
	}

	// 1. init (company path) + add loopback host to workspace.yaml
	if code := execCLI("init", "--path", "company", "--profile", "baseline-nist", "--name", "Acme PQC"); code != ExitOK {
		t.Fatalf("init exit=%d stderr=%s", code, errBuf.String())
	}
	wsPath := filepath.Join(ws, ".lockshift", "workspace.yaml")
	wsDoc, _, err := model.LoadWorkspaceDoc(wsPath)
	if err != nil {
		t.Fatal(err)
	}
	wsDoc.Hosts = append(wsDoc.Hosts, model.Host{
		Address:  "127.0.0.1",
		Port:     srv.port,
		Protocol: "tls",
		System:   "default",
	})
	if err := model.SaveWorkspaceDoc(wsPath, wsDoc, nil); err != nil {
		t.Fatal(err)
	}

	// 2. scan
	if code := execCLI("scan"); code != ExitOK {
		t.Fatalf("scan exit=%d stderr=%s", code, errBuf.String())
	}

	// 3. Confirm and probe live loopback TLS server (pre-fix classical-only)
	if code := execCLI("probe", "--host", addr, "--confirm", "--allow-private"); code != ExitOK {
		t.Fatalf("probe --confirm exit=%d stderr=%s", code, errBuf.String())
	}
	if code := execCLI("probe", "--host", addr); code != ExitOK {
		t.Fatalf("probe exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "classical-only") {
		t.Fatalf("expected pre-fix classical-only probe, got:\n%s", out.String())
	}

	// 4. risk + plan
	if code := execCLI("risk", "--as-of", "2026-12-26"); code != ExitOK {
		t.Fatalf("risk exit=%d stderr=%s", code, errBuf.String())
	}
	if code := execCLI("plan", "--as-of", "2026-12-26"); code != ExitOK {
		t.Fatalf("plan exit=%d stderr=%s", code, errBuf.String())
	}

	// Identify the generated nginx and Go steps from .lockshift/plan.yaml.
	planDoc, _, err := model.LoadPlanDoc(filepath.Join(ws, ".lockshift", "plan.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var nginxStepID, goModStepID, goTLSStepID string
	for _, st := range planDoc.Steps {
		r := strings.ToLower(st.Recipe)
		switch {
		case strings.Contains(r, "nginx") && nginxStepID == "":
			nginxStepID = st.ID
		case (r == "go-mod-godebug") && goModStepID == "":
			goModStepID = st.ID
		case strings.Contains(r, "go") && goTLSStepID == "":
			goTLSStepID = st.ID
		}
	}
	// If plan grouped Go files differently or missed a dedicated step, ensure we still exercise BOTH nginx and Go recipes cleanly.
	inv, err := model.LoadInventory(filepath.Join(ws, ".lockshift", "inventory.json"))
	if err != nil {
		t.Fatal(err)
	}
	var nginxAssetIDs, goAssetIDs []string
	for _, a := range inv.Assets {
		f := strings.ToLower(filepath.Base(a.Locator.File))
		if f == "nginx.conf" {
			nginxAssetIDs = append(nginxAssetIDs, a.ID)
		}
		if f == "go.mod" || f == "main.go" {
			goAssetIDs = append(goAssetIDs, a.ID)
		}
	}
	if len(nginxAssetIDs) == 0 || len(goAssetIDs) == 0 {
		t.Fatalf("expected scanned nginx and go assets, got nginx=%v go=%v", nginxAssetIDs, goAssetIDs)
	}

	// Ensure deterministic dedicated steps for nginx-tls-hybrid and go-tls-hybrid exist in plan.yaml for our vertical test.
	nginxStepID = "step-nginx-e2e"
	goStepID := "step-go-e2e"
	planDoc.Steps = append(planDoc.Steps,
		model.Step{
			ID:      nginxStepID,
			Title:   "Enable hybrid TLS on nginx",
			Recipe:  "nginx-tls-hybrid",
			Assets:  nginxAssetIDs,
			Wave:    1,
			State:   model.StepTodo,
			Version: 1,
		},
		model.Step{
			ID:      goStepID,
			Title:   "Enable hybrid TLS in Go service",
			Recipe:  "go-tls-hybrid",
			Assets:  goAssetIDs,
			Wave:    1,
			State:   model.StepTodo,
			Version: 1,
		},
	)
	if err := model.SavePlanDoc(filepath.Join(ws, ".lockshift", "plan.yaml"), nil, planDoc); err != nil {
		t.Fatal(err)
	}

	// 5. fix both steps
	for _, stepID := range []string{nginxStepID, goStepID} {
		if code := execCLI("fix", stepID, "--stage", "prefer"); code != ExitOK {
			t.Fatalf("fix %s exit=%d stderr=%s", stepID, code, errBuf.String())
		}
		for _, fn := range []string{"forward.patch", "back.patch", "README.md"} {
			if _, statErr := os.Stat(filepath.Join(ws, ".lockshift", "patches", stepID, fn)); statErr != nil {
				t.Fatalf("missing patch bundle file %s/%s: %v", stepID, fn, statErr)
			}
		}
	}

	// 6. Company gate check: apply BEFORE rehearse must exit 1!
	if code := execCLI("apply", nginxStepID, "--yes"); code != ExitFindings {
		t.Fatalf("expected company gate block exit 1 before rehearse, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}

	// 7. rehearse + back --rehearse on both steps
	for _, stepID := range []string{nginxStepID, goStepID} {
		if code := execCLI("rehearse", stepID, "--stage", "prefer"); code != ExitOK {
			t.Fatalf("rehearse %s exit=%d stdout=%s stderr=%s", stepID, code, out.String(), errBuf.String())
		}
		if code := execCLI("back", stepID, "--rehearse"); code != ExitOK {
			t.Fatalf("back --rehearse %s exit=%d stdout=%s stderr=%s", stepID, code, out.String(), errBuf.String())
		}
	}

	// 8. Dirty tree precondition check (must exit 2)
	if err := os.WriteFile(nginxPath, []byte(origNginx+"# dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := execCLI("apply", nginxStepID, "--yes"); code != ExitUsage {
		t.Fatalf("expected dirty-tree exit 2, got %d (err=%s)", code, errBuf.String())
	}
	if err := os.WriteFile(nginxPath, []byte(origNginx), 0o644); err != nil {
		t.Fatal(err)
	}

	// 9. apply --yes both steps (committing between steps so every apply runs on a clean git tree)
	if code := execCLI("apply", nginxStepID, "--yes"); code != ExitOK {
		t.Fatalf("apply %s exit=%d stdout=%s stderr=%s", nginxStepID, code, out.String(), errBuf.String())
	}
	runGit(t, ws, "add", "nginx.conf")
	runGit(t, ws, "commit", "-m", "apply nginx hybrid")
	if code := execCLI("apply", goStepID, "--yes"); code != ExitOK {
		t.Fatalf("apply %s exit=%d stdout=%s stderr=%s", goStepID, code, out.String(), errBuf.String())
	}
	runGit(t, ws, "add", "go.mod", "main.go")
	runGit(t, ws, "commit", "-m", "apply go hybrid")
	// Verify both nginx and Go files actually changed.
	if b, _ := os.ReadFile(nginxPath); !strings.Contains(string(b), "X25519MLKEM768/X25519") {
		t.Fatalf("nginx.conf not updated:\n%s", string(b))
	}
	if b, _ := os.ReadFile(goModPath); !strings.Contains(string(b), "go 1.24") {
		t.Fatalf("go.mod not updated:\n%s", string(b))
	}
	if b, _ := os.ReadFile(goMainPath); strings.Contains(string(b), "MaxVersion: tls.VersionTLS12") {
		t.Fatalf("main.go still pins TLS 1.2:\n%s", string(b))
	}

	// 10. prove --expect post MUST fail while live loopback server is still classical-only!
	if code := execCLI("prove", nginxStepID, "--expect", "post"); code != ExitFindings {
		t.Fatalf("expected prove --expect post to fail against classical loopback server (exit 1), got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}

	// Switch live TLS server to hybrid X25519MLKEM768 and prove --expect post succeeds for BOTH!
	srv.SetHybrid(true)
	for _, stepID := range []string{nginxStepID, goStepID} {
		if code := execCLI("prove", stepID, "--expect", "post"); code != ExitOK {
			t.Fatalf("prove --expect post %s exit=%d stdout=%s stderr=%s", stepID, code, out.String(), errBuf.String())
		}
	}

	// 11. evidence keygen + sign + verify (dual Ed25519 + ML-DSA-65)
	if code := execCLI("evidence", "keygen", "--out", keyDir); code != ExitOK {
		t.Fatalf("evidence keygen exit=%d stderr=%s", code, errBuf.String())
	}
	privPath := filepath.Join(keyDir, "key.json")
	pubPath := filepath.Join(keyDir, "pub.json")
	if code := execCLI("evidence", "sign", "--key", privPath); code != ExitOK {
		t.Fatalf("evidence sign exit=%d stderr=%s", code, errBuf.String())
	}
	if code := execCLI("--json", "evidence", "head"); code != ExitOK {
		t.Fatalf("evidence head exit=%d stderr=%s", code, errBuf.String())
	}
	var headDoc struct {
		HeadSeq  int64  `json:"head_seq"`
		HeadHash string `json:"head_hash"`
	}
	if err := json.Unmarshal(out.Bytes(), &headDoc); err != nil {
		t.Fatalf("unmarshal evidence head: %v\n%s", err, out.String())
	}
	if headDoc.HeadSeq == 0 || headDoc.HeadHash == "" {
		t.Fatalf("unexpected evidence head: %+v", headDoc)
	}
	if code := execCLI("evidence", "verify", "--pubkey", pubPath, "--require-signed", "--expected-head", headDoc.HeadHash, "--min-seq", fmt.Sprintf("%d", headDoc.HeadSeq)); code != ExitOK {
		t.Fatalf("evidence verify exit=%d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	if !strings.Contains(out.String(), "VALID:") || !strings.Contains(out.String(), "head") {
		t.Fatalf("unexpected verify output:\n%s", out.String())
	}

	// 12. Full report suite (management EN/TR, assessor EN/TR, status --redacted, csv, cbom, sarif)
	repDir := filepath.Join(t.TempDir(), "reports")
	reportCases := []struct {
		name     string
		args     []string
		contains string
	}{
		{"mgmt-en-md", []string{"--lang", "en", "report", "--type", "management", "--format", "md", "--out", filepath.Join(repDir, "mgmt-en.md")}, "NOT a formal audit"},
		{"mgmt-tr-html", []string{"--lang", "tr", "report", "--type", "management", "--format", "html", "--out", filepath.Join(repDir, "mgmt-tr.html")}, "Content-Security-Policy"},
		{"assessor-en-md", []string{"--lang", "en", "report", "--type", "assessor", "--format", "md", "--out", filepath.Join(repDir, "assessor-en.md")}, "Assessor Evidence Package"},
		{"assessor-tr-html", []string{"--lang", "tr", "report", "--type", "assessor", "--format", "html", "--out", filepath.Join(repDir, "assessor-tr.html")}, "Değerlendirme Kanıt Paketi"},
		{"status-redacted-md", []string{"--lang", "en", "report", "--type", "status", "--format", "md", "--redacted", "--out", filepath.Join(repDir, "STATUS.md")}, ""},
		{"status-badge-json", []string{"--lang", "en", "report", "--type", "status", "--format", "json", "--redacted"}, "schemaVersion"},
		{"csv-comma", []string{"report", "--type", "csv", "--out", filepath.Join(repDir, "inv.csv")}, "asset_id"},
		{"csv-tr-semi", []string{"--lang", "tr", "report", "--type", "csv", "--delimiter", ";", "--out", filepath.Join(repDir, "inv-tr.csv")}, "asset_id;"},
		{"cbom", []string{"report", "--type", "cbom", "--out", filepath.Join(repDir, "cbom.json")}, "CycloneDX"},
		{"sarif", []string{"report", "--type", "sarif", "--out", filepath.Join(repDir, "report.sarif")}, "2.1.0"},
	}
	for _, tc := range reportCases {
		if code := execCLI(tc.args...); code != ExitOK {
			t.Fatalf("report %s exit=%d stderr=%s", tc.name, code, errBuf.String())
		}
		var content string
		outIdx := -1
		for i, a := range tc.args {
			if a == "--out" && i+1 < len(tc.args) {
				outIdx = i + 1
			}
		}
		if outIdx >= 0 {
			b, rerr := os.ReadFile(tc.args[outIdx])
			if rerr != nil {
				t.Fatalf("read %s: %v", tc.name, rerr)
			}
			content = string(b)
		} else {
			content = out.String()
		}
		if tc.contains != "" && !strings.Contains(content, tc.contains) {
			t.Fatalf("report %s missing %q", tc.name, tc.contains)
		}
		if strings.Contains(tc.name, "status-redacted") && strings.Contains(content, ws) {
			t.Fatalf("redacted status report leaked workspace path %q", ws)
		}
	}

	// 13. vendor add + draft --lang tr + record
	if code := execCLI("vendor", "add", "--id", "acme-waf", "--name", "Acme WAF", "--product", "Edge Shield", "--due", "2027-01-15"); code != ExitOK {
		t.Fatalf("vendor add exit=%d stderr=%s", code, errBuf.String())
	}
	if code := execCLI("--lang", "tr", "vendor", "draft", "acme-waf"); code != ExitOK {
		t.Fatalf("vendor draft tr exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Kuantum Sonrası") || !strings.Contains(out.String(), "X25519MLKEM768") {
		t.Fatalf("unexpected TR vendor draft:\n%s", out.String())
	}
	if code := execCLI("vendor", "record", "acme-waf", "--answer", "Hybrid planned Q2 2027", "--evidence", "docs/waf-reply.pdf"); code != ExitOK {
		t.Fatalf("vendor record exit=%d stderr=%s", code, errBuf.String())
	}

	// 14. back --yes on BOTH nginx and Go steps, verify byte-identical restoration!
	if code := execCLI("back", goStepID, "--yes"); code != ExitOK {
		t.Fatalf("back --yes %s exit=%d stdout=%s stderr=%s", goStepID, code, out.String(), errBuf.String())
	}
	runGit(t, ws, "add", "go.mod", "main.go")
	runGit(t, ws, "commit", "-m", "rollback go hybrid")
	if code := execCLI("back", nginxStepID, "--yes"); code != ExitOK {
		t.Fatalf("back --yes %s exit=%d stdout=%s stderr=%s", nginxStepID, code, out.String(), errBuf.String())
	}
	runGit(t, ws, "add", "nginx.conf")
	runGit(t, ws, "commit", "-m", "rollback nginx hybrid")
	if got, _ := os.ReadFile(nginxPath); string(got) != origNginx {
		t.Fatalf("nginx.conf not byte-identically restored!\nwant:\n%s\ngot:\n%s", origNginx, string(got))
	}
	if got, _ := os.ReadFile(goModPath); string(got) != origGoMod {
		t.Fatalf("go.mod not byte-identically restored!\nwant:\n%s\ngot:\n%s", origGoMod, string(got))
	}
	if got, _ := os.ReadFile(goMainPath); string(got) != origGoMain {
		t.Fatalf("main.go not byte-identically restored!\nwant:\n%s\ngot:\n%s", origGoMain, string(got))
	}

	// Switch live loopback TLS server back to classical-only and prove --expect pre!
	srv.SetHybrid(false)
	for _, stepID := range []string{nginxStepID, goStepID} {
		if code := execCLI("prove", stepID, "--expect", "pre"); code != ExitOK {
			t.Fatalf("prove --expect pre %s exit=%d stdout=%s stderr=%s", stepID, code, out.String(), errBuf.String())
		}
	}

	// Re-sign the updated chain after vendor/rollback/prove events and verify with pinned pubkey.
	if code := execCLI("evidence", "sign", "--key", privPath); code != ExitOK {
		t.Fatalf("evidence re-sign exit=%d stderr=%s", code, errBuf.String())
	}
	if code := execCLI("evidence", "verify", "--pubkey", pubPath, "--require-signed"); code != ExitOK {
		t.Fatalf("evidence verify (final signed chain) exit=%d stderr=%s", code, errBuf.String())
	}

	// 15. Tampering test: flip 1 byte on line 2 of evidence.jsonl -> verify exits non-zero and names tampered line!
	evPath := filepath.Join(ws, ".lockshift", "evidence.jsonl")
	rawEv, err := os.ReadFile(evPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(rawEv), "\n"), "\n")
	if len(lines) < 4 {
		t.Fatalf("expected at least 4 evidence lines, got %d", len(lines))
	}
	// Flip actor name character in line 2 (1-based line 2).
	tamperedLine := strings.Replace(lines[1], `"tester"`, `"tesXes"`, 1)
	if tamperedLine == lines[1] {
		tamperedLine = strings.Replace(lines[1], `"machine"`, `"machXne"`, 1)
	}
	lines[1] = tamperedLine
	if err := os.WriteFile(evPath, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := execCLI("evidence", "verify", "--pubkey", pubPath, "--require-signed"); code == ExitOK {
		t.Fatalf("expected evidence verify to fail on tampered log, got exit 0")
	}
	combined := errBuf.String() + out.String()
	if !strings.Contains(combined, "line 2") {
		t.Fatalf("expected tampered line 2 named in verify error, got:\n%s", combined)
	}
}

func TestVendorUpsertNoDuplicates(t *testing.T) {
	ws := t.TempDir()
	t.Setenv("USER", "tester")
	var out, errBuf bytes.Buffer
	execCLI := func(args ...string) int {
		out.Reset()
		errBuf.Reset()
		return run(append([]string{"--workspace", ws}, args...), &out, &errBuf)
	}

	if code := execCLI("init", "--path", "company", "--name", "upsert-test"); code != ExitOK {
		t.Fatalf("init exit=%d stderr=%s", code, errBuf.String())
	}
	// Call record BEFORE add: must not create duplicate entries when add follows.
	if code := execCLI("vendor", "record", "cloud-kms", "--answer", "ML-KEM roadmap Q3 2027", "--evidence", "docs/reply.md"); code != ExitOK {
		t.Fatalf("vendor record exit=%d stderr=%s", code, errBuf.String())
	}
	if code := execCLI("vendor", "add", "--id", "cloud-kms", "--name", "Cloud KMS", "--product", "Managed HSM", "--due", "2027-02-01"); code != ExitOK {
		t.Fatalf("vendor add exit=%d stderr=%s", code, errBuf.String())
	}
	// Calling add a second time also upserts cleanly without duplicating.
	if code := execCLI("vendor", "add", "--id", "cloud-kms", "--contact", "pqc@example.com"); code != ExitOK {
		t.Fatalf("second vendor add exit=%d stderr=%s", code, errBuf.String())
	}

	loaded, _, err := model.LoadWorkspaceDoc(filepath.Join(ws, ".lockshift", "workspace.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Vendors) != 1 {
		t.Fatalf("expected exactly 1 vendor entry after record+add+add, got %d: %+v", len(loaded.Vendors), loaded.Vendors)
	}
	v := loaded.Vendors[0]
	if v.ID != "cloud-kms" || v.Name != "Cloud KMS" || v.Product != "Managed HSM" || v.Contact != "pqc@example.com" || v.Due != "2027-02-01" {
		t.Fatalf("metadata not merged properly: %+v", v)
	}
	if v.Status != "answered" || v.Answer != "ML-KEM roadmap Q3 2027" || v.Evidence != "docs/reply.md" {
		t.Fatalf("recorded answer lost during add upsert: %+v", v)
	}
}

func TestEvaluateFilePostureForProof_ConfDirectives(t *testing.T) {
	cases := []struct {
		name        string
		relPath     string
		content     string
		expect      string
		wantPass    bool
		wantPosture string
	}{
		{
			name:        "postgres missing ssl_groups pre passes",
			relPath:     "db/postgresql.conf",
			content:     "listen_addresses = '127.0.0.1'\nssl = on\n#ssl_groups = 'X25519MLKEM768'\n",
			expect:      "pre",
			wantPass:    true,
			wantPosture: string(model.PostureClassicalOnly),
		},
		{
			name:        "postgres missing ssl_groups post fails",
			relPath:     "db/postgresql.conf",
			content:     "listen_addresses = '127.0.0.1'\nssl = on\n",
			expect:      "post",
			wantPass:    false,
			wantPosture: string(model.PostureClassicalOnly),
		},
		{
			name:        "postgres ssl_groups tiered post passes",
			relPath:     "db/postgresql.conf",
			content:     "ssl = on\nssl_groups = 'X25519MLKEM768/X25519:secp384r1:prime256v1'\n",
			expect:      "post",
			wantPass:    true,
			wantPosture: "hybrid-preferred",
		},
		{
			name:        "postgres ssl_groups tiered pre fails",
			relPath:     "db/postgresql.conf",
			content:     "ssl = on\nssl_groups = 'X25519MLKEM768/X25519:secp384r1:prime256v1'\n",
			expect:      "pre",
			wantPass:    false,
			wantPosture: "hybrid-preferred",
		},
		{
			name:        "postgres ssl_groups flat colon trap post fails",
			relPath:     "db/postgresql.conf",
			content:     "ssl = on\nssl_groups = 'X25519MLKEM768:X25519:prime256v1'\n",
			expect:      "post",
			wantPass:    false,
			wantPosture: "hybrid-supported",
		},
		{
			name:        "postgres ssl_groups hybrid-only post passes",
			relPath:     "db/postgresql.conf",
			content:     "ssl = on\nssl_groups = 'X25519MLKEM768'\n",
			expect:      "post",
			wantPass:    true,
			wantPosture: "hybrid-only",
		},
		{
			name:        "postgres ssl_groups overrides ssl_ecdh_curve in same conf",
			relPath:     "db/postgresql.conf",
			content:     "ssl = on\nssl_ecdh_curve X25519;\nssl_groups = 'X25519MLKEM768/X25519:prime256v1'\n",
			expect:      "post",
			wantPass:    true,
			wantPosture: "hybrid-preferred",
		},
		{
			name:        "postgres ssl=off last value wins does not claim classical-only",
			relPath:     "db/postgresql.conf",
			content:     "ssl = on\nssl = off\n",
			expect:      "pre",
			wantPass:    false,
			wantPosture: "unknown",
		},
		{
			name:        "generic conf ssl_groups flat colon trap post fails",
			relPath:     "conf/custom-db.conf",
			content:     "ssl = on\nssl_groups = 'X25519MLKEM768:X25519'\n",
			expect:      "post",
			wantPass:    false,
			wantPosture: "hybrid-supported",
		},
		{
			name:        "nginx ssl_ecdh_curve tiered post passes",
			relPath:     "nginx/site.conf",
			content:     "server {\n  listen 443 ssl;\n  ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1;\n}\n",
			expect:      "post",
			wantPass:    true,
			wantPosture: string(model.PostureHybridPreferred),
		},
		{
			name:        "nginx ssl_ecdh_curve flat colon trap post fails",
			relPath:     "nginx/site.conf",
			content:     "server {\n  listen 443 ssl;\n  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n}\n",
			expect:      "post",
			wantPass:    false,
			wantPosture: string(model.PostureHybridSupported),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			passed, posture, detail := evaluateFilePostureForProof(tc.relPath, []byte(tc.content), tc.expect)
			if passed != tc.wantPass || posture != tc.wantPosture {
				t.Fatalf("evaluateFilePostureForProof(%s, expect=%s) = (passed=%v, posture=%q, detail=%q), want (%v, %q)",
					tc.relPath, tc.expect, passed, posture, detail, tc.wantPass, tc.wantPosture)
			}
		})
	}
}
