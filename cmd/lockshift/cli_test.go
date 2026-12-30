package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_VersionDoctorInitScanReportMapCI(t *testing.T) {
	ws := t.TempDir()
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)

	var out, errBuf bytes.Buffer

	// 1. version with --as-of triggering stale KB warning (>45d after 2026-12-26)
	if code := run([]string{"--as-of", "2027-03-01", "version"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("version exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "WARNING:") {
		t.Fatalf("expected stale KB warning, got: %s", out.String())
	}

	// 2. doctor
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "doctor"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("doctor exit=%d stderr=%s", code, errBuf.String())
	}

	// 3. init
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "init", "--path", "solo", "--profile", "baseline-nist"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("init exit=%d stderr=%s", code, errBuf.String())
	}

	// 4. empty-scope scan MUST exit 3 (never 0)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "scan"}, &out, &errBuf); code != ExitIncomplete {
		t.Fatalf("empty scan exit=%d, want %d (incomplete)", code, ExitIncomplete)
	}

	// 5. Add a Go file with RSA-2048 and scan -> exit 0
	goSrc := "package main\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\nfunc main() { _, _ = rsa.GenerateKey(rand.Reader, 2048) }\n"
	if err := os.WriteFile(filepath.Join(ws, "main.go"), []byte(goSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "scan"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("scan exit=%d stderr=%s", code, errBuf.String())
	}

	// 6. map --format json
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "map", "--format", "json"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("map exit=%d stderr=%s", code, errBuf.String())
	}
	var assets []map[string]any
	if err := json.Unmarshal(out.Bytes(), &assets); err != nil || len(assets) == 0 {
		t.Fatalf("expected non-empty JSON assets, got err=%v out=%s", err, out.String())
	}

	// 7. report CBOM 1.6, CBOM 1.7 strict, and SARIF 2.1.0
	cbom16 := filepath.Join(ws, "cbom16.json")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "report", "--type", "cbom", "--cbom-version", "1.6", "--out", cbom16}, &out, &errBuf); code != ExitOK {
		t.Fatalf("report cbom 1.6 exit=%d stderr=%s", code, errBuf.String())
	}
	cbom17 := filepath.Join(ws, "cbom17.json")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "report", "--type", "cbom", "--cbom-version", "1.7", "--cbom-strict", "--out", cbom17}, &out, &errBuf); code != ExitOK {
		t.Fatalf("report cbom 1.7 strict exit=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(cbom17 + ".coverage.json"); err != nil {
		t.Fatalf("expected companion coverage JSON: %v", err)
	}
	sarifPath := filepath.Join(ws, "out.sarif.json")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "report", "--type", "sarif", "--out", sarifPath}, &out, &errBuf); code != ExitOK {
		t.Fatalf("report sarif exit=%d stderr=%s", code, errBuf.String())
	}

	// 8. ci --write-baseline -> exit 0, then add RSA-1024 (classical broken) -> exit 1
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "ci", "--write-baseline"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("ci write-baseline exit=%d stderr=%s", code, errBuf.String())
	}
	weakSrc := "package main\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\nfunc weak() { _, _ = rsa.GenerateKey(rand.Reader, 1024) }\n"
	if err := os.WriteFile(filepath.Join(ws, "weak.go"), []byte(weakSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "ci", "--format", "github"}, &out, &errBuf); code != ExitFindings {
		t.Fatalf("ci exit=%d, want %d (findings) stdout=%s stderr=%s", code, ExitFindings, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "::error ") {
		t.Fatalf("expected github workflow command, got: %s", out.String())
	}

	// 9. Usage error -> exit 2
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"no-such-cmd"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("unknown cmd exit=%d, want %d", code, ExitUsage)
	}

	// 10. Unconfirmed host probe -> exit 3 (0 packets sent)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--workspace", ws, "probe", "--host", "127.0.0.1:1"}, &out, &errBuf); code != ExitIncomplete {
		t.Fatalf("unconfirmed probe exit=%d, want %d stderr=%s", code, ExitIncomplete, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "0 packets sent") {
		t.Fatalf("expected 0 packets sent error, got: %s", errBuf.String())
	}
}
