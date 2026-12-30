package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/kekurttel/lockshift/internal/model"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func scanTree(t *testing.T, dir string) *model.Inventory {
	t.Helper()
	inv, err := New().Scan(context.Background(), Options{Root: dir, RepoID: "app", System: "web",
		Clock: func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func find(inv *model.Inventory, file, rule string) *model.Asset {
	for i, a := range inv.Assets {
		if a.Locator.File == file && a.Sources[0].RuleID == rule {
			return &inv.Assets[i]
		}
	}
	return nil
}

func skippedWhy(inv *model.Inventory, path string) model.SkipReason {
	for _, s := range inv.Coverage.Skipped {
		if s.Path == path {
			return s.Why
		}
	}
	return ""
}

const rsaJava = `package org.apache.shop;
import java.security.KeyPairGenerator;
class Pay { void a() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(1024); } }
`

func TestSourceInServerNamedDirectoryIsScanned(t *testing.T) {
	inv := scanTree(t, writeTree(t, map[string]string{"src/org/apache/shop/Pay.java": rsaJava, "db/mysql/k.sql": "CREATE TABLE k (wrapped_key BINARY(256));"}))
	if find(inv, "src/org/apache/shop/Pay.java", "JV-RSA-GEN") == nil {
		t.Error("a Java file under org/apache was read as an Apache config and its RSA-1024 key missed")
	}
	if find(inv, "db/mysql/k.sql", "SQL-WRAPPED") == nil {
		t.Error("an SQL file under mysql/ was read as my.cnf")
	}
}

func TestUnreadableDirectoryIsNotComplete(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read everything")
	}
	dir := writeTree(t, map[string]string{"a.sql": "SELECT 1;", "closed/b.sql": "SELECT 1;"})
	if err := os.Chmod(filepath.Join(dir, "closed"), 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(filepath.Join(dir, "closed"), 0o755)
	if inv := scanTree(t, dir); inv.Coverage.Complete || skippedWhy(inv, "closed") != model.SkipUnreadable {
		t.Errorf("complete=%v skipped=%+v", inv.Coverage.Complete, inv.Coverage.Skipped)
	}
}

func TestBrokenLockFileIsNotComplete(t *testing.T) {
	inv := scanTree(t, writeTree(t, map[string]string{"a.sql": "SELECT 1;", "package-lock.json": "{\"packages\":{\n<<<<<<< HEAD\n"}))
	if inv.Coverage.Complete || skippedWhy(inv, "package-lock.json") != model.SkipParseError {
		t.Errorf("complete=%v skipped=%+v", inv.Coverage.Complete, inv.Coverage.Skipped)
	}
}

func TestExcludedDirectoryIsInTheCoverageRecord(t *testing.T) {
	inv := scanTree(t, writeTree(t, map[string]string{".lockshiftignore": "legacy/\n", "legacy/Pay.java": rsaJava, "a.sql": "SELECT 1;"}))
	if skippedWhy(inv, "legacy/") != model.SkipExcluded {
		t.Errorf("skipped directory not shown: %+v", inv.Coverage.Skipped)
	}
}

func TestGitignoreSemantics(t *testing.T) {
	inv := scanTree(t, writeTree(t, map[string]string{
		".gitignore":               "/node_modules\nbuild\n*.gen.java\n!keep.gen.java\n",
		"node_modules/x/Pay.java":  rsaJava,
		"sub/build/Pay.java":       rsaJava,
		"a.gen.java":               rsaJava,
		"keep.gen.java":            rsaJava,
		"web/.gitignore":           "/out\n",
		"web/out/Pay.java":         rsaJava,
		"out/Pay.java":             rsaJava,
		"vendored/.git/hooks/x.go": "package x\nfunc broken( {",
	}))
	for file, scanned := range map[string]bool{"node_modules/x/Pay.java": false, "sub/build/Pay.java": false, "a.gen.java": false, "keep.gen.java": true, "web/out/Pay.java": false, "out/Pay.java": true} {
		if got := find(inv, file, "JV-RSA-GEN") != nil; got != scanned {
			t.Errorf("%s scanned=%v, want %v", file, got, scanned)
		}
		if why := skippedWhy(inv, file); !scanned && why != model.SkipIgnoredByGit {
			t.Errorf("%s skipped as %q", file, why)
		}
	}
	if !inv.Coverage.Complete {
		t.Errorf("a file inside a nested .git was scanned: %+v", inv.Coverage.Skipped)
	}
}

func TestIgnoreMatcher(t *testing.T) {
	for _, tc := range []struct {
		rules, path string
		dir, want   bool
	}{
		{"node_modules", "a/node_modules/b/c.js", false, true},
		{"/node_modules", "node_modules/b.js", false, true},
		{"/node_modules", "a/node_modules/b.js", false, false},
		{"docs/*.txt", "docs/a.txt", false, true},
		{"docs/*.txt", "x/docs/a.txt", false, false},
		{"a/**", "a", true, false},
		{"a/**", "a/b/c", false, true},
		{"**/b", "x/y/b", false, true},
		{"build/\n!build/keep.go", "build/keep.go", false, true}, // git cannot re-include below an ignored directory
		{"build/*\n!build/keep.go", "build/keep.go", false, false},
		{"[!a].go", "b.go", false, true},
		{"[!a].go", "a.go", false, false},
		{"dir/", "dir", false, false},
	} {
		if got := ParseIgnoreFile([]byte(tc.rules)).Match(tc.path, tc.dir); got != tc.want {
			t.Errorf("rules %q path %q: ignored=%v, want %v", tc.rules, tc.path, got, tc.want)
		}
	}
}

func TestScanRootIsASymlink(t *testing.T) {
	dir := writeTree(t, map[string]string{"Pay.java": rsaJava})
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip(err)
	}
	if inv := scanTree(t, link); find(inv, "Pay.java", "JV-RSA-GEN") == nil {
		t.Errorf("nothing found through a symlinked root: %+v", inv.Coverage)
	}
}

func TestAssetIDsSurviveUnrelatedEdits(t *testing.T) {
	conf := "server {\n  listen 443 ssl;\n  server_name a.example;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n"
	tf := "resource \"tls_private_key\" \"a\" {\n  algorithm = \"RSA\"\n}\n"
	ids := func(files map[string]string) map[string]string {
		out := map[string]string{}
		seen := map[string]bool{}
		for _, a := range scanTree(t, writeTree(t, files)).Assets {
			if seen[a.ID] {
				t.Errorf("two assets share the id %s (%s)", a.ID, a.Locator.Canonical)
			}
			seen[a.ID] = true
			out[a.Sources[0].RuleID] = a.ID
		}
		return out
	}
	before := ids(map[string]string{"nginx.conf": conf, "main.tf": tf})
	after := ids(map[string]string{"nginx.conf": "# a note\n\nserver { listen 80; }\n" + conf, "main.tf": "# a note\n" + tf})
	if len(before) != 3 {
		t.Fatalf("expected 3 findings, got %v", before)
	}
	for rule, id := range before {
		if after[rule] != id {
			t.Errorf("%s: id changed from %s to %s when a comment was added above it", rule, id, after[rule])
		}
	}
	// Two versions of one package are two assets.
	ids(map[string]string{"package-lock.json": `{"packages":{"node_modules/jose":{"version":"5.0.0"},"node_modules/a/node_modules/jose":{"version":"2.0.0"}}}`})
}

func TestNearestGoModAndDockerfileDecide(t *testing.T) {
	server := "package main\nimport \"crypto/tls\"\nfunc main() { _ = &tls.Config{MinVersion: tls.VersionTLS13} }\n"
	nginx := "server {\n listen 443 ssl;\n}\n"
	inv := scanTree(t, writeTree(t, map[string]string{
		"go.mod":              "module x\n\ngo 1.27\n",
		"main.go":             server,
		"tools/go.mod":        "module x/tools\n\ngo 1.21\n",
		"tools/main.go":       server,
		"api/Dockerfile":      "FROM debian:12\n",
		"web/Dockerfile":      "FROM debian:12 AS build\nRUN make\nFROM nginx:1.29-trixie\nCOPY conf/nginx.conf /etc/nginx/\n",
		"web/conf/nginx.conf": nginx,
		"api/nginx.conf":      nginx,
		"other/nginx.conf":    nginx,
	}))
	for _, a := range inv.Assets {
		if a.Locator.File == "main.go" && a.Sources[0].RuleID == "GO-TLS-GODEBUG" {
			t.Error("go 1.21 of tools/go.mod was applied to the main module")
		}
	}
	for file, want := range map[string]string{"web/conf/nginx.conf": "on high", "api/nginx.conf": "off-version medium", "other/nginx.conf": "depends medium"} {
		a := find(inv, file, "X-BASE-CONFIG")
		if a == nil || string(a.Posture)+" "+string(a.Confidence) != want {
			t.Errorf("%s: %+v, want %s", file, a, want)
		}
	}
}

func TestIgnoreCommentsWorkInConfigFiles(t *testing.T) {
	inv := scanTree(t, writeTree(t, map[string]string{
		"nginx.conf":  "server {\n listen 443 ssl;\n # lockshift:ignore CFG-NGINX-GROUPS-OFF reason=\"moves with the new image\" until=2027-03-01\n ssl_ecdh_curve X25519;\n}\n",
		"sshd_config": "# lockshift:ignore CFG-SSHD-GROUPS-OFF reason=\"old\" until=2026-01-01\nKexAlgorithms curve25519-sha256\n",
	}))
	if a := find(inv, "nginx.conf", "CFG-NGINX-GROUPS-OFF"); a == nil || a.State != model.StateSuppressed || a.Suppression.Reason != "moves with the new image" {
		t.Errorf("comment above the directive had no effect: %+v", a)
	}
	if a := find(inv, "sshd_config", "CFG-SSHD-GROUPS-OFF"); a == nil || a.State != model.StateOpen || a.Suppression == nil || !a.Suppression.Expired {
		t.Errorf("expired comment not shown as expired: %+v", a)
	}
}

func TestUTF16AndBOM(t *testing.T) {
	utf := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune("CREATE TABLE k (wrapped_key BINARY(256));\r\n")) {
		utf = append(utf, byte(u), byte(u>>8))
	}
	inv := scanTree(t, writeTree(t, map[string]string{"dump.sql": string(utf), "package.json": "\ufeff{\"dependencies\":{\"jose\":\"^5\"}}"}))
	if find(inv, "dump.sql", "SQL-WRAPPED") == nil {
		t.Error("UTF-16 file (SQL Server export) read as empty")
	}
	if find(inv, "package.json", "DEP-NPM-J") == nil {
		t.Errorf("package.json with a byte order mark not read: %+v", inv.Coverage.Skipped)
	}
}

func TestReportsOfOtherTools(t *testing.T) {
	bom := `{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","name":"RSA-2048","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"pke"}},"evidence":{"occurrences":[{"location":"a.c","line":3}]}}`
	pad := `,{"type":"library","name":"` + strings.Repeat("x", 3<<20) + `"}]}`
	inv := scanTree(t, writeTree(t, map[string]string{
		"big.cdx.json": bom + pad,
		"cut.cdx.json": bom,
		"secrets.json": `{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"v1","kind":"Secret","type":"kubernetes.io/tls","metadata":{"name":"web","namespace":"prod"},"data":{"tls.key":"Q0FOQVJZ"}}]}`,
	}))
	if find(inv, "a.c", "IMP-CDX") == nil {
		t.Errorf("a CBOM above the source size limit was skipped: %+v", inv.Coverage.Skipped)
	}
	if skippedWhy(inv, "cut.cdx.json") != model.SkipParseError || inv.Coverage.Complete {
		t.Error("a truncated CBOM counted as read")
	}
	if a := find(inv, "secrets.json", "IMP-K8S"); a == nil {
		t.Error("exported Kubernetes secrets not listed under their file")
	}
}

func TestBrokenYAMLIsNotSilentlyClean(t *testing.T) {
	inv := scanTree(t, writeTree(t, map[string]string{"a.sql": "SELECT 1;", "x.yaml": "kind: Secret\n  type: [\n"}))
	if inv.Coverage.Complete || skippedWhy(inv, "x.yaml") != model.SkipParseError {
		t.Errorf("complete=%v skipped=%+v", inv.Coverage.Complete, inv.Coverage.Skipped)
	}
	inv = scanTree(t, writeTree(t, map[string]string{"t.yaml": "a:\n  {{- range .x }}{{ .y }}:\n  - [\n"}))
	if !inv.Coverage.Complete || !strings.Contains(strings.Join(inv.Coverage.NotLookedAt, "\n"), "t.yaml") {
		t.Errorf("unreadable template: complete=%v not_looked_at=%v", inv.Coverage.Complete, inv.Coverage.NotLookedAt)
	}
}
