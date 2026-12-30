package scan

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/scan/config"
	"github.com/kekurttel/lockshift/internal/scan/iac"
	"github.com/kekurttel/lockshift/internal/scan/imports"
	"github.com/kekurttel/lockshift/internal/scan/sql"
)

func TestDeterminismParallelWorkers(t *testing.T) {
	dir := t.TempDir()
	writeF := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeF("go.mod", "module example.com/app\n\ngo 1.23\n")
	writeF("main.go", `package main
import ("crypto/rand"; "crypto/rsa"; "crypto/tls")
func main() {
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
}
`)
	writeF("app.py", `from cryptography.hazmat.primitives.asymmetric import rsa
k = rsa.generate_private_key(65537, 2048)
`)
	writeF("nginx/nginx.conf", "ssl_certificate /etc/ssl/a.crt;\nssl_ecdh_curve X25519MLKEM768:X25519;\n")
	writeF("Dockerfile", "FROM debian:12\n")
	writeF("schema.sql", "CREATE TABLE keys (id INT, wrapped_key BINARY(256), email_signature VARCHAR(255));\n")
	writeF("main.tf", "resource \"aws_lb_listener\" \"https\" {\n  port = 443\n}\n")

	fixedClock := func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) }
	s := New()
	var baseline []byte
	for _, workers := range []int{1, 4, 32} {
		inv, err := s.Scan(context.Background(), Options{
			Root:    dir,
			RepoID:  "app",
			System:  "web",
			Workers: workers,
			Clock:   fixedClock,
		})
		if err != nil {
			t.Fatalf("workers=%d failed: %v", workers, err)
		}
		if !inv.Coverage.Complete {
			t.Fatalf("expected complete coverage, got %+v", inv.Coverage)
		}
		b, err := model.MarshalInventory(inv)
		if err != nil {
			t.Fatal(err)
		}
		if baseline == nil {
			baseline = b
		} else if !bytes.Equal(baseline, b) {
			t.Fatalf("workers=%d produced non-deterministic inventory JSON!", workers)
		}
	}
}

func TestConfigIaCSQLTraps(t *testing.T) {
	// nginx flat ':' vs tiered '/' and DEFAULT CVE-2026-2673
	ng := []byte("ssl_ecdh_curve ?X25519MLKEM768:DEFAULT;\n")
	ngFs := config.Scan("nginx", ng, "3.5.1")
	hasFlat, hasDefaultBug := false, false
	for _, f := range ngFs {
		if f.RuleID == "X-GROUPS-FLAT" {
			hasFlat = true
		}
		if f.RuleID == "CFG-OSSL-DEFAULT-BUG" {
			hasDefaultBug = true
		}
	}
	if !hasFlat || !hasDefaultBug {
		t.Fatalf("expected X-GROUPS-FLAT and CFG-OSSL-DEFAULT-BUG, got %+v", ngFs)
	}

	// nginx X-BASE-CONFIG with Debian 12 OpenSSL 3.0
	ngDef := config.Scan("nginx", []byte("ssl_certificate a.pem;\n"), "3.0")
	if len(ngDef) != 1 || ngDef[0].RuleID != "X-BASE-CONFIG" || ngDef[0].Posture != "off-version" {
		t.Fatalf("expected X-BASE-CONFIG off-version, got %+v", ngDef)
	}

	// PostgreSQL 18 ssl=on without ssl_groups => CFG-PG-GROUPS-DEFAULT-OFF
	pgFs := config.Scan("pg", []byte("ssl = on\n"), "")
	if len(pgFs) != 1 || pgFs[0].RuleID != "CFG-PG-GROUPS-DEFAULT-OFF" {
		t.Fatalf("expected CFG-PG-GROUPS-DEFAULT-OFF, got %+v", pgFs)
	}

	// sshd_config HostKeyAlgorithms ssh-rsa (SHA-1 broken today!)
	sshFs := config.Scan("sshd", []byte("HostKeyAlgorithms +ssh-rsa\n"), "")
	if len(sshFs) != 1 || sshFs[0].RuleID != "CFG-SSHD-SIG-SHA1-WEAK" || !sshFs[0].Broken {
		t.Fatalf("expected CFG-SSHD-SIG-SHA1-WEAK broken, got %+v", sshFs)
	}

	// Terraform ELB listener missing ssl_policy trap
	tfFs := iac.Scan("terraform", []byte("resource \"aws_lb_listener\" \"web\" {\n  port = 443\n}\n"))
	if len(tfFs) != 1 || tfFs[0].RuleID != "IAC-AWS-ELB-POLICY" || tfFs[0].Posture != "off-explicit" {
		t.Fatalf("expected IAC-AWS-ELB-POLICY off-explicit, got %+v", tfFs)
	}

	// K8s cert-manager missing privateKey => default RSA-2048
	k8sFs := iac.Scan("k8s", []byte("apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: tls\n"))
	if len(k8sFs) != 1 || k8sFs[0].RuleID != "K8S-CERTMGR" || k8sFs[0].Bits != 2048 {
		t.Fatalf("expected K8S-CERTMGR default RSA-2048, got %+v", k8sFs)
	}

	// SQL DDL: wrapped_key BINARY(256) medium, email_footer signature filtered out!
	sqlFs := sql.Scan([]byte("CREATE TABLE t (\n  wrapped_key BINARY(256),\n  email_signature VARCHAR(255)\n);\n"))
	if len(sqlFs) != 1 || sqlFs[0].RuleID != "SQL-WRAPPED" || sqlFs[0].Confidence != "medium" {
		t.Fatalf("expected single SQL-WRAPPED medium finding, got %+v", sqlFs)
	}
}

func TestSuppressionsAndBrokenRefusal(t *testing.T) {
	src := []byte(`// lockshift:ignore * reason="blanket"
// lockshift:ignore GO-RSA-SIG
// lockshift:ignore GO-RSA-SIG reason="partner verifies" until=2027-06-30
// lockshift:use=code-signing
call()
`)
	sf := ParseDirectives(src)
	if len(sf.Rejected) != 2 {
		t.Fatalf("expected 2 rejected directives, got %+v", sf.Rejected)
	}
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	if _, ok, _ := sf.MatchIgnore("GO-RSA-SIG", 4, "broken", now); ok {
		t.Fatal("classical: broken MUST NOT be suppressible inline!")
	}
	if d, ok, exp := sf.MatchIgnore("GO-RSA-SIG", 4, "ok", now); !ok || exp || d.Reason != "partner verifies" {
		t.Fatalf("expected active suppression, got ok=%v exp=%v d=%+v", ok, exp, d)
	}
	if use, ok := sf.MatchUse(5); !ok || use != "code-signing" {
		t.Fatalf("expected lockshift:use=code-signing, got %q %v", use, ok)
	}
}

func TestImportsDropSecretsUnread(t *testing.T) {
	canary := "TOP_SECRET_CANARY_VALUE_9876543210ABCDEF"
	cdx := `{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","name":"RSA-2048","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"value":"` + canary + `"}}}]}`
	res, err := imports.ImportCycloneDX(strings.NewReader(cdx), false)
	if err != nil {
		t.Fatal(err)
	}
	if res.DroppedCount != 1 {
		t.Fatalf("expected 1 dropped value field, got %d", res.DroppedCount)
	}
	if strings.Contains(string(cdx[:0])+res.Findings[0].Note+res.Findings[0].Name, canary) {
		t.Fatal("CycloneDX importer leaked `value`!")
	}

	// K8s Secret JSON with \u0064ata escape + stringData + last-applied-configuration + managedFields
	k8sJSON := `{"kind":"List","items":[{"kind":"Secret","type":"kubernetes.io/tls","metadata":{"name":"s","namespace":"default","annotations":{"kubectl.kubernetes.io/last-applied-configuration":"` + canary + `"},"managedFields":[{"f":"` + canary + `"}]},"\u0064ata":{"tls.key":"` + canary + `"},"stringData":{"k":"` + canary + `"}}]}`
	kres, err := imports.ImportK8sSecrets(strings.NewReader(k8sJSON))
	if err != nil {
		t.Fatal(err)
	}
	if kres.DroppedCount < 4 {
		t.Fatalf("expected >= 4 dropped secret fields, got %d", kres.DroppedCount)
	}
	for _, f := range kres.Findings {
		if strings.Contains(f.Note+f.Name+f.Location, canary) {
			t.Fatal("K8s importer leaked secret value!")
		}
	}
}

func TestWalkerSecurityAndCanaryEndToEnd(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.go")
	_ = os.WriteFile(outside, []byte("package x\n"), 0o644)
	_ = os.Symlink(outside, filepath.Join(dir, "escape.go"))

	// Create a real runtime RSA key inside a gitignored path; scanner must STILL scan it!
	_ = os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("*.key\nignored.go\n"), 0o644)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})
	_ = os.WriteFile(filepath.Join(dir, "secret.key"), pemBytes, 0o644) // world-readable -> KEY-EXPOSED!
	_ = os.WriteFile(filepath.Join(dir, "ignored.go"), []byte("package p\n"), 0o644)

	inv, err := New().Scan(context.Background(), Options{
		Root:  dir,
		Clock: func() time.Time { return time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	sawSymlinkSkip, sawKeyExposed := false, false
	for _, sk := range inv.Coverage.Skipped {
		if sk.Path == "escape.go" && sk.Why == model.SkipSymlinkOut {
			sawSymlinkSkip = true
		}
	}
	for _, a := range inv.Assets {
		for _, fl := range a.Flags {
			if fl == "KEY-EXPOSED" && a.Classical == model.ClassicalBroken {
				sawKeyExposed = true
			}
		}
	}
	if !sawSymlinkSkip {
		t.Fatalf("expected symlink-out skip for escape.go, got %+v", inv.Coverage.Skipped)
	}
	if !sawKeyExposed {
		t.Fatalf("expected KEY-EXPOSED finding on gitignored world-readable key, got %+v", inv.Assets)
	}
}
