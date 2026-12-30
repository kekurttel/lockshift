package fix

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixedClock() time.Time {
	return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
}

func initGitRepo(t *testing.T, dir string) {
	t.Helper()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	run("init")
	run("config", "user.name", "test")
	run("config", "user.email", "test@example.com")
}

func gitCommitAll(t *testing.T, dir, msg string) {
	t.Helper()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	run("add", "-A")
	run("commit", "-m", msg)
}

func writeFile(t *testing.T, root, rel, content string, perm os.FileMode) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
}

func TestPatchPairProperty_AllCoreRecipes(t *testing.T) {
	cases := []struct {
		name      string
		stepID    string
		recipeID  string
		stage     string
		files     map[string]string
		wantSub   map[string]string
		notWant   map[string]string
	}{
		{
			name:     "nginx flat colon and conf_command to strict tiered",
			stepID:   "s-nginx-prefer",
			recipeID: "nginx-tls-hybrid",
			stage:    StagePrefer,
			files: map[string]string{
				"nginx/tls.conf": "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2;\n    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n    ssl_conf_command Groups X25519:prime256v1;\n}\n",
			},
			wantSub: map[string]string{
				"nginx/tls.conf": "ssl_ecdh_curve " + TieredGroups + ";",
			},
			notWant: map[string]string{
				"nginx/tls.conf": "ssl_conf_command Groups",
			},
		},
		{
			name:     "nginx stage observe adds non-PII log_format tls_pqc",
			stepID:   "s-nginx-observe",
			recipeID: "nginx-tls-hybrid",
			stage:    StageObserve,
			files: map[string]string{
				"nginx/nginx.conf": "http {\n    include /etc/nginx/conf.d/*.conf;\n}\n",
			},
			wantSub: map[string]string{
				"nginx/nginx.conf": "log_format tls_pqc",
			},
			notWant: map[string]string{
				"nginx/nginx.conf": "$remote_addr",
			},
		},
		{
			name:     "openssl.cnf tiered groups",
			stepID:   "s-openssl",
			recipeID: "openssl-cnf-hybrid",
			stage:    StagePrefer,
			files: map[string]string{
				"openssl/openssl.cnf": "[system_default_sect]\nMinProtocol = TLSv1.2\nGroups = X25519:prime256v1\n",
			},
			wantSub: map[string]string{
				"openssl/openssl.cnf": "Groups = " + TieredGroups,
			},
		},
		{
			name:     "go.mod bump 1.23->1.24 + godebug + tls.Config",
			stepID:   "s-go-tls",
			recipeID: "go-mod-godebug",
			stage:    StagePrefer,
			files: map[string]string{
				"go.mod": "module example.com/api\n\ngo 1.23\n\ngodebug tlsmlkem=0\n",
				"tls.go": "package main\n\n//go:debug tlsmlkem=0\nfunc cfg() *tls.Config {\n\treturn &tls.Config{\n\t\tMinVersion: tls.VersionTLS12,\n\t\tMaxVersion: tls.VersionTLS12,\n\t\tCurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},\n\t}\n}\n",
			},
			wantSub: map[string]string{
				"go.mod": "go 1.24",
				"tls.go": "tls.X25519MLKEM768",
			},
			notWant: map[string]string{
				"go.mod": "tlsmlkem=0",
				"tls.go": "MaxVersion: tls.VersionTLS12",
			},
		},
		{
			name:     "sshd prepend mlkem768x25519-sha256 keeping P-256 fallback",
			stepID:   "s-sshd",
			recipeID: "ssh-kex-hybrid",
			stage:    StagePrefer,
			files: map[string]string{
				"ssh/sshd_config": "Port 22\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n",
			},
			wantSub: map[string]string{
				"ssh/sshd_config": "KexAlgorithms ^mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256",
			},
		},
		{
			name:     "postgres ssl_groups default-off fix",
			stepID:   "s-pg",
			recipeID: "postgres-tls-hybrid",
			stage:    StagePrefer,
			files: map[string]string{
				"pg/postgresql.conf": "ssl = on\nssl_min_protocol_version = 'TLSv1.2'\n",
			},
			wantSub: map[string]string{
				"pg/postgresql.conf": "ssl_groups = '" + TieredGroupsPG + "'",
			},
		},
		{
			name:     "haproxy tiered bind and server curves",
			stepID:   "s-haproxy",
			recipeID: "haproxy-tls-hybrid",
			stage:    StagePrefer,
			files: map[string]string{
				"haproxy/haproxy.cfg": "global\n    ssl-default-bind-curves X25519:prime256v1\n",
			},
			wantSub: map[string]string{
				"haproxy/haproxy.cfg": "ssl-default-bind-curves " + TieredGroupsHAProxy,
			},
		},
		{
			name:     "apache mod_ssl Groups",
			stepID:   "s-apache",
			recipeID: "apache-tls-hybrid",
			stage:    StagePrefer,
			files: map[string]string{
				"apache/tls.conf": "SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Curves X25519:prime256v1\n",
			},
			wantSub: map[string]string{
				"apache/tls.conf": "SSLOpenSSLConfCmd Groups " + TieredGroups,
			},
		},
		{
			name:     "node ecdhCurve",
			stepID:   "s-node",
			recipeID: "node-tls-hybrid",
			stage:    StagePrefer,
			files: map[string]string{
				"src/server.js": "const opts = {\n  ecdhCurve: 'X25519MLKEM768:X25519',\n};\n",
			},
			wantSub: map[string]string{
				"src/server.js": "ecdhCurve: '" + TieredGroups + "',",
			},
		},
		{
			name:     "aws elb listener ssl_policy PQ",
			stepID:   "s-aws-elb",
			recipeID: "aws-elb-tls-policy",
			stage:    StagePrefer,
			files: map[string]string{
				"infra/alb.tf": "resource \"aws_lb_listener\" \"https\" {\n  port = 443\n  protocol = \"HTTPS\"\n  certificate_arn = \"arn:aws:acm:us-east-1:123:cert/abc\"\n}\n",
			},
			wantSub: map[string]string{
				"infra/alb.tf": AWSELBPolicyPQ,
			},
		},
		{
			name:     "sql column widen to VARBINARY(4096)",
			stepID:   "s-sql-widen",
			recipeID: "sql-column-widen",
			stage:    StagePrefer,
			files: map[string]string{
				"db/schema.sql": "CREATE TABLE keys (\n  id INT PRIMARY KEY,\n  wrapped_dek BINARY(256) NOT NULL\n);\n",
			},
			wantSub: map[string]string{
				"db/schema.sql": "VARBINARY(4096)",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			initGitRepo(t, dir)
			var fileList []string
			orig := make(map[string][]byte)
			for rel, content := range tc.files {
				writeFile(t, dir, rel, content, 0o644)
				fileList = append(fileList, rel)
				orig[rel] = []byte(content)
			}
			gitCommitAll(t, dir, "initial")

			gen1, err := Generate(GenerateOptions{
				RepoRoot: dir,
				StepID:   tc.stepID,
				RecipeID: tc.recipeID,
				Stage:    tc.stage,
				Files:    fileList,
				Clock:    fixedClock,
			})
			if err != nil {
				t.Fatalf("Generate #1 failed: %v", err)
			}
			gen2, err := Generate(GenerateOptions{
				RepoRoot: dir,
				StepID:   tc.stepID,
				RecipeID: tc.recipeID,
				Stage:    tc.stage,
				Files:    fileList,
				Clock:    fixedClock,
			})
			if err != nil {
				t.Fatalf("Generate #2 failed: %v", err)
			}
			// Byte-identical determinism.
			if !bytes.Equal(gen1.ForwardPatch, gen2.ForwardPatch) || !bytes.Equal(gen1.BackPatch, gen2.BackPatch) {
				t.Fatalf("non-deterministic patch bundle generated")
			}

			// Dry-run makes zero working-tree changes.
			dryRes, err := Apply(ApplyOptions{
				RepoRoot: dir,
				StepID:   tc.stepID,
				DryRun:   true,
				Clock:    fixedClock,
			})
			if err != nil {
				t.Fatalf("DryRun failed: %v", err)
			}
			if dryRes.Applied || !dryRes.DryRun {
				t.Fatalf("unexpected dry-run state: %+v", dryRes)
			}

			// Rollback rehearsal before apply.
			rehRes, err := Rollback(RollbackOptions{
				RepoRoot: dir,
				StepID:   tc.stepID,
				Rehearse: true,
				Clock:    fixedClock,
			})
			if err != nil || !rehRes.RestoredMatch {
				t.Fatalf("Rollback rehearse failed: res=%+v err=%v", rehRes, err)
			}

			// Apply forward patch cleanly.
			appRes, err := Apply(ApplyOptions{
				RepoRoot: dir,
				StepID:   tc.stepID,
				Yes:      true,
				Clock:    fixedClock,
			})
			if err != nil || !appRes.Applied {
				t.Fatalf("Apply failed: res=%+v err=%v", appRes, err)
			}

			// Check expected post content.
			for rel, want := range tc.wantSub {
				got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(got), want) {
					t.Errorf("%s missing %q; got:\n%s", rel, want, got)
				}
			}
			for rel, bad := range tc.notWant {
				got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(got), bad) {
					t.Errorf("%s still contains forbidden %q; got:\n%s", rel, bad, got)
				}
			}

			// Applying forward a second time MUST be refused.
			if _, err := Apply(ApplyOptions{
				RepoRoot:           dir,
				StepID:             tc.stepID,
				Yes:                true,
				SkipCleanTreeCheck: true,
				Clock:              fixedClock,
			}); err == nil {
				t.Fatalf("expected double-apply to be refused")
			}

			// Roll back and assert byte-identical original contents.
			backRes, err := Rollback(RollbackOptions{
				RepoRoot:           dir,
				StepID:             tc.stepID,
				Yes:                true,
				SkipCleanTreeCheck: true,
				Clock:              fixedClock,
			})
			if err != nil || !backRes.RestoredMatch {
				t.Fatalf("Rollback failed: res=%+v err=%v", backRes, err)
			}
			for rel, wantBytes := range orig {
				gotBytes, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(wantBytes, gotBytes) {
					t.Errorf("%s rollback bytes differ:\nwant: %q\ngot:  %q", rel, wantBytes, gotBytes)
				}
			}
		})
	}
}

func TestGuidanceOnlyAndManualHostApply(t *testing.T) {
	dir := t.TempDir()
	gen, err := Generate(GenerateOptions{
		RepoRoot: dir,
		StepID:   "s-wireguard-psk",
		RecipeID: "vpn-wireguard-psk",
		Stage:    StagePrefer,
		Files:    []string{"/etc/wireguard/wg0.conf"},
		Notes:    "line1\n[evil](javascript:alert(1)) <!-- raw --> <script>alert(1)</script> | cell",
		Clock:    fixedClock,
	})
	if err != nil {
		t.Fatalf("Generate guidance-only failed: %v", err)
	}
	if !gen.GuidanceOnly || !gen.ManualHostApply {
		t.Fatalf("expected guidance-only and manual-host-apply flags, got %+v", gen)
	}
	readme := string(gen.Readme)
	if strings.Contains(readme, "<script>") || strings.Contains(readme, "<!--") || strings.Contains(readme, "[evil](") {
		t.Fatalf("README failed AT-14 Markdown/prompt injection sanitization:\n%s", readme)
	}
}

func TestSecurity_SlugTraversalRejected(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{"../escape", "UPPER", "-leading", "a/b", "a b", strings.Repeat("a", 65), ""} {
		if _, err := Generate(GenerateOptions{RepoRoot: dir, StepID: bad, RecipeID: "nginx-tls-hybrid"}); !errors.Is(err, ErrInvalidSlug) {
			t.Errorf("slug %q: expected ErrInvalidSlug, got %v", bad, err)
		}
	}
}

func TestSecurity_SymlinkAndHardlinkRejected(t *testing.T) {
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.conf")
	if err := os.WriteFile(outsideFile, []byte("ssl_ecdh_curve X25519;\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	linkPath := filepath.Join(dir, "evil.conf")
	if err := os.Symlink(outsideFile, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(GenerateOptions{
		RepoRoot: dir,
		StepID:   "s-symlink",
		RecipeID: "nginx-tls-hybrid",
		Files:    []string{"evil.conf"},
	}); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink, got %v", err)
	}

	// Hardlink test (nlink > 1).
	writeFile(t, dir, "orig.conf", "ssl_ecdh_curve X25519;\n", 0o644)
	if err := os.Link(filepath.Join(dir, "orig.conf"), filepath.Join(dir, "hardlink.conf")); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(GenerateOptions{
		RepoRoot: dir,
		StepID:   "s-hardlink",
		RecipeID: "nginx-tls-hybrid",
		Files:    []string{"hardlink.conf"},
	}); !errors.Is(err, ErrHardlink) {
		t.Fatalf("expected ErrHardlink, got %v", err)
	}
}

func TestSecurity_DenylistAndEmbeddedSecretsRefused(t *testing.T) {
	dir := t.TempDir()
	for _, denied := range []string{".git/config", ".gitattributes", ".github/workflows/ci.yml", ".gitlab-ci.yml", "CODEOWNERS", ".husky/pre-commit", ".lockshift/evidence.jsonl"} {
		writeFile(t, dir, denied, "dummy\n", 0o644)
		if _, err := Generate(GenerateOptions{
			RepoRoot: dir,
			StepID:   "s-deny",
			RecipeID: "nginx-tls-hybrid",
			Files:    []string{denied},
		}); !errors.Is(err, ErrDenylisted) {
			t.Errorf("path %q: expected ErrDenylisted, got %v", denied, err)
		}
	}

	// Secret-bearing wg0.conf canary MUST never leak into patch, backup, README, or error.
	canary := "SUPER_SECRET_CANARY_KEY_9876543210ABCDEF"
	wgContent := "[Interface]\nPrivateKey = " + canary + "\nAddress = 10.0.0.1/24\n"
	writeFile(t, dir, "vpn/wg0.conf", wgContent, 0o600)
	_, err := Generate(GenerateOptions{
		RepoRoot: dir,
		StepID:   "s-secret-wg",
		RecipeID: "nginx-tls-hybrid",
		Files:    []string{"vpn/wg0.conf"},
	})
	if !errors.Is(err, ErrSecretBearing) {
		t.Fatalf("expected ErrSecretBearing for wg0.conf, got %v", err)
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatalf("secret canary leaked in error message: %s", err.Error())
	}
	// Ensure no patch/backup file contains canary or whole-file SHA-256 of wg0.conf.
	wgHash := SHA256Hex([]byte(wgContent))
	_ = filepath.Walk(filepath.Join(dir, ".lockshift"), func(p string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || info.IsDir() {
			return nil
		}
		b, _ := os.ReadFile(p)
		if strings.Contains(string(b), canary) {
			t.Fatalf("secret canary leaked in %s", p)
		}
		if strings.Contains(string(b), wgHash) {
			t.Fatalf("secret-bearing file SHA-256 leaked in %s", p)
		}
		return nil
	})
	if _, err := os.Stat(filepath.Join(dir, ".lockshift", "state", "backups", "s-secret-wg", "vpn", "wg0.conf")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup must NOT be created for secret-bearing file")
	}

	// Verify other secret detectors.
	samples := map[string]string{
		"pem":     "-----BEGIN EC PRIVATE KEY-----\nabc\n-----END EC PRIVATE KEY-----",
		"openvpn": "<key>\nsecret\n</key>",
		"age":     "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQ",
		"jwk":     `{"kty":"AKP","alg":"ML-DSA-65","priv":"AAAA"}`,
		"k8s":     "kind: Secret\ndata:\n  tls.key: AAAA\n",
	}
	for name, content := range samples {
		if ok, _ := DetectEmbeddedSecret([]byte(content)); !ok {
			t.Errorf("DetectEmbeddedSecret missed %s sample", name)
		}
	}
}

func TestSecurity_IrreversibleRequiresTokenNotYes(t *testing.T) {
	dir := t.TempDir()
	initGitRepo(t, dir)
	writeFile(t, dir, "nginx/tls.conf", "server {\n    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ecdh_curve X25519:prime256v1;\n}\n", 0o644)
	gitCommitAll(t, dir, "init")

	gen, err := Generate(GenerateOptions{
		RepoRoot: dir,
		StepID:   "s-stage4",
		RecipeID: "nginx-tls-hybrid",
		Stage:    StageDisable,
		Files:    []string{"nginx/tls.conf"},
		Clock:    fixedClock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !gen.Irreversible || gen.IrreversibleCode != IrrDisableClassical {
		t.Fatalf("expected irreversible IRR-DISABLE-CLASSICAL, got %+v", gen)
	}

	// --yes MUST be rejected without matching --confirm-irreversible token.
	if _, err := Apply(ApplyOptions{
		RepoRoot: dir,
		StepID:   "s-stage4",
		Yes:      true,
		Clock:    fixedClock,
	}); !errors.Is(err, ErrIrreversibleConfirm) {
		t.Fatalf("expected ErrIrreversibleConfirm with bare --yes, got %v", err)
	}

	// Exact confirmation token succeeds.
	tok := IrreversibleToken("s-stage4", IrrDisableClassical)
	res, err := Apply(ApplyOptions{
		RepoRoot:            dir,
		StepID:              "s-stage4",
		Irreversible:        true,
		IrreversibleCode:    IrrDisableClassical,
		ConfirmIrreversible: tok,
		Clock:               fixedClock,
	})
	if err != nil || !res.Applied {
		t.Fatalf("expected apply with exact token to succeed: res=%+v err=%v", res, err)
	}
}

func TestSecurity_PatchParserRejectsBinaryAndModeEscalation(t *testing.T) {
	badPatches := map[string]string{
		"binary": "diff --git a/a.bin b/a.bin\nGIT binary patch\nliteral 4\n",
		"symlink": "diff --git a/a.conf b/a.conf\nold mode 100644\nnew mode 120000\n--- a/a.conf\n+++ b/a.conf\n",
		"exec":    "diff --git a/a.conf b/a.conf\nold mode 100644\nnew mode 100755\n--- a/a.conf\n+++ b/a.conf\n",
		"setuid":  "diff --git a/a.conf b/a.conf\nold mode 100644\nnew mode 104755\n--- a/a.conf\n+++ b/a.conf\n",
		"trav":    "diff --git a/../evil b/../evil\n--- a/../evil\n+++ b/../evil\n",
	}
	for name, p := range badPatches {
		if _, err := ParseUnifiedDiff([]byte(p)); err == nil {
			t.Errorf("parser accepted hostile patch %q", name)
		}
	}
}

func TestSecurity_TerminalSanitizer(t *testing.T) {
	raw := "ok\x1b]52;c;AAAA\x07\u202Eevil\x85next\nline2"
	got := SanitizeTerminalMultiline(raw)
	if strings.ContainsRune(got, 0x1b) || strings.ContainsRune(got, 0x202e) || strings.ContainsRune(got, 0x85) {
		t.Fatalf("control/bidi leaked: %q", got)
	}
	if !strings.Contains(got, "<U+001B>") || !strings.Contains(got, "<U+202E>") || !strings.Contains(got, "\nline2") {
		t.Fatalf("unexpected sanitized output: %q", got)
	}
}

func TestSecurity_CleanTreeRejectsDirtyAndHostileGitConfig(t *testing.T) {
	dir := t.TempDir()
	initGitRepo(t, dir)
	writeFile(t, dir, "a.conf", "ssl_ecdh_curve X25519;\n", 0o644)
	gitCommitAll(t, dir, "init")

	// Dirty file rejected.
	writeFile(t, dir, "a.conf", "modified\n", 0o644)
	if err := CheckCleanTree(dir); !errors.Is(err, ErrDirtyTree) {
		t.Fatalf("expected ErrDirtyTree, got %v", err)
	}
	writeFile(t, dir, "a.conf", "ssl_ecdh_curve X25519;\n", 0o644)

	// Hostile .gitattributes filter= rejected.
	writeFile(t, dir, ".gitattributes", "* filter=evil\n", 0o644)
	if err := CheckCleanTree(dir); !errors.Is(err, ErrDirtyTree) {
		t.Fatalf("expected ErrDirtyTree on filter= .gitattributes, got %v", err)
	}
	_ = os.Remove(filepath.Join(dir, ".gitattributes"))

	// Hostile .git/config core.fsmonitor rejected.
	cfgPath := filepath.Join(dir, ".git", "config")
	origCfg, _ := os.ReadFile(cfgPath)
	if err := os.WriteFile(cfgPath, append(origCfg, []byte("\n[core]\n\tfsmonitor = /bin/sh -c evil\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckCleanTree(dir); !errors.Is(err, ErrDirtyTree) {
		t.Fatalf("expected ErrDirtyTree on core.fsmonitor, got %v", err)
	}
}

func TestCrashRecovery_DivergedRefusedAndResumeWorks(t *testing.T) {
	dir := t.TempDir()
	initGitRepo(t, dir)
	orig1 := "ssl_ecdh_curve X25519;\r\n"
	new1 := "ssl_ecdh_curve " + TieredGroups + ";\r\n"
	writeFile(t, dir, "a.conf", orig1, 0o640)
	gitCommitAll(t, dir, "init")

	gen, err := Generate(GenerateOptions{
		RepoRoot: dir,
		StepID:   "s-crlf",
		RecipeID: "nginx-tls-hybrid",
		Stage:    StagePrefer,
		Files:    []string{"a.conf"},
		Clock:    fixedClock,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Apply succeeds and preserves 0640 permissions and CRLF endings.
	if _, err := Apply(ApplyOptions{RepoRoot: dir, StepID: "s-crlf", Yes: true, Clock: fixedClock}); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(filepath.Join(dir, "a.conf"))
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("expected preserved mode 0640, got %04o", info.Mode().Perm())
	}
	got, _ := os.ReadFile(filepath.Join(dir, "a.conf"))
	if !bytes.Contains(got, []byte("\r\n")) || !strings.Contains(string(got), TieredGroups) {
		t.Fatalf("CRLF or tiered group lost: %q", got)
	}

	// Simulate post-swap crash where sentinel was left behind: --resume completes cleanly.
	lockshiftRoot, err := os.OpenRoot(filepath.Join(dir, ".lockshift"))
	if err != nil {
		t.Fatal(err)
	}
	defer lockshiftRoot.Close()
	if err := WriteNeedsRecovery(lockshiftRoot, "s-crlf", "jrn-test", "interrupted after swap"); err != nil {
		t.Fatal(err)
	}
	resumed, err := Rollback(RollbackOptions{RepoRoot: dir, StepID: "s-crlf", Resume: true, Clock: fixedClock})
	if err != nil || !resumed.Resumed {
		t.Fatalf("expected --resume to succeed, got res=%+v err=%v", resumed, err)
	}
	if dirty, _ := HasNeedsRecovery(lockshiftRoot); dirty {
		t.Fatalf("needs-recovery sentinel should be cleared after --resume")
	}

	// Manual edit causes unknown-diverged -> --recover MUST refuse to overwrite.
	_ = new1
	_ = gen
	writeFile(t, dir, "a.conf", "MANUAL_OPERATOR_EDIT\r\n", 0o640)
	if _, err := Rollback(RollbackOptions{RepoRoot: dir, StepID: "s-crlf", Recover: true, Clock: fixedClock}); !errors.Is(err, ErrDivergedFile) {
		t.Fatalf("expected ErrDivergedFile, got %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "a.conf"))
	if string(after) != "MANUAL_OPERATOR_EDIT\r\n" {
		t.Fatalf("--recover clobbered manually edited file!")
	}
}

func TestCrashRecovery_AutoRollbackAndNeedsRecovery(t *testing.T) {
	dir := t.TempDir()
	initGitRepo(t, dir)
	orig1 := "ssl_ecdh_curve X25519;\n"
	orig2 := "Groups = X25519\n"
	writeFile(t, dir, "a_nginx.conf", orig1, 0o644)
	writeFile(t, dir, "b_openssl.cnf", orig2, 0o644)
	gitCommitAll(t, dir, "init")

	// Combine both edits into a 2-file bundle directly for testing partial apply.
	new1 := "ssl_ecdh_curve " + TieredGroups + ";\n"
	new2 := "Groups = " + TieredGroups + "\n"
	fwd := GenerateUnifiedDiff("a_nginx.conf", []byte(orig1), []byte(new1)) +
		GenerateUnifiedDiff("b_openssl.cnf", []byte(orig2), []byte(new2))
	back := GenerateUnifiedDiff("a_nginx.conf", []byte(new1), []byte(orig1)) +
		GenerateUnifiedDiff("b_openssl.cnf", []byte(new2), []byte(orig2))
	writeFile(t, dir, ".lockshift/patches/s-crash/forward.patch", fwd, 0o644)
	writeFile(t, dir, ".lockshift/patches/s-crash/back.patch", back, 0o644)

	// Case 1: fail on file 2 -> auto-rollback restores file 1 cleanly.
	r1, err := Apply(ApplyOptions{
		RepoRoot:       dir,
		StepID:         "s-crash",
		FaultAfterFile: 2,
		Clock:          fixedClock,
	})
	if err == nil || !r1.AutoRolledBack || r1.NeedsRecovery {
		t.Fatalf("expected clean auto-rollback, got res=%+v err=%v", r1, err)
	}
	got1, _ := os.ReadFile(filepath.Join(dir, "a_nginx.conf"))
	if string(got1) != orig1 {
		t.Fatalf("auto-rollback did not restore file 1: %q", got1)
	}

	// Case 2: fail on file 2 AND fail rollback of file 1 -> needs-recovery sentinel blocks apply!
	r2, err := Apply(ApplyOptions{
		RepoRoot:           dir,
		StepID:             "s-crash",
		FaultAfterFile:     2,
		FailRollbackOnFile: 1,
		Clock:              fixedClock,
	})
	if !errors.Is(err, ErrNeedsRecovery) || !r2.NeedsRecovery {
		t.Fatalf("expected ErrNeedsRecovery, got res=%+v err=%v", r2, err)
	}

	// New apply MUST be blocked while needs-recovery exists.
	if _, err := Apply(ApplyOptions{RepoRoot: dir, StepID: "s-crash", Clock: fixedClock}); !errors.Is(err, ErrNeedsRecovery) {
		t.Fatalf("expected new apply blocked by needs-recovery, got %v", err)
	}

	// Idempotent Recover restores exact pre-state and clears sentinel.
	rec1, err := Rollback(RollbackOptions{
		RepoRoot: dir,
		StepID:   "s-crash",
		Recover:  true,
		Clock:    fixedClock,
	})
	if err != nil || !rec1.RestoredMatch {
		t.Fatalf("Recover #1 failed: res=%+v err=%v", rec1, err)
	}
	// Re-running Recover is idempotent (all files already pre-state).
	rec2, err := Rollback(RollbackOptions{
		RepoRoot: dir,
		StepID:   "s-crash",
		Recover:  true,
		Clock:    fixedClock,
	})
	if err != nil || !rec2.RestoredMatch || len(rec2.SkippedFiles) != 2 {
		t.Fatalf("Recover #2 not idempotent: res=%+v err=%v", rec2, err)
	}
	got1After, _ := os.ReadFile(filepath.Join(dir, "a_nginx.conf"))
	got2After, _ := os.ReadFile(filepath.Join(dir, "b_openssl.cnf"))
	if string(got1After) != orig1 || string(got2After) != orig2 {
		t.Fatalf("Recover did not restore exact originals")
	}
}
