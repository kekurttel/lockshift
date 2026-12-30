package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kekurttel/lockshift/internal/model"
)

// nginx built on an OpenSSL 3.0 image does not start with a hybrid group, so fix must not write it.
func TestFix_HoldsBackAPatchThatWouldStopTheServer(t *testing.T) {
	for _, tc := range []struct {
		image string
		held  bool
	}{{"nginx:1.27-bookworm", true}, {"nginx:1.29-trixie", false}} {
		dir := t.TempDir()
		conf := "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519:prime256v1;\n    ssl_certificate /etc/tls/a.crt;\n}\n"
		for name, body := range map[string]string{"nginx.conf": conf, "Dockerfile": "FROM " + tc.image + "\nCOPY nginx.conf /etc/nginx/conf.d/default.conf\n"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		var out, errOut strings.Builder
		for _, args := range [][]string{{"scan"}, {"plan"}, {"fix", "default-nginx-tls-hybrid", "--stage", "prefer"}} {
			if code := run(append(args, "--workspace", dir), &out, &errOut); code != ExitOK {
				t.Fatalf("%v: exit %d: %s", args, code, errOut.String())
			}
		}
		patch, err := os.ReadFile(filepath.Join(dir, ".lockshift", "patches", "default-nginx-tls-hybrid", "forward.patch"))
		if err != nil {
			t.Fatal(err)
		}
		if got := len(patch) == 0; got != tc.held {
			t.Fatalf("%s: held=%v, want %v\n%s", tc.image, got, tc.held, errOut.String())
		}
		_, step, err := findPlanStep(dir, "default-nginx-tls-hybrid")
		if err != nil {
			t.Fatal(err)
		}
		if tc.held && (step.State != model.StepTodo || !strings.Contains(errOut.String(), "NOT PATCHED")) {
			t.Fatalf("held step: state %s, output %s", step.State, errOut.String())
		}
	}
}
