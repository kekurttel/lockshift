package rehearse

import (
	"context"
	"crypto/tls"
	"strings"
	"testing"
)

func TestApplyGroupConfig(t *testing.T) {
	for _, tc := range []struct {
		name, file, text string
		want             GroupMode
		found            bool
	}{
		{"nginx tiered", "nginx.conf", "server {\n  ssl_ecdh_curve X25519MLKEM768/X25519:secp256r1;\n}", GroupModeHybridPreferred, true},
		{"nginx flat", "nginx.conf", "server { ssl_ecdh_curve X25519MLKEM768:X25519; }", GroupModeHybridSupported, true},
		{"nginx hybrid below classical", "nginx.conf", "ssl_ecdh_curve X25519/X25519MLKEM768;", GroupModeHybridSupported, true},
		{"nginx classical", "nginx.conf", "ssl_ecdh_curve X25519:prime256v1;", GroupModeClassicalOnly, true},
		{"nginx commented out", "nginx.conf", "# ssl_ecdh_curve X25519;", GroupModeHybridPreferred, false},
		{"nginx hybrid only", "nginx.conf", "ssl_ecdh_curve X25519MLKEM768;", GroupModeHybridOnly, true},
		{"cnsa hybrid", "nginx.conf", "ssl_ecdh_curve SecP384r1MLKEM1024;", GroupModeCNSAHybrid, true},
		{"cnsa pure", "nginx.conf", "ssl_ecdh_curve MLKEM1024;", GroupModeCNSAPure, true},
		{"haproxy flat", "haproxy.cfg", "global\n  ssl-default-bind-curves X25519MLKEM768:X25519\n", GroupModeHybridSupported, true},
		{"haproxy bind line", "haproxy.cfg", "frontend a\n  bind :443 ssl crt x.pem curves X25519\n", GroupModeClassicalOnly, true},
		{"apache", "ssl.conf", "SSLOpenSSLConfCmd Groups X25519MLKEM768/X25519", GroupModeHybridPreferred, true},
		{"postgres 18", "postgresql.conf", "ssl_ecdh_curve = 'prime256v1'\nssl_groups = 'X25519MLKEM768/X25519:prime256v1'\n", GroupModeHybridPreferred, true},
		{"postgres old", "postgresql.conf", "ssl_ecdh_curve = 'prime256v1'\n", GroupModeClassicalOnly, true},
		{"openssl.cnf", "openssl.cnf", "[system_default_sect]\nGroups = X25519MLKEM768 / X25519\n", GroupModeHybridPreferred, true},
		{"openssl DEFAULT depends on version", "openssl.cnf", "Groups = DEFAULT\n", GroupModeHybridPreferred, false},
		{"postfix", "main.cf", "tls_eecdh_auto_curves = X25519 prime256v1\n", GroupModeClassicalOnly, true},
		{"node", "server.js", "tls.createServer({ ecdhCurve: 'X25519' })", GroupModeClassicalOnly, true},
		{"go list", "main.go", "&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}}", GroupModeHybridPreferred, true},
		{"go.mod old", "go.mod", "module a\n\ngo 1.23\n", GroupModeClassicalOnly, true},
		{"go.mod new", "go.mod", "module a\n\ngo 1.24.0\n", GroupModeHybridPreferred, true},
		{"go.mod switched off", "go.mod", "module a\n\ngo 1.25\n\ngodebug tlsmlkem=0\n", GroupModeClassicalOnly, true},
		{"nothing", "app.conf", "listen 80;", GroupModeHybridPreferred, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := ServerConfig{GroupMode: GroupModeHybridPreferred}
			ApplyGroupConfig(&cfg, tc.text, "etc/"+tc.file)
			if cfg.GroupMode != tc.want || (cfg.GroupSource != "") != tc.found {
				t.Errorf("got %q (source %q), want %q (found %v)", cfg.GroupMode, cfg.GroupSource, tc.want, tc.found)
			}
		})
	}
	// Two servers in one step: the weaker one decides, in either order.
	for _, order := range [][2]string{{"X25519", "X25519MLKEM768/X25519"}, {"X25519MLKEM768/X25519", "X25519"}} {
		cfg := ServerConfig{}
		ApplyGroupConfig(&cfg, "ssl_ecdh_curve "+order[0]+";", "a.conf")
		ApplyGroupConfig(&cfg, "ssl_ecdh_curve "+order[1]+";", "b.conf")
		if cfg.GroupMode != GroupModeClassicalOnly {
			t.Errorf("%v: got %q", order, cfg.GroupMode)
		}
	}
}

func rehearsal(t *testing.T, planned ServerConfig, mod func(*RehearsalRequest)) *RehearsalReport {
	t.Helper()
	planned.MinVersion, planned.MaxVersion = tls.VersionTLS12, tls.VersionTLS13
	req := RehearsalRequest{
		Stage:    StageAllow,
		Baseline: ServerConfig{GroupMode: GroupModeClassicalOnly, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13},
		Planned:  planned, CheckRollback: true, SkipMiddlebox: true,
	}
	if mod != nil {
		mod(&req)
	}
	rep, err := RunRehearsal(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestVerdictNeedsHybridOnTheWire(t *testing.T) {
	rep := rehearsal(t, ServerConfig{GroupMode: GroupModeClassicalOnly, GroupSource: "ssl_ecdh_curve in nginx.conf"}, nil)
	if rep.Verdict != VerdictStop || !strings.Contains(strings.Join(rep.StopReasons, " "), "hybrid is not on") {
		t.Fatalf("a classical-only configuration got %q %v", rep.Verdict, rep.StopReasons)
	}
	rep = rehearsal(t, ServerConfig{GroupMode: GroupModeClassicalOnly}, func(r *RehearsalRequest) { r.Stage = StageObserve })
	if rep.Verdict == VerdictStop {
		t.Fatalf("stage observe changes nothing yet and must not stop: %v", rep.StopReasons)
	}
}

func TestVerdictNamesWhatTheLabDidNotTest(t *testing.T) {
	target := ServerConfig{GroupMode: GroupModeHybridPreferred}
	rep := rehearsal(t, target, func(r *RehearsalRequest) { r.Recipe = "ssh-kex-hybrid" })
	if rep.Verdict != VerdictGoWithConditions || !strings.Contains(rep.Conditions[0], "SSH was not rehearsed") {
		t.Errorf("SSH step: %q %v", rep.Verdict, rep.Conditions)
	}
	rep = rehearsal(t, target, func(r *RehearsalRequest) { r.Recipe = "nginx-tls-hybrid" })
	if rep.Verdict != VerdictGoWithConditions || !strings.Contains(rep.Conditions[0], "not yours") {
		t.Errorf("assumed groups: %q %v", rep.Verdict, rep.Conditions)
	}
	target.GroupSource = "ssl_ecdh_curve in nginx.conf"
	rep = rehearsal(t, target, func(r *RehearsalRequest) { r.Recipe, r.BackPatch = "nginx-tls-hybrid", BackPatchRestores })
	if rep.Verdict != VerdictGo {
		t.Errorf("read configuration: %q %v %v", rep.Verdict, rep.StopReasons, rep.Conditions)
	}
	rep = rehearsal(t, target, func(r *RehearsalRequest) { r.BackPatch = BackPatchFails })
	if rep.Verdict != VerdictStop || rep.RollbackVerified {
		t.Errorf("broken back.patch: %q verified=%v", rep.Verdict, rep.RollbackVerified)
	}
	for _, c := range rep.PlannedClients {
		if strings.HasSuffix(c.Profile, "-neg") && (c.Expected != "reject" || c.Result != "fail") {
			t.Errorf("%s: expected=%q result=%q", c.Profile, c.Expected, c.Result)
		}
	}
}
