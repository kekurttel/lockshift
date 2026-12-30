package rehearse

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
	"time"
)

func fixedClock() time.Time {
	return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
}

func TestHealthyHybridPreferredGo(t *testing.T) {
	ctx := context.Background()
	rep, err := RunRehearsal(ctx, RehearsalRequest{
		ID:     "reh-test-healthy-01",
		StepID: "step-hybrid-prefer",
		Stage:  StagePrefer,
		Baseline: ServerConfig{
			Label:       "baseline-classical",
			GroupMode:   GroupModeClassicalOnly,
			MinVersion:  tls.VersionTLS12,
			MaxVersion:  tls.VersionTLS13,
			CertProfile: CertECDSAP384,
			ChainLength: 2,
		},
		Planned: ServerConfig{
			Label:       "planned-hybrid-preferred",
			GroupMode:   GroupModeHybridPreferred,
			MinVersion:  tls.VersionTLS12,
			MaxVersion:  tls.VersionTLS13,
			CertProfile: CertECDSAP384,
			ChainLength: 2,
		},
		CheckRollback: true,
		SplitDelayMS:  2,
		Clock:         fixedClock,
		ToolVersion:   "0.1.0-test",
	})
	if err != nil {
		t.Fatalf("RunRehearsal failed: %v", err)
	}
	if rep.Verdict != VerdictGo {
		t.Fatalf("expected verdict %q, got %q (stops=%v conds=%v)", VerdictGo, rep.Verdict, rep.StopReasons, rep.Conditions)
	}
	if rep.BaselineVerdict != "classical-only" {
		t.Errorf("expected baseline verdict classical-only, got %q", rep.BaselineVerdict)
	}
	if rep.PlannedVerdict != "hybrid-preferred" {
		t.Errorf("expected planned verdict hybrid-preferred, got %q", rep.PlannedVerdict)
	}
	if !rep.RollbackVerified {
		t.Errorf("expected rollback_verified=true")
	}
	if !rep.SplitHello.AllPassed {
		t.Errorf("expected split_hello.all_passed=true, got %+v", rep.SplitHello)
	}
	if rep.MiddleboxSelfTest == nil || !rep.MiddleboxSelfTest.Passed {
		t.Errorf("expected middlebox_self_test.passed=true, got %+v", rep.MiddleboxSelfTest)
	}
	if rep.ExtraRTTIW10Basis != IW10BasisComputed {
		t.Errorf("expected IW10 basis %q, got %q", IW10BasisComputed, rep.ExtraRTTIW10Basis)
	}
	if rep.UnobservedNotice == "" {
		t.Errorf("expected non-empty unobserved_notice")
	}
	// Verify all required client profiles ran.
	wantProfiles := map[string]bool{
		"modern-hybrid":    false,
		"modern-classical": false,
		"hrr":              false,
		"tls12-ecdhe":      false,
		"tls12-dhe":        false,
		"tls12-rsa":        false,
		"cnsa-hybrid":      false,
		"cnsa-pure":        false,
		"legacy-tls11":     false,
		"draft-kyber-neg":  false,
	}
	for _, c := range rep.PlannedClients {
		if _, ok := wantProfiles[c.Profile]; ok {
			wantProfiles[c.Profile] = true
		}
		if c.ExtraRTTIW10Basis != IW10BasisComputed {
			t.Errorf("profile %s missing IW10 basis %q (got %q)", c.Profile, IW10BasisComputed, c.ExtraRTTIW10Basis)
		}
		if c.Profile == "hrr" && (!c.HRRTriggered || c.NegotiatedGroupID != 4588) {
			t.Errorf("expected hrr profile to trigger HRR to 4588, got hrr=%v group=%d", c.HRRTriggered, c.NegotiatedGroupID)
		}
	}
	for prof, seen := range wantProfiles {
		if !seen {
			t.Errorf("missing required client profile %q", prof)
		}
	}
}

func TestFlatListStage3StopAndStage2Conditions(t *testing.T) {
	ctx := context.Background()
	cfg := ServerConfig{
		Label:       "flat-list",
		GroupMode:   GroupModeHybridSupported,
		MinVersion:  tls.VersionTLS12,
		MaxVersion:  tls.VersionTLS13,
		CertProfile: CertECDSAP384,
		ChainLength: 2,
	}

	// Stage 3 (prefer) -> stop
	repPrefer, err := RunRehearsal(ctx, RehearsalRequest{
		ID:            "reh-flat-prefer",
		Stage:         StagePrefer,
		Baseline:      cfg,
		Planned:       cfg,
		SkipMiddlebox: true,
		SplitDelayMS:  1,
		Clock:         fixedClock,
	})
	if err != nil {
		t.Fatalf("RunRehearsal prefer failed: %v", err)
	}
	if repPrefer.Verdict != VerdictStop {
		t.Fatalf("expected flat list at stage prefer to return %q, got %q (stops=%v conds=%v)",
			VerdictStop, repPrefer.Verdict, repPrefer.StopReasons, repPrefer.Conditions)
	}
	if repPrefer.PlannedVerdict != "hybrid-supported" {
		t.Errorf("expected planned probe verdict hybrid-supported, got %q", repPrefer.PlannedVerdict)
	}

	// Stage 2 (allow) -> go with conditions
	repAllow, err := RunRehearsal(ctx, RehearsalRequest{
		ID:            "reh-flat-allow",
		Stage:         StageAllow,
		Baseline:      cfg,
		Planned:       cfg,
		SkipMiddlebox: true,
		SplitDelayMS:  1,
		Clock:         fixedClock,
	})
	if err != nil {
		t.Fatalf("RunRehearsal allow failed: %v", err)
	}
	if repAllow.Verdict != VerdictGoWithConditions {
		t.Fatalf("expected flat list at stage allow to return %q, got %q (stops=%v conds=%v)",
			VerdictGoWithConditions, repAllow.Verdict, repAllow.StopReasons, repAllow.Conditions)
	}
}

func TestHybridOnlyBreaksClassicalStop(t *testing.T) {
	ctx := context.Background()
	rep, err := RunRehearsal(ctx, RehearsalRequest{
		ID:    "reh-hybrid-only",
		Stage: StageAllow,
		Baseline: ServerConfig{
			Label:       "baseline",
			GroupMode:   GroupModeHybridPreferred,
			CertProfile: CertECDSAP384,
		},
		Planned: ServerConfig{
			Label:       "planned-hybrid-only",
			GroupMode:   GroupModeHybridOnly,
			CertProfile: CertECDSAP384,
		},
		SkipMiddlebox: true,
		SplitDelayMS:  1,
		Clock:         fixedClock,
	})
	if err != nil {
		t.Fatalf("RunRehearsal failed: %v", err)
	}
	if rep.Verdict != VerdictStop {
		t.Fatalf("expected hybrid-only at allow stage to return %q, got %q", VerdictStop, rep.Verdict)
	}
	if rep.PlannedVerdict != "hybrid-only" {
		t.Errorf("expected planned probe verdict hybrid-only, got %q", rep.PlannedVerdict)
	}
	joined := strings.Join(rep.StopReasons, "; ")
	if !strings.Contains(joined, "modern-classical") {
		t.Errorf("expected stop reason mentioning modern-classical, got %q", joined)
	}
}

func TestBrokenSizeBudgetsStop(t *testing.T) {
	ctx := context.Background()
	// Unit checks on exact cookie & SQL formulas matching lab/results/jwt-sizes-go-1.27.5.txt.
	budgets := CheckSizeBudgets(BudgetRequest{
		JWTAlgorithms: []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"},
		SQLColumns: []SQLColumnCheck{
			{Table: "keys", Column: "wrapped_key", Type: "BINARY(256)", WidthBytes: 256},
		},
		IncludeUDPMTU:     true,
		IncludeHardwareQs: true,
	})

	found := map[string]SizeBudget{}
	for _, b := range budgets {
		found[b.Surface+"|"+b.Algorithm] = b
	}

	b44 := found["cookie|ML-DSA-44"]
	if b44.ProjectedBytes != 3579 || b44.Status != BudgetWarn {
		t.Errorf("ML-DSA-44 cookie: got bytes=%d status=%s, want bytes=3579 status=warn", b44.ProjectedBytes, b44.Status)
	}
	b65 := found["cookie|ML-DSA-65"]
	if b65.ProjectedBytes != 4764 || b65.Status != BudgetFail {
		t.Errorf("ML-DSA-65 cookie: got bytes=%d status=%s, want bytes=4764 status=fail", b65.ProjectedBytes, b65.Status)
	}
	b87 := found["cookie|ML-DSA-87"]
	if b87.ProjectedBytes != 6522 || b87.Status != BudgetFail {
		t.Errorf("ML-DSA-87 cookie: got bytes=%d status=%s, want bytes=6522 status=fail", b87.ProjectedBytes, b87.Status)
	}
	sqlKEM := found["sql:keys.wrapped_key|ML-KEM-768 ciphertext"]
	if sqlKEM.ProjectedBytes != 1088 || sqlKEM.Status != BudgetFail {
		t.Errorf("SQL ML-KEM-768: got bytes=%d status=%s, want bytes=1088 status=fail", sqlKEM.ProjectedBytes, sqlKEM.Status)
	}
	sqlDSA := found["sql:keys.wrapped_key|ML-DSA-65 signature"]
	if sqlDSA.ProjectedBytes != 3309 || sqlDSA.Status != BudgetFail {
		t.Errorf("SQL ML-DSA-65: got bytes=%d status=%s, want bytes=3309 status=fail", sqlDSA.ProjectedBytes, sqlDSA.Status)
	}
	if q := found["qr_code|"]; q.Status != BudgetQuestion {
		t.Errorf("expected qr_code status=question, got %s", q.Status)
	}
	if q := found["smartcard_hsm_buffer|"]; q.Status != BudgetQuestion {
		t.Errorf("expected smartcard_hsm_buffer status=question, got %s", q.Status)
	}
	ng := found["nginx.proxy_buffer_size|ML-DSA-87"]
	if ng.Status != BudgetFail {
		t.Errorf("expected nginx.proxy_buffer_size fail for ML-DSA-87 (6522 > 4096), got %+v", ng)
	}
	if ng.LimitSource != "default, not found in repo" {
		t.Errorf("expected default limit_source marking, got %q", ng.LimitSource)
	}

	// End-to-end rehearsal verdict must be stop when oversized cookie + BINARY(256) present.
	rep, err := RunRehearsal(ctx, RehearsalRequest{
		ID:    "reh-budget-stop",
		Stage: StageAllow,
		Baseline: ServerConfig{
			Label:       "baseline",
			GroupMode:   GroupModeHybridPreferred,
			CertProfile: CertECDSAP384,
		},
		Planned: ServerConfig{
			Label:       "planned",
			GroupMode:   GroupModeHybridPreferred,
			CertProfile: CertECDSAP384,
		},
		Budget: BudgetRequest{
			JWTAlgorithms: []string{"ML-DSA-65"},
			SQLColumns: []SQLColumnCheck{
				{Table: "keys", Column: "wrapped_key", Type: "BINARY(256)", WidthBytes: 256},
			},
		},
		SkipMiddlebox: true,
		SplitDelayMS:  1,
		Clock:         fixedClock,
	})
	if err != nil {
		t.Fatalf("RunRehearsal failed: %v", err)
	}
	if rep.Verdict != VerdictStop {
		t.Fatalf("expected verdict %q for broken size budgets, got %q", VerdictStop, rep.Verdict)
	}
}

func TestIW10Calculation(t *testing.T) {
	cases := []struct {
		bytes int
		mss   int
		want  int
	}{
		{840, 1460, 0},
		{14600, 1460, 0},
		{14601, 1460, 1},
		{14919, 1460, 1},
		{43800, 1460, 1},
		{43801, 1460, 2},
	}
	for _, tc := range cases {
		got := ComputeIW10ExtraRTT(tc.bytes, tc.mss)
		if got != tc.want {
			t.Errorf("ComputeIW10ExtraRTT(%d, %d) = %d, want %d", tc.bytes, tc.mss, got, tc.want)
		}
	}
}

func TestNegativeProfilesAcceptedStop(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		cfg  ServerConfig
		want string
	}{
		{
			name: "legacy-tls11",
			cfg:  ServerConfig{GroupMode: GroupModeHybridPreferred, AllowTLS11: true, CertProfile: CertECDSAP384},
			want: "TLS 1.1",
		},
		{
			name: "draft-kyber",
			cfg:  ServerConfig{GroupMode: GroupModeHybridPreferred, AcceptDraft: true, CertProfile: CertECDSAP384},
			want: "25497",
		},
		{
			name: "mlkem512",
			cfg:  ServerConfig{GroupMode: GroupModeHybridPreferred, Accept512: true, CertProfile: CertECDSAP384},
			want: "MLKEM512",
		},
		{
			name: "tls12-rsa-disallowed",
			cfg:  ServerConfig{GroupMode: GroupModeHybridPreferred, AllowRSAKT: true, CertProfile: CertRSA2048},
			want: "NET-TLS-RSAKT",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := RunRehearsal(ctx, RehearsalRequest{
				ID:            "reh-neg-" + tc.name,
				Stage:         StagePrefer,
				Baseline:      ServerConfig{GroupMode: GroupModeHybridPreferred, CertProfile: CertECDSAP384},
				Planned:       tc.cfg,
				DisallowRSAKT: tc.name == "tls12-rsa-disallowed",
				SkipMiddlebox: true,
				SplitDelayMS:  1,
				Clock:         fixedClock,
			})
			if err != nil {
				t.Fatalf("RunRehearsal failed: %v", err)
			}
			if rep.Verdict != VerdictStop {
				t.Fatalf("expected verdict %q for %s, got %q (stops=%v)", VerdictStop, tc.name, rep.Verdict, rep.StopReasons)
			}
			joined := strings.Join(rep.StopReasons, "; ")
			if !strings.Contains(joined, tc.want) {
				t.Errorf("expected stop reasons to contain %q, got %q", tc.want, joined)
			}
		})
	}
}

func TestMLDSACertChainHandshakes(t *testing.T) {
	ctx := context.Background()
	profiles := []CertProfile{CertMLDSA44, CertMLDSA65, CertMLDSA87, CertP384MLDSA65}
	for _, cp := range profiles {
		t.Run(string(cp), func(t *testing.T) {
			srv, err := StartLoopbackServer(ServerConfig{
				Label:       string(cp),
				GroupMode:   GroupModeHybridPreferred,
				MinVersion:  tls.VersionTLS13,
				MaxVersion:  tls.VersionTLS13,
				CertProfile: cp,
				ChainLength: 2,
			})
			if err != nil {
				t.Fatalf("StartLoopbackServer(%s) failed: %v", cp, err)
			}
			defer srv.Close()

			res := runGoTLSClient(ctx, srv, "modern-hybrid", tls.VersionTLS13, tls.VersionTLS13,
				[]uint16{4588, 29, 23}, nil, DefaultMSSBytes)
			if res.Result != "ok" {
				t.Fatalf("%s handshake failed: %+v", cp, res)
			}
			if res.NegotiatedGroupID != 4588 {
				t.Errorf("%s expected X25519MLKEM768 (4588), got %d (%s)", cp, res.NegotiatedGroupID, res.NegotiatedGroup)
			}
			if cp == CertMLDSA87 {
				extra := ComputeIW10ExtraRTT(srv.Chain.TotalDERBytes, DefaultMSSBytes)
				if extra < 1 {
					t.Errorf("expected ML-DSA-87 chain (%d B) to exceed IW10 (14,600 B)", srv.Chain.TotalDERBytes)
				}
			}
			t.Logf("%s: leafDER=%d totalChainDER=%d bytesRecv=%d extraRTT=%d (%s)",
				cp, srv.Chain.LeafDERBytes, srv.Chain.TotalDERBytes, res.BytesReceived, res.ExtraRTTIW10Computed, res.ExtraRTTIW10Basis)
		})
	}
}

func TestSplitClientHelloAndMiddleboxSelfTests(t *testing.T) {
	ctx := context.Background()
	srv, err := StartLoopbackServer(ServerConfig{
		Label:       "split-target",
		GroupMode:   GroupModeHybridPreferred,
		CertProfile: CertECDSAP384,
		ChainLength: 2,
	})
	if err != nil {
		t.Fatalf("StartLoopbackServer failed: %v", err)
	}
	defer srv.Close()

	split := RunSplitClientHelloTests(ctx, srv, []int{1, 100, 1200}, 2*time.Millisecond)
	if !split.AllPassed {
		t.Fatalf("expected all split ClientHello cuts to pass, got %+v", split)
	}

	mb, err := RunMiddleboxSelfTests(ctx)
	if err != nil {
		t.Fatalf("RunMiddleboxSelfTests failed: %v", err)
	}
	if mb.DropLargeHelloClassifiedAs != "size-intolerant" {
		t.Fatalf("drop-large-hello MUST classify as size-intolerant (never classical-only), got %q", mb.DropLargeHelloClassifiedAs)
	}
	if mb.RSTLargeHelloClassifiedAs != "size-intolerant" {
		t.Fatalf("rst-large-hello expected size-intolerant, got %q", mb.RSTLargeHelloClassifiedAs)
	}
	if mb.LBAlternatingClassifiedAs != "mixed" {
		t.Fatalf("lb-alternating expected mixed, got %q", mb.LBAlternatingClassifiedAs)
	}
	if !mb.Passed {
		t.Fatalf("expected middlebox self-tests passed=true, got %+v", mb)
	}
}

func TestSpeedBenchmarkSmoke(t *testing.T) {
	rep, err := RunSpeedBenchmark(SpeedOptions{
		WarmupOps:  2,
		Iterations: 10,
		Clock:      fixedClock,
	})
	if err != nil {
		t.Fatalf("RunSpeedBenchmark failed: %v", err)
	}
	if rep.Machine.OS != runtime.GOOS || rep.Machine.Arch != runtime.GOARCH || rep.Machine.NumCPU != runtime.NumCPU() {
		t.Errorf("unexpected machine tuple: %+v", rep.Machine)
	}
	if rep.Machine.GoVersion == "" || rep.Machine.Timestamp == "" {
		t.Errorf("missing GoVersion or Timestamp in machine tuple: %+v", rep.Machine)
	}
	if len(rep.Ops) < 20 {
		t.Errorf("expected >= 20 op timings, got %d", len(rep.Ops))
	}
	if len(rep.Handshakes) != 3 {
		t.Errorf("expected 3 TLS 1.3 handshake benchmarks, got %d", len(rep.Handshakes))
	}
}

func TestDeterministicJSONAndTelemetrySnippets(t *testing.T) {
	// Verify telemetry snippets contain all honest caveats & required formats.
	snips := TelemetrySnippets()
	byServer := map[string]TelemetrySnippet{}
	for _, s := range snips {
		byServer[s.Server] = s
	}
	if !strings.Contains(byServer["nginx"].AggregateSh, "0x11ec") || !strings.Contains(byServer["nginx"].Snippet, "tls_pqc") {
		t.Errorf("nginx snippet missing tls_pqc or 0x11ec note: %+v", byServer["nginx"])
	}
	if !strings.Contains(byServer["haproxy"].Snippet, "%[ssl_fc_curve]") {
		t.Errorf("haproxy snippet missing %%[ssl_fc_curve]: %+v", byServer["haproxy"])
	}
	if !strings.Contains(byServer["apache"].Snippet, "does NOT expose") {
		t.Errorf("apache snippet missing honest mod_ssl limitation: %+v", byServer["apache"])
	}
	if !strings.Contains(byServer["envoy"].Notes, "ssl.connection_error") || !strings.Contains(byServer["envoy"].Snippet, "do NOT log %DOWNSTREAM_TLS_SESSION_ID%") {
		t.Errorf("envoy snippet missing stats or session ID safety note: %+v", byServer["envoy"])
	}

	// Deterministic JSON serialization.
	sample := &RehearsalReport{
		SchemaVersion:     "1.0.0",
		ID:                "reh-det-01",
		StepID:            "step-1",
		Stage:             StagePrefer,
		Timestamp:         fixedClock().Format(time.RFC3339),
		ToolVersion:       "0.1.0",
		GoVersion:         runtime.Version(),
		Verdict:           VerdictGo,
		BaselineClients:   []ClientResult{{Profile: "modern-hybrid", Result: "ok", ExtraRTTIW10Basis: IW10BasisComputed}},
		PlannedClients:    []ClientResult{{Profile: "modern-hybrid", Result: "ok", ExtraRTTIW10Basis: IW10BasisComputed}},
		ExtraRTTIW10Basis: IW10BasisComputed,
		SplitHello:        SplitHelloResult{CutsBytes: []int{1, 100, 1200}, CH2AndServerFlight: true, AllPassed: true},
		SizeBudgets:       CheckSizeBudgets(BudgetRequest{JWTAlgorithms: []string{"ML-DSA-44"}}),
		RollbackVerified:  true,
		TelemetrySnippets: snips,
		UnobservedNotice:  UnobservedClientCaveat,
	}
	b1, err := json.Marshal(sample)
	if err != nil {
		t.Fatalf("marshal 1 failed: %v", err)
	}
	b2, err := json.Marshal(sample)
	if err != nil {
		t.Fatalf("marshal 2 failed: %v", err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("JSON serialization not deterministic")
	}
}
