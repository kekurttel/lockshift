package plan

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/risk"
)

func fixedClock(iso string) model.Clock {
	t, _ := time.Parse("2006-01-02", iso)
	return func() time.Time { return t.UTC() }
}

func intPtr(v int) *int       { return &v }
func strPtr(v string) *string { return &v }

func indexOfStep(steps []model.Step, pred func(model.Step) bool) int {
	for i, s := range steps {
		if pred(s) {
			return i
		}
	}
	return -1
}

func TestBuildWavesAndDependencyOrdering(t *testing.T) {
	kdb, err := kb.Default()
	if err != nil {
		t.Fatal(err)
	}
	ws := &model.Workspace{
		SchemaVersion: model.SchemaVersion,
		Workspace: model.WorkspaceMeta{
			ID:       "ws-plan",
			Name:     "acme-payments",
			Path:     model.PathCompany,
			Profiles: []string{"baseline-nist"},
		},
		Systems: []model.System{
			{ID: "billing", Name: "Billing", Owner: "alice", Tier: "critical", Exposure: "internet"},
			{ID: "edge", Name: "Edge", Owner: "bob", Tier: "important", Exposure: "internet"},
			{ID: "fw", Name: "Firmware", Owner: "carol", Tier: "critical", Exposure: "offline"},
		},
	}
	inv := &model.Inventory{
		SchemaVersion: model.SchemaVersion,
		WorkspaceID:   "ws-plan",
		Assets: []model.Asset{
			// Envelope re-wrap + SQL column widen (must order widen BEFORE re-wrap!)
			{
				ID: "env-rewrap", System: "billing", Kind: model.KindPublicKeyEncryption, Use: model.UseDataEncryption,
				Role: model.RoleWrap, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-2048-OAEP", Bits: intPtr(2048), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalOK, State: model.StateOpen,
				Sources: []model.SourceRecord{{Source: model.SourceCode, RuleID: "GO-RSA-ENC", Evidence: "OAEP", Confidence: model.ConfidenceHigh}},
			},
			{
				ID: "sql-col", System: "billing", Kind: model.KindPublicKeyEncryption, Use: model.UseDataEncryption,
				Role: model.RoleWrap, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "RSA", Name: "BINARY(256)", Bits: intPtr(2048), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalOK, State: model.StateOpen,
				Sources: []model.SourceRecord{{Source: model.SourceSQL, RuleID: "SQL-WRAPPED", Evidence: "BINARY(256)", Confidence: model.ConfidenceHigh}},
			},
			// Sign + Verify firmware (must order verify BEFORE sign!)
			{
				ID: "fw-sign", System: "fw", Kind: model.KindSignature, Use: model.UseCodeSigning,
				Role: model.RoleSign, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-3072", Bits: intPtr(3072), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalOK, State: model.StateOpen,
				Sources: []model.SourceRecord{{Source: model.SourceCode, RuleID: "SH-SIGN", Evidence: "sign", Confidence: model.ConfidenceHigh}},
			},
			{
				ID: "fw-verify", System: "fw", Kind: model.KindSignature, Use: model.UseCodeSigning,
				Role: model.RoleVerify, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-3072", Bits: intPtr(3072), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalOK, State: model.StateOpen,
				Sources: []model.SourceRecord{{Source: model.SourceCode, RuleID: "SH-SIGN", Evidence: "verify", Confidence: model.ConfidenceHigh}},
			},
			// Public P-256 CA swap + nginx hybrid TLS (must order CA swap BEFORE nginx!)
			{
				ID: "edge-ca", System: "edge", Kind: model.KindCertificate, Use: model.UseTransportAuth,
				Role: model.RoleVerify, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "ECDSA", Name: "ECDSA P-256", Curve: strPtr("P-256"), Bits: intPtr(256), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalWarned, State: model.StateOpen,
				OperationalDeadline: &model.OperationalDeadline{
					Date: "2027-03-15", Kind: "p256-ca-distrust", Scope: "public-pki",
					Vendor: "Google Chrome", Status: "upcoming", SourceURL: "https://blog.google/security/keeping-https-connections-safe-in-chrome/",
				},
				Sources: []model.SourceRecord{{Source: model.SourceCert, RuleID: "CERT-P256-CA", Evidence: "P-256 CA", Confidence: model.ConfidenceHigh}},
			},
			{
				ID: "edge-nginx", System: "edge", Kind: model.KindKeyExchange, Use: model.UseTransportKEX,
				Role: model.RoleAgree, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "XDH", Name: "X25519", Curve: strPtr("X25519"), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalWarned, State: model.StateOpen,
				Sources: []model.SourceRecord{{Source: model.SourceConfig, RuleID: "CFG-NGINX", Evidence: "X25519", Confidence: model.ConfidenceHigh}},
			},
		},
	}

	rep, err := risk.Evaluate(inv, ws, kdb, risk.Options{Clock: fixedClock("2026-12-26")})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Build(rep, ws, nil, kdb, Options{Clock: fixedClock("2026-12-26")})
	if err != nil {
		t.Fatal(err)
	}

	// Verify all step IDs and recipe IDs are valid slugs and exist in KB.
	for _, st := range res.Plan.Steps {
		if err := model.ValidateSlug("step.id", st.ID); err != nil {
			t.Errorf("invalid step id %q: %v", st.ID, err)
		}
		if _, ok := kdb.Recipe(st.Recipe); !ok {
			t.Errorf("step %q uses unknown recipe %q", st.ID, st.Recipe)
		}
		if !strings.Contains(st.Gate, "rehearsal") {
			t.Errorf("company workspace step %q missing rehearsal gate: %q", st.ID, st.Gate)
		}
	}

	// Verify SQL widen BEFORE envelope re-wrap.
	widenIdx := indexOfStep(res.Plan.Steps, func(s model.Step) bool { return strings.Contains(s.ID, "schema-widen") })
	rewrapIdx := indexOfStep(res.Plan.Steps, func(s model.Step) bool {
		return (s.Recipe == "data-envelope-rewrap" || s.Recipe == "go-app-mlkem-hpke") && !strings.Contains(s.ID, "schema-widen")
	})
	if widenIdx < 0 || rewrapIdx < 0 || widenIdx >= rewrapIdx {
		t.Fatalf("expected SQL widen (%d) before envelope re-wrap (%d); steps=%+v", widenIdx, rewrapIdx, res.Plan.Steps)
	}

	// Verify verify BEFORE sign.
	verIdx := indexOfStep(res.Plan.Steps, func(s model.Step) bool { return strings.HasSuffix(s.ID, "-verify") })
	sigIdx := indexOfStep(res.Plan.Steps, func(s model.Step) bool { return strings.HasSuffix(s.ID, "-sign") })
	if verIdx < 0 || sigIdx < 0 || verIdx >= sigIdx {
		t.Fatalf("expected verify (%d) before sign (%d)", verIdx, sigIdx)
	}

	// Verify P-256 CA swap (wave 1) BEFORE nginx TLS step.
	caIdx := indexOfStep(res.Plan.Steps, func(s model.Step) bool { return s.Recipe == "pki-exit-p256-ca" })
	ngIdx := indexOfStep(res.Plan.Steps, func(s model.Step) bool { return s.Recipe == "nginx-tls-hybrid" })
	if caIdx < 0 || ngIdx < 0 || caIdx >= ngIdx || res.Plan.Steps[caIdx].Wave != 1 {
		t.Fatalf("expected P-256 CA swap wave 1 (%d) before nginx (%d)", caIdx, ngIdx)
	}

	// Check Markdown & GitHub issue drafts formatting (EN & TR).
	mdEN := FormatMarkdown(res, "en")
	mdTR := FormatMarkdown(res, "tr")
	issues := FormatIssuesMarkdown(res, "en")
	if !strings.Contains(mdEN, "## Waves and Steps") || !strings.Contains(mdTR, "## Dalgalar ve Adımlar") {
		t.Errorf("markdown missing waves header")
	}
	if !strings.Contains(issues, "lockshift rehearse") || !strings.Contains(issues, "Checklist") {
		t.Errorf("issues markdown missing checklist")
	}
}

func TestExpiredExceptionReopening_SelfApproval_OverdueVendor(t *testing.T) {
	kdb, err := kb.Default()
	if err != nil {
		t.Fatal(err)
	}
	ws := &model.Workspace{
		SchemaVersion: model.SchemaVersion,
		Workspace:     model.WorkspaceMeta{ID: "ws-gov", Name: "gov", Path: model.PathCompany, Profiles: []string{"baseline-nist"}},
		Systems: []model.System{
			{ID: "crit-svc", Name: "CriticalSvc", Owner: "alice", Tier: "critical", Exposure: "internet"},
		},
		Vendors: []model.Vendor{
			{ID: "hsm-vendor", Name: "ACME HSM", Product: "VaultX", Status: "contacted", AskedAt: "2026-11-01", Due: "2026-12-01"},
			{ID: "ok-vendor", Name: "OK Corp", Product: "LibY", Status: "contacted", AskedAt: "2026-12-10", Due: "2027-01-10"},
		},
	}
	inv := &model.Inventory{
		SchemaVersion: model.SchemaVersion,
		Assets: []model.Asset{
			{
				ID: "exp-asset", System: "crit-svc", Kind: model.KindKeyExchange, Use: model.UseTransportKEX,
				Role: model.RoleAgree, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-2048", Bits: intPtr(2048), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalOK, State: model.StateExcepted,
				Sources: []model.SourceRecord{{Source: model.SourceConfig, RuleID: "CFG-NGINX", Evidence: "rsa", Confidence: model.ConfidenceHigh}},
			},
		},
	}
	exc := &model.ExceptionsFile{
		SchemaVersion: model.SchemaVersion,
		Exceptions: []model.Exception{
			{
				ID: "exc-expired-1", AssetID: "exp-asset", System: "crit-svc",
				Owner: "alice", ApprovedBy: "alice", ApprovedAt: "2025-12-01", Until: "2026-12-01",
				SelfApproved: true, RuleID: "CFG-NGINX", Reason: "legacy", ApprovalRef: "pr#1", State: model.ExceptionActive,
			},
		},
	}

	// Simulate existing plan where step was previously marked excepted.
	existing := []byte(`schema_version: "1.0.0"
steps:
  - id: crit-svc-nginx-tls-hybrid
    title: old
    recipe: nginx-tls-hybrid
    assets:
      - exp-asset
    wave: 2
    state: excepted
    version: 1
`)
	rep, err := risk.Evaluate(inv, ws, kdb, risk.Options{Clock: fixedClock("2026-12-26")})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Build(rep, ws, exc, kdb, Options{
		Clock:        fixedClock("2026-12-26"),
		ExistingPlan: existing,
		ApprovalRecords: []ApprovalRecord{
			{StepID: "crit-svc-nginx-tls-hybrid", System: "crit-svc", Owner: "alice", ApprovedBy: "bob", AppliedBy: "bob"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Expired exception MUST reopen step from excepted -> todo.
	if len(res.Plan.Steps) != 1 || res.Plan.Steps[0].State != model.StepTodo {
		t.Fatalf("expected reopened step state=todo, got %+v", res.Plan.Steps)
	}
	if len(res.ExceptionAlerts) != 1 || !res.ExceptionAlerts[0].Reopened || res.ExceptionAlerts[0].Status != model.ExceptionExpired {
		t.Fatalf("expected expired reopened exception alert, got %+v", res.ExceptionAlerts)
	}

	// Self-approval on critical system + SoD overlap (approved_by == applied_by) MUST both be flagged.
	if len(res.ApprovalFlags) < 2 {
		t.Fatalf("expected self-approval + SoD flags, got %+v", res.ApprovalFlags)
	}
	// Overdue vendor MUST be flagged; on-time vendor MUST NOT be flagged.
	if len(res.VendorAlerts) != 1 || res.VendorAlerts[0].VendorID != "hsm-vendor" || !res.VendorAlerts[0].Overdue {
		t.Fatalf("expected only hsm-vendor overdue alert, got %+v", res.VendorAlerts)
	}
}

func TestYAMLPreservationRoundTrip(t *testing.T) {
	kdb, err := kb.Default()
	if err != nil {
		t.Fatal(err)
	}
	existing := []byte(`# Top-level team comment
schema_version: "1.0.0"
steps:
  - id: edge-nginx-tls-hybrid
    title: old title
    recipe: nginx-tls-hybrid
    assets:
      - a1
    wave: 3
    owner: alice.chen # hand-edited owner
    due: "2027-02-15"
    notes: "Coordinate with CDN team during maintenance window"
    custom_team_field: keep-me
    state: todo
    version: 1
`)
	ws := &model.Workspace{
		SchemaVersion: model.SchemaVersion,
		Workspace:     model.WorkspaceMeta{ID: "ws-yaml", Name: "yaml-test", Path: model.PathSolo, Profiles: []string{"baseline-nist"}},
		Systems:       []model.System{{ID: "edge", Owner: "default-bot", Tier: "important", Exposure: "internet"}},
	}
	inv := &model.Inventory{
		SchemaVersion: model.SchemaVersion,
		Assets: []model.Asset{{
			ID: "a1", System: "edge", Kind: model.KindKeyExchange, Use: model.UseTransportKEX,
			Role: model.RoleAgree, Scope: model.ScopeProd,
			Algorithm: model.Algorithm{Family: "XDH", Name: "X25519", Curve: strPtr("X25519"), Params: "resolved"},
			Quantum:   model.QuantumBroken, Classical: model.ClassicalWarned, State: model.StateOpen,
			Sources: []model.SourceRecord{{Source: model.SourceConfig, RuleID: "CFG-NGINX", Evidence: "X25519", Confidence: model.ConfidenceHigh}},
		}},
	}
	rep, err := risk.Evaluate(inv, ws, kdb, risk.Options{Clock: fixedClock("2026-12-26")})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Build(rep, ws, nil, kdb, Options{Clock: fixedClock("2026-12-26"), ExistingPlan: existing})
	if err != nil {
		t.Fatal(err)
	}

	tmp := filepath.Join(t.TempDir(), "plan.yaml")
	if err := SaveYAMLPreserving(tmp, existing, res); err != nil {
		t.Fatalf("save yaml: %v", err)
	}
	outBytes, err := os.ReadFile(tmp)
	if err != nil {
		t.Fatal(err)
	}
	out := string(outBytes)

	for _, want := range []string{
		"# Top-level team comment",
		"# hand-edited owner",
		"owner: alice.chen",
		`due: "2027-02-15"`,
		"Coordinate with CDN team during maintenance window",
		"custom_team_field: keep-me",
		"wave: 2",
		"version: 2",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("round-tripped YAML missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "default-bot") {
		t.Errorf("hand-edited owner was overwritten by system default:\n%s", out)
	}
}

func TestPathSpecificGatesAndNoTimeNow(t *testing.T) {
	kdb, err := kb.Default()
	if err != nil {
		t.Fatal(err)
	}
	rep := &risk.Report{
		SchemaVersion: model.SchemaVersion,
		AsOf:          "2026-12-26",
		Items: []risk.Item{{
			AssetID: "a1", System: "app", Use: model.UseTransportKEX, Role: model.RoleAgree,
			Algorithm: model.Algorithm{Family: "XDH", Name: "X25519"},
			Lane:      risk.LaneQuantumReadLater, Band: risk.BandNext, Tier: "normal",
			RuleIDs: []string{"CFG-NGINX"},
		}},
	}
	for _, tc := range []struct {
		path model.PathKind
		want string
	}{
		{model.PathSolo, "explicit yes"},
		{model.PathCommunity, "PR review"},
		{model.PathCompany, "approval -> apply"},
	} {
		ws := &model.Workspace{SchemaVersion: model.SchemaVersion, Workspace: model.WorkspaceMeta{Path: tc.path}}
		res, err := Build(rep, ws, nil, kdb, Options{AsOf: "2026-12-26"})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(res.Plan.Steps[0].Gate, tc.want) {
			t.Errorf("path %s gate = %q, want %q", tc.path, res.Plan.Steps[0].Gate, tc.want)
		}
	}

	files, _ := filepath.Glob("*.go")
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		node, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(node, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "time" && sel.Sel.Name == "Now" {
				t.Errorf("%s contains forbidden time.Now() call at %s", f, fset.Position(call.Pos()))
			}
			return true
		})
	}
}
