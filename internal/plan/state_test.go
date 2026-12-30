package plan

import (
	"strings"
	"testing"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/risk"
)

const today = "2026-12-26"

func nginxAsset(id string) model.Asset {
	return model.Asset{
		ID: id, System: "edge", Kind: model.KindKeyExchange, Use: model.UseTransportKEX, Role: model.RoleAgree, Scope: model.ScopeProd,
		Algorithm: model.Algorithm{Family: "XDH", Name: "X25519", Curve: strPtr("X25519"), Params: "resolved"},
		Quantum:   model.QuantumBroken, Classical: model.ClassicalWarned, State: model.StateOpen,
		Locator: model.Locator{File: id + "/nginx.conf"},
		Sources: []model.SourceRecord{{Source: model.SourceConfig, RuleID: "CFG-NGINX-GROUPS-OFF", Confidence: model.ConfidenceHigh}},
	}
}

func buildPlan(t *testing.T, existing string, exc []model.Exception, assets ...model.Asset) *Result {
	t.Helper()
	kdb, err := kb.Default()
	if err != nil {
		t.Fatal(err)
	}
	ws := &model.Workspace{
		SchemaVersion: model.SchemaVersion,
		Workspace:     model.WorkspaceMeta{ID: "ws", Path: model.PathSolo, Profiles: []string{"baseline-nist"}},
		Systems:       []model.System{{ID: "edge", Owner: "team", Tier: "important", Exposure: "internet"}},
	}
	rep, err := risk.Evaluate(&model.Inventory{SchemaVersion: model.SchemaVersion, Assets: assets}, ws, kdb, risk.Options{AsOf: today})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Build(rep, ws, &model.ExceptionsFile{Exceptions: exc}, kdb, Options{AsOf: today, ExistingPlan: []byte(existing)})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func exception(id, asset, approved, until string, state model.ExceptionState) model.Exception {
	return model.Exception{ID: id, AssetID: asset, System: "edge", Owner: "a", ApprovedBy: "b", ApprovedAt: approved, Until: until, State: state}
}

func existingStep(state, assets, extra string) string {
	return "schema_version: \"1.0.0\"\nsteps:\n  - id: edge-nginx-tls-hybrid\n    title: t\n    recipe: nginx-tls-hybrid\n    assets: [" + assets + "]\n    wave: 2\n" + extra + "    state: " + state + "\n    version: 3\n"
}

func TestStepStateFollowsExceptionsAndNewFindings(t *testing.T) {
	active := func(asset string) model.Exception {
		return exception("e-"+asset, asset, "2026-12-01", "2027-06-01", model.ExceptionActive)
	}
	expired := func(asset string) model.Exception {
		return exception("old-"+asset, asset, "2025-12-01", "2026-12-01", model.ExceptionActive)
	}
	for _, tc := range []struct {
		name     string
		existing string
		exc      []model.Exception
		assets   []string
		want     model.StepState
	}{
		{"every asset excepted", "", []model.Exception{active("a1"), active("a2")}, []string{"a1", "a2"}, model.StepExcepted},
		{"only the first asset excepted", "", []model.Exception{active("a1")}, []string{"a1", "a2"}, model.StepTodo},
		{"only the second asset excepted", "", []model.Exception{active("a2")}, []string{"a1", "a2"}, model.StepTodo},
		{"renewed, old entry listed last", "", []model.Exception{active("a1"), expired("a1")}, []string{"a1"}, model.StepExcepted},
		{"expires today still counts", "", []model.Exception{exception("e", "a1", "2026-11-26", today, model.ExceptionActive)}, []string{"a1"}, model.StepExcepted},
		{"expired yesterday", existingStep("excepted", "a1", ""), []model.Exception{exception("e", "a1", "2026-11-26", "2026-12-25", model.ExceptionActive)}, []string{"a1"}, model.StepTodo},
		{"revoked", existingStep("excepted", "a1", ""), []model.Exception{exception("e", "a1", "2026-11-26", "2027-06-01", model.ExceptionRevoked)}, []string{"a1"}, model.StepTodo},
		{"exception entry deleted", existingStep("excepted", "a1", ""), nil, []string{"a1"}, model.StepTodo},
		{"marked expired by hand", "", []model.Exception{exception("e", "a1", "2026-11-26", "2027-06-01", model.ExceptionExpired)}, []string{"a1"}, model.StepTodo},
		{"no end date", "", []model.Exception{exception("e", "a1", "2026-11-26", "", model.ExceptionActive)}, []string{"a1"}, model.StepTodo},
		{"impossible end date", "", []model.Exception{exception("e", "a1", "2026-11-26", "2027-02-30", model.ExceptionActive)}, []string{"a1"}, model.StepTodo},
		{"far end date past the one-year cap", "", []model.Exception{exception("e", "a1", "2025-01-01", "2099-01-01", model.ExceptionActive)}, []string{"a1"}, model.StepTodo},
		{"proved, same finding", existingStep("proved", "a1", ""), nil, []string{"a1"}, model.StepProved},
		{"proved, then a new finding", existingStep("proved", "a1", ""), nil, []string{"a1", "a2"}, model.StepTodo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var assets []model.Asset
			for _, id := range tc.assets {
				assets = append(assets, nginxAsset(id))
			}
			res := buildPlan(t, tc.existing, tc.exc, assets...)
			if len(res.Plan.Steps) != 1 || res.Plan.Steps[0].State != tc.want {
				t.Fatalf("want state %s, got %+v", tc.want, res.Plan.Steps)
			}
		})
	}
}

func TestBrokenTodayExceptionEndsAfter90Days(t *testing.T) {
	a := nginxAsset("a1")
	a.Classical = model.ClassicalBroken
	exc := []model.Exception{exception("e", "a1", "2026-09-01", "2027-08-01", model.ExceptionActive)}
	res := buildPlan(t, "", exc, a)
	al := res.ExceptionAlerts[0]
	if res.Plan.Steps[0].State != model.StepTodo || !al.CapExceeded || !al.Reopened {
		t.Fatalf("a broken-today finding stayed excepted past the 90-day cap: %+v %+v", res.Plan.Steps[0], al)
	}
}

func TestVanishedStepsAreNotLost(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing string
		keep     bool
	}{
		{"applied, waiting for prove", existingStep("applied", "gone1", ""), true},
		{"note", existingStep("todo", "gone1", "    notes: \"ask Ayşe: #1 | > x\"\n"), true},
		{"comment", existingStep("todo", "gone1", "    # window is Sunday\n"), true},
		{"own key", existingStep("todo", "gone1", "    ticket: OPS-7\n"), true},
		{"own owner", existingStep("todo", "gone1", "    owner: zeynep\n"), true},
		{"only what Lockshift wrote", existingStep("todo", "gone1", "    owner: team\n"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := buildPlan(t, tc.existing, nil)
			if got := len(res.Plan.Steps) == 1; got != tc.keep {
				t.Fatalf("kept = %v, want %v", got, tc.keep)
			}
			out, err := MergeYAMLPreserving([]byte(tc.existing), &res.Plan)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range []string{"ask Ayşe: #1 | > x", "# window is Sunday", "ticket: OPS-7", "owner: zeynep"} {
				if strings.Contains(tc.existing, s) && !strings.Contains(string(out), s) {
					t.Errorf("lost %q:\n%s", s, out)
				}
			}
		})
	}
}

func TestReplanWithoutNewsChangesNothing(t *testing.T) {
	first := buildPlan(t, "", nil, nginxAsset("a1"))
	y1, err := MergeYAMLPreserving(nil, &first.Plan)
	if err != nil {
		t.Fatal(err)
	}
	second := buildPlan(t, string(y1), nil, nginxAsset("a1"))
	y2, err := MergeYAMLPreserving(y1, &second.Plan)
	if err != nil {
		t.Fatal(err)
	}
	if string(y1) != string(y2) {
		t.Fatalf("plan.yaml changed without news:\n%s\n---\n%s", y1, y2)
	}
}

func TestPrerequisiteInheritsUrgency(t *testing.T) {
	steps := []model.Step{
		{ID: "db-data-envelope-rewrap", Recipe: "data-envelope-rewrap", Wave: 2},
		{ID: "db-data-envelope-rewrap-schema-widen", Recipe: "data-envelope-rewrap", Wave: 5},
	}
	meta := map[string]StepMeta{steps[0].ID: {System: "db"}, steps[1].ID: {System: "db"}}
	applyDependencies(steps, meta, nil)
	if steps[0].Wave != 2 || steps[1].Wave != 2 {
		t.Fatalf("urgent re-wrap must stay in wave 2 and pull the widening with it, got %d and %d", steps[0].Wave, steps[1].Wave)
	}
}

func TestStaleDependencyLeavesPlanFile(t *testing.T) {
	existing := existingStep("todo", "a1", "    depends_on: [edge-pki-exit-p256-ca-ca-swap]\n")
	res := buildPlan(t, existing, nil, nginxAsset("a1"))
	out, err := MergeYAMLPreserving([]byte(existing), &res.Plan)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "ca-swap") {
		t.Fatalf("plan.yaml still waits for a step that no longer exists:\n%s", out)
	}
}
