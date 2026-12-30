package web

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/risk"
)

func editInventory(t *testing.T, dir string, edit func(*model.Inventory)) {
	t.Helper()
	path := lockshiftFile(dir, "inventory.json")
	inv, err := model.LoadInventory(path)
	if err != nil {
		t.Fatal(err)
	}
	edit(inv)
	if err := model.SaveInventory(path, inv); err != nil {
		t.Fatal(err)
	}
}

func stages(t *testing.T, srv *Server) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	for _, j := range mustCall(t, srv, 200, "GET", "/api/overview", "")["journey"].([]any) {
		m := j.(map[string]any)
		out[m["id"].(string)] = m
	}
	return out
}

func TestJourneyStageIsDoneOnlyWhenAllOfItIs(t *testing.T) {
	dir := setupTestWorkspace(t)
	if err := os.Remove(lockshiftFile(dir, "rehearsals", "step-nginx.json")); err != nil {
		t.Fatal(err)
	}
	planPath := lockshiftFile(dir, "plan.yaml")
	setStates := func(state model.StepState) {
		// What `lockshift plan` would write: every step of the present findings.
		srv := newHandlerServer(t, dir)
		snap, err := srv.loadSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		p := &model.Plan{SchemaVersion: model.SchemaVersion, Steps: append([]model.Step(nil), snap.planRes.Plan.Steps...)}
		for i := range p.Steps {
			p.Steps[i].State = state
		}
		if err := model.SavePlanDoc(planPath, nil, p); err != nil {
			t.Fatal(err)
		}
	}

	setStates(model.StepPatched)
	srv := newHandlerServer(t, dir)
	st := stages(t, srv)
	// The scan of the fixture skipped a file it could not parse.
	if st["map"]["done"] != false || st["map"]["started"] != true {
		t.Errorf("map after an incomplete scan: %v", st["map"])
	}
	if st["rehearse"]["done"] != false || st["rehearse"]["count"] != 0.0 {
		t.Errorf("drafting patches counted as rehearsing: %v", st["rehearse"])
	}
	if st["report"]["done"] != false {
		t.Errorf("report done although none was written: %v", st["report"])
	}

	total := int(st["rehearse"]["total"].(float64))
	if total < 2 {
		t.Fatalf("fixture needs at least two steps, has %d", total)
	}
	writeFile(t, lockshiftFile(dir, "rehearsals", "step-nginx.json"), `{"step_id":"step-nginx","verdict":"stop"}`)
	if st = stages(t, srv); st["rehearse"]["count"] != 0.0 {
		t.Errorf("a stopped rehearsal counted: %v", st["rehearse"])
	}
	writeFile(t, lockshiftFile(dir, "rehearsals", "step-nginx.json"), `{"step_id":"step-nginx","verdict":"go"}`)
	if st = stages(t, srv); st["rehearse"]["count"] != 1.0 || st["rehearse"]["done"] != false || st["rehearse"]["started"] != true {
		t.Errorf("one of %d rehearsed: %v", total, st["rehearse"])
	}

	setStates(model.StepProved)
	if st = stages(t, newHandlerServer(t, dir)); st["prove"]["done"] != true {
		t.Errorf("every step proved: %v", st["prove"])
	}

	if err := os.Remove(planPath); err != nil {
		t.Fatal(err)
	}
	if st = stages(t, newHandlerServer(t, dir)); st["plan"]["done"] != false {
		t.Errorf("plan done without plan.yaml: %v", st["plan"])
	}
}

// Counts, questions and plan follow `lockshift risk` and `lockshift plan`: production scope only.
func TestCountsMatchTheEngineForProductionScope(t *testing.T) {
	dir := setupTestWorkspace(t)
	editInventory(t, dir, func(inv *model.Inventory) {
		add := func(id string, edit func(*model.Asset)) {
			a := inv.Assets[1]
			a.ID, a.Locator.Canonical = id, "repo:"+id
			edit(&a)
			inv.Assets = append(inv.Assets, a)
		}
		add("a00000000003", func(a *model.Asset) { a.Scope = model.ScopeExample; a.System = "demo" })
		add("a00000000004", func(a *model.Asset) { a.Scope = "" })
		add("a00000000005", func(a *model.Asset) { a.State = model.StateSuppressed })
		// Stored as ok, but the engine rates RSA-1024 as broken.
		add("a00000000006", func(a *model.Asset) { n := 1024; a.Algorithm.Bits = &n; a.Algorithm.Name = "RSA-1024" })
	})
	srv := newHandlerServer(t, dir)

	inv, err := model.LoadInventory(lockshiftFile(dir, "inventory.json"))
	if err != nil {
		t.Fatal(err)
	}
	ws, _, err := model.LoadWorkspaceDoc(lockshiftFile(dir, "workspace.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	kdb, err := kb.Default()
	if err != nil {
		t.Fatal(err)
	}
	cli, err := risk.Evaluate(inv, ws, kdb, risk.Options{AsOf: "2026-12-26"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{}
	for _, it := range cli.Items {
		if it.Clock == risk.ClockReadLater || it.Clock == risk.ClockForgeLater {
			key := strings.ReplaceAll(string(it.Clock), "-", "_")
			want[key+" total"]++
			want[key+" "+string(it.Band)]++
			if it.Assumed && it.Band == risk.BandNow {
				want[key+" now_assumed"]++
			}
		}
		if it.Classical == model.ClassicalBroken {
			want["broken"]++
		}
	}

	ov := mustCall(t, srv, 200, "GET", "/api/overview", "")
	for _, c := range []string{"read_later", "forge_later"} {
		got := ov["clocks"].(map[string]any)[c].(map[string]any)
		for _, k := range []string{"total", "now", "next", "later", "watch", "now_assumed"} {
			if got[k] != float64(want[c+" "+k]) {
				t.Errorf("%s %s = %v, engine says %d", c, k, got[k], want[c+" "+k])
			}
		}
	}
	if want["read_later now_assumed"] == 0 {
		t.Error("fixture has no assumed place in now")
	}
	if ov["classical_broken"] != float64(want["broken"]) || want["broken"] != 1 {
		t.Errorf("classical_broken = %v, engine says %d", ov["classical_broken"], want["broken"])
	}
	if ov["questions_count"] != float64(len(cli.Questions)) {
		t.Errorf("questions_count = %v, engine says %d", ov["questions_count"], len(cli.Questions))
	}
	if got, want := fmt.Sprint(ov["lane_counts"]), fmt.Sprint(cli.LaneCounts); got != want {
		t.Errorf("lane_counts = %s, engine says %s", got, want)
	}
	if ov["out_of_scope_assets"] != 1.0 || ov["suppressed_assets"] != 1.0 {
		t.Errorf("left out: scope %v, suppressed %v; want 1 and 1", ov["out_of_scope_assets"], ov["suppressed_assets"])
	}
	for _, s := range mustCall(t, srv, 200, "GET", "/api/plan", "")["steps"].([]any) {
		if s := s.(map[string]any); strings.HasPrefix(s["id"].(string), "demo-") {
			t.Errorf("plan step for example code: %v", s["id"])
		}
	}
	// The filter behind the number finds the same places.
	as := mustCall(t, srv, 200, "GET", "/api/assets?classical=broken", "")
	if as["total_filtered"] != 1.0 {
		t.Errorf("assets?classical=broken lists %v, overview counts %v", as["total_filtered"], ov["classical_broken"])
	}
}

// A rescan resets `use` in inventory.json; the answer in workspace.yaml still stands.
func TestAnsweredUseIsNotAskedAgainAfterARescan(t *testing.T) {
	dir := setupTestWorkspace(t)
	srv := newHandlerServer(t, dir)
	mustCall(t, srv, 200, "PATCH", "/api/assets/a00000000002/use", `{"use":"transport-auth","expected_version":0}`)
	editInventory(t, dir, func(inv *model.Inventory) { inv.Assets[1].Use = model.UseUnknown })
	out := mustCall(t, srv, 200, "GET", "/api/assets?q=a00000000002", "")
	if use := out["assets"].([]any)[0].(map[string]any)["use"]; use != "transport-auth" {
		t.Errorf("use = %v, want the user's answer", use)
	}
	if q := out["unknown_queue"].([]any); len(q) != 0 || out["unknown_total"] != 0.0 {
		t.Errorf("answered place is asked again: %v", q)
	}
}

// Findings made after `lockshift plan` rank by urgency, and an expired exception reopens its step.
func TestPlanViewIsCurrent(t *testing.T) {
	dir := setupTestWorkspace(t)
	srv := newHandlerServer(t, dir)
	snap, err := srv.loadSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	var edge model.Step
	for _, st := range snap.planRes.Plan.Steps {
		if st.ID != "step-nginx" && len(st.Assets) == 1 && st.Assets[0] == "a00000000001" {
			edge = st
		}
	}
	edge.State, edge.Band, edge.Wave, edge.Owner, edge.Version = model.StepExcepted, "watch", 9, "ada", 7
	old := model.Step{ID: "old-step", Title: "gone", Recipe: "r", Assets: []string{"a99999999999"}, Wave: 1, State: model.StepTodo, Version: 1}
	if err := model.SavePlanDoc(lockshiftFile(dir, "plan.yaml"), nil, &model.Plan{Steps: []model.Step{old, edge}}); err != nil {
		t.Fatal(err)
	}
	exceptionUntil := func(until string) {
		writeFile(t, lockshiftFile(dir, "exceptions.yaml"), "schema_version: \"1.0.0\"\nexceptions:\n  - {id: e1, asset_id: a00000000001, system: edge, state: active, approved_at: \"2026-12-01\", until: \""+until+"\"}\n")
	}
	find := func(id string) map[string]any {
		t.Helper()
		for _, s := range mustCall(t, srv, 200, "GET", "/api/plan", "")["steps"].([]any) {
			if s := s.(map[string]any); s["id"] == id {
				return s
			}
		}
		t.Fatalf("no step %s", id)
		return nil
	}

	exceptionUntil("2026-12-26") // last valid day is today
	if st := find(edge.ID); st["state"] != "excepted" {
		t.Errorf("exception valid today: state %v", st["state"])
	}
	exceptionUntil("2026-12-25")
	st := find(edge.ID)
	if st["state"] != "todo" {
		t.Errorf("exception expired yesterday: state %v, want todo", st["state"])
	}
	if st["band"] == "watch" || st["wave"] == 9.0 {
		t.Errorf("plan shows the band and wave of an old plan.yaml: %v %v", st["band"], st["wave"])
	}
	if st["owner"] != "ada" || st["version"] != 7.0 {
		t.Errorf("owner/version from plan.yaml lost: %v %v", st["owner"], st["version"])
	}
	if find("old-step")["not_current"] != true || st["not_current"] != false {
		t.Error("step without a present finding is not marked")
	}
	for _, s := range mustCall(t, srv, 200, "GET", "/api/overview", "")["top_steps"].([]any) {
		if s.(map[string]any)["id"] == "old-step" {
			t.Error("a step whose finding is gone is offered as the next thing to do")
		}
	}
}

func TestDeadlineStandingFollowsTheDate(t *testing.T) {
	dir := setupTestWorkspace(t)
	for day, want := range map[string]string{"2027-01-14": "upcoming", "2027-01-15": "in-effect"} {
		srv, err := New(Config{WorkspaceDir: dir, Port: 43230, Clock: fixedClock(day + "T23:59:00Z")})
		if err != nil {
			t.Fatal(err)
		}
		lists := [][]any{
			mustCall(t, srv, 200, "GET", "/api/overview", "")["operational_lane"].([]any),
			mustCall(t, srv, 200, "GET", "/api/plan", "")["deadlines"].([]any),
		}
		for _, list := range lists {
			for _, d := range list {
				if d := d.(map[string]any); d["date"] == "2027-01-15" && d["status"] != want {
					t.Errorf("on %s the 2027-01-15 date is %v, want %s", day, d["status"], want)
				}
			}
		}
	}
}

func TestVendorAlertsAtTheDayEdge(t *testing.T) {
	dir := setupTestWorkspace(t)
	for due, want := range map[string]bool{"2026-12-25": true, "2026-12-26": false} {
		writeFile(t, lockshiftFile(dir, "workspace.yaml"), strings.Replace(commentedWorkspace, "2026-12-01", due, 1))
		srv := newHandlerServer(t, dir)
		v := mustCall(t, srv, 200, "GET", "/api/vendors", "")["vendors"].([]any)[0].(map[string]any)
		alerts, _ := mustCall(t, srv, 200, "GET", "/api/overview", "")["vendor_alerts"].([]any)
		if v["overdue"] != want || (len(alerts) == 1) != want {
			t.Errorf("due %s: overdue %v, %d alerts; want %v", due, v["overdue"], len(alerts), want)
		}
	}
	// Marked overdue by hand: list and alert must agree.
	writeFile(t, lockshiftFile(dir, "workspace.yaml"), strings.Replace(commentedWorkspace, `"contacted"`, `"overdue"`, 1))
	v := mustCall(t, newHandlerServer(t, dir), 200, "GET", "/api/vendors", "")["vendors"].([]any)[0].(map[string]any)
	if v["overdue"] != true {
		t.Error("vendor with status overdue is not overdue in /api/vendors")
	}
}

// Nothing scanned, nothing readable and nothing found are three different answers.
func TestMissingAndBrokenFilesNeverLookLikeNothingFound(t *testing.T) {
	views := []string{"/api/overview", "/api/assets", "/api/plan"}

	dir := setupTestWorkspace(t)
	if err := os.Remove(lockshiftFile(dir, "inventory.json")); err != nil {
		t.Fatal(err)
	}
	srv := newHandlerServer(t, dir)
	for _, p := range views {
		if out := mustCall(t, srv, 200, "GET", p, ""); out["has_inventory"] != false {
			t.Errorf("GET %s without a scan: has_inventory = %v, want false", p, out["has_inventory"])
		}
	}

	for name, content := range map[string]string{
		"inventory.json":  `{"schema_version":"1.0.0","assets":[{"id":`,
		"workspace.yaml":  "schema_version: \"1.0.0\"\nworkspace: {id: x\n",
		"plan.yaml":       "steps: [",
		"exceptions.yaml": "exceptions: {",
	} {
		for _, body := range []string{content, ""} {
			dir := setupTestWorkspace(t)
			writeFile(t, lockshiftFile(dir, name), body)
			srv := newHandlerServer(t, dir)
			for _, p := range views {
				code, out := call(t, srv, "GET", p, "")
				if code != 500 || !strings.Contains(fmt.Sprint(out["message"]), name) {
					t.Errorf("GET %s with %s = %q -> %d %v, want 500 naming the file", p, name, body, code, out["message"])
				}
			}
		}
	}
}

func TestUnreadablePatchRehearsalAndEvidenceAreNamed(t *testing.T) {
	dir := setupTestWorkspace(t)
	writeFile(t, lockshiftFile(dir, "patches", "step-nginx", "forward.patch"), strings.Repeat("+x\n", maxPatchPreviewBytes))
	writeFile(t, lockshiftFile(dir, "rehearsals", "step-nginx.json"), `{"verdict":`)
	writeFile(t, lockshiftFile(dir, "evidence.jsonl"), "{half")
	secret := filepath.Join(t.TempDir(), "README.md")
	writeFile(t, secret, "outside the workspace")
	if err := os.RemoveAll(lockshiftFile(dir, "patches", "step-nginx", "README.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, lockshiftFile(dir, "patches", "step-nginx", "README.md")); err != nil {
		t.Fatal(err)
	}
	srv := newHandlerServer(t, dir)
	out := mustCall(t, srv, 200, "GET", "/api/steps/step-nginx", "")
	errs, _ := out["read_errors"].(map[string]any)
	for _, f := range []string{"forward_patch", "patch_readme", "rehearsal", "events"} {
		if errs[f] == nil {
			t.Errorf("%s cannot be read, but the page is not told: %v", f, errs)
		}
	}
	if out["patch_readme"] != "" || errs["back_patch"] != nil {
		t.Errorf("readme %q, back patch error %v", out["patch_readme"], errs["back_patch"])
	}
	if ov := mustCall(t, srv, 200, "GET", "/api/overview", ""); ov["evidence_error"] == "" {
		t.Error("overview shows 0 evidence entries for a broken log without saying why")
	}

	// The same through a symlinked step folder.
	if err := os.RemoveAll(lockshiftFile(dir, "patches", "step-nginx")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(secret), lockshiftFile(dir, "patches", "step-nginx")); err != nil {
		t.Fatal(err)
	}
	if out := mustCall(t, srv, 200, "GET", "/api/steps/step-nginx", ""); out["patch_readme"] != "" {
		t.Errorf("patch preview read a file outside .lockshift: %q", out["patch_readme"])
	}
}
