package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kekurttel/lockshift/internal/evidence"
	"github.com/kekurttel/lockshift/internal/model"
)

const testToday = "2026-12-26T12:00:00Z"

// newHandlerServer returns a server that is driven through its handler, without a listener.
func newHandlerServer(t *testing.T, dir string) *Server {
	t.Helper()
	srv, err := New(Config{WorkspaceDir: dir, Port: 43230, Clock: fixedClock(testToday)})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

// call sends one authenticated request and decodes the JSON answer.
func call(t *testing.T, srv *Server, method, path, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = "127.0.0.1:43230"
	req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
	if method != http.MethodGet {
		req.Header.Set("Origin", "http://127.0.0.1:43230")
		req.Header.Set("X-Lockshift-CSRF", srv.CSRFToken())
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	out := map[string]any{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %s -> %d, not JSON: %v", method, path, rec.Code, err)
	}
	return rec.Code, out
}

func mustCall(t *testing.T, srv *Server, want int, method, path, body string) map[string]any {
	t.Helper()
	code, out := call(t, srv, method, path, body)
	if code != want {
		t.Fatalf("%s %s %s -> %d, want %d: %v", method, path, body, code, want, out)
	}
	return out
}

func lockshiftFile(dir string, parts ...string) string {
	return filepath.Join(append([]string{dir, ".lockshift"}, parts...)...)
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const commentedWorkspace = `# Owned by the platform team. Ask in #crypto before editing.
schema_version: "1.0.0"
workspace:
  id: "11111111-2222-4333-8444-555555555555" # never change
  name: "test-acme"
  path: "company"
  regions:
    - "eu"
  profiles:
    - "baseline-nist" # agreed with audit
systems:
  # Everything customers see.
  - id: "edge"
    name: "Edge Proxy"
    tier: "critical"
    exposure: "internet"
    data: ["pii"]
    pager: "+90-edge" # our own key
data_classes:
  - id: "pii"
    name: "Customer PII"
    secret_for: "10y" # signed off by legal
vendors:
  # Contract ends in March.
  - id: "acme-cdn"
    name: "Acme CDN"
    status: "contacted"
    due: "2026-12-01" # moved once already
    contract_no: "C-77"
  - id: "other"
    name: "Other" # second vendor
`

func wantKept(t *testing.T, path string, want ...string) {
	t.Helper()
	got := readFile(t, path)
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("%s lost %q after a dashboard save:\n%s", filepath.Base(path), w, got)
		}
	}
}

// A dashboard edit touches one record; every comment and private key around it is the user's.
func TestDashboardSavesKeepYAMLCommentsAndForeignKeys(t *testing.T) {
	dir := setupTestWorkspace(t)
	wsPath, planPath, excPath := lockshiftFile(dir, "workspace.yaml"), lockshiftFile(dir, "plan.yaml"), lockshiftFile(dir, "exceptions.yaml")
	writeFile(t, wsPath, commentedWorkspace)
	writeFile(t, planPath, `# Plan agreed on 3 December.
schema_version: "1.0.0"
steps:
  # Do this one before the freeze.
  - id: "step-nginx"
    title: "Enable hybrid TLS in nginx"
    recipe: "nginx-hybrid"
    assets: ["a00000000001"]
    wave: 0
    band: "now"
    owner: "platform" # until Ada is back
    ticket: "OPS-12"
    state: "todo"
    version: 1
`)
	writeFile(t, excPath, `# Reviewed monthly.
schema_version: "1.0.0"
exceptions:
  - id: "exc-old"
    asset_id: "a00000000001"
    system: "edge"
    owner: "bob" # on leave
    rule_id: "R"
    reason: "appliance"
    approved_by: "ciso"
    approved_at: "2026-12-01"
    until: "2027-02-01"
    self_approved: false
    approval_ref: "CHG-1"
    state: "active"
    board_minute: "M-9"
`)
	srv := newHandlerServer(t, dir)

	mustCall(t, srv, 200, "PATCH", "/api/steps/step-nginx", `{"owner":"ada","due":"2027-01-10","notes":"line 1\nline 2","expected_version":1}`)
	mustCall(t, srv, 200, "PATCH", "/api/vendors/acme-cdn", `{"answer":"Q2","due":"","expected_version":0}`)
	mustCall(t, srv, 200, "PATCH", "/api/assets/a00000000002/use", `{"use":"transport-auth","expected_version":0}`)
	mustCall(t, srv, 200, "PATCH", "/api/settings", `{"name":"acme 2","regions":[],"expected_version":0}`)
	mustCall(t, srv, 201, "POST", "/api/exceptions", `{"id":"exc-1","asset_id":"a00000000001","system":"edge","reason":"r","approved_by":"ciso","until":"2027-02-01","expected_version":0}`)

	wantKept(t, planPath, "# Plan agreed on 3 December.", "# Do this one before the freeze.", "# until Ada is back", `ticket: "OPS-12"`)
	wantKept(t, excPath, "# Reviewed monthly.", "# on leave", `board_minute: "M-9"`)
	wantKept(t, wsPath, "# Owned by the platform team.", "# never change", "# agreed with audit", "# Everything customers see.",
		"# our own key", "# signed off by legal", "# Contract ends in March.", "# moved once already", `contract_no: "C-77"`, "# second vendor")

	p, _, err := model.LoadPlanDoc(planPath)
	if err != nil {
		t.Fatal(err)
	}
	if st := p.Steps[0]; st.Owner != "ada" || st.Due != "2027-01-10" || st.Notes != "line 1\nline 2" || st.Version != 2 {
		t.Errorf("step not saved: %+v", st)
	}
	ws, _, err := model.LoadWorkspaceDoc(wsPath)
	if err != nil {
		t.Fatal(err)
	}
	if v := ws.Vendors[0]; v.Answer != "Q2" || v.Due != "" || v.Name != "Acme CDN" {
		t.Errorf("vendor not saved: %+v", v)
	}
	if ws.Workspace.Name != "acme 2" || len(ws.Workspace.Regions) != 0 {
		t.Errorf("settings not saved: %+v", ws.Workspace)
	}
	if len(ws.UseAnswers) != 1 || ws.UseAnswers[0].Use != model.UseTransportAuth {
		t.Errorf("use answer not saved: %+v", ws.UseAnswers)
	}
}

// workspace.yaml that does not parse belongs to a user in the middle of an edit.
func TestBrokenWorkspaceIsNeverOverwritten(t *testing.T) {
	dir := setupTestWorkspace(t)
	broken := commentedWorkspace + "hosts: [unclosed\n"
	writeFile(t, lockshiftFile(dir, "workspace.yaml"), broken)
	srv := newHandlerServer(t, dir)
	for _, c := range []struct{ path, body string }{
		{"/api/assets/a00000000002/use", `{"use":"transport-auth","expected_version":0}`},
		{"/api/vendors/acme-cdn", `{"answer":"x","expected_version":0}`},
		{"/api/settings", `{"name":"x","expected_version":0}`},
	} {
		code, out := call(t, srv, "PATCH", c.path, c.body)
		if code != 500 || !strings.Contains(out["message"].(string), "workspace.yaml") {
			t.Errorf("PATCH %s on a broken workspace.yaml -> %d %v, want 500 naming the file", c.path, code, out)
		}
		if got := readFile(t, lockshiftFile(dir, "workspace.yaml")); got != broken {
			t.Fatalf("PATCH %s replaced the user's workspace.yaml with:\n%s", c.path, got)
		}
	}
	writeFile(t, lockshiftFile(dir, "workspace.yaml"), commentedWorkspace)
	writeFile(t, lockshiftFile(dir, "inventory.json"), `{"schema_version": "1.0.0", "assets": [`)
	code, out := call(t, srv, "PATCH", "/api/assets/a00000000002/use", `{"use":"transport-auth","expected_version":0}`)
	if code != 500 || !strings.Contains(out["message"].(string), "inventory.json") {
		t.Errorf("half-written inventory.json -> %d %v, want 500 naming the file", code, out)
	}
}

// The CLI and an editor change the same files without telling the dashboard.
func TestChangesMadeOutsideTheDashboardConflict(t *testing.T) {
	dir := setupTestWorkspace(t)
	wsPath := lockshiftFile(dir, "workspace.yaml")
	writeFile(t, wsPath, commentedWorkspace)
	srv := newHandlerServer(t, dir)
	for _, p := range []string{"/api/vendors", "/api/settings", "/api/exceptions", "/api/assets"} {
		mustCall(t, srv, 200, "GET", p, "")
	}

	edited := strings.Replace(commentedWorkspace, `status: "contacted"`, `status: "replied"`, 1)
	edited = strings.Replace(edited, `name: "test-acme"`, `name: "renamed"`, 1)
	edited += "use_answers:\n  - asset_id: \"a00000000002\"\n    use: \"token\"\n"
	writeFile(t, wsPath, edited)
	writeFile(t, lockshiftFile(dir, "exceptions.yaml"), "schema_version: \"1.0.0\"\nexceptions:\n  - {id: e1, system: edge, until: \"2027-02-01\"}\n")

	for _, c := range []struct{ method, path, body string }{
		{"PATCH", "/api/vendors/acme-cdn", `{"status":"overdue","expected_version":%s}`},
		{"PATCH", "/api/settings", `{"name":"mine","expected_version":%s}`},
		{"PATCH", "/api/assets/a00000000002/use", `{"use":"transport-auth","expected_version":%s}`},
		{"POST", "/api/exceptions", `{"id":"exc-1","asset_id":"a00000000001","system":"edge","reason":"r","approved_by":"c","until":"2027-02-01","expected_version":%s}`},
	} {
		out := mustCall(t, srv, 409, c.method, c.path, strings.Replace(c.body, "%s", "0", 1))
		if out["current_version"] != 1.0 {
			t.Errorf("%s: current_version = %v, want 1", c.path, out["current_version"])
		}
		// Taking the current version from the answer makes the same edit go through.
		if code, out := call(t, srv, c.method, c.path, strings.Replace(c.body, "%s", "1", 1)); code/100 != 2 {
			t.Errorf("%s with the reported version -> %d %v", c.path, code, out)
		}
	}
	wantKept(t, wsPath, "# Owned by the platform team.")

	// Reading without any outside change must not move versions.
	v := mustCall(t, srv, 200, "GET", "/api/settings", "")["version"]
	mustCall(t, srv, 200, "GET", "/api/overview", "")
	if again := mustCall(t, srv, 200, "GET", "/api/settings", "")["version"]; again != v || v != 2.0 {
		t.Errorf("version drifted: %v then %v, want 2", v, again)
	}
}

// The plan view also lists steps that were found after plan.yaml was written.
func TestStepNotYetInPlanFileCanBeEditedAndApproved(t *testing.T) {
	dir := setupTestWorkspace(t)
	srv := newHandlerServer(t, dir)
	steps := mustCall(t, srv, 200, "GET", "/api/plan", "")["steps"].([]any)
	var id string
	for _, s := range steps {
		if s := s.(map[string]any); s["id"] != "step-nginx" {
			id = s["id"].(string)
			break
		}
	}
	if id == "" {
		t.Fatal("expected a computed step besides step-nginx")
	}
	mustCall(t, srv, 200, "PATCH", "/api/steps/"+id, `{"owner":"ada","expected_version":1}`)
	out := mustCall(t, srv, 200, "GET", "/api/steps/"+id, "")
	if st := out["step"].(map[string]any); st["owner"] != "ada" || st["version"] != 2.0 {
		t.Errorf("edit not kept: %v", st)
	}
	mustCall(t, srv, 200, "POST", "/api/steps/"+id+"/approve", `{"actor":"bob","expected_version":2}`)
	wantKept(t, lockshiftFile(dir, "plan.yaml"), "step-nginx", id)
}

// A value the risk engine cannot read must not be stored as if it had been understood.
func TestWritesRejectValuesTheEngineCannotRead(t *testing.T) {
	dir := setupTestWorkspace(t)
	srv := newHandlerServer(t, dir)
	exc := `{"id":"e1","asset_id":"%a","system":"edge","reason":"r","approved_by":"c","until":"%u","expected_version":0}`
	for _, c := range []struct{ method, path, body string }{
		{"PATCH", "/api/settings", `{"secret_years":"banana","expected_version":0}`},
		{"PATCH", "/api/settings", `{"secret_years":"-5y","expected_version":0}`},
		{"PATCH", "/api/vendors/acme-cdn", `{"due":"next week","expected_version":0}`},
		{"PATCH", "/api/vendors/acme-cdn", `{"asked_at":"2026-13-01","expected_version":0}`},
		{"POST", "/api/exceptions", strings.NewReplacer("%a", "a00000000001", "%u", "2026-12-25").Replace(exc)},
		{"POST", "/api/exceptions", strings.NewReplacer("%a", "a0000000000x", "%u", "2027-01-25").Replace(exc)},
		{"POST", "/api/exceptions", strings.NewReplacer("%a", "", "%u", "2027-01-25").Replace(exc)},
	} {
		if code, out := call(t, srv, c.method, c.path, c.body); code != 400 {
			t.Errorf("%s %s %s -> %d %v, want 400", c.method, c.path, c.body, code, out)
		}
	}
	// The last valid day is today.
	mustCall(t, srv, 201, "POST", "/api/exceptions", strings.NewReplacer("%a", "a00000000001", "%u", "2026-12-26").Replace(exc))
}

// The onboarding answer about secrecy has to reach the calculation.
func TestOnboardingSecrecyAnswerDrivesTheClock(t *testing.T) {
	dir := setupTestWorkspace(t)
	if err := os.Remove(lockshiftFile(dir, "workspace.yaml")); err != nil {
		t.Fatal(err)
	}
	// `lockshift scan` files everything under the system "default".
	invPath := lockshiftFile(dir, "inventory.json")
	writeFile(t, invPath, strings.ReplaceAll(readFile(t, invPath), `"system": "edge"`, `"system": "default"`))
	srv := newHandlerServer(t, dir)
	mustCall(t, srv, 200, "PATCH", "/api/settings", `{"path":"solo","secret_years":"10+","profiles":["baseline-nist"],"expected_version":0}`)
	out := mustCall(t, srv, 200, "GET", "/api/steps/step-nginx", "")
	a := out["assets"].([]any)[0].(map[string]any)
	if a["retention_years"] != 15.0 {
		t.Errorf("answered 10+ years, engine used %v years (assumed %v)", a["retention_years"], a["assumed_fields"])
	}
}

// With several data classes "the longest secret" does not name one of them.
func TestSecrecyAnswerDoesNotRewriteAnUnrelatedDataClass(t *testing.T) {
	dir := setupTestWorkspace(t)
	wsPath := lockshiftFile(dir, "workspace.yaml")
	src := strings.Replace(commentedWorkspace, "data_classes:\n", "data_classes:\n  - id: \"sessions\"\n    secret_for: \"1d\"\n", 1)
	writeFile(t, wsPath, src)
	srv := newHandlerServer(t, dir)
	mustCall(t, srv, 400, "PATCH", "/api/settings", `{"secret_years":"10+","expected_version":0}`)
	if got := readFile(t, wsPath); got != src {
		t.Errorf("workspace.yaml changed:\n%s", got)
	}
}

// A dashboard change that could not be logged must say so.
func TestUnloggedChangeIsReported(t *testing.T) {
	dir := setupTestWorkspace(t)
	srv := newHandlerServer(t, dir)
	out := mustCall(t, srv, 200, "PATCH", "/api/vendors/acme-cdn", `{"answer":"a","expected_version":0}`)
	if out["evidence_recorded"] != true {
		t.Errorf("evidence_recorded = %v, want true", out["evidence_recorded"])
	}
	writeFile(t, lockshiftFile(dir, "evidence.jsonl"), "{half a line")
	out = mustCall(t, srv, 200, "PATCH", "/api/vendors/acme-cdn", `{"answer":"b","expected_version":1}`)
	if out["evidence_recorded"] != false || out["evidence_error"] == nil {
		t.Errorf("broken evidence log not reported: %v", out)
	}
	code, out := call(t, srv, "POST", "/api/steps/step-nginx/approve", `{"actor":"bob","expected_version":1}`)
	if code == 200 {
		t.Errorf("approval without a record -> %d %v", code, out)
	}
	if p, _, err := model.LoadPlanDoc(lockshiftFile(dir, "plan.yaml")); err != nil || p.Steps[0].Version != 1 {
		t.Errorf("failed approval changed the plan: %+v %v", p.Steps[0], err)
	}
}

// Scanning before `lockshift init` logs under the id "local"; the dashboard must continue that log.
func TestDashboardContinuesTheLogOfAnUninitialisedWorkspace(t *testing.T) {
	dir := setupTestWorkspace(t)
	for _, f := range []string{"workspace.yaml", "evidence.jsonl"} {
		if err := os.Remove(lockshiftFile(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	logPath := lockshiftFile(dir, "evidence.jsonl")
	if _, _, err := evidence.Append(logPath, evidence.AppendInput{
		WorkspaceID: "local", Actor: "ada", ActorKind: model.ActorMachine, Type: model.EvidencePatchCreated, Subject: "s",
	}, fixedClock(testToday)); err != nil {
		t.Fatal(err)
	}
	srv := newHandlerServer(t, dir)
	mustCall(t, srv, 200, "POST", "/api/steps/step-nginx/approve", `{"actor":"bob","expected_version":1}`)
	out := mustCall(t, srv, 200, "PATCH", "/api/settings", `{"path":"solo","expected_version":0}`)
	if out["evidence_recorded"] != true {
		t.Errorf("settings change not logged: %v", out)
	}
	recs, err := evidence.ReadAll(logPath)
	if err != nil || len(recs) != 3 {
		t.Fatalf("got %d records, err %v; want 3 in one chain", len(recs), err)
	}
}

// Long and odd text must come back unchanged and never make the workspace unreadable.
func TestOddTextSurvivesARoundTrip(t *testing.T) {
	dir := setupTestWorkspace(t)
	srv := newHandlerServer(t, dir)
	ver := 1
	for _, s := range []string{
		"", " ", "- a: b", "#x", "null", "true", "2027-01-01", "a\r\nb", "tab\tend", "\u202eabc", "\u0085\u2028", "ğüşıöçİ 🔐",
		"\x00\x01\x1b[31m\x7f", "\ufffe\uffff", strings.Repeat("ab ", 200000), "trailing \n\n", "\n\n lead", "%YAML", "...", "---\nx",
	} {
		b, _ := json.Marshal(map[string]any{"notes": s, "expected_version": ver})
		code, out := call(t, srv, "PATCH", "/api/steps/step-nginx", string(b))
		if code == 400 {
			continue
		}
		if code != 200 {
			t.Errorf("notes %.20q -> %d %v", s, code, out)
			continue
		}
		ver++
		got := mustCall(t, srv, 200, "GET", "/api/steps/step-nginx", "")["step"].(map[string]any)["notes"]
		if s == "" && got == nil {
			got = ""
		}
		if got != s {
			t.Errorf("notes %.40q came back as %.40q", s, got)
		}
	}
}

func TestDashboardNeverWritesThroughSymlinks(t *testing.T) {
	for _, name := range []string{"workspace.yaml", "plan.yaml", "exceptions.yaml", "inventory.json"} {
		dir := setupTestWorkspace(t)
		if name == "exceptions.yaml" {
			writeFile(t, lockshiftFile(dir, name), "schema_version: \"1.0.0\"\nexceptions: []\n")
		}
		outside := filepath.Join(t.TempDir(), "outside")
		content := readFile(t, lockshiftFile(dir, name))
		writeFile(t, outside, content)
		if err := os.Remove(lockshiftFile(dir, name)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, lockshiftFile(dir, name)); err != nil {
			t.Fatal(err)
		}
		srv := newHandlerServer(t, dir)
		for _, c := range []struct{ method, path, body string }{
			{"PATCH", "/api/steps/step-nginx", `{"owner":"x","expected_version":1}`},
			{"PATCH", "/api/vendors/acme-cdn", `{"answer":"x","expected_version":0}`},
			{"PATCH", "/api/settings", `{"name":"x","expected_version":0}`},
			{"PATCH", "/api/assets/a00000000002/use", `{"use":"token","expected_version":0}`},
			{"POST", "/api/exceptions", `{"id":"e","asset_id":"a00000000001","system":"edge","reason":"r","approved_by":"c","until":"2027-02-01","expected_version":0}`},
		} {
			call(t, srv, c.method, c.path, c.body)
		}
		if got := readFile(t, outside); got != content {
			t.Errorf("%s: wrote through the symlink", name)
		}
	}
}

// Hand-written files may lack sections the dashboard edits.
func TestSettingsOnASparseWorkspaceFile(t *testing.T) {
	for _, src := range []string{
		"schema_version: \"1.0.0\"\n",
		"schema_version: \"1.0.0\"\nworkspace:\nsystems: []\ndata_classes: []\n",
		"schema_version: \"1.0.0\"\nworkspace: {name: x}\nsystems: [{id: edge}]\n",
	} {
		dir := setupTestWorkspace(t)
		writeFile(t, lockshiftFile(dir, "workspace.yaml"), src)
		srv := newHandlerServer(t, dir)
		mustCall(t, srv, 200, "PATCH", "/api/settings", `{"name":"acme","path":"company","regions":["tr"],"secret_years":"1-5","expected_version":0}`)
		ws, _, err := model.LoadWorkspaceDoc(lockshiftFile(dir, "workspace.yaml"))
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		if ws.Workspace.Name != "acme" || ws.Workspace.Path != model.PathCompany || ws.Workspace.ID == "" ||
			len(ws.DataClasses) != 1 || ws.DataClasses[0].SecretFor != "5y" || len(ws.Systems) != 1 || len(ws.Systems[0].Data) != 1 {
			t.Errorf("%q became %+v", src, ws)
		}
	}
}

// Whatever a client sends, the server answers with a client error or saves a readable file.
func FuzzWriteBodies(f *testing.F) {
	routes := []string{"PATCH /api/settings", "PATCH /api/steps/step-nginx", "PATCH /api/vendors/acme-cdn", "PATCH /api/assets/a00000000002/use", "POST /api/exceptions", "POST /api/steps/step-nginx/approve"}
	for i := range routes {
		f.Add(i, `{"expected_version":0}`)
		f.Add(i, `null`)
		f.Add(i, `[]`)
	}
	f.Add(0, `{"name":"\u0000\u202e","regions":["","a: b","- x"],"profiles":["tr-advisory"],"secret_years":"7","expected_version":0}`)
	f.Add(1, `{"owner":"*a","due":"2027-01-01","notes":"\n\t x\n","expected_version":1}`)
	f.Add(2, `{"status":"!!int 3","answer":"&a","contact":"","expected_version":0}`)
	f.Add(3, `{"use":"token","reason":"{}","expected_version":0}`)
	f.Add(4, `{"id":"e","asset_id":"a00000000001","system":"edge","reason":"? :","approved_by":"|","until":"2027-01-01","expected_version":0}`)
	f.Add(5, `{"actor":"\u001b]0;x","reason":"\r","expected_version":1}`)
	f.Fuzz(func(t *testing.T, route int, body string) {
		dir := setupTestWorkspace(t)
		srv := newHandlerServer(t, dir)
		method, path, _ := strings.Cut(routes[((route%len(routes))+len(routes))%len(routes)], " ")
		if code, out := call(t, srv, method, path, body); code >= 500 {
			t.Errorf("%s %s %q -> %d %v", method, path, body, code, out)
		}
		mustCall(t, srv, 200, "GET", "/api/overview", "")
	})
}
