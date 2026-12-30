package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kekurttel/lockshift/internal/evidence"
	"github.com/kekurttel/lockshift/internal/model"
)

func fixedClock() time.Time {
	return time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
}

func makeSampleWorkspace(t *testing.T) (wsDir, cfgDir string) {
	t.Helper()
	wsDir = t.TempDir()
	cfgDir = t.TempDir()

	if err := os.MkdirAll(filepath.Join(wsDir, ".lockshift"), 0o755); err != nil {
		t.Fatal(err)
	}
	wsYAML := `schema_version: "1.0.0"
workspace:
  id: ws-mcp-test
  name: mcp-test
  path: solo
  profiles:
    - baseline-nist
hosts:
  - address: example.com
    port: 443
    protocol: tls
    system: default
`
	if err := os.WriteFile(filepath.Join(wsDir, ".lockshift", "workspace.yaml"), []byte(wsYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	nginxConf := `server {
    listen 443 ssl;
    server_name example.com;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1;
}
`
	if err := os.WriteFile(filepath.Join(wsDir, "nginx.conf"), []byte(nginxConf), 0o644); err != nil {
		t.Fatal(err)
	}
	return wsDir, cfgDir
}

func sendLines(t *testing.T, wsDir, cfgDir string, lines []string) ([]Response, string) {
	t.Helper()
	input := strings.Join(lines, "\n") + "\n"
	var stdout, stderr bytes.Buffer
	srv, err := NewServer(Config{
		WorkspaceDir: wsDir,
		ToolVersion:  "0.6.0-test",
		RulesVersion: "2026.12.1",
		Clock:        fixedClock,
		Stdin:        strings.NewReader(input),
		Stdout:       &stdout,
		Stderr:       &stderr,
		ConfirmationConfig: &model.ConfirmationConfig{
			ConfigDir:      cfgDir,
			ForbiddenRoots: []string{wsDir},
			Clock:          fixedClock,
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Serve(context.Background()); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	rawLines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
	if stdout.Len() == 0 {
		return nil, stderr.String()
	}
	resps := make([]Response, 0, len(rawLines))
	for i, l := range rawLines {
		var r Response
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("stdout line %d is not valid JSON-RPC: %v\nline: %q", i, err, l)
		}
		if r.JSONRPC != "2.0" {
			t.Fatalf("stdout line %d has jsonrpc=%q, want 2.0", i, r.JSONRPC)
		}
		resps = append(resps, r)
	}
	return resps, stderr.String()
}

func callToolJSON(t *testing.T, resp Response) (ToolCallResult, map[string]any) {
	t.Helper()
	if resp.Error != nil {
		t.Fatalf("unexpected RPC error: %+v", resp.Error)
	}
	b, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	var tr ToolCallResult
	if err := json.Unmarshal(b, &tr); err != nil {
		t.Fatalf("decode ToolCallResult: %v", err)
	}
	if len(tr.Content) == 0 {
		t.Fatalf("tool result has empty content")
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(tr.Content[0].Text), &payload); err != nil {
		t.Fatalf("tool text content is not valid JSON: %v\n%s", err, tr.Content[0].Text)
	}
	return tr, payload
}

func TestFullStdioSessionAndSafetyInvariants(t *testing.T) {
	wsDir, cfgDir := makeSampleWorkspace(t)
	origNginx, err := os.ReadFile(filepath.Join(wsDir, "nginx.conf"))
	if err != nil {
		t.Fatal(err)
	}

	// Seed an append-only evidence log with one valid entry.
	evLog := filepath.Join(wsDir, ".lockshift", "evidence.jsonl")
	if _, _, err := evidence.Append(evLog, evidence.AppendInput{
		WorkspaceID: "ws-mcp-test",
		Type:        model.EvidenceScan,
		Actor:       "test",
		ActorKind:   model.ActorMachine,
		Subject:     "repo",
		Facts:       map[string]any{"assets": 1},
	}, fixedClock); err != nil {
		t.Fatalf("seed evidence: %v", err)
	}

	// Craft an oversized line (> 1 MiB) right in the middle of a live session.
	oversized := `{"jsonrpc":"2.0","id":99,"method":"ping","pad":"` + strings.Repeat("A", MaxMessageBytes+128) + `"}`

	lines := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"test","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lockshift_agent_contract","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"lockshift_scan","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"lockshift_map","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"lockshift_risk","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"lockshift_plan","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"lockshift_explain","arguments":{"id":"4588"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"lockshift_evidence_verify","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"lockshift_report_cbom","arguments":{"version":"1.6"}}}`,
		// Unconfirmed host probe MUST return structured error with packets_sent=false.
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"lockshift_probe","arguments":{"host":"unconfirmed.example:443"}}}`,
		// Oversized line (> 1 MiB) MUST return -32600 without killing session.
		oversized,
		// Session continues cleanly after oversized line.
		`{"jsonrpc":"2.0","id":13,"method":"ping"}`,
		// Path traversal MUST be rejected by confinement.
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"lockshift_scan","arguments":{"path":"../../etc"}}}`,
		// Malformed JSON and unknown method.
		`{not valid json`,
		`{"jsonrpc":"2.0","id":15,"method":"does/not/exist"}`,
	}

	resps, stderr := sendLines(t, wsDir, cfgDir, lines)
	if stderr != "" {
		t.Logf("stderr: %s", stderr)
	}

	// notifications/initialized produces no response, so expect 17 responses.
	if len(resps) != 17 {
		t.Fatalf("got %d responses, want 17", len(resps))
	}

	// #0 initialize (id=1)
	if resps[0].Error != nil || string(resps[0].ID) != "1" {
		t.Fatalf("initialize failed: %+v", resps[0])
	}
	initBytes, _ := json.Marshal(resps[0].Result)
	var initRes InitializeResult
	if err := json.Unmarshal(initBytes, &initRes); err != nil {
		t.Fatal(err)
	}
	if initRes.ProtocolVersion != "2025-03-26" || initRes.ServerInfo.Name != "lockshift" {
		t.Fatalf("unexpected initRes: %+v", initRes)
	}

	// #1 ping (id=2)
	if resps[1].Error != nil || string(resps[1].ID) != "2" {
		t.Fatalf("ping failed: %+v", resps[1])
	}

	// #2 tools/list (id=3) — assert exact 12 tools & NO dangerous mutating tools!
	listBytes, _ := json.Marshal(resps[2].Result)
	var listRes ListToolsResult
	if err := json.Unmarshal(listBytes, &listRes); err != nil {
		t.Fatal(err)
	}
	wantTools := map[string]bool{
		"lockshift_agent_contract":  false,
		"lockshift_scan":            false,
		"lockshift_map":             false,
		"lockshift_risk":            false,
		"lockshift_plan":            false,
		"lockshift_explain":         false,
		"lockshift_rehearse":        false,
		"lockshift_fix":             false,
		"lockshift_prove":           false,
		"lockshift_evidence_verify": false,
		"lockshift_report_cbom":     false,
		"lockshift_probe":           false,
	}
	for _, tl := range listRes.Tools {
		low := strings.ToLower(tl.Name)
		if strings.Contains(low, "apply") || strings.Contains(low, "back") || strings.Contains(low, "confirm") || strings.Contains(low, "irreversible") {
			t.Fatalf("forbidden tool exposed via MCP: %s", tl.Name)
		}
		if _, ok := wantTools[tl.Name]; !ok {
			t.Fatalf("unexpected tool exposed: %s", tl.Name)
		}
		wantTools[tl.Name] = true
		if tl.Name == "lockshift_fix" && !strings.Contains(tl.Description, "human confirmation") {
			t.Fatalf("lockshift_fix description must state human confirmation required: %q", tl.Description)
		}
		if tl.Name == "lockshift_probe" && !strings.Contains(tl.Description, "0 network packets") {
			t.Fatalf("lockshift_probe description must document 0 network packets for unconfirmed hosts: %q", tl.Description)
		}
	}
	for name, seen := range wantTools {
		if !seen {
			t.Fatalf("missing required tool %q in tools/list", name)
		}
	}

	// #3 agent contract
	tr, payload := callToolJSON(t, resps[3])
	if tr.IsError || payload["contract"] != "lockshift-agent-v1" {
		t.Fatalf("agent contract unexpected: isErr=%v payload=%v", tr.IsError, payload)
	}

	// #4 scan
	tr, payload = callToolJSON(t, resps[4])
	if tr.IsError {
		t.Fatalf("scan failed: %v", payload)
	}
	if payload["network_calls_made"] != float64(0) || payload["executed_scanned_code"] != false {
		t.Fatalf("scan safety metadata missing: %v", payload)
	}

	// #5 map
	tr, payload = callToolJSON(t, resps[5])
	if tr.IsError {
		t.Fatalf("map failed: %v", payload)
	}
	if payload["total_assets"].(float64) < 1 {
		t.Fatalf("expected >=1 asset from nginx.conf scan, got %v", payload)
	}

	// #6 risk
	tr, payload = callToolJSON(t, resps[6])
	if tr.IsError {
		t.Fatalf("risk failed: %v", payload)
	}

	// #7 plan
	tr, payload = callToolJSON(t, resps[7])
	if tr.IsError {
		t.Fatalf("plan failed: %v", payload)
	}
	planDoc, ok := payload["plan"].(map[string]any)
	if !ok {
		t.Fatalf("plan missing plan object: %v", payload)
	}
	steps, _ := planDoc["steps"].([]any)
	if len(steps) == 0 {
		t.Fatalf("expected at least 1 plan step, got %v", planDoc)
	}
	firstStep := steps[0].(map[string]any)
	stepID := firstStep["id"].(string)

	// #8 explain
	tr, payload = callToolJSON(t, resps[8])
	if tr.IsError || payload["kind"] != "algorithm" {
		t.Fatalf("explain 4588 failed: isErr=%v payload=%v", tr.IsError, payload)
	}

	// #9 evidence verify
	tr, payload = callToolJSON(t, resps[9])
	if tr.IsError || payload["valid"] != true {
		t.Fatalf("evidence verify failed: isErr=%v payload=%v", tr.IsError, payload)
	}

	// #10 report cbom
	tr, payload = callToolJSON(t, resps[10])
	if tr.IsError || payload["cbom"] == nil {
		t.Fatalf("cbom export failed: isErr=%v payload=%v", tr.IsError, payload)
	}

	// #11 unconfirmed probe MUST be blocked with packets_sent=false and IsError=true.
	tr, payload = callToolJSON(t, resps[11])
	if !tr.IsError {
		t.Fatalf("unconfirmed probe MUST set isError=true, got %v", payload)
	}
	if payload["error"] != "unconfirmed_host" || payload["packets_sent"] != false || payload["skip_reason"] != string(model.SkipUnconfirmed) {
		t.Fatalf("unconfirmed probe payload wrong: %v", payload)
	}

	// #12 oversized line -> -32600 Invalid Request
	if resps[12].Error == nil || resps[12].Error.Code != CodeInvalidRequest {
		t.Fatalf("oversized line should return -32600, got %+v", resps[12])
	}

	// #13 ping after oversized line succeeds cleanly!
	if resps[13].Error != nil || string(resps[13].ID) != "13" {
		t.Fatalf("ping after oversized line failed: %+v", resps[13])
	}

	// #14 path traversal rejected
	tr, payload = callToolJSON(t, resps[14])
	if !tr.IsError || payload["error"] != "path_confined" {
		t.Fatalf("path traversal should fail with path_confined, got isErr=%v payload=%v", tr.IsError, payload)
	}

	// #15 malformed JSON -> -32700 Parse error
	if resps[15].Error == nil || resps[15].Error.Code != CodeParseError {
		t.Fatalf("malformed JSON should return -32700, got %+v", resps[15])
	}

	// #16 unknown method -> -32601 Method not found
	if resps[16].Error == nil || resps[16].Error.Code != CodeMethodNotFound {
		t.Fatalf("unknown method should return -32601, got %+v", resps[16])
	}

	// Follow-up calls: lockshift_rehearse, lockshift_fix (.patch ONLY), lockshift_prove (pre).
	followLines := []string{
		`{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"lockshift_rehearse","arguments":{"step_id":"` + stepID + `","no_middlebox":true}}}`,
		`{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"lockshift_fix","arguments":{"step_id":"` + stepID + `","dry_run":true}}}`,
		`{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"lockshift_prove","arguments":{"step_id":"` + stepID + `","expect":"pre"}}}`,
	}
	followResps, _ := sendLines(t, wsDir, cfgDir, followLines)
	if len(followResps) != 3 {
		t.Fatalf("got %d follow-up responses, want 3", len(followResps))
	}

	// Rehearse
	tr, payload = callToolJSON(t, followResps[0])
	if tr.IsError {
		t.Fatalf("rehearse failed: %v", payload)
	}

	// Fix drafts .patch ONLY and MUST NOT modify nginx.conf!
	tr, payload = callToolJSON(t, followResps[1])
	if tr.IsError {
		t.Fatalf("fix failed: %v", payload)
	}
	if payload["patch_draft_only"] != true || payload["target_files_modified"] != false {
		t.Fatalf("fix safety flags wrong: %v", payload)
	}
	afterNginx, err := os.ReadFile(filepath.Join(wsDir, "nginx.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(origNginx, afterNginx) {
		t.Fatalf("lockshift_fix MUST NOT modify target nginx.conf!")
	}
	patchDir := filepath.Join(wsDir, ".lockshift", "patches", stepID)
	for _, fname := range []string{"forward.patch", "back.patch", "README.md"} {
		if _, err := os.Stat(filepath.Join(patchDir, fname)); err != nil {
			t.Fatalf("expected drafted %s in %s: %v", fname, patchDir, err)
		}
	}

	// Prove (expect=pre since nginx.conf was untouched)
	tr, payload = callToolJSON(t, followResps[2])
	if tr.IsError || payload["passed"] != true {
		t.Fatalf("prove pre failed: isErr=%v payload=%v", tr.IsError, payload)
	}
	if payload["live_probed"] != float64(0) {
		t.Fatalf("unconfirmed workspace host must not be probed during prove, got %v", payload["live_probed"])
	}
}

func TestConfinementRejectsSymlinkEscapeAndPubkeyInsideWorkspace(t *testing.T) {
	wsDir, cfgDir := makeSampleWorkspace(t)
	outside := t.TempDir()
	secretFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(wsDir, "escape-link")
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Fatal(err)
	}

	if _, _, err := confinePath(wsDir, "escape-link/secret.txt"); err == nil {
		t.Fatalf("expected symlink escape to be rejected")
	}
	if _, _, err := confinePath(wsDir, "../outside"); err == nil {
		t.Fatalf("expected .. traversal to be rejected")
	}
	if _, _, err := confinePath(wsDir, secretFile); err == nil {
		t.Fatalf("expected absolute path outside workspace to be rejected")
	}

	// Evidence verify MUST reject pubkey_path inside workspace.
	insidePub := filepath.Join(wsDir, "pub.json")
	if err := os.WriteFile(insidePub, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	resps, _ := sendLines(t, wsDir, cfgDir, []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lockshift_evidence_verify","arguments":{"pubkey_path":"` + filepath.ToSlash(insidePub) + `"}}}`,
	})
	tr, payload := callToolJSON(t, resps[0])
	if !tr.IsError || payload["error"] != "pubkey_inside_workspace" {
		t.Fatalf("expected pubkey_inside_workspace rejection, got isErr=%v payload=%v", tr.IsError, payload)
	}
}

func TestReadBoundedLineBoundary(t *testing.T) {
	wsDir, cfgDir := makeSampleWorkspace(t)
	srv, err := NewServer(Config{
		WorkspaceDir:    wsDir,
		MaxMessageBytes: 128,
		Stdin:           strings.NewReader(strings.Repeat("x", 129) + "\n" + `{"jsonrpc":"2.0","id":7,"method":"ping"}`),
		Stdout:          io.Discard,
		ConfirmationConfig: &model.ConfirmationConfig{
			ConfigDir:      cfgDir,
			ForbiddenRoots: []string{wsDir},
			Clock:          fixedClock,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	srv.stdout = &out
	if err := srv.Serve(context.Background()); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(parts) != 2 {
		t.Fatalf("expected 2 responses (error + ping), got %d: %q", len(parts), out.String())
	}
	var r1, r2 Response
	_ = json.Unmarshal([]byte(parts[0]), &r1)
	_ = json.Unmarshal([]byte(parts[1]), &r2)
	if r1.Error == nil || r1.Error.Code != CodeInvalidRequest {
		t.Fatalf("expected -32600 for 129-byte line, got %+v", r1)
	}
	if r2.Error != nil || string(r2.ID) != "7" {
		t.Fatalf("expected valid ping response after EOF without newline, got %+v", r2)
	}
}

func TestIncompleteEmptyScanSurfaced(t *testing.T) {
	emptyDir := t.TempDir()
	cfgDir := t.TempDir()
	resps, _ := sendLines(t, emptyDir, cfgDir, []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lockshift_scan","arguments":{}}}`,
	})
	tr, payload := callToolJSON(t, resps[0])
	if tr.IsError {
		t.Fatalf("empty scan returned tool error: %v", payload)
	}
	if payload["coverage_complete"] != false {
		t.Fatalf("expected coverage_complete=false for empty workspace, got %v", payload["coverage_complete"])
	}
}

func TestUnknownToolAndInvalidParams(t *testing.T) {
	wsDir, cfgDir := makeSampleWorkspace(t)
	resps, _ := sendLines(t, wsDir, cfgDir, []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lockshift_apply","arguments":{"step_id":"x"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lockshift_map","arguments":{"unknown_flag":true}}}`,
		`{"jsonrpc":"1.0","id":3,"method":"ping"}`,
	})
	if resps[0].Error == nil || resps[0].Error.Code != CodeInvalidParams {
		t.Fatalf("lockshift_apply must be rejected as unknown tool, got %+v", resps[0])
	}
	tr, payload := callToolJSON(t, resps[1])
	if !tr.IsError || payload["error"] != "invalid_arguments" {
		t.Fatalf("unknown argument should return invalid_arguments, got isErr=%v payload=%v", tr.IsError, payload)
	}
	if resps[2].Error == nil || resps[2].Error.Code != CodeInvalidRequest {
		t.Fatalf("jsonrpc 1.0 must return -32600, got %+v", resps[2])
	}
}
