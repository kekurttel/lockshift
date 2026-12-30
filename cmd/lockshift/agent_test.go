package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAgentContractIsMachineReadable(t *testing.T) {
	dir := t.TempDir()
	code, out, errOut := lockshiftIn(t, dir, "--json", "agent")
	wantExit(t, ExitOK, code, out, errOut)
	if errOut != "" {
		t.Fatalf("agent should not write diagnostics on success: %q", errOut)
	}
	var g agentGuide
	if err := json.Unmarshal([]byte(out), &g); err != nil {
		t.Fatalf("agent --json is not valid JSON: %v\n%s", err, out)
	}
	if g.Contract != "lockshift-agent-v1" {
		t.Fatalf("contract = %q, want lockshift-agent-v1", g.Contract)
	}
	if g.Version == "" || g.ScanHint == "" {
		t.Fatalf("missing version or scan hint: %+v", g)
	}
	if !g.NoNetworkOnScan || !g.NeverRunScanned {
		t.Fatalf("safety defaults must be declared true")
	}
	if len(g.Commands) == 0 || len(g.ExitCodes) == 0 || len(g.Enums) == 0 || len(g.JSONShapes) == 0 {
		t.Fatalf("agent contract is incomplete")
	}
	seen := map[string]bool{}
	for _, c := range g.Commands {
		seen[c.Name] = true
		if c.Usage == "" {
			t.Errorf("command %q has no usage line", c.Name)
		}
	}
	for _, name := range []string{"scan", "map", "risk", "plan", "fix", "rehearse", "back", "apply", "prove", "report", "evidence", "agent"} {
		if !seen[name] {
			t.Errorf("agent contract does not list %q", name)
		}
	}
	// Every documented command doc must be represented in the contract too.
	for _, d := range commandDocs {
		if !seen[d.name] {
			t.Errorf("documented command %q is missing from the agent contract", d.name)
		}
	}
	// The contract must not leak or invite execution of scanned code.
	joined := strings.ToLower(out)
	if strings.Contains(joined, "never_executes_scanned_code\": false") {
		t.Fatalf("contract must not claim to execute scanned code")
	}
}

func TestAgentContractIsBilingual(t *testing.T) {
	dir := t.TempDir()
	code, out, errOut := lockshiftIn(t, dir, "--json", "--lang", "tr", "agent")
	wantExit(t, ExitOK, code, out, errOut)
	if !strings.Contains(out, "dizin") {
		t.Fatalf("--lang tr should produce Turkish guidance, got first 260 chars: %.260s", out)
	}
	code, out, errOut = lockshiftIn(t, dir, "agent")
	wantExit(t, ExitOK, code, out, errOut)
	if !strings.Contains(out, "lockshift-agent-v1") {
		t.Fatalf("plain agent output should name the contract")
	}
	code, out, errOut = lockshiftIn(t, dir, "--lang", "tr", "agent")
	wantExit(t, ExitOK, code, out, errOut)
	if !strings.Contains(out, "agent sözleşmesi") {
		t.Fatalf("plain --lang tr agent output should be Turkish")
	}
}
