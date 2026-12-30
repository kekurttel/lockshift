package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckNumbersMatchesAndRejectsDrift(t *testing.T) {
	dir := t.TempDir()
	resPath := filepath.Join(dir, "held-out.json")
	sample := `{
  "version": "v0.5.0",
  "set": "held-out",
  "code_macro": {
    "name": "code-macro",
    "cases": 30,
    "precision": {"value": 0.8486, "low": 0.70, "high": 0.93, "num": 28, "den": 33},
    "recall": {"value": 0.728, "low": 0.55, "high": 0.86, "num": 28, "den": 38},
    "f1": 0.7837,
    "hard_negative_rate": {"value": 0.0, "low": 0.0, "high": 0.2, "num": 0, "den": 12},
    "use_accuracy": {"value": 0.615, "low": 0.4, "high": 0.8, "num": 16, "den": 26},
    "false_certainty": {"value": 0.058, "low": 0.01, "high": 0.2, "num": 2, "den": 34},
    "honest_unknown": {"value": 0.552, "low": 0.3, "high": 0.7, "num": 10, "den": 18},
    "params_accuracy": {"value": 0.802, "low": 0.6, "high": 0.9, "num": 20, "den": 25}
  },
  "languages": [],
  "infra": [],
  "canary_hits": 0
}`
	if err := os.WriteFile(resPath, []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}
	known, err := loadKnownPercentages([]string{resPath})
	if err != nil {
		t.Fatal(err)
	}

	goodREADME := `# Lockshift

## Benchmark Results

Held-out split (70% dev / 30% held-out):

- Macro Precision: 84.9% (95% CI 70.0%–93.0%)
- Macro Recall: 72.8% (rounded 73%)
- Macro F1: 78.37%
- Hard-negative rate: 0.0%
- False certainty: 5.8%

## Next Section

Unrelated text claiming 99.9% uptime.
`
	checked, mismatches, err := checkReadme(goodREADME, known)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(mismatches) != 0 {
		t.Fatalf("expected 0 mismatches, got %+v", mismatches)
	}
	if checked < 6 {
		t.Fatalf("expected >= 6 checked percentages, got %d", checked)
	}

	badREADME := `# Lockshift

## Benchmark Results

- Macro Precision: 99.4%
`
	_, mismatches, err = checkReadme(badREADME, known)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(mismatches) != 1 || mismatches[0].Raw != "99.4%" {
		t.Fatalf("expected mismatch on 99.4%%, got %+v", mismatches)
	}

	if _, _, err := checkReadme("# Lockshift\n\nNo metrics here.\n", known); err == nil {
		t.Fatal("expected error when README has no benchmark section")
	}
}
