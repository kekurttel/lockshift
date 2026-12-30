package main

import (
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestNormalizeFamily(t *testing.T) {
	cases := map[string]string{
		"prime256v1":            "P-256",
		"secp256r1":             "P-256",
		"RS256":                 "RSA",
		"RSA-OAEP":              "RSA",
		"ES256":                 "ECDSA",
		"mlkem768x25519-sha256": "ML-KEM",
		"X25519MLKEM768":        "ML-KEM",
		"des-ede3-cbc":          "3DES",
		"ssh-dss":               "DSA",
		"curve25519-sha256":     "X25519",
	}
	for in, want := range cases {
		if got := NormalizeFamily(in); got != want {
			t.Errorf("NormalizeFamily(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWilson95(t *testing.T) {
	iv := Wilson95(87, 100)
	if math.Abs(iv.Value-0.87) > 1e-9 {
		t.Fatalf("expected 0.87, got %v", iv.Value)
	}
	if iv.Low < 0.78 || iv.Low > 0.81 || iv.High < 0.91 || iv.High > 0.94 {
		t.Fatalf("unexpected Wilson interval for 87/100: [%.4f, %.4f]", iv.Low, iv.High)
	}
}

func TestScoreStratumMatchingAndMetrics(t *testing.T) {
	cases := []CaseData{
		{
			RelPath: "lang/go/c1/a.go",
			Stratum: "go",
			Labels: LabelFile{
				CaseID:  "c1",
				File:    "a.go",
				Scope:   "prod",
				Posture: "off-explicit",
				Labels: []Label{
					{ID: "l1", Span: [2]int{10, 12}, Family: "RSA", Params: map[string]any{"bits": 2048}, Use: "data-encryption", Class: "quantum", Must: true},
					{ID: "l2", Span: [2]int{20, 20}, Family: "X25519", Params: "unresolved", Use: "unknown", Class: "quantum", Must: true},
					{ID: "l3", Span: [2]int{30, 30}, Family: "RSA", Params: "unresolved", Use: "none", Class: "inventory", Must: true},
					{ID: "l4", Span: [2]int{40, 40}, Family: "ECDSA", Params: "unresolved", Use: "unknown", Class: "quantum", Must: true, Ambiguous: true},
				},
				Negatives: []Negative{
					{Span: [2]int{50, 50}, Why: "md5 cache key"},
				},
			},
		},
	}

	findings := []Finding{
		// Exact match to l1 (closest: line 11, inside span) with wrong known use -> HonestUnknown=0, FalseCertainty=1
		{File: "lang/go/c1/a.go", Line: 11, Family: "RS256", Params: map[string]any{"bits": 2048}, Use: "token", Class: "quantum", Confidence: "high", Posture: "off-explicit"},
		// Duplicate on l1 (farther: line 14, within ±2) -> counted in Duplicates & FP
		{File: "lang/go/c1/a.go", Line: 14, Family: "RSA", Params: map[string]any{"bits": 2048}, Use: "data-encryption", Class: "quantum", Confidence: "high"},
		// Match to l2 (unknown use) where scanner correctly says unknown
		{File: "lang/go/c1/a.go", Line: 20, Family: "curve25519", Params: "unresolved", Use: "unknown", Class: "quantum", Confidence: "medium"},
		// Inventory finding matches l3 (kept separate from main TP/FP)
		{File: "lang/go/c1/a.go", Line: 30, Family: "RSA", Params: "unresolved", Use: "none", Class: "inventory", Confidence: "high"},
		// Finding on ambiguous label l4 -> ignored
		{File: "lang/go/c1/a.go", Line: 40, Family: "ECDSA", Params: "unresolved", Use: "unknown", Class: "quantum", Confidence: "high"},
		// Hit on hard negative span 50 -> counts in HN rate and FP
		{File: "lang/go/c1/a.go", Line: 50, Family: "MD5", Params: "unresolved", Use: "none", Class: "weak", Confidence: "high"},
	}

	m := ScoreStratum("go", cases, findings, CoverageInfo{})
	if m.TP != 2 || m.FN != 0 || m.Duplicates != 1 || m.FP != 2 {
		t.Fatalf("unexpected counts: TP=%d FN=%d DUP=%d FP=%d", m.TP, m.FN, m.Duplicates, m.FP)
	}
	if m.InventoryTP != 1 || m.InventoryFP != 0 || m.InventoryFN != 0 {
		t.Fatalf("unexpected inventory counts: %d/%d/%d", m.InventoryTP, m.InventoryFP, m.InventoryFN)
	}
	if m.HardNegativeRate.Num != 1 || m.HardNegativeRate.Den != 1 {
		t.Fatalf("unexpected HN rate: %+v", m.HardNegativeRate)
	}
	if m.FalseCertainty.Num != 1 || m.FalseCertainty.Den != 2 {
		t.Fatalf("unexpected FalseCertainty: %+v", m.FalseCertainty)
	}
	if m.ParamsAccuracy.Num != 2 || m.ParamsAccuracy.Den != 2 {
		t.Fatalf("unexpected ParamsAccuracy: %+v", m.ParamsAccuracy)
	}
	if m.PostureAccuracy.Num != 1 || m.PostureAccuracy.Den != 1 {
		t.Fatalf("unexpected PostureAccuracy: %+v", m.PostureAccuracy)
	}
}

func TestDevCorpusAndManifestValid(t *testing.T) {
	devDir := filepath.Join("..", "dev")
	cases, err := LoadCorpus(devDir)
	if err != nil {
		t.Fatalf("LoadCorpus(dev): %v", err)
	}
	if len(cases) < 100 {
		t.Fatalf("expected >=100 dev cases, got %d", len(cases))
	}
	if err := ValidateCorpus(devDir, cases); err != nil {
		t.Fatalf("ValidateCorpus(dev): %v", err)
	}

	manifest := filepath.Join("..", "held-out.sha256")
	heldOutDir := filepath.Join(os.Getenv("HOME"), ".local/share/relock-held-out")
	if _, err := os.Stat(heldOutDir); err == nil {
		if err := VerifyManifest(heldOutDir, manifest); err != nil {
			t.Fatalf("VerifyManifest: %v", err)
		}
	}
}

func TestGenerateSyntheticKeyCases(t *testing.T) {
	gk, err := GenerateSyntheticKeyCases(t.TempDir())
	if err != nil {
		t.Fatalf("GenerateSyntheticKeyCases: %v", err)
	}
	if len(gk.Canaries) < 2 {
		t.Fatalf("expected >=2 canary secrets, got %d", len(gk.Canaries))
	}
	cases, err := LoadCorpus(gk.Dir)
	if err != nil {
		t.Fatalf("LoadCorpus(generated): %v", err)
	}
	if len(cases) != 6 {
		t.Fatalf("expected 6 generated key cases, got %d", len(cases))
	}
}

func TestLoadInventoryModelSchema(t *testing.T) {
	p := filepath.Join(t.TempDir(), "inventory.json")
	raw := `{
  "schema_version": "1.0.0",
  "assets": [
    {
      "kind": "public-key-encryption",
      "role": "encrypt",
      "use": "data-encryption",
      "scope": "prod",
      "confidence": "high",
      "quantum": "broken",
      "classical": "ok",
      "posture": "n/a",
      "algorithm": { "family": "RSA", "name": "RSA-OAEP", "bits": 3072, "params": "resolved" },
      "locator": { "file": "lang/go/src-go-01/wrap.go", "line": 14 }
    },
    {
      "kind": "library",
      "role": "none",
      "use": "none",
      "scope": "prod",
      "confidence": "high",
      "quantum": "unknown",
      "classical": "n/a",
      "algorithm": { "family": "RSA", "name": "jsonwebtoken", "params": "unresolved(library)" },
      "locator": { "file": "deps/dep-npm-01/package-lock.json", "line": 5 }
    }
  ],
  "coverage": {
    "skipped": [{ "path": "keys/key-broken-der/corrupt.der", "why": "parse-error" }]
  }
}`
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, cov, err := LoadInventory(p)
	if err != nil {
		t.Fatalf("LoadInventory: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	if findings[0].Class != "quantum" || findings[1].Class != "inventory" {
		t.Fatalf("unexpected classes: %q, %q", findings[0].Class, findings[1].Class)
	}
	if !ParamsEqual(map[string]any{"bits": 3072}, findings[0].Params) {
		t.Fatalf("expected bits=3072, got %#v", findings[0].Params)
	}
	if len(cov.SkippedFiles) != 1 || cov.SkippedFiles[0] != "keys/key-broken-der/corrupt.der" {
		t.Fatalf("unexpected skipped files: %#v", cov.SkippedFiles)
	}
}
