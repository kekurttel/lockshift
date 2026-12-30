package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kekurttel/lockshift/internal/model"
)

func sampleInventory() *model.Inventory {
	bits := 2048
	curve := "P-256"
	oid := "1.2.840.10045.3.1.7"
	excID := "exc-2026-001"
	return &model.Inventory{
		SchemaVersion: model.SchemaVersion,
		WorkspaceID:   "ws-1",
		GeneratedAt:   "2026-12-26T12:00:00Z",
		ToolVersion:   "0.1.0",
		KBDate:        "2026-12-26",
		KBStale:       false,
		Assets: []model.Asset{
			{
				ID:        "001122334455",
				System:    "api",
				Kind:      model.KindSignature,
				Use:       model.UseToken,
				UseReason: "U2",
				Role:      model.RoleSign,
				Scope:     model.ScopeProd,
				Algorithm: model.Algorithm{
					Family: "ECDSA",
					Name:   "ES256",
					Curve:  &curve,
					OID:    &oid,
					Params: "resolved",
				},
				Quantum:     model.QuantumBroken,
				Classical:   model.ClassicalWarned,
				Posture:     model.PostureNA,
				Diversity:   model.DiversityClassical,
				ExceptionID: &excID,
				Locator: model.Locator{
					Canonical: "api:auth/jwt.go#Sign#0",
					File:      "auth/jwt.go",
					Line:      42,
				},
				Sources: []model.SourceRecord{{
					Source:     model.SourceCode,
					RuleID:     "GO-JWT-TOK",
					Evidence:   "jwt.NewWithClaims(jwt.SigningMethodES256)",
					Confidence: model.ConfidenceHigh,
				}},
				Confidence: model.ConfidenceHigh,
				FirstSeen:  "2026-12-26T12:00:00Z",
				LastSeen:   "2026-12-26T12:00:00Z",
				State:      model.StateExcepted,
			},
			{
				ID:     "aabbccddeeff",
				System: "edge",
				Kind:   model.KindPrivateKey,
				Use:    model.UseUnknown,
				Role:   model.RoleLoad,
				Scope:  model.ScopeProd,
				Algorithm: model.Algorithm{
					Family: "RSA",
					Name:   "RSA-2048",
					Bits:   &bits,
					Params: "unresolved(env)",
				},
				Quantum:   model.QuantumBroken,
				Classical: model.ClassicalOK,
				Posture:   model.PostureNA,
				Diversity: model.DiversityClassical,
				Suppression: &model.Suppression{
					Kind:    "inline",
					RuleID:  "KEY-PEM-PKCS8",
					Reason:  "legacy fixture",
					AddedAt: "2026-12-26",
				},
				Locator: model.Locator{
					Canonical: "edge:keys/server.key#key",
					File:      "keys/server.key",
				},
				Sources: []model.SourceRecord{{
					Source:     model.SourceKey,
					RuleID:     "KEY-PEM-PKCS8",
					Evidence:   "RSA private key metadata only",
					Confidence: model.ConfidenceHigh,
				}},
				Confidence: model.ConfidenceHigh,
				FirstSeen:  "2026-12-26T12:00:00Z",
				LastSeen:   "2026-12-26T12:00:00Z",
				State:      model.StateSuppressed,
			},
		},
		Coverage: model.CoverageRecord{
			Scan:        "scan-1",
			FilesParsed: 12,
			HostsProbed: 1,
			AssetsFound: 2,
			NotLookedAt: []string{"archives: 2", "HSMs"},
			Complete:    true,
		},
	}
}

func TestExportCBOM_16And17_ExtensionsAndStrict(t *testing.T) {
	inv := sampleInventory()

	// 1. CycloneDX 1.6 with extensions (default)
	res16, err := ExportCBOM(inv, CBOMOptions{
		Version:      CBOMVersion16,
		Extensions:   true,
		EvidenceHead: "sha256:deadbeef",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res16.CompanionCoverage != nil {
		t.Fatal("did not expect companion coverage in extensions mode")
	}
	raw16 := string(res16.CBOMJSON)
	for _, want := range []string{
		`"specVersion": "1.6"`,
		`"curve": "P-256"`,
		`"lockshift:classical"`,
		`"warned"`,
		`"lockshift:params"`,
		`"unresolved(env)"`,
		`"lockshift:evidence_head"`,
		`"sha256:deadbeef"`,
		`"lockshift:not_looked_at"`,
		`"lockshift:exception_id"`,
		`"lockshift:suppression"`,
	} {
		if !strings.Contains(raw16, want) {
			t.Fatalf("CBOM 1.6 missing %s\n%s", want, raw16)
		}
	}
	// Ensure no private key value field is ever emitted.
	if strings.Contains(raw16, `"value": "-----BEGIN`) || strings.Contains(raw16, `"relatedCryptoMaterialProperties": {`) && strings.Contains(raw16, `"private-key"`) && strings.Contains(raw16, `"BEGIN PRIVATE`) {
		t.Fatal("private key material leaked into CBOM")
	}

	// Verify valid JSON structure and explicit no-value on relatedCryptoMaterialProperties.
	var parsed16 map[string]any
	if err := json.Unmarshal(res16.CBOMJSON, &parsed16); err != nil {
		t.Fatal(err)
	}
	comps := parsed16["components"].([]any)
	for _, c := range comps {
		cm := c.(map[string]any)
		cp := cm["cryptoProperties"].(map[string]any)
		if rcm, ok := cp["relatedCryptoMaterialProperties"].(map[string]any); ok {
			if _, hasVal := rcm["value"]; hasVal {
				t.Fatal("relatedCryptoMaterialProperties MUST NOT contain value")
			}
		}
	}

	// 2. CycloneDX 1.7 with extensions uses ellipticCurve and algorithmFamily
	res17, err := ExportCBOM(inv, CBOMOptions{Version: CBOMVersion17, Extensions: true})
	if err != nil {
		t.Fatal(err)
	}
	raw17 := string(res17.CBOMJSON)
	for _, want := range []string{
		`"specVersion": "1.7"`,
		`"ellipticCurve": "P-256"`,
		`"algorithmFamily": "ECDSA"`,
	} {
		if !strings.Contains(raw17, want) {
			t.Fatalf("CBOM 1.7 missing %s", want)
		}
	}
	if strings.Contains(raw17, `"curve": "P-256"`) {
		t.Fatal("CBOM 1.7 should use ellipticCurve instead of deprecated curve")
	}

	// 3. Strict mode strips lockshift:* and emits companion coverage JSON
	resStrict, err := ExportCBOM(inv, CBOMOptions{Version: CBOMVersion16, Strict: true, EvidenceHead: "sha256:abc"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(resStrict.CBOMJSON), `"name": "lockshift:`) {
		t.Fatal("strict CBOM must not contain lockshift:* properties")
	}
	if len(resStrict.CompanionCoverage) == 0 {
		t.Fatal("strict CBOM must emit CompanionCoverage")
	}
	if len(resStrict.UnmappableFields) == 0 {
		t.Fatal("expected explicit UnmappableFields list")
	}
}

func TestExportSARIF_210(t *testing.T) {
	inv := sampleInventory()
	data, err := ExportSARIF(inv, "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("got SARIF version %v, want 2.1.0", doc["version"])
	}
	runs := doc["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("expected 1 run, got %d", len(runs))
	}
	run := runs[0].(map[string]any)
	results := run["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	raw := string(data)
	for _, want := range []string{`"GO-JWT-TOK"`, `"CWE-327"`, `"lockshiftAssetId/v1"`, `"coverageComplete": true`, `"auth/jwt.go"`} {
		if !strings.Contains(raw, want) {
			t.Fatalf("SARIF missing %s", want)
		}
	}
	// Warned curve message must NOT use forbidden terms like "broken" or "unsafe".
	r0 := results[0].(map[string]any)
	msg := strings.ToLower(r0["message"].(map[string]any)["text"].(string))
	if strings.Contains(msg, "unsafe") || strings.Contains(msg, "cracked") {
		t.Fatalf("forbidden wording in warned finding: %s", msg)
	}
}
