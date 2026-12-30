package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/risk"
)

func TestExportOpenVEX_MappingsAndHonesty(t *testing.T) {
	excValid := "exc-valid"
	excExpired := "exc-expired"
	secretPEM := "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7\n-----END PRIVATE KEY-----"
	hostPath := "/home/alice/secret-repo/certs/key.pem"

	inv := &model.Inventory{
		SchemaVersion: model.SchemaVersion,
		WorkspaceID:   "ws-vex",
		GeneratedAt:   "2026-12-26T10:00:00Z",
		ToolVersion:   "0.6.0",
		KBDate:        "2026-12-26",
		Assets: []model.Asset{
			{
				ID:        "a-proved",
				System:    "edge",
				Kind:      model.KindProtocolConfig,
				Scope:     model.ScopeProd,
				Algorithm: model.Algorithm{Family: "ML-KEM", Name: "X25519MLKEM768", Params: "resolved"},
				Quantum:   model.QuantumPQC,
				Classical: model.ClassicalOK,
				Diversity: model.DiversityHybrid,
				State:     model.StateProved,
				Locator:   model.Locator{Canonical: "edge:nginx.conf", File: "nginx.conf"},
			},
			{
				ID:        "a-pqc",
				System:    "api",
				Kind:      model.KindKeyExchange,
				Scope:     model.ScopeProd,
				Algorithm: model.Algorithm{Family: "ML-KEM", Name: "ML-KEM-768", Params: "resolved"},
				Quantum:   model.QuantumPQC,
				Classical: model.ClassicalOK,
				Diversity: model.DiversityLatticeOnly,
				State:     model.StateOpen,
				Locator:   model.Locator{Canonical: "api:tls.go", File: "tls.go"},
			},
			{
				ID:          "a-excepted",
				System:      "legacy",
				Kind:        model.KindSignature,
				Scope:       model.ScopeProd,
				Algorithm:   model.Algorithm{Family: "RSA", Name: "RSA-2048", Params: "resolved"},
				Quantum:     model.QuantumBroken,
				Classical:   model.ClassicalOK,
				State:       model.StateExcepted,
				ExceptionID: &excValid,
				Locator:     model.Locator{Canonical: "legacy:jwt.go", File: "jwt.go"},
			},
			{
				ID:          "a-exp-exc",
				System:      "legacy",
				Kind:        model.KindSignature,
				Scope:       model.ScopeProd,
				Algorithm:   model.Algorithm{Family: "RSA", Name: "RSA-1024", Params: "resolved"},
				Quantum:     model.QuantumBroken,
				Classical:   model.ClassicalBroken,
				State:       model.StateExcepted,
				ExceptionID: &excExpired,
				Locator:     model.Locator{Canonical: "legacy:old.go", File: "old.go"},
			},
			{
				ID:        "a-read",
				System:    "edge",
				Kind:      model.KindProtocolConfig,
				Scope:     model.ScopeProd,
				Algorithm: model.Algorithm{Family: "ECDH", Name: "X25519", Params: "resolved"},
				Quantum:   model.QuantumBroken,
				Classical: model.ClassicalWarned,
				State:     model.StateOpen,
				Locator:   model.Locator{Canonical: "edge:tls.conf", File: "tls.conf"},
			},
			{
				ID:        "a-forge",
				System:    "auth",
				Kind:      model.KindSignature,
				Scope:     model.ScopeProd,
				Algorithm: model.Algorithm{Family: "ECDSA", Name: "ES256", Params: "resolved"},
				Quantum:   model.QuantumBroken,
				Classical: model.ClassicalWarned,
				State:     model.StateOpen,
				Locator:   model.Locator{Canonical: "auth:token.go", File: "token.go"},
			},
			{
				ID:        "a-weak",
				System:    "db",
				Kind:      model.KindHash,
				Scope:     model.ScopeProd,
				Algorithm: model.Algorithm{Family: "SHA-1", Name: "SHA-1", Params: "resolved"},
				Quantum:   model.QuantumWeakened,
				Classical: model.ClassicalWeak,
				State:     model.StateOpen,
				Locator:   model.Locator{Canonical: "db:hash.py", File: "hash.py"},
			},
			{
				ID:        "a-unknown",
				System:    "misc",
				Kind:      model.KindLibrary,
				Scope:     model.ScopeProd,
				Algorithm: model.Algorithm{Family: "Unknown", Name: "custom-crypto", Params: "unresolved(env)"},
				Quantum:   model.QuantumUnknown,
				Classical: model.ClassicalNA,
				State:     model.StateOpen,
				Locator:   model.Locator{Canonical: "misc:lib.go", Package: "example.com/crypto", PackageVersion: "1.2.3"},
			},
			{
				ID:        "a-tell-us-qbroken",
				System:    "misc",
				Kind:      model.KindPrivateKey,
				Scope:     model.ScopeProd,
				Algorithm: model.Algorithm{Family: "RSA", Name: "rsa.generate_private_key", Params: "resolved"},
				Quantum:   model.QuantumBroken,
				Classical: model.ClassicalOK,
				State:     model.StateOpen,
				Locator:   model.Locator{Canonical: "misc:a.py", File: "a.py"},
			},
			{
				ID:        "a-gone",
				System:    "old",
				Kind:      model.KindSignature,
				Scope:     model.ScopeProd,
				Algorithm: model.Algorithm{Family: "MD5", Name: "MD5", Params: "resolved"},
				Quantum:   model.QuantumBroken,
				Classical: model.ClassicalBroken,
				State:     model.StateGone,
				Locator:   model.Locator{Canonical: "old:dead.go"},
			},
		},
		Coverage: model.CoverageRecord{
			FilesSeen:   10,
			FilesParsed: 8,
			NotLookedAt: []string{"archives at " + hostPath, "HSMs"},
			Complete:    false,
		},
	}

	riskRep := &risk.Report{
		AsOf: "2026-12-26",
		Items: []risk.Item{
			{AssetID: "a-exp-exc", Lane: risk.LaneBrokenToday, Classical: model.ClassicalBroken},
			{AssetID: "a-read", Lane: risk.LaneQuantumReadLater, Quantum: model.QuantumBroken},
			{AssetID: "a-forge", Lane: risk.LaneQuantumForgeLater, Quantum: model.QuantumBroken},
			{AssetID: "a-weak", Lane: risk.LaneClassicalWeak, Classical: model.ClassicalWeak},
			{AssetID: "a-unknown", Lane: risk.LaneTellUs, Quantum: model.QuantumUnknown},
			{AssetID: "a-tell-us-qbroken", Lane: risk.LaneTellUs, Quantum: model.QuantumBroken, Classical: model.ClassicalOK},
		},
	}

	excFile := &model.ExceptionsFile{
		Exceptions: []model.Exception{
			{
				ID:      excValid,
				AssetID: "a-excepted",
				Reason:  "legacy partner " + secretPEM + " from " + hostPath + "\x1b[31m",
				Until:   "2027-06-30",
				State:   model.ExceptionActive,
			},
			{
				ID:      excExpired,
				AssetID: "a-exp-exc",
				Reason:  "old waiver",
				Until:   "2026-01-15",
				State:   model.ExceptionActive,
			},
		},
	}

	in := ReportInput{
		Inventory:   inv,
		Risk:        riskRep,
		Exceptions:  excFile,
		ToolVersion: "0.6.0",
		GeneratedAt: "2026-12-26T10:00:00Z",
		AsOf:        "2026-12-26",
	}

	data, err := ExportOpenVEX(in)
	if err != nil {
		t.Fatalf("ExportOpenVEX: %v", err)
	}
	raw := string(data)

	// Determinism check.
	data2, err := ExportOpenVEX(in)
	if err != nil || string(data2) != raw {
		t.Fatalf("ExportOpenVEX is not deterministic")
	}

	// Secret, host path, and ANSI escape checks.
	for _, forbidden := range []string{"BEGIN PRIVATE KEY", "MIIBVQIB", "/home/alice", "\x1b[31m"} {
		if strings.Contains(raw, forbidden) {
			t.Errorf("OpenVEX output leaked %q", forbidden)
		}
	}

	var doc openVEXDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if doc.Context != "https://openvex.dev/ns/v0.2.0" {
		t.Errorf("got @context %q, want OpenVEX v0.2.0", doc.Context)
	}
	if doc.Version != 1 || doc.ID == "" || doc.Timestamp != "2026-12-26T10:00:00Z" {
		t.Errorf("unexpected metadata: id=%q ver=%d ts=%q", doc.ID, doc.Version, doc.Timestamp)
	}
	if !strings.Contains(doc.Role, "NOT a certification") || !strings.Contains(doc.Tooling, "not_covered:") {
		t.Errorf("missing non-certification / not_covered metadata: role=%q tooling=%q", doc.Role, doc.Tooling)
	}

	byAsset := make(map[string]openVEXStatement)
	var hasNotCoveredStmt bool
	for _, st := range doc.Statements {
		if st.Vulnerability.Name == "LOCKSHIFT-NOT-COVERED" {
			hasNotCoveredStmt = true
			if st.Status != "under_investigation" {
				t.Errorf("not-covered status = %q, want under_investigation", st.Status)
			}
			continue
		}
		if len(st.Products) == 0 {
			t.Errorf("statement %+v has no products", st)
			continue
		}
		aid := st.Products[0].Identifiers["lockshift:asset_id"]
		byAsset[aid] = st
	}
	if !hasNotCoveredStmt {
		t.Error("expected LOCKSHIFT-NOT-COVERED statement for incomplete scan")
	}
	if _, found := byAsset["a-gone"]; found {
		t.Error("gone asset must not be emitted in OpenVEX")
	}

	check := func(id, wantStatus string) openVEXStatement {
		t.Helper()
		st, ok := byAsset[id]
		if !ok {
			t.Fatalf("missing statement for %s", id)
		}
		if st.Status != wantStatus {
			t.Errorf("%s: got status %q, want %q", id, st.Status, wantStatus)
		}
		return st
	}

	check("a-proved", "fixed")

	pqc := check("a-pqc", "not_affected")
	if pqc.Justification != "vulnerable_code_not_present" {
		t.Errorf("a-pqc justification = %q", pqc.Justification)
	}
	if !strings.Contains(pqc.StatusNotes, "lattice-only") {
		t.Errorf("a-pqc should note lattice-only diversity: %q", pqc.StatusNotes)
	}

	exc := check("a-excepted", "under_investigation")
	if !strings.Contains(exc.ImpactStatement, excValid) || !strings.Contains(exc.ImpactStatement, "2027-06-30") || !strings.Contains(exc.ImpactStatement, "[redacted-secret]") {
		t.Errorf("a-excepted impact_statement missing reason/expiry/redaction: %q", exc.ImpactStatement)
	}
	if strings.Contains(strings.ToLower(exc.ImpactStatement), "safe") {
		t.Errorf("a-excepted must never claim safe: %q", exc.ImpactStatement)
	}

	expExc := check("a-exp-exc", "affected")
	if !strings.Contains(expExc.ActionStatement, "expired") || expExc.ActionStatement == "" {
		t.Errorf("expired exception should be affected with expiry note: %q", expExc.ActionStatement)
	}

	read := check("a-read", "affected")
	if !strings.Contains(read.ActionStatement, "X25519MLKEM768") || !strings.Contains(read.ActionStatement, "no public break") {
		t.Errorf("a-read action_statement missing expected guidance: %q", read.ActionStatement)
	}

	forge := check("a-forge", "affected")
	if forge.ActionStatement == "" || !strings.Contains(forge.ActionStatement, "not a predicted Q-day") {
		t.Errorf("a-forge action_statement = %q", forge.ActionStatement)
	}

	weak := check("a-weak", "affected")
	if weak.ActionStatement == "" {
		t.Error("a-weak missing required action_statement")
	}

	unk := check("a-unknown", "under_investigation")
	if unk.Products[0].Identifiers["purl"] != "pkg:generic/example.com%2Fcrypto@1.2.3" {
		t.Errorf("a-unknown purl = %q", unk.Products[0].Identifiers["purl"])
	}

	tellUs := check("a-tell-us-qbroken", "under_investigation")
	if !strings.Contains(tellUs.StatusNotes, "follow-up questions") {
		t.Errorf("a-tell-us-qbroken status_notes = %q", tellUs.StatusNotes)
	}
}

func TestExportOpenVEX_NilAndEmpty(t *testing.T) {
	if _, err := ExportOpenVEX(ReportInput{}); err == nil {
		t.Fatal("expected error for nil inventory")
	}
	data, err := ExportOpenVEX(ReportInput{
		Inventory: &model.Inventory{
			WorkspaceID: "empty-ws",
			Coverage:    model.CoverageRecord{Complete: true},
		},
		AsOf: "2026-12-26",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"statements": []`) {
		t.Errorf("empty complete inventory should emit empty array statements:\n%s", data)
	}
}
