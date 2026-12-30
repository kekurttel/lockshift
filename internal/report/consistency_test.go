package report

import (
	"encoding/csv"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/kekurttel/lockshift/internal/model"
)

func allTexts(t *testing.T, in ReportInput) map[string]string {
	t.Helper()
	out := make(map[string]string)
	for _, lang := range []string{"en", "tr"} {
		in.Lang = lang
		for _, format := range []string{"md", "html"} {
			in.Format = format
			for name, render := range map[string]func(ReportInput) ([]byte, error){"management": RenderManagement, "assessor": RenderAssessor} {
				b, err := render(in)
				if err != nil {
					t.Fatal(err)
				}
				out[name+"-"+format+"-"+lang] = string(b)
			}
		}
		b, err := RenderStatus(in)
		if err != nil {
			t.Fatal(err)
		}
		out["status-md-"+lang] = string(b)
	}
	return out
}

// each checks that every rendered report in a language contains the given text.
func each(t *testing.T, texts map[string]string, en, tr string) {
	t.Helper()
	for name, text := range texts {
		want := en
		if strings.HasSuffix(name, "-tr") {
			want = tr
		}
		if !strings.Contains(text, want) {
			t.Errorf("%s does not say %q", name, want)
		}
	}
}

func TestConfiguredHostIsNotReportedAsProbed(t *testing.T) {
	in := sampleReportInput(t, "2026-12-26")
	in.Inventory.Coverage.Complete = true
	in.Workspace.Hosts = []model.Host{{Address: "10.1.2.3", Port: 9443, Protocol: "tls"}}

	s := ComputeSummary(in)
	if s.CoverageComplete || s.HostsNotProbed != 1 {
		t.Fatalf("a host nobody probed counts as covered: %+v", s)
	}
	texts := allTexts(t, in)
	each(t, texts, "Coverage is INCOMPLETE", "Kapsam EKSİK")
	if a := texts["assessor-md-en"]; strings.Contains(a, "Confirmed host probed: 10.1.2.3:9443") || !strings.Contains(a, "never probed:** 10.1.2.3:9443") {
		t.Fatal("assessor package claims an unprobed host was probed")
	}
	if strings.Contains(texts["status-md-en"], "10.1.2.3") {
		t.Fatal("public status names an internal host")
	}

	in.Inventory.Assets = append(in.Inventory.Assets, model.Asset{
		ID: "probe-1", Kind: model.KindProtocolConfig, Scope: model.ScopeProd, State: model.StateOpen,
		Locator: model.Locator{Canonical: "net:tls://10.1.2.3:9443", Host: "10.1.2.3", Port: 9443},
		Sources: []model.SourceRecord{{Source: model.SourceTLS, RuleID: "NET-TLS-KEX"}},
	})
	in.Inventory.Coverage.HostsProbed = 3 // three probe runs of the same host
	if s := ComputeSummary(in); !s.CoverageComplete || s.HostsProbed != 1 || s.HostsNotProbed != 0 {
		t.Fatalf("probed host: complete=%v probed=%d notProbed=%d", s.CoverageComplete, s.HostsProbed, s.HostsNotProbed)
	}
}

func TestIncompleteScanStaysIncompleteAfterProbe(t *testing.T) {
	in := sampleReportInput(t, "2026-12-26")
	reason := "parse-error"
	in.Inventory.Coverage.Complete = true // what `lockshift probe` writes back
	in.Inventory.Coverage.IncompleteReason = &reason
	if ComputeSummary(in).CoverageComplete {
		t.Fatal("scan with a recorded incomplete reason is reported as complete")
	}
}

func TestExpiredExceptionIsShownAsExpired(t *testing.T) {
	in := sampleReportInput(t, "2026-12-26")
	base := model.Exception{ID: "exc-old", Owner: "alice", ApprovedBy: "alice", State: model.ExceptionActive}
	for until, want := range map[string]model.ExceptionState{
		"2026-12-25": model.ExceptionExpired,
		"2026-12-26": model.ExceptionExpiringSoon, // the last day still counts
		"2027-01-25": model.ExceptionExpiringSoon,
		"2027-01-26": model.ExceptionActive,
	} {
		base.Until = until
		if got := effectiveExceptionState(base, "2026-12-26"); got != want {
			t.Errorf("until %s: got %s, want %s", until, got, want)
		}
	}

	base.Until = "2026-11-01"
	in.Exceptions = &model.ExceptionsFile{Exceptions: []model.Exception{base}}
	texts := allTexts(t, in)
	if m := texts["management-md-en"]; !strings.Contains(m, "1 formal exception (0 expiring within 30 days, 1 expired)") {
		t.Errorf("management page hides the expired exception:\n%s", m)
	}
	if a := texts["assessor-md-en"]; !strings.Contains(a, "| true |  |  | expired |") {
		t.Error("assessor register shows an expired, self-approved exception as active")
	}
	if a := texts["assessor-md-tr"]; !strings.Contains(a, "| süresi doldu |") {
		t.Error("TR register does not show the exception as expired")
	}
}

func TestFailedEvidenceIsOnPageOneEverywhere(t *testing.T) {
	in := sampleReportInput(t, "2026-12-26")
	in.Evidence.Verified, in.Evidence.SignatureStatus = false, SignatureInvalid
	in.Evidence.Problem = "line 2: prev_hash mismatch"
	texts := allTexts(t, in)
	each(t, texts, "FAILED verification", "GEÇEMEDİ")
	for name, text := range texts {
		if strings.Contains(text, "This verifies integrity and order") || strings.Contains(text, "bütünlüğünü ve sırasını doğrular") {
			t.Errorf("%s still claims integrity", name)
		}
	}
	if b, _ := RenderStatusBadge(in); !strings.Contains(string(b), "evidence check failed") {
		t.Errorf("badge: %s", b)
	}
}

func TestNoFindingsIsNeverASafetyClaim(t *testing.T) {
	in := sampleReportInput(t, "2026-12-26")
	in.Inventory.Assets, in.Risk, in.Plan = nil, nil, nil
	in.Inventory.Coverage.Complete = true
	each(t, allTexts(t, in), "No findings does not mean the system is safe", "güvenli olduğu anlamına gelmez")
	b, err := RenderStatusBadge(in)
	if err != nil || strings.Contains(string(b), "proved") || strings.Contains(string(b), "green") {
		t.Fatalf("badge for an empty inventory: %s (%v)", b, err)
	}
}

func TestSingularAndPlural(t *testing.T) {
	in := sampleReportInput(t, "2026-12-26")
	for name, text := range allTexts(t, in) {
		for _, bad := range []string{" 1 items", " 1 steps", " 1 formal exceptions", " 1 days", " 1 overdue vendor replies", "**1 items", "item(s)"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s contains %q", name, bad)
			}
		}
	}
}

// inventoryWithEdgeCases has a gone asset, two call sites sharing one ID, and a live endpoint.
func inventoryWithEdgeCases() *model.Inventory {
	asset := func(id, file string, line int, state model.AssetState) model.Asset {
		return model.Asset{
			ID: id, Kind: model.KindPrivateKey, Scope: model.ScopeProd, State: state, Quantum: model.QuantumBroken,
			Algorithm: model.Algorithm{Family: "RSA", Name: "RSA.Create"},
			Locator:   model.Locator{Canonical: "default:" + file, File: file, Line: line},
			Sources:   []model.SourceRecord{{Source: model.SourceCode, RuleID: "CS-RSA-GEN"}},
		}
	}
	live := asset("d", "", 0, model.StateOpen)
	live.Locator = model.Locator{Canonical: "net:tls://127.0.0.1:9443", Host: "127.0.0.1", Port: 9443}
	return &model.Inventory{Assets: []model.Asset{
		asset("a", "billing/Auth Token%.cs", 19, model.StateOpen),
		asset("a", "billing/Auth Token%.cs", 11, model.StateOpen),
		asset("b", "c:d/ğ.py", 0, model.StateOpen),
		asset("c", "old.py", 1, model.StateGone),
		live,
	}}
}

func TestEveryExportCountsTheSameAssets(t *testing.T) {
	inv := inventoryWithEdgeCases()
	want := ComputeSummary(ReportInput{Inventory: inv}).AssetsTotal
	if want != 4 {
		t.Fatalf("summary counts %d", want)
	}
	for _, ver := range []CBOMVersion{CBOMVersion16, CBOMVersion17} {
		res, err := ExportCBOM(inv, CBOMOptions{Version: ver})
		if err != nil {
			t.Fatal(err)
		}
		var bom cdxBOM
		if err := json.Unmarshal(res.CBOMJSON, &bom); err != nil {
			t.Fatal(err)
		}
		refs := make(map[string]bool)
		for _, c := range bom.Components {
			refs[c.BOMRef] = true
		}
		if len(bom.Components) != want || len(refs) != want {
			t.Errorf("CBOM %s: %d components, %d unique bom-refs, want %d", ver, len(bom.Components), len(refs), want)
		}
	}
	raw, err := ExportInventoryCSV(inv, nil, CSVOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rows, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll(); err != nil || len(rows)-1 != want {
		t.Errorf("CSV: %d rows, want %d (%v)", len(rows)-1, want, err)
	}
	if n := len(sarifResults(t, inv)); n != want {
		t.Errorf("SARIF: %d results, want %d", n, want)
	}
}

func sarifResults(t *testing.T, inv *model.Inventory) []sarifResult {
	t.Helper()
	raw, err := ExportSARIF(inv, "test")
	if err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	rules := make(map[string]bool)
	for _, r := range log.Runs[0].Tool.Driver.Rules {
		rules[r.ID] = true
	}
	for _, r := range log.Runs[0].Results {
		if !rules[r.RuleID] {
			t.Errorf("result uses undeclared rule %q", r.RuleID)
		}
	}
	return log.Runs[0].Results
}

func TestSARIF_LocationsAreValidForCodeScanning(t *testing.T) {
	wantPaths := map[string]bool{"billing/Auth Token%.cs": true, "c:d/ğ.py": true, ".lockshift/workspace.yaml": true}
	for _, r := range sarifResults(t, inventoryWithEdgeCases()) {
		loc := r.Locations[0].PhysicalLocation
		u, err := url.Parse(loc.ArtifactLocation.URI)
		if err != nil || u.IsAbs() || !wantPaths[u.Path] {
			t.Errorf("URI %q does not resolve to a repository file (path %q, err %v)", loc.ArtifactLocation.URI, u.Path, err)
		}
		if loc.Region == nil || loc.Region.StartLine < 1 {
			t.Errorf("%s: region %+v", loc.ArtifactLocation.URI, loc.Region)
		}
	}
	raw, err := ExportSARIF(&model.Inventory{}, "test")
	if err != nil || !strings.Contains(string(raw), `"results": []`) {
		t.Errorf("an empty inventory must give an empty results array, got %s (%v)", raw, err)
	}
}

func TestSARIF_AcceptedFindingsCarryASuppression(t *testing.T) {
	exc := "exc-1"
	inv := &model.Inventory{Assets: []model.Asset{
		{ID: "a", State: model.StateSuppressed, Suppression: &model.Suppression{RuleID: "R", Reason: "checksum"}},
		{ID: "b", State: model.StateExcepted, ExceptionID: &exc},
		{ID: "c", State: model.StateOpen, Suppression: &model.Suppression{RuleID: "R", Expired: true}},
	}}
	got := make(map[string]int)
	for _, r := range sarifResults(t, inv) {
		got[r.PartialFingerprints["lockshiftAssetId/v1"]] = len(r.Suppressions)
	}
	if got["a"] != 1 || got["b"] != 1 || got["c"] != 0 {
		t.Fatalf("suppressions: %v", got)
	}
}

func TestCBOM_PrimitiveLevelAndFamily(t *testing.T) {
	bits := func(n int) *int { return &n }
	const none = -1
	for _, tc := range []struct {
		kind      model.Kind
		family    string
		name      string
		bits      *int
		quantum   model.QuantumStatus
		primitive string
		level     int
		family17  string
	}{
		{model.KindPQC, "ML-DSA", "ML-DSA-65", nil, model.QuantumPQC, "signature", 3, "ML-DSA"},
		{model.KindPQC, "ML-DSA", "ML-DSA-44", nil, model.QuantumPQC, "signature", 2, "ML-DSA"},
		{model.KindPQC, "ML-KEM", "ML-KEM-512", nil, model.QuantumPQC, "kem", 1, "ML-KEM"},
		{model.KindPQC, "SecP384r1MLKEM1024", "SecP384r1MLKEM1024", nil, model.QuantumPQC, "kem", 5, ""},
		{model.KindPQC, "SLH-DSA", "SLH-DSA-SHA2-256s", nil, model.QuantumPQC, "signature", 5, "SLH-DSA"},
		{model.KindPQC, "ML-KEM", "mlkem.Generate", nil, model.QuantumPQC, "kem", none, "ML-KEM"},
		{model.KindSymmetric, "AES", "aes-128-cbc-hmac-sha256", nil, model.QuantumOK, "block-cipher", 1, "AES"},
		{model.KindSymmetric, "AES", "AES-GCM", bits(256), model.QuantumOK, "ae", 5, "AES"},
		{model.KindHash, "SHA-256", "sha256", nil, model.QuantumOK, "hash", 2, "SHA-2"},
		{model.KindSignature, "RSA", "RS256", nil, model.QuantumBroken, "signature", 0, ""},
	} {
		a := model.Asset{Kind: tc.kind, Quantum: tc.quantum, Algorithm: model.Algorithm{Family: tc.family, Name: tc.name, Bits: tc.bits}}
		level := none
		if l := mapQuantumLevel(a); l != nil {
			level = *l
		}
		if p, f := mapPrimitive(a), mapFamily17(a); p != tc.primitive || level != tc.level || f != tc.family17 {
			t.Errorf("%s: primitive %q level %d family %q, want %q %d %q", tc.name, p, level, f, tc.primitive, tc.level, tc.family17)
		}
	}
	sshd := model.Asset{Kind: model.KindProtocolConfig, Sources: []model.SourceRecord{{RuleID: "CFG-SSHD-GROUPS-OFF"}}}
	if p := mapProtocol(sshd); p != "ssh" {
		t.Errorf("sshd_config finding exported as protocol %q", p)
	}
}

func TestCSV_NumbersStayNumbers(t *testing.T) {
	in := sampleReportInput(t, "2026-12-26")
	slack := -3.99
	in.Risk.Items[0].SlackYears = &slack
	in.Inventory.Assets[0].ID = in.Risk.Items[0].AssetID
	in.Inventory.Assets[0].Locator.File = "x\u202egpj.\x1b[31mpy"
	for delim, want := range map[rune]string{',': "-3.99", ';': "-3,99"} {
		raw, err := ExportInventoryCSV(in.Inventory, in.Risk, CSVOptions{Delimiter: delim})
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(string(raw), "\u202e\x1b") {
			t.Error("CSV carries raw control characters from a file name")
		}
		r := csv.NewReader(strings.NewReader(string(raw)))
		r.Comma = delim
		rows, err := r.ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, row := range rows {
			found = found || row[20] == want
		}
		if !found {
			t.Errorf("delimiter %q: slack %s not found as a plain number", delim, want)
		}
	}
}

func TestStatusRedaction_PathShapes(t *testing.T) {
	for _, leak := range []string{
		"/home/ali veli/gizli proje", "/mnt/c/Users/ayse/x", "/srv/ci/build", "~/work/x", "C:/Users/ayse/x",
		`C:\Users\ayse\x y`, `\\fileserver\ayse\x`, "file:///home/ayse/x", "(/workspace/ayse)",
	} {
		got := redactLocalPaths("cannot read " + leak)
		for _, part := range []string{"ali", "veli", "gizli", "ayse", "srv", "work", "fileserver"} {
			if strings.Contains(got, part) {
				t.Errorf("%q -> %q leaks %q", leak, got, part)
			}
		}
	}
	for _, keep := range []string{"HSMs", "databases' contents", "TCP/IP and TLS/SSH", "https://example.com/pqc"} {
		if got := redactLocalPaths(keep); got != keep {
			t.Errorf("%q wrongly redacted to %q", keep, got)
		}
	}
	gaps := publicGaps([]string{"obfuscated js (eval): src/auth/token.js", "HSMs"}, "en")
	if joined := strings.Join(gaps, "; "); strings.Contains(joined, "token.js") || !strings.Contains(joined, "1 obfuscated source file") {
		t.Errorf("public gaps: %q", joined)
	}
}

func TestVendorOverdue_DayEdges(t *testing.T) {
	v := model.Vendor{Status: "contacted", Due: "2026-11-15"}
	for asOf, want := range map[string]bool{"2026-11-14": false, "2026-11-15": false, "2026-11-16": true} {
		if got := VendorOverdue(v, asOf); got != want {
			t.Errorf("as of %s: overdue=%v, want %v", asOf, got, want)
		}
	}
	if !VendorOverdue(model.Vendor{Status: "overdue"}, "2026-11-14") {
		t.Error("a vendor marked overdue is not counted, though the plan counts it")
	}
	if VendorOverdue(model.Vendor{Status: "answered", Due: "2026-01-01"}, "2026-11-14") {
		t.Error("an answered vendor counts as overdue")
	}
}

func TestTurkishReadLaterLabel(t *testing.T) {
	in := sampleReportInput(t, "2026-12-26")
	for name, text := range allTexts(t, in) {
		if strings.Contains(text, "Şimdi çöz") {
			t.Errorf("%s translates read-later as 'decrypt now'", name)
		}
	}
}
