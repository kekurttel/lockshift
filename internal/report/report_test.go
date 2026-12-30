package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/plan"
	"github.com/kekurttel/lockshift/internal/risk"
)

func intPtr(v int) *int           { return &v }
func strPtr(v string) *string     { return &v }
func floatPtr(v float64) *float64 { return &v }

func loadTestKB(t *testing.T) *kb.DB {
	t.Helper()
	db, err := kb.Default()
	if err != nil {
		t.Fatalf("load embedded KB: %v", err)
	}
	return db
}

func sampleReportInput(t *testing.T, asOf string) ReportInput {
	t.Helper()
	db := loadTestKB(t)
	untilExpiring := "2027-01-10"
	untilSupp := "2027-06-30"
	conflictMsg := "config says hybrid-preferred, probe negotiated classical-only"
	excID := "exc-2026-001"

	ws := &model.Workspace{
		SchemaVersion: model.SchemaVersion,
		Workspace: model.WorkspaceMeta{
			ID:       "ws-test-1234",
			Name:     "acme-payments",
			Path:     model.PathCompany,
			Profiles: []string{"baseline-nist", "tr-advisory"},
		},
		Repos: []model.Repo{
			{ID: "repo-edge", Path: "/home/alice/work/acme-edge", Remote: "https://example.com/acme/edge"},
		},
		Systems: []model.System{
			{ID: "sys-edge", Name: "Public Edge", Owner: "platform-team", Tier: "critical"},
			{ID: "sys-auth", Name: "Auth Service", Owner: "iam-team", Tier: "important"},
		},
		Vendors: []model.Vendor{
			{
				ID:       "vnd-cdn",
				Name:     "Acme CDN",
				Product:  "EdgeTLS",
				Contact:  "sec@cdn.example",
				Status:   "contacted",
				AskedAt:  "2026-11-01",
				Due:      "2026-12-01",
				Answer:   "No reply yet",
				Evidence: "",
			},
			{
				ID:       "vnd-hsm",
				Name:     "VaultCo",
				Product:  "HSM-9000",
				Contact:  "pqc@vault.example",
				Status:   "answered",
				AskedAt:  "2026-11-10",
				Due:      "2026-12-10",
				Answer:   "Hybrid firmware planned Q3 2027",
				Evidence: "vault-reply.pdf",
				Conflict: "X-VENDOR-CONFLICT: claim disagrees with probe",
			},
		},
	}

	inv := &model.Inventory{
		SchemaVersion: model.SchemaVersion,
		WorkspaceID:   ws.Workspace.ID,
		GeneratedAt:   asOf + "T12:00:00Z",
		ToolVersion:   "0.9.0",
		RulesVersion:  "1.0.0",
		KBDate:        "2026-12-26",
		Assets: []model.Asset{
			{
				ID:        "a-broken-1",
				System:    "sys-auth",
				Kind:      model.KindSignature,
				Use:       model.UseToken,
				Role:      model.RoleSign,
				Scope:     model.ScopeProd,
				Algorithm: model.Algorithm{Family: "hash", Name: "SHA-1", Params: "resolved"},
				Quantum:   model.QuantumBroken,
				Classical: model.ClassicalBroken,
				Posture:   model.PostureNA,
				Diversity: model.DiversityClassical,
				Locator:   model.Locator{Canonical: "auth/sign.go#SHA-1", File: "auth/sign.go", Line: 42},
				State:     model.StateOpen,
			},
			{
				ID:        "a-p256-1",
				System:    "sys-edge",
				Kind:      model.KindCertificate,
				Use:       model.UseTransportAuth,
				Role:      model.RoleVerify,
				Scope:     model.ScopeProd,
				Algorithm: model.Algorithm{Family: "ecdsa", Name: "ECDSA", Bits: intPtr(256), Curve: strPtr("P-256"), Params: "resolved"},
				Quantum:   model.QuantumBroken,
				Classical: model.ClassicalWarned,
				Posture:   model.PostureClassicalOnly,
				Diversity: model.DiversityClassical,
				Conflict:  &conflictMsg,
				Flags:     []string{"X-POSTURE-CONFLICT"},
				Locator:   model.Locator{Canonical: "edge.example:443", Host: "edge.example", Port: 443, Protocol: "tls"},
				OperationalDeadline: &model.OperationalDeadline{
					Date:      "2027-03-15",
					Kind:      "p256-ca-distrust",
					Scope:     "public-pki",
					Vendor:    "Chrome/Edge/Apple/Firefox",
					Status:    "upcoming",
					SourceURL: "https://blog.google/security/keeping-https-connections-safe-in-chrome/",
				},
				State: model.StateOpen,
			},
			{
				ID:          "a-lattice-1",
				System:      "sys-edge",
				Kind:        model.KindKeyExchange,
				Use:         model.UseTransportKEX,
				Role:        model.RoleAgree,
				Scope:       model.ScopeProd,
				Algorithm:   model.Algorithm{Family: "ml-kem", Name: "ML-KEM-512", Params: "resolved"},
				Quantum:     model.QuantumPQC,
				Classical:   model.ClassicalOK,
				Posture:     model.PostureOn,
				Diversity:   model.DiversityLatticeOnly,
				Flags:       []string{"mlkem-512-discouraged"},
				Locator:     model.Locator{Canonical: "deploy/nginx.conf#ssl_ecdh_curve", File: "deploy/nginx.conf", Line: 12},
				ExceptionID: &excID,
				State:       model.StateExcepted,
			},
			{
				ID:        "a-supp-1",
				System:    "sys-auth",
				Kind:      model.KindSignature,
				Use:       model.UseNone,
				Role:      model.RoleVerify,
				Scope:     model.ScopeTest,
				Algorithm: model.Algorithm{Family: "rsa", Name: "RSA-2048", Bits: intPtr(2048), Params: "resolved"},
				Quantum:   model.QuantumBroken,
				Classical: model.ClassicalOK,
				Posture:   model.PostureNA,
				Diversity: model.DiversityClassical,
				Locator:   model.Locator{Canonical: "test/fixture.go#RSA", File: "test/fixture.go", Line: 9},
				Suppression: &model.Suppression{
					Kind:    "inline",
					RuleID:  "CODE-RSA-VERIFY",
					Reason:  "unit test fixture only",
					AddedAt: "2026-12-01",
					Until:   &untilSupp,
				},
				State: model.StateSuppressed,
			},
			{
				ID:        "a-gone-1",
				System:    "sys-auth",
				Kind:      model.KindHash,
				Use:       model.UseNone,
				Role:      model.RoleNone,
				Scope:     model.ScopeProd,
				Algorithm: model.Algorithm{Family: "hash", Name: "MD5", Params: "resolved"},
				Quantum:   model.QuantumBroken,
				Classical: model.ClassicalBroken,
				Posture:   model.PostureNA,
				Diversity: model.DiversityClassical,
				State:     model.StateGone,
			},
		},
		Coverage: model.CoverageRecord{
			Scan:            "scan-001",
			Commit:          "abc123def",
			Dirty:           false,
			FilesSeen:       100,
			FilesParsed:     90,
			HostsConfigured: 2,
			HostsProbed:     1,
			AssetsFound:     4,
			Complete:        false,
			Areas: []model.AreaCoverage{
				{Area: "repo-edge", Files: 100, Parsed: 90, Hosts: 2, Probed: 1, Skipped: map[model.SkipReason]int{model.SkipTooLarge: 2}},
			},
			Skipped: []model.SkippedFile{
				{Path: "/home/alice/work/acme-edge/bundle.min.js", Why: model.SkipTooLarge, Detail: "exceeds size cap"},
			},
			Unresolved:  model.UnresolvedCounts{Bits: 1, Curve: 0, Algorithm: 0, Use: 1},
			NotLookedAt: []string{"/home/alice/work/acme-edge/vendor-appliance", "HSM internal firmware"},
		},
	}

	r := &risk.Report{
		SchemaVersion: model.SchemaVersion,
		WorkspaceID:   ws.Workspace.ID,
		WorkspaceName: ws.Workspace.Name,
		AsOf:          asOf,
		KBCheckedDate: "2026-12-26",
		Profiles:      []string{"baseline-nist", "tr-advisory"},
		Items: []risk.Item{
			{
				AssetID:   "a-broken-1",
				System:    "sys-auth",
				Lane:      risk.LaneBrokenToday,
				Clock:     risk.ClockNone,
				Band:      risk.BandNow,
				Classical: model.ClassicalBroken,
			},
			{
				AssetID:      "a-p256-1",
				System:       "sys-edge",
				Lane:         risk.LaneQuantumReadLater,
				Clock:        risk.ClockReadLater,
				Band:         risk.BandNow,
				SlackYears:   floatPtr(-1.5),
				DrivingQDate: "2030-12-31",
				Assumed:      true,
				Operational: &risk.DeadlineRef{
					Date:   "2027-03-15",
					Vendor: "Google Chrome",
					Action: "Reject P-256 CA",
					Scope:  "public-pki",
					Status: "upcoming",
				},
			},
			{
				AssetID:      "a-lattice-1",
				System:       "sys-edge",
				Lane:         risk.LaneQuantumReadLater,
				Clock:        risk.ClockReadLater,
				Band:         risk.BandNext,
				SlackYears:   floatPtr(1.2),
				DrivingQDate: "2030-12-31",
			},
			{
				AssetID:      "a-forge-1",
				System:       "sys-auth",
				Lane:         risk.LaneQuantumForgeLater,
				Clock:        risk.ClockForgeLater,
				Band:         risk.BandNow,
				SlackYears:   floatPtr(-2.0),
				DrivingQDate: "2030-12-31",
			},
		},
		Deadlines: []risk.DeadlineRef{
			{Date: "2026-12-10", Vendor: "Apple Root Program", Action: "No new P-256 subordinate CAs", Scope: "public-pki", Status: "in-effect", Provenance: "secondary"},
			{Date: "2027-03-15", Vendor: "Google Chrome", Action: "Reject P-256 CA", Scope: "public-pki", Status: "upcoming", Provenance: "official"},
		},
	}

	p := &plan.Result{
		SchemaVersion: model.SchemaVersion,
		WorkspaceID:   ws.Workspace.ID,
		WorkspaceName: ws.Workspace.Name,
		Path:          model.PathCompany,
		AsOf:          asOf,
		KBCheckedDate: "2026-12-26",
		Profiles:      ws.Workspace.Profiles,
		Plan: model.Plan{
			SchemaVersion: model.SchemaVersion,
			Steps: []model.Step{
				{ID: "s-001", Title: "Replace SHA-1 signing", Recipe: "replace-sha1", Wave: 0, Owner: "iam-team", Due: "2027-01-15", State: model.StepProved, Assets: []string{"a-broken-1"}},
				{ID: "s-002", Title: "Enable X25519MLKEM768 with HRR fallback and SPKI check", Recipe: "nginx-hybrid-tls", Wave: 1, Owner: "platform-team", Due: "2027-02-15", State: model.StepRehearsed, Assets: []string{"a-p256-1"}},
				{ID: "s-003", Title: "Check IW10 and KEXINIT IND-CCA behavior", Recipe: "ssh-hybrid-kex", Wave: 2, Owner: "net-team", Due: "2027-04-01", State: model.StepTodo, Assets: []string{"a-lattice-1"}},
				{ID: "s-004", Title: "Review HelloRetryRequest compatibility", Recipe: "edge-check", Wave: 2, Owner: "platform-team", Due: "2027-05-01", State: model.StepApplied, Assets: []string{"a-p256-1"}},
			},
		},
		StepMeta: map[string]plan.StepMeta{
			"s-002": {StepID: "s-002", System: "sys-edge", Tier: "critical", Lane: "quantum-read-later", OperationalDeadline: "2027-03-15", HonestOutcome: "stage2-allow-hybrid"},
		},
		ApprovalFlags: []plan.ApprovalFlag{
			{Subject: "s-002", System: "sys-edge", Tier: "critical", Reason: "owner == approver", Critical: true},
		},
	}

	exc := &model.ExceptionsFile{
		SchemaVersion: model.SchemaVersion,
		Exceptions: []model.Exception{
			{
				ID:           "exc-2026-001",
				AssetID:      "a-lattice-1",
				System:       "sys-edge",
				Owner:        "platform-team",
				RuleID:       "MLKEM-512",
				Reason:       "Upgrade scheduled",
				ApprovedBy:   "sec-lead",
				ApprovedAt:   "2026-12-01",
				Until:        untilExpiring,
				SelfApproved: false,
				ApprovalRef:  "pr#101",
				State:        model.ExceptionActive,
			},
		},
	}

	ev := &EvidenceSummary{
		HeadHash:        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		TotalEntries:    7,
		CountsByType:    map[string]int{"scan": 2, "rehearsal": 2, "applied": 1, "proof": 1, "profile-change": 1},
		SignatureStatus: "VALID (Ed25519 + ML-DSA-65, pinned key)",
		KeyPinned:       true,
		LatestAnchorTag: "lockshift-evidence-20261226",
		Verified:        true,
		ProfileChanges: []ProfileChangeEntry{
			{Seq: 3, Time: "2026-12-20T10:00:00Z", Actor: "sec-lead", OldProfile: "baseline-nist", NewProfile: "baseline-nist,tr-advisory", Reason: "Added Turkey advisory profile"},
		},
		Overrides: []OverrideEntry{
			{Seq: 5, Time: "2026-12-25T11:00:00Z", Actor: "approver-1", Subject: "s-004", GateBypassed: "rehearsal", Reason: "Emergency rollback test window", SecondActor: "sec-lead"},
		},
	}

	return ReportInput{
		Workspace:      ws,
		Inventory:      inv,
		Risk:           r,
		Plan:           p,
		Exceptions:     exc,
		Evidence:       ev,
		KB:             db,
		StepRehearsals: map[string]RehearsalInfo{"s-001": {Verdict: "go", ProofSeq: 6}, "s-002": {Verdict: "go with conditions"}},
		ProbedHosts:    []string{"edge.example:443 (2026-12-26T11:55:00Z, uid=1000)"},
		ToolVersion:    "0.9.0",
		RulesVersion:   "1.0.0",
		GeneratedAt:    asOf + "T12:00:00Z",
		AsOf:           asOf,
	}
}

func assertNoForbiddenWords(t *testing.T, name, content string, isManagement bool) {
	t.Helper()
	lower := strings.ToLower(content)
	forbidden := []string{
		"audit report",
		"denetim raporu",
		"quantum-proof",
		"100% quantum-proof",
		"%100 kuantuma dayanıklı",
		"100% safe",
		"q-day",
		"rsa-2048 is broken",
		"rsa-2048 kırıldı",
		"countdown",
		"geri sayım",
	}
	for _, f := range forbidden {
		if strings.Contains(lower, f) {
			t.Errorf("%s contains forbidden phrase %q", name, f)
		}
	}
	if isManagement {
		jargon := []string{"HRR", "IW10", "SPKI", "KEXINIT", "IND-CCA", "HelloRetryRequest", "X25519MLKEM768", "SecP384r1MLKEM1024"}
		for _, j := range jargon {
			if matched, _ := regexp.MatchString(`\b`+regexp.QuoteMeta(j)+`\b`, content); matched {
				t.Errorf("%s (management one-pager) leaked cryptographic jargon %q", name, j)
			}
		}
	}
}

func assertHTMLSafe(t *testing.T, name string, raw []byte) {
	t.Helper()
	doc, err := html.Parse(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("%s failed HTML parse: %v", name, err)
	}

	var foundCSP bool
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			tag := strings.ToLower(n.Data)
			switch tag {
			case "script", "img", "link", "iframe", "object", "embed":
				t.Errorf("%s contains forbidden HTML element <%s>", name, tag)
			case "meta":
				var httpEquiv, content string
				for _, a := range n.Attr {
					switch strings.ToLower(a.Key) {
					case "http-equiv":
						httpEquiv = strings.ToLower(a.Val)
					case "content":
						content = a.Val
					}
				}
				if httpEquiv == "content-security-policy" && content == ReportCSP {
					foundCSP = true
				}
			}
			for _, a := range n.Attr {
				key := strings.ToLower(a.Key)
				if strings.HasPrefix(key, "on") {
					t.Errorf("%s contains forbidden event handler attribute %s=%q on <%s>", name, a.Key, a.Val, tag)
				}
				val := strings.ToLower(strings.TrimSpace(a.Val))
				if (key == "href" || key == "src") && (strings.HasPrefix(val, "javascript:") || strings.HasPrefix(val, "data:")) {
					t.Errorf("%s contains dangerous %s=%q attribute", name, key, a.Val)
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)

	if !foundCSP {
		t.Errorf("%s missing strict CSP meta tag %q", name, ReportCSP)
	}
}

func TestManagementAndAssessorENAndTR(t *testing.T) {
	in := sampleReportInput(t, "2026-12-26")
	sum := ComputeSummary(in)

	if sum.AssetsTotal != 4 { // excludes gone asset
		t.Fatalf("expected 4 non-gone assets, got %d", sum.AssetsTotal)
	}
	if sum.VendorsOverdue != 1 {
		t.Fatalf("expected 1 overdue vendor, got %d", sum.VendorsOverdue)
	}
	if sum.ExceptionsExpiringSoon != 1 {
		t.Fatalf("expected 1 expiring-soon exception, got %d", sum.ExceptionsExpiringSoon)
	}

	for _, lang := range []string{"en", "tr"} {
		for _, format := range []string{"md", "html"} {
			in.Lang = lang
			in.Format = format

			mgmt, err := RenderManagement(in)
			if err != nil {
				t.Fatalf("RenderManagement(%s,%s): %v", lang, format, err)
			}
			assessor, err := RenderAssessor(in)
			if err != nil {
				t.Fatalf("RenderAssessor(%s,%s): %v", lang, format, err)
			}

			mgmtStr := string(mgmt)
			assStr := string(assessor)
			assertNoForbiddenWords(t, fmt.Sprintf("management-%s-%s", lang, format), mgmtStr, true)
			assertNoForbiddenWords(t, fmt.Sprintf("assessor-%s-%s", lang, format), assStr, false)

			// Check non-certification + not-legal-advice disclaimers.
			if lang == "en" {
				for _, pair := range []struct{ name, s string }{{"mgmt", mgmtStr}, {"assessor", assStr}} {
					if !strings.Contains(pair.s, "NOT a formal audit") || !strings.Contains(pair.s, "legal advice") {
						t.Errorf("%s EN missing non-certification/not-legal-advice disclaimer", pair.name)
					}
				}
				if !strings.Contains(mgmtStr, "not publicly known to be broken today") {
					t.Errorf("management EN missing honest RSA-2048 framing")
				}
				if !strings.Contains(assStr, "Assessor Evidence Package") {
					t.Errorf("assessor EN missing exact title")
				}
				if !strings.Contains(assStr, "does NOT prove unrecorded events") {
					t.Errorf("assessor EN missing evidence verification caveat")
				}
			} else {
				for _, pair := range []struct{ name, s string }{{"mgmt", mgmtStr}, {"assessor", assStr}} {
					if !strings.Contains(pair.s, "sertifikasyon") || !strings.Contains(pair.s, "hukuki görüş değildir") {
						t.Errorf("%s TR missing non-certification/not-legal-advice disclaimer", pair.name)
					}
				}
				if !strings.Contains(mgmtStr, "kamuya açık bir kanıt yoktur") {
					t.Errorf("management TR missing honest RSA-2048 framing")
				}
				if !strings.Contains(assStr, "Değerlendirme Kanıt Paketi") {
					t.Errorf("assessor TR missing exact title")
				}
				if !strings.Contains(assStr, "kaydedilmemiş olayların yaşanmadığını") {
					t.Errorf("assessor TR missing evidence verification caveat")
				}
			}

			// Verify identical totals between Management and Assessor (same ComputeSummary source).
			for _, metric := range []int{sum.AssetsTotal, sum.ProdAssets, sum.AssumedCount, sum.LatticeOnlyCount, sum.ProvedSteps, sum.RehearsedSteps, sum.ExceptionsTotal, sum.SuppressedCount, sum.VendorsOverdue} {
				needle := fmt.Sprintf("%d", metric)
				if !strings.Contains(mgmtStr, needle) || !strings.Contains(assStr, needle) {
					t.Errorf("(%s,%s) expected shared total %s in both reports", lang, format, needle)
				}
			}

			// Verify fresh KB does NOT show staleness banner.
			if strings.Contains(mgmtStr, "45 days") || strings.Contains(mgmtStr, "45 günden eski") {
				t.Errorf("fresh KB unexpectedly triggered stale banner in management (%s,%s)", lang, format)
			}
			if strings.Contains(assStr, "45 days") || strings.Contains(assStr, "45 günden eski") {
				t.Errorf("fresh KB unexpectedly triggered stale banner in assessor (%s,%s)", lang, format)
			}

			if format == "html" {
				assertHTMLSafe(t, fmt.Sprintf("management-%s-html", lang), mgmt)
				assertHTMLSafe(t, fmt.Sprintf("assessor-%s-html", lang), assessor)
			}
		}
	}
}

func TestKBStalenessBanner45Days(t *testing.T) {
	// Boundary: 2026-12-26 + 45 days = 2027-02-09 (still fresh)
	freshIn := sampleReportInput(t, "2027-02-09")
	freshSum := ComputeSummary(freshIn)
	if freshSum.KBStale {
		t.Fatalf("expected KB age %d days to NOT be stale", freshSum.KBAgeDays)
	}
	// 2026-12-26 + 46 days = 2027-02-10 (stale!)
	staleIn := sampleReportInput(t, "2027-02-10")
	staleSum := ComputeSummary(staleIn)
	if !staleSum.KBStale || staleSum.KBAgeDays != 46 {
		t.Fatalf("expected KB age 46 to be stale, got stale=%v age=%d", staleSum.KBStale, staleSum.KBAgeDays)
	}

	for _, lang := range []string{"en", "tr"} {
		staleIn.Lang = lang
		staleIn.Format = "md"
		mgmt, err := RenderManagement(staleIn)
		if err != nil {
			t.Fatal(err)
		}
		ass, err := RenderAssessor(staleIn)
		if err != nil {
			t.Fatal(err)
		}
		status, err := RenderStatus(staleIn)
		if err != nil {
			t.Fatal(err)
		}
		want := "45 days"
		if lang == "tr" {
			want = "45 günden eski"
		}
		if !strings.Contains(string(mgmt), want) {
			t.Errorf("management (%s) missing 45-day stale banner", lang)
		}
		if !strings.Contains(string(ass), want) {
			t.Errorf("assessor (%s) missing 45-day stale banner", lang)
		}
		if !strings.Contains(string(status), want) {
			t.Errorf("status (%s) missing 45-day stale banner", lang)
		}
	}
}

func TestHostileXSSAndInjectionDefense(t *testing.T) {
	xss := `<script>alert(1)</script>`
	onload := `onload=alert(1)`
	formula := `=CMD|' /C calc'!A0`
	mdLink := `[evil](javascript:alert(1))`
	comment := `<!-- hidden --><img src=x onerror=alert(1)>`

	in := sampleReportInput(t, "2026-12-26")
	in.Workspace.Workspace.Name = xss + " " + mdLink
	in.Inventory.Assets[0].Locator.File = `auth/` + xss + `.go`
	in.Inventory.Assets[1].Locator.Host = onload + `.example.com`
	in.Inventory.Assets[1].Sources = []model.SourceRecord{{Source: model.SourceSSH, Evidence: "SSH-2.0-" + xss + " " + onload}}
	in.Inventory.Assets[3].Suppression.Reason = mdLink + " " + comment + " " + formula
	in.Inventory.Coverage.Skipped = []model.SkippedFile{
		{Path: "/home/alice/" + xss, Why: model.SkipParseError, Detail: formula + " " + onload},
	}
	in.Inventory.Coverage.NotLookedAt = []string{xss + " " + mdLink}
	in.Workspace.Vendors[0].Answer = xss + " " + onload + " " + formula + " " + mdLink
	in.Workspace.Vendors[0].Conflict = comment
	in.Plan.Plan.Steps[0].Title = xss + " " + mdLink
	in.Plan.Plan.Steps[0].Notes = formula
	in.Exceptions.Exceptions[0].Reason = comment + " " + xss

	for _, lang := range []string{"en", "tr"} {
		in.Lang = lang
		in.Format = "html"
		mgmtHTML, err := RenderManagement(in)
		if err != nil {
			t.Fatal(err)
		}
		assHTML, err := RenderAssessor(in)
		if err != nil {
			t.Fatal(err)
		}
		assertHTMLSafe(t, "hostile-mgmt-"+lang, mgmtHTML)
		assertHTMLSafe(t, "hostile-assessor-"+lang, assHTML)
		if strings.Contains(string(mgmtHTML), "<script>") || strings.Contains(string(assHTML), "<script>") {
			t.Errorf("raw <script> leaked into %s HTML output", lang)
		}

		in.Format = "md"
		mgmtMD, err := RenderManagement(in)
		if err != nil {
			t.Fatal(err)
		}
		assMD, err := RenderAssessor(in)
		if err != nil {
			t.Fatal(err)
		}
		for _, pair := range []struct{ n, s string }{{"mgmt-md-" + lang, string(mgmtMD)}, {"ass-md-" + lang, string(assMD)}} {
			if strings.Contains(pair.s, "<script>") {
				t.Errorf("%s leaked raw <script>", pair.n)
			}
			if strings.Contains(pair.s, "[evil](javascript:alert(1))") {
				t.Errorf("%s leaked unescaped markdown javascript: link", pair.n)
			}
		}
	}

	// Hostile CSV injection test (comma + Turkish semicolon delimiters).
	in.Inventory.Assets[0].Locator.File = formula
	in.Inventory.Assets[1].Locator.Host = " =SUM(1,2)"
	in.Inventory.Assets[2].Suppression = &model.Suppression{RuleID: "R1", Reason: "ok;=CMD|' /C calc'!A0"}
	in.Plan.Plan.Steps[0].Title = "+1+1"
	in.Plan.Plan.Steps[1].Notes = "-2+2"
	in.Plan.Plan.Steps[2].Owner = "@SUM(A1:A2)"
	in.Plan.Plan.Steps[3].Notes = "\t=CMD()\r=EVIL()"

	for _, delim := range []rune{',', ';'} {
		opts := CSVOptions{Delimiter: delim, IncludeSepHint: delim == ';'}
		invCSV, err := ExportInventoryCSV(in.Inventory, in.Risk, opts)
		if err != nil {
			t.Fatal(err)
		}
		planCSV, err := ExportPlanCSV(in.Plan, opts)
		if err != nil {
			t.Fatal(err)
		}
		if delim == ';' && !strings.HasPrefix(string(invCSV), "sep=;\r\n") {
			t.Fatalf("expected Turkish locale sep=; hint")
		}
		invRaw := strings.TrimPrefix(string(invCSV), "sep=;\r\n")
		planRaw := strings.TrimPrefix(string(planCSV), "sep=;\r\n")

		invR := csv.NewReader(strings.NewReader(invRaw))
		invR.Comma = delim
		invRows, err := invR.ReadAll()
		if err != nil {
			t.Fatalf("parse inv csv (delim=%q): %v", delim, err)
		}
		if len(invRows) != 5 { // header + 4 non-gone assets
			t.Fatalf("expected 5 inventory CSV rows, got %d", len(invRows))
		}
		// Check formula cells neutralized.
		joinedInv := strings.Join(flatten(invRows), "\n")
		if !strings.Contains(joinedInv, "'=CMD|' /C calc'!A0") {
			t.Errorf("CSV did not neutralize leading =CMD formula")
		}
		if !strings.Contains(joinedInv, " '=SUM(1,2)") {
			t.Errorf("CSV did not neutralize leading-whitespace =SUM formula")
		}
		if !strings.Contains(joinedInv, "ok;'=CMD|' /C calc'!A0") {
			t.Errorf("CSV did not neutralize Turkish semicolon-preceded =CMD formula")
		}

		planR := csv.NewReader(strings.NewReader(planRaw))
		planR.Comma = delim
		planRows, err := planR.ReadAll()
		if err != nil {
			t.Fatalf("parse plan csv (delim=%q): %v", delim, err)
		}
		joinedPlan := strings.Join(flatten(planRows), "\n")
		for _, want := range []string{"'+1+1", "'-2+2", "'@SUM(A1:A2)", "'\t=CMD()"} {
			if !strings.Contains(joinedPlan, want) {
				t.Errorf("plan CSV missing neutralized token %q", want)
			}
		}
	}
}

func flatten(rows [][]string) []string {
	var out []string
	for _, r := range rows {
		out = append(out, r...)
	}
	return out
}

func TestStatusAndBadgeRedaction(t *testing.T) {
	in := sampleReportInput(t, "2026-12-26")
	in.Redacted = true
	in.Workspace.Workspace.Name = "my-lib (/home/alice/secret-checkout)"
	in.TopGaps = []string{
		"/home/alice/work/repo/private",
		"/Users/bob/code/internal",
		"/tmp/build-cache",
		`C:\Users\carol\dev\app`,
	}

	for _, lang := range []string{"en", "tr"} {
		in.Lang = lang
		bundle, err := ExportStatus(in)
		if err != nil {
			t.Fatalf("ExportStatus(%s): %v", lang, err)
		}
		md := string(bundle.Markdown)
		assertNoForbiddenWords(t, "status-"+lang, md, false)
		for _, leak := range []string{"/home/alice", "/Users/bob", "/tmp/build-cache", `C:\Users\carol`, "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"} {
			if strings.Contains(md, leak) {
				t.Errorf("redacted status (%s) leaked %q", lang, leak)
			}
		}
		if !strings.Contains(md, "2026-12-26") {
			t.Errorf("redacted status (%s) missing KB date", lang)
		}
		if !strings.Contains(md, "sha256:0123456789ab") {
			t.Errorf("redacted status (%s) missing short evidence head hash", lang)
		}

		var badge StatusBadge
		if err := json.Unmarshal(bundle.BadgeJSON, &badge); err != nil {
			t.Fatalf("invalid badge JSON: %v", err)
		}
		if badge.SchemaVersion != 1 || badge.Label == "" || badge.Message == "" || badge.Color == "" {
			t.Errorf("incomplete badge JSON: %+v", badge)
		}
		assertNoForbiddenWords(t, "badge-"+lang, string(bundle.BadgeJSON), false)
	}
}

func TestVendorQuestionnaireENAndTR(t *testing.T) {
	params := VendorQuestionnaireParams{
		VendorName:    "Acme Cloud",
		ProductName:   "EdgeGW\r\nBcc: evil@example.com",
		VendorContact: "security@acme.example",
		SystemName:    "Payments API",
		Version:       "4.2.1",
		DueDate:       "2027-01-31",
		SenderName:    "Alice Chen",
		CompanyName:   "Example Corp",
	}

	for _, lang := range []string{"en", "tr"} {
		params.Lang = lang
		q := RenderVendorQuestionnaire(params)
		assertNoForbiddenWords(t, "vendor-"+lang, q, false)

		if strings.Contains(q, "\r\nBcc:") || strings.Contains(q, "\nBcc:") {
			t.Errorf("vendor (%s) allowed CRLF email header injection", lang)
		}
		for _, want := range []string{
			"X25519MLKEM768",
			"SecP384r1MLKEM1024",
			"P-256",
			"ML-DSA",
			"SLH-DSA",
			"FIPS 140-3",
			"CycloneDX 1.6",
			"4.2.1",
			"2027-01-31",
			"Alice Chen",
			"Example Corp",
		} {
			if !strings.Contains(q, want) {
				t.Errorf("vendor (%s) missing required section/token %q", lang, want)
			}
		}
		if lang == "tr" {
			if !strings.Contains(q, "sertifikasyon değildir") {
				t.Errorf("vendor TR missing non-certification disclaimer")
			}
		} else {
			if !strings.Contains(q, "not an audit, legal") {
				t.Errorf("vendor EN missing non-certification disclaimer")
			}
		}
	}

	// Default ASCII uppercase placeholders when fields are omitted (NV-21).
	emptyTR := RenderVendorQuestionnaire(VendorQuestionnaireParams{Lang: "tr"})
	for _, ph := range []string{"<PRODUCT_NAME>", "<VENDOR_CONTACT>", "<SYSTEM_NAME>", "<VERSION>", "<DUE_DATE>", "<SENDER_NAME>", "<COMPANY_NAME>"} {
		if !strings.Contains(emptyTR, ph) {
			t.Errorf("vendor TR empty defaults missing ASCII placeholder %s", ph)
		}
	}
}

func TestEmptyIncompleteScanNotReadAsSafe(t *testing.T) {
	in := ReportInput{
		Workspace: &model.Workspace{
			Workspace: model.WorkspaceMeta{ID: "ws-empty", Name: "empty-repo", Path: model.PathSolo, Profiles: []string{"baseline-nist"}},
		},
		Inventory: &model.Inventory{
			KBDate: "2026-12-26",
			Coverage: model.CoverageRecord{
				Complete:    false,
				FilesSeen:   5,
				FilesParsed: 0,
				NotLookedAt: []string{"everything skipped"},
			},
		},
		KB:          loadTestKB(t),
		AsOf:        "2026-12-26",
		GeneratedAt: "2026-12-26T12:00:00Z",
	}

	for _, lang := range []string{"en", "tr"} {
		in.Lang = lang
		in.Format = "md"
		out, err := RenderAssessor(in)
		if err != nil {
			t.Fatal(err)
		}
		s := string(out)
		if lang == "en" {
			if !strings.Contains(s, "NO — INCOMPLETE (exit 3)") || !strings.Contains(s, "does not mean a system is safe") {
				t.Errorf("assessor EN empty incomplete scan missing honest warning")
			}
		} else {
			if !strings.Contains(s, "HAYIR — EKSİK (çıkış 3)") || !strings.Contains(s, "güvenli anlamına gelmez") {
				t.Errorf("assessor TR empty incomplete scan missing honest warning")
			}
		}
	}
}
