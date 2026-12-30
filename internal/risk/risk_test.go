package risk

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"math/rand"
	"path/filepath"
	"strings"
	"testing"
	"testing/quick"
	"time"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
)

func fixedClock(iso string) model.Clock {
	t, err := time.Parse("2006-01-02", iso)
	if err != nil {
		panic(err)
	}
	return func() time.Time { return t.UTC() }
}

func intPtr(v int) *int       { return &v }
func strPtr(v string) *string { return &v }

func loadKB(t *testing.T) *kb.DB {
	t.Helper()
	db, err := kb.Default()
	if err != nil {
		t.Fatalf("load kb: %v", err)
	}
	return db
}

func approxEqual(a, b, tol float64) bool {
	return math.Abs(a-b) <= tol
}

func findItem(t *testing.T, rep *Report, id string) Item {
	t.Helper()
	for _, it := range rep.Items {
		if it.AssetID == id {
			return it
		}
	}
	t.Fatalf("item %q not found in report", id)
	return Item{}
}

func findEval(t *testing.T, it Item, qDate string) ProfileEvaluation {
	t.Helper()
	for _, ev := range it.ProfileEvaluations {
		if ev.QDate == qDate {
			return ev
		}
	}
	t.Fatalf("item %q has no evaluation for Q=%s (got %+v)", it.AssetID, qDate, it.ProfileEvaluations)
	return ProfileEvaluation{}
}

func TestWorkedExamples_2026_12_26(t *testing.T) {
	kdb := loadKB(t)
	ws := &model.Workspace{
		SchemaVersion: model.SchemaVersion,
		Workspace: model.WorkspaceMeta{
			ID:       "ws-worked",
			Name:     "worked-examples",
			Path:     model.PathCompany,
			Profiles: []string{"baseline-nist"},
		},
		Systems: []model.System{
			{ID: "ehr", Name: "EHR", Tier: "critical", Exposure: "internet"},
			{ID: "auth", Name: "Auth", Tier: "important", Exposure: "internet"},
			{ID: "fw", Name: "Firmware", Tier: "critical", Exposure: "offline"},
			{ID: "web", Name: "PublicWeb", Tier: "important", Exposure: "internet"},
			{ID: "backup", Name: "Backup", Tier: "important", Exposure: "offline"},
			{ID: "vpn", Name: "VPN", Tier: "critical", Exposure: "internet"},
			{ID: "legal", Name: "Legal", Tier: "important", Exposure: "partner"},
			{ID: "internal-api", Name: "InternalAPI", Tier: "normal", Exposure: "internal"},
			{ID: "mystery", Name: "Mystery", Tier: "critical", Exposure: "internal"},
		},
	}

	// CustomHorizons lets us verify both 2030-12-31 and 2035-12-31 side-by-side for every example.
	inv := &model.Inventory{
		SchemaVersion: model.SchemaVersion,
		WorkspaceID:   "ws-worked",
		Assets: []model.Asset{
			// Example 1: Health records (X25519 transport-kex, S=30, M=2.0)
			{
				ID: "ex01-ehr-kex", System: "ehr", Kind: model.KindKeyExchange, Use: model.UseTransportKEX,
				Role: model.RoleAgree, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "XDH", Name: "X25519", Curve: strPtr("X25519"), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalWarned, Posture: model.PostureClassicalOnly,
				Diversity: model.DiversityClassical, State: model.StateOpen,
				Sources:    []model.SourceRecord{{Source: model.SourceConfig, Evidence: "x25519", Confidence: model.ConfidenceHigh}},
				Extensions: map[string]any{"lockshift:secret_for_years": 30.0, "lockshift:migration_years": 2.0},
			},
			// Example 2: JWT RS256 cookie (V=24h, M=0.25)
			{
				ID: "ex02-jwt-rs256", System: "auth", Kind: model.KindToken, Use: model.UseToken,
				Role: model.RoleSign, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "RSA", Name: "RS256", Bits: intPtr(2048), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalOK, Posture: model.PostureNA,
				Diversity: model.DiversityClassical, State: model.StateOpen,
				Sources:    []model.SourceRecord{{Source: model.SourceCode, RuleID: "GO-JWT-TOK", Evidence: "RS256", Confidence: model.ConfidenceHigh}},
				Extensions: map[string]any{"lockshift:signature_valid_for_years": "24h", "lockshift:migration_years": 0.25},
			},
			// Example 3: Firmware root P-256 (code-signing, verify, V=20, M=3.0)
			{
				ID: "ex03-fw-root", System: "fw", Kind: model.KindCertificate, Use: model.UseCodeSigning,
				Role: model.RoleVerify, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "ECDSA", Name: "ECDSA P-256", Curve: strPtr("P-256"), Bits: intPtr(256), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalWarned, Posture: model.PostureNA,
				Diversity: model.DiversityClassical, State: model.StateOpen, Flags: []string{"root"},
				Sources:    []model.SourceRecord{{Source: model.SourceCert, RuleID: "CERT-KEY", Evidence: "P-256 root", Confidence: model.ConfidenceHigh}},
				Extensions: map[string]any{"lockshift:signature_valid_for_years": 20.0, "lockshift:migration_years": 3.0},
			},
			// Example 4a: Public web X25519 KEX (S=2, M=0.25)
			{
				ID: "ex04a-web-kex", System: "web", Kind: model.KindKeyExchange, Use: model.UseTransportKEX,
				Role: model.RoleAgree, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "XDH", Name: "X25519", Curve: strPtr("X25519"), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalWarned, Posture: model.PostureClassicalOnly,
				Diversity: model.DiversityClassical, State: model.StateOpen,
				Sources:    []model.SourceRecord{{Source: model.SourceConfig, RuleID: "CFG-NGINX", Evidence: "X25519", Confidence: model.ConfidenceHigh}},
				Extensions: map[string]any{"lockshift:secret_for_years": 2.0, "lockshift:migration_years": 0.25},
			},
			// Example 4b: Public P-256 CA chain (operational 2027-03-15, leaf V=90d, M=0.25)
			{
				ID: "ex04b-web-ca", System: "web", Kind: model.KindCertificate, Use: model.UseTransportAuth,
				Role: model.RoleVerify, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "ECDSA", Name: "ECDSA P-256", Curve: strPtr("P-256"), Bits: intPtr(256), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalWarned, Posture: model.PostureNA,
				Diversity: model.DiversityClassical, State: model.StateOpen,
				OperationalDeadline: &model.OperationalDeadline{
					Date: "2027-03-15", Kind: "p256-ca-distrust", Scope: "public-pki",
					Vendor: "Google Chrome", Status: "upcoming", SourceURL: "https://blog.google/security/keeping-https-connections-safe-in-chrome/",
				},
				Sources:    []model.SourceRecord{{Source: model.SourceCert, RuleID: "CERT-P256-CA", Evidence: "public P-256 intermediate", Confidence: model.ConfidenceHigh}},
				Extensions: map[string]any{"lockshift:signature_valid_for_years": "90d", "lockshift:migration_years": 0.25},
			},
			// Example 5: Encrypted backup archive (RSA-2048-OAEP, S=10, M=1.5)
			{
				ID: "ex05-backup", System: "backup", Kind: model.KindPublicKeyEncryption, Use: model.UseDataEncryption,
				Role: model.RoleWrap, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-2048-OAEP", Bits: intPtr(2048), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalOK, Posture: model.PostureNA,
				Diversity: model.DiversityClassical, State: model.StateOpen,
				Sources:    []model.SourceRecord{{Source: model.SourceCode, RuleID: "GO-RSA-ENC", Evidence: "OAEP", Confidence: model.ConfidenceHigh}},
				Extensions: map[string]any{"lockshift:secret_for_years": 10.0, "lockshift:migration_years": 1.5},
			},
			// Example 6: WireGuard VPN (X25519, CFG-WG-KEX, S=7, M=1.0)
			{
				ID: "ex06-vpn-wg", System: "vpn", Kind: model.KindKeyExchange, Use: model.UseTransportKEX,
				Role: model.RoleAgree, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "XDH", Name: "X25519", Curve: strPtr("X25519"), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalWarned, Posture: model.PostureClassicalOnly,
				Diversity: model.DiversityClassical, State: model.StateOpen,
				Sources:    []model.SourceRecord{{Source: model.SourceConfig, RuleID: "CFG-WG-KEX", Evidence: "wireguard", Confidence: model.ConfidenceHigh}},
				Extensions: map[string]any{"lockshift:secret_for_years": 7.0, "lockshift:migration_years": 1.0},
			},
			// Example 7: Legal doc signature (RSA-3072, V=30, M=1.5)
			{
				ID: "ex07-legal-sig", System: "legal", Kind: model.KindSignature, Use: model.UseDocumentSigning,
				Role: model.RoleSign, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-3072", Bits: intPtr(3072), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalOK, Posture: model.PostureNA,
				Diversity: model.DiversityClassical, State: model.StateOpen,
				Sources:    []model.SourceRecord{{Source: model.SourceCode, Evidence: "PAdES RSA-3072", Confidence: model.ConfidenceHigh}},
				Extensions: map[string]any{"lockshift:signature_valid_for_years": 30.0, "lockshift:migration_years": 1.5},
			},
			// Example 8a: Internal API KEX (X25519, S=3, M=0.5)
			{
				ID: "ex08a-api-kex", System: "internal-api", Kind: model.KindKeyExchange, Use: model.UseTransportKEX,
				Role: model.RoleAgree, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "XDH", Name: "X25519", Curve: strPtr("X25519"), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalWarned, Posture: model.PostureClassicalOnly,
				Diversity: model.DiversityClassical, State: model.StateOpen,
				Sources:    []model.SourceRecord{{Source: model.SourceConfig, Evidence: "mTLS kex", Confidence: model.ConfidenceHigh}},
				Extensions: map[string]any{"lockshift:secret_for_years": 3.0, "lockshift:migration_years": 0.5},
			},
			// Example 8b: Internal P-256 private CA (private-pki, V=1, M=0.5)
			{
				ID: "ex08b-api-ca", System: "internal-api", Kind: model.KindCertificate, Use: model.UseTransportAuth,
				Role: model.RoleVerify, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "ECDSA", Name: "ECDSA P-256", Curve: strPtr("P-256"), Bits: intPtr(256), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalWarned, Posture: model.PostureNA,
				Diversity: model.DiversityClassical, State: model.StateOpen, Flags: []string{"is-ca"},
				Sources:    []model.SourceRecord{{Source: model.SourceCert, RuleID: "CERT-P256-CA", Evidence: "private P-256 CA", Confidence: model.ConfidenceHigh}},
				Extensions: map[string]any{"lockshift:pki_scope": "private-pki", "lockshift:signature_valid_for_years": 1.0, "lockshift:migration_years": 0.5},
			},
			// Example 9: Unknown use / missing S / missing M (tier critical)
			{
				ID: "ex09-unknown", System: "mystery", Kind: model.KindPublicKeyEncryption, Use: model.UseUnknown,
				Role: model.RoleUnknown, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-2048", Bits: intPtr(2048), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalOK, Posture: model.PostureNA,
				Diversity: model.DiversityClassical, State: model.StateOpen,
				Sources: []model.SourceRecord{{Source: model.SourceCode, Evidence: "encryptBlob()", Confidence: model.ConfidenceMedium}},
			},
		},
	}

	// Run under 2030 planning date (baseline-nist KEX=2030 + fr-anssi sig=2030) to check all @2030 values.
	rep2030, err := Evaluate(inv, ws, kdb, Options{
		Clock:    fixedClock("2026-12-26"),
		Profiles: []string{"baseline-nist", "fr-anssi"},
	})
	if err != nil {
		t.Fatalf("evaluate 2030: %v", err)
	}
	if rep2030.KBStale {
		t.Fatalf("expected KB fresh on 2026-12-26, got stale (%d days)", rep2030.KBAgeDays)
	}

	// Run under 2035 planning date (via CustomHorizons) to check all @2035 values.
	rep2035, err := Evaluate(inv, ws, kdb, Options{
		Clock:    fixedClock("2026-12-26"),
		Profiles: []string{"baseline-nist"},
		CustomHorizons: &CustomHorizons{
			ProfileID: "nist-disallowed-2035",
			QECC256:   "2035-12-31",
			QRSA2048:  "2035-12-31",
			QECC384:   "2035-12-31",
			QRSA3072:  "2035-12-31",
			QOther:    "2035-12-31",
		},
	})
	if err != nil {
		t.Fatalf("evaluate 2035: %v", err)
	}

	cases := []struct {
		id          string
		clock       ClockKind
		slack2030   float64
		band2030    Band
		slack2035   float64
		band2035    Band
		lane        Lane
		wantNoteSub string
	}{
		{"ex01-ehr-kex", ClockReadLater, -27.99, BandNow, -22.99, BandNow, LaneQuantumReadLater, "cannot be retroactively protected"},
		{"ex02-jwt-rs256", ClockForgeLater, 3.76, BandLater, 8.76, BandWatch, LaneQuantumForgeLater, "4,096 B"},
		{"ex03-fw-root", ClockForgeLater, -18.99, BandNow, -13.99, BandNow, LaneClassicalWarned, "hash-based"},
		{"ex04a-web-kex", ClockReadLater, 1.76, BandNext, 6.76, BandLater, LaneQuantumReadLater, ""},
		{"ex04b-web-ca", ClockForgeLater, 3.51, BandLater, 8.51, BandWatch, LaneOperationalDeadline, ""},
		{"ex05-backup", ClockReadLater, -7.49, BandNow, -2.49, BandNow, LaneQuantumReadLater, ""},
		{"ex06-vpn-wg", ClockReadLater, -3.99, BandNow, 1.01, BandNext, LaneQuantumReadLater, "WireGuard"},
		{"ex07-legal-sig", ClockForgeLater, -27.49, BandNow, -22.49, BandNow, LaneQuantumForgeLater, "RFC 3161"},
		{"ex08a-api-kex", ClockReadLater, 0.51, BandNext, 5.51, BandLater, LaneQuantumReadLater, ""},
		{"ex08b-api-ca", ClockForgeLater, 2.51, BandNext, 7.51, BandLater, LaneClassicalWarned, "private PKI"},
		{"ex09-unknown", ClockReadLater, -6.99, BandNow, -1.99, BandNow, LaneTellUs, ""},
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			it30 := findItem(t, rep2030, tc.id)
			if it30.Clock != tc.clock {
				t.Errorf("clock = %s, want %s", it30.Clock, tc.clock)
			}
			if it30.Lane != tc.lane {
				t.Errorf("lane = %s, want %s", it30.Lane, tc.lane)
			}
			ev30 := findEval(t, it30, "2030-12-31")
			if !approxEqual(ev30.SlackYears, tc.slack2030, 0.02) {
				t.Errorf("slack@2030 = %.2f, want %.2f", ev30.SlackYears, tc.slack2030)
			}
			if ev30.Band != tc.band2030 {
				t.Errorf("band@2030 = %s, want %s", ev30.Band, tc.band2030)
			}

			it35 := findItem(t, rep2035, tc.id)
			ev35 := findEval(t, it35, "2035-12-31")
			if !approxEqual(ev35.SlackYears, tc.slack2035, 0.02) {
				t.Errorf("slack@2035 = %.2f, want %.2f", ev35.SlackYears, tc.slack2035)
			}
			if ev35.Band != tc.band2035 {
				t.Errorf("band@2035 = %s, want %s", ev35.Band, tc.band2035)
			}

			if tc.wantNoteSub != "" {
				joined := strings.Join(it30.Notes, " | ")
				if !strings.Contains(joined, tc.wantNoteSub) {
					t.Errorf("notes %q missing %q", joined, tc.wantNoteSub)
				}
			}
		})
	}

	// Verify Example 4b operational deadline details.
	ca := findItem(t, rep2030, "ex04b-web-ca")
	if ca.Operational == nil || ca.Operational.Date != "2027-03-15" || ca.Operational.DaysRemaining != 79 {
		t.Fatalf("ex04b operational deadline = %+v, want 2027-03-15 (79 days)", ca.Operational)
	}
	// Verify Windows root 2027-02-23 is present as secondary provenance in AllDeadlines.
	foundWin := false
	for _, d := range ca.AllDeadlines {
		if d.Date == "2027-02-23" && d.Provenance == "secondary" {
			foundWin = true
		}
	}
	if !foundWin {
		t.Errorf("expected Windows 2027-02-23 secondary deadline in AllDeadlines")
	}

	// Verify Example 9 assumed flag & follow-up question.
	ex9 := findItem(t, rep2030, "ex09-unknown")
	if !ex9.Assumed || len(ex9.Questions) == 0 {
		t.Errorf("ex09 expected assumed=true and owner questions, got assumed=%v q=%d", ex9.Assumed, len(ex9.Questions))
	}

	// Verify NO recommendation anywhere contains ML-KEM-512 as a target.
	for _, it := range rep2030.Items {
		if strings.Contains(it.RecommendedTarget, "ML-KEM-512") && !strings.Contains(it.RecommendedTarget, "never ML-KEM-512") {
			t.Errorf("item %s recommended ML-KEM-512: %q", it.AssetID, it.RecommendedTarget)
		}
	}
}

func TestConflictingProfilesAndTRAdvisory(t *testing.T) {
	kdb := loadKB(t)
	ws := &model.Workspace{
		SchemaVersion: model.SchemaVersion,
		Workspace: model.WorkspaceMeta{
			ID:       "ws-conflict",
			Name:     "conflict",
			Path:     model.PathCompany,
			Profiles: []string{"baseline-nist", "us-cnsa-2", "tr-advisory"},
		},
	}
	inv := &model.Inventory{
		SchemaVersion: model.SchemaVersion,
		Assets: []model.Asset{
			{
				ID: "sig-rsa2048", System: "api", Kind: model.KindSignature, Use: model.UseCodeSigning,
				Role: model.RoleSign, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-2048", Bits: intPtr(2048), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalOK, Posture: model.PostureNA,
				Diversity: model.DiversityClassical, State: model.StateOpen,
				Sources:    []model.SourceRecord{{Source: model.SourceCode, Evidence: "sign", Confidence: model.ConfidenceHigh}},
				Extensions: map[string]any{"lockshift:signature_valid_for_years": 2.0, "lockshift:migration_years": 1.0},
			},
			{
				ID: "sym-aes128", System: "api", Kind: model.KindSymmetric, Use: model.UseNone,
				Role: model.RoleEncrypt, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "AES", Name: "AES-128-GCM", Bits: intPtr(128), Params: "resolved"},
				Quantum:   model.QuantumOK, Classical: model.ClassicalOK, Posture: model.PostureNA,
				Diversity: model.DiversityNA, State: model.StateOpen,
				Sources: []model.SourceRecord{{Source: model.SourceCode, Evidence: "AES-128-GCM", Confidence: model.ConfidenceHigh}},
			},
		},
	}

	rep, err := Evaluate(inv, ws, kdb, Options{Clock: fixedClock("2026-12-26")})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}

	// Strictest deadline wins (us-cnsa-2 sig 2031-12-31 beats baseline-nist 2035-12-31).
	sig := findItem(t, rep, "sig-rsa2048")
	if sig.DrivingProfile != "us-cnsa-2" || sig.DrivingQDate != "2031-12-31" {
		t.Errorf("driving = %s (%s), want us-cnsa-2 (2031-12-31)", sig.DrivingProfile, sig.DrivingQDate)
	}
	if len(sig.ProfileEvaluations) < 2 {
		t.Errorf("expected evaluations for multiple profiles, got %+v", sig.ProfileEvaluations)
	}
	if !hasFlag(sig.Flags, hybridPureFlag) {
		t.Errorf("expected %s flag, got %v", hybridPureFlag, sig.Flags)
	}

	// AES-128 stays OUT of broken-today and appears strictly in profile-only.
	aes := findItem(t, rep, "sym-aes128")
	if aes.Lane != LaneProfileOnly || aes.DrivingProfile != "us-cnsa-2" {
		t.Errorf("AES-128 lane=%s driver=%s, want profile-only driven by us-cnsa-2", aes.Lane, aes.DrivingProfile)
	}

	// tr-advisory standalone auto-pairs with baseline-nist and emits official text note.
	repTR, err := Evaluate(inv, &model.Workspace{
		SchemaVersion: model.SchemaVersion,
		Workspace:     model.WorkspaceMeta{ID: "ws-tr", Name: "tr", Path: model.PathSolo, Profiles: []string{"tr-advisory"}},
	}, kdb, Options{Clock: fixedClock("2026-12-26")})
	if err != nil {
		t.Fatalf("evaluate tr-advisory: %v", err)
	}
	if !repTR.PairedDefaultAdded {
		t.Errorf("expected tr-advisory to auto-pair with baseline-nist")
	}
	notes := strings.Join(repTR.ProfileNotes, " ")
	if !strings.Contains(notes, "resmî metin bulunamadı") {
		t.Errorf("expected Turkish absence note in profile notes, got %q", notes)
	}
}

func TestHybridBadge_MLKEM512Ban_LatticeOnly_BrokenAndWeakLanes(t *testing.T) {
	kdb := loadKB(t)
	inv := &model.Inventory{
		SchemaVersion: model.SchemaVersion,
		Assets: []model.Asset{
			{
				ID: "a-broken-rsa1024", System: "s", Kind: model.KindSignature, Use: model.UseCodeSigning,
				Role: model.RoleSign, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-1024", Bits: intPtr(1024), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalOK, State: model.StateOpen,
				Sources: []model.SourceRecord{{Source: model.SourceCode, Evidence: "1024", Confidence: model.ConfidenceHigh}},
			},
			{
				ID: "a-weak-3des", System: "s", Kind: model.KindSymmetric, Use: model.UseNone,
				Role: model.RoleEncrypt, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "3DES", Name: "3DES", Bits: intPtr(112), Params: "resolved"},
				Quantum:   model.QuantumWeakened, Classical: model.ClassicalWeak, State: model.StateOpen,
				Sources: []model.SourceRecord{{Source: model.SourceCode, Evidence: "3DES", Confidence: model.ConfidenceHigh}},
			},
			{
				ID: "a-hybrid-ok", System: "s", Kind: model.KindPQC, Use: model.UseTransportKEX,
				Role: model.RoleAgree, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "X25519MLKEM768", Name: "X25519MLKEM768", IANAID: intPtr(4588), Params: "resolved"},
				Quantum:   model.QuantumPQC, Classical: model.ClassicalOK, Diversity: model.DiversityHybrid, State: model.StateOpen,
				Sources: []model.SourceRecord{{Source: model.SourceTLS, Evidence: "4588", Confidence: model.ConfidenceHigh}},
			},
			{
				ID: "a-mlkem512", System: "s", Kind: model.KindPQC, Use: model.UseTransportKEX,
				Role: model.RoleAgree, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "ML-KEM", Name: "ML-KEM-512", Params: "resolved"},
				Quantum:   model.QuantumPQC, Classical: model.ClassicalOK, Diversity: model.DiversityLatticeOnly, State: model.StateOpen,
				Sources: []model.SourceRecord{{Source: model.SourceCode, Evidence: "ML-KEM-512", Confidence: model.ConfidenceHigh}},
			},
			{
				ID: "a-lattice-only", System: "s", Kind: model.KindPQC, Use: model.UseCodeSigning,
				Role: model.RoleSign, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "ML-DSA", Name: "ML-DSA-65", Params: "resolved"},
				Quantum:   model.QuantumPQC, Classical: model.ClassicalOK, Diversity: model.DiversityLatticeOnly, State: model.StateOpen,
				Sources: []model.SourceRecord{{Source: model.SourceCode, Evidence: "ML-DSA-65", Confidence: model.ConfidenceHigh}},
			},
		},
	}

	rep, err := Evaluate(inv, nil, kdb, Options{Clock: fixedClock("2026-12-26")})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}

	if got := findItem(t, rep, "a-broken-rsa1024").Lane; got != LaneBrokenToday {
		t.Errorf("RSA-1024 lane = %s, want broken-today", got)
	}
	if got := findItem(t, rep, "a-weak-3des").Lane; got != LaneClassicalWeak {
		t.Errorf("3DES lane = %s, want classical-weak", got)
	}
	hyb := findItem(t, rep, "a-hybrid-ok")
	if hyb.Lane == LaneClassicalWarned {
		t.Errorf("X25519MLKEM768 MUST stay out of classical-warned action lane")
	}
	if !hasFlag(hyb.Badges, hybridWarnedBadge) {
		t.Errorf("X25519MLKEM768 missing badge %q, got %v", hybridWarnedBadge, hyb.Badges)
	}
	m512 := findItem(t, rep, "a-mlkem512")
	if m512.Lane != LaneDiversityAndPolicy || !hasFlag(m512.Flags, mlkem512BanFlag) {
		t.Errorf("ML-KEM-512 lane=%s flags=%v, want diversity-and-policy + %s", m512.Lane, m512.Flags, mlkem512BanFlag)
	}
	lo := findItem(t, rep, "a-lattice-only")
	if lo.Lane != LaneDiversityAndPolicy || !hasFlag(lo.Flags, latticeOnlyFlag) {
		t.Errorf("ML-DSA-65 lane=%s flags=%v, want diversity-and-policy + %s", lo.Lane, lo.Flags, latticeOnlyFlag)
	}
}

func TestFamilySpecificCustomHorizons(t *testing.T) {
	kdb := loadKB(t)
	inv := &model.Inventory{
		SchemaVersion: model.SchemaVersion,
		Assets: []model.Asset{
			{
				ID: "ecc256", System: "s", Kind: model.KindKeyExchange, Use: model.UseTransportKEX,
				Role: model.RoleAgree, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "ECDH", Name: "P-256", Curve: strPtr("P-256"), Bits: intPtr(256), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalWarned, State: model.StateOpen,
				Sources:    []model.SourceRecord{{Source: model.SourceConfig, Evidence: "P-256", Confidence: model.ConfidenceHigh}},
				Extensions: map[string]any{"lockshift:secret_for_years": 3.0, "lockshift:migration_years": 1.0},
			},
			{
				ID: "rsa2048", System: "s", Kind: model.KindKeyExchange, Use: model.UseTransportKEX,
				Role: model.RoleAgree, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-2048", Bits: intPtr(2048), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalOK, State: model.StateOpen,
				Sources:    []model.SourceRecord{{Source: model.SourceConfig, Evidence: "RSA-2048", Confidence: model.ConfidenceHigh}},
				Extensions: map[string]any{"lockshift:secret_for_years": 3.0, "lockshift:migration_years": 1.0},
			},
		},
	}

	rep, err := Evaluate(inv, nil, kdb, Options{
		Clock: fixedClock("2026-12-26"),
		CustomHorizons: &CustomHorizons{
			ProfileID: "split-q",
			QECC256:   "2029-12-31",
			QRSA2048:  "2034-12-31",
		},
	})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	ecc := findItem(t, rep, "ecc256")
	rsa := findItem(t, rep, "rsa2048")
	if ecc.DrivingQDate != "2029-12-31" {
		t.Errorf("ecc256 QDate = %s, want 2029-12-31", ecc.DrivingQDate)
	}
	if rsa.DrivingQDate != "2030-12-31" {
		// Strictest between custom 2034 and baseline-nist 2030 is 2030-12-31.
		t.Errorf("rsa2048 QDate = %s, want 2030-12-31 (strictest wins)", rsa.DrivingQDate)
	}
	if ecc.ExactSlack >= rsa.ExactSlack {
		t.Errorf("expected ecc256 slack (%.2f) < rsa2048 slack (%.2f)", ecc.ExactSlack, rsa.ExactSlack)
	}
}

func TestKBStalenessAndWarnedWordingHygiene(t *testing.T) {
	kdb := loadKB(t)
	inv := &model.Inventory{
		SchemaVersion: model.SchemaVersion,
		Assets: []model.Asset{
			{
				ID: "p256-warned", System: "s", Kind: model.KindSignature, Use: model.UseDocumentSigning,
				Role: model.RoleSign, Scope: model.ScopeProd,
				Algorithm: model.Algorithm{Family: "ECDSA", Name: "ECDSA P-256", Curve: strPtr("P-256"), Bits: intPtr(256), Params: "resolved"},
				Quantum:   model.QuantumBroken, Classical: model.ClassicalWarned, State: model.StateOpen,
				Sources:    []model.SourceRecord{{Source: model.SourceCode, Evidence: "P-256", Confidence: model.ConfidenceHigh}},
				Extensions: map[string]any{"lockshift:signature_valid_for_years": 2.0, "lockshift:migration_years": 0.5},
			},
		},
	}

	// +45 days: NOT stale.
	rep45, err := Evaluate(inv, nil, kdb, Options{AsOf: "2027-02-09"})
	if err != nil {
		t.Fatalf("evaluate +45d: %v", err)
	}
	if rep45.KBStale {
		t.Errorf("expected KB fresh at +45 days (age=%d)", rep45.KBAgeDays)
	}
	// +46 days: STALE with banner in EN and TR.
	rep46, err := Evaluate(inv, nil, kdb, Options{AsOf: "2027-02-10"})
	if err != nil {
		t.Fatalf("evaluate +46d: %v", err)
	}
	if !rep46.KBStale || !strings.Contains(rep46.KBWarningEN, "46 days old") || !strings.Contains(rep46.KBWarningTR, "46 günlüktür") {
		t.Errorf("expected KB stale banner at +46 days, got stale=%v en=%q tr=%q", rep46.KBStale, rep46.KBWarningEN, rep46.KBWarningTR)
	}

	// Verify warned rationale contains ZERO forbidden fear/certification terms (spec/14 §2).
	forbidden := []string{
		"broken", "unsafe", "cracked", "compromised", "dead", "q-day",
		"100%", "quantum-safe", "quantum-proof", "certified", "compliant", "audit report",
		"kırık", "kırıldı", "güvensiz", "tehlikeli", "%100", "sertifikalı", "uyumlu", "denetim raporu",
	}
	it := findItem(t, rep45, "p256-warned")
	combined := strings.ToLower(it.RationaleEN + " " + it.RationaleTR + " " + it.StopgapAdvisory)
	for _, bad := range forbidden {
		if strings.Contains(combined, bad) {
			t.Errorf("warned text contains forbidden term %q: %s", bad, combined)
		}
	}

	// Verify FormatText produces non-empty EN and TR outputs with disclaimer and staleness warning.
	txtEN := FormatText(rep46, "en")
	txtTR := FormatText(rep46, "tr")
	if !strings.Contains(txtEN, "NOT a formal audit") || !strings.Contains(txtEN, "KB freshness warning") {
		t.Errorf("EN text missing disclaimer or staleness banner:\n%s", txtEN)
	}
	if !strings.Contains(txtTR, "değildir") || !strings.Contains(txtTR, "güncellik uyarısı") {
		t.Errorf("TR text missing disclaimer or staleness banner:\n%s", txtTR)
	}
}

func TestDeterminismShuffledOrder(t *testing.T) {
	kdb := loadKB(t)
	baseAssets := []model.Asset{
		{ID: "id-a", System: "s", Kind: model.KindKeyExchange, Use: model.UseTransportKEX, Role: model.RoleAgree, Scope: model.ScopeProd, Algorithm: model.Algorithm{Family: "XDH", Name: "X25519", Curve: strPtr("X25519"), Params: "resolved"}, Quantum: model.QuantumBroken, Classical: model.ClassicalWarned, State: model.StateOpen, Sources: []model.SourceRecord{{Source: model.SourceConfig, Evidence: "a", Confidence: model.ConfidenceHigh}}},
		{ID: "id-b", System: "s", Kind: model.KindKeyExchange, Use: model.UseTransportKEX, Role: model.RoleAgree, Scope: model.ScopeProd, Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-2048", Bits: intPtr(2048), Params: "resolved"}, Quantum: model.QuantumBroken, Classical: model.ClassicalOK, State: model.StateOpen, Sources: []model.SourceRecord{{Source: model.SourceConfig, Evidence: "b", Confidence: model.ConfidenceHigh}}},
		{ID: "id-c", System: "s", Kind: model.KindSignature, Use: model.UseCodeSigning, Role: model.RoleSign, Scope: model.ScopeProd, Algorithm: model.Algorithm{Family: "ECDSA", Name: "P-256", Curve: strPtr("P-256"), Bits: intPtr(256), Params: "resolved"}, Quantum: model.QuantumBroken, Classical: model.ClassicalWarned, State: model.StateOpen, Sources: []model.SourceRecord{{Source: model.SourceCode, Evidence: "c", Confidence: model.ConfidenceHigh}}},
		{ID: "id-d", System: "s", Kind: model.KindSignature, Use: model.UseDocumentSigning, Role: model.RoleSign, Scope: model.ScopeProd, Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-3072", Bits: intPtr(3072), Params: "resolved"}, Quantum: model.QuantumBroken, Classical: model.ClassicalOK, State: model.StateOpen, Sources: []model.SourceRecord{{Source: model.SourceCode, Evidence: "d", Confidence: model.ConfidenceHigh}}},
	}

	refRep, err := Evaluate(&model.Inventory{SchemaVersion: model.SchemaVersion, Assets: baseAssets}, nil, kdb, Options{Clock: fixedClock("2026-12-26")})
	if err != nil {
		t.Fatalf("ref evaluate: %v", err)
	}
	refJSON, _ := json.Marshal(refRep)

	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 20; i++ {
		perm := append([]model.Asset(nil), baseAssets...)
		rng.Shuffle(len(perm), func(a, b int) { perm[a], perm[b] = perm[b], perm[a] })
		gotRep, err := Evaluate(&model.Inventory{SchemaVersion: model.SchemaVersion, Assets: perm}, nil, kdb, Options{Clock: fixedClock("2026-12-26")})
		if err != nil {
			t.Fatalf("evaluate perm %d: %v", i, err)
		}
		gotJSON, _ := json.Marshal(gotRep)
		if string(gotJSON) != string(refJSON) {
			t.Fatalf("non-deterministic output on shuffle %d", i)
		}
	}
}

func TestMonotonicityProperties(t *testing.T) {
	kdb := loadKB(t)
	clk := fixedClock("2026-12-26")

	// Property 1: More secrecy years never lowers urgency band (BandOrder <=).
	cfg := &quick.Config{MaxCount: 100, Rand: rand.New(rand.NewSource(12345))}
	propSecrecy := func(sRaw uint8, deltaRaw uint8) bool {
		s1 := float64(sRaw % 40)
		s2 := s1 + float64(deltaRaw%20)
		mk := func(s float64) Item {
			rep, err := Evaluate(&model.Inventory{
				SchemaVersion: model.SchemaVersion,
				Assets: []model.Asset{{
					ID: "m1", System: "sys", Kind: model.KindKeyExchange, Use: model.UseTransportKEX,
					Role: model.RoleAgree, Scope: model.ScopeProd,
					Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-2048", Bits: intPtr(2048), Params: "resolved"},
					Quantum:   model.QuantumBroken, Classical: model.ClassicalOK, State: model.StateOpen,
					Sources:    []model.SourceRecord{{Source: model.SourceConfig, Evidence: "x", Confidence: model.ConfidenceHigh}},
					Extensions: map[string]any{"lockshift:secret_for_years": s, "lockshift:migration_years": 1.0},
				}},
			}, nil, kdb, Options{Clock: clk})
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			return rep.Items[0]
		}
		i1, i2 := mk(s1), mk(s2)
		return BandOrder(i2.Band) <= BandOrder(i1.Band) && i2.ExactSlack <= i1.ExactSlack+1e-9
	}
	if err := quick.Check(propSecrecy, cfg); err != nil {
		t.Fatalf("secrecy monotonicity failed (seed 12345): %v", err)
	}

	// Property 2: More exposure never lowers rank within the same band/slack.
	exposures := []string{"internet", "partner", "internal", "offline"}
	for i := 0; i < len(exposures); i++ {
		for j := i + 1; j < len(exposures); j++ {
			more, less := exposures[i], exposures[j]
			rep, err := Evaluate(&model.Inventory{
				SchemaVersion: model.SchemaVersion,
				Assets: []model.Asset{
					{ID: "zz-more", System: "s-more", Kind: model.KindKeyExchange, Use: model.UseTransportKEX, Role: model.RoleAgree, Scope: model.ScopeProd, Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-2048", Bits: intPtr(2048), Params: "resolved"}, Quantum: model.QuantumBroken, Classical: model.ClassicalOK, State: model.StateOpen, Sources: []model.SourceRecord{{Source: model.SourceConfig, Evidence: "x", Confidence: model.ConfidenceHigh}}, Extensions: map[string]any{"lockshift:secret_for_years": 5.0, "lockshift:migration_years": 1.0}},
					{ID: "aa-less", System: "s-less", Kind: model.KindKeyExchange, Use: model.UseTransportKEX, Role: model.RoleAgree, Scope: model.ScopeProd, Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-2048", Bits: intPtr(2048), Params: "resolved"}, Quantum: model.QuantumBroken, Classical: model.ClassicalOK, State: model.StateOpen, Sources: []model.SourceRecord{{Source: model.SourceConfig, Evidence: "x", Confidence: model.ConfidenceHigh}}, Extensions: map[string]any{"lockshift:secret_for_years": 5.0, "lockshift:migration_years": 1.0}},
				},
			}, &model.Workspace{
				SchemaVersion: model.SchemaVersion,
				Systems: []model.System{
					{ID: "s-more", Tier: "important", Exposure: more},
					{ID: "s-less", Tier: "important", Exposure: less},
				},
			}, kdb, Options{Clock: clk})
			if err != nil {
				t.Fatalf("evaluate exposure: %v", err)
			}
			if rep.Items[0].AssetID != "zz-more" {
				t.Errorf("exposure %s ranked below %s", more, less)
			}
		}
	}

	// Property 3: unknown exposure / unknown S / unknown use never ranks lower than best benign known value.
	repUnk, err := Evaluate(&model.Inventory{
		SchemaVersion: model.SchemaVersion,
		Assets: []model.Asset{
			{ID: "a-unk", System: "s-unk", Kind: model.KindKeyExchange, Use: model.UseTransportKEX, Role: model.RoleAgree, Scope: model.ScopeProd, Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-2048", Bits: intPtr(2048), Params: "resolved"}, Quantum: model.QuantumBroken, Classical: model.ClassicalOK, State: model.StateOpen, Sources: []model.SourceRecord{{Source: model.SourceConfig, Evidence: "x", Confidence: model.ConfidenceHigh}}},
			{ID: "b-known-low", System: "s-low", Kind: model.KindKeyExchange, Use: model.UseTransportKEX, Role: model.RoleAgree, Scope: model.ScopeProd, Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-2048", Bits: intPtr(2048), Params: "resolved"}, Quantum: model.QuantumBroken, Classical: model.ClassicalOK, State: model.StateOpen, Sources: []model.SourceRecord{{Source: model.SourceConfig, Evidence: "x", Confidence: model.ConfidenceHigh}}, Extensions: map[string]any{"lockshift:secret_for_years": 1.0, "lockshift:migration_years": 0.25}},
		},
	}, &model.Workspace{
		SchemaVersion: model.SchemaVersion,
		Systems:       []model.System{{ID: "s-low", Tier: "normal", Exposure: "offline"}},
	}, kdb, Options{Clock: clk})
	if err != nil {
		t.Fatalf("evaluate unknown: %v", err)
	}
	if repUnk.Items[0].AssetID != "a-unk" || !repUnk.Items[0].Assumed {
		t.Errorf("unknown asset must rank above low-risk known asset and be marked assumed; got %+v", repUnk.Items)
	}
}

func TestNoTimeNowInEngine(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		node, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(node, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "time" && sel.Sel.Name == "Now" {
				t.Errorf("%s contains forbidden time.Now() call at %s", f, fset.Position(call.Pos()))
			}
			return true
		})
	}
}
