package risk

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/kekurttel/lockshift/internal/model"
)

func kexAsset(id string) model.Asset {
	return model.Asset{
		ID: id, System: "s", Kind: model.KindKeyExchange, Use: model.UseTransportKEX, Role: model.RoleAgree, Scope: model.ScopeProd,
		Algorithm: model.Algorithm{Family: "RSA", Name: "RSA-2048", Bits: intPtr(2048), Params: "resolved"},
		Quantum:   model.QuantumBroken, Classical: model.ClassicalOK, State: model.StateOpen,
		Extensions: map[string]any{"lockshift:migration_years": 1.0},
	}
}

func evalOne(t *testing.T, asOf string, a model.Asset, sys *model.System, classes ...model.DataClass) Item {
	t.Helper()
	ws := &model.Workspace{Workspace: model.WorkspaceMeta{Profiles: []string{"baseline-nist"}}, DataClasses: classes}
	if sys != nil {
		ws.Systems = []model.System{*sys}
	}
	rep, err := Evaluate(&model.Inventory{Assets: []model.Asset{a}}, ws, loadKB(t), Options{AsOf: asOf})
	if err != nil {
		t.Fatal(err)
	}
	return rep.Items[0]
}

// Slack by hand: (2030-12-31 - today in days) / 365.25 - M - S, with M = 1.
func TestReadLaterClockByHand(t *testing.T) {
	sys := model.System{ID: "s", Tier: "normal", Exposure: "internet", Data: []string{"d"}}
	for _, tc := range []struct {
		asOf, secretFor string
		slack           float64
		band            Band
	}{
		{"2026-12-26", "3y", 0.01, BandNext},  // 1466 days = 4.0137 y
		{"2026-12-31", "3", 0, BandNext},      // 1461 days = exactly 4 y: not yet over
		{"2027-01-01", "3 years", 0, BandNow}, // 1460 days = 3.9973 y: -0.0027, shown as 0
		{"2026-12-31", "0", 3, BandLater},     // S = 0 is an answer, and 3 is the edge of "later"
		{"2028-02-29", "0", 1.84, BandNext},   // 1036 days across the leap day = 2.8364 y
		{"2028-02-28", "0", 1.84, BandNext},   // 1037 days = 2.8392 y
		{"2031-06-01", "0", -1.42, BandNow},   // date already passed: -152 days
		{"2026-12-31", "18 months", 1.5, BandNext},
		{"2026-12-31", "18 ay", 1.5, BandNext},
		{"2026-12-31", "2,5 yıl", 0.5, BandNext},
		{"2026-12-31", "10+ years", -7, BandNow},
		{"2026-12-31", "süresiz", -97, BandNow},
	} {
		it := evalOne(t, tc.asOf, kexAsset("a"), &sys, model.DataClass{ID: "d", SecretFor: tc.secretFor})
		if it.Assumed || it.Clock != ClockReadLater || !approxEqual(*it.SlackYears, tc.slack, 0.0051) || it.Band != tc.band {
			t.Errorf("as of %s, S=%q: slack %.2f band %s assumed %v, want %.2f %s", tc.asOf, tc.secretFor, *it.SlackYears, it.Band, it.Assumed, tc.slack, tc.band)
		}
	}
}

func TestUnknownHorizonNeverLooksFinal(t *testing.T) {
	short := model.DataClass{ID: "short", SecretFor: "1y"}
	long := model.DataClass{ID: "long", SecretFor: "30y"}
	sys := func(tier string, data ...string) *model.System {
		return &model.System{ID: "s", Tier: tier, Exposure: "internet", Data: data}
	}
	for _, tc := range []struct {
		name    string
		sys     *model.System
		s       float64
		assumed bool
	}{
		{"longest class wins", sys("critical", "short", "long"), 30, false},
		{"one class without a horizon", sys("critical", "short", "empty"), 10, true},
		{"class that does not exist", sys("normal", "short", "typo"), 5, true},
		{"known class longer than the fallback", sys("normal", "long", "empty"), 30, true},
		{"unreadable horizon", sys("important", "odd"), 7, true},
		{"system without a tier", sys("", "empty"), 10, true},
		{"no such system", nil, 10, true},
	} {
		it := evalOne(t, "2026-12-26", kexAsset("a"), tc.sys, short, long, model.DataClass{ID: "empty"}, model.DataClass{ID: "odd", SecretFor: "a while"})
		if *it.RetentionYears != tc.s || it.Assumed != tc.assumed {
			t.Errorf("%s: S=%v assumed=%v, want %v %v", tc.name, *it.RetentionYears, it.Assumed, tc.s, tc.assumed)
		}
	}
}

func TestAnsweredUseSetsMigrationTime(t *testing.T) {
	a := kexAsset("a")
	a.Extensions, a.Use = nil, model.UseUnknown
	ws := &model.Workspace{UseAnswers: []model.UseAnswer{{AssetID: "a", Use: model.UseCodeSigning}}}
	rep, err := Evaluate(&model.Inventory{Assets: []model.Asset{a}}, ws, loadKB(t), Options{AsOf: "2026-12-26"})
	if err != nil {
		t.Fatal(err)
	}
	if it := rep.Items[0]; it.Clock != ClockForgeLater || *it.MigrationYears != 2 || *it.RetentionYears != 15 {
		t.Fatalf("answered code-signing: clock %s M=%v V=%v, want forge-later 2 15", it.Clock, *it.MigrationYears, *it.RetentionYears)
	}
}

func TestAES256IsNotAnEllipticCurve(t *testing.T) {
	a := kexAsset("a")
	a.Kind, a.Algorithm = model.KindProtocolConfig, model.Algorithm{Family: "AES", Name: "TLS_AES256_GCM", Params: "resolved"}
	if it := evalOne(t, "2026-12-26", a, nil); it.Classical == model.ClassicalWarned || it.StopgapAdvisory != "" {
		t.Errorf("AES256 is warned as a 256-bit curve: %s %q", it.Classical, it.StopgapAdvisory)
	}
	a.Algorithm = model.Algorithm{Family: "ECDSA", Name: "ES256", Params: "resolved"}
	if it := evalOne(t, "2026-12-26", a, nil); it.Classical != model.ClassicalWarned {
		t.Errorf("ES256 (P-256) lost its warning: %s", it.Classical)
	}
}

func TestExposedKeyDoesNotCallTheAlgorithmBroken(t *testing.T) {
	a := kexAsset("a")
	a.Kind, a.Use, a.Classical, a.Flags = model.KindPrivateKey, model.UseUnknown, model.ClassicalBroken, []string{"KEY-EXPOSED"}
	it := evalOne(t, "2026-12-26", a, nil)
	if it.Lane != LaneBrokenToday || strings.Contains(it.RationaleEN, "RSA") || !strings.Contains(it.RationaleEN, "exposed") || !strings.Contains(it.RationaleTR, "açıkta") {
		t.Errorf("lane %s, EN %q, TR %q", it.Lane, it.RationaleEN, it.RationaleTR)
	}
}

func TestLibraryWithoutUseRunsNoClock(t *testing.T) {
	a := kexAsset("a")
	a.Kind, a.Use, a.Role = model.KindLibrary, model.UseNone, model.RoleNone
	it := evalOne(t, "2026-12-26", a, nil)
	if it.Clock != ClockNone || it.SlackYears != nil || it.Band != BandNA || len(it.Questions) != 0 {
		t.Errorf("a dependency entry got clock %s slack %v questions %v", it.Clock, it.SlackYears, it.Questions)
	}
}

func TestPublicCADeadlineIsTheDayChainsStop(t *testing.T) {
	ca := func(id, scope, date string) model.Asset {
		a := kexAsset(id)
		a.Kind, a.Use, a.Role = model.KindCertificate, model.UseTransportAuth, model.RoleIssue
		a.Algorithm = model.Algorithm{Family: "ECDSA", Name: "P-256", Curve: strPtr("P-256"), Bits: intPtr(256), Params: "resolved"}
		a.OperationalDeadline = &model.OperationalDeadline{Date: date, Kind: "p256-ca-distrust", Scope: scope}
		return a
	}
	it := evalOne(t, "2026-12-26", ca("a", "public-pki", "2026-12-10"), nil)
	if op := it.Operational; it.Lane != LaneOperationalDeadline || op.Date != "2027-03-15" || op.Status != "upcoming" || op.DaysRemaining != 79 || op.Provenance != "official" {
		t.Errorf("public CA: lane %s, deadline %+v", it.Lane, op)
	}
	if it = evalOne(t, "2026-12-26", ca("a", "private-pki", "2027-03-15"), nil); it.Lane != LaneClassicalWarned {
		t.Errorf("private CA in lane %s", it.Lane)
	}
	it = evalOne(t, "2026-12-26", ca("a", "unknown", "2027-03-15"), nil)
	if len(it.Questions) == 0 || !strings.Contains(strings.Join(it.Notes, " "), "2027-03-15") {
		t.Errorf("CA with an unknown root: questions %v notes %v", it.Questions, it.Notes)
	}

	// Private dates must not take part in the order: with them the comparison was not transitive.
	items := []Item{
		{AssetID: "a", Lane: LaneClassicalWarned, Band: BandWatch, Operational: &DeadlineRef{Date: "2027-01-01"}},
		{AssetID: "b", Lane: LaneClassicalWarned, Band: BandNow, Operational: &DeadlineRef{Date: "2027-02-01"}},
		{AssetID: "c", Lane: LaneClassicalWarned, Band: BandNext},
	}
	for i := 0; i < 20; i++ {
		rand.Shuffle(len(items), func(i, j int) { items[i], items[j] = items[j], items[i] })
		SortItems(items)
		if got := items[0].AssetID + items[1].AssetID + items[2].AssetID; got != "bca" {
			t.Fatalf("order %s, want bca", got)
		}
	}
}

func TestBadCustomDateIsAnError(t *testing.T) {
	_, err := Evaluate(&model.Inventory{}, nil, loadKB(t), Options{AsOf: "2026-12-26", CustomHorizons: &CustomHorizons{QRSA2048: "2031-02-30"}})
	if err == nil {
		t.Fatal("an impossible planning date was dropped without a word")
	}
}
