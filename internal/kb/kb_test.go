package kb

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestKBLoadsAllCanonicalProfilesAndRecipes(t *testing.T) {
	db, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}

	wantProfiles := []string{
		"baseline-nist", "us-cnsa-2", "us-federal-omb", "eu-roadmap",
		"de-bsi", "fr-anssi", "uk-ncsc", "ca-cccs", "au-asd",
		"sg-csa", "kr-kpqc", "jp-cryptrec", "in-cert-in", "tr-advisory",
	}
	if len(db.Profiles) != len(wantProfiles) {
		t.Fatalf("expected %d profiles, got %d", len(wantProfiles), len(db.Profiles))
	}
	for _, id := range wantProfiles {
		p, ok := db.Profile(id)
		if !ok {
			t.Errorf("missing profile %q", id)
			continue
		}
		if strings.EqualFold(p.DefaultTLSGroup, "MLKEM512") || strings.EqualFold(p.DefaultTLSGroup, "ML-KEM-512") {
			t.Errorf("profile %q must never default to ML-KEM-512", id)
		}
		if p.Binding {
			hasOfficial := false
			for _, s := range p.Sources {
				if s.Confidence == ConfOfficial {
					hasOfficial = true
				}
			}
			if !hasOfficial {
				t.Errorf("profile %q sets binding=true without official source", id)
			}
		}
	}

	// Verify Turkey strict rule (spec/03 §4.2).
	tr, ok := db.Profile("tr-advisory")
	if !ok {
		t.Fatal("missing tr-advisory")
	}
	if tr.Binding {
		t.Error("tr-advisory must have binding: false")
	}
	if tr.PlanningYearKEX != nil || tr.PlanningYearSig != nil {
		t.Errorf("tr-advisory must have null planning years, got kex=%v sig=%v", tr.PlanningYearKEX, tr.PlanningYearSig)
	}
	if !tr.RequiresPairedPlanningProfile {
		t.Error("tr-advisory must require paired planning profile")
	}

	// Verify all 50 recipes exist and are unique.
	if len(db.Recipes) != 50 {
		t.Fatalf("expected 50 recipes, got %d", len(db.Recipes))
	}
	seen := make(map[string]bool, 50)
	for _, r := range db.Recipes {
		if seen[r.ID] {
			t.Errorf("duplicate recipe id %q", r.ID)
		}
		seen[r.ID] = true
	}
}

func TestKBProvenanceCompleteness(t *testing.T) {
	db, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	checkSources := func(label, checked string, srcs []SourceRef) {
		t.Helper()
		if _, err := time.Parse("2006-01-02", checked); err != nil {
			t.Errorf("%s: invalid checked date %q", label, checked)
		}
		if len(srcs) == 0 {
			t.Errorf("%s: missing sources[]", label)
			return
		}
		for i, s := range srcs {
			if !strings.HasPrefix(s.URL, "https://") {
				t.Errorf("%s.sources[%d]: URL must start with https:// (got %q)", label, i, s.URL)
			}
			if _, err := time.Parse("2006-01-02", s.Checked); err != nil {
				t.Errorf("%s.sources[%d]: invalid checked date %q", label, i, s.Checked)
			}
			if !s.Confidence.Valid() {
				t.Errorf("%s.sources[%d]: invalid confidence %q", label, i, s.Confidence)
			}
		}
	}

	for _, a := range db.Algorithms {
		checkSources("alg:"+a.ID, a.Checked, a.Sources)
	}
	for _, p := range db.Profiles {
		checkSources("profile:"+p.ID, p.Checked, p.Sources)
	}
	for _, r := range db.PostureRules {
		checkSources("posture:"+r.Component, r.Checked, r.Sources)
	}
	for _, d := range db.Distros {
		checkSources("distro:"+d.Distro+":"+d.Release, d.Checked, d.Sources)
	}
	for _, r := range db.Recipes {
		checkSources("recipe:"+r.ID, r.Checked, r.Sources)
	}
	for _, dl := range db.Deadlines {
		checkSources("deadline:"+dl.ID, dl.Checked, dl.Sources)
	}
}

func TestKBAlgorithmLookupsAndParameters(t *testing.T) {
	db, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	// Hybrid TLS group 4588 lookup
	hyb, ok := db.AlgorithmByTLSGroup(4588)
	if !ok || hyb.Name != "X25519MLKEM768" || hyb.Quantum != "pqc" || hyb.Classical != "ok" {
		t.Fatalf("unexpected group 4588: ok=%v %+v", ok, hyb)
	}
	if hyb.ClientShareBytes != 1216 || hyb.ServerShareBytes != 1120 {
		t.Fatalf("unexpected hybrid share sizes: %d/%d", hyb.ClientShareBytes, hyb.ServerShareBytes)
	}
	// Draft Kyber must NOT be quantum=pqc
	dr, ok := db.AlgorithmByTLSGroup(25497)
	if !ok || dr.Quantum == "pqc" || !dr.Draft {
		t.Fatalf("draft Kyber must not be counted as pqc: ok=%v %+v", ok, dr)
	}
	// ML-DSA-65 OID lookup
	mldsa, ok := db.Algorithm("2.16.840.1.101.3.4.3.18")
	if !ok || mldsa.Name != "ML-DSA-65" || mldsa.SignatureBytes != 3309 {
		t.Fatalf("unexpected ML-DSA-65 OID lookup: ok=%v %+v", ok, mldsa)
	}
	// SSH KEX lookup
	kex, ok := db.AlgorithmBySSHKEX("mlkem768x25519-sha256")
	if !ok || kex.Quantum != "pqc" {
		t.Fatalf("unexpected SSH KEX lookup: ok=%v %+v", ok, kex)
	}
	// Warned curve lookup
	p256, ok := db.Curve("P-256")
	if !ok || p256.Classical != "warned" || p256.Quantum != "broken" {
		t.Fatalf("unexpected P-256 curve: ok=%v %+v", ok, p256)
	}
}

func TestVersionCompareAndGateBoundaries(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"3.0.13-0ubuntu3", "3.5.0", -1},
		{"3.5.0~rc1", "3.5.0", -1},
		{"3.5.0-rc1", "3.5.0", -1},
		{"3.5.0", "3.5.0", 0},
		{"3.5.4-1~deb13u1", "3.5.0", 1},
		{"3.5.4-1~deb13u1", "3.5.5", -1},
		{"1:3.0.13", "3.5.0", 1},
		{"go1.23", "1.24.0", -1},
		{"go1.24", "1.24.0", 0},
		{"27", "27.0.0", 0},
		{"3.5", "3.5.0", 0},
		{"go1.27.5", "1.26.0", 1},
		{"10.6p2", "10.0.0", 1},
		{"0.23.26", "0.23.27", -1},
		{"0.23.27", "0.23.27", 0},
	}
	for _, tc := range cases {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	db, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	// OpenSSL boundaries + CVE-2026-2673
	gateTests := []struct {
		comp, ver, want string
		wantCVE         bool
		wantEOL         bool
	}{
		{"openssl", "1.1.1w", "off", false, true},
		{"openssl", "3.0.13-0ubuntu3", "opt", false, false},
		{"openssl", "3.5.0~rc1", "opt", false, false},
		{"openssl", "3.5.0", "on", true, false},
		{"openssl", "3.5.4-1~deb13u1", "on", true, false},
		{"openssl", "3.5.5", "on", true, false},
		{"openssl", "3.5.6", "on", false, false},
		{"openssl", "3.6.1", "on", true, false},
		{"openssl", "3.6.2", "on", false, false},
		{"go", "go1.23", "off", false, false},
		{"go", "go1.24", "on", false, false},
		{"go", "go1.27.5", "on", false, false},
		{"rustls", "0.22.4", "off", false, false},
		{"rustls", "0.23.26", "opt", false, false},
		{"rustls", "0.23.27", "on", false, false},
		{"openssh", "8.4p1", "off", false, false},
		{"openssh", "8.9p1", "opt", false, false},
		{"openssh", "9.0p1", "on", false, false},
		{"openssh", "10.6p2", "on", false, false},
		{"jdk", "21.0.13", "off", false, false},
		{"jdk", "25.0.1", "unknown", false, false},
		{"jdk", "27", "on", false, false},
		{"gnutls", "3.8.13", "unknown", false, false}, // unverified gate stays unknown
		{"unknownlib", "9.9.9", "unknown", false, false},
		{"openssl", "1:3.0.7-27.el9", "opt", false, false}, // RHEL package epoch
		{"openssh", "1:8.4p1-5+deb11u3", "off", false, false},
		{"openssl", "latest", "unknown", false, false},
		{"openssl", "^3.5", "unknown", false, false},
		{"nodejs", "v22.20.0", "opt", false, false},
	}
	for _, tc := range gateTests {
		g := db.VersionGate(tc.comp, tc.ver)
		if g.Status != tc.want {
			t.Errorf("VersionGate(%q, %q).Status = %q, want %q", tc.comp, tc.ver, g.Status, tc.want)
		}
		if (len(g.CVEs) > 0) != tc.wantCVE {
			t.Errorf("VersionGate(%q, %q).CVEs = %v, wantCVE=%v", tc.comp, tc.ver, g.CVEs, tc.wantCVE)
		}
		if g.EOL != tc.wantEOL {
			t.Errorf("VersionGate(%q, %q).EOL = %v, wantEOL=%v", tc.comp, tc.ver, g.EOL, tc.wantEOL)
		}
	}
}

func TestDistroOpenSSLMapAndPublicRoots(t *testing.T) {
	db, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	d12, ok := db.DistroOpenSSL("debian", "bookworm")
	if !ok || d12.OpenSSLSeries != "3.0" || d12.HybridDefault {
		t.Fatalf("unexpected debian bookworm: %+v", d12)
	}
	d13, ok := db.DistroOpenSSL("debian", "13")
	if !ok || d13.OpenSSLSeries != "3.5" || !d13.HybridDefault {
		t.Fatalf("unexpected debian 13: %+v", d13)
	}
	u26, ok := db.DistroOpenSSL("ubuntu", "26.04")
	if !ok || u26.OpenSSLSeries != "3.5" || !u26.HybridDefault {
		t.Fatalf("unexpected ubuntu 26.04: %+v", u26)
	}
	rhel98, ok := db.DistroOpenSSL("rhel", "9.8")
	if !ok || rhel98.OpenSSLSeries != "3.5" || rhel98.HybridDefault {
		t.Fatalf("unexpected rhel 9.8: %+v", rhel98)
	}

	if len(db.Roots) < 50 {
		t.Fatalf("expected >= 50 real public roots, got %d", len(db.Roots))
	}
	sample := db.Roots[0]
	raw, err := hex.DecodeString(sample.SPKISHA256)
	if err != nil || len(raw) != 32 {
		t.Fatalf("invalid root SPKI SHA-256 hex %q", sample.SPKISHA256)
	}
	var arr [32]byte
	copy(arr[:], raw)
	got, ok := db.IsPublicRootSPKI(arr)
	if !ok || got.SubjectCN != sample.SubjectCN {
		t.Fatalf("SPKI lookup mismatch: ok=%v got=%+v want=%+v", ok, got, sample)
	}
	var zero [32]byte
	if _, ok := db.IsPublicRootSPKI(zero); ok {
		t.Fatal("zero SPKI must not match public root")
	}
}

func TestFreshnessCheck(t *testing.T) {
	db, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	checked := db.CheckedDate()
	day45 := db.FreshnessCheck(checked.Add(45 * 24 * time.Hour))
	if day45.Stale || day45.Warning != "" || day45.AgeDays != 45 {
		t.Fatalf("day 45 should be fresh: %+v", day45)
	}
	day46 := db.FreshnessCheck(checked.Add(46 * 24 * time.Hour))
	if !day46.Stale || day46.Warning == "" || day46.AgeDays != 46 {
		t.Fatalf("day 46 should be stale with warning: %+v", day46)
	}
}
