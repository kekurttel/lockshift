package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/quick"
	"time"
)

func TestSlugValidation(t *testing.T) {
	valid := []string{"a", "portal-api", "repo_1", "edge-nginx-01", strings.Repeat("a", 64)}
	for _, s := range valid {
		if !IsValidSlug(s) {
			t.Errorf("expected valid slug %q", s)
		}
	}
	invalid := []string{"", "../etc", "a/b", "A", "-dash", "_under", "has space", "a.b", "a\\b", strings.Repeat("a", 65), "tr-ğ"}
	for _, s := range invalid {
		if IsValidSlug(s) {
			t.Errorf("expected invalid slug %q", s)
		}
		if err := ValidateSlug("test", s); err == nil {
			t.Errorf("expected error for invalid slug %q", s)
		}
	}
}

func TestEnumValidity(t *testing.T) {
	if !KindSignature.Valid() || !UseTransportKEX.Valid() || !RoleSign.Valid() ||
		!ScopeProd.Valid() || !QuantumPQC.Valid() || !ClassicalWarned.Valid() ||
		!PostureHybridPreferred.Valid() || !ConfidenceHigh.Valid() || !StateProved.Valid() ||
		!SourceTLS.Valid() {
		t.Fatal("expected canonical enums to be valid")
	}
	if Kind("bogus").Valid() || Use("prose label").Valid() || ClassicalStatus("unsafe").Valid() || AssetState("todo").Valid() {
		t.Fatal("expected non-canonical enum values to be invalid")
	}
}

func TestComputeAssetIDStabilityAndDistinctness(t *testing.T) {
	loc1 := CodeLocator("api", "src/crypto.go", "SignToken", 0)
	id1 := ComputeAssetID(string(KindSignature), "portal", loc1, "RSA", string(RoleSign))
	if len(id1) != 12 {
		t.Fatalf("expected 12 hex chars, got %d (%q)", len(id1), id1)
	}
	// Changing line numbers/comments never changes canonical locator or ID.
	a1 := Asset{
		Kind:      KindSignature,
		System:    "portal",
		RepoID:    "api",
		Role:      RoleSign,
		Algorithm: Algorithm{Family: "RSA", Name: "RS256", Params: "resolved"},
		Locator:   Locator{Canonical: loc1, File: "src/crypto.go", Line: 10, Symbol: "SignToken"},
	}
	a2 := a1
	a2.Locator.Line = 250 // shifted by comments / reformatting
	if ComputeAssetIDFor(a1) != ComputeAssetIDFor(a2) {
		t.Fatal("expected line shift to preserve asset ID")
	}
	// Different role produces distinct ID.
	a3 := a1
	a3.Role = RoleVerify
	if ComputeAssetIDFor(a1) == ComputeAssetIDFor(a3) {
		t.Fatal("expected different role to produce distinct asset ID")
	}

	// Property test: distinct canonical locators remain distinct after ResolveCollisions.
	cfg := &quick.Config{MaxCount: 50, Rand: rand.New(rand.NewSource(42))}
	f := func(n uint8) bool {
		count := int(n%20) + 2
		assets := make([]Asset, count)
		for i := 0; i < count; i++ {
			loc := CodeLocator("repo", fmt.Sprintf("pkg/f%d.go", i), "fn", i)
			assets[i] = Asset{
				Kind:      KindSignature,
				System:    "sys",
				Role:      RoleSign,
				Algorithm: Algorithm{Family: "RSA", Name: "RSA-2048", Params: "resolved"},
				Locator:   Locator{Canonical: loc},
			}
		}
		resolved := ResolveCollisions(assets)
		seen := make(map[string]bool, len(resolved))
		for _, a := range resolved {
			if seen[a.ID] {
				return false
			}
			seen[a.ID] = true
		}
		return true
	}
	if err := quick.Check(f, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestResolveCollisionsOrderIndependent(t *testing.T) {
	a := Asset{Kind: KindKeyExchange, System: "s", Role: RoleAgree, Algorithm: Algorithm{Family: "ECDH"}, Locator: Locator{Canonical: "r:a.go#f#0"}}
	b := Asset{Kind: KindKeyExchange, System: "s", Role: RoleAgree, Algorithm: Algorithm{Family: "ECDH"}, Locator: Locator{Canonical: "r:b.go#f#0"}}
	c := Asset{Kind: KindSignature, System: "s", Role: RoleSign, Algorithm: Algorithm{Family: "RSA"}, Locator: Locator{Canonical: "r:c.go#g#0"}}

	r1 := ResolveCollisions([]Asset{a, b, c})
	r2 := ResolveCollisions([]Asset{c, a, b})
	j1, _ := json.Marshal(r1)
	j2, _ := json.Marshal(r2)
	if !bytes.Equal(j1, j2) {
		t.Fatalf("expected order-independent ResolveCollisions:\n%s\nvs\n%s", j1, j2)
	}
}

func TestMatchRenamesFourTiersAndGovernanceSafety(t *testing.T) {
	bits2048 := 2048
	exID := "exc-1"

	// Tier 1: Exact ID match.
	p1 := Asset{
		ID:        "aaaaaaaaaaaa",
		System:    "portal",
		RepoID:    "api",
		Kind:      KindSignature,
		Role:      RoleSign,
		Algorithm: Algorithm{Family: "RSA", Bits: &bits2048, Params: "resolved"},
		Locator:   Locator{Canonical: CodeLocator("api", "a.go", "Sign", 0), File: "a.go", Line: 10, Symbol: "Sign"},
		FirstSeen: "2026-01-01T00:00:00Z",
		State:     StateExcepted,
	}
	c1 := p1
	c1.Locator.Line = 25
	c1.FirstSeen = "2026-12-26T00:00:00Z"

	// Tier 2: File move with identical content SHA-256 — excepted state MUST NOT transfer!
	p2 := Asset{
		ID:          "bbbbbbbbbbbb",
		System:      "portal",
		RepoID:      "api",
		Kind:        KindSignature,
		Role:        RoleSign,
		Algorithm:   Algorithm{Family: "RSA", Bits: &bits2048, Params: "resolved"},
		Locator:     Locator{Canonical: CodeLocator("api", "old.go", "MakeSig", 0), File: "old.go", Line: 20, Symbol: "MakeSig"},
		Sources:     []SourceRecord{{Source: SourceCode, Evidence: "rsa SignPSS sha256", Confidence: ConfidenceHigh}},
		FirstSeen:   "2026-02-01T00:00:00Z",
		State:       StateExcepted,
		ExceptionID: &exID,
	}
	c2 := p2
	c2.ID = "cccccccccccc"
	c2.Locator = Locator{Canonical: CodeLocator("api", "new.go", "MakeSig", 0), File: "new.go", Line: 20, Symbol: "MakeSig"}
	c2.FirstSeen = "2026-12-26T00:00:00Z"
	c2.State = StateOpen
	c2.ExceptionID = nil

	// Tier 3: Symbol rename in same file — proved state MUST NOT transfer!
	p3 := Asset{
		ID:        "dddddddddddd",
		System:    "portal",
		RepoID:    "api",
		Kind:      KindSignature,
		Role:      RoleVerify,
		Algorithm: Algorithm{Family: "RSA", Bits: &bits2048, Params: "resolved"},
		Locator:   Locator{Canonical: CodeLocator("api", "same.go", "OldVerify", 0), File: "same.go", Line: 50, Symbol: "OldVerify"},
		Sources:   []SourceRecord{{Source: SourceCode, Evidence: "rsa VerifyPSS key hash sig", Confidence: ConfidenceHigh}},
		FirstSeen: "2026-03-01T00:00:00Z",
		State:     StateProved,
	}
	c3 := p3
	c3.ID = "eeeeeeeeeeee"
	c3.Locator = Locator{Canonical: CodeLocator("api", "same.go", "NewVerify", 0), File: "same.go", Line: 52, Symbol: "NewVerify"}
	c3.FirstSeen = "2026-12-26T00:00:00Z"
	c3.State = StateOpen

	opts := MatchOptions{
		DeletedFiles: map[string]bool{"api:old.go": true},
		AddedFiles:   map[string]bool{"api:new.go": true},
		FileSHA256:   map[string]string{"api:old.go": "deadbeef", "api:new.go": "deadbeef"},
	}
	matched, remPrev, remCurr := MatchRenamesWithOptions([]Asset{p1, p2, p3}, []Asset{c1, c2, c3}, opts)
	if len(remPrev) != 0 || len(remCurr) != 0 {
		t.Fatalf("expected all 3 matched, got remPrev=%d remCurr=%d", len(remPrev), len(remCurr))
	}
	byPrev := make(map[string]RenamePair)
	for _, m := range matched {
		byPrev[m.Prev.ID] = m
	}
	if byPrev["aaaaaaaaaaaa"].Tier != 1 || byPrev["aaaaaaaaaaaa"].RequiresReReview {
		t.Errorf("tier 1 mismatch: %+v", byPrev["aaaaaaaaaaaa"])
	}
	m2 := byPrev["bbbbbbbbbbbb"]
	if m2.Tier != 2 || !m2.RequiresReReview || m2.Curr.State != StateOpen || m2.Curr.ExceptionID != nil {
		t.Errorf("tier 2 must not auto-transfer excepted state: %+v", m2)
	}
	if len(m2.Curr.PreviousIDs) != 1 || m2.Curr.PreviousIDs[0] != "bbbbbbbbbbbb" {
		t.Errorf("tier 2 missing previous_ids: %+v", m2.Curr.PreviousIDs)
	}
	m3 := byPrev["dddddddddddd"]
	if m3.Tier != 3 || !m3.RequiresReReview || m3.Curr.State != StateOpen {
		t.Errorf("tier 3 must not auto-transfer proved state: %+v", m3)
	}

	// Tier 4: Ambiguous tie must NOT merge silently.
	ambA := c3
	ambA.ID = "111111111111"
	ambA.Locator.Symbol = "VerifyA"
	ambA.Locator.Line = 51
	ambB := c3
	ambB.ID = "222222222222"
	ambB.Locator.Symbol = "VerifyB"
	ambB.Locator.Line = 51
	am, aPrev, aCurr := MatchRenames([]Asset{p3}, []Asset{ambA, ambB})
	if len(am) != 0 || len(aPrev) != 1 || len(aCurr) != 2 {
		t.Fatalf("expected ambiguous candidates not to merge: matched=%d prev=%d curr=%d", len(am), len(aPrev), len(aCurr))
	}
	if len(aCurr[0].SuggestedMatch) != 1 || aCurr[0].SuggestedMatch[0] != p3.ID {
		t.Errorf("expected suggested_match on ambiguous asset: %+v", aCurr[0].SuggestedMatch)
	}
}

func TestInventoryDeterministicJSONAndSchemaCheck(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "inventory.json")
	inv := &Inventory{
		SchemaVersion: SchemaVersion,
		WorkspaceID:   "ws-1",
		GeneratedAt:   "2026-12-26T12:00:00Z",
		ToolVersion:   "0.1.0",
		KBDate:        "2026-12-26",
		Assets: []Asset{
			{ID: "bbbbbbbbbbbb", System: "s", Kind: KindSignature, Use: UseToken, Role: RoleSign, Scope: ScopeProd, Algorithm: Algorithm{Family: "RSA", Name: "RS256", Params: "resolved"}, Quantum: QuantumBroken, Classical: ClassicalOK, Posture: PostureNA, Diversity: DiversityClassical, Flags: []string{"z", "a"}, Locator: Locator{Canonical: "r:b"}, Sources: []SourceRecord{{Source: SourceCode, Evidence: "x", Confidence: ConfidenceHigh}}, Confidence: ConfidenceHigh, FirstSeen: "2026-12-26T12:00:00Z", LastSeen: "2026-12-26T12:00:00Z", State: StateOpen},
			{ID: "aaaaaaaaaaaa", System: "s", Kind: KindSignature, Use: UseToken, Role: RoleSign, Scope: ScopeProd, Algorithm: Algorithm{Family: "RSA", Name: "RS256", Params: "resolved"}, Quantum: QuantumBroken, Classical: ClassicalOK, Posture: PostureNA, Diversity: DiversityClassical, Locator: Locator{Canonical: "r:a"}, Sources: []SourceRecord{{Source: SourceCode, Evidence: "y", Confidence: ConfidenceHigh}}, Confidence: ConfidenceHigh, FirstSeen: "2026-12-26T12:00:00Z", LastSeen: "2026-12-26T12:00:00Z", State: StateOpen},
		},
		Coverage: CoverageRecord{Scan: "s1", FilesSeen: 1, FilesParsed: 1, Complete: true},
	}
	if err := SaveInventory(path, inv); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadInventory(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Assets[0].ID != "aaaaaaaaaaaa" || loaded.Assets[1].ID != "bbbbbbbbbbbb" {
		t.Fatalf("expected deterministic ID sort, got %s, %s", loaded.Assets[0].ID, loaded.Assets[1].ID)
	}
	if loaded.Assets[1].Flags[0] != "a" {
		t.Fatalf("expected sorted flags, got %v", loaded.Assets[1].Flags)
	}

	// Future major schema version fails loudly.
	_, err = UnmarshalInventory([]byte(`{"schema_version":"2.0.0"}`))
	if err == nil || !strings.Contains(err.Error(), "upgrade Lockshift") {
		t.Fatalf("expected future major version error, got %v", err)
	}
}

func TestYAMLCommentAndUnknownFieldPreservation(t *testing.T) {
	rawPlan := `# Top-level plan comment
schema_version: "1.0.0"
custom_team_field: keep-me
steps:
  # Step header comment
  - id: step-nginx
    title: "Old Title"
    recipe: nginx-tls-hybrid
    assets:
      - "aaaaaaaaaaaa"
    wave: 1
    owner: alice # inline owner comment
    due: "2027-01-31"
    notes: "Wait for maintenance window"
    x_custom_note: "preserve"
    state: todo
    version: 1
`
	p, doc, err := ParsePlanBytes([]byte(rawPlan))
	if err != nil {
		t.Fatal(err)
	}
	p.Steps[0].Title = "New Lockshift Title"
	p.Steps[0].Wave = 2
	p.Steps[0].State = StepRehearsed
	p.Steps[0].Version = 2
	p.Steps[0].Owner = "ignored-by-lockshift-update"

	out, err := UpdatePlanDoc(doc, p)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{
		"# Top-level plan comment",
		"custom_team_field: keep-me",
		"# Step header comment",
		"owner: alice # inline owner comment",
		`due: "2027-01-31"`,
		`notes: "Wait for maintenance window"`,
		`x_custom_note: "preserve"`,
		`title: "New Lockshift Title"`,
		"wave: 2",
		"state: rehearsed",
		"version: 2",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("expected preserved output to contain %q, got:\n%s", want, s)
		}
	}
	if strings.Contains(s, "ignored-by-lockshift-update") {
		t.Errorf("Lockshift update overwrote user-owned owner field:\n%s", s)
	}
}

func TestWorkspaceIgnoresLegacyHostConfirmedAndAllowPrivate(t *testing.T) {
	raw := `
schema_version: "1.0.0"
workspace:
  id: "ws-abc"
  name: "demo"
  path: company
  profiles: [baseline-nist]
hosts:
  - address: "127.0.0.1"
    port: 443
    protocol: tls
    system: portal
    confirmed: true
    allow_private: true
`
	ws, doc, err := ParseWorkspaceBytes([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Warnings) != 2 {
		t.Fatalf("expected 2 warnings for confirmed and allow_private, got %v", doc.Warnings)
	}
	if len(ws.Hosts) != 1 || ws.Hosts[0].Address != "127.0.0.1" {
		t.Fatalf("unexpected hosts: %+v", ws.Hosts)
	}
}

func TestYAMLAliasBombRejected(t *testing.T) {
	bomb := `
a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d]
f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e]
`
	if _, err := ParseYAMLNode([]byte(bomb)); err == nil {
		t.Fatal("expected YAML alias bomb to be rejected")
	}
}

func TestConfirmationStoreSecurity(t *testing.T) {
	fixedNow := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	repoDir := t.TempDir()
	cfgDir := t.TempDir()

	// XDG_CONFIG_HOME inside repo must be rejected.
	inside := filepath.Join(repoDir, ".xdg")
	if err := os.MkdirAll(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", inside)
	if _, err := ResolveSafeConfigDir(false, []string{repoDir}); err == nil {
		t.Fatal("expected XDG_CONFIG_HOME inside repo to be rejected")
	}
	// --ignore-xdg ignores poisoned XDG_CONFIG_HOME.
	if _, err := ResolveSafeConfigDir(true, []string{repoDir}); err != nil {
		t.Fatalf("expected --ignore-xdg to succeed, got %v", err)
	}

	// Relative XDG_CONFIG_HOME must be rejected.
	t.Setenv("XDG_CONFIG_HOME", "relative/path")
	if _, err := ResolveSafeConfigDir(false, []string{repoDir}); err == nil {
		t.Fatal("expected relative XDG_CONFIG_HOME to be rejected")
	}

	store, err := OpenConfirmationStore(ConfirmationConfig{
		ConfigDir:      cfgDir,
		ForbiddenRoots: []string{repoDir},
		Clock:          func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	wsKey := store.WorkspaceKey("ws-1", repoDir)
	wsKeyOther := store.WorkspaceKey("ws-1", filepath.Join(repoDir, "other"))
	if wsKey == wsKeyOther || len(wsKey) != 64 {
		t.Fatalf("expected distinct 64-hex salted workspace keys, got %q and %q", wsKey, wsKeyOther)
	}

	// Confirm with trailing dot + uppercase + IPv4-mapped IPv6 normalization.
	entry, err := store.Confirm(wsKey, repoDir, "git@example.com:a/b.git", "Example.COM.", 443, "tls", "APP.Example.com.", true, []string{"::ffff:127.0.0.1"}, "local lab")
	if err != nil {
		t.Fatal(err)
	}
	if entry.Address != "example.com" || entry.SNI != "app.example.com" || !entry.AllowPrivate {
		t.Fatalf("unexpected normalized entry: %+v", entry)
	}
	if _, ok := store.IsConfirmed(wsKey, "example.com", 443, "tls", "app.example.com"); !ok {
		t.Fatal("expected normalized confirmation match")
	}
	if _, ok := store.IsConfirmed(wsKeyOther, "example.com", 443, "tls", "app.example.com"); ok {
		t.Fatal("expected different workspace key to NOT match")
	}
	if !entry.HasIPDrift([]string{"203.0.113.10"}) {
		t.Fatal("expected IP drift detection")
	}
	if entry.HasIPDrift([]string{"127.0.0.1"}) {
		t.Fatal("expected unmapped 127.0.0.1 to match ::ffff:127.0.0.1 without drift")
	}

	// Check file mode is strictly 0600.
	cPath := filepath.Join(cfgDir, confirmationsFileName)
	st, err := os.Lstat(cPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("expected confirmations.json mode 0600, got %04o", st.Mode().Perm())
	}

	// Loose permissions (0644) must be rejected on re-open.
	if err := os.Chmod(cPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenConfirmationStore(ConfirmationConfig{ConfigDir: cfgDir}); err == nil {
		t.Fatal("expected loose permissions on confirmations.json to be rejected")
	}

	// Symlink confirmations.json must be rejected via O_NOFOLLOW.
	symDir := t.TempDir()
	realTarget := filepath.Join(symDir, "real.json")
	if err := os.WriteFile(realTarget, []byte(`{"schema_version":"1.0.0","entries":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realTarget, filepath.Join(symDir, confirmationsFileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenConfirmationStore(ConfirmationConfig{ConfigDir: symDir}); err == nil {
		t.Fatal("expected symlink confirmations.json to be rejected by O_NOFOLLOW")
	}

	// Revoke works and prevents match.
	if err := os.Chmod(cPath, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err = OpenConfirmationStore(ConfirmationConfig{ConfigDir: cfgDir, Clock: func() time.Time { return fixedNow }})
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := store.Revoke(wsKey, "example.com", 443, "tls", "app.example.com")
	if err != nil || !revoked {
		t.Fatalf("expected revoke to succeed, revoked=%v err=%v", revoked, err)
	}
	if _, ok := store.IsConfirmed(wsKey, "example.com", 443, "tls", "app.example.com"); ok {
		t.Fatal("expected revoked confirmation to not match")
	}
}

func TestPlanDocEditedKeepsCommentsAndOwnKeys(t *testing.T) {
	src := "schema_version: \"1.0.0\"\n# team rules\nsteps:\n  # do this first\n  - id: s1\n    title: t\n    recipe: r\n    assets: [a]\n    wave: 1\n    ticket: OPS-7\n    owner: old # was Ali\n    state: todo\n    version: 1\n"
	p, doc, err := ParsePlanBytes([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	p.Steps[0].Owner, p.Steps[0].Notes = "ayşe", "satır 1\nsatır 2: \"x\""
	out, err := UpdatePlanDocEdited(doc, p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# team rules", "# do this first", "ticket: OPS-7", "owner: ayşe", "# was Ali"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("lost %q:\n%s", want, out)
		}
	}
	again, doc2, err := ParsePlanBytes(out)
	if err != nil || again.Steps[0].Notes != p.Steps[0].Notes {
		t.Fatalf("notes did not survive: %v %q", err, again.Steps[0].Notes)
	}
	again.Steps[0].Owner = ""
	if out, err = UpdatePlanDocEdited(doc2, again); err != nil || strings.Contains(string(out), "owner:") {
		t.Fatalf("cleared owner came back: %v\n%s", err, out)
	}
}

func TestPlanDocEmptyStepLists(t *testing.T) {
	for _, src := range []string{"schema_version: \"1.0.0\"\nsteps: []\n", "schema_version: \"1.0.0\"\nsteps:\n"} {
		_, doc, err := ParsePlanBytes([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		out, err := UpdatePlanDoc(doc, &Plan{SchemaVersion: SchemaVersion, Steps: []Step{{ID: "s1", Title: "t", Recipe: "r", Assets: []string{"a"}, State: StepTodo, Version: 1}}})
		if err != nil {
			t.Fatal(err)
		}
		p, _, err := ParsePlanBytes(out)
		if err != nil || len(p.Steps) != 1 || !strings.Contains(string(out), "\n  - id: s1\n") {
			t.Fatalf("from %q: %v\n%s", src, err, out)
		}
	}
}

func TestDuplicateIDsAreRefused(t *testing.T) {
	step := "  - {id: s1, title: t, recipe: r, assets: [a], wave: 1, state: todo, version: 1}\n"
	if _, _, err := ParsePlanBytes([]byte("schema_version: \"1.0.0\"\nsteps:\n" + step + step)); err == nil {
		t.Error("two plan steps with one id were accepted; the first one's notes would be lost")
	}
	ws := "schema_version: \"1.0.0\"\nworkspace: {id: w}\nsystems:\n  - {id: pay, tier: critical}\n  - {id: pay, tier: normal}\n"
	if _, _, err := ParseWorkspaceBytes([]byte(ws)); err == nil {
		t.Error("two systems with one id were accepted; the second tier would silently win")
	}
}

func TestWorkspaceSaveKeepsCommentsInsideLists(t *testing.T) {
	src := `schema_version: "1.0.0"
workspace: {id: w}
systems:
  # card data lives here
  - id: pay
    tier: critical # agreed with Ayşe
    owner: ali
    cost_center: 4711
  - id: web
    tier: normal
vendors:
  - id: v1
    name: Old
    status: contacted
    due: "2027-01-01"
`
	path := filepath.Join(t.TempDir(), "workspace.yaml")
	ws, doc, err := ParseWorkspaceBytes([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	ws.Systems[0].Owner = "zeynep"
	ws.Systems[1], ws.Systems[0] = ws.Systems[0], ws.Systems[1]
	ws.Vendors[0].Due = ""
	ws.Vendors = append(ws.Vendors, Vendor{ID: "v2", Name: "New", Status: "identified"})
	if err := SaveWorkspaceDoc(path, ws, doc); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# card data lives here", "# agreed with Ayşe", "cost_center: 4711", "owner: zeynep", "id: v2"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(string(out), "due:") {
		t.Errorf("cleared due date is still in the file:\n%s", out)
	}
	back, _, err := ParseWorkspaceBytes(out)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, ws) {
		t.Errorf("file does not say what was saved:\n got %+v\nwant %+v", back, ws)
	}
}
