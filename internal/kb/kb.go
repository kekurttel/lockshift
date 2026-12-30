package kb

import (
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

//go:embed meta.yaml algorithms.yaml posture.yaml deadlines.yaml recipes.yaml profiles/*.yaml roots/public-roots.json
var embeddedFS embed.FS

// Confidence is the canonical provenance enum aligned across spec/01, 02, 03, and 13.
type Confidence string

const (
	ConfOfficial        Confidence = "official"
	ConfStandardDerived Confidence = "standard-derived"
	ConfLabMeasured     Confidence = "lab-measured"
	ConfSecondary       Confidence = "secondary"
	ConfReasoning       Confidence = "reasoning"
	ConfUnverified      Confidence = "unverified"
)

var validConfidence = map[Confidence]bool{
	ConfOfficial:        true,
	ConfStandardDerived: true,
	ConfLabMeasured:     true,
	ConfSecondary:       true,
	ConfReasoning:       true,
	ConfUnverified:      true,
}

func (c Confidence) Valid() bool { return validConfidence[c] }

// SourceRef carries full provenance for every KB row (spec/13 §2, §3.2).
type SourceRef struct {
	URL           string     `yaml:"url" json:"url"`
	Title         string     `yaml:"title" json:"title"`
	Kind          string     `yaml:"source_kind" json:"source_kind"`
	Checked       string     `yaml:"checked" json:"checked"`
	Confidence    Confidence `yaml:"confidence" json:"confidence"`
	ContentSHA256 string     `yaml:"content_sha256,omitempty" json:"content_sha256,omitempty"`
}

// Meta holds KB-level metadata and freshness threshold.
type Meta struct {
	KBVersion          string `yaml:"kb_version" json:"kb_version"`
	CheckedDate        string `yaml:"checked_date" json:"checked_date"`
	FreshnessLimitDays int    `yaml:"freshness_limit_days" json:"freshness_limit_days"`
	Notes              string `yaml:"notes,omitempty" json:"notes,omitempty"`
}

// FreshnessStatus reports whether the embedded KB exceeds maxAgeDays (default 45).
type FreshnessStatus struct {
	CheckedDate string `json:"checked_date"`
	AgeDays     int    `json:"age_days"`
	MaxAgeDays  int    `json:"max_age_days"`
	Stale       bool   `json:"stale"`
	Warning     string `json:"warning,omitempty"`
}

// AlgorithmEntry holds standardized or tracked algorithm metadata and byte sizes.
type AlgorithmEntry struct {
	ID                   string      `yaml:"id" json:"id"`
	Name                 string      `yaml:"name" json:"name"`
	Family               string      `yaml:"family" json:"family"`
	Aliases              []string    `yaml:"aliases,omitempty" json:"aliases,omitempty"`
	Standard             string      `yaml:"standard" json:"standard"`
	Status               string      `yaml:"status" json:"status"`
	Bits                 int         `yaml:"bits,omitempty" json:"bits,omitempty"`
	Curve                string      `yaml:"curve,omitempty" json:"curve,omitempty"`
	NISTCategory         int         `yaml:"nist_category,omitempty" json:"nist_category,omitempty"`
	MathFamily           string      `yaml:"math_family,omitempty" json:"math_family,omitempty"`
	Stateful             bool        `yaml:"stateful,omitempty" json:"stateful,omitempty"`
	Quantum              string      `yaml:"quantum" json:"quantum"`
	Classical            string      `yaml:"classical" json:"classical"`
	Diversity            string      `yaml:"diversity" json:"diversity"`
	OID                  string      `yaml:"oid,omitempty" json:"oid,omitempty"`
	TLSGroupID           int         `yaml:"tls_group_id,omitempty" json:"tls_group_id,omitempty"`
	COSEID               int         `yaml:"cose_id,omitempty" json:"cose_id,omitempty"`
	SSHKEXNames          []string    `yaml:"ssh_kex_names,omitempty" json:"ssh_kex_names,omitempty"`
	PublicKeyBytes       int         `yaml:"public_key_bytes,omitempty" json:"public_key_bytes,omitempty"`
	PrivateKeyBytes      int         `yaml:"private_key_bytes,omitempty" json:"private_key_bytes,omitempty"`
	SeedBytes            int         `yaml:"seed_bytes,omitempty" json:"seed_bytes,omitempty"`
	CiphertextBytes      int         `yaml:"ciphertext_bytes,omitempty" json:"ciphertext_bytes,omitempty"`
	SignatureBytes       int         `yaml:"signature_bytes,omitempty" json:"signature_bytes,omitempty"`
	SharedSecretBytes    int         `yaml:"shared_secret_bytes,omitempty" json:"shared_secret_bytes,omitempty"`
	ClientShareBytes     int         `yaml:"client_share_bytes,omitempty" json:"client_share_bytes,omitempty"`
	ServerShareBytes     int         `yaml:"server_share_bytes,omitempty" json:"server_share_bytes,omitempty"`
	WireOrder            string      `yaml:"wire_order,omitempty" json:"wire_order,omitempty"`
	SPKIDERBytes         int         `yaml:"spki_der_bytes,omitempty" json:"spki_der_bytes,omitempty"`
	PKCS8DERBytesGo      int         `yaml:"pkcs8_der_bytes_go,omitempty" json:"pkcs8_der_bytes_go,omitempty"`
	PKCS8DERBytesOpenSSL int         `yaml:"pkcs8_der_bytes_openssl,omitempty" json:"pkcs8_der_bytes_openssl,omitempty"`
	Draft                bool        `yaml:"draft,omitempty" json:"draft,omitempty"`
	Flags                []string    `yaml:"flags,omitempty" json:"flags,omitempty"`
	Recommended          bool        `yaml:"recommended,omitempty" json:"recommended,omitempty"`
	Checked              string      `yaml:"checked" json:"checked"`
	Sources              []SourceRef `yaml:"sources" json:"sources"`
}

// CurveEntry summarizes elliptic curve standing derived from algorithms.yaml.
type CurveEntry struct {
	Name      string
	Bits      int
	OID       string
	Quantum   string
	Classical string
	Sources   []SourceRef
}

// ProfileEntry represents one compliance/roadmap profile file in profiles/*.yaml.
type ProfileEntry struct {
	ID                            string      `yaml:"id" json:"id"`
	Name                          string      `yaml:"name" json:"name"`
	Jurisdiction                  string      `yaml:"jurisdiction" json:"jurisdiction"`
	Binding                       bool        `yaml:"binding" json:"binding"`
	BindingStatus                 string      `yaml:"binding_status" json:"binding_status"`
	RequiresPairedPlanningProfile bool        `yaml:"requires_paired_planning_profile" json:"requires_paired_planning_profile"`
	PlanningYearKEX               *int        `yaml:"planning_year_kex" json:"planning_year_kex"`
	PlanningYearSig               *int        `yaml:"planning_year_sig" json:"planning_year_sig"`
	PlanningYearHighRisk          *int        `yaml:"planning_year_high_risk,omitempty" json:"planning_year_high_risk,omitempty"`
	HybridStance                  string      `yaml:"hybrid_stance" json:"hybrid_stance"`
	DefaultTLSGroup               string      `yaml:"default_tls_group" json:"default_tls_group"`
	AltLongLivedTLSGroup          string      `yaml:"alt_long_lived_tls_group,omitempty" json:"alt_long_lived_tls_group,omitempty"`
	PQCSigDefault                 string      `yaml:"pqc_sig_default" json:"pqc_sig_default"`
	SymmetricFloorBits            int         `yaml:"symmetric_floor_bits" json:"symmetric_floor_bits"`
	HashFloorBits                 int         `yaml:"hash_floor_bits" json:"hash_floor_bits"`
	AllowSLHDSA                   bool        `yaml:"allow_slh_dsa" json:"allow_slh_dsa"`
	AllowKPQC                     bool        `yaml:"allow_kpqc,omitempty" json:"allow_kpqc,omitempty"`
	ClassicalStopgap              string      `yaml:"classical_stopgap,omitempty" json:"classical_stopgap,omitempty"`
	RelatedLaws                   []string    `yaml:"related_laws,omitempty" json:"related_laws,omitempty"`
	FreshnessWarnAfterDays        int         `yaml:"freshness_warn_after_days" json:"freshness_warn_after_days"`
	Checked                       string      `yaml:"checked" json:"checked"`
	Sources                       []SourceRef `yaml:"sources" json:"sources"`
	Notes                         string      `yaml:"notes,omitempty" json:"notes,omitempty"`
}

// VersionRange models an inclusive version range (e.g. CVE-2026-2673 or unverified patch band).
type VersionRange struct {
	ID           string `yaml:"id,omitempty" json:"id,omitempty"`
	MinInclusive string `yaml:"min_inclusive" json:"min_inclusive"`
	MaxInclusive string `yaml:"max_inclusive" json:"max_inclusive"`
	FixedIn      string `yaml:"fixed_in,omitempty" json:"fixed_in,omitempty"`
	Note         string `yaml:"note,omitempty" json:"note,omitempty"`
}

// VersionMilestone records feature additions at specific versions.
type VersionMilestone struct {
	Min     string `yaml:"min" json:"min"`
	Feature string `yaml:"feature" json:"feature"`
}

// PostureRule encodes one component's version gate in posture.yaml.
type PostureRule struct {
	Component     string             `yaml:"component" json:"component"`
	OnMin         string             `yaml:"on_min,omitempty" json:"on_min,omitempty"`
	OptMin        string             `yaml:"opt_min,omitempty" json:"opt_min,omitempty"`
	OffBelow      string             `yaml:"off_below,omitempty" json:"off_below,omitempty"`
	EOLBelow      string             `yaml:"eol_below,omitempty" json:"eol_below,omitempty"`
	DefaultGroup  string             `yaml:"default_group,omitempty" json:"default_group,omitempty"`
	UnverifiedOn  bool               `yaml:"unverified_on,omitempty" json:"unverified_on,omitempty"`
	CVERanges     []VersionRange     `yaml:"cve_ranges,omitempty" json:"cve_ranges,omitempty"`
	UnknownRanges []VersionRange     `yaml:"unknown_ranges,omitempty" json:"unknown_ranges,omitempty"`
	Milestones    []VersionMilestone `yaml:"milestones,omitempty" json:"milestones,omitempty"`
	Note          string             `yaml:"note,omitempty" json:"note,omitempty"`
	Checked       string             `yaml:"checked" json:"checked"`
	Sources       []SourceRef        `yaml:"sources" json:"sources"`
}

// PostureGate is the evaluated version-gate verdict returned by VersionGate().
type PostureGate struct {
	Component    string   `json:"component"`
	Version      string   `json:"version"`
	Status       string   `json:"status"` // "on" | "opt" | "off" | "unknown"
	DefaultGroup string   `json:"default_group,omitempty"`
	EOL          bool     `json:"eol,omitempty"`
	CVEs         []string `json:"cves,omitempty"`
	Note         string   `json:"note,omitempty"`
}

// DistroMapEntry maps a Linux distro release/codename to its default OpenSSL series (06 §6.3).
type DistroMapEntry struct {
	Distro        string      `yaml:"distro" json:"distro"`
	Codename      string      `yaml:"codename,omitempty" json:"codename,omitempty"`
	Release       string      `yaml:"release" json:"release"`
	OpenSSLSeries string      `yaml:"openssl_series" json:"openssl_series"`
	HybridDefault bool        `yaml:"hybrid_default" json:"hybrid_default"`
	Note          string      `yaml:"note,omitempty" json:"note,omitempty"`
	Checked       string      `yaml:"checked" json:"checked"`
	Sources       []SourceRef `yaml:"sources" json:"sources"`
}

// RecipeEntry holds canonical metadata for one recipe from spec/08-recipes.md.
type RecipeEntry struct {
	ID            string      `yaml:"id" json:"id"`
	Title         string      `yaml:"title" json:"title"`
	Section       string      `yaml:"section" json:"section"`
	MinVersions   string      `yaml:"min_versions,omitempty" json:"min_versions,omitempty"`
	Rules         []string    `yaml:"rules" json:"rules"`
	HonestOutcome string      `yaml:"honest_outcome,omitempty" json:"honest_outcome,omitempty"`
	Checked       string      `yaml:"checked" json:"checked"`
	Sources       []SourceRef `yaml:"sources" json:"sources"`
}

// DeadlineEntry models an operational browser/OS PKI cutoff (deadlines.yaml).
type DeadlineEntry struct {
	ID      string      `yaml:"id" json:"id"`
	Date    string      `yaml:"date" json:"date"`
	Kind    string      `yaml:"kind" json:"kind"`
	Scope   string      `yaml:"scope" json:"scope"`
	Vendor  string      `yaml:"vendor" json:"vendor"`
	Action  string      `yaml:"action" json:"action"`
	Effect  string      `yaml:"effect" json:"effect"` // existing-chains | new-certificates | roots: what stops on that day
	Binding bool        `yaml:"binding" json:"binding"`
	Status  string      `yaml:"status" json:"status"`
	Checked string      `yaml:"checked" json:"checked"`
	Sources []SourceRef `yaml:"sources" json:"sources"`
}

// PublicRoot represents a curated Mozilla NSS / CCADB public root CA entry.
type PublicRoot struct {
	SubjectCN  string `json:"subject_cn"`
	Org        string `json:"org"`
	KeyType    string `json:"key_type"`
	SPKISHA256 string `json:"spki_sha256"`
	TrustStore string `json:"trust_store"`
	Checked    string `json:"checked"`
}

type publicRootsFile struct {
	SchemaVersion string       `json:"schema_version"`
	Source        string       `json:"source"`
	Checked       string       `json:"checked"`
	Note          string       `json:"note,omitempty"`
	Roots         []PublicRoot `json:"roots"`
}

// Database defines the read-only embedded KB interface (spec/13 §2).
type Database interface {
	CheckedDate() time.Time
	IsStale(now time.Time, maxAgeDays int) (bool, int)
	FreshnessCheck(now time.Time) FreshnessStatus
	Algorithm(nameOrOID string) (AlgorithmEntry, bool)
	Curve(name string) (CurveEntry, bool)
	VersionGate(component, version string) PostureGate
	Profile(id string) (ProfileEntry, bool)
	Recipe(id string) (RecipeEntry, bool)
	IsPublicRootSPKI(spkiSHA256 [32]byte) (PublicRoot, bool)
	IsPublicRootSubject(subjectCN string) (PublicRoot, bool)
	OperationalDeadlines(kind string) []DeadlineEntry
	ChainBlockDeadline(kind string) (DeadlineEntry, bool)
}

// DB is the concrete embedded knowledge base.
type DB struct {
	Meta      Meta
	checkedAt time.Time

	Algorithms []AlgorithmEntry
	algIndex   map[string]AlgorithmEntry
	oidIndex   map[string]AlgorithmEntry
	tlsGroups  map[int]AlgorithmEntry
	sshKEX     map[string]AlgorithmEntry
	curveIndex map[string]CurveEntry

	Profiles     []ProfileEntry
	profileIndex map[string]ProfileEntry

	PostureRules []PostureRule
	postureIndex map[string]PostureRule
	Distros      []DistroMapEntry

	Recipes     []RecipeEntry
	recipeIndex map[string]RecipeEntry

	Deadlines []DeadlineEntry

	Roots       []PublicRoot
	rootSPKIMap map[[32]byte]PublicRoot
	rootCNMap   map[string]PublicRoot
}

var (
	defaultOnce sync.Once
	defaultDB   *DB
	defaultErr  error
)

// Default returns the singleton embedded knowledge base.
func Default() (*DB, error) {
	defaultOnce.Do(func() {
		defaultDB, defaultErr = Load()
	})
	return defaultDB, defaultErr
}

// Load parses and indexes all embedded KB files.
func Load() (*DB, error) {
	db := &DB{
		algIndex:     make(map[string]AlgorithmEntry),
		oidIndex:     make(map[string]AlgorithmEntry),
		tlsGroups:    make(map[int]AlgorithmEntry),
		sshKEX:       make(map[string]AlgorithmEntry),
		curveIndex:   make(map[string]CurveEntry),
		profileIndex: make(map[string]ProfileEntry),
		postureIndex: make(map[string]PostureRule),
		recipeIndex:  make(map[string]RecipeEntry),
		rootSPKIMap:  make(map[[32]byte]PublicRoot),
		rootCNMap:    make(map[string]PublicRoot),
	}

	// meta.yaml
	if err := loadYAML("meta.yaml", &db.Meta); err != nil {
		return nil, err
	}
	t, err := time.Parse("2006-01-02", db.Meta.CheckedDate)
	if err != nil {
		return nil, fmt.Errorf("parse meta.yaml checked_date %q: %w", db.Meta.CheckedDate, err)
	}
	db.checkedAt = t.UTC()

	// algorithms.yaml
	var algs struct {
		Algorithms []AlgorithmEntry `yaml:"algorithms"`
	}
	if err := loadYAML("algorithms.yaml", &algs); err != nil {
		return nil, err
	}
	db.Algorithms = algs.Algorithms
	for _, a := range db.Algorithms {
		db.algIndex[strings.ToLower(a.ID)] = a
		db.algIndex[strings.ToLower(a.Name)] = a
		for _, alias := range a.Aliases {
			db.algIndex[strings.ToLower(alias)] = a
		}
		if a.OID != "" {
			db.oidIndex[a.OID] = a
		}
		if a.TLSGroupID > 0 {
			db.tlsGroups[a.TLSGroupID] = a
		}
		for _, kex := range a.SSHKEXNames {
			db.sshKEX[strings.ToLower(kex)] = a
		}
		if a.Curve != "" {
			db.curveIndex[strings.ToLower(a.Curve)] = CurveEntry{
				Name:      a.Curve,
				Bits:      a.Bits,
				OID:       a.OID,
				Quantum:   a.Quantum,
				Classical: a.Classical,
				Sources:   a.Sources,
			}
		}
	}

	// posture.yaml
	var posture struct {
		VersionGates     []PostureRule    `yaml:"version_gates"`
		DistroOpenSSLMap []DistroMapEntry `yaml:"distro_openssl_map"`
	}
	if err := loadYAML("posture.yaml", &posture); err != nil {
		return nil, err
	}
	db.PostureRules = posture.VersionGates
	db.Distros = posture.DistroOpenSSLMap
	for _, r := range db.PostureRules {
		db.postureIndex[strings.ToLower(r.Component)] = r
	}

	// deadlines.yaml
	var dl struct {
		Deadlines []DeadlineEntry `yaml:"deadlines"`
	}
	if err := loadYAML("deadlines.yaml", &dl); err != nil {
		return nil, err
	}
	db.Deadlines = dl.Deadlines

	// recipes.yaml
	var rec struct {
		Recipes []RecipeEntry `yaml:"recipes"`
	}
	if err := loadYAML("recipes.yaml", &rec); err != nil {
		return nil, err
	}
	db.Recipes = rec.Recipes
	for _, r := range db.Recipes {
		db.recipeIndex[strings.ToLower(r.ID)] = r
	}

	// profiles/*.yaml
	entries, err := fs.ReadDir(embeddedFS, "profiles")
	if err != nil {
		return nil, fmt.Errorf("read embedded profiles dir: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".yaml" {
			continue
		}
		var p ProfileEntry
		if err := loadYAML("profiles/"+e.Name(), &p); err != nil {
			return nil, err
		}
		db.Profiles = append(db.Profiles, p)
		db.profileIndex[strings.ToLower(p.ID)] = p
	}
	sort.Slice(db.Profiles, func(i, j int) bool { return db.Profiles[i].ID < db.Profiles[j].ID })

	// roots/public-roots.json
	rawRoots, err := embeddedFS.ReadFile("roots/public-roots.json")
	if err != nil {
		return nil, fmt.Errorf("read embedded public-roots.json: %w", err)
	}
	var rf publicRootsFile
	if err := json.Unmarshal(rawRoots, &rf); err != nil {
		return nil, fmt.Errorf("decode public-roots.json: %w", err)
	}
	db.Roots = rf.Roots
	for _, rt := range db.Roots {
		if b, derr := hex.DecodeString(strings.ToLower(strings.TrimSpace(rt.SPKISHA256))); derr == nil && len(b) == 32 {
			var arr [32]byte
			copy(arr[:], b)
			db.rootSPKIMap[arr] = rt
		}
		if rt.SubjectCN != "" {
			db.rootCNMap[strings.ToLower(rt.SubjectCN)] = rt
		}
	}

	return db, nil
}

func loadYAML(name string, dst any) error {
	b, err := embeddedFS.ReadFile(name)
	if err != nil {
		return fmt.Errorf("read embedded %s: %w", name, err)
	}
	if err := yaml.Unmarshal(b, dst); err != nil {
		return fmt.Errorf("decode embedded %s: %w", name, err)
	}
	return nil
}

// CheckedDate returns the embedded KB checked date from meta.yaml (never ldflags-overridden).
func (db *DB) CheckedDate() time.Time { return db.checkedAt }

// IsStale reports whether now - checkedDate > maxAgeDays (default 45).
func (db *DB) IsStale(now time.Time, maxAgeDays int) (bool, int) {
	if maxAgeDays <= 0 {
		maxAgeDays = db.Meta.FreshnessLimitDays
	}
	if maxAgeDays <= 0 {
		maxAgeDays = 45
	}
	age := int(now.UTC().Sub(db.checkedAt).Hours() / 24)
	if age < 0 {
		age = 0
	}
	return age > maxAgeDays, age
}

// FreshnessCheck returns a structured staleness verdict and warning banner when age > 45 days.
func (db *DB) FreshnessCheck(now time.Time) FreshnessStatus {
	limit := db.Meta.FreshnessLimitDays
	if limit <= 0 {
		limit = 45
	}
	stale, age := db.IsStale(now, limit)
	fs := FreshnessStatus{
		CheckedDate: db.Meta.CheckedDate,
		AgeDays:     age,
		MaxAgeDays:  limit,
		Stale:       stale,
	}
	if stale {
		fs.Warning = fmt.Sprintf("knowledge base checked %s (%d days old, limit %d days); update or re-verify deadlines and version gates",
			db.Meta.CheckedDate, age, limit)
	}
	return fs
}

// Algorithm looks up an algorithm by ID, canonical name, alias, or dotted OID.
func (db *DB) Algorithm(nameOrOID string) (AlgorithmEntry, bool) {
	k := strings.TrimSpace(nameOrOID)
	if k == "" {
		return AlgorithmEntry{}, false
	}
	if a, ok := db.oidIndex[k]; ok {
		return a, true
	}
	a, ok := db.algIndex[strings.ToLower(k)]
	return a, ok
}

// AlgorithmByTLSGroup looks up a TLS named group by IANA codepoint (e.g. 4588).
func (db *DB) AlgorithmByTLSGroup(ianaID int) (AlgorithmEntry, bool) {
	a, ok := db.tlsGroups[ianaID]
	return a, ok
}

// AlgorithmBySSHKEX looks up an SSH key exchange algorithm by name.
func (db *DB) AlgorithmBySSHKEX(kex string) (AlgorithmEntry, bool) {
	a, ok := db.sshKEX[strings.ToLower(strings.TrimSpace(kex))]
	return a, ok
}

// Curve looks up a normalized elliptic curve entry.
func (db *DB) Curve(name string) (CurveEntry, bool) {
	c, ok := db.curveIndex[strings.ToLower(strings.TrimSpace(name))]
	return c, ok
}

// Profile returns a compliance profile by canonical slug ID.
func (db *DB) Profile(id string) (ProfileEntry, bool) {
	p, ok := db.profileIndex[strings.ToLower(strings.TrimSpace(id))]
	return p, ok
}

// Recipe returns a recipe entry by canonical slug ID.
func (db *DB) Recipe(id string) (RecipeEntry, bool) {
	r, ok := db.recipeIndex[strings.ToLower(strings.TrimSpace(id))]
	return r, ok
}

// IsPublicRootSPKI reports whether spkiSHA256 matches a bundled public trust-store root.
func (db *DB) IsPublicRootSPKI(spkiSHA256 [32]byte) (PublicRoot, bool) {
	r, ok := db.rootSPKIMap[spkiSHA256]
	return r, ok
}

// IsPublicRootSubject checks whether a certificate subject CN matches a bundled public root CA.
func (db *DB) IsPublicRootSubject(subjectCN string) (PublicRoot, bool) {
	r, ok := db.rootCNMap[strings.ToLower(strings.TrimSpace(subjectCN))]
	return r, ok
}

// OperationalDeadlines returns all operational deadlines matching kind (or all if kind == "").
func (db *DB) OperationalDeadlines(kind string) []DeadlineEntry {
	var out []DeadlineEntry
	for _, d := range db.Deadlines {
		if kind == "" || strings.EqualFold(d.Kind, kind) {
			out = append(out, d)
		}
	}
	return out
}

// ChainBlockDeadline returns the first day on which certificate chains already in use stop
// working (not a date that only limits new certificates), an official source first.
func (db *DB) ChainBlockDeadline(kind string) (DeadlineEntry, bool) {
	var best DeadlineEntry
	found := false
	official := func(d DeadlineEntry) bool {
		for _, s := range d.Sources {
			if s.Confidence == ConfOfficial {
				return true
			}
		}
		return false
	}
	for _, d := range db.OperationalDeadlines(kind) {
		if d.Effect != "existing-chains" {
			continue
		}
		if !found || (official(d) && !official(best)) || (official(d) == official(best) && d.Date < best.Date) {
			best, found = d, true
		}
	}
	return best, found
}

// DistroOpenSSL looks up the OpenSSL series mapped to a Linux distro release or codename.
func (db *DB) DistroOpenSSL(distro, releaseOrCodename string) (DistroMapEntry, bool) {
	d := strings.ToLower(strings.TrimSpace(distro))
	r := strings.ToLower(strings.TrimSpace(releaseOrCodename))
	for _, e := range db.Distros {
		if strings.ToLower(e.Distro) != d {
			continue
		}
		if strings.EqualFold(e.Release, r) || (e.Codename != "" && strings.EqualFold(e.Codename, r)) {
			return e, true
		}
	}
	return DistroMapEntry{}, false
}

// VersionGate evaluates whether a component version has hybrid PQC on, opt-in, off, or unknown.
// Unverified gates ALWAYS return "unknown" rather than guessing "on" or "off" (spec/02, 14 G10).
func (db *DB) VersionGate(component, version string) PostureGate {
	comp := strings.ToLower(strings.TrimSpace(component))
	rule, ok := db.postureIndex[comp]
	if !ok {
		return PostureGate{Component: component, Version: version, Status: "unknown", Note: "component not in KB"}
	}
	gate := PostureGate{
		Component:    rule.Component,
		Version:      version,
		Status:       "unknown",
		DefaultGroup: rule.DefaultGroup,
		Note:         rule.Note,
	}
	// The gates are upstream versions. A package epoch ("1:3.0.7") is not part of one, and
	// words like "latest" say nothing: both used to compare as newer than everything.
	version = strings.TrimSpace(version)
	if ep, rest, ok := strings.Cut(version, ":"); ok && ep != "" && strings.Trim(ep, "0123456789") == "" {
		version = rest
	}
	if v := strings.TrimPrefix(strings.TrimPrefix(version, "go"), "v"); v == "" || !isDigit(v[0]) {
		return gate
	}
	if rule.EOLBelow != "" && CompareVersions(version, rule.EOLBelow) < 0 {
		gate.EOL = true
	}
	for _, cve := range rule.CVERanges {
		if CompareVersions(version, cve.MinInclusive) >= 0 && CompareVersions(version, cve.MaxInclusive) <= 0 {
			gate.CVEs = append(gate.CVEs, cve.ID)
		}
	}
	for _, ur := range rule.UnknownRanges {
		if CompareVersions(version, ur.MinInclusive) >= 0 && CompareVersions(version, ur.MaxInclusive) <= 0 {
			gate.Status = "unknown"
			if ur.Note != "" {
				gate.Note = ur.Note
			}
			return gate
		}
	}
	if rule.UnverifiedOn {
		if rule.OffBelow != "" && CompareVersions(version, rule.OffBelow) < 0 {
			gate.Status = "off"
			return gate
		}
		if rule.OptMin != "" && CompareVersions(version, rule.OptMin) >= 0 {
			gate.Status = "opt"
			return gate
		}
		gate.Status = "unknown"
		return gate
	}
	if rule.OnMin != "" && CompareVersions(version, rule.OnMin) >= 0 {
		gate.Status = "on"
		return gate
	}
	if rule.OptMin != "" && CompareVersions(version, rule.OptMin) >= 0 {
		gate.Status = "opt"
		return gate
	}
	if rule.OffBelow != "" && CompareVersions(version, rule.OffBelow) < 0 {
		gate.Status = "off"
		return gate
	}
	gate.Status = "unknown"
	return gate
}
