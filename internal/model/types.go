package model

import "time"

// SchemaVersion is the current canonical SemVer for all Lockshift workspace files.
const SchemaVersion = "1.0.0"

// Clock injects wall/test time across all engines. Engines must not call time.Now() directly.
type Clock func() time.Time

// Kind classifies a cryptographic asset (spec/05-asset-model.md §1.2).
type Kind string

const (
	KindKeyExchange         Kind = "key-exchange"
	KindPublicKeyEncryption Kind = "public-key-encryption"
	KindSignature           Kind = "signature"
	KindCertificate         Kind = "certificate"
	KindPrivateKey          Kind = "private-key"
	KindToken               Kind = "token"
	KindProtocolConfig      Kind = "protocol-config"
	KindLibrary             Kind = "library"
	KindSymmetric           Kind = "symmetric"
	KindHash                Kind = "hash"
	KindMAC                 Kind = "mac"
	KindKDF                 Kind = "kdf"
	KindPasswordHash        Kind = "password-hash"
	KindRandom              Kind = "random"
	KindPQC                 Kind = "pqc"
)

var validKinds = map[Kind]bool{
	KindKeyExchange:         true,
	KindPublicKeyEncryption: true,
	KindSignature:           true,
	KindCertificate:         true,
	KindPrivateKey:          true,
	KindToken:               true,
	KindProtocolConfig:      true,
	KindLibrary:             true,
	KindSymmetric:           true,
	KindHash:                true,
	KindMAC:                 true,
	KindKDF:                 true,
	KindPasswordHash:        true,
	KindRandom:              true,
	KindPQC:                 true,
}

func (k Kind) Valid() bool { return validKinds[k] }

// Use is the canonical business usage slug driving the migration clock and recipe.
type Use string

const (
	UseTransportKEX    Use = "transport-kex"
	UseDataEncryption  Use = "data-encryption"
	UseTransportAuth   Use = "transport-auth"
	UseCodeSigning     Use = "code-signing"
	UseDocumentSigning Use = "document-signing"
	UseToken           Use = "token"
	UseUnknown         Use = "unknown"
	UseNone            Use = "none"
)

var validUses = map[Use]bool{
	UseTransportKEX:    true,
	UseDataEncryption:  true,
	UseTransportAuth:   true,
	UseCodeSigning:     true,
	UseDocumentSigning: true,
	UseToken:           true,
	UseUnknown:         true,
	UseNone:            true,
}

func (u Use) Valid() bool { return validUses[u] }

// Role captures what cryptographic operation a site performs (spec/05 §1.2, 06 §1.3).
type Role string

const (
	RoleGenerate  Role = "generate"
	RoleAgree     Role = "agree"
	RoleEncrypt   Role = "encrypt"
	RoleDecrypt   Role = "decrypt"
	RoleWrap      Role = "wrap"
	RoleUnwrap    Role = "unwrap"
	RoleSign      Role = "sign"
	RoleVerify    Role = "verify"
	RoleLoad      Role = "load"
	RoleIssue     Role = "issue"
	RoleConfigure Role = "configure"
	RoleNone      Role = "none"
	RoleUnknown   Role = "unknown"
)

var validRoles = map[Role]bool{
	RoleGenerate:  true,
	RoleAgree:     true,
	RoleEncrypt:   true,
	RoleDecrypt:   true,
	RoleWrap:      true,
	RoleUnwrap:    true,
	RoleSign:      true,
	RoleVerify:    true,
	RoleLoad:      true,
	RoleIssue:     true,
	RoleConfigure: true,
	RoleNone:      true,
	RoleUnknown:   true,
}

func (r Role) Valid() bool { return validRoles[r] }

// Scope classifies where an asset lives (never lowers confidence).
type Scope string

const (
	ScopeProd      Scope = "prod"
	ScopeTest      Scope = "test"
	ScopeExample   Scope = "example"
	ScopeVendor    Scope = "vendor"
	ScopeGenerated Scope = "generated"
	ScopeMinified  Scope = "minified"
	ScopeDocs      Scope = "docs"
)

var validScopes = map[Scope]bool{
	ScopeProd:      true,
	ScopeTest:      true,
	ScopeExample:   true,
	ScopeVendor:    true,
	ScopeGenerated: true,
	ScopeMinified:  true,
	ScopeDocs:      true,
}

func (s Scope) Valid() bool { return validScopes[s] }

// QuantumStatus describes quantum resistance (spec/05 §1.2).
type QuantumStatus string

const (
	QuantumBroken   QuantumStatus = "broken"
	QuantumWeakened QuantumStatus = "weakened"
	QuantumOK       QuantumStatus = "ok"
	QuantumPQC      QuantumStatus = "pqc"
	QuantumUnknown  QuantumStatus = "unknown"
	QuantumNA       QuantumStatus = "n/a"
)

var validQuantum = map[QuantumStatus]bool{
	QuantumBroken:   true,
	QuantumWeakened: true,
	QuantumOK:       true,
	QuantumPQC:      true,
	QuantumUnknown:  true,
	QuantumNA:       true,
}

func (q QuantumStatus) Valid() bool { return validQuantum[q] }

// ClassicalStatus describes classical cryptographic standing.
// Note: warned means official agency precautionary advice exists (Dec 2026), no public break.
type ClassicalStatus string

const (
	ClassicalOK     ClassicalStatus = "ok"
	ClassicalWarned ClassicalStatus = "warned"
	ClassicalWeak   ClassicalStatus = "weak"
	ClassicalBroken ClassicalStatus = "broken"
	ClassicalNA     ClassicalStatus = "n/a"
)

var validClassical = map[ClassicalStatus]bool{
	ClassicalOK:     true,
	ClassicalWarned: true,
	ClassicalWeak:   true,
	ClassicalBroken: true,
	ClassicalNA:     true,
}

func (c ClassicalStatus) Valid() bool { return validClassical[c] }

// Posture unifies config rules (06 §7) and live probe verdicts (06 §9.1).
type Posture string

const (
	// Config postures
	PostureOn             Posture = "on"
	PostureOnNotPreferred Posture = "on-not-preferred"
	PostureOffExplicit    Posture = "off-explicit"
	PostureOffVersion     Posture = "off-version"
	PostureOffProtocol    Posture = "off-protocol"
	PostureDepends        Posture = "depends"

	// Probe verdicts
	PostureHybridPreferred Posture = "hybrid-preferred"
	PostureHybridSupported Posture = "hybrid-supported"
	PostureHybridOnly      Posture = "hybrid-only"
	PostureCNSAHybridOnly  Posture = "cnsa-hybrid-only"
	PostureCNSAPureOnly    Posture = "cnsa-pure-only"
	PostureClassicalOnly   Posture = "classical-only"
	PostureSizeIntolerant  Posture = "size-intolerant"
	PostureMixed           Posture = "mixed"
	PostureProtocolError   Posture = "protocol-error"
	PostureUnknown         Posture = "unknown"

	// Non-protocol assets
	PostureNA Posture = "n/a"
)

var validPostures = map[Posture]bool{
	PostureOn:              true,
	PostureOnNotPreferred:  true,
	PostureOffExplicit:     true,
	PostureOffVersion:      true,
	PostureOffProtocol:     true,
	PostureDepends:         true,
	PostureHybridPreferred: true,
	PostureHybridSupported: true,
	PostureHybridOnly:      true,
	PostureCNSAHybridOnly:  true,
	PostureCNSAPureOnly:    true,
	PostureClassicalOnly:   true,
	PostureSizeIntolerant:  true,
	PostureMixed:           true,
	PostureProtocolError:   true,
	PostureUnknown:         true,
	PostureNA:              true,
}

func (p Posture) Valid() bool { return validPostures[p] }

// Diversity tracks crypto-agility concentration (spec/05 §1.2).
type Diversity string

const (
	DiversityLatticeOnly Diversity = "lattice-only"
	DiversityHybrid      Diversity = "hybrid"
	DiversityHashBased   Diversity = "hash-based"
	DiversityClassical   Diversity = "classical"
	DiversityUnknown     Diversity = "unknown"
	DiversityNA          Diversity = "n/a"
)

var validDiversities = map[Diversity]bool{
	DiversityLatticeOnly: true,
	DiversityHybrid:      true,
	DiversityHashBased:   true,
	DiversityClassical:   true,
	DiversityUnknown:     true,
	DiversityNA:          true,
}

func (d Diversity) Valid() bool { return validDiversities[d] }

// Confidence expresses detection certainty about algorithm and location (06 §2).
type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

var validConfidences = map[Confidence]bool{
	ConfidenceHigh:   true,
	ConfidenceMedium: true,
	ConfidenceLow:    true,
}

func (c Confidence) Valid() bool { return validConfidences[c] }

// AssetState tracks lifecycle of an Asset (spec/05 §1.2).
type AssetState string

const (
	StateOpen       AssetState = "open"
	StatePlanned    AssetState = "planned"
	StateRehearsed  AssetState = "rehearsed"
	StatePatched    AssetState = "patched"
	StateApplied    AssetState = "applied"
	StateProved     AssetState = "proved"
	StateExcepted   AssetState = "excepted"
	StateSuppressed AssetState = "suppressed"
	StateGone       AssetState = "gone"
	StateStale      AssetState = "stale"
)

var validAssetStates = map[AssetState]bool{
	StateOpen:       true,
	StatePlanned:    true,
	StateRehearsed:  true,
	StatePatched:    true,
	StateApplied:    true,
	StateProved:     true,
	StateExcepted:   true,
	StateSuppressed: true,
	StateGone:       true,
	StateStale:      true,
}

func (s AssetState) Valid() bool { return validAssetStates[s] }

// StepState tracks lifecycle of a migration Step.
type StepState string

const (
	StepTodo      StepState = "todo"
	StepRehearsed StepState = "rehearsed"
	StepPatched   StepState = "patched"
	StepApplied   StepState = "applied"
	StepProved    StepState = "proved"
	StepExcepted  StepState = "excepted"
	StepBlocked   StepState = "blocked"
)

// Source identifies the detector/channel producing an observation.
type Source string

const (
	SourceCode     Source = "code"
	SourceDeps     Source = "deps"
	SourceConfig   Source = "config"
	SourceTLS      Source = "tls"
	SourceStartTLS Source = "starttls"
	SourceSSH      Source = "ssh"
	SourceCert     Source = "cert"
	SourceKey      Source = "key"
	SourceSQL      Source = "sql"
	SourceIaC      Source = "iac"
	SourceK8s      Source = "k8s"
	SourceCI       Source = "ci"
	SourceShell    Source = "shell"
	SourceDocker   Source = "docker"
	SourceImport   Source = "import"
	SourceManual   Source = "manual"
)

var validSources = map[Source]bool{
	SourceCode:     true,
	SourceDeps:     true,
	SourceConfig:   true,
	SourceTLS:      true,
	SourceStartTLS: true,
	SourceSSH:      true,
	SourceCert:     true,
	SourceKey:      true,
	SourceSQL:      true,
	SourceIaC:      true,
	SourceK8s:      true,
	SourceCI:       true,
	SourceShell:    true,
	SourceDocker:   true,
	SourceImport:   true,
	SourceManual:   true,
}

func (s Source) Valid() bool { return validSources[s] }

// SkipReason enumerates canonical coverage skip reasons (spec/05 §6.1, 06 §13).
type SkipReason string

const (
	SkipUnsupported   SkipReason = "unsupported"
	SkipTooLarge      SkipReason = "too-large"
	SkipBinary        SkipReason = "binary"
	SkipMinified      SkipReason = "minified"
	SkipArchive       SkipReason = "archive"
	SkipSymlinkOut    SkipReason = "symlink-out"
	SkipHardlink      SkipReason = "hardlink"
	SkipUnreadable    SkipReason = "unreadable"
	SkipExcluded      SkipReason = "excluded"
	SkipIgnoredByGit  SkipReason = "ignored-by-git"
	SkipParseError    SkipReason = "parse-error"
	SkipTimeout       SkipReason = "timeout"
	SkipInternalError SkipReason = "internal-error"
	SkipUnconfirmed   SkipReason = "unconfirmed"
	SkipUnreachable   SkipReason = "unreachable"
)

// GoneReason proves why an asset transitioned to gone (spec/05 §6.1).
type GoneReason string

const (
	GoneParsedAbsent GoneReason = "parsed-absent"
	GoneProbedAbsent GoneReason = "probed-absent"
	GoneFileDeleted  GoneReason = "file-deleted"
)

// PathKind identifies the workspace usage mode.
type PathKind string

const (
	PathSolo      PathKind = "solo"
	PathCommunity PathKind = "community"
	PathCompany   PathKind = "company"
)

// ExceptionState tracks exception validity.
type ExceptionState string

const (
	ExceptionActive       ExceptionState = "active"
	ExceptionExpiringSoon ExceptionState = "expiring-soon"
	ExceptionExpired      ExceptionState = "expired"
	ExceptionRevoked      ExceptionState = "revoked"
)

// ActorKind identifies who generated an Evidence entry.
type ActorKind string

const (
	ActorMachine             ActorKind = "machine"
	ActorHuman               ActorKind = "human"
	ActorDashboardUnverified ActorKind = "dashboard-unverified"
)

// EvidenceType enumerates canonical append-only evidence event types (spec/05 §1).
type EvidenceType string

const (
	EvidenceScan              EvidenceType = "scan"
	EvidenceProbe             EvidenceType = "probe"
	EvidenceRehearsal         EvidenceType = "rehearsal"
	EvidenceRehearsalOverride EvidenceType = "rehearsal-override"
	EvidenceApproval          EvidenceType = "approval"
	EvidenceOverride          EvidenceType = "override"
	EvidencePatchCreated      EvidenceType = "patch-created"
	EvidenceApplied           EvidenceType = "applied"
	EvidenceApplyFailed       EvidenceType = "apply-failed"
	EvidenceRecoveryRequired  EvidenceType = "recovery-required"
	EvidenceRollbackStarted   EvidenceType = "rollback-started"
	EvidenceRolledBack        EvidenceType = "rolled-back"
	EvidenceProof             EvidenceType = "proof"
	EvidenceException         EvidenceType = "exception"
	EvidenceExceptionRevoked  EvidenceType = "exception-revoked"
	EvidenceSuppressionAdded  EvidenceType = "suppression-added"
	EvidenceVendorAnswer      EvidenceType = "vendor-answer"
	EvidenceProfileChange     EvidenceType = "profile-change"
	EvidenceSchemaMigrate     EvidenceType = "schema-migrate"
	EvidenceKeyRotation       EvidenceType = "key-rotation"
	EvidenceMerge             EvidenceType = "merge"
)

// Workspace represents `.lockshift/workspace.yaml`.
type Workspace struct {
	SchemaVersion string        `yaml:"schema_version" json:"schema_version"`
	Workspace     WorkspaceMeta `yaml:"workspace" json:"workspace"`
	Repos         []Repo        `yaml:"repos,omitempty" json:"repos,omitempty"`
	Systems       []System      `yaml:"systems,omitempty" json:"systems,omitempty"`
	DataClasses   []DataClass   `yaml:"data_classes,omitempty" json:"data_classes,omitempty"`
	Hosts         []Host        `yaml:"hosts,omitempty" json:"hosts,omitempty"`
	Vendors       []Vendor      `yaml:"vendors,omitempty" json:"vendors,omitempty"`
	People        []Person      `yaml:"people,omitempty" json:"people,omitempty"`
	Scopes        []ScopeRule   `yaml:"scopes,omitempty" json:"scopes,omitempty"`
	UseAnswers    []UseAnswer   `yaml:"use_answers,omitempty" json:"use_answers,omitempty"`
}

// WorkspaceMeta holds top-level workspace identity and profile selection.
type WorkspaceMeta struct {
	ID       string   `yaml:"id" json:"id"`
	Name     string   `yaml:"name" json:"name"`
	Path     PathKind `yaml:"path" json:"path"`
	Regions  []string `yaml:"regions,omitempty" json:"regions,omitempty"`
	Profiles []string `yaml:"profiles" json:"profiles"`
}

// Repo maps a repository inside a single- or multi-repo workspace.
type Repo struct {
	ID      string   `yaml:"id" json:"id"`
	Path    string   `yaml:"path" json:"path"`
	Remote  string   `yaml:"remote,omitempty" json:"remote,omitempty"`
	Systems []string `yaml:"systems,omitempty" json:"systems,omitempty"`
}

// System models a logical service boundary.
type System struct {
	ID        string   `yaml:"id" json:"id"`
	Name      string   `yaml:"name" json:"name"`
	Owner     string   `yaml:"owner,omitempty" json:"owner,omitempty"`
	Tier      string   `yaml:"tier,omitempty" json:"tier,omitempty"`
	Exposure  string   `yaml:"exposure,omitempty" json:"exposure,omitempty"`
	Paths     []string `yaml:"paths,omitempty" json:"paths,omitempty"`
	Hosts     []string `yaml:"hosts,omitempty" json:"hosts,omitempty"`
	Data      []string `yaml:"data,omitempty" json:"data,omitempty"`
	DependsOn []string `yaml:"depends_on,omitempty" json:"depends_on,omitempty"`
}

// DataClass captures sensitivity and retention horizons driving Mosca calculations.
type DataClass struct {
	ID                string   `yaml:"id" json:"id"`
	Name              string   `yaml:"name" json:"name"`
	SecretFor         string   `yaml:"secret_for,omitempty" json:"secret_for,omitempty"`
	SignatureValidFor string   `yaml:"signature_valid_for,omitempty" json:"signature_valid_for,omitempty"`
	Examples          string   `yaml:"examples,omitempty" json:"examples,omitempty"`
	RegulatedBy       []string `yaml:"regulated_by,omitempty" json:"regulated_by,omitempty"`
}

// Host is a host inventory entry inside workspace.yaml.
// It intentionally has NO authoritative Confirmed or AllowPrivate field;
// those are enforced strictly via ConfirmationStore outside the repository (AT-03).
type Host struct {
	Address  string `yaml:"address" json:"address"`
	Port     int    `yaml:"port" json:"port"`
	Protocol string `yaml:"protocol" json:"protocol"`
	System   string `yaml:"system" json:"system"`
	SNI      string `yaml:"sni,omitempty" json:"sni,omitempty"`
	Expect   string `yaml:"expect,omitempty" json:"expect,omitempty"`
	Note     string `yaml:"note,omitempty" json:"note,omitempty"`
}

// Vendor tracks a third-party dependency, hosted endpoint (never probed), or supplier.
type Vendor struct {
	ID       string `yaml:"id" json:"id"`
	Name     string `yaml:"name" json:"name"`
	Product  string `yaml:"product,omitempty" json:"product,omitempty"`
	Contact  string `yaml:"contact,omitempty" json:"contact,omitempty"`
	Status   string `yaml:"status,omitempty" json:"status,omitempty"`
	AskedAt  string `yaml:"asked_at,omitempty" json:"asked_at,omitempty"`
	Due      string `yaml:"due,omitempty" json:"due,omitempty"`
	Answer   string `yaml:"answer,omitempty" json:"answer,omitempty"`
	Evidence string `yaml:"evidence,omitempty" json:"evidence,omitempty"`
	CBOMRef  string `yaml:"cbom_ref,omitempty" json:"cbom_ref,omitempty"`
	Conflict string `yaml:"conflict,omitempty" json:"conflict,omitempty"`
	Endpoint string `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
}

// Person identifies an owner, approver, lead, or auditor in company workspaces.
type Person struct {
	ID    string   `yaml:"id" json:"id"`
	Name  string   `yaml:"name" json:"name"`
	Email string   `yaml:"email,omitempty" json:"email,omitempty"`
	Roles []string `yaml:"roles,omitempty" json:"roles,omitempty"`
}

// ScopeRule overrides default scope classification by glob.
type ScopeRule struct {
	Glob  string `yaml:"glob" json:"glob"`
	Scope Scope  `yaml:"scope" json:"scope"`
}

// UseAnswer stores a U1 user-supplied answer for an asset's use field.
type UseAnswer struct {
	AssetID string `yaml:"asset_id" json:"asset_id"`
	Use     Use    `yaml:"use" json:"use"`
	Reason  string `yaml:"reason,omitempty" json:"reason,omitempty"`
}

// Inventory represents `.lockshift/inventory.json`.
type Inventory struct {
	SchemaVersion string         `json:"schema_version"`
	WorkspaceID   string         `json:"workspace_id"`
	GeneratedAt   string         `json:"generated_at"`
	ToolVersion   string         `json:"tool_version"`
	RulesVersion  string         `json:"rules_version,omitempty"`
	KBDate        string         `json:"kb_date"`
	KBStale       bool           `json:"kb_stale,omitempty"`
	Assets        []Asset        `json:"assets"`
	Coverage      CoverageRecord `json:"coverage"`
}

// Asset is the canonical cryptographic asset entity (spec/05 §6.1).
type Asset struct {
	ID                  string               `json:"id"`
	IDExtended          bool                 `json:"id_extended,omitempty"`
	PreviousIDs         []string             `json:"previous_ids,omitempty"`
	SuggestedMatch      []string             `json:"suggested_match,omitempty"`
	System              string               `json:"system"`
	RepoID              string               `json:"repo_id,omitempty"`
	Kind                Kind                 `json:"kind"`
	Use                 Use                  `json:"use"`
	UseReason           string               `json:"use_reason,omitempty"`
	Role                Role                 `json:"role"`
	Scope               Scope                `json:"scope"`
	Algorithm           Algorithm            `json:"algorithm"`
	Quantum             QuantumStatus        `json:"quantum"`
	Classical           ClassicalStatus      `json:"classical"`
	Posture             Posture              `json:"posture"`
	ConfigPosture       string               `json:"config_posture,omitempty"`
	Diversity           Diversity            `json:"diversity"`
	Flags               []string             `json:"flags,omitempty"`
	Conflict            *string              `json:"conflict,omitempty"`
	Locator             Locator              `json:"locator"`
	Sources             []SourceRecord       `json:"sources"`
	Confidence          Confidence           `json:"confidence"`
	OperationalDeadline *OperationalDeadline `json:"operational_deadline,omitempty"`
	Suppression         *Suppression         `json:"suppression,omitempty"`
	ExceptionID         *string              `json:"exception_id,omitempty"`
	GoneProof           *GoneProof           `json:"gone_proof,omitempty"`
	Extensions          map[string]any       `json:"extensions,omitempty"`
	FirstSeen           string               `json:"first_seen"`
	LastSeen            string               `json:"last_seen"`
	State               AssetState           `json:"state"`
}

// Algorithm describes an asset's cryptographic algorithm and parameters.
type Algorithm struct {
	Family string  `json:"family"`
	Name   string  `json:"name"`
	Bits   *int    `json:"bits,omitempty"`
	Curve  *string `json:"curve,omitempty"`
	OID    *string `json:"oid,omitempty"`
	IANAID *int    `json:"iana_id,omitempty"`
	Params string  `json:"params"` // "resolved" or "unresolved(<reason>)"
}

// Locator holds the line-number-free canonical locator plus display coordinates.
type Locator struct {
	Canonical      string `json:"canonical"`
	File           string `json:"file,omitempty"`
	Line           int    `json:"line,omitempty"`
	Col            int    `json:"col,omitempty"`
	Symbol         string `json:"symbol,omitempty"`
	Ordinal        int    `json:"ordinal,omitempty"`
	Host           string `json:"host,omitempty"`
	Port           int    `json:"port,omitempty"`
	Protocol       string `json:"protocol,omitempty"`
	Package        string `json:"package,omitempty"`
	PackageVersion string `json:"package_version,omitempty"`
}

// SourceRecord captures a single contributing observation merged into an Asset.
type SourceRecord struct {
	Source     Source     `json:"source"`
	RuleID     string     `json:"rule_id,omitempty"`
	Locator    *Locator   `json:"locator,omitempty"`
	Tool       string     `json:"tool,omitempty"`
	Version    string     `json:"version,omitempty"`
	Date       string     `json:"date,omitempty"`
	Evidence   string     `json:"evidence"`
	Confidence Confidence `json:"confidence"`
}

// OperationalDeadline captures non-quantum operational deadlines (e.g. P-256 CA distrust).
type OperationalDeadline struct {
	Date      string `json:"date"`
	Kind      string `json:"kind"`
	Scope     string `json:"scope"` // "public-pki" | "private-pki" | "unknown"
	Vendor    string `json:"vendor,omitempty"`
	Status    string `json:"status,omitempty"` // "upcoming" | "in-effect"
	SourceURL string `json:"source_url"`
}

// Suppression represents an inline or file-level `lockshift:ignore` directive.
type Suppression struct {
	Kind    string  `json:"kind"` // "inline" | "file"
	RuleID  string  `json:"rule_id"`
	Reason  string  `json:"reason"`
	AddedAt string  `json:"added_at"`
	Until   *string `json:"until,omitempty"`
	Expired bool    `json:"expired,omitempty"`
}

// GoneProof records verifiable evidence allowing an asset to transition to gone.
type GoneProof struct {
	ScanID string     `json:"scan_id"`
	Reason GoneReason `json:"reason"`
}

// CoverageRecord reports exact coverage and honest unknowns (spec/05 §6.1, 06 §13).
type CoverageRecord struct {
	Scan             string           `json:"scan"`
	Commit           string           `json:"commit,omitempty"`
	Dirty            bool             `json:"dirty,omitempty"`
	FilesSeen        int              `json:"files_seen"`
	FilesParsed      int              `json:"files_parsed"`
	HostsConfigured  int              `json:"hosts_configured"`
	HostsProbed      int              `json:"hosts_probed"`
	AssetsFound      int              `json:"assets_found"`
	IncompleteReason *string          `json:"incomplete_reason,omitempty"`
	Areas            []AreaCoverage   `json:"areas"`
	Skipped          []SkippedFile    `json:"skipped"`
	Unresolved       UnresolvedCounts `json:"unresolved"`
	NotLookedAt      []string         `json:"not_looked_at"`
	Complete         bool             `json:"complete"`
}

// AreaCoverage summarizes scanned/skipped files or hosts in one logical area.
type AreaCoverage struct {
	Area    string             `json:"area"`
	Files   int                `json:"files"`
	Parsed  int                `json:"parsed"`
	Hosts   int                `json:"hosts,omitempty"`
	Probed  int                `json:"probed,omitempty"`
	Skipped map[SkipReason]int `json:"skipped"`
}

// SkippedFile records a single skipped file or host with its canonical reason.
type SkippedFile struct {
	Path   string     `json:"path"`
	Why    SkipReason `json:"why"`
	Detail string     `json:"detail,omitempty"`
}

// UnresolvedCounts tallies unresolved parameter/use dimensions.
type UnresolvedCounts struct {
	Bits      int `json:"bits,omitempty"`
	Curve     int `json:"curve,omitempty"`
	Algorithm int `json:"algorithm,omitempty"`
	Use       int `json:"use,omitempty"`
}

// Plan represents `.lockshift/plan.yaml`.
type Plan struct {
	SchemaVersion string `yaml:"schema_version" json:"schema_version"`
	Steps         []Step `yaml:"steps" json:"steps"`
}

// Step links one or more assets to a migration recipe and workflow state.
type Step struct {
	ID        string    `yaml:"id" json:"id"`
	Title     string    `yaml:"title" json:"title"`
	Recipe    string    `yaml:"recipe" json:"recipe"`
	Assets    []string  `yaml:"assets" json:"assets"`
	Wave      int       `yaml:"wave" json:"wave"`
	Band      string    `yaml:"band,omitempty" json:"band,omitempty"`
	Slack     *float64  `yaml:"slack,omitempty" json:"slack,omitempty"`
	Effort    string    `yaml:"effort,omitempty" json:"effort,omitempty"`
	Gate      string    `yaml:"gate,omitempty" json:"gate,omitempty"`
	DependsOn []string  `yaml:"depends_on,omitempty" json:"depends_on,omitempty"`
	Owner     string    `yaml:"owner,omitempty" json:"owner,omitempty"`
	Due       string    `yaml:"due,omitempty" json:"due,omitempty"`
	Notes     string    `yaml:"notes,omitempty" json:"notes,omitempty"`
	State     StepState `yaml:"state" json:"state"`
	Version   int       `yaml:"version" json:"version"`
}

// ExceptionsFile represents `.lockshift/exceptions.yaml`.
type ExceptionsFile struct {
	SchemaVersion string      `yaml:"schema_version" json:"schema_version"`
	Exceptions    []Exception `yaml:"exceptions" json:"exceptions"`
}

// Exception is a formal, approver-signed time-bounded exception (distinct from Suppression).
type Exception struct {
	ID                  string         `yaml:"id" json:"id"`
	AssetID             string         `yaml:"asset_id" json:"asset_id"`
	System              string         `yaml:"system" json:"system"`
	Owner               string         `yaml:"owner" json:"owner"`
	RuleID              string         `yaml:"rule_id" json:"rule_id"`
	Reason              string         `yaml:"reason" json:"reason"`
	ApprovedBy          string         `yaml:"approved_by" json:"approved_by"`
	ApprovedAt          string         `yaml:"approved_at" json:"approved_at"`
	Until               string         `yaml:"until" json:"until"`
	SelfApproved        bool           `yaml:"self_approved" json:"self_approved"`
	ApprovalRef         string         `yaml:"approval_ref" json:"approval_ref"`
	State               ExceptionState `yaml:"state" json:"state"`
	CompensatingControl string         `yaml:"compensating_control,omitempty" json:"compensating_control,omitempty"`
	RenewedFrom         string         `yaml:"renewed_from,omitempty" json:"renewed_from,omitempty"`
	RevokedAt           string         `yaml:"revoked_at,omitempty" json:"revoked_at,omitempty"`
	RevokedBy           string         `yaml:"revoked_by,omitempty" json:"revoked_by,omitempty"`
}

// DualSignature holds optional Ed25519 + ML-DSA-65 signatures over an Evidence hash.
type DualSignature struct {
	KeyID   string `json:"key_id"`
	Ed25519 string `json:"ed25519,omitempty"`
	MLDSA65 string `json:"mldsa65,omitempty"`
}

// Evidence is one line in append-only `.lockshift/evidence.jsonl` (spec/05 §6.3).
type Evidence struct {
	SchemaVersion string         `json:"schema_version"`
	WorkspaceID   string         `json:"workspace_id"`
	Seq           int64          `json:"seq"`
	PrevHash      string         `json:"prev_hash"`
	Hash          string         `json:"hash,omitempty"`
	Time          string         `json:"time"`
	Actor         string         `json:"actor"`
	ActorKind     ActorKind      `json:"actor_kind"`
	Type          EvidenceType   `json:"type"`
	Subject       string         `json:"subject"`
	Facts         map[string]any `json:"facts"`
	Signature     *DualSignature `json:"signature,omitempty"`
}

// RehearsalResult represents `.lockshift/rehearsals/<id>.json`.
type RehearsalResult struct {
	SchemaVersion       string         `json:"schema_version"`
	ID                  string         `json:"id"`
	StepID              string         `json:"step_id"`
	Timestamp           string         `json:"timestamp"`
	Stage               string         `json:"stage"`
	Verdict             string         `json:"verdict"`
	RollbackVerified    bool           `json:"rollback_verified"`
	ExtraRTTIW10        bool           `json:"extra_rtt_iw10_computed"`
	ExtraRTTIW10Basis   string         `json:"extra_rtt_iw10_basis,omitempty"`
	ClientHelloBytes    int            `json:"client_hello_bytes,omitempty"`
	ServerHelloBytes    int            `json:"server_hello_bytes,omitempty"`
	HandshakeTotalBytes int            `json:"handshake_total_bytes,omitempty"`
	SizeBudgets         map[string]any `json:"size_budgets,omitempty"`
	MiddleboxResults    map[string]any `json:"middlebox_results,omitempty"`
	Notes               []string       `json:"notes,omitempty"`
}

// LocalConfirmation is one entry inside `~/.config/lockshift/confirmations.json` (spec/05 §6.2).
type LocalConfirmation struct {
	WorkspaceKey  string   `json:"workspace_key"`
	WorkspacePath string   `json:"workspace_path,omitempty"`
	RemoteURL     *string  `json:"remote_url,omitempty"`
	Address       string   `json:"address"`
	Port          int      `json:"port"`
	Protocol      string   `json:"protocol"`
	SNI           string   `json:"sni"`
	OSUser        string   `json:"os_user"`
	OSUID         int      `json:"os_uid"`
	ConfirmedAt   string   `json:"confirmed_at"`
	AllowPrivate  bool     `json:"allow_private"`
	ResolvedIPs   []string `json:"resolved_ips,omitempty"`
	Note          string   `json:"note,omitempty"`
	RevokedAt     *string  `json:"revoked_at,omitempty"`
}

// ConfirmationStoreFile is the persisted JSON structure for confirmations.json.
type ConfirmationStoreFile struct {
	SchemaVersion string              `json:"schema_version"`
	Entries       []LocalConfirmation `json:"entries"`
}

// RenamePair links a previous Asset to a matched current Asset across scans.
type RenamePair struct {
	Tier             int     `json:"tier"` // 1=Exact, 2=FileMove, 3=SymbolRename
	Score            float64 `json:"score"`
	Prev             Asset   `json:"prev"`
	Curr             Asset   `json:"curr"`
	RequiresReReview bool    `json:"requires_re_review"` // true for heuristic tiers 2 & 3 (AT-12)
	Note             string  `json:"note,omitempty"`
}

// WorkspaceStore defines safe repository-scoped persistence (spec/13 §2).
type WorkspaceStore interface {
	LoadWorkspace() (*Workspace, error)
	LoadInventory() (*Inventory, error)
	SaveInventory(inv *Inventory) error
	LoadPlan() (*Plan, error)
	SavePlanAtomic(p *Plan, expectedVersion int) error
}
