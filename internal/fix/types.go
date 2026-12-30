package fix

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/kekurttel/lockshift/internal/model"
)

// Rollout stages from spec/10-patch-apply-rollback.md §3.
const (
	StageObserve = "observe"
	StageAllow   = "allow"
	StagePrefer  = "prefer"
	StageDisable = "disable"
)

// Canonical strict tiered hybrid group lists (spec/08-recipes.md, lab-measured).
// No '?' so typos fail loudly; no '*' in server/global configs.
const (
	TieredGroups        = "X25519MLKEM768/X25519:secp384r1:secp256r1"
	TieredGroupsPG      = "X25519MLKEM768/X25519:secp384r1:prime256v1"
	TieredGroupsHAProxy = "X25519MLKEM768/X25519:prime256v1:secp384r1"
	HybridOnlyGroup     = "X25519MLKEM768"
	SSHKexHybridPrepend = "^mlkem768x25519-sha256"
	AWSELBPolicyPQ      = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
	AWSELBPolicyPQOnly  = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"
)

// Irreversible warning codes (spec/10-patch-apply-rollback.md §6).
const (
	IrrRecordedTraffic  = "IRR-RECORDED-TRAFFIC"
	IrrKeyDestruction   = "IRR-KEY-DESTRUCTION"
	IrrPublicCARevoke   = "IRR-PUBLIC-CA-REVOKE"
	IrrStatefulSigState = "IRR-STATEFUL-SIG-STATE"
	IrrDisableClassical = "IRR-DISABLE-CLASSICAL"
	IrrSchemaContract   = "IRR-SCHEMA-CONTRACT"
	IrrPublicLeak       = "IRR-PUBLIC-LEAK"
)

// Exit codes aligned with spec/10 §8 and spec/12-interface.md.
const (
	ExitOK           = 0
	ExitBlocked      = 1
	ExitUsageOrDirty = 2
	ExitPartialError = 3
)

// Sentinel errors returned by internal/fix.
var (
	ErrInvalidSlug         = errors.New("fix: invalid identifier slug")
	ErrPathTraversal       = errors.New("fix: path traversal or invalid path rejected")
	ErrSymlink             = errors.New("fix: symlink target or control path rejected")
	ErrHardlink            = errors.New("fix: hardlink target rejected (nlink > 1)")
	ErrNonRegular          = errors.New("fix: non-regular file target rejected")
	ErrDenylisted          = errors.New("fix: target path is on the hard denylist")
	ErrSecretBearing       = errors.New("fix: target file contains embedded secret material")
	ErrBinaryPatch         = errors.New("fix: binary file or binary patch rejected")
	ErrModeEscalation      = errors.New("fix: unsafe mode change or setuid/setgid/world-writable bit rejected")
	ErrSymmetryFailed      = errors.New("fix: patch pair round-trip symmetry check failed")
	ErrDirtyTree           = errors.New("fix: git working tree is dirty or unsafe")
	ErrNotGitRepo          = errors.New("fix: repository root is not a git repository")
	ErrNeedsRecovery       = errors.New("fix: NEEDS-RECOVERY sentinel exists; run back --recover first")
	ErrIrreversibleConfirm = errors.New("fix: irreversible step requires explicit --confirm-irreversible token (--yes does not bypass)")
	ErrPatchNotApplicable  = errors.New("fix: patch hunk does not match target file")
	ErrDivergedFile        = errors.New("fix: target file diverged from both pre-state and post-state")
	ErrLockHeld            = errors.New("fix: apply lock is currently held by another process")
	ErrScopeViolation      = errors.New("fix: patch touches file outside allowed step scope")
	ErrManualHostApply     = errors.New("fix: target path is outside repository root (manual-host-apply)")
	ErrHashMismatch        = errors.New("fix: target file hash does not match expected pre-state")
)

var slugRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// ValidateSlug enforces the control-slug rule from spec/10 §1.2 rule 1.
func ValidateSlug(slug string) error {
	if !slugRegex.MatchString(slug) {
		return fmt.Errorf("%w: %q (must match ^[a-z0-9][a-z0-9_-]{0,63}$)", ErrInvalidSlug, SanitizeTerminal(slug))
	}
	return nil
}

// ValidateStage checks whether stage is one of observe, allow, prefer, disable.
func ValidateStage(stage string) error {
	switch stage {
	case StageObserve, StageAllow, StagePrefer, StageDisable:
		return nil
	default:
		return fmt.Errorf("fix: invalid stage %q (expected observe|allow|prefer|disable)", SanitizeTerminal(stage))
	}
}

// IrreversibleToken returns the exact confirmation token required to apply an
// irreversible step non-interactively (AT-26).
func IrreversibleToken(stepID, code string) string {
	return stepID + ":" + code
}

// FileChange captures metadata for a clean non-secret file in a patch bundle.
type FileChange struct {
	Path       string `json:"path"`
	PreSHA256  string `json:"pre_sha256"`
	PostSHA256 string `json:"post_sha256"`
	Mode       uint32 `json:"mode"`
	MixedEOL   bool   `json:"mixed_eol,omitempty"`
}

// ExternalRollbackAction describes out-of-band state back.patch cannot revert.
type ExternalRollbackAction struct {
	Target string `json:"target"`
	Reason string `json:"reason"`
	Check  string `json:"check"`
}

// GenerateOptions configures patch bundle generation for a single step.
type GenerateOptions struct {
	RepoRoot     string
	StepID       string
	RecipeID     string
	Stage        string   // observe | allow | prefer | disable (default: prefer)
	Files        []string // repo-relative POSIX paths (or absolute host paths flagged manual-host-apply)
	Notes        string   // untrusted repo/user text (sanitized in README.md)
	BranchName   string   // untrusted git branch name (sanitized in README.md)
	RehearsalRef string   // optional rehearsal result link
	RehearsalVer string   // optional rehearsal verdict string
	Clock        model.Clock
	// Check gives the reason why a server would not start with these file bytes, or "".
	// sure is false when that rests on a guess about which image runs the file.
	Check func(relPath string, data []byte) (why string, sure bool)
}

// GenerateResult summarizes the generated patch bundle written under .lockshift/patches/<step-id>/.
type GenerateResult struct {
	StepID                 string                   `json:"step_id"`
	RecipeID               string                   `json:"recipe_id"`
	Stage                  string                   `json:"stage"`
	BundleDir              string                   `json:"bundle_dir"`
	ForwardPatchPath       string                   `json:"forward_patch_path"`
	BackPatchPath          string                   `json:"back_patch_path"`
	ReadmePath             string                   `json:"readme_path"`
	ForwardSHA256          string                   `json:"forward_sha256"`
	BackSHA256             string                   `json:"back_sha256"`
	GuidanceOnly           bool                     `json:"guidance_only"`
	ManualHostApply        bool                     `json:"manual_host_apply"`
	Irreversible           bool                     `json:"irreversible"`
	IrreversibleCode       string                   `json:"irreversible_code,omitempty"`
	IrreversibleWarning    string                   `json:"irreversible_warning,omitempty"`
	Files                  []FileChange             `json:"files,omitempty"`
	SecretRefusedFiles     []string                 `json:"secret_refused_files,omitempty"`
	SkippedFiles           []string                 `json:"skipped_files,omitempty"`
	ExternalRollback       []ExternalRollbackAction `json:"external_rollback_actions,omitempty"`
	Warnings               []string                 `json:"warnings,omitempty"`
	ForwardPatch           []byte                   `json:"-"`
	BackPatch              []byte                   `json:"-"`
	Readme                 []byte                   `json:"-"`
	ReloadCommand          string                   `json:"reload_command,omitempty"`
	VerifyCommand          string                   `json:"verify_command,omitempty"`
	RecommendedBranch      string                   `json:"recommended_branch,omitempty"`
	RecommendedCommitTitle string                   `json:"recommended_commit_title,omitempty"`
	// HeldFiles are files left alone because the patch would stop the server.
	HeldFiles []string `json:"held_files,omitempty"`
}

// ApplyOptions configures applying a generated patch bundle.
type ApplyOptions struct {
	RepoRoot            string
	StepID              string
	DryRun              bool
	Yes                 bool
	ConfirmIrreversible string
	Irreversible        bool
	IrreversibleCode    string
	AllowedFiles        []string // optional engine-derived scope allowlist
	ExpectedPreHashes   map[string]string
	SkipCleanTreeCheck  bool // strictly for isolated non-git unit tests when explicitly opted in
	Clock               model.Clock
	// Optional fault injection hooks for crash-recovery testing (spec/10 §7, AT-24).
	FaultAfterFile     int // fail swap at 1-based file index (0 = disabled)
	FailRollbackOnFile int // fail auto-rollback at 1-based file index (0 = disabled)
}

// ApplyResult describes the outcome of Apply or DryRun.
type ApplyResult struct {
	StepID           string            `json:"step_id"`
	DryRun           bool              `json:"dry_run"`
	Applied          bool              `json:"applied"`
	AutoRolledBack   bool              `json:"auto_rolled_back,omitempty"`
	NeedsRecovery    bool              `json:"needs_recovery,omitempty"`
	PatchSHA256      string            `json:"patch_sha256"`
	JournalID        string            `json:"journal_id,omitempty"`
	ModifiedFiles    []string          `json:"modified_files,omitempty"`
	FileStates       map[string]string `json:"file_states,omitempty"`
	SanitizedPreview string            `json:"sanitized_preview,omitempty"`
	Warnings         []string          `json:"warnings,omitempty"`
	FailedFile       string            `json:"failed_file,omitempty"`
	ErrorCode        string            `json:"error_code,omitempty"`
	Banner           string            `json:"banner,omitempty"`
}

// RollbackOptions configures Rollback (normal, --rehearse, --recover, --resume).
type RollbackOptions struct {
	RepoRoot           string
	StepID             string
	Rehearse           bool
	Recover            bool
	Resume             bool
	Yes                bool
	SkipCleanTreeCheck bool
	Clock              model.Clock
}

// RollbackResult describes the outcome of Rollback.
type RollbackResult struct {
	StepID           string            `json:"step_id"`
	Mode             string            `json:"mode"` // normal | rehearse | recover | resume
	RestoredMatch    bool              `json:"restored_match"`
	Resumed          bool              `json:"resumed,omitempty"`
	TreeClean        bool              `json:"tree_clean"`
	RestoredFiles    []string          `json:"restored_files,omitempty"`
	SkippedFiles     []string          `json:"skipped_files,omitempty"`
	DivergedFiles    []string          `json:"diverged_files,omitempty"`
	FileStates       map[string]string `json:"file_states,omitempty"`
	SanitizedPreview string            `json:"sanitized_preview,omitempty"`
	Warnings         []string          `json:"warnings,omitempty"`
	ExternalRollback []string          `json:"external_rollback_actions,omitempty"`
}

// PatchFile is a single file entry parsed from a unified diff.
type PatchFile struct {
	OldPath string
	NewPath string
	RelPath string
	OldMode uint32
	NewMode uint32
	HasMode bool
	Hunks   []PatchHunk
}

// PatchHunk is one @@ -oldStart,oldCount +newStart,newCount @@ block.
type PatchHunk struct {
	OldStart int
	OldCount int
	NewStart int
	NewCount int
	Lines    []PatchLine
}

// PatchLine is a single line inside a unified diff hunk.
type PatchLine struct {
	Kind      byte   // ' ', '-', '+'
	Content   string // line body without trailing newline
	NoNewline bool   // true if followed by "\ No newline at end of file"
}

// LockMeta is persisted in .lockshift/state/apply.lock alongside flock(2).
type LockMeta struct {
	PID           int    `json:"pid"`
	ProcStartTime string `json:"proc_start_time,omitempty"`
	BootID        string `json:"boot_id,omitempty"`
	Hostname      string `json:"hostname,omitempty"`
	Nonce         string `json:"nonce"`
	Command       string `json:"command"`
	StepID        string `json:"step_id"`
	StartedAt     string `json:"started_at"`
}

// JournalEntry is one fsynced JSONL record in .lockshift/state/journal.jsonl.
type JournalEntry struct {
	JournalID  string            `json:"journal_id"`
	Seq        int               `json:"seq"`
	StepID     string            `json:"step_id"`
	Command    string            `json:"command"`
	State      string            `json:"state"`
	Time       string            `json:"time"`
	File       string            `json:"file,omitempty"`
	PreSHA256  string            `json:"pre_sha256,omitempty"`
	PostSHA256 string            `json:"post_sha256,omitempty"`
	Mode       uint32            `json:"mode,omitempty"`
	BackupRel  string            `json:"backup_rel,omitempty"`
	Error      string            `json:"error,omitempty"`
	Files      []JournalFileMeta `json:"files,omitempty"`
}

// JournalFileMeta records pre/post image metadata for recovery classification.
type JournalFileMeta struct {
	Path       string `json:"path"`
	PreSHA256  string `json:"pre_sha256"`
	PostSHA256 string `json:"post_sha256"`
	Mode       uint32 `json:"mode"`
	BackupRel  string `json:"backup_rel"`
}

func nowTime(clock model.Clock) time.Time {
	if clock != nil {
		return clock().UTC()
	}
	return time.Now().UTC()
}

func sanitizeStage(stage string) string {
	s := strings.TrimSpace(strings.ToLower(stage))
	if s == "" {
		return StagePrefer
	}
	return s
}
