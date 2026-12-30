package plan

import (
	"errors"
	"time"

	"github.com/kekurttel/lockshift/internal/model"
)

// ApprovalRecord models an optional recorded approval/override/apply actor chain
// for separation-of-duties (SoD) checks on company/critical systems (spec/11 §1).
type ApprovalRecord struct {
	StepID     string `json:"step_id"`
	System     string `json:"system"`
	Owner      string `json:"owner,omitempty"`
	ApprovedBy string `json:"approved_by,omitempty"`
	OverrideBy string `json:"override_by,omitempty"`
	AppliedBy  string `json:"applied_by,omitempty"`
}

// Options configures plan generation. Either Clock or AsOf MUST be provided;
// the engine never calls time.Now().
type Options struct {
	Clock           model.Clock
	AsOf            string // YYYY-MM-DD (UTC)
	ExistingPlan    []byte // optional existing .lockshift/plan.yaml bytes to preserve owner/due/notes/state/comments
	ApprovalRecords []ApprovalRecord
	Lang            string // "en" (default) or "tr"
}

// VendorAlert flags an overdue or conflicting vendor entry (spec/11 §3).
type VendorAlert struct {
	VendorID string `json:"vendor_id"`
	Name     string `json:"name"`
	Product  string `json:"product,omitempty"`
	Status   string `json:"status"`
	Due      string `json:"due,omitempty"`
	Overdue  bool   `json:"overdue,omitempty"`
	Conflict string `json:"conflict,omitempty"`
	Note     string `json:"note,omitempty"`
}

// ExceptionAlert records exception lifecycle state, reopening, or cap violation (spec/11 §2).
type ExceptionAlert struct {
	ExceptionID  string               `json:"exception_id"`
	AssetID      string               `json:"asset_id"`
	System       string               `json:"system"`
	Status       model.ExceptionState `json:"status"`
	Until        string               `json:"until"`
	Reopened     bool                 `json:"reopened,omitempty"`
	SelfApproved bool                 `json:"self_approved,omitempty"`
	CapExceeded  bool                 `json:"cap_exceeded,omitempty"`
	Note         string               `json:"note,omitempty"`
}

// ApprovalFlag highlights separation-of-duties / self-approval issues on critical/company systems.
type ApprovalFlag struct {
	Subject  string `json:"subject"` // step ID or exception ID
	System   string `json:"system"`
	Tier     string `json:"tier"`
	Reason   string `json:"reason"`
	Critical bool   `json:"critical"`
}

// StepMeta holds display/audit context associated with a generated model.Step.
type StepMeta struct {
	StepID              string   `json:"step_id"`
	System              string   `json:"system"`
	Tier                string   `json:"tier"`
	Lane                string   `json:"lane"`
	RecipeTitle         string   `json:"recipe_title,omitempty"`
	HonestOutcome       string   `json:"honest_outcome,omitempty"`
	OperationalDeadline string   `json:"operational_deadline,omitempty"`
	ReopenedFromExc     bool     `json:"reopened_from_exception,omitempty"`
	SelfApproved        bool     `json:"self_approved,omitempty"`
	Flags               []string `json:"flags,omitempty"`
	RationaleEN         string   `json:"rationale_en,omitempty"`
	RationaleTR         string   `json:"rationale_tr,omitempty"`
}

// Result is the full output of plan generation.
type Result struct {
	SchemaVersion   string              `json:"schema_version"`
	WorkspaceID     string              `json:"workspace_id,omitempty"`
	WorkspaceName   string              `json:"workspace_name,omitempty"`
	Path            model.PathKind      `json:"path"`
	AsOf            string              `json:"as_of"`
	KBCheckedDate   string              `json:"kb_checked_date,omitempty"`
	KBStale         bool                `json:"kb_stale,omitempty"`
	KBWarningEN     string              `json:"kb_warning_en,omitempty"`
	KBWarningTR     string              `json:"kb_warning_tr,omitempty"`
	Profiles        []string            `json:"profiles,omitempty"`
	Plan            model.Plan          `json:"plan"`
	StepMeta        map[string]StepMeta `json:"step_meta,omitempty"`
	VendorAlerts    []VendorAlert       `json:"vendor_alerts,omitempty"`
	ExceptionAlerts []ExceptionAlert    `json:"exception_alerts,omitempty"`
	ApprovalFlags   []ApprovalFlag      `json:"approval_flags,omitempty"`
	DisclaimerEN    string              `json:"disclaimer_en"`
	DisclaimerTR    string              `json:"disclaimer_tr"`
}

var errMissingClock = errors.New("plan: injected Clock or AsOf (YYYY-MM-DD) is required; engine never calls time.Now()")

func resolveClockDate(opts Options) (time.Time, error) {
	if opts.AsOf != "" {
		t, err := time.Parse("2006-01-02", opts.AsOf)
		if err != nil {
			return time.Time{}, err
		}
		return t.UTC(), nil
	}
	if opts.Clock != nil {
		t := opts.Clock().UTC()
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC), nil
	}
	return time.Time{}, errMissingClock
}
