package risk

import (
	"time"

	"github.com/kekurttel/lockshift/internal/model"
)

// Lane is one of the 10 ordered risk lanes defined in spec/07-risk.md §4.
type Lane string

const (
	LaneBrokenToday         Lane = "broken-today"
	LaneOperationalDeadline Lane = "operational-deadline"
	LaneClassicalWeak       Lane = "classical-weak"
	LaneQuantumReadLater    Lane = "quantum-read-later"
	LaneClassicalWarned     Lane = "classical-warned"
	LaneQuantumForgeLater   Lane = "quantum-forge-later"
	LaneDiversityAndPolicy  Lane = "diversity-and-policy"
	LaneProfileOnly         Lane = "profile-only"
	LaneTellUs              Lane = "tell-us"
	LaneInventory           Lane = "inventory"
)

// LaneOrder returns the strict precedence order (1 = highest priority, 10 = lowest).
func LaneOrder(l Lane) int {
	switch l {
	case LaneBrokenToday:
		return 1
	case LaneOperationalDeadline:
		return 2
	case LaneClassicalWeak:
		return 3
	case LaneQuantumReadLater:
		return 4
	case LaneClassicalWarned:
		return 5
	case LaneQuantumForgeLater:
		return 6
	case LaneDiversityAndPolicy:
		return 7
	case LaneProfileOnly:
		return 8
	case LaneTellUs:
		return 9
	case LaneInventory:
		return 10
	default:
		return 11
	}
}

// Band is a Mosca slack band (spec/07-risk.md §4.1).
type Band string

const (
	BandNow   Band = "now"
	BandNext  Band = "next"
	BandLater Band = "later"
	BandWatch Band = "watch"
	BandNA    Band = "n/a"
)

// BandOrder returns the strict precedence order for bands (0 = most urgent).
func BandOrder(b Band) int {
	switch b {
	case BandNow:
		return 0
	case BandNext:
		return 1
	case BandLater:
		return 2
	case BandWatch:
		return 3
	default:
		return 4
	}
}

// ClockKind distinguishes the two separate Mosca clocks plus operational deadlines.
type ClockKind string

const (
	ClockReadLater   ClockKind = "read-later"
	ClockForgeLater  ClockKind = "forge-later"
	ClockOperational ClockKind = "operational"
	ClockNone        ClockKind = "none"
)

// CustomHorizons allows custom scenarios to specify separate Q_family planning dates
// rather than collapsing ECC-256 and RSA-2048 into one date (spec/07-risk.md §1.1, AU-16).
type CustomHorizons struct {
	ProfileID string `json:"profile_id,omitempty"`
	QECC256   string `json:"q_ecc256,omitempty"`  // YYYY-MM-DD
	QRSA2048  string `json:"q_rsa2048,omitempty"` // YYYY-MM-DD
	QECC384   string `json:"q_ecc384,omitempty"`  // YYYY-MM-DD
	QRSA3072  string `json:"q_rsa3072,omitempty"` // YYYY-MM-DD
	QOther    string `json:"q_other,omitempty"`   // YYYY-MM-DD
}

// Options configures risk evaluation. Either Clock or AsOf MUST be provided;
// the engine never calls time.Now().
type Options struct {
	Clock           model.Clock
	AsOf            string // YYYY-MM-DD (UTC)
	Profiles        []string
	Lang            string // "en" (default) or "tr"
	IncludeAllScope bool   // include non-prod scopes (test, example, vendor, generated, etc.)
	CustomHorizons  *CustomHorizons
}

// ProfileEvaluation records the Mosca result under one active profile or horizon.
type ProfileEvaluation struct {
	ProfileID      string  `json:"profile_id"`
	Binding        bool    `json:"binding"`
	BindingStatus  string  `json:"binding_status,omitempty"`
	FamilyKey      string  `json:"family_key"`
	QDate          string  `json:"q_date"` // planning date YYYY-MM-DD, not predicted Q-day
	RemainingYears float64 `json:"remaining_years"`
	SlackYears     float64 `json:"slack_years"`
	Band           Band    `json:"band"`
	Note           string  `json:"note,omitempty"`
}

// DeadlineRef attaches an operational PKI cutoff to a risk item.
type DeadlineRef struct {
	ID            string `json:"id,omitempty"`
	Date          string `json:"date"`
	Vendor        string `json:"vendor,omitempty"`
	Action        string `json:"action,omitempty"`
	Effect        string `json:"effect,omitempty"` // existing-chains | new-certificates | roots
	Scope         string `json:"scope"`            // "public-pki" | "private-pki" | "unknown"
	Status        string `json:"status"`           // "in-effect" | "upcoming"
	DaysRemaining int    `json:"days_remaining"`
	Provenance    string `json:"provenance,omitempty"` // "official" | "secondary"
	SourceURL     string `json:"source_url,omitempty"`
}

// Question captures an actionable follow-up question for missing/unknown inputs.
type Question struct {
	AssetID    string `json:"asset_id"`
	System     string `json:"system"`
	Field      string `json:"field"`
	QuestionEN string `json:"question_en"`
	QuestionTR string `json:"question_tr"`
}

// Item is one ranked risk entry produced from an Asset (or portfolio policy check).
type Item struct {
	AssetID            string                `json:"asset_id"`
	System             string                `json:"system"`
	Kind               model.Kind            `json:"kind"`
	Use                model.Use             `json:"use"`
	Role               model.Role            `json:"role"`
	Scope              model.Scope           `json:"scope"`
	Algorithm          model.Algorithm       `json:"algorithm"`
	Quantum            model.QuantumStatus   `json:"quantum"`
	Classical          model.ClassicalStatus `json:"classical"`
	Posture            model.Posture         `json:"posture"`
	Diversity          model.Diversity       `json:"diversity"`
	State              model.AssetState      `json:"state"`
	Lane               Lane                  `json:"lane"`
	SecondaryLanes     []Lane                `json:"secondary_lanes,omitempty"`
	Clock              ClockKind             `json:"clock"`
	Band               Band                  `json:"band"`
	SlackYears         *float64              `json:"slack_years,omitempty"` // exact rounded to 2dp for display
	ExactSlack         float64               `json:"-"`                     // full precision for strict comparator
	DrivingProfile     string                `json:"driving_profile,omitempty"`
	DrivingQDate       string                `json:"driving_q_date,omitempty"`
	FamilyKey          string                `json:"family_key,omitempty"` // ecc256, rsa2048, ecc384, rsa3072, etc.
	RemainingYears     *float64              `json:"remaining_years,omitempty"`
	RetentionYears     *float64              `json:"retention_years,omitempty"` // S (read-later) or V (forge-later)
	MigrationYears     *float64              `json:"migration_years,omitempty"` // M
	Assumed            bool                  `json:"assumed,omitempty"`
	AssumedFields      []string              `json:"assumed_fields,omitempty"`
	Exposure           string                `json:"exposure"`
	Tier               string                `json:"tier"`
	Effort             string                `json:"effort"`
	BlastRadius        int                   `json:"blast_radius"`
	Badges             []string              `json:"badges,omitempty"`
	Flags              []string              `json:"flags,omitempty"`
	StopgapAdvisory    string                `json:"stopgap_advisory,omitempty"`
	RecommendedTarget  string                `json:"recommended_target,omitempty"`
	ProfileEvaluations []ProfileEvaluation   `json:"profile_evaluations,omitempty"`
	Operational        *DeadlineRef          `json:"operational_deadline,omitempty"`
	AllDeadlines       []DeadlineRef         `json:"all_deadlines,omitempty"`
	RuleIDs            []string              `json:"rule_ids,omitempty"`
	RationaleEN        string                `json:"rationale_en"`
	RationaleTR        string                `json:"rationale_tr"`
	Notes              []string              `json:"notes,omitempty"`
	Questions          []Question            `json:"questions,omitempty"`
	LocatorCanonical   string                `json:"locator_canonical,omitempty"`
	LocatorFile        string                `json:"locator_file,omitempty"`
	LocatorLine        int                   `json:"locator_line,omitempty"`
}

// Report is the complete output of the risk engine.
type Report struct {
	SchemaVersion      string        `json:"schema_version"`
	WorkspaceID        string        `json:"workspace_id,omitempty"`
	WorkspaceName      string        `json:"workspace_name,omitempty"`
	AsOf               string        `json:"as_of"`
	KBCheckedDate      string        `json:"kb_checked_date"`
	KBAgeDays          int           `json:"kb_age_days"`
	KBStale            bool          `json:"kb_stale"`
	KBWarningEN        string        `json:"kb_warning_en,omitempty"`
	KBWarningTR        string        `json:"kb_warning_tr,omitempty"`
	Profiles           []string      `json:"profiles"`
	PairedDefaultAdded bool          `json:"paired_default_added,omitempty"`
	ProfileNotes       []string      `json:"profile_notes,omitempty"`
	Deadlines          []DeadlineRef `json:"operational_deadlines,omitempty"`
	Items              []Item        `json:"items"`
	Questions          []Question    `json:"questions,omitempty"`
	LaneCounts         map[Lane]int  `json:"lane_counts"`
	DisclaimerEN       string        `json:"disclaimer_en"`
	DisclaimerTR       string        `json:"disclaimer_tr"`
}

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
