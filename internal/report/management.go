package report

import (
	"bytes"
	"fmt"
	"html/template"
	"maps"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/plan"
	"github.com/kekurttel/lockshift/internal/risk"
)

const (
	// ReportCSP is the strict Content-Security-Policy embedded in every standalone HTML report.
	ReportCSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"

	// DisclaimerEN is the mandatory page-one non-certification and not-legal-advice notice (spec 11 §5.1, §5.3).
	DisclaimerEN = "Lockshift is a planning and technical tracking tool — NOT a formal audit, accreditation, certification, or legal advice. Regulatory profiles do not establish legal compliance. High-value and regulated systems require independent review by a qualified cryptography specialist."

	// DisclaimerTR is the Turkish equivalent of DisclaimerEN (spec 11 §5.2, §5.4).
	DisclaimerTR = "Lockshift bir planlama ve teknik takip aracıdır; resmî bir güvenlik denetimi, akreditasyon, sertifikasyon veya hukuki görüş değildir. Düzenleyici profiller hukuki uyumu kanıtlamaz. Kritik ve düzenlemeye tabi sistemler nitelikli bir kriptografi uzmanı tarafından bağımsız olarak incelenmelidir."

	// KBStalenessLimitDays triggers the dynamic staleness banner when exceeded (spec 04 §7, 11 §5).
	KBStalenessLimitDays = 45
)

// ProfileChangeEntry represents one logged profile or planning-date change (AU-10).
type ProfileChangeEntry struct {
	Seq        int64  `json:"seq"`
	Time       string `json:"time"`
	Actor      string `json:"actor"`
	OldProfile string `json:"old_profile"`
	NewProfile string `json:"new_profile"`
	Reason     string `json:"reason"`
}

// OverrideEntry records a rehearsal or gate override for reviewer visibility (AU-10, OP-33).
type OverrideEntry struct {
	Seq          int64  `json:"seq"`
	Time         string `json:"time"`
	Actor        string `json:"actor"`
	Subject      string `json:"subject"`
	GateBypassed string `json:"gate_bypassed"`
	Reason       string `json:"reason"`
	SecondActor  string `json:"second_actor,omitempty"`
}

// RehearsalInfo attaches rehearsal verdict and proof sequence metadata to a migration step.
type RehearsalInfo struct {
	Verdict  string `json:"verdict,omitempty"`
	ProofSeq int64  `json:"proof_seq,omitempty"`
}

// EvidenceSummary summarizes `.lockshift/evidence.jsonl` state for report outputs.
type EvidenceSummary struct {
	HeadHash        string         `json:"head_hash"`
	TotalEntries    int            `json:"total_entries"`
	CountsByType    map[string]int `json:"counts_by_type,omitempty"`
	SignatureStatus string         `json:"signature_status"`
	KeyPinned       bool           `json:"key_pinned"`
	LatestAnchorTag string         `json:"latest_anchor_tag,omitempty"`
	Verified        bool           `json:"verified"`
	VerifyNote      string         `json:"verify_note,omitempty"`
	// Problem says why the log can't be relied on (failed verification); empty when intact.
	Problem        string               `json:"problem,omitempty"`
	ProfileChanges []ProfileChangeEntry `json:"profile_changes,omitempty"`
	Overrides      []OverrideEntry      `json:"overrides,omitempty"`
}

// ReportInput bundles all inputs for Management, Assessor, and Status reports.
// Callers supply GeneratedAt and AsOf explicitly; this package never calls time.Now().
type ReportInput struct {
	Workspace      *model.Workspace
	Inventory      *model.Inventory
	Risk           *risk.Report
	Plan           *plan.Result
	Exceptions     *model.ExceptionsFile
	Evidence       *EvidenceSummary
	KB             *kb.DB
	StepRehearsals map[string]RehearsalInfo
	ProbedHosts    []string
	ExcludedNotes  []string
	ToolVersion    string
	RulesVersion   string
	GeneratedAt    string // RFC3339 UTC
	AsOf           string // YYYY-MM-DD UTC
	Lang           string // "en" (default) or "tr"
	Format         string // "md" (default) or "html"
	Redacted       bool
	TopGaps        []string
	Decisions      []string
}

// PriorityItem describes one plain-language priority entry on the Management one-pager.
type PriorityItem struct {
	Title  string `json:"title"`
	Owner  string `json:"owner"`
	Target string `json:"target"`
}

// Summary holds the single canonical aggregate counts shared identically by the
// Management One-Pager, Assessor Evidence Package, and Status exports.
type Summary struct {
	WorkspaceName     string `json:"workspace_name"`
	WorkspaceID       string `json:"workspace_id"`
	Path              string `json:"path"`
	ProfilesDisplay   string `json:"profiles_display"`
	ProfileDate       string `json:"profile_date"`
	AsOf              string `json:"as_of"`
	GeneratedAt       string `json:"generated_at"`
	ToolVersion       string `json:"tool_version"`
	RulesVersion      string `json:"rules_version"`
	KBDate            string `json:"kb_date"`
	KBAgeDays         int    `json:"kb_age_days"`
	KBStale           bool   `json:"kb_stale"`
	EvidenceHead      string `json:"evidence_head"`
	EvidenceHeadShort string `json:"evidence_head_short"`
	EvidenceProblem   string `json:"evidence_problem,omitempty"`

	CoverageComplete bool `json:"coverage_complete"`
	CoveragePercent  int  `json:"coverage_percent"`
	FilesSeen        int  `json:"files_seen"`
	FilesParsed      int  `json:"files_parsed"`
	HostsConfigured  int  `json:"hosts_configured"`
	HostsProbed      int  `json:"hosts_probed"`
	HostsNotProbed   int  `json:"hosts_not_probed"`
	NotLookedAtCount int  `json:"not_looked_at_count"`
	SkippedCount     int  `json:"skipped_count"`
	NotCoveredCount  int  `json:"not_covered_count"`

	SystemsTotal           int `json:"systems_total"`
	AssetsTotal            int `json:"assets_total"`
	ProdAssets             int `json:"prod_assets"`
	AssumedCount           int `json:"assumed_count"`
	LatticeOnlyCount       int `json:"lattice_only_count"`
	BrokenCount            int `json:"broken_count"`
	ClassicalWeakCount     int `json:"classical_weak_count"`
	ClassicalWarnedCount   int `json:"classical_warned_count"`
	ReadNowCount           int `json:"read_now_count"`
	ReadNextCount          int `json:"read_next_count"`
	ForgeNowCount          int `json:"forge_now_count"`
	ForgeNextCount         int `json:"forge_next_count"`
	P256PublicCACount      int `json:"p256_public_ca_count"`
	ConflictsCount         int `json:"conflicts_count"`
	MLKEM512Count          int `json:"mlkem512_count"`
	StepsTotal             int `json:"steps_total"`
	ProvedSteps            int `json:"proved_steps"`
	RehearsedSteps         int `json:"rehearsed_steps"`
	AppliedSteps           int `json:"applied_steps"`
	ExceptionsTotal        int `json:"exceptions_total"`
	ExceptionsExpiringSoon int `json:"exceptions_expiring_soon"`
	ExceptionsExpired      int `json:"exceptions_expired"`
	SuppressedCount        int `json:"suppressed_count"`
	VendorsTotal           int `json:"vendors_total"`
	VendorsOverdue         int `json:"vendors_overdue"`

	ByKind      map[string]int `json:"by_kind"`
	ByUse       map[string]int `json:"by_use"`
	ByQuantum   map[string]int `json:"by_quantum"`
	ByClassical map[string]int `json:"by_classical"`
	ByDiversity map[string]int `json:"by_diversity"`
	ByState     map[string]int `json:"by_state"`
	ByLane      map[string]int `json:"by_lane"`

	TopGaps     []string `json:"top_gaps"`
	GapsOmitted int      `json:"gaps_omitted,omitempty"`
}

func normalizeLang(lang string) string {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "tr", "tr-tr":
		return "tr"
	default:
		return "en"
	}
}

func localizeBinding(status, lang string) string {
	if lang != "tr" {
		return status
	}
	switch status {
	case "advisory":
		return "tavsiye niteliğinde"
	case "binding":
		return "bağlayıcı"
	case "non-binding":
		return "bağlayıcı değil"
	case "unverified-secondary":
		return "ikincil kaynak, doğrulanmadı"
	}
	return status
}

func normalizeFormat(format string) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "html", "htm":
		return "html"
	default:
		return "md"
	}
}

func disclaimerText(lang string) string {
	if normalizeLang(lang) == "tr" {
		return DisclaimerTR
	}
	return DisclaimerEN
}

func kbStaleBanner(lang, kbDate string, ageDays int) string {
	date := safeText(kbDate)
	if date == "" {
		date = "unknown"
	}
	if normalizeLang(lang) == "tr" {
		return fmt.Sprintf("⚠ Bilgi tabanı 45 günden eski (son kontrol: %s, %d gün). Bütçe veya takvim kararlarından önce güncel kurum duyurularını kontrol edin.", date, ageDays)
	}
	return fmt.Sprintf("⚠ Knowledge base is older than 45 days (checked %s, %d days old). Review updated agency advisories before making budget or cutoff decisions.", date, ageDays)
}

func evidenceCaveat(lang, headHash string) string {
	h := safeText(headHash)
	if h == "" {
		h = "none"
	}
	if normalizeLang(lang) == "tr" {
		return fmt.Sprintf("Bu sonuç %s özetine (head hash) kadar kayıtlı öğelerin bütünlüğünü ve sırasını doğrular; kaydedilmemiş olayların yaşanmadığını veya bu özetten sonra kayıt kesilmediğini kanıtlamaz — dış ortamda saklanan raporunuz veya imzalı git etiketinizle karşılaştırınız.", h)
	}
	return fmt.Sprintf("This verifies integrity and order of recorded entries up to head %s; it does NOT prove unrecorded events did not occur or that the log was not truncated after %s — compare with your externally anchored report or signed git tag.", h, h)
}

// safeText folds newlines to spaces and strips/renders terminal & bidi controls.
// Printable punctuation (<, >, [, ], etc.) is preserved so HTML templates escape
// them once and Markdown escaping escapes them once without double-encoding.
func safeText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(SanitizeTerminal(s))
}

func escMD(s string) string {
	return EscapeMarkdown(strings.TrimSpace(s))
}

func shortHash(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return "none"
	}
	const prefix = "sha256:"
	if strings.HasPrefix(h, prefix) {
		rest := h[len(prefix):]
		if len(rest) > 12 {
			return prefix + rest[:12]
		}
		return h
	}
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

func parseISODate(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	if len(s) >= 10 {
		if t, err := time.Parse("2006-01-02", s[:10]); err == nil {
			return t.UTC(), true
		}
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), true
	}
	return time.Time{}, false
}

// ComputeSummary calculates the single canonical summary shared by Management,
// Assessor, and Status reports so counts never diverge across outputs.
func ComputeSummary(in ReportInput) Summary {
	s := Summary{
		ByKind:      make(map[string]int),
		ByUse:       make(map[string]int),
		ByQuantum:   make(map[string]int),
		ByClassical: make(map[string]int),
		ByDiversity: make(map[string]int),
		ByState:     make(map[string]int),
		ByLane:      make(map[string]int),
	}

	if in.Workspace != nil {
		s.WorkspaceName = safeText(in.Workspace.Workspace.Name)
		s.WorkspaceID = safeText(in.Workspace.Workspace.ID)
		s.Path = safeText(string(in.Workspace.Workspace.Path))
		s.SystemsTotal = len(in.Workspace.Systems)
		s.VendorsTotal = len(in.Workspace.Vendors)
	}
	if s.WorkspaceName == "" {
		if in.Risk != nil && in.Risk.WorkspaceName != "" {
			s.WorkspaceName = safeText(in.Risk.WorkspaceName)
		} else if in.Plan != nil && in.Plan.WorkspaceName != "" {
			s.WorkspaceName = safeText(in.Plan.WorkspaceName)
		} else if s.WorkspaceID != "" {
			s.WorkspaceName = s.WorkspaceID
		} else {
			s.WorkspaceName = "workspace"
		}
	}
	if s.WorkspaceID == "" && in.Inventory != nil {
		s.WorkspaceID = safeText(in.Inventory.WorkspaceID)
	}

	s.ToolVersion = safeText(in.ToolVersion)
	if s.ToolVersion == "" && in.Inventory != nil {
		s.ToolVersion = safeText(in.Inventory.ToolVersion)
	}
	if s.ToolVersion == "" {
		s.ToolVersion = "dev"
	}
	s.RulesVersion = safeText(in.RulesVersion)
	if s.RulesVersion == "" && in.Inventory != nil {
		s.RulesVersion = safeText(in.Inventory.RulesVersion)
	}
	if s.RulesVersion == "" {
		s.RulesVersion = model.SchemaVersion
	}

	s.GeneratedAt = safeText(in.GeneratedAt)
	s.AsOf = safeText(in.AsOf)
	if s.AsOf == "" && in.Risk != nil {
		s.AsOf = safeText(in.Risk.AsOf)
	}
	if s.AsOf == "" && in.Plan != nil {
		s.AsOf = safeText(in.Plan.AsOf)
	}
	if s.AsOf == "" && s.GeneratedAt != "" && len(s.GeneratedAt) >= 10 {
		s.AsOf = s.GeneratedAt[:10]
	}

	// Profiles display (including binding status from KB when available) + earliest planning date.
	var profileIDs []string
	if in.Workspace != nil && len(in.Workspace.Workspace.Profiles) > 0 {
		profileIDs = in.Workspace.Workspace.Profiles
	} else if in.Risk != nil && len(in.Risk.Profiles) > 0 {
		profileIDs = in.Risk.Profiles
	} else if in.Plan != nil && len(in.Plan.Profiles) > 0 {
		profileIDs = in.Plan.Profiles
	}
	var profileLabels []string
	earliestYear := 0
	for _, pid := range profileIDs {
		pidClean := safeText(pid)
		if pidClean == "" {
			continue
		}
		if in.KB != nil {
			if p, ok := in.KB.Profile(pidClean); ok {
				status := p.BindingStatus
				if status == "" {
					if p.Binding {
						status = "binding"
					} else {
						status = "non-binding"
					}
				}
				profileLabels = append(profileLabels, fmt.Sprintf("%s (%s)", pidClean, localizeBinding(safeText(status), normalizeLang(in.Lang))))
				if p.PlanningYearKEX != nil && *p.PlanningYearKEX > 0 {
					if earliestYear == 0 || *p.PlanningYearKEX < earliestYear {
						earliestYear = *p.PlanningYearKEX
					}
				}
				continue
			}
		}
		profileLabels = append(profileLabels, pidClean)
	}
	if len(profileLabels) == 0 {
		s.ProfilesDisplay = "baseline-nist"
	} else {
		s.ProfilesDisplay = strings.Join(profileLabels, ", ")
	}
	if earliestYear > 0 {
		s.ProfileDate = fmt.Sprintf("%d-12-31", earliestYear)
	} else if in.Risk != nil {
		var earliest string
		for _, it := range in.Risk.Items {
			if it.DrivingQDate != "" && (earliest == "" || it.DrivingQDate < earliest) {
				earliest = it.DrivingQDate
			}
		}
		s.ProfileDate = earliest
	}
	if s.ProfileDate == "" {
		s.ProfileDate = "2030-12-31"
	}

	// KB checked date & staleness (strict > 45 days rule).
	if in.KB != nil {
		s.KBDate = in.KB.Meta.CheckedDate
	}
	if s.KBDate == "" && in.Risk != nil {
		s.KBDate = safeText(in.Risk.KBCheckedDate)
	}
	if s.KBDate == "" && in.Inventory != nil {
		s.KBDate = safeText(in.Inventory.KBDate)
	}
	if s.KBDate == "" && in.Plan != nil {
		s.KBDate = safeText(in.Plan.KBCheckedDate)
	}
	if kbT, ok := parseISODate(s.KBDate); ok {
		if asOfT, ok2 := parseISODate(s.AsOf); ok2 {
			age := int(asOfT.Sub(kbT).Hours() / 24)
			if age < 0 {
				age = 0
			}
			s.KBAgeDays = age
			if age > KBStalenessLimitDays {
				s.KBStale = true
			}
		}
	}
	if in.Risk != nil {
		if in.Risk.KBAgeDays > s.KBAgeDays {
			s.KBAgeDays = in.Risk.KBAgeDays
		}
		if in.Risk.KBStale {
			s.KBStale = true
		}
	}
	if in.Inventory != nil && in.Inventory.KBStale {
		s.KBStale = true
	}
	if in.Plan != nil && in.Plan.KBStale {
		s.KBStale = true
	}

	// Evidence head hash.
	if in.Evidence != nil {
		s.EvidenceHead = safeText(in.Evidence.HeadHash)
		s.EvidenceProblem = safeText(in.Evidence.Problem)
	}
	s.EvidenceHeadShort = shortHash(s.EvidenceHead)

	// Inventory counts and coverage. "default" is the scanner's placeholder for findings that
	// carry no system, so it is not one more system when the workspace defines real ones.
	systemSet := make(map[string]struct{})
	if in.Workspace != nil {
		for _, sys := range in.Workspace.Systems {
			if strings.TrimSpace(sys.ID) != "" {
				systemSet[sys.ID] = struct{}{}
			}
		}
	}
	if in.Inventory != nil {
		cov := in.Inventory.Coverage
		// A later probe can set complete=true on a scan that recorded why it was incomplete.
		s.CoverageComplete = cov.Complete && (cov.IncompleteReason == nil || strings.TrimSpace(*cov.IncompleteReason) == "")
		s.FilesSeen = cov.FilesSeen
		s.FilesParsed = cov.FilesParsed
		s.HostsConfigured, s.HostsProbed, s.HostsNotProbed = hostCoverage(in.Workspace, in.Inventory)
		if s.HostsNotProbed > 0 {
			s.CoverageComplete = false
		}
		s.NotLookedAtCount = len(cov.NotLookedAt)
		s.SkippedCount = len(cov.Skipped)
		s.NotCoveredCount = s.NotLookedAtCount + s.SkippedCount + s.HostsNotProbed
		if cov.FilesSeen > 0 {
			pct := (cov.FilesParsed * 100) / cov.FilesSeen
			if pct > 100 {
				pct = 100
			}
			s.CoveragePercent = pct
		} else if cov.Complete {
			s.CoveragePercent = 100
		}

		for _, a := range in.Inventory.Assets {
			if a.State == model.StateGone {
				continue
			}
			s.AssetsTotal++
			if a.System != "" && (a.System != "default" || s.SystemsTotal == 0) {
				systemSet[a.System] = struct{}{}
			}
			if a.Scope == model.ScopeProd {
				s.ProdAssets++
			}
			if a.Diversity == model.DiversityLatticeOnly {
				s.LatticeOnlyCount++
			}
			if a.State == model.StateSuppressed || a.Suppression != nil {
				s.SuppressedCount++
			}
			if a.Conflict != nil && strings.TrimSpace(*a.Conflict) != "" {
				s.ConflictsCount++
			} else if containsFlag(a.Flags, "X-POSTURE-CONFLICT") {
				s.ConflictsCount++
			}
			if containsFlag(a.Flags, "mlkem-512-discouraged") {
				s.MLKEM512Count++
			}
			if a.OperationalDeadline != nil && strings.EqualFold(a.OperationalDeadline.Scope, "public-pki") {
				s.P256PublicCACount++
			}
			s.ByKind[string(a.Kind)]++
			s.ByUse[string(a.Use)]++
			s.ByQuantum[string(a.Quantum)]++
			s.ByClassical[string(a.Classical)]++
			s.ByDiversity[string(a.Diversity)]++
			s.ByState[string(a.State)]++
		}
	}
	if len(systemSet) > s.SystemsTotal {
		s.SystemsTotal = len(systemSet)
	}

	// Risk counts (authoritative for lanes, clocks, bands, and assumed count when present).
	if in.Risk != nil {
		p256FromRisk := 0
		for _, it := range in.Risk.Items {
			s.ByLane[string(it.Lane)]++
			if it.Assumed {
				s.AssumedCount++
			}
			if it.Lane == risk.LaneBrokenToday || it.Classical == model.ClassicalBroken {
				s.BrokenCount++
			}
			if it.Lane == risk.LaneClassicalWeak {
				s.ClassicalWeakCount++
			}
			if it.Lane == risk.LaneClassicalWarned {
				s.ClassicalWarnedCount++
			}
			if it.Clock == risk.ClockReadLater {
				switch it.Band {
				case risk.BandNow:
					s.ReadNowCount++
				case risk.BandNext:
					s.ReadNextCount++
				}
			}
			if it.Clock == risk.ClockForgeLater {
				switch it.Band {
				case risk.BandNow:
					s.ForgeNowCount++
				case risk.BandNext:
					s.ForgeNextCount++
				}
			}
			if it.Operational != nil && strings.EqualFold(it.Operational.Scope, "public-pki") {
				p256FromRisk++
			}
		}
		if p256FromRisk > s.P256PublicCACount {
			s.P256PublicCACount = p256FromRisk
		}
	} else if in.Inventory != nil {
		for _, a := range in.Inventory.Assets {
			if a.State == model.StateGone {
				continue
			}
			if a.Classical == model.ClassicalBroken {
				s.BrokenCount++
				s.ByLane[string(risk.LaneBrokenToday)]++
			} else if a.Classical == model.ClassicalWeak {
				s.ClassicalWeakCount++
				s.ByLane[string(risk.LaneClassicalWeak)]++
			} else if a.Classical == model.ClassicalWarned {
				s.ClassicalWarnedCount++
				s.ByLane[string(risk.LaneClassicalWarned)]++
			}
			if a.Use == model.UseUnknown {
				s.AssumedCount++
			}
		}
	}

	// Plan step counts.
	if in.Plan != nil {
		s.StepsTotal = len(in.Plan.Plan.Steps)
		for _, st := range in.Plan.Plan.Steps {
			switch st.State {
			case model.StepProved:
				s.ProvedSteps++
			case model.StepRehearsed:
				s.RehearsedSteps++
			case model.StepApplied:
				s.AppliedSteps++
			}
		}
	}

	// Exceptions counts (distinct from inline suppressions).
	if in.Exceptions != nil {
		for _, exc := range in.Exceptions.Exceptions {
			s.ExceptionsTotal++
			switch effectiveExceptionState(exc, s.AsOf) {
			case model.ExceptionExpiringSoon:
				s.ExceptionsExpiringSoon++
			case model.ExceptionExpired:
				s.ExceptionsExpired++
			}
		}
	}

	// Overdue vendor count (status == contacted && asOf > due).
	if in.Workspace != nil {
		for _, v := range in.Workspace.Vendors {
			if VendorOverdue(v, s.AsOf) {
				s.VendorsOverdue++
			}
		}
	}

	// Top gaps.
	if len(in.TopGaps) > 0 {
		for _, g := range in.TopGaps {
			if t := safeText(g); t != "" {
				s.TopGaps = append(s.TopGaps, t)
			}
		}
	} else if in.Inventory != nil {
		gaps := coverageGaps(in.Inventory.Coverage, s.HostsNotProbed, normalizeLang(in.Lang))
		if len(gaps) > maxTopGaps {
			s.GapsOmitted = len(gaps) - maxTopGaps
			gaps = gaps[:maxTopGaps]
		}
		s.TopGaps = gaps
	}

	return s
}

const maxTopGaps = 6

// hostCoverage counts configured, probed and never-probed hosts. A host counts as probed only
// when the inventory holds a result for it: a workspace entry alone proves nothing.
func hostCoverage(ws *model.Workspace, inv *model.Inventory) (configured, probed, notProbed int) {
	seen := make(map[string]bool)
	for _, h := range probedEndpoints(inv) {
		seen[strings.ToLower(h)] = true
	}
	configured, probed = inv.Coverage.HostsConfigured, inv.Coverage.HostsProbed
	if len(seen) > 0 {
		probed = len(seen) // the stored counter grows with every repeated probe
	}
	if ws == nil || len(ws.Hosts) == 0 {
		return configured, probed, max(0, configured-probed)
	}
	configured = max(configured, len(ws.Hosts))
	for _, h := range ws.Hosts {
		if !seen[strings.ToLower(net.JoinHostPort(h.Address, strconv.Itoa(h.Port)))] {
			notProbed++
		}
	}
	return configured, probed, notProbed
}

// probedEndpoints lists the host:port pairs with a live probe result, sorted and unique.
func probedEndpoints(inv *model.Inventory) []string {
	if inv == nil {
		return nil
	}
	seen := make(map[string]bool)
	for _, a := range inv.Assets {
		if a.State == model.StateGone || a.Locator.Host == "" || a.Locator.Port == 0 {
			continue
		}
		for _, src := range a.Sources {
			switch src.Source {
			case model.SourceTLS, model.SourceStartTLS, model.SourceSSH, model.SourceCert:
				seen[net.JoinHostPort(a.Locator.Host, strconv.Itoa(a.Locator.Port))] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

// effectiveExceptionState applies the expiry date to the state written in exceptions.yaml, the
// same way the plan does: past `until` an exception no longer covers anything.
func effectiveExceptionState(exc model.Exception, asOf string) model.ExceptionState {
	if exc.State == model.ExceptionRevoked || exc.RevokedAt != "" {
		return model.ExceptionRevoked
	}
	until, ok1 := parseISODate(exc.Until)
	today, ok2 := parseISODate(asOf)
	if !ok1 || !ok2 {
		return exc.State
	}
	switch days := int(until.Sub(today).Hours() / 24); {
	case days < 0:
		return model.ExceptionExpired
	case days <= 30:
		return model.ExceptionExpiringSoon
	default:
		return model.ExceptionActive
	}
}

// coverageGaps lists what was not covered, most telling first, in the report language.
func coverageGaps(cov model.CoverageRecord, hostsNotProbed int, lang string) []string {
	var gaps []string
	if hostsNotProbed > 0 {
		if lang == "tr" {
			gaps = append(gaps, fmt.Sprintf("yapılandırılmış ama hiç yoklanmamış %d uç nokta", hostsNotProbed))
		} else {
			gaps = append(gaps, count(hostsNotProbed, "configured host", "configured hosts")+" never probed")
		}
	}
	if len(cov.Skipped) > 0 {
		byReason := make(map[string]int)
		for _, sk := range cov.Skipped {
			byReason[safeText(string(sk.Why))]++
		}
		var parts []string
		for _, why := range slices.Sorted(maps.Keys(byReason)) {
			parts = append(parts, fmt.Sprintf("%s: %d", why, byReason[why]))
		}
		if lang == "tr" {
			gaps = append(gaps, fmt.Sprintf("atlanan %d dosya (%s)", len(cov.Skipped), strings.Join(parts, ", ")))
		} else {
			gaps = append(gaps, fmt.Sprintf("%s skipped (%s)", count(len(cov.Skipped), "file", "files"), strings.Join(parts, ", ")))
		}
	}
	for _, g := range cov.NotLookedAt {
		if t := localizeGap(safeText(g), lang); t != "" {
			gaps = append(gaps, t)
		}
	}
	return gaps
}

// localizeGap translates the fixed not_looked_at entries that the scanner writes in English.
func localizeGap(g, lang string) string {
	if lang != "tr" {
		return g
	}
	switch g {
	case "HSMs":
		return "donanım güvenlik modülleri (HSM)"
	case "databases' contents":
		return "veri tabanlarının içeriği"
	case "running processes":
		return "çalışan süreçler"
	}
	if n, ok := strings.CutPrefix(g, "archives: "); ok {
		return "açılmayan arşivler: " + n
	}
	return g
}

// count joins a number with the right English noun form ("1 item", "2 items").
func count(n int, singular, plural string) string {
	if n == 1 {
		return "1 " + singular
	}
	return strconv.Itoa(n) + " " + plural
}

func containsFlag(flags []string, target string) bool {
	for _, f := range flags {
		if strings.EqualFold(f, target) {
			return true
		}
	}
	return false
}

// RenderManagement renders the plain-language Management One-Pager in EN or TR,
// in Markdown or standalone HTML (spec 11 §5.1, §5.2, 04 §7).
func RenderManagement(in ReportInput) ([]byte, error) {
	lang := normalizeLang(in.Lang)
	format := normalizeFormat(in.Format)
	s := ComputeSummary(in)
	return renderManagementWithSummary(in, s, lang, format)
}

// RenderManagementMarkdown is a convenience wrapper for Markdown output.
func RenderManagementMarkdown(in ReportInput) ([]byte, error) {
	in.Format = "md"
	return RenderManagement(in)
}

// RenderManagementHTML is a convenience wrapper for standalone HTML output.
func RenderManagementHTML(in ReportInput) ([]byte, error) {
	in.Format = "html"
	return RenderManagement(in)
}

func managementPriorities(in ReportInput, lang string) []PriorityItem {
	var out []PriorityItem
	if in.Plan != nil && len(in.Plan.Plan.Steps) > 0 {
		steps := make([]model.Step, len(in.Plan.Plan.Steps))
		copy(steps, in.Plan.Plan.Steps)
		sort.SliceStable(steps, func(i, j int) bool {
			if steps[i].Wave != steps[j].Wave {
				return steps[i].Wave < steps[j].Wave
			}
			return steps[i].ID < steps[j].ID
		})
		for _, st := range steps {
			if st.State == model.StepProved || st.State == model.StepExcepted || len(st.Assets) == 0 {
				continue
			}
			owner := safeText(st.Owner)
			if owner == "" {
				if lang == "tr" {
					owner = "atanmadı"
				} else {
					owner = "unassigned"
				}
			}
			due := safeText(st.Due)
			if due == "" {
				if lang == "tr" {
					due = "belirlenecek"
				} else {
					due = "TBD"
				}
			}
			out = append(out, PriorityItem{
				Title:  plainManagementTitle(st.Title, lang),
				Owner:  owner,
				Target: due,
			})
			if len(out) == 3 {
				break
			}
		}
	}
	if len(out) == 0 {
		if lang == "tr" {
			out = append(out, PriorityItem{
				Title:  "Envanter kapsamındaki boşlukları gözden geçir ve veri gizlilik sürelerini onayla",
				Owner:  "güvenlik sorumlusu",
				Target: "bu çeyrek",
			})
		} else {
			out = append(out, PriorityItem{
				Title:  "Review remaining coverage gaps and confirm data secrecy lifetimes",
				Owner:  "program lead",
				Target: "this quarter",
			})
		}
	}
	return out
}

// plainManagementTitle strips internal protocol jargon terms from step titles
// so the executive one-pager stays strictly jargon-free.
func plainManagementTitle(raw, lang string) string {
	t := safeText(raw)
	replacements := []struct {
		old string
		en  string
		tr  string
	}{
		{"HelloRetryRequest", "browser compatibility fallback", "tarayıcı uyumluluk geri dönüşü"},
		{"X25519MLKEM768", "hybrid combined lock", "birleşik (hibrit) kilit"},
		{"SecP384r1MLKEM1024", "hybrid combined lock", "birleşik (hibrit) kilit"},
		{"KEXINIT", "connection handshake", "bağlantı el sıkışması"},
		{"IND-CCA", "modern security check", "modern güvenlik kontrolü"},
		{"SPKI", "public key identifier", "açık anahtar kimliği"},
		{"IW10", "first-packet size budget", "ilk paket boyut bütçesi"},
		{"HRR", "compatibility retry step", "uyumluluk yeniden deneme adımı"},
	}
	for _, r := range replacements {
		if strings.Contains(t, r.old) {
			if lang == "tr" {
				t = strings.ReplaceAll(t, r.old, r.tr)
			} else {
				t = strings.ReplaceAll(t, r.old, r.en)
			}
		}
	}
	return t
}

func managementDecisions(in ReportInput, s Summary, lang string) (decision1, decision2 string) {
	if len(in.Decisions) > 0 {
		decision1 = safeText(in.Decisions[0])
	}
	if len(in.Decisions) > 1 {
		decision2 = safeText(in.Decisions[1])
	}
	if decision1 == "" {
		if lang == "tr" {
			decision1 = "Envanter ve tek bir pilot sistem için program sorumlusu ve sınırlı mühendislik zamanı ayırın (henüz topyekûn yenileme gerekmez)."
		} else {
			decision1 = "Assign one accountable lead and modest engineering time for inventory and one pilot system (no full rewrite needed)."
		}
	}
	if decision2 == "" {
		if s.VendorsOverdue > 0 {
			if lang == "tr" {
				decision2 = fmt.Sprintf("Yanıtı geciken %d tedarikçi için yönetim düzeyinde takip başlatın.", s.VendorsOverdue)
			} else {
				decision2 = "Escalate " + count(s.VendorsOverdue, "overdue vendor readiness inquiry.", "overdue vendor readiness inquiries.")
			}
		} else {
			if lang == "tr" {
				decision2 = "Şu anda geciken tedarikçi yok; kritik bulut, ödeme ve yazılım tedarikçilerine hazırlık soru formunu iletin."
			} else {
				decision2 = "No overdue vendors today; send the readiness inquiry to critical cloud, payment, and software suppliers."
			}
		}
	}
	return decision1, decision2
}

func p256SummaryText(s Summary, lang string) string {
	if s.P256PublicCACount == 0 {
		if lang == "tr" {
			return "Taranan herkese açık sertifika zincirlerinde etkilenen P-256 sertifika otoritesi (CA) bulgusu görülmedi (canlı uç noktaları ayrıca doğrulayın)."
		}
		return "No affected public P-256 certificate authority (CA) chains detected in scanned data (confirm live endpoints separately)."
	}
	if lang == "tr" {
		return fmt.Sprintf("Aralık 2026 – Mart 2027 işletim sistemi ve tarayıcı takviminden etkilenebilecek %d herkese açık P-256 sertifika zinciri bulundu; 15 Mart 2027 öncesi yenileme planlanmalı.", s.P256PublicCACount)
	}
	return count(s.P256PublicCACount, "public P-256 certificate chain", "public P-256 certificate chains") + " may be affected by the December 2026 – March 2027 browser and OS schedule; plan replacement before 15 March 2027."
}

func gapsLine(s Summary, lang string) string {
	if len(s.TopGaps) == 0 {
		if s.CoverageComplete {
			if lang == "tr" {
				return "ek kapsam boşluğu bildirilmedi (yalnızca taranan depolar ve onaylı uç noktalar)"
			}
			return "no additional gaps reported (scanned repositories and confirmed endpoints only)"
		}
		if lang == "tr" {
			return "eksik tarama — ayrıntılar için Değerlendirme Kanıt Paketi'ne bakın"
		}
		return "incomplete scan — inspect the Assessor Evidence Package for details"
	}
	line := strings.Join(s.TopGaps, ", ")
	if s.GapsOmitted > 0 {
		if lang == "tr" {
			line += fmt.Sprintf(", ayrıca %d madde", s.GapsOmitted)
		} else {
			line += fmt.Sprintf(", and %d more", s.GapsOmitted)
		}
	}
	return line
}

type mgmtLine struct {
	Label string
	Text  string
}

type mgmtSection struct {
	Title   string
	Ordered bool
	Lines   []mgmtLine
}

// pageBanners returns the warnings that must stand on page one, before any number: stale
// knowledge base, incomplete coverage, an empty inventory, and an evidence log that failed.
func pageBanners(s Summary, lang string) []string {
	tr := lang == "tr"
	var out []string
	if s.KBStale {
		out = append(out, kbStaleBanner(lang, s.KBDate, s.KBAgeDays))
	}
	if s.EvidenceProblem != "" {
		if tr {
			out = append(out, "⚠ Kanıt kaydı doğrulamadan GEÇEMEDİ; bu rapordaki kanıta dayalı bilgilere güvenmeyin: "+s.EvidenceProblem)
		} else {
			out = append(out, "⚠ The evidence log FAILED verification; do not rely on evidence-based statements in this report: "+s.EvidenceProblem)
		}
	}
	if !s.CoverageComplete {
		if tr {
			out = append(out, "⚠ Kapsam EKSİK: sayılar yalnızca bakılan kısmı gösterir, gerçek sayı daha yüksek olabilir.")
		} else {
			out = append(out, "⚠ Coverage is INCOMPLETE: the numbers show only what was looked at; the real count may be higher.")
		}
	}
	if s.AssetsTotal == 0 {
		if tr {
			out = append(out, "⚠ Hiç bulgu olmaması sistemin güvenli olduğu anlamına gelmez; yalnızca bakılan yerlerde bir şey bulunmadığını gösterir.")
		} else {
			out = append(out, "⚠ No findings does not mean the system is safe; it only means nothing was found where the tool looked.")
		}
	}
	return out
}

func managementSections(s Summary, lang, p256Text string, priorities []PriorityItem, dec1, dec2 string) []mgmtSection {
	itoa := strconv.Itoa
	next := make([]mgmtLine, 0, len(priorities))
	if lang == "tr" {
		for _, p := range priorities {
			next = append(next, mgmtLine{Text: fmt.Sprintf("%s — Sorumlu: %s, hedef: %s", p.Title, p.Owner, p.Target)})
		}
		return []mgmtSection{
			{Title: "Şu an neredeyiz?", Lines: []mgmtLine{
				{"Haritalanan sistemler", fmt.Sprintf("%d (%d toplam bulgu, %d üretim bulgusu; %d tutucu varsayılan girdiyle hesaplanan öğe; %d tek matematik ailesine bağlı çeşitlilik öğesi; %d henüz incelenmeyen alan veya dosya).",
					s.SystemsTotal, s.AssetsTotal, s.ProdAssets, s.AssumedCount, s.LatticeOnlyCount, s.NotCoveredCount)},
				{"Önemli bağlam", "RSA-2048'in bugün bilindiği kadarıyla kırıldığına dair kamuya açık bir kanıt yoktur. Bu çalışma, hassas verileri gelecekteki risklere karşı önceden korumak ve işletim sistemi/tarayıcıların sabit sertifika takvimine uyum sağlamak için planlı bir hazırlıktır."},
				{"Şimdi kaydet, sonra çöz (gizlilik)", fmt.Sprintf("%d öğe planlama ufkunu aşıyor (hemen), %d öğe sıradaki dönemde ele alınmalı.", s.ReadNowCount, s.ReadNextCount)},
				{"Sonra taklit et (imza)", fmt.Sprintf("%d uzun ömürlü kök/belge şimdiden planlanmalı.", s.ForgeNowCount)},
				{"Sabit takvim tarihleri (Aralık 2026 – Mart 2027)", fmt.Sprintf("Etkilenen %d herkese açık P-256 sertifika otoritesi (CA) ve kök zinciri (Apple Aralık 2026 / Ocak 2027 / Mart 2027; Windows Şubat 2027; Chrome/Edge/Firefox Mart 2027).", s.P256PublicCACount)},
			}},
			{Title: "Tamamlanan ve doğrulananlar", Lines: []mgmtLine{
				{Text: fmt.Sprintf("%d adım tamamlandı ve yeniden doğrulandı.", s.ProvedSteps)},
				{Text: fmt.Sprintf("%d adım yerel ortamda prova edildi ve kademeli geçişe hazır.", s.RehearsedSteps)},
				{Text: fmt.Sprintf("Toplam planlanan adım: %d (uygulanan: %d).", s.StepsTotal, s.AppliedSteps)},
			}},
			{Title: "Risk altında olanlar", Ordered: true, Lines: []mgmtLine{
				{"Acil (bugün kırık / açıkta)", fmt.Sprintf("%d öğe (eski şifreleme, SHA-1 imza, açıkta özel anahtar vb.).", s.BrokenCount)},
				{"Kesinti riski (sabit tarih)", p256Text},
				{"Uzun ömürlü veri gizliliği", fmt.Sprintf("%s planlama ufkunun ötesinde gizli kalması gereken verileri işleyen %d öğe.", s.ProfileDate, s.ReadNowCount)},
				{"Dış bağımlılıklar", fmt.Sprintf("Yanıtı geciken %d tedarikçi.", s.VendorsOverdue)},
			}},
			{Title: "Sırada ne var? (ilk 3 öncelik)", Ordered: true, Lines: next},
			{Title: "Yönetimden beklenen kararlar", Lines: []mgmtLine{
				{"Bütçe / kaynak", dec1},
				{"Tedarikçi takibi", dec2},
				{"İstisnalar ve kod içi bastırmalar", fmt.Sprintf("%d resmî istisna (%d tanesinin süresi 30 gün içinde doluyor, %d tanesinin süresi doldu); %d kod içi bastırma.",
					s.ExceptionsTotal, s.ExceptionsExpiringSoon, s.ExceptionsExpired, s.SuppressedCount)},
			}},
		}
	}
	for _, p := range priorities {
		next = append(next, mgmtLine{Text: fmt.Sprintf("%s — Owner: %s, target: %s", p.Title, p.Owner, p.Target)})
	}
	return []mgmtSection{
		{Title: "Where we stand", Lines: []mgmtLine{
			{"Systems mapped", fmt.Sprintf("%d (%s, %s; %s using conservative assumed inputs; %s; %s not covered).",
				s.SystemsTotal, count(s.AssetsTotal, "total finding", "total findings"), count(s.ProdAssets, "production finding", "production findings"),
				count(s.AssumedCount, "item", "items"), count(s.LatticeOnlyCount, "single-family agility item", "single-family agility items"),
				count(s.NotCoveredCount, "area or file", "areas or files"))},
			{"Important context", "RSA-2048 is not publicly known to be broken today. This work is planned preparation to protect sensitive data before future risks materialise, and to address fixed OS/browser certificate dates."},
			{"Read-later urgency (confidentiality)", fmt.Sprintf("%s the planning window now, %d next.", count(s.ReadNowCount, "item exceeds", "items exceed"), s.ReadNextCount)},
			{"Forge-later urgency (signatures)", count(s.ForgeNowCount, "long-lived root/document needs", "long-lived roots/documents need") + " planning now."},
			{"Fixed calendar deadlines (December 2026 – March 2027)", count(s.P256PublicCACount, "public P-256 CA/root chain", "public P-256 CA/root chains") + " affected (Apple Dec 2026 / Jan 2027 / Mar 2027; Windows Feb 2027; Chrome/Edge/Firefox Mar 2027)."},
		}},
		{Title: "Already completed & proved", Lines: []mgmtLine{
			{Text: count(s.ProvedSteps, "step", "steps") + " completed and re-verified."},
			{Text: count(s.RehearsedSteps, "step", "steps") + " rehearsed locally and ready for staged rollout."},
			{Text: "Total planned steps: " + itoa(s.StepsTotal) + " (applied: " + itoa(s.AppliedSteps) + ")."},
		}},
		{Title: "What is at risk", Ordered: true, Lines: []mgmtLine{
			{"Immediate (broken today / exposed)", count(s.BrokenCount, "item", "items") + " (e.g., old protocols, SHA-1 signatures, exposed keys)."},
			{"Operational outage risk", p256Text},
			{"Long-term data secrecy", fmt.Sprintf("%s storing or transmitting data that must stay secret beyond the %s planning horizon.", count(s.ReadNowCount, "item", "items"), s.ProfileDate)},
			{"External dependencies", count(s.VendorsOverdue, "overdue vendor reply.", "overdue vendor replies.")},
		}},
		{Title: "What is next (top 3 priorities)", Ordered: true, Lines: next},
		{Title: "What we need from leadership", Lines: []mgmtLine{
			{"Budget / resources", dec1},
			{"Vendor escalation", dec2},
			{"Exceptions & suppressions", fmt.Sprintf("%s (%d expiring within 30 days, %d expired); %s.",
				count(s.ExceptionsTotal, "formal exception", "formal exceptions"), s.ExceptionsExpiringSoon, s.ExceptionsExpired,
				count(s.SuppressedCount, "in-code suppression", "in-code suppressions"))},
		}},
	}
}

func managementCoverageNote(lang, gaps string) string {
	if lang == "tr" {
		return "Kapsam notu: Bu özet yalnızca taranan depoları ve yerel olarak onaylanan uç noktaları kapsar. Kapsanmayanlar: " + gaps + "."
	}
	return "Coverage note: This summary covers only scanned repositories and locally confirmed endpoints. Not covered: " + gaps + "."
}

func renderManagementWithSummary(in ReportInput, s Summary, lang, format string) ([]byte, error) {
	dec1, dec2 := managementDecisions(in, s, lang)
	data := mgmtHTMLData{
		CSP:        ReportCSP,
		Lang:       lang,
		IsTR:       lang == "tr",
		Title:      "Post-Quantum Transition Status",
		Disclaimer: disclaimerText(lang),
		Banners:    pageBanners(s, lang),
		Summary:    s,
		Sections:   managementSections(s, lang, p256SummaryText(s, lang), managementPriorities(in, lang), dec1, dec2),
		Footer:     managementCoverageNote(lang, gapsLine(s, lang)),
	}
	if data.IsTR {
		data.Title = "Kuantum Sonrası Geçiş Durumu"
	}
	if format == "html" {
		var buf bytes.Buffer
		if err := mgmtHTMLTmpl.Execute(&buf, data); err != nil {
			return nil, fmt.Errorf("render management html: %w", err)
		}
		return buf.Bytes(), nil
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# %s — %s\n\n", data.Title, escMD(s.WorkspaceName))
	meta, disclaimerLabel := "**Date:** %s | **Profiles:** %s | **Knowledge base checked:** %s | **Evidence head:** `%s`\n", "Disclaimer"
	if data.IsTR {
		meta, disclaimerLabel = "**Tarih:** %s | **Profiller:** %s | **Bilgi tabanı kontrol tarihi:** %s | **Kanıt zinciri özeti (son kayıt kodu):** `%s`\n", "Sorumluluk reddi"
	}
	fmt.Fprintf(&b, meta, escMD(s.AsOf), escMD(s.ProfilesDisplay), escMD(s.KBDate), escMD(s.EvidenceHeadShort))
	fmt.Fprintf(&b, "> **%s:** %s\n", disclaimerLabel, data.Disclaimer)
	writeBannersMD(&b, data.Banners)
	for _, sec := range data.Sections {
		fmt.Fprintf(&b, "\n## %s\n", sec.Title)
		for i, l := range sec.Lines {
			bullet := "-"
			if sec.Ordered {
				bullet = strconv.Itoa(i+1) + "."
			}
			if l.Label != "" {
				fmt.Fprintf(&b, "%s **%s:** %s\n", bullet, l.Label, escMD(l.Text))
			} else {
				fmt.Fprintf(&b, "%s %s\n", bullet, escMD(l.Text))
			}
		}
	}
	fmt.Fprintf(&b, "\n---\n*%s*\n", escMD(data.Footer))
	return []byte(b.String()), nil
}

// writeBannersMD keeps each warning a paragraph of its own inside the page-one quote block.
func writeBannersMD(b *strings.Builder, banners []string) {
	for _, w := range banners {
		fmt.Fprintf(b, ">\n> **%s**\n", escMD(w))
	}
}

type mgmtHTMLData struct {
	CSP        string
	Lang       string
	IsTR       bool
	Title      string
	Disclaimer string
	Banners    []string
	Summary    Summary
	Sections   []mgmtSection
	Footer     string
}

var mgmtHTMLTmpl = template.Must(template.New("management").Parse(`<!DOCTYPE html>
<html lang="{{.Lang}}">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{{.CSP}}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} — {{.Summary.WorkspaceName}}</title>
<style>
  @page { size: A4; margin: 14mm; }
  :root { color-scheme: light; --ink: #16202a; --muted: #52606d; --line: #d9e2ec; --bg: #ffffff; --panel: #f7fafc; --accent: #0f4c81; --warn-bg: #fff8e1; --warn-line: #d97706; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: var(--ink); background: var(--bg); line-height: 1.45; font-size: 13px; }
  main { max-width: 820px; margin: 0 auto; padding: 20px 24px; }
  header { border-bottom: 2px solid var(--accent); padding-bottom: 10px; margin-bottom: 14px; }
  h1 { font-size: 20px; margin: 0 0 6px 0; color: var(--accent); }
  h2 { font-size: 14px; margin: 16px 0 6px 0; border-bottom: 1px solid var(--line); padding-bottom: 3px; color: var(--ink); }
  .meta { color: var(--muted); font-size: 12px; display: flex; flex-wrap: wrap; gap: 12px; }
  .notice { border-left: 4px solid var(--accent); background: var(--panel); padding: 8px 12px; margin: 10px 0; font-size: 12px; }
  .stale { border-left: 4px solid var(--warn-line); background: var(--warn-bg); padding: 8px 12px; margin: 10px 0; font-size: 12px; font-weight: 600; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 10px 0; }
  .card { border: 1px solid var(--line); border-radius: 4px; padding: 8px 10px; background: var(--panel); }
  .card .label { font-size: 11px; color: var(--muted); }
  .card .val { font-size: 18px; font-weight: 700; margin-top: 2px; }
  ul, ol { margin: 6px 0; padding-left: 20px; }
  li { margin: 3px 0; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; background: #eef2f6; padding: 1px 4px; border-radius: 3px; }
  footer { margin-top: 16px; border-top: 1px solid var(--line); padding-top: 8px; font-size: 11px; color: var(--muted); font-style: italic; }
  @media print { main { padding: 0; } .grid { break-inside: avoid; } }
</style>
</head>
<body>
<main>
  <header>
    <h1>{{.Title}} — {{.Summary.WorkspaceName}}</h1>
    <div class="meta">
      {{if .IsTR}}
      <span><strong>Tarih:</strong> {{.Summary.AsOf}}</span>
      <span><strong>Profiller:</strong> {{.Summary.ProfilesDisplay}}</span>
      <span><strong>Bilgi tabanı:</strong> {{.Summary.KBDate}}</span>
      <span><strong>Kanıt özeti:</strong> <code>{{.Summary.EvidenceHeadShort}}</code></span>
      {{else}}
      <span><strong>Date:</strong> {{.Summary.AsOf}}</span>
      <span><strong>Profiles:</strong> {{.Summary.ProfilesDisplay}}</span>
      <span><strong>Knowledge base checked:</strong> {{.Summary.KBDate}}</span>
      <span><strong>Evidence head:</strong> <code>{{.Summary.EvidenceHeadShort}}</code></span>
      {{end}}
    </div>
  </header>
  <div class="notice">
    {{if .IsTR}}<strong>Sorumluluk reddi:</strong>{{else}}<strong>Disclaimer:</strong>{{end}} {{.Disclaimer}}
  </div>
  {{range .Banners}}<div class="stale">{{.}}</div>{{end}}

  <div class="grid">
    <div class="card"><div class="label">{{if .IsTR}}Sistemler{{else}}Systems mapped{{end}}</div><div class="val">{{.Summary.SystemsTotal}}</div></div>
    <div class="card"><div class="label">{{if .IsTR}}Toplam bulgu{{else}}Total findings{{end}}</div><div class="val">{{.Summary.AssetsTotal}}</div></div>
    <div class="card"><div class="label">{{if .IsTR}}Doğrulanan adım{{else}}Steps proved{{end}}</div><div class="val">{{.Summary.ProvedSteps}}</div></div>
    <div class="card"><div class="label">{{if .IsTR}}Kapsanmayan alan{{else}}Not covered{{end}}</div><div class="val">{{.Summary.NotCoveredCount}}</div></div>
  </div>

  {{range .Sections}}
  <h2>{{.Title}}</h2>
  {{if .Ordered}}<ol>{{else}}<ul>{{end}}
    {{range .Lines}}<li>{{if .Label}}<strong>{{.Label}}:</strong> {{end}}{{.Text}}</li>
    {{end}}
  {{if .Ordered}}</ol>{{else}}</ul>{{end}}
  {{end}}
  <footer>{{.Footer}}</footer>
</main>
</body>
</html>
`))
