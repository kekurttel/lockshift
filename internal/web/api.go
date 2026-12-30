package web

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/kekurttel/lockshift/internal/evidence"
	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/plan"
	"github.com/kekurttel/lockshift/internal/report"
	"github.com/kekurttel/lockshift/internal/risk"
)

const (
	maxPatchPreviewBytes = 512 << 10 // 512 KiB max preview per patch/README file
	defaultAssetLimit    = 100
	maxAssetLimit        = 500
)

var secretYearsRe = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]+)?y?$`)

type versionState struct {
	Workspace  int            `json:"workspace"`
	Exceptions int            `json:"exceptions"`
	Vendors    map[string]int `json:"vendors"`
	Assets     map[string]int `json:"assets"`
}

func newVersionState() versionState {
	return versionState{
		Vendors: make(map[string]int),
		Assets:  make(map[string]int),
	}
}

func (s *Server) versionsPath() string {
	return filepath.Join(s.lockshiftDir, "state", "web_versions.json")
}

func (s *Server) loadVersions() versionState {
	data, err := readRegularNoFollow(s.versionsPath(), 4<<20)
	if err != nil {
		return newVersionState()
	}
	var vs versionState
	if err := json.Unmarshal(data, &vs); err != nil {
		return newVersionState()
	}
	if vs.Vendors == nil {
		vs.Vendors = make(map[string]int)
	}
	if vs.Assets == nil {
		vs.Assets = make(map[string]int)
	}
	return vs
}

func (s *Server) saveVersions(vs versionState) error {
	b, err := json.MarshalIndent(&vs, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicNoFollow(s.versionsPath(), append(b, '\n'), 0o600)
}

type workspaceSnapshot struct {
	ws          *model.Workspace
	inv         *model.Inventory
	planDoc     *model.Plan
	exc         *model.ExceptionsFile
	riskRep     *risk.Report // production scope only, like the CLI
	planRes     *plan.Result
	versions    versionState
	riskByAsset map[string]risk.Item // every scope
	assetByID   map[string]model.Asset
	notCurrent  map[string]bool // steps of plan.yaml that no present finding asks for
	hasWS       bool
	hasInv      bool
	hasPlan     bool
	sig         string
}

func (s *Server) snapshotSignature(asOf string) string {
	paths := []string{
		filepath.Join(s.lockshiftDir, "workspace.yaml"),
		filepath.Join(s.lockshiftDir, "inventory.json"),
		filepath.Join(s.lockshiftDir, "plan.yaml"),
		filepath.Join(s.lockshiftDir, "exceptions.yaml"),
		s.versionsPath(),
	}
	var b strings.Builder
	b.WriteString(asOf)
	for _, p := range paths {
		b.WriteByte('|')
		if st, err := os.Stat(p); err == nil {
			fmt.Fprintf(&b, "%d:%d", st.Size(), st.ModTime().UnixNano())
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}

func (s *Server) invalidateCache() {
	s.cacheMu.Lock()
	s.cachedSnap = nil
	s.cacheMu.Unlock()
}

func (s *Server) now() time.Time {
	return s.clock().UTC()
}

// readSnapshotFiles reads the workspace files into snap and returns the raw plan.yaml.
// The read lock keeps a dashboard write and its new version from being seen separately.
func (s *Server) readSnapshotFiles(snap *workspaceSnapshot) (planBytes []byte, err error) {
	s.fileMu.RLock()
	defer s.fileMu.RUnlock()

	wsPath := filepath.Join(s.lockshiftDir, "workspace.yaml")
	if ws, _, err := model.LoadWorkspaceDoc(wsPath); err == nil {
		snap.ws = ws
		snap.hasWS = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load workspace.yaml: %w", err)
	} else {
		snap.ws = s.defaultWorkspace()
	}

	invPath := filepath.Join(s.lockshiftDir, "inventory.json")
	if inv, err := model.LoadInventory(invPath); err == nil {
		snap.inv = inv
		snap.hasInv = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load inventory.json: %w", err)
	} else {
		snap.inv = &model.Inventory{
			SchemaVersion: model.SchemaVersion,
			WorkspaceID:   snap.ws.Workspace.ID,
			KBDate:        s.kb.Meta.CheckedDate,
			Assets:        []model.Asset{},
			Coverage: model.CoverageRecord{
				Areas:       []model.AreaCoverage{},
				Skipped:     []model.SkippedFile{},
				NotLookedAt: []string{},
				Complete:    false,
			},
		}
	}

	planPath := filepath.Join(s.lockshiftDir, "plan.yaml")
	if raw, err := readRegularNoFollow(planPath, model.MaxYAMLBytes); err == nil {
		planBytes = raw
		if p, _, perr := model.ParsePlanBytes(raw); perr == nil {
			snap.planDoc = p
			snap.hasPlan = true
		} else {
			return nil, fmt.Errorf("parse plan.yaml: %w", perr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read plan.yaml: %w", err)
	}

	excPath := filepath.Join(s.lockshiftDir, "exceptions.yaml")
	if exc, _, err := model.LoadExceptionsDoc(excPath); err == nil {
		snap.exc = exc
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load exceptions.yaml: %w", err)
	} else {
		snap.exc = &model.ExceptionsFile{
			SchemaVersion: model.SchemaVersion,
			Exceptions:    []model.Exception{},
		}
	}

	snap.versions = s.syncVersions(snap.ws, snap.inv, snap.exc)
	return planBytes, nil
}

// defaultWorkspace stands in for a missing workspace.yaml.
func (s *Server) defaultWorkspace() *model.Workspace {
	return &model.Workspace{
		SchemaVersion: model.SchemaVersion,
		Workspace: model.WorkspaceMeta{
			ID:       "uninitialized",
			Name:     filepath.Base(s.workspaceRoot),
			Path:     model.PathSolo,
			Profiles: []string{"baseline-nist"},
		},
	}
}

func (s *Server) loadSnapshot() (*workspaceSnapshot, error) {
	asOf := s.now().Format("2006-01-02")
	sig := s.snapshotSignature(asOf)

	s.cacheMu.RLock()
	if s.cachedSnap != nil && s.cachedSnap.sig == sig {
		snap := s.cachedSnap
		s.cacheMu.RUnlock()
		return snap, nil
	}
	s.cacheMu.RUnlock()

	// The page asks for several views at once; compute the snapshot for all of them once.
	s.loadMu.Lock()
	defer s.loadMu.Unlock()
	sig = s.snapshotSignature(asOf)
	s.cacheMu.RLock()
	cached := s.cachedSnap
	s.cacheMu.RUnlock()
	if cached != nil && cached.sig == sig {
		return cached, nil
	}

	snap := &workspaceSnapshot{
		sig:         sig,
		riskByAsset: make(map[string]risk.Item),
		assetByID:   make(map[string]model.Asset),
		notCurrent:  make(map[string]bool),
	}
	planBytes, err := s.readSnapshotFiles(snap)
	if err != nil {
		return nil, err
	}

	riskRep, err := risk.Evaluate(snap.inv, snap.ws, s.kb, risk.Options{
		AsOf:            asOf,
		Profiles:        snap.ws.Workspace.Profiles,
		Lang:            s.defaultLang,
		IncludeAllScope: true,
	})
	if err != nil {
		return nil, fmt.Errorf("evaluate risk: %w", err)
	}
	for _, a := range snap.inv.Assets {
		snap.assetByID[a.ID] = a
	}
	for _, it := range riskRep.Items {
		snap.riskByAsset[it.AssetID] = it
	}
	riskRep = prodReport(riskRep)
	snap.riskRep = riskRep

	planRes, err := plan.Build(riskRep, snap.ws, snap.exc, s.kb, plan.Options{
		AsOf:         asOf,
		ExistingPlan: planBytes,
		Lang:         s.defaultLang,
	})
	if err != nil {
		return nil, fmt.Errorf("build plan: %w", err)
	}
	if snap.planDoc != nil {
		overlayPlanFile(snap, planRes)
	}
	snap.planRes = planRes

	s.cacheMu.Lock()
	s.cachedSnap = snap
	s.cacheMu.Unlock()
	return snap, nil
}

// inProd is the scope rule of `lockshift risk` and `lockshift plan`: an asset without a scope counts.
func inProd(sc model.Scope) bool { return sc == "" || sc == model.ScopeProd }

// prodReport narrows an all-scope report to what the CLI counts by default. Assets in tests,
// examples and vendored code keep their rows on the map but must not inflate counts or plan.
func prodReport(all *risk.Report) *risk.Report {
	rep := *all
	rep.Items = make([]risk.Item, 0, len(all.Items))
	rep.LaneCounts = make(map[risk.Lane]int)
	inside := make(map[string]bool, len(all.Items))
	for _, it := range all.Items {
		if inProd(it.Scope) {
			rep.Items = append(rep.Items, it)
			rep.LaneCounts[it.Lane]++
			inside[it.AssetID] = true
		}
	}
	rep.Questions = make([]risk.Question, 0, len(all.Questions))
	for _, q := range all.Questions {
		if inside[q.AssetID] {
			rep.Questions = append(rep.Questions, q)
		}
	}
	return &rep
}

// overlayPlanFile puts what people wrote into plan.yaml onto the freshly computed plan, which
// keeps today's order, bands and reopened exceptions. Steps that only exist in the file follow.
func overlayPlanFile(snap *workspaceSnapshot, res *plan.Result) {
	onDisk := make(map[string]model.Step, len(snap.planDoc.Steps))
	for _, st := range snap.planDoc.Steps {
		onDisk[st.ID] = st
	}
	computed := make(map[string]bool, len(res.Plan.Steps))
	for i := range res.Plan.Steps {
		st := &res.Plan.Steps[i]
		computed[st.ID] = true
		if d, ok := onDisk[st.ID]; ok {
			st.Owner, st.Due, st.Notes, st.Version = d.Owner, d.Due, d.Notes, d.Version
		}
	}
	for _, st := range snap.planDoc.Steps {
		if computed[st.ID] {
			continue
		}
		computed[st.ID] = true
		meta := plan.StepMeta{StepID: st.ID}
		for _, id := range st.Assets {
			if a, ok := snap.assetByID[id]; ok && meta.System == "" {
				meta.System = a.System
			}
		}
		res.StepMeta[st.ID] = meta
		res.Plan.Steps = append(res.Plan.Steps, st)
	}

	found := make(map[string]bool, len(snap.riskRep.Items))
	for _, it := range snap.riskRep.Items {
		found[it.AssetID] = true
	}
	for _, st := range res.Plan.Steps {
		if len(st.Assets) > 0 && !slices.ContainsFunc(st.Assets, func(id string) bool { return found[id] }) {
			snap.notCurrent[st.ID] = true
		}
	}
}

func newWorkspaceID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (s *Server) evidencePath() string {
	return filepath.Join(s.lockshiftDir, "evidence.jsonl")
}

// workspaceIDFor returns the id evidence must carry. A workspace without an id continues the
// id its log already uses; "local" is what the CLI writes before `lockshift init`.
func (s *Server) workspaceIDFor(ws *model.Workspace) string {
	if id := strings.TrimSpace(ws.Workspace.ID); id != "" && id != "uninitialized" {
		return id
	}
	if _, _, id, err := evidence.Head(s.evidencePath()); err == nil && id != "" {
		return id
	}
	return "local"
}

// newWorkspace is the content for a workspace.yaml that the dashboard creates.
func (s *Server) newWorkspace() *model.Workspace {
	ws := s.defaultWorkspace()
	if _, _, id, err := evidence.Head(s.evidencePath()); err == nil && id != "" {
		ws.Workspace.ID = id
	} else {
		ws.Workspace.ID = newWorkspaceID()
	}
	return ws
}

func (s *Server) appendEvidence(wsID string, evType model.EvidenceType, subject string, facts map[string]any) error {
	_, _, err := evidence.Append(s.evidencePath(), evidence.AppendInput{
		WorkspaceID: wsID,
		Actor:       "dashboard-user",
		ActorKind:   model.ActorDashboardUnverified,
		Type:        evType,
		Subject:     subject,
		Facts:       facts,
	}, s.clock)
	return err
}

// addEvidenceResult tells the page whether the saved change also reached the evidence log.
func addEvidenceResult(payload map[string]any, err error) map[string]any {
	payload["evidence_recorded"] = err == nil
	if err != nil {
		payload["evidence_error"] = sanitizeText(err.Error())
	}
	return payload
}

type evidenceCache struct {
	sig  string
	recs []evidence.Record
	err  error
}

// readEvidence returns every record, or nil when there is no log. It parses the log again only
// after the file changed.
func (s *Server) readEvidence() ([]evidence.Record, error) {
	st, err := os.Lstat(s.evidencePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	s.evMu.Lock()
	defer s.evMu.Unlock()
	if sig := fmt.Sprintf("%d:%d", st.Size(), st.ModTime().UnixNano()); s.evCache.sig != sig {
		recs, err := evidence.ReadAll(s.evidencePath())
		s.evCache = evidenceCache{sig: sig, recs: recs, err: err}
	}
	return s.evCache.recs, s.evCache.err
}

// rehearsalOf returns the stored rehearsal of a step (nil when there is none).
func (s *Server) rehearsalOf(stepID string) (map[string]any, error) {
	b, err := readInside(s.lockshiftDir, "rehearsals/"+stepID+".json", 8<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("rehearsals/%s.json: %w", stepID, err)
	}
	return out, nil
}

// journey reports how far the workspace really is. A stage is done when all of it is done,
// not when the first step reached it; count and total carry the progress in between.
func (s *Server) journey(snap *workspaceSnapshot) []map[string]any {
	cov := snap.inv.Coverage
	looked := cov.FilesParsed+cov.HostsProbed > 0
	total, rehearsed, proved := 0, 0, 0
	for _, st := range snap.planRes.Plan.Steps {
		if st.State == model.StepExcepted {
			continue
		}
		total++
		if st.State == model.StepProved {
			proved++
		}
		// `lockshift fix` only drafts a patch, so the step state does not show a rehearsal;
		// the stored verdict does.
		reh, _ := s.rehearsalOf(st.ID)
		verdict, _ := reh["verdict"].(string)
		if verdict == "go" || verdict == "go with conditions" {
			rehearsed++
		}
	}
	stage := func(id string, done, started bool) map[string]any {
		return map[string]any{"id": id, "done": done, "started": started}
	}
	counted := func(id string, n int) map[string]any {
		m := stage(id, total > 0 && n == total, n > 0)
		m["count"], m["total"] = n, total
		return m
	}
	// The CLI keeps no record of written reports, so the last stage stays open and says why.
	reports := stage("report", false, false)
	reports["not_tracked"] = true
	return []map[string]any{
		stage("map", snap.hasInv && looked && cov.Complete, snap.hasInv && looked),
		stage("risk", snap.hasInv && looked, snap.hasInv && looked),
		stage("plan", snap.hasPlan, snap.hasPlan),
		counted("rehearse", rehearsed),
		counted("prove", proved),
		reports,
	}
}

// nextCommand is the command that moves a step one stage on.
func nextCommand(st model.Step, rehearsed bool) string {
	switch {
	case st.State == model.StepApplied:
		return fmt.Sprintf("lockshift prove %s --expect post", st.ID)
	case st.State == model.StepPatched && rehearsed:
		return fmt.Sprintf("lockshift apply %s --dry-run && lockshift apply %s", st.ID, st.ID)
	case st.State == model.StepPatched:
		return fmt.Sprintf("lockshift rehearse %s", st.ID)
	default:
		return fmt.Sprintf("lockshift fix %s && lockshift rehearse %s", st.ID, st.ID)
	}
}

// operationalLane lists the P-256 CA dates with their standing on the evaluation date.
func operationalLane(deadlines []risk.DeadlineRef) []map[string]any {
	out := make([]map[string]any, 0, len(deadlines))
	for _, d := range deadlines {
		out = append(out, map[string]any{
			"id":             d.ID,
			"date":           d.Date,
			"vendor":         d.Vendor,
			"action":         d.Action,
			"scope":          d.Scope,
			"status":         d.Status,
			"days_remaining": d.DaysRemaining,
			"provenance":     d.Provenance,
			"source_url":     safeHTTPS(d.SourceURL),
		})
	}
	return out
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	snap, err := s.loadSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "workspace_error", err.Error())
		return
	}
	fresh := s.kb.FreshnessCheck(s.now())
	writeJSON(w, http.StatusOK, map[string]any{
		"csrf_token":        s.auth.csrfToken,
		"lang":              s.defaultLang,
		"workspace_id":      snap.ws.Workspace.ID,
		"workspace_name":    snap.ws.Workspace.Name,
		"path":              snap.ws.Workspace.Path,
		"profiles":          snap.ws.Workspace.Profiles,
		"regions":           snap.ws.Workspace.Regions,
		"workspace_version": snap.versions.Workspace,
		"as_of":             snap.riskRep.AsOf,
		"kb_date":           fresh.CheckedDate,
		"kb_age_days":       fresh.AgeDays,
		"kb_stale":          fresh.Stale,
		"kb_warning_en":     snap.riskRep.KBWarningEN,
		"kb_warning_tr":     snap.riskRep.KBWarningTR,
		"has_workspace":     snap.hasWS,
		"has_inventory":     snap.hasInv,
		"onboarding_needed": !snap.hasWS,
		"disclaimer_en":     snap.riskRep.DisclaimerEN,
		"disclaimer_tr":     snap.riskRep.DisclaimerTR,
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	snap, err := s.loadSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "workspace_error", err.Error())
		return
	}
	fresh := s.kb.FreshnessCheck(s.now())

	// Summarize clocks separately (never a single blended score!).
	// assumed and now_assumed say how many of the places rest on inputs nobody has confirmed.
	newClock := func() map[string]int {
		return map[string]int{"now": 0, "next": 0, "later": 0, "watch": 0, "total": 0, "assumed": 0, "now_assumed": 0}
	}
	readLater, forgeLater := newClock(), newClock()
	unknownUse := 0
	classicalBroken := 0
	classicalWarned := 0
	classicalWeak := 0
	p256CAAssets := 0

	for _, it := range snap.riskRep.Items {
		if it.Classical == model.ClassicalWeak {
			classicalWeak++
		}
		if it.Classical == model.ClassicalBroken {
			classicalBroken++
		}
		if it.Classical == model.ClassicalWarned {
			classicalWarned++
		}
		if it.Use == model.UseUnknown {
			unknownUse++
		}
		if it.Operational != nil {
			p256CAAssets++
		}
		var clock map[string]int
		switch it.Clock {
		case risk.ClockReadLater:
			clock = readLater
		case risk.ClockForgeLater:
			clock = forgeLater
		default:
			continue
		}
		clock["total"]++
		if _, ok := clock[string(it.Band)]; ok {
			clock[string(it.Band)]++
		}
		if it.Assumed {
			clock["assumed"]++
			if it.Band == risk.BandNow {
				clock["now_assumed"]++
			}
		}
	}

	// Places that are in the inventory but not in the numbers above.
	outOfScope, suppressed, gone := 0, 0, 0
	for i := range snap.inv.Assets {
		switch a := &snap.inv.Assets[i]; {
		case a.State == model.StateGone:
			gone++
		case a.State == model.StateSuppressed:
			suppressed++
		case !inProd(a.Scope):
			outOfScope++
		}
	}

	opDeadlines := operationalLane(snap.riskRep.Deadlines)

	// Top 3 actionable steps with copyable CLI commands.
	steps := snap.planRes.Plan.Steps
	topSteps := make([]map[string]any, 0, 3)
	for _, st := range steps {
		if len(topSteps) == 3 {
			break
		}
		// Proved and excepted steps need nothing now; a step whose finding is gone only
		// needs attention while an applied change still waits for its proof.
		if st.State == model.StepProved || st.State == model.StepExcepted ||
			(snap.notCurrent[st.ID] && st.State != model.StepApplied) {
			continue
		}
		meta := snap.planRes.StepMeta[st.ID]
		reh, _ := s.rehearsalOf(st.ID)
		verdict, _ := reh["verdict"].(string)
		topSteps = append(topSteps, map[string]any{
			"id":           st.ID,
			"title":        st.Title,
			"wave":         st.Wave,
			"band":         st.Band,
			"state":        st.State,
			"recipe":       st.Recipe,
			"owner":        st.Owner,
			"due":          st.Due,
			"cli_command":  nextCommand(st, verdict == "go" || verdict == "go with conditions"),
			"rationale_en": meta.RationaleEN,
			"rationale_tr": meta.RationaleTR,
			"lane":         meta.Lane,
		})
	}

	evRecs, evErr := s.readEvidence()
	evidenceError := ""
	if evErr != nil {
		evidenceError = sanitizeText(evErr.Error())
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"workspace": map[string]any{
			"id":       snap.ws.Workspace.ID,
			"name":     snap.ws.Workspace.Name,
			"path":     snap.ws.Workspace.Path,
			"profiles": snap.ws.Workspace.Profiles,
		},
		"as_of":                snap.riskRep.AsOf,
		"kb_date":              fresh.CheckedDate,
		"kb_age_days":          fresh.AgeDays,
		"kb_stale":             fresh.Stale,
		"kb_warning_en":        snap.riskRep.KBWarningEN,
		"kb_warning_tr":        snap.riskRep.KBWarningTR,
		"journey":              s.journey(snap),
		"clocks":               map[string]any{"read_later": readLater, "forge_later": forgeLater},
		"classical_broken":     classicalBroken,
		"classical_warned":     classicalWarned,
		"unknown_use_count":    unknownUse,
		"p256_ca_assets":       p256CAAssets,
		"operational_lane":     opDeadlines,
		"top_steps":            topSteps,
		"total_steps":          len(steps),
		"total_assets":         len(snap.inv.Assets),
		"coverage":             snap.inv.Coverage,
		"lane_counts":          snap.riskRep.LaneCounts,
		"questions_count":      len(snap.riskRep.Questions),
		"vendor_alerts":        snap.planRes.VendorAlerts,
		"exception_alerts":     snap.planRes.ExceptionAlerts,
		"profile_notes":        snap.riskRep.ProfileNotes,
		"disclaimer_en":        snap.riskRep.DisclaimerEN,
		"disclaimer_tr":        snap.riskRep.DisclaimerTR,
		"evidence_entry_count": len(evRecs),
		"evidence_error":       evidenceError,
		"has_workspace":        snap.hasWS,
		"has_inventory":        snap.hasInv,
		"inventory_date":       snap.inv.GeneratedAt,
		"classical_weak":       classicalWeak,
		"out_of_scope_assets":  outOfScope,
		"suppressed_assets":    suppressed,
		"gone_assets":          gone,
		"progress":             progressOf(steps),
		"clock_details":        clockDetails(snap.riskRep.Items, stepStateByAsset(snap.planRes)),
	})
}

type assetRow struct {
	ID              string                `json:"id"`
	System          string                `json:"system"`
	Kind            model.Kind            `json:"kind"`
	Use             model.Use             `json:"use"`
	Role            model.Role            `json:"role"`
	Scope           model.Scope           `json:"scope"`
	AlgorithmName   string                `json:"algorithm_name"`
	AlgorithmFamily string                `json:"algorithm_family"`
	Bits            *int                  `json:"bits,omitempty"`
	Curve           *string               `json:"curve,omitempty"`
	Quantum         model.QuantumStatus   `json:"quantum"`
	Classical       model.ClassicalStatus `json:"classical"`
	Posture         model.Posture         `json:"posture"`
	Lane            risk.Lane             `json:"lane"`
	Clock           risk.ClockKind        `json:"clock"`
	Band            risk.Band             `json:"band"`
	SlackYears      *float64              `json:"slack_years,omitempty"`
	Assumed         bool                  `json:"assumed,omitempty"`
	Badges          []string              `json:"badges,omitempty"`
	State           model.AssetState      `json:"state"`
	File            string                `json:"file,omitempty"`
	Line            int                   `json:"line,omitempty"`
	Host            string                `json:"host,omitempty"`
	Symbol          string                `json:"symbol,omitempty"`
	Canonical       string                `json:"canonical"`
	RationaleEN     string                `json:"rationale_en"`
	RationaleTR     string                `json:"rationale_tr"`
	Version         int                   `json:"version"`
	Group           string                `json:"group"`
	Status          string                `json:"status"`
}

func (s *Server) handleAssets(w http.ResponseWriter, r *http.Request) {
	snap, err := s.loadSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "workspace_error", err.Error())
		return
	}

	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	sysFilter := strings.TrimSpace(r.URL.Query().Get("system"))
	laneFilter := strings.TrimSpace(r.URL.Query().Get("lane"))
	bandFilter := strings.TrimSpace(r.URL.Query().Get("band"))
	useFilter := strings.TrimSpace(r.URL.Query().Get("use"))
	classicalFilter := strings.TrimSpace(r.URL.Query().Get("classical"))
	quantumFilter := strings.TrimSpace(r.URL.Query().Get("quantum"))
	scopeFilter := strings.TrimSpace(r.URL.Query().Get("scope"))
	groupFilter := strings.TrimSpace(r.URL.Query().Get("group"))
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	folderFilter := strings.TrimSpace(r.URL.Query().Get("folder"))
	onlyUnknown := r.URL.Query().Get("unknown") == "1" || r.URL.Query().Get("unknown") == "true"

	offset := 0
	if v, err := strconv.Atoi(r.URL.Query().Get("offset")); err == nil && v >= 0 {
		offset = v
	}
	limit := defaultAssetLimit
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		if v > maxAssetLimit {
			v = maxAssetLimit
		}
		limit = v
	}

	// Build system graph stats over all assets.
	sysCounts := make(map[string]int)
	sysBroken := make(map[string]int)
	sysWarned := make(map[string]int)
	sysUnknown := make(map[string]int)
	sysSet := make(map[string]bool)
	for _, sys := range snap.ws.Systems {
		sysSet[sys.ID] = true
	}

	matched := make([]assetRow, 0, limit)
	totalFiltered := 0
	unknownQueue := make([]assetRow, 0, 50)
	unknownTotal := 0

	stepStates := stepStateByAsset(snap.planRes)
	makeRow := func(a model.Asset, ri risk.Item, sysID string) assetRow {
		return assetRow{
			ID:              a.ID,
			System:          sysID,
			Kind:            a.Kind,
			Use:             a.Use,
			Role:            a.Role,
			Scope:           a.Scope,
			AlgorithmName:   a.Algorithm.Name,
			AlgorithmFamily: a.Algorithm.Family,
			Bits:            a.Algorithm.Bits,
			Curve:           a.Algorithm.Curve,
			Quantum:         a.Quantum,
			Classical:       a.Classical,
			Posture:         a.Posture,
			Lane:            ri.Lane,
			Clock:           ri.Clock,
			Band:            ri.Band,
			SlackYears:      ri.SlackYears,
			Assumed:         ri.Assumed,
			Badges:          ri.Badges,
			State:           a.State,
			File:            a.Locator.File,
			Line:            a.Locator.Line,
			Host:            a.Locator.Host,
			Symbol:          a.Locator.Symbol,
			Canonical:       a.Locator.Canonical,
			RationaleEN:     ri.RationaleEN,
			RationaleTR:     ri.RationaleTR,
			Version:         snap.versions.Assets[a.ID],
			Group:           assetGroup(a),
			Status:          assetStatus(a, stepStates[a.ID]),
		}
	}

	for _, a := range snap.inv.Assets {
		ri, rated := snap.riskByAsset[a.ID]
		if rated {
			// Show what the engine judged: it applies the user's answers and stricter
			// classical rules, and the overview counts the same values.
			a.Use, a.Classical = ri.Use, ri.Classical
		}
		sysID := a.System
		if sysID == "" {
			sysID = "unassigned"
		}
		sysSet[sysID] = true
		sysCounts[sysID]++
		if a.Classical == model.ClassicalBroken {
			sysBroken[sysID]++
		}
		if a.Classical == model.ClassicalWarned {
			sysWarned[sysID]++
		}
		if a.Use == model.UseUnknown {
			sysUnknown[sysID]++
			unknownTotal++
			if len(unknownQueue) < 50 {
				unknownQueue = append(unknownQueue, makeRow(a, ri, sysID))
			}
		}

		if sysFilter != "" && sysID != sysFilter {
			continue
		}
		if laneFilter != "" && string(ri.Lane) != laneFilter {
			continue
		}
		if bandFilter != "" && string(ri.Band) != bandFilter {
			continue
		}
		if useFilter != "" && string(a.Use) != useFilter {
			continue
		}
		if classicalFilter != "" && string(a.Classical) != classicalFilter {
			continue
		}
		if quantumFilter != "" && string(a.Quantum) != quantumFilter {
			continue
		}
		if scopeFilter != "" && string(a.Scope) != scopeFilter {
			continue
		}
		if groupFilter != "" && assetGroup(a) != groupFilter {
			continue
		}
		if statusFilter != "" && assetStatus(a, stepStates[a.ID]) != statusFilter {
			continue
		}
		if folderFilter != "" && assetFolder(a) != folderFilter {
			continue
		}
		if onlyUnknown && a.Use != model.UseUnknown {
			continue
		}
		if q != "" {
			hay := strings.ToLower(a.ID + " " + sysID + " " + a.Algorithm.Name + " " + a.Algorithm.Family + " " + a.Locator.File + " " + a.Locator.Host + " " + a.Locator.Symbol + " " + string(a.Kind) + " " + string(a.Use))
			if !strings.Contains(hay, q) {
				continue
			}
		}
		if totalFiltered >= offset && len(matched) < limit {
			matched = append(matched, makeRow(a, ri, sysID))
		}
		totalFiltered++
	}

	// Build SVG dependency graph model.
	sysList := make([]string, 0, len(sysSet))
	for id := range sysSet {
		sysList = append(sysList, id)
	}
	sort.Strings(sysList)

	sysMap := make(map[string]model.System, len(snap.ws.Systems))
	for _, sys := range snap.ws.Systems {
		sysMap[sys.ID] = sys
	}
	nodes := make([]map[string]any, 0, len(sysList))
	edges := make([]map[string]string, 0)
	for _, id := range sysList {
		label := id
		tier := "normal"
		if sm, ok := sysMap[id]; ok {
			if sm.Name != "" {
				label = sm.Name
			}
			if sm.Tier != "" {
				tier = sm.Tier
			}
			for _, dep := range sm.DependsOn {
				if sysSet[dep] {
					edges = append(edges, map[string]string{"from": id, "to": dep})
				}
			}
		}
		nodes = append(nodes, map[string]any{
			"id":            id,
			"label":         label,
			"tier":          tier,
			"asset_count":   sysCounts[id],
			"broken_count":  sysBroken[id],
			"warned_count":  sysWarned[id],
			"unknown_count": sysUnknown[id],
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"total_assets":   len(snap.inv.Assets),
		"total_filtered": totalFiltered,
		"offset":         offset,
		"limit":          limit,
		"assets":         matched,
		"unknown_queue":  unknownQueue,
		"unknown_total":  unknownTotal,
		"has_inventory":  snap.hasInv,
		"systems":        sysList,
		"groups":         mapGroups(snap.inv.Assets, stepStates),
		"graph": map[string]any{
			"nodes": nodes,
			"edges": edges,
		},
		"coverage": snap.inv.Coverage,
	})
}

// openWorkspace reads workspace.yaml for a single-record edit. A missing file yields the
// content of a new one; a file that does not parse is an error, never a reason to replace it.
func (s *Server) openWorkspace() (*model.Workspace, *yamlEdit, error) {
	file, err := openYAMLEdit(filepath.Join(s.lockshiftDir, "workspace.yaml"))
	if err != nil {
		return nil, nil, err
	}
	if file.raw == nil {
		ws := s.newWorkspace()
		return ws, file, errors.Join(
			yamlSet(file.top, "schema_version", ws.SchemaVersion),
			yamlSet(file.top, "workspace", ws.Workspace))
	}
	ws, _, err := model.ParseWorkspaceBytes(file.raw)
	if err != nil {
		return nil, nil, fmt.Errorf("workspace.yaml: %w", err)
	}
	return ws, file, nil
}

func (s *Server) handleAssetUsePatch(w http.ResponseWriter, r *http.Request, assetID string) {
	if err := model.ValidateSlug("asset_id", assetID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	var body struct {
		Use             string `json:"use"`
		Reason          string `json:"reason"`
		ExpectedVersion *int   `json:"expected_version"`
	}
	if code, msg := decodeJSONStrict(w, r, &body); code != 0 {
		writeError(w, code, "bad_request", msg)
		return
	}
	u := model.Use(strings.TrimSpace(body.Use))
	if !u.Valid() {
		writeError(w, http.StatusBadRequest, "invalid_use", "invalid use value")
		return
	}
	expected, provided, err := parseExpectedVersion(r, body.ExpectedVersion)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_version", err.Error())
		return
	}
	if !provided {
		writeError(w, http.StatusPreconditionRequired, "precondition_required", "If-Match header or expected_version is required")
		return
	}

	var updatedUse model.UseAnswer
	var newVer int
	var conflictCur any
	var curVer int
	var notFound bool

	var evErr error
	lockErr := withWorkspaceLock(s.lockshiftDir, func() error {
		invPath := filepath.Join(s.lockshiftDir, "inventory.json")
		inv, err := model.LoadInventory(invPath)
		if errors.Is(err, os.ErrNotExist) {
			notFound = true
			return nil
		} else if err != nil {
			return fmt.Errorf("load inventory.json: %w", err)
		}
		idx := -1
		for i := range inv.Assets {
			if inv.Assets[i].ID == assetID {
				idx = i
				break
			}
		}
		if idx < 0 {
			notFound = true
			return nil
		}
		ws, file, err := s.openWorkspace()
		if err != nil {
			return err
		}

		curVer = s.syncVersions(ws, inv, nil).Assets[assetID]
		if expected != curVer {
			conflictCur = map[string]any{"asset_id": assetID, "version": curVer}
			return model.ErrConflict
		}

		updatedUse = model.UseAnswer{
			AssetID: assetID,
			Use:     u,
			Reason:  strings.TrimSpace(body.Reason),
		}
		if rec := yamlRecord(file.top, "use_answers", "asset_id", assetID); rec != nil {
			err = errors.Join(yamlSet(rec, "use", string(u)), yamlSet(rec, "reason", updatedUse.Reason))
		} else {
			err = yamlAppend(file.top, "use_answers", updatedUse)
		}
		if err != nil {
			return err
		}
		inv.Assets[idx].Use = u
		inv.Assets[idx].UseReason = updatedUse.Reason

		s.fileMu.Lock()
		defer s.fileMu.Unlock()
		if err := file.save(checkWorkspaceYAML); err != nil {
			return err
		}
		if err := model.SaveInventory(invPath, inv); err != nil {
			return err
		}
		fp := useFingerprint(&inv.Assets[idx], map[string]model.UseAnswer{assetID: updatedUse})
		newVer = s.commitVersion("asset:"+assetID, fp, func(v *versionState) int {
			v.Assets[assetID]++
			return v.Assets[assetID]
		})
		evErr = s.appendEvidence(s.workspaceIDFor(ws), model.EvidenceProfileChange, assetID, map[string]any{
			"field":  "use",
			"use":    string(u),
			"reason": updatedUse.Reason,
		})
		return nil
	})
	if notFound {
		writeError(w, http.StatusNotFound, "not_found", "asset not found")
		return
	}
	if errors.Is(lockErr, model.ErrConflict) {
		writeConflict(w, "asset use was modified concurrently", expected, curVer, []string{"use"}, conflictCur)
		return
	}
	if lockErr != nil {
		writeError(w, http.StatusInternalServerError, "write_error", lockErr.Error())
		return
	}
	s.invalidateCache()
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, newVer))
	writeJSON(w, http.StatusOK, addEvidenceResult(map[string]any{
		"asset_id": assetID,
		"use":      updatedUse.Use,
		"reason":   updatedUse.Reason,
		"version":  newVer,
	}, evErr))
}

func (s *Server) handlePlan(w http.ResponseWriter, r *http.Request) {
	snap, err := s.loadSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "workspace_error", err.Error())
		return
	}
	steps := make([]map[string]any, 0, len(snap.planRes.Plan.Steps))
	for _, st := range snap.planRes.Plan.Steps {
		meta := snap.planRes.StepMeta[st.ID]
		steps = append(steps, map[string]any{
			"id":                   st.ID,
			"title":                st.Title,
			"recipe":               st.Recipe,
			"assets":               st.Assets,
			"wave":                 st.Wave,
			"band":                 st.Band,
			"slack":                st.Slack,
			"effort":               st.Effort,
			"gate":                 st.Gate,
			"depends_on":           st.DependsOn,
			"owner":                st.Owner,
			"due":                  st.Due,
			"notes":                st.Notes,
			"state":                st.State,
			"version":              st.Version,
			"system":               meta.System,
			"tier":                 meta.Tier,
			"lane":                 meta.Lane,
			"honest_outcome":       meta.HonestOutcome,
			"operational_deadline": meta.OperationalDeadline,
			"self_approved":        meta.SelfApproved,
			"flags":                meta.Flags,
			"rationale_en":         meta.RationaleEN,
			"rationale_tr":         meta.RationaleTR,
			"not_current":          snap.notCurrent[st.ID],
		})
	}
	deadlines := operationalLane(snap.riskRep.Deadlines)
	profileMarkers := make([]map[string]any, 0)
	for _, pid := range snap.ws.Workspace.Profiles {
		if pe, ok := s.kb.Profile(pid); ok {
			profileMarkers = append(profileMarkers, map[string]any{
				"id":                pe.ID,
				"name":              pe.Name,
				"binding":           pe.Binding,
				"binding_status":    pe.BindingStatus,
				"planning_year_kex": pe.PlanningYearKEX,
				"planning_year_sig": pe.PlanningYearSig,
			})
		}
	}
	systemNames := make(map[string]string, len(snap.ws.Systems))
	for _, sys := range snap.ws.Systems {
		systemNames[sys.ID] = sys.Name
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"system_names":     systemNames,
		"as_of":            snap.planRes.AsOf,
		"path":             snap.planRes.Path,
		"profiles":         snap.planRes.Profiles,
		"profile_markers":  profileMarkers,
		"deadlines":        deadlines,
		"steps":            steps,
		"vendor_alerts":    snap.planRes.VendorAlerts,
		"exception_alerts": snap.planRes.ExceptionAlerts,
		"approval_flags":   snap.planRes.ApprovalFlags,
		"has_inventory":    snap.hasInv,
		"plan_saved":       snap.hasPlan,
		"disclaimer_en":    snap.planRes.DisclaimerEN,
		"disclaimer_tr":    snap.planRes.DisclaimerTR,
	})
}

func (s *Server) handleStepGet(w http.ResponseWriter, r *http.Request, stepID string) {
	if err := model.ValidateSlug("step_id", stepID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	snap, err := s.loadSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "workspace_error", err.Error())
		return
	}
	var found *model.Step
	for i := range snap.planRes.Plan.Steps {
		if snap.planRes.Plan.Steps[i].ID == stepID {
			st := snap.planRes.Plan.Steps[i]
			found = &st
			break
		}
	}
	if found == nil {
		writeError(w, http.StatusNotFound, "not_found", "step not found")
		return
	}

	meta := snap.planRes.StepMeta[stepID]
	linkedAssets := make([]map[string]any, 0, len(found.Assets))
	for _, aid := range found.Assets {
		a, inInventory := snap.assetByID[aid]
		ri, rated := snap.riskByAsset[aid]
		if rated {
			a.Use, a.Classical = ri.Use, ri.Classical
		}
		linkedAssets = append(linkedAssets, map[string]any{
			"id":              aid,
			"system":          a.System,
			"kind":            a.Kind,
			"use":             a.Use,
			"algorithm_name":  a.Algorithm.Name,
			"classical":       a.Classical,
			"quantum":         a.Quantum,
			"posture":         a.Posture,
			"clock":           ri.Clock,
			"band":            ri.Band,
			"slack_years":     ri.SlackYears,
			"remaining_years": ri.RemainingYears,
			"retention_years": ri.RetentionYears,
			"migration_years": ri.MigrationYears,
			"driving_profile": ri.DrivingProfile,
			"driving_q_date":  ri.DrivingQDate,
			"assumed":         ri.Assumed,
			"assumed_fields":  ri.AssumedFields,
			"rationale_en":    ri.RationaleEN,
			"rationale_tr":    ri.RationaleTR,
			"file":            a.Locator.File,
			"line":            a.Locator.Line,
			"host":            a.Locator.Host,
			"in_inventory":    inInventory,
		})
	}

	// Read-only patch previews strictly within .lockshift/patches/<stepID>/ (NO apply endpoint!).
	// A file that exists but cannot be shown is reported, so it does not look like "no patch yet".
	readErrors := map[string]string{}
	readPatchFile := func(field, name string) string {
		b, err := readInside(s.lockshiftDir, "patches/"+stepID+"/"+name, maxPatchPreviewBytes)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				readErrors[field] = sanitizeText(err.Error())
			}
			return ""
		}
		return sanitizePatchText(string(b))
	}
	forwardPatch := readPatchFile("forward_patch", "forward.patch")
	backPatch := readPatchFile("back_patch", "back.patch")
	patchReadme := readPatchFile("patch_readme", "README.md")

	var rehearsal any
	if reh, err := s.rehearsalOf(stepID); err != nil {
		readErrors["rehearsal"] = sanitizeText(err.Error())
	} else if reh != nil {
		rehearsal = reh
	}

	// Proof/approval evidence entries for this step.
	stepEvents := make([]evidence.Record, 0)
	recs, err := s.readEvidence()
	if err != nil {
		readErrors["events"] = sanitizeText(err.Error())
	}
	for _, rec := range recs {
		if rec.Subject == stepID {
			stepEvents = append(stepEvents, rec)
		}
	}

	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, found.Version))
	writeJSON(w, http.StatusOK, map[string]any{
		"step":              found,
		"meta":              meta,
		"assets":            linkedAssets,
		"rehearsal":         rehearsal,
		"forward_patch":     forwardPatch,
		"back_patch":        backPatch,
		"patch_readme":      patchReadme,
		"cli_fix":           fmt.Sprintf("lockshift fix %s --stage allow", found.ID),
		"cli_rehearse":      fmt.Sprintf("lockshift rehearse %s --stage allow", found.ID),
		"cli_apply":         fmt.Sprintf("lockshift apply %s --dry-run && lockshift apply %s", found.ID, found.ID),
		"cli_back":          fmt.Sprintf("lockshift back %s --rehearse", found.ID),
		"cli_prove":         fmt.Sprintf("lockshift prove %s --expect post", found.ID),
		"events":            stepEvents,
		"read_errors":       readErrors,
		"not_current":       snap.notCurrent[stepID],
		"read_only_note_en": "Read-only preview. Lockshift never applies patches from the browser — run the CLI commands on a clean git tree.",
		"read_only_note_tr": "Salt okunur önizleme. Lockshift tarayıcıdan yama uygulamaz — CLI komutlarını temiz bir git çalışma ağacında çalıştırın.",
	})
}

func (s *Server) handleStepPatch(w http.ResponseWriter, r *http.Request, stepID string) {
	if err := model.ValidateSlug("step_id", stepID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	var body struct {
		Owner           *string `json:"owner"`
		Due             *string `json:"due"`
		Notes           *string `json:"notes"`
		ExpectedVersion *int    `json:"expected_version"`
	}
	if code, msg := decodeJSONStrict(w, r, &body); code != 0 {
		writeError(w, code, "bad_request", msg)
		return
	}
	expected, provided, err := parseExpectedVersion(r, body.ExpectedVersion)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_version", err.Error())
		return
	}
	if !provided {
		writeError(w, http.StatusPreconditionRequired, "precondition_required", "If-Match header or expected_version is required")
		return
	}
	if body.Due != nil && strings.TrimSpace(*body.Due) != "" {
		if _, err := time.Parse("2006-01-02", strings.TrimSpace(*body.Due)); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_due", "due must be YYYY-MM-DD")
			return
		}
	}

	var updated model.Step
	var conflictCur model.Step
	var changedFields []string
	var notFound bool

	lockErr := withWorkspaceLock(s.lockshiftDir, func() error {
		cur, file, err := s.openStep(stepID)
		if err != nil || cur == nil {
			notFound = cur == nil
			return err
		}
		if cur.Version != expected {
			conflictCur = *cur
			if body.Owner != nil && *body.Owner != cur.Owner {
				changedFields = append(changedFields, "owner")
			}
			if body.Due != nil && *body.Due != cur.Due {
				changedFields = append(changedFields, "due")
			}
			if body.Notes != nil && *body.Notes != cur.Notes {
				changedFields = append(changedFields, "notes")
			}
			if len(changedFields) == 0 {
				changedFields = []string{"version"}
			}
			return model.ErrConflict
		}

		if body.Owner != nil {
			cur.Owner = strings.TrimSpace(*body.Owner)
		}
		if body.Due != nil {
			cur.Due = strings.TrimSpace(*body.Due)
		}
		if body.Notes != nil {
			cur.Notes = *body.Notes
		}
		cur.Version++
		updated = *cur
		return s.saveStep(file, *cur)
	})
	if notFound {
		writeError(w, http.StatusNotFound, "not_found", "step not found")
		return
	}
	if errors.Is(lockErr, model.ErrConflict) {
		writeConflict(w, "step was modified concurrently; reload latest before saving", expected, conflictCur.Version, changedFields, conflictCur)
		return
	}
	if lockErr != nil {
		writeError(w, http.StatusInternalServerError, "write_error", lockErr.Error())
		return
	}
	s.invalidateCache()
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, updated.Version))
	writeJSON(w, http.StatusOK, map[string]any{"step": updated})
}

// openStep returns the step as the dashboard shows it (nil when unknown) and plan.yaml ready to
// take the edited step. The step may be computed only, because it was found after the last
// `lockshift plan`; saveStep then adds it to the file.
func (s *Server) openStep(stepID string) (*model.Step, *yamlEdit, error) {
	s.invalidateCache()
	file, err := openYAMLEdit(filepath.Join(s.lockshiftDir, "plan.yaml"))
	if err != nil {
		return nil, nil, err
	}
	snap, err := s.loadSnapshot()
	if err != nil {
		return nil, nil, err
	}
	if file.raw == nil {
		if err := errors.Join(
			yamlSet(file.top, "schema_version", model.SchemaVersion),
			yamlSet(file.top, "steps", snap.planRes.Plan.Steps)); err != nil {
			return nil, nil, err
		}
	}
	for _, st := range snap.planRes.Plan.Steps {
		if st.ID == stepID {
			return &st, file, nil
		}
	}
	return nil, nil, nil
}

// saveStep writes the fields a person can edit, and the version, of one step.
func (s *Server) saveStep(file *yamlEdit, st model.Step) error {
	if yamlRecord(file.top, "steps", "id", st.ID) == nil {
		if err := yamlAppend(file.top, "steps", st); err != nil {
			return err
		}
	}
	rec := yamlRecord(file.top, "steps", "id", st.ID)
	if rec == nil {
		return fmt.Errorf("plan.yaml: step %s could not be added", st.ID)
	}
	for _, f := range []struct{ key, val string }{{"owner", st.Owner}, {"due", st.Due}, {"notes", st.Notes}} {
		old := yamlGet(rec, f.key)
		if (old == nil && f.val == "") || (old != nil && old.Kind == yaml.ScalarNode && old.Value == f.val) {
			continue
		}
		if err := yamlSet(rec, f.key, f.val); err != nil {
			return err
		}
	}
	if err := yamlSet(rec, "version", st.Version); err != nil {
		return err
	}
	s.fileMu.Lock()
	defer s.fileMu.Unlock()
	return file.save(checkPlanYAML)
}

func (s *Server) handleStepApprove(w http.ResponseWriter, r *http.Request, stepID string) {
	if err := model.ValidateSlug("step_id", stepID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	var body struct {
		Actor           string `json:"actor"`
		Reason          string `json:"reason"`
		ExpectedVersion *int   `json:"expected_version"`
	}
	if code, msg := decodeJSONStrict(w, r, &body); code != 0 {
		writeError(w, code, "bad_request", msg)
		return
	}
	actor := strings.TrimSpace(body.Actor)
	if actor == "" {
		writeError(w, http.StatusBadRequest, "missing_actor", "actor is required")
		return
	}
	expected, provided, err := parseExpectedVersion(r, body.ExpectedVersion)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_version", err.Error())
		return
	}
	if !provided {
		writeError(w, http.StatusPreconditionRequired, "precondition_required", "If-Match header or expected_version is required")
		return
	}

	var updated model.Step
	var conflictCur model.Step
	var rec evidence.Record
	var hash string
	var notFound bool

	lockErr := withWorkspaceLock(s.lockshiftDir, func() error {
		cur, file, err := s.openStep(stepID)
		if err != nil || cur == nil {
			notFound = cur == nil
			return err
		}
		if cur.Version != expected {
			conflictCur = *cur
			return model.ErrConflict
		}
		snap, err := s.loadSnapshot()
		if err != nil {
			return err
		}
		// The record comes first: an approval that is not in the log must not touch the plan.
		rec, hash, err = evidence.Append(s.evidencePath(), evidence.AppendInput{
			WorkspaceID: s.workspaceIDFor(snap.ws),
			Actor:       actor,
			ActorKind:   model.ActorDashboardUnverified,
			Type:        model.EvidenceApproval,
			Subject:     stepID,
			Facts: map[string]any{
				"reason": strings.TrimSpace(body.Reason),
				"source": "dashboard",
				"note":   "recorded via local dashboard (unverified actor; CLI/PR approval required for high-assurance gates)",
			},
		}, s.clock)
		if err != nil {
			return err
		}
		cur.Version++
		updated = *cur
		if err := s.saveStep(file, *cur); err != nil {
			return fmt.Errorf("the approval was recorded, but plan.yaml could not be updated: %w", err)
		}
		return nil
	})
	if notFound {
		writeError(w, http.StatusNotFound, "not_found", "step not found")
		return
	}
	if errors.Is(lockErr, model.ErrConflict) {
		writeConflict(w, "step version changed before approval was recorded", expected, conflictCur.Version, []string{"version"}, conflictCur)
		return
	}
	if lockErr != nil {
		writeError(w, http.StatusInternalServerError, "write_error", lockErr.Error())
		return
	}
	s.invalidateCache()
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, updated.Version))
	writeJSON(w, http.StatusOK, map[string]any{
		"step":     updated,
		"evidence": rec,
		"hash":     hash,
	})
}

func (s *Server) handleExceptionsGet(w http.ResponseWriter, r *http.Request) {
	snap, err := s.loadSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "workspace_error", err.Error())
		return
	}
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, snap.versions.Exceptions))
	writeJSON(w, http.StatusOK, map[string]any{
		"version":    snap.versions.Exceptions,
		"exceptions": snap.exc.Exceptions,
		"alerts":     snap.planRes.ExceptionAlerts,
	})
}

// exceptionEndProblem checks the last valid day of a new exception against the caps of spec/11 §2.
func exceptionEndProblem(until string, now time.Time, broken bool) string {
	end, err := time.Parse("2006-01-02", until)
	if err != nil {
		return "until must be YYYY-MM-DD"
	}
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	switch {
	case end.Before(today):
		return "until is in the past"
	case broken && end.After(today.AddDate(0, 0, 90)):
		return "an exception for a classically broken asset can run for at most 90 days"
	case end.After(today.AddDate(1, 0, 0)):
		return "an exception can run for at most one year"
	}
	return ""
}

func (s *Server) handleExceptionsPost(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID                  string `json:"id"`
		AssetID             string `json:"asset_id"`
		System              string `json:"system"`
		Owner               string `json:"owner"`
		RuleID              string `json:"rule_id"`
		Reason              string `json:"reason"`
		ApprovedBy          string `json:"approved_by"`
		Until               string `json:"until"`
		CompensatingControl string `json:"compensating_control"`
		ExpectedVersion     *int   `json:"expected_version"`
	}
	if code, msg := decodeJSONStrict(w, r, &body); code != 0 {
		writeError(w, code, "bad_request", msg)
		return
	}
	expected, provided, err := parseExpectedVersion(r, body.ExpectedVersion)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_version", err.Error())
		return
	}
	if !provided {
		writeError(w, http.StatusPreconditionRequired, "precondition_required", "If-Match header or expected_version is required")
		return
	}
	if err := model.ValidateSlug("id", body.ID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	if err := model.ValidateSlug("system", body.System); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_system", err.Error())
		return
	}
	if strings.TrimSpace(body.Reason) == "" || strings.TrimSpace(body.ApprovedBy) == "" {
		writeError(w, http.StatusBadRequest, "missing_fields", "reason and approved_by are required")
		return
	}
	snap, err := s.loadSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "workspace_error", err.Error())
		return
	}
	body.AssetID = strings.TrimSpace(body.AssetID)
	if body.AssetID == "" {
		writeError(w, http.StatusBadRequest, "missing_fields", "asset_id is required: an exception covers one asset")
		return
	}
	if _, ok := snap.assetByID[body.AssetID]; !ok && snap.hasInv {
		writeError(w, http.StatusBadRequest, "unknown_asset", "asset_id is not in the inventory, so the exception would cover nothing")
		return
	}
	if msg := exceptionEndProblem(strings.TrimSpace(body.Until), s.now(), snap.riskByAsset[body.AssetID].Lane == risk.LaneBrokenToday); msg != "" {
		writeError(w, http.StatusBadRequest, "invalid_until", msg)
		return
	}

	var ex model.Exception
	var newVer, curVer int
	var dup bool
	var evErr error
	lockErr := withWorkspaceLock(s.lockshiftDir, func() error {
		file, err := openYAMLEdit(filepath.Join(s.lockshiftDir, "exceptions.yaml"))
		if err != nil {
			return err
		}
		ef := &model.ExceptionsFile{}
		if file.raw == nil {
			err = yamlSet(file.top, "schema_version", model.SchemaVersion)
		} else if ef, _, err = model.ParseExceptionsBytes(file.raw); err != nil {
			err = fmt.Errorf("exceptions.yaml: %w", err)
		}
		if err != nil {
			return err
		}
		curVer = s.syncVersions(nil, nil, ef).Exceptions
		if curVer != expected {
			return model.ErrConflict
		}
		for _, existing := range ef.Exceptions {
			if existing.ID == body.ID {
				dup = true
				return nil
			}
		}
		ex = model.Exception{
			ID:                  body.ID,
			AssetID:             body.AssetID,
			System:              body.System,
			Owner:               strings.TrimSpace(body.Owner),
			RuleID:              strings.TrimSpace(body.RuleID),
			Reason:              strings.TrimSpace(body.Reason),
			ApprovedBy:          strings.TrimSpace(body.ApprovedBy),
			ApprovedAt:          s.now().Format("2006-01-02"),
			Until:               strings.TrimSpace(body.Until),
			SelfApproved:        strings.EqualFold(strings.TrimSpace(body.Owner), strings.TrimSpace(body.ApprovedBy)) && strings.TrimSpace(body.Owner) != "",
			ApprovalRef:         "dashboard-unverified",
			State:               model.ExceptionActive,
			CompensatingControl: strings.TrimSpace(body.CompensatingControl),
		}
		if err := yamlAppend(file.top, "exceptions", ex); err != nil {
			return err
		}
		s.fileMu.Lock()
		defer s.fileMu.Unlock()
		if err := file.save(checkExceptionsYAML); err != nil {
			return err
		}
		saved, _, err := model.LoadExceptionsDoc(file.path)
		if err != nil {
			return err
		}
		newVer = s.commitVersion("exceptions", exceptionsFingerprint(saved), func(v *versionState) int {
			v.Exceptions++
			return v.Exceptions
		})
		evErr = s.appendEvidence(s.workspaceIDFor(snap.ws), model.EvidenceException, ex.ID, map[string]any{
			"asset_id":    ex.AssetID,
			"until":       ex.Until,
			"approved_by": ex.ApprovedBy,
			"reason":      ex.Reason,
		})
		return nil
	})
	if dup {
		writeError(w, http.StatusConflict, "duplicate_id", "exception id already exists")
		return
	}
	if errors.Is(lockErr, model.ErrConflict) {
		writeConflict(w, "exceptions list was modified concurrently", expected, curVer, []string{"exceptions"}, nil)
		return
	}
	if lockErr != nil {
		writeError(w, http.StatusInternalServerError, "write_error", lockErr.Error())
		return
	}
	s.invalidateCache()
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, newVer))
	writeJSON(w, http.StatusCreated, addEvidenceResult(map[string]any{
		"exception": ex,
		"version":   newVer,
	}, evErr))
}

func (s *Server) handleVendorsGet(w http.ResponseWriter, r *http.Request) {
	snap, err := s.loadSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "workspace_error", err.Error())
		return
	}
	asOf := snap.riskRep.AsOf
	out := make([]map[string]any, 0, len(snap.ws.Vendors))
	for _, v := range snap.ws.Vendors {
		overdue := report.VendorOverdue(v, asOf) || strings.EqualFold(strings.TrimSpace(v.Status), "overdue")
		qEN := report.RenderVendorQuestionnaire(report.VendorQuestionnaireParams{
			VendorName:    v.Name,
			ProductName:   v.Product,
			VendorContact: v.Contact,
			SystemName:    snap.ws.Workspace.Name,
			DueDate:       v.Due,
			CompanyName:   snap.ws.Workspace.Name,
			Lang:          "en",
		})
		qTR := report.RenderVendorQuestionnaire(report.VendorQuestionnaireParams{
			VendorName:    v.Name,
			ProductName:   v.Product,
			VendorContact: v.Contact,
			SystemName:    snap.ws.Workspace.Name,
			DueDate:       v.Due,
			CompanyName:   snap.ws.Workspace.Name,
			Lang:          "tr",
		})
		out = append(out, map[string]any{
			"vendor":           v,
			"version":          snap.versions.Vendors[v.ID],
			"overdue":          overdue,
			"questionnaire_en": qEN,
			"questionnaire_tr": qTR,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"as_of":   asOf,
		"vendors": out,
	})
}

func (s *Server) handleVendorPatch(w http.ResponseWriter, r *http.Request, vendorID string) {
	if err := model.ValidateSlug("vendor_id", vendorID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	var body struct {
		Status          *string `json:"status"`
		Answer          *string `json:"answer"`
		Due             *string `json:"due"`
		AskedAt         *string `json:"asked_at"`
		Contact         *string `json:"contact"`
		Evidence        *string `json:"evidence"`
		ExpectedVersion *int    `json:"expected_version"`
	}
	if code, msg := decodeJSONStrict(w, r, &body); code != 0 {
		writeError(w, code, "bad_request", msg)
		return
	}
	expected, provided, err := parseExpectedVersion(r, body.ExpectedVersion)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_version", err.Error())
		return
	}
	if !provided {
		writeError(w, http.StatusPreconditionRequired, "precondition_required", "If-Match header or expected_version is required")
		return
	}

	for name, v := range map[string]*string{"due": body.Due, "asked_at": body.AskedAt} {
		if v == nil || strings.TrimSpace(*v) == "" {
			continue
		}
		if _, err := time.Parse("2006-01-02", strings.TrimSpace(*v)); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_"+name, name+" must be YYYY-MM-DD")
			return
		}
	}

	var updated model.Vendor
	var newVer, curVer int
	var notFound bool
	var evErr error
	lockErr := withWorkspaceLock(s.lockshiftDir, func() error {
		ws, file, err := s.openWorkspace()
		if err != nil {
			return err
		}
		idx := -1
		for i := range ws.Vendors {
			if ws.Vendors[i].ID == vendorID {
				idx = i
				break
			}
		}
		if idx < 0 {
			notFound = true
			return nil
		}
		curVer = s.syncVersions(ws, nil, nil).Vendors[vendorID]
		if curVer != expected {
			updated = ws.Vendors[idx]
			return model.ErrConflict
		}
		rec := yamlRecord(file.top, "vendors", "id", vendorID)
		if rec == nil {
			return errors.New("workspace.yaml: vendor record not found")
		}
		for _, f := range []struct {
			key  string
			val  *string
			trim bool
		}{
			{"status", body.Status, true}, {"answer", body.Answer, false}, {"due", body.Due, true},
			{"asked_at", body.AskedAt, true}, {"contact", body.Contact, true}, {"evidence", body.Evidence, true},
		} {
			if f.val == nil {
				continue
			}
			val := *f.val
			if f.trim {
				val = strings.TrimSpace(val)
			}
			if err := yamlSet(rec, f.key, val); err != nil {
				return err
			}
		}

		s.fileMu.Lock()
		defer s.fileMu.Unlock()
		if err := file.save(checkWorkspaceYAML); err != nil {
			return err
		}
		saved, _, err := model.LoadWorkspaceDoc(file.path)
		if err != nil {
			return err
		}
		updated = saved.Vendors[idx]
		newVer = s.commitVersion("vendor:"+vendorID, fingerprint(updated), func(v *versionState) int {
			v.Vendors[vendorID]++
			return v.Vendors[vendorID]
		})
		evErr = s.appendEvidence(s.workspaceIDFor(ws), model.EvidenceVendorAnswer, vendorID, map[string]any{
			"status": updated.Status,
			"answer": updated.Answer,
		})
		return nil
	})
	if notFound {
		writeError(w, http.StatusNotFound, "not_found", "vendor not found")
		return
	}
	if errors.Is(lockErr, model.ErrConflict) {
		writeConflict(w, "vendor record was modified concurrently", expected, curVer, []string{"answer", "status"}, updated)
		return
	}
	if lockErr != nil {
		writeError(w, http.StatusInternalServerError, "write_error", lockErr.Error())
		return
	}
	s.invalidateCache()
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, newVer))
	writeJSON(w, http.StatusOK, addEvidenceResult(map[string]any{
		"vendor":  updated,
		"version": newVer,
	}, evErr))
}

func (s *Server) handleEvidenceGet(w http.ResponseWriter, r *http.Request) {
	logPath := filepath.Join(s.lockshiftDir, "evidence.jsonl")
	typeFilter := strings.TrimSpace(r.URL.Query().Get("type"))
	limit := 200
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 1000 {
		limit = v
	}

	recs, err := s.readEvidence()
	if err != nil {
		ver := evidence.Verify(logPath, evidence.VerifyOptions{Clock: s.clock})
		writeJSON(w, http.StatusOK, map[string]any{
			"verification": ver,
			"entries":      []evidence.Record{},
			"total":        0,
			"read_error":   sanitizeText(err.Error()),
		})
		return
	}

	detachedSigPresent := false
	detachedSigUnverified := false
	sigPath := evidence.DefaultSigPath(logPath)
	if _, err := os.Lstat(sigPath); err == nil {
		detachedSigPresent = true
	}

	ver := evidence.Verify(logPath, evidence.VerifyOptions{Clock: s.clock})
	if _, err := os.Stat(logPath); errors.Is(err, os.ErrNotExist) {
		ver = evidence.VerifyResult{
			Valid:           true,
			SignatureSource: "none",
			Limitation:      evidence.LimitationNotice(""),
		}
	} else if !ver.Valid && detachedSigPresent && strings.Contains(ver.Error, "detached signature present but no pinned public key was provided") {
		// Verify the hash-chain itself separately so an intact chain with an unpinned
		// detached signature file is shown honestly instead of an opaque failure.
		chainVer := evidence.Verify(logPath, evidence.VerifyOptions{Clock: s.clock, DisableAutoSig: true})
		if chainVer.Valid {
			detachedSigUnverified = true
			ver = chainVer
			ver.SignatureSource = "detached-unverified"
			ver.Notes = append(ver.Notes, "Detached signature file present; run `lockshift evidence verify --pubkey <pub.json> --require-signed` to verify the dual signature cryptographically.")
		}
	}

	filtered := make([]evidence.Record, 0, len(recs))
	for i := len(recs) - 1; i >= 0; i-- {
		if typeFilter != "" && string(recs[i].Type) != typeFilter {
			continue
		}
		filtered = append(filtered, recs[i])
		if len(filtered) >= limit {
			break
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"verification":            ver,
		"detached_sig_present":    detachedSigPresent,
		"detached_sig_unverified": detachedSigUnverified,
		"total":                   len(recs),
		"entries":                 filtered,
	})
}

func (s *Server) handleKnowledgeGet(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	fresh := s.kb.FreshnessCheck(s.now())

	type kbItem struct {
		ID         string `json:"id"`
		Category   string `json:"category"`
		TitleEN    string `json:"title_en"`
		TitleTR    string `json:"title_tr"`
		SummaryEN  string `json:"summary_en"`
		SummaryTR  string `json:"summary_tr"`
		Checked    string `json:"checked"`
		Confidence string `json:"confidence"`
		SourceURL  string `json:"source_url"`
		Status     string `json:"status,omitempty"`
	}

	glossary := []kbItem{
		{
			ID:         "read-later",
			Category:   "glossary",
			TitleEN:    "Steal-now, read-later (HNDL)",
			TitleTR:    "Şimdi-kaydet, sonra-çöz (HNDL)",
			SummaryEN:  "Encrypted traffic or backups copied today could be stored and decrypted years later once a capable quantum computer exists. Use S + M > Q - today to prioritize confidentiality locks.",
			SummaryTR:  "Bugün kopyalanan şifreli trafik veya yedekler, yeterli bir kuantum bilgisayar ortaya çıktığında yıllar sonra çözülebilir. Gizlilik kilitlerini önceliklendirmek için S + M > Q - bugün hesabı kullanılır.",
			Checked:    s.kb.Meta.CheckedDate,
			Confidence: string(kb.ConfStandardDerived),
			SourceURL:  "https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf",
		},
		{
			ID:         "forge-later",
			Category:   "glossary",
			TitleEN:    "Forge-later (signatures & certs)",
			TitleTR:    "Sonra-taklit-et (imzalar ve sertifikalar)",
			SummaryEN:  "Signatures cannot be retroactively forged today, but long-lived devices, roots of trust, and firmware updates need early planning using V + M > Q - today.",
			SummaryTR:  "İmzalar bugün geriye dönük taklit edilemez; ancak uzun ömürlü cihazlar, güven kökleri ve ürün yazılımları için V + M > Q - bugün hesabıyla erken planlama gerekir.",
			Checked:    s.kb.Meta.CheckedDate,
			Confidence: string(kb.ConfStandardDerived),
			SourceURL:  "https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf",
		},
		{
			ID:         "hybrid",
			Category:   "glossary",
			TitleEN:    "Hybrid key exchange (X25519MLKEM768)",
			TitleTR:    "Hibrit anahtar değişimi (X25519MLKEM768)",
			SummaryEN:  "Combines a classical algorithm (X25519) with a standardized post-quantum KEM (ML-KEM-768) so traffic stays protected as long as at least one holds.",
			SummaryTR:  "Klasik bir algoritma (X25519) ile standartlaştırılmış kuantum sonrası bir KEM'i (ML-KEM-768) birleştirir; ikisinden en az biri güvenli kaldığı sürece trafik korunur.",
			Checked:    s.kb.Meta.CheckedDate,
			Confidence: string(kb.ConfOfficial),
			SourceURL:  "https://csrc.nist.gov/pubs/fips/203/final",
		},
		{
			ID:         "classical-warned",
			Category:   "glossary",
			TitleEN:    "classical: warned (precautionary advice)",
			TitleTR:    "classical: warned (ihtiyati tavsiye)",
			SummaryEN:  "Government cyber agencies advised moving some 256-bit curves toward stronger sizes as a precaution. No practical public attack exists; RSA-2048 and P-256 are not publicly known to be broken today.",
			SummaryTR:  "Bazı devlet siber güvenlik kurumları 256-bit eğrilerden daha güçlü boyutlara geçişi ihtiyat amaçlı önermiştir. Bilinen pratik bir saldırı yoktur; RSA-2048 ve P-256 bugün kırılmış değildir.",
			Checked:    s.kb.Meta.CheckedDate,
			Confidence: string(kb.ConfOfficial),
			SourceURL:  "https://www.bsi.bund.de/",
		},
		{
			ID:         "tr-advisory",
			Category:   "glossary",
			TitleEN:    "Turkey profile (tr-advisory)",
			TitleTR:    "Türkiye profili (tr-advisory)",
			SummaryEN:  "Advisory only — no official binding PQC deadline text found as of 2026-12-26. Always pairs with a planning profile such as baseline-nist to supply numeric Mosca dates.",
			SummaryTR:  "Yalnızca tavsiye niteliğindedir — 2026-12-26 itibarıyla resmî bağlayıcı PQC son tarih metni bulunamadı. Sayısal Mosca tarihleri için her zaman baseline-nist gibi bir planlama profiliyle eşleştirilir.",
			Checked:    s.kb.Meta.CheckedDate,
			Confidence: string(kb.ConfOfficial),
			SourceURL:  "https://www.usom.gov.tr/",
		},
	}

	items := make([]kbItem, 0, len(glossary)+len(s.kb.Algorithms)+len(s.kb.Profiles)+len(s.kb.Deadlines))
	items = append(items, glossary...)

	for _, a := range s.kb.Algorithms {
		srcURL, conf, chk := "", string(kb.ConfUnverified), a.Checked
		if len(a.Sources) > 0 {
			srcURL = safeHTTPS(a.Sources[0].URL)
			conf = string(a.Sources[0].Confidence)
			if chk == "" {
				chk = a.Sources[0].Checked
			}
		}
		summary := fmt.Sprintf("Family %s · Quantum: %s · Classical: %s · Standard: %s", a.Family, a.Quantum, a.Classical, a.Standard)
		items = append(items, kbItem{
			ID:         a.ID,
			Category:   "algorithm",
			TitleEN:    a.Name,
			TitleTR:    a.Name,
			SummaryEN:  summary,
			SummaryTR:  fmt.Sprintf("Aile %s · Kuantum: %s · Klasik: %s · Standart: %s", a.Family, a.Quantum, a.Classical, a.Standard),
			Checked:    chk,
			Confidence: conf,
			SourceURL:  srcURL,
			Status:     a.Status,
		})
	}

	for _, p := range s.kb.Profiles {
		srcURL, conf, chk := "", string(kb.ConfUnverified), p.Checked
		if len(p.Sources) > 0 {
			srcURL = safeHTTPS(p.Sources[0].URL)
			conf = string(p.Sources[0].Confidence)
			if chk == "" {
				chk = p.Sources[0].Checked
			}
		}
		kexY, sigY := "null", "null"
		if p.PlanningYearKEX != nil {
			kexY = strconv.Itoa(*p.PlanningYearKEX)
		}
		if p.PlanningYearSig != nil {
			sigY = strconv.Itoa(*p.PlanningYearSig)
		}
		items = append(items, kbItem{
			ID:         p.ID,
			Category:   "profile",
			TitleEN:    fmt.Sprintf("%s (%s)", p.Name, p.ID),
			TitleTR:    fmt.Sprintf("%s (%s)", p.Name, p.ID),
			SummaryEN:  fmt.Sprintf("Jurisdiction: %s · Status: %s · KEX year: %s · Sig year: %s. %s", p.Jurisdiction, p.BindingStatus, kexY, sigY, p.Notes),
			SummaryTR:  fmt.Sprintf("Yetki alanı: %s · Durum: %s · KEX yılı: %s · İmza yılı: %s. %s", p.Jurisdiction, p.BindingStatus, kexY, sigY, p.Notes),
			Checked:    chk,
			Confidence: conf,
			SourceURL:  srcURL,
			Status:     p.BindingStatus,
		})
	}

	for _, d := range s.kb.Deadlines {
		srcURL, conf, chk := "", string(kb.ConfUnverified), d.Checked
		if len(d.Sources) > 0 {
			srcURL = safeHTTPS(d.Sources[0].URL)
			conf = string(d.Sources[0].Confidence)
			if chk == "" {
				chk = d.Sources[0].Checked
			}
		}
		items = append(items, kbItem{
			ID:         d.ID,
			Category:   "deadline",
			TitleEN:    fmt.Sprintf("%s — %s (%s)", d.Date, d.Vendor, d.Scope),
			TitleTR:    fmt.Sprintf("%s — %s (%s)", d.Date, d.Vendor, d.Scope),
			SummaryEN:  d.Action,
			SummaryTR:  d.Action,
			Checked:    chk,
			Confidence: conf,
			SourceURL:  srcURL,
			Status:     d.Status,
		})
	}

	filtered := items
	if q != "" {
		filtered = make([]kbItem, 0)
		for _, it := range items {
			hay := strings.ToLower(it.ID + " " + it.Category + " " + it.TitleEN + " " + it.TitleTR + " " + it.SummaryEN + " " + it.SummaryTR + " " + it.Confidence)
			if strings.Contains(hay, q) {
				filtered = append(filtered, it)
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"kb_date":     fresh.CheckedDate,
		"kb_age_days": fresh.AgeDays,
		"kb_stale":    fresh.Stale,
		"items":       filtered,
	})
}

func (s *Server) handleSettingsGet(w http.ResponseWriter, r *http.Request) {
	snap, err := s.loadSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "workspace_error", err.Error())
		return
	}
	profiles := make([]map[string]any, 0, len(s.kb.Profiles))
	for _, p := range s.kb.Profiles {
		profiles = append(profiles, map[string]any{
			"id":             p.ID,
			"name":           p.Name,
			"binding":        p.Binding,
			"binding_status": p.BindingStatus,
			"notes":          p.Notes,
		})
	}
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, snap.versions.Workspace))
	writeJSON(w, http.StatusOK, map[string]any{
		"version":            snap.versions.Workspace,
		"workspace":          snap.ws.Workspace,
		"data_classes":       snap.ws.DataClasses,
		"available_profiles": profiles,
		"lang":               s.defaultLang,
	})
}

func (s *Server) handleSettingsPatch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name            *string  `json:"name"`
		Path            *string  `json:"path"`
		Profiles        []string `json:"profiles"`
		Regions         []string `json:"regions"`
		SecretYears     *string  `json:"secret_years"`
		ExpectedVersion *int     `json:"expected_version"`
	}
	if code, msg := decodeJSONStrict(w, r, &body); code != 0 {
		writeError(w, code, "bad_request", msg)
		return
	}
	expected, provided, err := parseExpectedVersion(r, body.ExpectedVersion)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_version", err.Error())
		return
	}
	if !provided {
		writeError(w, http.StatusPreconditionRequired, "precondition_required", "If-Match header or expected_version is required")
		return
	}
	if body.Path != nil {
		switch model.PathKind(*body.Path) {
		case model.PathSolo, model.PathCommunity, model.PathCompany:
		case "unknown", "":
			p := string(model.PathSolo)
			body.Path = &p
		default:
			writeError(w, http.StatusBadRequest, "invalid_path", "path must be solo, community, or company")
			return
		}
	}
	for _, pid := range body.Profiles {
		if pid == "unknown" {
			continue
		}
		if _, ok := s.kb.Profile(pid); !ok {
			writeError(w, http.StatusBadRequest, "invalid_profile", fmt.Sprintf("unknown profile %q", pid))
			return
		}
	}

	secretFor, secretKnown := "", true
	if body.SecretYears != nil && strings.TrimSpace(*body.SecretYears) != "" {
		switch sec := strings.TrimSpace(*body.SecretYears); sec {
		case "unknown", "i-dont-know":
			secretFor, secretKnown = "10y", false
		case "<1", "1":
			secretFor = "1y"
		case "1-5", "2-5", "5":
			secretFor = "5y"
		case "5-10", "10":
			secretFor = "10y"
		case "10+", "15":
			secretFor = "15y"
		default:
			if !secretYearsRe.MatchString(sec) {
				writeError(w, http.StatusBadRequest, "invalid_secret_years", "secret_years must be a range from the form or a number of years such as 7y")
				return
			}
			secretFor = sec
		}
	}

	var updated model.WorkspaceMeta
	var newVer, curVer int
	var ambiguous bool
	var evErr error
	lockErr := withWorkspaceLock(s.lockshiftDir, func() error {
		ws, file, err := s.openWorkspace()
		if err != nil {
			return err
		}
		if file.raw == nil {
			curVer = s.syncVersions(s.defaultWorkspace(), nil, nil).Workspace
		} else {
			curVer = s.syncVersions(ws, nil, nil).Workspace
		}
		if curVer != expected {
			return model.ErrConflict
		}

		if sec := yamlGet(file.top, "workspace"); sec == nil || sec.Tag == "!!null" {
			ws.Workspace = s.newWorkspace().Workspace
			if err := yamlSet(file.top, "workspace", ws.Workspace); err != nil {
				return err
			}
		}
		meta := yamlGet(file.top, "workspace")
		set := func(m *yaml.Node, key string, v any) {
			if err == nil {
				err = yamlSet(m, key, v)
			}
		}
		if ws.Workspace.ID == "" {
			set(meta, "id", s.newWorkspace().Workspace.ID)
		}
		if body.Name != nil && strings.TrimSpace(*body.Name) != "" {
			set(meta, "name", strings.TrimSpace(*body.Name))
		}
		if body.Path != nil {
			set(meta, "path", *body.Path)
		}
		if len(body.Profiles) > 0 {
			cleaned := make([]string, 0, len(body.Profiles))
			for _, pid := range body.Profiles {
				if pid == "unknown" {
					pid = "baseline-nist"
				}
				cleaned = append(cleaned, pid)
			}
			set(meta, "profiles", cleaned)
		}
		if body.Regions != nil {
			set(meta, "regions", body.Regions)
		}
		if err == nil && secretFor != "" {
			ambiguous, err = setSecretFor(file.top, ws, secretFor, secretKnown)
		}
		if err != nil || ambiguous {
			return err
		}

		s.fileMu.Lock()
		defer s.fileMu.Unlock()
		if err := file.save(checkWorkspaceYAML); err != nil {
			return err
		}
		saved, _, err := model.LoadWorkspaceDoc(file.path)
		if err != nil {
			return err
		}
		updated = saved.Workspace
		newVer = s.commitVersion("settings", settingsFingerprint(saved), func(v *versionState) int {
			v.Workspace++
			return v.Workspace
		})
		facts := map[string]any{
			"path":     string(updated.Path),
			"profiles": updated.Profiles,
		}
		if secretFor != "" {
			facts["confidential_for"] = secretFor
			facts["confidential_for_assumed"] = !secretKnown
		}
		evErr = s.appendEvidence(s.workspaceIDFor(saved), model.EvidenceProfileChange, "workspace", facts)
		return nil
	})
	if ambiguous {
		writeError(w, http.StatusBadRequest, "ambiguous_secret_years", "this workspace has several data classes; set secret_for of the right one in .lockshift/workspace.yaml")
		return
	}
	if errors.Is(lockErr, model.ErrConflict) {
		writeConflict(w, "workspace settings were modified concurrently", expected, curVer, []string{"settings"}, nil)
		return
	}
	if lockErr != nil {
		writeError(w, http.StatusInternalServerError, "write_error", lockErr.Error())
		return
	}
	s.invalidateCache()
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, newVer))
	writeJSON(w, http.StatusOK, addEvidenceResult(map[string]any{
		"workspace": updated,
		"version":   newVer,
	}, evErr))
}

// setSecretFor stores the "how long must it stay secret" answer and makes sure that a system
// uses it; the risk engine only reads data classes that a system names. It reports ambiguous
// when the workspace has several classes and none is the default one.
func setSecretFor(top *yaml.Node, ws *model.Workspace, secretFor string, known bool) (ambiguous bool, err error) {
	classID := "default"
	var class *model.DataClass
	for i := range ws.DataClasses {
		if len(ws.DataClasses) == 1 || ws.DataClasses[i].ID == classID {
			class = &ws.DataClasses[i]
		}
	}
	switch {
	case class != nil:
		classID = class.ID
		// "I don't know" must not replace a period somebody has already decided.
		if known || strings.TrimSpace(class.SecretFor) == "" {
			rec := yamlRecord(top, "data_classes", "id", classID)
			if rec == nil {
				return false, errors.New("workspace.yaml: data class record not found")
			}
			if err := yamlSet(rec, "secret_for", secretFor); err != nil {
				return false, err
			}
		}
	case len(ws.DataClasses) > 0:
		return true, nil
	default:
		dc := model.DataClass{ID: classID, Name: "Default data class", SecretFor: secretFor}
		if !known {
			dc.Name = "Default data class (assumed)"
			dc.Examples = "assumed: conservative critical-tier fallback (10y) per spec/07-risk.md §6"
		}
		if err := yamlAppend(top, "data_classes", dc); err != nil {
			return false, err
		}
	}
	if len(ws.Systems) == 0 {
		return false, yamlAppend(top, "systems", model.System{ID: "default", Name: ws.Workspace.Name, Data: []string{classID}})
	}
	for _, sys := range ws.Systems {
		if len(sys.Data) > 0 {
			continue
		}
		if rec := yamlRecord(top, "systems", "id", sys.ID); rec != nil {
			if err := yamlSet(rec, "data", []string{classID}); err != nil {
				return false, err
			}
		}
	}
	return false, nil
}
