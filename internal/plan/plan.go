package plan

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/risk"
)

var nonSlugRe = regexp.MustCompile(`[^a-z0-9_-]+`)

// Build creates an ordered migration plan with waves, dependencies, path-specific gates,
// exception lifecycle checks (reopening expired exceptions), vendor overdue checks,
// and self-approval / separation-of-duties flags.
func Build(rep *risk.Report, ws *model.Workspace, exc *model.ExceptionsFile, kdb *kb.DB, opts Options) (*Result, error) {
	if rep == nil {
		return nil, errors.New("plan: nil risk report")
	}
	if kdb == nil {
		var err error
		kdb, err = kb.Default()
		if err != nil {
			return nil, fmt.Errorf("plan: load default kb: %w", err)
		}
	}
	today, err := resolveClockDate(opts)
	if err != nil {
		return nil, err
	}

	pathKind := model.PathSolo
	wsID := rep.WorkspaceID
	wsName := rep.WorkspaceName
	systems := make(map[string]model.System)
	if ws != nil {
		if ws.Workspace.Path != "" {
			pathKind = ws.Workspace.Path
		}
		if ws.Workspace.ID != "" {
			wsID = ws.Workspace.ID
		}
		if ws.Workspace.Name != "" {
			wsName = ws.Workspace.Name
		}
		for _, s := range ws.Systems {
			systems[s.ID] = s
		}
	}

	// Load existing plan (if provided) so hand-edited owner/due/notes survive into Result.Plan.
	existingSteps := make(map[string]model.Step)
	var existing *model.YAMLDoc
	if len(opts.ExistingPlan) > 0 {
		ep, doc, perr := model.ParsePlanBytes(opts.ExistingPlan)
		if perr != nil {
			return nil, fmt.Errorf("plan: parse existing plan.yaml: %w", perr)
		}
		existing = doc
		for _, st := range ep.Steps {
			existingSteps[st.ID] = st
		}
	}

	res := &Result{
		SchemaVersion: model.SchemaVersion,
		WorkspaceID:   wsID,
		WorkspaceName: wsName,
		Path:          pathKind,
		AsOf:          today.Format("2006-01-02"),
		KBCheckedDate: rep.KBCheckedDate,
		KBStale:       rep.KBStale,
		KBWarningEN:   rep.KBWarningEN,
		KBWarningTR:   rep.KBWarningTR,
		Profiles:      append([]string(nil), rep.Profiles...),
		Plan: model.Plan{
			SchemaVersion: model.SchemaVersion,
		},
		StepMeta:     make(map[string]StepMeta),
		DisclaimerEN: rep.DisclaimerEN,
		DisclaimerTR: rep.DisclaimerTR,
	}

	// Evaluate exceptions (reopen expired ones, warn expiring-soon, check broken 90-day cap & self-approval).
	excByAsset := make(map[string]assetException)
	brokenAssets := make(map[string]bool)
	for _, it := range rep.Items {
		if it.Lane == risk.LaneBrokenToday {
			brokenAssets[it.AssetID] = true
		}
	}
	if exc != nil {
		for _, ex := range exc.Exceptions {
			alert := evaluateException(ex, systems[ex.System], pathKind, brokenAssets[ex.AssetID], today)
			res.ExceptionAlerts = append(res.ExceptionAlerts, alert)
			excByAsset[ex.AssetID] = excByAsset[ex.AssetID].with(alert)
			if alert.SelfApproved {
				sysTier := normalizeTier(systems[ex.System].Tier)
				isCrit := sysTier == "critical"
				res.ApprovalFlags = append(res.ApprovalFlags, ApprovalFlag{
					Subject:  ex.ID,
					System:   ex.System,
					Tier:     sysTier,
					Reason:   fmt.Sprintf("self-approval on exception %s (owner == approved_by: %s)", ex.ID, ex.Owner),
					Critical: isCrit,
				})
			}
		}
	}

	// Evaluate vendors for overdue status & conflicts (spec/11 §3).
	if ws != nil {
		for _, v := range ws.Vendors {
			va, ok := evaluateVendor(v, today)
			if ok {
				res.VendorAlerts = append(res.VendorAlerts, va)
			}
		}
	}

	// Evaluate explicit SoD approval records (owner == approver, override_by == approved_by, approved_by == applied_by).
	for _, ar := range opts.ApprovalRecords {
		sysTier := normalizeTier(systems[ar.System].Tier)
		isCrit := sysTier == "critical"
		if ar.Owner != "" && ar.ApprovedBy != "" && ar.Owner == ar.ApprovedBy && (isCrit || pathKind == model.PathCompany) {
			res.ApprovalFlags = append(res.ApprovalFlags, ApprovalFlag{
				Subject:  ar.StepID,
				System:   ar.System,
				Tier:     sysTier,
				Reason:   fmt.Sprintf("self-approval on step %s (owner == approved_by: %s)", ar.StepID, ar.Owner),
				Critical: isCrit,
			})
		}
		if ar.OverrideBy != "" && ar.ApprovedBy != "" && ar.OverrideBy == ar.ApprovedBy {
			res.ApprovalFlags = append(res.ApprovalFlags, ApprovalFlag{
				Subject:  ar.StepID,
				System:   ar.System,
				Tier:     sysTier,
				Reason:   fmt.Sprintf("separation-of-duties overlap on step %s (override_by == approved_by: %s)", ar.StepID, ar.OverrideBy),
				Critical: isCrit,
			})
		}
		if ar.ApprovedBy != "" && ar.AppliedBy != "" && ar.ApprovedBy == ar.AppliedBy && (isCrit || pathKind == model.PathCompany) {
			res.ApprovalFlags = append(res.ApprovalFlags, ApprovalFlag{
				Subject:  ar.StepID,
				System:   ar.System,
				Tier:     sysTier,
				Reason:   fmt.Sprintf("separation-of-duties overlap on step %s (approved_by == applied_by: %s)", ar.StepID, ar.ApprovedBy),
				Critical: isCrit,
			})
		}
	}

	// Group actionable risk items into steps by (system, recipe, rolePhase) so verify vs sign
	// and SQL widen vs envelope re-wrap stay cleanly separated for dependency ordering.
	type stepKey struct {
		system string
		recipe string
		phase  string
	}
	stepIndex := make(map[stepKey]int)
	inStep := make(map[stepKey]map[string]bool) // a step can hold thousands of assets
	var steps []model.Step

	fileRecipes := recipesByFile(rep.Items, kdb)
	for _, it := range rep.Items {
		if it.Lane == risk.LaneInventory {
			continue
		}
		recipeID, phase := selectRecipeAndPhase(it, kdb, fileRecipes)
		key := stepKey{system: it.System, recipe: recipeID, phase: phase}

		idx, exists := stepIndex[key]
		if !exists {
			stepID := makeStepID(it.System, recipeID, phase)
			// Avoid accidental slug collision.
			stepID = ensureUniqueSlug(stepID, steps)

			recipeEntry, hasRecipe := kdb.Recipe(recipeID)
			owner := ""
			sysTier := it.Tier
			if sys, ok := systems[it.System]; ok {
				owner = sys.Owner
				if sys.Tier != "" {
					sysTier = normalizeTier(sys.Tier)
				}
			}

			wave := assignWave(it)
			title := buildStepTitle(it, recipeEntry, hasRecipe, phase)
			gate := gateForPath(pathKind, sysTier)

			due := ""
			notes := ""
			if prev, ok := existingSteps[stepID]; ok {
				// Preserve hand-edited fields!
				if prev.Owner != "" {
					owner = prev.Owner
				}
				due = prev.Due
				notes = prev.Notes
			}

			st := model.Step{
				ID:      stepID,
				Title:   title,
				Recipe:  recipeID,
				Assets:  []string{it.AssetID},
				Wave:    wave,
				Band:    string(it.Band),
				Slack:   it.SlackYears,
				Effort:  it.Effort,
				Gate:    gate,
				Owner:   owner,
				Due:     due,
				Notes:   notes,
				State:   model.StepTodo,
				Version: 1,
			}
			meta := StepMeta{
				StepID:      stepID,
				System:      it.System,
				Tier:        sysTier,
				Lane:        string(it.Lane),
				RecipeTitle: recipeEntry.Title,
				Flags:       append([]string(nil), it.Flags...),
				RationaleEN: it.RationaleEN,
				RationaleTR: it.RationaleTR,
			}
			if hasRecipe && recipeEntry.HonestOutcome != "" {
				meta.HonestOutcome = recipeEntry.HonestOutcome
			}
			if it.Operational != nil && it.Operational.Scope == "public-pki" && it.Operational.Date != "" {
				meta.OperationalDeadline = it.Operational.Date
			}
			steps = append(steps, st)
			res.StepMeta[stepID] = meta
			stepIndex[key] = len(steps) - 1
			inStep[key] = map[string]bool{it.AssetID: true}
			continue
		}

		st := &steps[idx]
		if !inStep[key][it.AssetID] {
			inStep[key][it.AssetID] = true
			st.Assets = append(st.Assets, it.AssetID)
		}
		if w := assignWave(it); w < st.Wave {
			st.Wave = w
		}
		if it.Band != "" && bandRank(string(it.Band)) < bandRank(st.Band) {
			st.Band = string(it.Band)
		}
		if it.SlackYears != nil && (st.Slack == nil || *it.SlackYears < *st.Slack) {
			v := *it.SlackYears
			st.Slack = &v
		}
	}

	// Deterministic asset lists within each step.
	for i := range steps {
		sort.Strings(steps[i].Assets)
		meta := res.StepMeta[steps[i].ID]
		settleState(&steps[i], &meta, existingSteps, excByAsset)
		res.StepMeta[steps[i].ID] = meta
	}

	// Steps whose findings are gone stay when work was done on them or a person wrote in them.
	kept := keepFinishedSteps(existing, existingSteps, steps, systems)
	for _, st := range kept {
		steps = append(steps, st)
		meta := StepMeta{StepID: st.ID, Flags: []string{flagNoOpenFinding}}
		for id := range systems {
			if strings.HasPrefix(st.ID, id+"-") && len(id) > len(meta.System) {
				meta.System, meta.Tier = id, normalizeTier(systems[id].Tier)
			}
		}
		res.StepMeta[st.ID] = meta
	}

	// Apply dependency ordering rules:
	// 1. SQL column widening BEFORE envelope re-wrap (same system).
	// 2. Verify BEFORE sign (same system + recipe).
	// 3. P-256 CA swap (pki-exit-p256-ca) BEFORE dependent TLS/leaf rollout on the same system.
	// 4. Cross-system workspace depends_on hints (only when prerequisite wave <= dependent wave or prerequisite is higher urgency).
	applyDependencies(steps, res.StepMeta, systems)

	// Topological sort honoring wave order, dependency edges, and deterministic ID tie-breaker.
	ordered := topologicalSort(steps, res.StepMeta)
	for i := range ordered {
		ordered[i].Version = nextVersion(existingSteps, ordered[i])
	}
	res.Plan.Steps = ordered

	// Sort alerts deterministically.
	sort.Slice(res.VendorAlerts, func(i, j int) bool {
		return res.VendorAlerts[i].VendorID < res.VendorAlerts[j].VendorID
	})
	sort.Slice(res.ExceptionAlerts, func(i, j int) bool {
		return res.ExceptionAlerts[i].ExceptionID < res.ExceptionAlerts[j].ExceptionID
	})
	sort.Slice(res.ApprovalFlags, func(i, j int) bool {
		if res.ApprovalFlags[i].Subject != res.ApprovalFlags[j].Subject {
			return res.ApprovalFlags[i].Subject < res.ApprovalFlags[j].Subject
		}
		return res.ApprovalFlags[i].Reason < res.ApprovalFlags[j].Reason
	})

	return res, nil
}

func evaluateException(ex model.Exception, sys model.System, pathKind model.PathKind, isBroken bool, today time.Time) ExceptionAlert {
	alert := ExceptionAlert{
		ExceptionID: ex.ID,
		AssetID:     ex.AssetID,
		System:      ex.System,
		Status:      ex.State,
		Until:       ex.Until,
	}
	if ex.State == model.ExceptionRevoked || ex.RevokedAt != "" {
		alert.Status = model.ExceptionRevoked
		return alert
	}

	// Check self-approval on critical systems or company workspaces.
	if ex.SelfApproved || (ex.Owner != "" && ex.ApprovedBy != "" && ex.Owner == ex.ApprovedBy) {
		if normalizeTier(sys.Tier) == "critical" || pathKind == model.PathCompany {
			alert.SelfApproved = true
			alert.Note = "self-approval requires distinct approver on critical/company systems"
		}
	}

	if ex.State == model.ExceptionExpired {
		alert.Reopened = true
		alert.Note = appendSemi(alert.Note, "marked expired; asset/step reopened to todo")
		return alert
	}

	// The end date, but never later than the hard cap: 90 days on classical: broken,
	// one year on everything else (spec/11 §2).
	end, endErr := time.Parse("2006-01-02", ex.Until)
	if approved, err := time.Parse("2006-01-02", ex.ApprovedAt); err == nil {
		limit, capText := approved.AddDate(1, 0, 0), "one-year cap"
		if isBroken {
			limit, capText = approved.AddDate(0, 0, 90), "classical: broken exception exceeds 90-day cap"
		}
		if endErr == nil && end.After(limit) {
			days := int(math.Round(end.Sub(approved).Hours() / 24.0))
			alert.CapExceeded = true
			alert.Note = appendSemi(alert.Note, fmt.Sprintf("%s (%d days); counted only until %s", capText, days, limit.Format("2006-01-02")))
			end = limit
		}
	}
	if endErr != nil {
		alert.Status = model.ExceptionExpired
		alert.Reopened = true
		alert.Note = appendSemi(alert.Note, "no valid end date (until: YYYY-MM-DD); asset/step reopened to todo")
		return alert
	}
	daysLeft := int(math.Round(end.Sub(today).Hours() / 24.0))
	last := end.Format("2006-01-02")
	switch {
	case daysLeft < 0:
		alert.Status = model.ExceptionExpired
		alert.Reopened = true
		alert.Note = appendSemi(alert.Note, fmt.Sprintf("expired %d days ago (%s); asset/step reopened to todo", -daysLeft, last))
	case daysLeft <= 30:
		alert.Status = model.ExceptionExpiringSoon
		alert.Note = appendSemi(alert.Note, fmt.Sprintf("expiring in %d days (%s)", daysLeft, last))
	default:
		alert.Status = model.ExceptionActive
	}
	return alert
}

func evaluateVendor(v model.Vendor, today time.Time) (VendorAlert, bool) {
	va := VendorAlert{
		VendorID: v.ID,
		Name:     v.Name,
		Product:  v.Product,
		Status:   v.Status,
		Due:      v.Due,
		Conflict: v.Conflict,
	}
	flagged := false
	if strings.EqualFold(v.Status, "overdue") {
		va.Overdue = true
		va.Note = "vendor reply overdue"
		flagged = true
	} else if strings.EqualFold(v.Status, "contacted") && v.Due != "" {
		if tDue, err := time.Parse("2006-01-02", v.Due); err == nil && today.After(tDue.UTC()) {
			days := int(math.Round(today.Sub(tDue.UTC()).Hours() / 24.0))
			va.Status = "overdue"
			va.Overdue = true
			va.Note = fmt.Sprintf("vendor reply overdue by %d days (due %s)", days, v.Due)
			flagged = true
		}
	}
	if v.Conflict != "" {
		va.Note = appendSemi(va.Note, "vendor claim conflicts with observation ("+v.Conflict+")")
		flagged = true
	}
	return va, flagged
}

func assignWave(it risk.Item) int {
	switch it.Lane {
	case risk.LaneBrokenToday, risk.LaneOperationalDeadline:
		return 1
	case risk.LaneQuantumReadLater:
		if it.Band == risk.BandNow || it.Band == risk.BandNext {
			return 2
		}
		return 4
	case risk.LaneClassicalWeak, risk.LaneClassicalWarned:
		return 3
	case risk.LaneQuantumForgeLater:
		if it.Band == risk.BandNow {
			return 3
		}
		return 4
	case risk.LaneDiversityAndPolicy:
		return 4
	default:
		return 5
	}
}

func gateForPath(path model.PathKind, tier string) string {
	switch path {
	case model.PathCommunity:
		return "patch + rehearsal + PR review (maintainer merge)"
	case model.PathCompany:
		if tier == "critical" {
			return "patch -> rehearsal (go/conditions) -> approval -> apply -> reload -> prove (dual approval required for stop override)"
		}
		return "patch -> rehearsal (go/conditions) -> approval -> apply -> reload -> prove"
	default:
		return "explicit yes on clean tree (local operator)"
	}
}

func applyDependencies(steps []model.Step, meta map[string]StepMeta, systems map[string]model.System) {
	// Index helpful prerequisite steps by system.
	schemaWidenBySys := make(map[string][]string)
	verifyBySysRecipe := make(map[string][]string)
	caSwapBySys := make(map[string][]string)

	for _, st := range steps {
		m := meta[st.ID]
		if st.Recipe == "data-envelope-rewrap" && strings.Contains(st.ID, "schema-widen") {
			schemaWidenBySys[m.System] = append(schemaWidenBySys[m.System], st.ID)
		}
		if strings.HasSuffix(st.ID, "-verify") || strings.Contains(st.Title, "(verify first)") {
			k := m.System + "\x00" + st.Recipe
			verifyBySysRecipe[k] = append(verifyBySysRecipe[k], st.ID)
		}
		if st.Recipe == "pki-exit-p256-ca" {
			caSwapBySys[m.System] = append(caSwapBySys[m.System], st.ID)
		}
	}

	stepIdx := make(map[string]int, len(steps))
	for i, st := range steps {
		stepIdx[st.ID] = i
	}

	addDep := func(childIdx int, parentID string) {
		if steps[childIdx].ID == parentID {
			return
		}
		steps[childIdx].DependsOn = appendUnique(steps[childIdx].DependsOn, parentID)
	}

	for i := range steps {
		m := meta[steps[i].ID]
		// Rule 1: widen SQL column BEFORE envelope re-wrap.
		if (steps[i].Recipe == "data-envelope-rewrap" || steps[i].Recipe == "go-app-mlkem-hpke") &&
			!strings.Contains(steps[i].ID, "schema-widen") {
			for _, pid := range schemaWidenBySys[m.System] {
				addDep(i, pid)
			}
		}
		// Rule 2: verify BEFORE sign for same system + recipe.
		if strings.HasSuffix(steps[i].ID, "-sign") || strings.Contains(steps[i].Title, "(sign after verify)") {
			k := m.System + "\x00" + steps[i].Recipe
			for _, pid := range verifyBySysRecipe[k] {
				addDep(i, pid)
			}
		}
		// Rule 3: P-256 CA swap BEFORE non-CA TLS/leaf steps on same system.
		if steps[i].Recipe != "pki-exit-p256-ca" && (steps[i].Recipe == "nginx-tls-hybrid" || steps[i].Recipe == "apache-tls-hybrid" ||
			steps[i].Recipe == "haproxy-tls-hybrid" || steps[i].Recipe == "go-tls-hybrid" || steps[i].Recipe == "pki-acme-automation") {
			for _, pid := range caSwapBySys[m.System] {
				addDep(i, pid)
			}
		}
		sort.Strings(steps[i].DependsOn)
	}

	// A prerequisite is as urgent as the most urgent step waiting for it: pull it into that
	// wave instead of pushing the urgent step back (iterate to fixed point).
	for iter := 0; iter < len(steps); iter++ {
		changed := false
		for i := range steps {
			for _, dep := range steps[i].DependsOn {
				if pi, ok := stepIdx[dep]; ok && steps[pi].Wave > steps[i].Wave {
					steps[pi].Wave = steps[i].Wave
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}
	_ = systems
}

func topologicalSort(steps []model.Step, _ map[string]StepMeta) []model.Step {
	if len(steps) <= 1 {
		return steps
	}
	byID := make(map[string]model.Step, len(steps))
	inDeg := make(map[string]int, len(steps))
	children := make(map[string][]string, len(steps))

	for _, st := range steps {
		byID[st.ID] = st
		inDeg[st.ID] = 0
	}
	for _, st := range steps {
		for _, dep := range st.DependsOn {
			if _, ok := byID[dep]; !ok {
				continue
			}
			inDeg[st.ID]++
			children[dep] = append(children[dep], st.ID)
		}
	}

	var ready []string
	for _, st := range steps {
		if inDeg[st.ID] == 0 {
			ready = append(ready, st.ID)
		}
	}
	lessStep := func(a, b string) bool {
		sa, sb := byID[a], byID[b]
		if sa.Wave != sb.Wave {
			return sa.Wave < sb.Wave
		}
		if bandRank(sa.Band) != bandRank(sb.Band) {
			return bandRank(sa.Band) < bandRank(sb.Band)
		}
		return sa.ID < sb.ID
	}

	var out []model.Step
	for len(ready) > 0 {
		sort.Slice(ready, func(i, j int) bool { return lessStep(ready[i], ready[j]) })
		cur := ready[0]
		ready = ready[1:]
		out = append(out, byID[cur])
		for _, ch := range children[cur] {
			inDeg[ch]--
			if inDeg[ch] == 0 {
				ready = append(ready, ch)
			}
		}
	}
	// Fallback if a cycle existed (append remaining deterministically).
	if len(out) < len(steps) {
		seen := make(map[string]bool, len(out))
		for _, st := range out {
			seen[st.ID] = true
		}
		var rest []model.Step
		for _, st := range steps {
			if !seen[st.ID] {
				rest = append(rest, st)
			}
		}
		sort.Slice(rest, func(i, j int) bool { return rest[i].ID < rest[j].ID })
		out = append(out, rest...)
	}
	return out
}

func makeStepID(system, recipe, phase string) string {
	parts := []string{slugify(system), slugify(recipe)}
	if phase != "" {
		parts = append(parts, slugify(phase))
	}
	raw := strings.Join(parts, "-")
	raw = strings.Trim(raw, "-_")
	if raw == "" {
		raw = "step"
	}
	if len(raw) > 64 {
		sum := sha256.Sum256([]byte(raw))
		raw = strings.TrimRight(raw[:55], "-_") + "-" + hex.EncodeToString(sum[:4])
	}
	return raw
}

func ensureUniqueSlug(id string, existing []model.Step) string {
	used := make(map[string]bool, len(existing))
	for _, s := range existing {
		used[s.ID] = true
	}
	if !used[id] {
		return id
	}
	for n := 2; ; n++ {
		suf := fmt.Sprintf("-%d", n)
		cand := id
		if len(cand)+len(suf) > 64 {
			cand = strings.TrimRight(cand[:64-len(suf)], "-_")
		}
		cand += suf
		if !used[cand] {
			return cand
		}
	}
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = nonSlugRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-_")
	if s == "" {
		return "item"
	}
	return s
}

func bandRank(b string) int {
	switch b {
	case "now":
		return 0
	case "next":
		return 1
	case "later":
		return 2
	case "watch":
		return 3
	default:
		return 4
	}
}

func normalizeTier(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "tier-0", "p0":
		return "critical"
	case "important", "high", "tier-1", "p1":
		return "important"
	default:
		return "normal"
	}
}

func appendUnique(sl []string, v string) []string {
	for _, x := range sl {
		if x == v {
			return sl
		}
	}
	return append(sl, v)
}

func appendSemi(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

func hasRule(rules []string, target string) bool {
	for _, r := range rules {
		if r == target {
			return true
		}
	}
	return false
}
