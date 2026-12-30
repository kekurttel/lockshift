package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/plan"
	"github.com/kekurttel/lockshift/internal/report"
	"github.com/kekurttel/lockshift/internal/risk"
	"github.com/kekurttel/lockshift/internal/scan"
)

// guidedStdin allows tests to feed interactive onboarding answers without mutating os.Stdin.
var guidedStdin io.Reader = os.Stdin

type guidedSummary struct {
	WorkspaceID     string               `json:"workspace_id"`
	WorkspacePath   string               `json:"workspace_path"`
	Path            model.PathKind       `json:"path"`
	SecretFor       string               `json:"secret_for"`
	Profiles        []string             `json:"profiles"`
	Assumed         bool                 `json:"assumed"`
	AssumedFields   []string             `json:"assumed_fields,omitempty"`
	AdvisoryOnlyTR  bool                 `json:"advisory_only_tr,omitempty"`
	IsGitRepo       bool                 `json:"is_git_repo"`
	Lang            string               `json:"lang"`
	KBCheckedDate   string               `json:"kb_checked_date"`
	KBStale         bool                 `json:"kb_stale"`
	Coverage        model.CoverageRecord `json:"coverage"`
	LaneCounts      map[string]int       `json:"lane_counts"`
	ReadLaterCount  int                  `json:"read_later_count"`
	ForgeLaterCount int                  `json:"forge_later_count"`
	P256Deadlines   []risk.DeadlineRef   `json:"p256_deadlines,omitempty"`
	NextSteps       []guidedNextStep     `json:"next_steps"`
	FollowUps       []string             `json:"follow_ups,omitempty"`
}

type guidedNextStep struct {
	Title   string `json:"title"`
	Detail  string `json:"detail,omitempty"`
	Command string `json:"command"`
}

func runGuided(g globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lockshift", flag.ContinueOnError)
	nonInteractive := fs.Bool("non-interactive", false, "accept conservative defaults without prompting")
	pathFlag := fs.String("path", "", "workspace path override: solo|community|company")
	if code, stop := parseFlags(fs, args, 0, g.lang, stdout, stderr); stop {
		return code
	}
	if g.scope != "prod" && g.scope != "all" {
		fmt.Fprintf(stderr, "error: lockshift supports --scope prod or all here (got %s)\n", g.scope)
		return ExitUsage
	}
	// Questions are not part of the --json result, so stdout stays valid JSON.
	askOut := stdout
	if g.jsonOut {
		askOut = stderr
	}

	if *pathFlag != "" && *pathFlag != "solo" && *pathFlag != "community" && *pathFlag != "company" {
		fmt.Fprintf(stderr, "error: invalid --path %q (expected solo|community|company)\n", report.SanitizeTerminal(*pathFlag))
		return ExitUsage
	}

	tr := g.lang == "tr"

	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}
	db, err := kb.Default()
	if err != nil {
		fmt.Fprintf(stderr, "error: load kb: %v\n", err)
		return ExitUsage
	}
	if g.profile != "" {
		for _, p := range splitCSV(g.profile) {
			if _, ok := db.Profile(p); !ok {
				fmt.Fprintf(stderr, "error: unknown profile %q\n", report.SanitizeTerminal(p))
				return ExitUsage
			}
		}
	}

	wsPath := filepath.Join(root, ".lockshift", "workspace.yaml")
	ws, wsDoc, werr := model.LoadWorkspaceDoc(wsPath)
	if werr != nil {
		if os.IsNotExist(werr) {
			ws = nil
			wsDoc = nil
		} else {
			fmt.Fprintf(stderr, "error: load workspace.yaml: %s\n", report.SanitizeTerminal(werr.Error()))
			return ExitUsage
		}
	}
	if wsDoc != nil {
		for _, w := range wsDoc.Warnings {
			fmt.Fprintf(stderr, "warning: %s\n", report.SanitizeTerminal(w))
		}
	}

	wsID := newWorkspaceID(root)
	if ws != nil && strings.TrimSpace(ws.Workspace.ID) != "" {
		wsID = ws.Workspace.ID
	}

	// Step 1: Local-only static scan first (never probes network, never executes repo code).
	if !g.jsonOut && !g.quiet {
		if tr {
			fmt.Fprintf(stdout, "Lockshift — %s taranıyor (yalnızca yerel, ağ çağrısı yok, kod çalıştırılmaz)\n", report.SanitizeTerminal(root))
		} else {
			fmt.Fprintf(stdout, "Lockshift — scanning %s (local only, no network calls, no code executed)\n", report.SanitizeTerminal(root))
		}
	}

	sys := g.system
	if sys == "" {
		sys = "default"
	}
	inv, err := scan.New().Scan(context.Background(), scan.Options{
		Root:        root,
		WorkspaceID: wsID,
		RepoID:      "default",
		System:      sys,
		ToolVersion: toolVersion,
		Scope:       g.scope,
		Clock:       g.clock,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: scan failed: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	lockshiftDir := filepath.Join(root, ".lockshift")
	if err := os.MkdirAll(lockshiftDir, 0o755); err != nil {
		fmt.Fprintf(stderr, "error: mkdir .lockshift: %v\n", err)
		return ExitUsage
	}
	keepImportedAndProbed(filepath.Join(lockshiftDir, "inventory.json"), inv)
	if err := model.SaveInventory(filepath.Join(lockshiftDir, "inventory.json"), inv); err != nil {
		fmt.Fprintf(stderr, "error: save inventory.json: %v\n", err)
		return ExitUsage
	}

	// Check if folder is a git repo (non-git works for scan/risk/plan/fix/rehearse).
	_, gitStatErr := os.Stat(filepath.Join(root, ".git"))
	isGitRepo := gitStatErr == nil

	// Print concise scan + not-covered summary before asking questions.
	if !g.jsonOut && !g.quiet {
		printGuidedScanHeader(stdout, inv, tr)
	}

	// Step 2: At most 3 onboarding questions (skipped if already answered in workspace.yaml or flags).
	reader := bufio.NewReader(guidedStdin)
	var assumedFields []string
	var followUps []string
	wsChanged := ws == nil

	if ws == nil {
		ws = &model.Workspace{
			SchemaVersion: model.SchemaVersion,
			Workspace: model.WorkspaceMeta{
				ID:   wsID,
				Name: filepath.Base(root),
			},
		}
	}

	// Q1: Who are you? (solo / community / company)
	if *pathFlag != "" {
		newPath := model.PathKind(*pathFlag)
		if ws.Workspace.Path != newPath {
			ws.Workspace.Path = newPath
			wsChanged = true
		}
	} else if ws.Workspace.Path == "" {
		wsChanged = true
		chosen, assumed := promptPathQuestion(reader, askOut, *nonInteractive, tr)
		ws.Workspace.Path = chosen
		if assumed {
			assumedFields = append(assumedFields, "path")
			if tr {
				followUps = append(followUps, "Başka geliştiriciler veya onay ekibi değişiklikleri inceleyecek mi? `lockshift init --path community` veya `company` ile güncelleyin.")
			} else {
				followUps = append(followUps, "Will other maintainers or an approval team review changes? Switch anytime with `lockshift init --path community` or `company`.")
			}
		}
	}

	// Q2: How long must your most sensitive data stay secret?
	secretFor := existingSecretFor(ws)
	if secretFor == "" {
		wsChanged = true
		chosen, assumed := promptSecrecyQuestion(reader, askOut, *nonInteractive, tr)
		secretFor = chosen
		dcName := "Default data class"
		dcExamples := ""
		if assumed {
			assumedFields = append(assumedFields, "secret_for")
			dcName = "Default data class (assumed)"
			dcExamples = "assumed: conservative critical-tier fallback (10y) per spec/07-risk.md §6"
			if tr {
				followUps = append(followUps, "Veri gizlilik süresini doğrulayın (şu an varsayılan: 10y, assumed). `.lockshift/workspace.yaml` içindeki `data_classes[].secret_for` alanını güncelleyin.")
			} else {
				followUps = append(followUps, "Confirm real secrecy lifetime (currently assumed: S=10y). Edit `data_classes[].secret_for` in `.lockshift/workspace.yaml`.")
			}
		}
		if len(ws.DataClasses) == 0 {
			ws.DataClasses = []model.DataClass{{
				ID:        "default",
				Name:      dcName,
				SecretFor: secretFor,
				Examples:  dcExamples,
			}}
		} else {
			ws.DataClasses[0].SecretFor = secretFor
			if assumed && ws.DataClasses[0].Examples == "" {
				ws.DataClasses[0].Examples = dcExamples
			}
		}
		// Ensure a default system links to the default data class so risk.Evaluate uses it.
		if len(ws.Systems) == 0 {
			ws.Systems = []model.System{{
				ID:   "default",
				Name: ws.Workspace.Name,
				Data: []string{ws.DataClasses[0].ID},
			}}
		} else if len(ws.Systems[0].Data) == 0 {
			ws.Systems[0].Data = []string{ws.DataClasses[0].ID}
		}
	}

	// Q3: Which regulatory/planning profile applies?
	if g.profile != "" {
		profiles := normalizeProfilesWithPairing(splitCSV(g.profile))
		ws.Workspace.Profiles = profiles
		wsChanged = true
	} else if len(ws.Workspace.Profiles) == 0 {
		wsChanged = true
		chosen, assumed := promptProfileQuestion(reader, askOut, db, *nonInteractive, tr)
		ws.Workspace.Profiles = normalizeProfilesWithPairing(chosen)
		if assumed {
			assumedFields = append(assumedFields, "profile")
			if tr {
				followUps = append(followUps, "Kamu, sağlık, finans veya düzenlemeye tabi bir sektörde misiniz? `.lockshift/workspace.yaml` içindeki `profiles` alanını güncelleyin.")
			} else {
				followUps = append(followUps, "Do you sell to governments, healthcare, finance, or regulated sectors? Update `profiles` in `.lockshift/workspace.yaml`.")
			}
		}
	} else {
		// Still ensure tr-advisory has a paired planning profile if someone edited YAML manually.
		paired := normalizeProfilesWithPairing(ws.Workspace.Profiles)
		if len(paired) != len(ws.Workspace.Profiles) {
			ws.Workspace.Profiles = paired
			wsChanged = true
		}
	}

	advisoryOnlyTR := containsString(ws.Workspace.Profiles, "tr-advisory")

	if wsChanged {
		if err := model.SaveWorkspaceDoc(wsPath, ws, wsDoc); err != nil {
			fmt.Fprintf(stderr, "error: save workspace.yaml: %v\n", err)
			return ExitUsage
		}
	}

	// Step 3: Evaluate risk (two separate clocks + P-256 CA operational dates) and save plan.yaml.
	rep, err := risk.Evaluate(inv, ws, db, risk.Options{
		Clock:           g.clock,
		AsOf:            g.asOf,
		Profiles:        ws.Workspace.Profiles,
		Lang:            g.lang,
		IncludeAllScope: g.scope == "all",
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: risk evaluation failed: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	var exc *model.ExceptionsFile
	excPath := filepath.Join(lockshiftDir, "exceptions.yaml")
	if loadedExc, _, eerr := model.LoadExceptionsDoc(excPath); eerr == nil {
		exc = loadedExc
	} else if !os.IsNotExist(eerr) {
		fmt.Fprintf(stderr, "error: load exceptions.yaml: %s\n", report.SanitizeTerminal(eerr.Error()))
		return ExitUsage
	}
	planPath := filepath.Join(lockshiftDir, "plan.yaml")
	var existingPlanYAML []byte
	if b, rerr := readFileRegularNoFollow(planPath, 16<<20); rerr == nil {
		existingPlanYAML = b
	} else if !os.IsNotExist(rerr) {
		fmt.Fprintf(stderr, "error: read existing plan.yaml: %s\n", report.SanitizeTerminal(rerr.Error()))
		return ExitUsage
	}
	planRes, err := plan.Build(rep, ws, exc, db, plan.Options{
		Clock:        g.clock,
		AsOf:         g.asOf,
		ExistingPlan: existingPlanYAML,
		Lang:         g.lang,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: plan build failed: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}
	if err := plan.SaveYAMLPreserving(planPath, existingPlanYAML, planRes); err != nil {
		fmt.Fprintf(stderr, "error: save plan.yaml: %v\n", err)
		return ExitUsage
	}

	// Log scan onboarding event to .lockshift/evidence.jsonl.
	if _, _, eerr := appendEvidenceEvent(root, model.EvidenceScan, model.ActorMachine, "guided:"+string(ws.Workspace.Path), map[string]any{
		"files_parsed":   inv.Coverage.FilesParsed,
		"assets_found":   len(inv.Assets),
		"complete":       inv.Coverage.Complete,
		"not_covered":    len(inv.Coverage.Skipped) + len(inv.Coverage.NotLookedAt),
		"path":           string(ws.Workspace.Path),
		"profiles":       ws.Workspace.Profiles,
		"secret_for":     secretFor,
		"assumed_fields": assumedFields,
		"kb_date":        rep.KBCheckedDate,
	}); eerr != nil {
		fmt.Fprintf(stderr, "warning: evidence append failed: %s\n", report.SanitizeTerminal(eerr.Error()))
	}

	// Compute two-clock counts and top-3 next steps tailored to solo / community / company.
	readLaterCount, forgeLaterCount := 0, 0
	for _, it := range rep.Items {
		switch it.Clock {
		case risk.ClockReadLater:
			readLaterCount++
		case risk.ClockForgeLater:
			forgeLaterCount++
		}
	}
	laneCounts := make(map[string]int, len(rep.LaneCounts))
	for k, v := range rep.LaneCounts {
		laneCounts[string(k)] = v
	}

	nextSteps := buildGuidedNextSteps(ws.Workspace.Path, rep, planRes, inv, tr)
	for i := range nextSteps {
		nextSteps[i].Command = pasteable(g, nextSteps[i].Command)
	}

	summary := guidedSummary{
		WorkspaceID:     ws.Workspace.ID,
		WorkspacePath:   wsPath,
		Path:            ws.Workspace.Path,
		SecretFor:       secretFor,
		Profiles:        ws.Workspace.Profiles,
		Assumed:         len(assumedFields) > 0,
		AssumedFields:   assumedFields,
		AdvisoryOnlyTR:  advisoryOnlyTR,
		IsGitRepo:       isGitRepo,
		Lang:            g.lang,
		KBCheckedDate:   rep.KBCheckedDate,
		KBStale:         rep.KBStale,
		Coverage:        inv.Coverage,
		LaneCounts:      laneCounts,
		ReadLaterCount:  readLaterCount,
		ForgeLaterCount: forgeLaterCount,
		P256Deadlines:   rep.Deadlines,
		NextSteps:       nextSteps,
		FollowUps:       followUps,
	}

	if g.jsonOut {
		_ = writeJSON(stdout, stderr, summary)
	} else {
		printGuidedSummary(stdout, summary, rep, inv, tr)
	}

	if !inv.Coverage.Complete {
		if g.jsonOut || g.quiet {
			printIncomplete(stderr, inv.Coverage, tr)
		}
		return ExitIncomplete
	}
	return ExitOK
}

func existingSecretFor(ws *model.Workspace) string {
	if ws == nil {
		return ""
	}
	for _, dc := range ws.DataClasses {
		if strings.TrimSpace(dc.SecretFor) != "" {
			return strings.TrimSpace(dc.SecretFor)
		}
	}
	return ""
}

func containsString(sl []string, target string) bool {
	for _, s := range sl {
		if s == target {
			return true
		}
	}
	return false
}

func normalizeProfilesWithPairing(profiles []string) []string {
	out := make([]string, 0, len(profiles)+1)
	seen := make(map[string]bool)
	for _, p := range profiles {
		p = strings.TrimSpace(p)
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return []string{"baseline-nist"}
	}
	if len(out) == 1 && out[0] == "tr-advisory" {
		out = append(out, "baseline-nist")
	}
	return out
}

func readPromptLine(r *bufio.Reader) string {
	line, err := r.ReadString('\n')
	if err != nil && len(line) == 0 {
		return ""
	}
	return strings.TrimSpace(line)
}

func promptPathQuestion(r *bufio.Reader, out io.Writer, nonInteractive, tr bool) (model.PathKind, bool) {
	if nonInteractive {
		return model.PathSolo, true
	}
	if tr {
		fmt.Fprintln(out, "\nSoru 1/3: Bu depoyu kim kullanıyor? [Enter = Bilmiyorum]")
		fmt.Fprintln(out, "  [1] Tek geliştirici (solo)  [2] Açık kaynak topluluk (community)  [3] Şirket / ekip (company)  [?] Bilmiyorum")
		fmt.Fprint(out, "> ")
	} else {
		fmt.Fprintln(out, "\nQuestion 1/3: Who are you? [Enter = I don't know]")
		fmt.Fprintln(out, "  [1] Solo developer (solo)  [2] Open-source community (community)  [3] Company / team (company)  [?] I don't know")
		fmt.Fprint(out, "> ")
	}
	ans := strings.ToLower(readPromptLine(r))
	switch ans {
	case "1", "solo":
		return model.PathSolo, false
	case "2", "community", "oss":
		return model.PathCommunity, false
	case "3", "company", "team", "enterprise":
		return model.PathCompany, false
	default:
		if tr {
			fmt.Fprintln(out, "  (assumed: solo — en güvenli yerel varsayılanlar; `lockshift init --path community|company` ile değiştirebilirsiniz.)")
		} else {
			fmt.Fprintln(out, "  (assumed: solo — safest local defaults; switch anytime with `lockshift init --path community|company`.)")
		}
		return model.PathSolo, true
	}
}

func promptSecrecyQuestion(r *bufio.Reader, out io.Writer, nonInteractive, tr bool) (string, bool) {
	if nonInteractive {
		return "10y", true
	}
	if tr {
		fmt.Fprintln(out, "\nSoru 2/3: En hassas verileriniz kaç yıl gizli kalmalı? [Enter = Bilmiyorum]")
		fmt.Fprintln(out, "  [1] < 1 yıl (1y)  [2] 1–5 yıl (5y)  [3] 5–10 yıl (10y)  [4] 10+ yıl (15y)  [?] Bilmiyorum")
		fmt.Fprint(out, "> ")
	} else {
		fmt.Fprintln(out, "\nQuestion 2/3: How long must your most sensitive data stay secret? [Enter = I don't know]")
		fmt.Fprintln(out, "  [1] < 1 year (1y)  [2] 1–5 years (5y)  [3] 5–10 years (10y)  [4] 10+ years (15y)  [?] I don't know")
		fmt.Fprint(out, "> ")
	}
	ans := strings.ToLower(readPromptLine(r))
	switch ans {
	case "1", "<1", "< 1", "1y":
		if tr {
			fmt.Fprintln(out, "  (İhtiyatlı üst sınır olarak S = 1y eşlendi.)")
		} else {
			fmt.Fprintln(out, "  (Mapped conservatively to upper edge S = 1y.)")
		}
		return "1y", false
	case "2", "1-5", "5y":
		if tr {
			fmt.Fprintln(out, "  (İhtiyatlı üst sınır olarak S = 5y eşlendi.)")
		} else {
			fmt.Fprintln(out, "  (Mapped conservatively to upper edge S = 5y.)")
		}
		return "5y", false
	case "3", "5-10", "10y":
		if tr {
			fmt.Fprintln(out, "  (İhtiyatlı üst sınır olarak S = 10y eşlendi.)")
		} else {
			fmt.Fprintln(out, "  (Mapped conservatively to upper edge S = 10y.)")
		}
		return "10y", false
	case "4", "10+", "15y":
		if tr {
			fmt.Fprintln(out, "  (İhtiyatlı üst sınır olarak S = 15y eşlendi.)")
		} else {
			fmt.Fprintln(out, "  (Mapped conservatively to upper edge S = 15y.)")
		}
		return "15y", false
	default:
		if tr {
			fmt.Fprintln(out, "  (assumed: S = 10y — ihtiyatlı üst sınır varsayımı, spec/07-risk.md §6.)")
		} else {
			fmt.Fprintln(out, "  (assumed: S = 10y — conservative upper-edge fallback, spec/07-risk.md §6.)")
		}
		return "10y", true
	}
}

func promptProfileQuestion(r *bufio.Reader, out io.Writer, db *kb.DB, nonInteractive, tr bool) ([]string, bool) {
	if nonInteractive {
		return []string{"baseline-nist"}, true
	}
	if tr {
		fmt.Fprintln(out, "\nSoru 3/3: Hangi düzenleme veya planlama profili geçerli? [Enter = Bilmiyorum]")
		fmt.Fprintln(out, "  [1] Genel en iyi uygulama (baseline-nist, varsayılan NIST IR 8547)")
		fmt.Fprintln(out, "  [2] AB PQC yol haritası — bağlayıcı değil (eu-roadmap)")
		fmt.Fprintln(out, "  [3] Almanya BSI (de-bsi)")
		fmt.Fprintln(out, "  [4] Fransa ANSSI (fr-anssi)")
		fmt.Fprintln(out, "  [5] Birleşik Krallık NCSC (uk-ncsc)")
		fmt.Fprintln(out, "  [6] ABD CNSA 2.0 (us-cnsa-2)")
		fmt.Fprintln(out, "  [7] Türkiye — yalnızca tavsiye, resmî metin bulunamadı (tr-advisory)")
		fmt.Fprintln(out, "  [?] Bilmiyorum")
		fmt.Fprint(out, "> ")
	} else {
		fmt.Fprintln(out, "\nQuestion 3/3: Which regulatory/planning profile applies? [Enter = I don't know]")
		fmt.Fprintln(out, "  [1] General best practice (baseline-nist, default NIST IR 8547)")
		fmt.Fprintln(out, "  [2] EU PQC roadmap — non-binding (eu-roadmap)")
		fmt.Fprintln(out, "  [3] Germany BSI (de-bsi)")
		fmt.Fprintln(out, "  [4] France ANSSI (fr-anssi)")
		fmt.Fprintln(out, "  [5] UK NCSC (uk-ncsc)")
		fmt.Fprintln(out, "  [6] US CNSA 2.0 (us-cnsa-2)")
		fmt.Fprintln(out, "  [7] Turkey — advisory only, no binding text found (tr-advisory)")
		fmt.Fprintln(out, "  [?] I don't know")
		fmt.Fprint(out, "> ")
	}
	ans := strings.ToLower(readPromptLine(r))
	switch ans {
	case "1", "baseline-nist":
		return []string{"baseline-nist"}, false
	case "2", "eu-roadmap":
		return []string{"eu-roadmap"}, false
	case "3", "de-bsi":
		return []string{"de-bsi"}, false
	case "4", "fr-anssi":
		return []string{"fr-anssi"}, false
	case "5", "uk-ncsc":
		return []string{"uk-ncsc"}, false
	case "6", "us-cnsa-2":
		return []string{"us-cnsa-2"}, false
	case "7", "tr-advisory":
		if tr {
			fmt.Fprintln(out, "  Not: tr-advisory yalnızca tavsiyedir (resmî metin bulunamadı); planlama yılları için baseline-nist ile eşleştirildi.")
		} else {
			fmt.Fprintln(out, "  Note: tr-advisory is advisory-only (no official binding text found); paired with baseline-nist for planning dates.")
		}
		return []string{"tr-advisory", "baseline-nist"}, false
	case "", "?":
		if tr {
			fmt.Fprintln(out, "  (assumed profile: baseline-nist — sektörel zorunluluk seçilmedi.)")
		} else {
			fmt.Fprintln(out, "  (assumed profile: baseline-nist — no sector mandate selected.)")
		}
		return []string{"baseline-nist"}, true
	default:
		// Accept comma-separated canonical profile IDs if valid.
		var valid []string
		for _, tok := range splitCSV(ans) {
			if _, ok := db.Profile(tok); ok {
				valid = append(valid, tok)
			}
		}
		if len(valid) > 0 {
			return valid, false
		}
		if tr {
			fmt.Fprintln(out, "  (assumed profile: baseline-nist — bilinmeyen seçim nedeniyle güvenli varsayılan seçildi.)")
		} else {
			fmt.Fprintln(out, "  (assumed profile: baseline-nist — unrecognized choice, fell back to conservative default.)")
		}
		return []string{"baseline-nist"}, true
	}
}

func printGuidedScanHeader(out io.Writer, inv *model.Inventory, tr bool) {
	if tr {
		fmt.Fprintf(out, "Kapsam: %d dosya ayrıştırıldı, %d varlık bulundu (complete=%v)\n",
			inv.Coverage.FilesParsed, len(inv.Assets), inv.Coverage.Complete)
	} else {
		fmt.Fprintf(out, "Coverage: %d files parsed, %d assets found (complete=%v)\n",
			inv.Coverage.FilesParsed, len(inv.Assets), inv.Coverage.Complete)
	}

	if len(inv.Coverage.Skipped) > 0 || len(inv.Coverage.NotLookedAt) > 0 {
		if tr {
			fmt.Fprintln(out, "Kapsam dışı (not covered):")
		} else {
			fmt.Fprintln(out, "Not covered:")
		}
		limit := 5
		shown := 0
		// Files that make the scan incomplete come before the merely unsupported ones.
		skipped := append([]model.SkippedFile(nil), inv.Coverage.Skipped...)
		sort.SliceStable(skipped, func(i, j int) bool {
			return incompleteSkip(skipped[i].Why) && !incompleteSkip(skipped[j].Why)
		})
		for _, s := range skipped {
			if shown >= limit {
				break
			}
			fmt.Fprintf(out, "  - %s (%s)\n", report.SanitizeTerminal(s.Path), report.SanitizeTerminal(term(string(s.Why), tr)))
			shown++
		}
		if len(inv.Coverage.Skipped) > limit {
			if tr {
				fmt.Fprintf(out, "  - ... ve %d atlanan dosya daha (lockshift map --not-covered)\n", len(inv.Coverage.Skipped)-limit)
			} else {
				fmt.Fprintf(out, "  - ... and %d more skipped files (lockshift map --not-covered)\n", len(inv.Coverage.Skipped)-limit)
			}
		}
		for _, nl := range inv.Coverage.NotLookedAt {
			if shown >= limit+3 {
				break
			}
			fmt.Fprintf(out, "  - %s\n", report.SanitizeTerminal(term(nl, tr)))
			shown++
		}
	}
}

func buildGuidedNextSteps(path model.PathKind, rep *risk.Report, planRes *plan.Result, inv *model.Inventory, tr bool) []guidedNextStep {
	var steps []guidedNextStep

	firstStepID := ""
	firstStepTitle := ""
	if planRes != nil && len(planRes.Plan.Steps) > 0 {
		firstStepID = planRes.Plan.Steps[0].ID
		firstStepTitle = planRes.Plan.Steps[0].Title
	}
	brokenCount := rep.LaneCounts[risk.LaneBrokenToday]

	switch path {
	case model.PathCommunity:
		if firstStepID != "" {
			if tr {
				steps = append(steps, guidedNextStep{
					Title:   "İlk geçiş adımı için yama taslağı ve sorun listesi oluştur",
					Detail:  report.SanitizeTerminal(firstStepTitle),
					Command: fmt.Sprintf("lockshift fix %s && lockshift plan --format md-issues", firstStepID),
				})
			} else {
				steps = append(steps, guidedNextStep{
					Title:   "Draft a patch and community issue milestones for the first step",
					Detail:  report.SanitizeTerminal(firstStepTitle),
					Command: fmt.Sprintf("lockshift fix %s && lockshift plan --format md-issues", firstStepID),
				})
			}
		} else {
			if tr {
				steps = append(steps, guidedNextStep{
					Title:   "Topluluk sorun taslaklarını oluştur",
					Command: "lockshift plan --format md-issues",
				})
			} else {
				steps = append(steps, guidedNextStep{
					Title:   "Generate milestone and good-first-issue drafts",
					Command: "lockshift plan --format md-issues",
				})
			}
		}
		if tr {
			steps = append(steps, guidedNextStep{
				Title:   "Sansürlenmiş herkese açık PQC durum sayfası (STATUS) üret",
				Detail:  "Ham envanteri veya yamalanmamış zafiyet ayrıntılarını herkese açık depoya göndermeyin.",
				Command: "lockshift report --type status --redacted --lang tr --out docs/PQC-STATUS.md",
			})
		} else {
			steps = append(steps, guidedNextStep{
				Title:   "Generate a redacted public STATUS page",
				Detail:  "Do not commit raw .lockshift/inventory.json with unpatched weakness details to a public repo.",
				Command: "lockshift report --type status --redacted --out docs/PQC-STATUS.md",
			})
		}
		if brokenCount > 0 {
			if tr {
				steps = append(steps, guidedNextStep{
					Title:   fmt.Sprintf("%d klasik olarak kırık bulguyu yerelde incele (herkese açık taslaklardan hariç)", brokenCount),
					Command: "lockshift map --filter classical=broken",
				})
			} else {
				steps = append(steps, guidedNextStep{
					Title:   fmt.Sprintf("Review %d classical:broken item(s) locally (held out of public drafts)", brokenCount),
					Command: "lockshift map --filter classical=broken",
				})
			}
		} else {
			if tr {
				steps = append(steps, guidedNextStep{
					Title:   "PR regresyon kontrolü için CI taban çizgisi kaydet",
					Command: "lockshift ci --write-baseline",
				})
			} else {
				steps = append(steps, guidedNextStep{
					Title:   "Save a CI baseline to block regressions on pull requests",
					Command: "lockshift ci --write-baseline",
				})
			}
		}

	case model.PathCompany:
		if tr {
			steps = append(steps, guidedNextStep{
				Title:   "Dalgaları, sahipleri ve onay kapılarını incele",
				Detail:  "Kritik sistemlerde sahibi ve onaylayıcıyı ayırın; her uygulama öncesi prova zorunludur.",
				Command: "lockshift plan --format table && lockshift map --group-by system",
			})
			steps = append(steps, guidedNextStep{
				Title:   "Değerlendirme Kanıt Paketi ve yönetici özetini dışa aktar",
				Command: "lockshift report --type assessor --lang tr --out reports/assessor-pack.md",
			})
			steps = append(steps, guidedNextStep{
				Title:   "Geciken tedarikçi yanıtlarını ve kanıt zincirini doğrula",
				Command: "lockshift vendor overdue && lockshift evidence verify",
			})
		} else {
			steps = append(steps, guidedNextStep{
				Title:   "Review migration waves, owners, and approval gates",
				Detail:  "Separate owner and approver on critical systems; rehearsal is required before apply.",
				Command: "lockshift plan --format table && lockshift map --group-by system",
			})
			steps = append(steps, guidedNextStep{
				Title:   "Export the Assessor Evidence Package",
				Command: "lockshift report --type assessor --lang en --out reports/assessor-pack.md",
			})
			steps = append(steps, guidedNextStep{
				Title:   "Check overdue vendors and verify the evidence chain",
				Command: "lockshift vendor overdue && lockshift evidence verify",
			})
		}

	default: // solo
		if firstStepID != "" {
			if tr {
				steps = append(steps, guidedNextStep{
					Title:   "İlk adım için yama taslağını oluştur ve yerelde prova et",
					Detail:  report.SanitizeTerminal(firstStepTitle),
					Command: fmt.Sprintf("lockshift fix %s && lockshift rehearse %s", firstStepID, firstStepID),
				})
			} else {
				steps = append(steps, guidedNextStep{
					Title:   "Draft a patch and rehearse the top step locally",
					Detail:  report.SanitizeTerminal(firstStepTitle),
					Command: fmt.Sprintf("lockshift fix %s && lockshift rehearse %s", firstStepID, firstStepID),
				})
			}
		} else {
			if tr {
				steps = append(steps, guidedNextStep{
					Title:   "İki ayrı zaman saatine göre riskleri incele",
					Command: "lockshift risk",
				})
			} else {
				steps = append(steps, guidedNextStep{
					Title:   "Inspect ranked risks across both clocks",
					Command: "lockshift risk",
				})
			}
		}
		if tr {
			steps = append(steps, guidedNextStep{
				Title:   "Kapsam dışı ve sınıflandırılmamış bulguları kontrol et",
				Command: "lockshift map --not-covered",
			})
			steps = append(steps, guidedNextStep{
				Title:   "Yeni gerilemeleri önlemek için CI taban çizgisi kaydet (veya yerel paneli aç)",
				Command: "lockshift ci --write-baseline",
			})
		} else {
			steps = append(steps, guidedNextStep{
				Title:   "Inspect coverage gaps and unclassified items",
				Command: "lockshift map --not-covered",
			})
			steps = append(steps, guidedNextStep{
				Title:   "Save a CI baseline to catch future regressions (or run `lockshift serve`)",
				Command: "lockshift ci --write-baseline",
			})
		}
	}

	// Ensure at most 3 steps are shown in guided output.
	if len(steps) > 3 {
		steps = steps[:3]
	}
	return steps
}

func printGuidedSummary(out io.Writer, sum guidedSummary, rep *risk.Report, inv *model.Inventory, tr bool) {
	fmt.Fprintln(out)
	if sum.KBStale {
		if tr {
			fmt.Fprintf(out, "UYARI: %s\n", rep.KBWarningTR)
		} else {
			fmt.Fprintf(out, "WARNING: %s\n", rep.KBWarningEN)
		}
	}

	assumedTag := ""
	if sum.Assumed {
		assumedTag = fmt.Sprintf(" [assumed: %s]", strings.Join(sum.AssumedFields, ", "))
	}

	if tr {
		fmt.Fprintf(out, "Yol: %s | Gizlilik (S): %s | Profiller: %s%s\n",
			sum.Path, sum.SecretFor, strings.Join(sum.Profiles, ", "), assumedTag)
		if sum.AdvisoryOnlyTR {
			fmt.Fprintln(out, "Not: tr-advisory yalnızca tavsiyedir — resmî bağlayıcı metin bulunamadı; planlama tarihleri eşleştirilen profilden alınır.")
		}
		fmt.Fprintln(out, "\nİki saat özeti:")
		fmt.Fprintf(out, "  - Şimdi kaydet, sonra oku (read-later) : %d öğe\n", sum.ReadLaterCount)
		fmt.Fprintf(out, "  - Sonra taklit et (forge-later)        : %d öğe\n", sum.ForgeLaterCount)
		fmt.Fprintf(out, "  - Bugün kırık (classical:broken)       : %d öğe\n", rep.LaneCounts[risk.LaneBrokenToday])
		fmt.Fprintf(out, "  - Uyarı (classical:warned)             : %d öğe\n", rep.LaneCounts[risk.LaneClassicalWarned])
	} else {
		fmt.Fprintf(out, "Path: %s | Secrecy (S): %s | Profiles: %s%s\n",
			sum.Path, sum.SecretFor, strings.Join(sum.Profiles, ", "), assumedTag)
		if sum.AdvisoryOnlyTR {
			fmt.Fprintln(out, "Note: tr-advisory is advisory-only — no official binding text found; planning dates come from the paired profile.")
		}
		fmt.Fprintln(out, "\nTwo-clock summary:")
		fmt.Fprintf(out, "  - Steal-now, read-later (traffic/data) : %d item(s)\n", sum.ReadLaterCount)
		fmt.Fprintf(out, "  - Forge-later (signatures/certs)       : %d item(s)\n", sum.ForgeLaterCount)
		fmt.Fprintf(out, "  - Broken today (classical:broken)      : %d item(s)\n", rep.LaneCounts[risk.LaneBrokenToday])
		fmt.Fprintf(out, "  - Precautionary (classical:warned)     : %d item(s)\n", rep.LaneCounts[risk.LaneClassicalWarned])
	}

	if len(rep.Deadlines) > 0 {
		dls := append([]risk.DeadlineRef(nil), rep.Deadlines...)
		sort.Slice(dls, func(i, j int) bool { return dls[i].Date < dls[j].Date })
		if tr {
			fmt.Fprintln(out, "  - Operasyonel P-256 CA son tarihleri (açık PKI uyumluluğu):")
		} else {
			fmt.Fprintln(out, "  - P-256 CA operational deadlines (public PKI compatibility):")
		}
		for _, dl := range dls {
			fmt.Fprintf(out, "      %s  %s (%s, %s)\n",
				dl.Date, report.SanitizeTerminal(dl.Vendor), report.SanitizeTerminal(term(string(dl.Status), tr)), report.SanitizeTerminal(term(string(dl.Provenance), tr)))
		}
	}

	if sum.Path == model.PathCommunity {
		if tr {
			fmt.Fprintln(out, "\nUYARI: Topluluk modu STATUS.md içeriğinin herkese açık olacağını varsayar; ham .lockshift/inventory.json dosyasını depoya göndermeyin.")
		} else {
			fmt.Fprintln(out, "\nWARNING: Community mode assumes STATUS.md may be public; do NOT commit raw .lockshift/inventory.json with unpatched weaknesses.")
		}
	}

	if !sum.IsGitRepo {
		if tr {
			fmt.Fprintln(out, "\nNot: Bu klasörde .git bulunamadı. scan/risk/plan/fix/rehearse çalışır; yalnızca `lockshift apply` temiz bir git ağacı ister (alternatif: `patch -p1`).")
		} else {
			fmt.Fprintln(out, "\nNote: No .git folder found. scan/risk/plan/fix/rehearse all work; only `lockshift apply` needs a clean git tree (or apply forward.patch with `patch -p1`).")
		}
	}

	if tr {
		fmt.Fprintln(out, "\nÖnemli: RSA-2048'in bugün kırıldığına dair kamuya açık bir bilgi yoktur. AES-128, SHA-256 ve parola özetleri bu varsayılan profilde bulgu değildir.")
		fmt.Fprintf(out, "Bilgi tabanı (KB) kontrol tarihi: %s | Bu araç sertifikasyon veya hukuki tavsiye değildir.\n", sum.KBCheckedDate)
		fmt.Fprintln(out, "\nSıradaki 3 adımınız:")
	} else {
		fmt.Fprintln(out, "\nNote: RSA-2048 is not publicly known to be broken today. AES-128, SHA-256, and password hashes are not findings under baseline-nist.")
		fmt.Fprintf(out, "Rule database (KB) checked: %s | Lockshift is not a certification or legal advice.\n", sum.KBCheckedDate)
		fmt.Fprintln(out, "\nYour 3 next steps:")
	}
	for i, s := range sum.NextSteps {
		fmt.Fprintf(out, "  %d. %s\n", i+1, report.SanitizeTerminal(s.Title))
		if s.Detail != "" {
			fmt.Fprintf(out, "     %s\n", report.SanitizeTerminal(s.Detail))
		}
		fmt.Fprintf(out, "     -> %s\n", s.Command)
	}

	if len(sum.FollowUps) > 0 {
		if tr {
			fmt.Fprintln(out, "\nVarsayılan (assumed) takip notları:")
		} else {
			fmt.Fprintln(out, "\nAssumed follow-up notes:")
		}
		for _, fu := range sum.FollowUps {
			fmt.Fprintf(out, "  - %s\n", fu)
		}
	}

	if !inv.Coverage.Complete {
		reason := ""
		if inv.Coverage.IncompleteReason != nil {
			reason = term(*inv.Coverage.IncompleteReason, tr)
		}
		if tr {
			fmt.Fprintf(out, "\nEksik tarama (%s) — exit %d. İncelemek için: lockshift map --not-covered\n", report.SanitizeTerminal(reason), ExitIncomplete)
		} else {
			fmt.Fprintf(out, "\nIncomplete scan (%s) — exit %d. Inspect with: lockshift map --not-covered\n", report.SanitizeTerminal(reason), ExitIncomplete)
		}
	}

	// Touch unused import guard for time in case future edits inspect clock.
	_ = time.RFC3339
}
