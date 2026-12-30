package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kekurttel/lockshift/internal/fix"
	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/plan"
	"github.com/kekurttel/lockshift/internal/rehearse"
	"github.com/kekurttel/lockshift/internal/report"
	"github.com/kekurttel/lockshift/internal/risk"
)

// splitPositionalAndFlags separates positional args from flag args so callers can
// pass positional arguments either before or after flags (e.g.
// `lockshift rehearse step-id --stage allow --speed`).
func splitPositionalAndFlags(args []string, valueFlags map[string]bool) (pos []string, flags []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name, _, hasEq := splitFlag(a)
			if !hasEq && valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return pos, flags
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func readFileRegularNoFollow(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

var safeStepSlugRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

func isSafeStepSlug(s string) bool {
	return safeStepSlugRE.MatchString(s) && !strings.Contains(s, "..")
}

var (
	riskLanes = []string{
		string(risk.LaneBrokenToday), string(risk.LaneOperationalDeadline), string(risk.LaneClassicalWeak),
		string(risk.LaneQuantumReadLater), string(risk.LaneClassicalWarned), string(risk.LaneQuantumForgeLater),
		string(risk.LaneDiversityAndPolicy), string(risk.LaneProfileOnly), string(risk.LaneTellUs), string(risk.LaneInventory),
	}
	riskBands = []string{string(risk.BandNow), string(risk.BandNext), string(risk.BandLater), string(risk.BandWatch)}
)

func cmdRisk(g globalOpts, args []string, stdout, stderr io.Writer) int {
	pos, flagArgs := splitPositionalAndFlags(args, map[string]bool{
		"--lane": true, "-lane": true,
		"--band": true, "-band": true,
		"--format": true, "-format": true,
	})
	fs := flag.NewFlagSet("risk", flag.ContinueOnError)
	laneFilter := fs.String("lane", "", "filter by risk lane")
	bandFilter := fs.String("band", "", "filter by Mosca band (now|next|later|watch)")
	format := fs.String("format", "text", "output format: text|json")
	explainOrder := fs.Bool("explain-order", false, "print canonical ranking order and exit")
	if code, stop := parseFlags(fs, flagArgs, 0, g.lang, stdout, stderr); stop {
		return code
	}
	if len(pos) > 0 {
		fmt.Fprintf(stderr, "error: unexpected positional argument %q\n", report.SanitizeTerminal(pos[0]))
		return ExitUsage
	}
	if *laneFilter != "" && !containsString(riskLanes, strings.ToLower(strings.TrimSpace(*laneFilter))) {
		fmt.Fprintf(stderr, "error: unknown --lane %q (expected %s)\n", report.SanitizeTerminal(*laneFilter), strings.Join(riskLanes, "|"))
		return ExitUsage
	}
	if *bandFilter != "" && !containsString(riskBands, strings.ToLower(strings.TrimSpace(*bandFilter))) {
		fmt.Fprintf(stderr, "error: unknown --band %q (expected %s)\n", report.SanitizeTerminal(*bandFilter), strings.Join(riskBands, "|"))
		return ExitUsage
	}
	if *explainOrder {
		if g.lang == "tr" {
			fmt.Fprintln(stdout, "Lockshift Sıralama Kuralı (karma sihirli skor yok):")
			fmt.Fprintln(stdout, "  1. broken-today          (klasik olarak kırık veya ifşa olmuş anahtarlar)")
			fmt.Fprintln(stdout, "  2. operational-deadline  (tarayıcı/OS P-256 CA son tarihleri — yalnızca açık PKI)")
			fmt.Fprintln(stdout, "  3. classical-weak        (3DES, RC4, eski DSA)")
			fmt.Fprintln(stdout, "  4. quantum-read-later    (şimdi kaydet, sonra oku: Q_family - bugün - M - S)")
			fmt.Fprintln(stdout, "  5. classical-warned      (256-bit ECC uyarı şeridi)")
			fmt.Fprintln(stdout, "  6. quantum-forge-later   (sonra taklit et: Q_family - bugün - M - V)")
			fmt.Fprintln(stdout, "  7. diversity-and-policy  (yalnızca kafes tabanlı çeşitlilik / ML-KEM-512 politikası)")
			fmt.Fprintln(stdout, "  8. profile-only          (yalnızca profil gereksinimi)")
			fmt.Fprintln(stdout, "  9. tell-us               (eksik bağlam / bilinmeyen kullanım)")
			fmt.Fprintln(stdout, " 10. inventory             (salt envanter)")
			fmt.Fprintln(stdout, "Eşitlik bozucular: maruziyet (internet > partner > internal > offline), önem (critical > important > normal), kolaylık (config > code > vendor), asset_id.")
		} else {
			fmt.Fprintln(stdout, "Lockshift Ranking Order (no blended magic score):")
			fmt.Fprintln(stdout, "  1. broken-today          (classically broken or exposed keys)")
			fmt.Fprintln(stdout, "  2. operational-deadline  (browser/OS P-256 CA cutoffs — public PKI only)")
			fmt.Fprintln(stdout, "  3. classical-weak        (3DES, RC4, obsolete DSA)")
			fmt.Fprintln(stdout, "  4. quantum-read-later    (store now, decrypt later: Q_family - today - M - S)")
			fmt.Fprintln(stdout, "  5. classical-warned      (256-bit ECC warned lane)")
			fmt.Fprintln(stdout, "  6. quantum-forge-later   (forge later: Q_family - today - M - V)")
			fmt.Fprintln(stdout, "  7. diversity-and-policy  (lattice-only agility / ML-KEM-512 policy)")
			fmt.Fprintln(stdout, "  8. profile-only          (profile-specific requirement)")
			fmt.Fprintln(stdout, "  9. tell-us               (missing context / unknown use)")
			fmt.Fprintln(stdout, " 10. inventory             (informational inventory)")
			fmt.Fprintln(stdout, "Tie-breakers: exposure (internet > partner > internal > offline), tier (critical > important > normal), effort (config > code > vendor), asset_id.")
		}
		return ExitOK
	}

	outFmt := strings.ToLower(*format)
	if g.jsonOut {
		outFmt = "json"
	}
	if outFmt != "text" && outFmt != "json" {
		fmt.Fprintf(stderr, "error: unsupported --format %q (expected text|json)\n", report.SanitizeTerminal(*format))
		return ExitUsage
	}

	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}
	inv, err := model.LoadInventory(filepath.Join(root, ".lockshift", "inventory.json"))
	if err != nil {
		fmt.Fprintf(stderr, "error: load inventory: %v (run lockshift scan first)\n", err)
		return ExitUsage
	}
	ws, warns, werr := loadWorkspaceIfExists(root)
	if werr != nil {
		fmt.Fprintf(stderr, "error: load workspace.yaml: %v\n", werr)
		return ExitUsage
	}
	for _, w := range warns {
		fmt.Fprintf(stderr, "warning: %s\n", report.SanitizeTerminal(w))
	}
	db, err := kb.Default()
	if err != nil {
		fmt.Fprintf(stderr, "error: load kb: %v\n", err)
		return ExitUsage
	}

	rep, err := risk.Evaluate(inv, ws, db, risk.Options{
		Clock:           g.clock,
		AsOf:            g.asOf,
		Profiles:        splitCSV(g.profile),
		Lang:            g.lang,
		IncludeAllScope: g.scope == "all",
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: risk evaluation failed: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	noteUnknownSystems(g, inv, stderr)
	if g.system != "" || *laneFilter != "" || *bandFilter != "" {
		sysSet := make(map[string]bool)
		for _, s := range splitCSV(g.system) {
			sysSet[s] = true
		}
		lf := strings.ToLower(strings.TrimSpace(*laneFilter))
		bf := strings.ToLower(strings.TrimSpace(*bandFilter))
		filtered := make([]risk.Item, 0, len(rep.Items))
		counts := make(map[risk.Lane]int)
		for _, it := range rep.Items {
			if len(sysSet) > 0 && !sysSet[it.System] {
				continue
			}
			if lf != "" && strings.ToLower(string(it.Lane)) != lf {
				continue
			}
			if bf != "" && strings.ToLower(string(it.Band)) != bf {
				continue
			}
			filtered = append(filtered, it)
			counts[it.Lane]++
		}
		rep.Items = filtered
		rep.LaneCounts = counts
	}

	if outFmt == "json" {
		return writeJSON(stdout, stderr, rep)
	}
	fmt.Fprint(stdout, report.SanitizeTerminalMultiline(risk.FormatText(rep, g.lang)))
	noteIncompleteInventory(inv, g.lang, stderr)
	return ExitOK
}

func cmdPlan(g globalOpts, args []string, stdout, stderr io.Writer) int {
	pos, flagArgs := splitPositionalAndFlags(args, map[string]bool{
		"--format": true, "-format": true,
		"--out": true, "-out": true,
		"--wave": true, "-wave": true,
		"--owner": true, "-owner": true,
	})
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	format := fs.String("format", "text", "output format: table|text|yaml|md|md-issues|json")
	outPath := fs.String("out", "", "write formatted output to file path")
	waveFilter := fs.Int("wave", 0, "filter displayed steps by wave number")
	ownerFilter := fs.String("owner", "", "filter displayed steps by owner")
	_ = fs.Bool("refresh", false, "refresh plan from current inventory")
	if code, stop := parseFlags(fs, flagArgs, 0, g.lang, stdout, stderr); stop {
		return code
	}
	if len(pos) > 0 {
		fmt.Fprintf(stderr, "error: unexpected positional argument %q\n", report.SanitizeTerminal(pos[0]))
		return ExitUsage
	}

	outFmt := strings.ToLower(*format)
	if g.jsonOut {
		outFmt = "json"
	}
	switch outFmt {
	case "table", "text", "yaml", "md", "md-issues", "json":
	default:
		fmt.Fprintf(stderr, "error: unsupported --format %q (expected table|text|yaml|md|md-issues|json)\n", report.SanitizeTerminal(*format))
		return ExitUsage
	}

	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}
	inv, err := model.LoadInventory(filepath.Join(root, ".lockshift", "inventory.json"))
	if err != nil {
		fmt.Fprintf(stderr, "error: load inventory: %v (run lockshift scan first)\n", err)
		return ExitUsage
	}
	ws, warns, werr := loadWorkspaceIfExists(root)
	if werr != nil {
		fmt.Fprintf(stderr, "error: load workspace.yaml: %v\n", werr)
		return ExitUsage
	}
	for _, w := range warns {
		fmt.Fprintf(stderr, "warning: %s\n", report.SanitizeTerminal(w))
	}
	var exc *model.ExceptionsFile
	excPath := filepath.Join(root, ".lockshift", "exceptions.yaml")
	if loadedExc, _, eerr := model.LoadExceptionsDoc(excPath); eerr == nil {
		exc = loadedExc
	} else if !os.IsNotExist(eerr) {
		fmt.Fprintf(stderr, "error: load exceptions.yaml: %v\n", eerr)
		return ExitUsage
	}

	db, err := kb.Default()
	if err != nil {
		fmt.Fprintf(stderr, "error: load kb: %v\n", err)
		return ExitUsage
	}

	planPath := filepath.Join(root, ".lockshift", "plan.yaml")
	var existingYAML []byte
	if b, rerr := readFileRegularNoFollow(planPath, 16<<20); rerr == nil {
		existingYAML = b
	} else if !os.IsNotExist(rerr) {
		fmt.Fprintf(stderr, "error: read existing plan.yaml: %v\n", rerr)
		return ExitUsage
	}

	rep, err := risk.Evaluate(inv, ws, db, risk.Options{
		Clock:           g.clock,
		AsOf:            g.asOf,
		Profiles:        splitCSV(g.profile),
		Lang:            g.lang,
		IncludeAllScope: g.scope == "all",
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: risk evaluation failed: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	res, err := plan.Build(rep, ws, exc, db, plan.Options{
		Clock:        g.clock,
		AsOf:         g.asOf,
		ExistingPlan: existingYAML,
		Lang:         g.lang,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: plan build failed: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	// Always persist the full unfiltered plan.yaml preserving hand-edited owner/due/notes and comments.
	if err := os.MkdirAll(filepath.Join(root, ".lockshift"), 0o755); err != nil {
		fmt.Fprintf(stderr, "error: mkdir .lockshift: %v\n", err)
		return ExitUsage
	}
	if err := plan.SaveYAMLPreserving(planPath, existingYAML, res); err != nil {
		fmt.Fprintf(stderr, "error: save plan.yaml: %v\n", err)
		return ExitUsage
	}

	display := res
	if *waveFilter > 0 || *ownerFilter != "" {
		cp := *res
		cp.Plan = res.Plan
		cp.Plan.Steps = nil
		own := strings.ToLower(strings.TrimSpace(*ownerFilter))
		for _, st := range res.Plan.Steps {
			if *waveFilter > 0 && st.Wave != *waveFilter {
				continue
			}
			if own != "" && strings.ToLower(st.Owner) != own {
				continue
			}
			cp.Plan.Steps = append(cp.Plan.Steps, st)
		}
		display = &cp
	}

	var payload []byte
	switch outFmt {
	case "yaml":
		if *waveFilter > 0 || *ownerFilter != "" {
			payload, err = plan.MergeYAMLPreserving(existingYAML, &display.Plan)
			if err != nil {
				fmt.Fprintf(stderr, "error: render plan yaml: %v\n", err)
				return ExitUsage
			}
		} else {
			payload, err = readFileRegularNoFollow(planPath, 16<<20)
			if err != nil {
				fmt.Fprintf(stderr, "error: read saved plan.yaml: %v\n", err)
				return ExitUsage
			}
		}
	case "md":
		payload = []byte(plan.FormatMarkdown(display, g.lang))
	case "md-issues":
		payload = []byte(plan.FormatIssuesMarkdown(display, g.lang))
	case "json":
		b, merr := json.MarshalIndent(display, "", "  ")
		if merr != nil {
			fmt.Fprintf(stderr, "error: json marshal: %v\n", merr)
			return ExitUsage
		}
		payload = append(b, '\n')
	default:
		payload = []byte(report.SanitizeTerminalMultiline(plan.FormatText(display, g.lang)))
	}

	if *outPath != "" {
		if err := writeFileAtomicNoFollow(*outPath, payload, 0o644); err != nil {
			fmt.Fprintf(stderr, "error: write %s: %v\n", report.SanitizeTerminal(*outPath), err)
			return ExitUsage
		}
		if g.jsonOut {
			return writeJSON(stdout, stderr, map[string]any{"format": outFmt, "path": *outPath, "bytes": len(payload), "plan": planPath})
		}
		fmt.Fprintf(stdout, "Wrote plan (%s) to %s (%d bytes); saved %s\n",
			outFmt, report.SanitizeTerminal(*outPath), len(payload), report.SanitizeTerminal(planPath))
		return ExitOK
	}
	_, _ = stdout.Write(payload)
	noteIncompleteInventory(inv, g.lang, stderr)
	return ExitOK
}

func cmdRehearse(g globalOpts, args []string, stdout, stderr io.Writer) int {
	pos, flagArgs := splitPositionalAndFlags(args, map[string]bool{
		"--stage": true, "-stage": true,
		"--config": true, "-config": true,
		"--format": true, "-format": true,
		"--clients": true, "-clients": true,
		"--mss": true, "-mss": true,
		"--timeout": true, "-timeout": true,
	})
	fs := flag.NewFlagSet("rehearse", flag.ContinueOnError)
	stageFlag := fs.String("stage", string(rehearse.DefaultStage), "rollout stage: observe|allow|prefer|disable")
	speedFlag := fs.Bool("speed", false, "run local Go crypto + loopback TLS 1.3 speed benchmark")
	configPath := fs.String("config", "", "optional config file override (nginx/sql/etc.)")
	format := fs.String("format", "text", "output format: text|json")
	clients := fs.String("clients", "all", "client profile set (this version always runs all of them)")
	_ = fs.Bool("split-hello", true, "run fragmented ClientHello tests (always on)")
	noMiddlebox := fs.Bool("no-middlebox", false, "skip fault-injection middlebox self-tests")
	mssFlag := fs.Int("mss", rehearse.DefaultMSSBytes, "TCP MSS bytes for IW10 computation")
	timeout := fs.Duration("timeout", 60*time.Second, "rehearsal timeout")
	_ = fs.Bool("with-certs", false, "include cert chain notes")
	if code, stop := parseFlags(fs, flagArgs, 0, g.lang, stdout, stderr); stop {
		return code
	}
	if len(pos) > 1 {
		fmt.Fprintf(stderr, "error: usage: lockshift rehearse [<step-id>] [--stage observe|allow|prefer|disable] [--speed] [--config <path>] [--format text|json]\n")
		return ExitUsage
	}

	outFmt := strings.ToLower(*format)
	if g.jsonOut {
		outFmt = "json"
	}
	if outFmt != "text" && outFmt != "json" {
		fmt.Fprintf(stderr, "error: unsupported --format %q (expected text|json)\n", report.SanitizeTerminal(*format))
		return ExitUsage
	}

	if *clients != "all" {
		fmt.Fprintf(stderr, "warning: --clients %s is not supported yet; all client profiles are rehearsed\n", report.SanitizeTerminal(*clients))
	}

	stage := rehearse.Stage(strings.ToLower(strings.TrimSpace(*stageFlag)))
	if !stage.Valid() {
		fmt.Fprintf(stderr, "error: invalid --stage %q (expected observe|allow|prefer|disable)\n", report.SanitizeTerminal(*stageFlag))
		return ExitUsage
	}

	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}

	stepID := ""
	if len(pos) == 1 {
		stepID = pos[0]
		if !isSafeStepSlug(stepID) {
			fmt.Fprintf(stderr, "error: invalid step-id %q\n", report.SanitizeTerminal(stepID))
			return ExitUsage
		}
		// A mistyped step would be rehearsed with a stock configuration and get a verdict.
		if p, _, perr := findPlanStep(root, stepID); perr != nil && p != nil && *configPath == "" {
			ids := make([]string, 0, len(p.Steps))
			for _, st := range p.Steps {
				ids = append(ids, st.ID)
			}
			hint := "see lockshift plan for the step ids"
			if near := closestName(stepID, ids); near != "" {
				hint = "did you mean " + near + "?"
			}
			fmt.Fprintf(stderr, "error: step %q is not in the plan (%s)\n", report.SanitizeTerminal(stepID), report.SanitizeTerminal(hint))
			return ExitUsage
		}
	}

	// Standalone --speed run when no step-id or config is specified.
	if *speedFlag && stepID == "" && *configPath == "" {
		sp, serr := rehearse.RunSpeedBenchmark(rehearse.SpeedOptions{
			WarmupOps:  3,
			Iterations: 20,
			Clock:      g.clock,
		})
		if serr != nil {
			fmt.Fprintf(stderr, "error: speed benchmark failed: %s\n", report.SanitizeTerminal(serr.Error()))
			return ExitUsage
		}
		saveDir := filepath.Join(root, ".lockshift", "rehearsals")
		if err := os.MkdirAll(saveDir, 0o755); err == nil {
			if b, merr := json.MarshalIndent(sp, "", "  "); merr == nil {
				_ = writeFileAtomicNoFollow(filepath.Join(saveDir, "speed.json"), append(b, '\n'), 0o644)
			}
		}
		if outFmt == "json" {
			return writeJSON(stdout, stderr, sp)
		}
		fmt.Fprint(stdout, formatSpeedText(sp))
		return ExitOK
	}

	if stepID == "" {
		stepID = "default"
	}

	baseline := rehearse.ServerConfig{
		Label:       "baseline",
		GroupMode:   rehearse.GroupModeClassicalOnly,
		MinVersion:  tls.VersionTLS12,
		MaxVersion:  tls.VersionTLS13,
		CertProfile: rehearse.CertECDSAP384,
		ChainLength: 2,
	}
	planned := rehearse.ServerConfig{
		Label:       "planned",
		GroupMode:   rehearse.GroupModeHybridPreferred,
		MinVersion:  tls.VersionTLS12,
		MaxVersion:  tls.VersionTLS13,
		CertProfile: rehearse.CertECDSAP384,
		ChainLength: 2,
	}
	if stage == rehearse.StageDisable {
		planned.GroupMode = rehearse.GroupModeHybridOnly
	}
	budgetReq := rehearse.BudgetRequest{
		IncludeUDPMTU: false,
	}

	// Load config override or discover workspace configs referenced by the step.
	recipe, back, unpatched := "", rehearse.BackPatchNone, ""
	if *configPath != "" {
		raw, rerr := readFileRegularNoFollow(*configPath, 4<<20)
		if rerr != nil {
			fmt.Fprintf(stderr, "error: read --config %s: %s\n", report.SanitizeTerminal(*configPath), report.SanitizeTerminal(rerr.Error()))
			return ExitUsage
		}
		applyConfigTextToRehearsal(string(raw), *configPath, &planned, &budgetReq)
	} else {
		recipe, back, unpatched = discoverWorkspaceRehearsalConfig(root, stepID, &baseline, &planned, &budgetReq)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	rep, err := rehearse.RunRehearsal(ctx, rehearse.RehearsalRequest{
		ID:            stepID,
		StepID:        stepID,
		Stage:         stage,
		Baseline:      baseline,
		Planned:       planned,
		Budget:        budgetReq,
		MSSBytes:      *mssFlag,
		DisallowRSAKT: stage == rehearse.StageDisable,
		CheckRollback: true,
		Recipe:          recipe,
		BackPatch:       back,
		UnpatchedGroups: unpatched,
		SkipMiddlebox: *noMiddlebox,
		Clock:         g.clock,
		ToolVersion:   toolVersion,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: rehearsal failed: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	var speedRep *rehearse.SpeedReport
	if *speedFlag {
		sp, serr := rehearse.RunSpeedBenchmark(rehearse.SpeedOptions{
			WarmupOps:  3,
			Iterations: 20,
			Clock:      g.clock,
		})
		if serr != nil {
			fmt.Fprintf(stderr, "error: speed benchmark failed: %s\n", report.SanitizeTerminal(serr.Error()))
			return ExitUsage
		}
		speedRep = sp
	}

	// Persist .lockshift/rehearsals/<step-id>.json atomically.
	rehPath := filepath.Join(root, ".lockshift", "rehearsals", stepID+".json")
	data, merr := json.MarshalIndent(rep, "", "  ")
	if merr != nil {
		fmt.Fprintf(stderr, "error: marshal rehearsal report: %v\n", merr)
		return ExitUsage
	}
	data = append(data, '\n')
	if err := writeFileAtomicNoFollow(rehPath, data, 0o644); err != nil {
		fmt.Fprintf(stderr, "error: write %s: %v\n", report.SanitizeTerminal(rehPath), err)
		return ExitUsage
	}

	if outFmt == "json" {
		if speedRep != nil {
			_ = writeJSON(stdout, stderr, map[string]any{
				"rehearsal": rep,
				"speed":     speedRep,
			})
		} else {
			_, _ = stdout.Write(data)
		}
	} else {
		fmt.Fprint(stdout, formatRehearsalText(rep))
		if speedRep != nil {
			fmt.Fprintln(stdout)
			fmt.Fprint(stdout, formatSpeedText(speedRep))
		}
	}

	if rep.Verdict == rehearse.VerdictStop {
		return ExitFindings
	}
	return ExitOK
}

var (
	nginxProtoRE        = regexp.MustCompile(`(?im)^\s*ssl_protocols\s+([^;#]+);`)
	nginxCiphersRE      = regexp.MustCompile(`(?im)^\s*ssl_ciphers\s+([^;#]+);`)
	nginxCertRE         = regexp.MustCompile(`(?im)^\s*ssl_certificate\s+([^;#]+);`)
	nginxLargeHeaderRE  = regexp.MustCompile(`(?im)^\s*large_client_header_buffers\s+\d+\s+([0-9]+[kKmM]?)\s*;`)
	nginxProxyBufRE     = regexp.MustCompile(`(?im)^\s*proxy_buffer_size\s+([0-9]+[kKmM]?)\s*;`)
	apacheFieldSizeRE   = regexp.MustCompile(`(?im)^\s*LimitRequestFieldSize\s+([0-9]+)`)
	haproxyBufSizeRE    = regexp.MustCompile(`(?im)^\s*tune\.bufsize\s+([0-9]+)`)
	sqlColumnRE         = regexp.MustCompile(`(?im)\b([a-z_][a-z0-9_]*)\s+(varbinary|binary|varchar|char)\s*\(\s*(\d+)\s*\)`)
	// Whole words of a column name (06 §10), so that product, stage or active do not count as ct, tag or sig.
	cryptoColumnNameRE  = regexp.MustCompile(`(?i)(?:^|_)(sig|signature|signed|ct|ciphertext|kem|wrap|wrapped|jwt|jws|envelope|dek|pubkey|(?:public|host|encrypted|enc|wrapped|session|data)_key)(?:_|$)`)
	sigColumnNameRE     = regexp.MustCompile(`(^|_)(sig|signature|signed|jwt|jws)(_|$)`)
	mldsaMentionRE      = regexp.MustCompile(`(?i)\b(ML[-_]?DSA[-_]?(?:44|65|87))\b`)
	cookieJWTContextRE  = regexp.MustCompile(`(?i)\b(cookie|set-cookie|jwt|jws|session)\b`)
)

func parseByteSize(raw string) int {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" {
		return 0
	}
	mult := 1
	if strings.HasSuffix(raw, "k") {
		mult = 1024
		raw = strings.TrimSuffix(raw, "k")
	} else if strings.HasSuffix(raw, "m") {
		mult = 1024 * 1024
		raw = strings.TrimSuffix(raw, "m")
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 {
		return 0
	}
	return n * mult
}

func applyConfigTextToRehearsal(text, path string, planned *rehearse.ServerConfig, budget *rehearse.BudgetRequest) {
	rehearse.ApplyGroupConfig(planned, text, path)

	if m := nginxProtoRE.FindStringSubmatch(text); m != nil {
		toks := strings.Fields(strings.ToUpper(m[1]))
		var has11, has12, has13 bool
		for _, tok := range toks {
			switch tok {
			case "TLSV1", "TLSV1.0", "TLSV1.1":
				has11 = true
			case "TLSV1.2":
				has12 = true
			case "TLSV1.3":
				has13 = true
			}
		}
		if has11 {
			planned.AllowTLS11 = true
			planned.MinVersion = tls.VersionTLS11
		} else if has12 {
			planned.MinVersion = tls.VersionTLS12
		} else if has13 {
			planned.MinVersion = tls.VersionTLS13
		}
		if has13 {
			planned.MaxVersion = tls.VersionTLS13
		} else if has12 {
			planned.MaxVersion = tls.VersionTLS12
		}
	}

	if m := nginxCiphersRE.FindStringSubmatch(text); m != nil {
		for _, tok := range strings.Split(m[1], ":") {
			t := strings.ToUpper(strings.TrimSpace(tok))
			if strings.HasPrefix(t, "!") || strings.HasPrefix(t, "-") {
				continue
			}
			if t == "KRSA" || t == "AES128-SHA" || t == "AES256-SHA" || t == "AES128-SHA256" || t == "AES256-SHA256" || t == "DES-CBC3-SHA" {
				planned.AllowRSAKT = true
			}
		}
	}

	if m := nginxCertRE.FindStringSubmatch(text); m != nil {
		low := strings.ToLower(m[1])
		switch {
		case strings.Contains(low, "mldsa-87") || strings.Contains(low, "mldsa87"):
			planned.CertProfile = rehearse.CertMLDSA87
		case strings.Contains(low, "mldsa-65") || strings.Contains(low, "mldsa65"):
			planned.CertProfile = rehearse.CertMLDSA65
		case strings.Contains(low, "mldsa-44") || strings.Contains(low, "mldsa44"):
			planned.CertProfile = rehearse.CertMLDSA44
		case strings.Contains(low, "p384") || strings.Contains(low, "secp384"):
			planned.CertProfile = rehearse.CertECDSAP384
		case strings.Contains(low, "rsa"):
			planned.CertProfile = rehearse.CertRSA2048
		case strings.Contains(low, "p256") || strings.Contains(low, "ecdsa"):
			planned.CertProfile = rehearse.CertECDSAP256
		}
	}

	if m := nginxLargeHeaderRE.FindStringSubmatch(text); m != nil {
		if n := parseByteSize(m[1]); n > 0 {
			budget.Overrides.NginxClientHeaderBytes = n
		}
	}
	if m := nginxProxyBufRE.FindStringSubmatch(text); m != nil {
		if n := parseByteSize(m[1]); n > 0 {
			budget.Overrides.NginxProxyBufferBytes = n
		}
	}
	if m := apacheFieldSizeRE.FindStringSubmatch(text); m != nil {
		if n := parseByteSize(m[1]); n > 0 {
			budget.Overrides.ApacheFieldSizeBytes = n
		}
	}
	if m := haproxyBufSizeRE.FindStringSubmatch(text); m != nil {
		if n := parseByteSize(m[1]); n > 0 {
			budget.Overrides.HAProxyBufSizeBytes = n
		}
	}
	if strings.Contains(strings.ToLower(text), "quic") || strings.Contains(strings.ToLower(text), "http3") || strings.Contains(strings.ToLower(text), "dtls") {
		budget.IncludeUDPMTU = true
	}

	if cookieJWTContextRE.MatchString(text) {
		for _, m := range mldsaMentionRE.FindAllStringSubmatch(text, -1) {
			alg := strings.ToUpper(strings.ReplaceAll(m[1], "_", "-"))
			if strings.HasPrefix(alg, "MLDSA") {
				alg = "ML-DSA-" + strings.TrimPrefix(strings.TrimPrefix(alg, "MLDSA"), "-")
			}
			budget.JWTAlgorithms = appendUniqueStr(budget.JWTAlgorithms, alg)
		}
	}

	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".sql" || strings.Contains(strings.ToUpper(text), "CREATE TABLE") || strings.Contains(strings.ToUpper(text), "ALTER TABLE") {
		for _, m := range sqlColumnRE.FindAllStringSubmatch(text, -1) {
			col, colType, widthStr := m[1], strings.ToUpper(m[2]), m[3]
			if !cryptoColumnNameRE.MatchString(col) {
				continue
			}
			w, err := strconv.Atoi(widthStr)
			if err != nil || w <= 0 {
				continue
			}
			isText := colType == "VARCHAR" || colType == "CHAR"
			alg := "" // public and host keys: check both
			switch low := strings.ToLower(col); {
			case sigColumnNameRE.MatchString(low):
				alg = "ML-DSA-65"
			case !strings.Contains(low, "public") && !strings.Contains(low, "pubkey") && !strings.Contains(low, "host"):
				alg = "ML-KEM-768"
			}
			budget.SQLColumns = append(budget.SQLColumns, rehearse.SQLColumnCheck{
				Column:      col,
				Type:        fmt.Sprintf("%s(%d)", colType, w),
				WidthBytes:  w,
				IsText:      isText,
				LimitSource: "config",
				Algorithm:   alg,
			})
		}
	}
}

func appendUniqueStr(sl []string, v string) []string {
	for _, x := range sl {
		if x == v {
			return sl
		}
	}
	return append(sl, v)
}

// discoverWorkspaceRehearsalConfig reads the files of a step into today's (baseline) and the
// patched (planned) server settings, and reports the step's recipe and whether the drafted
// back.patch really undoes the forward patch.
func discoverWorkspaceRehearsalConfig(root, stepID string, baseline, planned *rehearse.ServerConfig, budget *rehearse.BudgetRequest) (recipe string, back rehearse.BackPatchCheck, unpatched string) {
	target := planned.GroupMode
	// First check if the step exists in .lockshift/plan.yaml and references specific files.
	seen := make(map[string]bool)
	var files []string
	if p, _, err := model.LoadPlanDoc(filepath.Join(root, ".lockshift", "plan.yaml")); err == nil && p != nil {
		var stepAssets map[string]bool
		for _, st := range p.Steps {
			if st.ID == stepID {
				recipe = st.Recipe
				stepAssets = make(map[string]bool, len(st.Assets))
				for _, aid := range st.Assets {
					stepAssets[aid] = true
				}
				break
			}
		}
		if len(stepAssets) > 0 {
			if inv, ierr := model.LoadInventory(filepath.Join(root, ".lockshift", "inventory.json")); ierr == nil && inv != nil {
				for _, a := range inv.Assets {
					if !stepAssets[a.ID] || a.Locator.File == "" {
						continue
					}
					fp := a.Locator.File
					if !filepath.IsAbs(fp) {
						fp = filepath.Join(root, fp)
					}
					if !seen[fp] {
						seen[fp] = true
						files = append(files, fp)
					}
				}
			}
		}
	}
	if len(files) == 0 {
		for _, cand := range []string{"nginx.conf", "conf/nginx.conf", "etc/nginx/nginx.conf", "schema.sql"} {
			fp := filepath.Join(root, cand)
			if _, err := os.Stat(fp); err == nil && !seen[fp] {
				seen[fp] = true
				files = append(files, fp)
			}
		}
	}
	// Build an in-memory map of drafted forward.patch results so `lockshift rehearse <step-id>`
	// tests the PLANNED post-patch config without mutating repository files on disk.
	patchedOverlay := make(map[string]string)
	if isSafeStepSlug(stepID) {
		fwdPath := filepath.Join(root, ".lockshift", "patches", stepID, "forward.patch")
		if fwdBytes, ferr := readFileRegularNoFollow(fwdPath, 16<<20); ferr == nil && len(strings.TrimSpace(string(fwdBytes))) > 0 {
			if pfs, perr := fix.ParseUnifiedDiff(fwdBytes); perr == nil {
				for _, pf := range pfs {
					absTarget := filepath.Join(root, filepath.FromSlash(pf.RelPath))
					if origBytes, oerr := readFileRegularNoFollow(absTarget, 4<<20); oerr == nil {
						if afterBytes, aerr := fix.ApplyUnifiedDiffInMemory(origBytes, pf); aerr == nil {
							patchedOverlay[filepath.Clean(absTarget)] = string(afterBytes)
							if !seen[absTarget] {
								seen[absTarget] = true
								files = append(files, absTarget)
							}
						}
					}
				}
			}
		}
	}
	if len(patchedOverlay) > 0 {
		back = checkBackPatch(root, stepID, patchedOverlay)
	}
	var ignored rehearse.BudgetRequest
	for _, fp := range files {
		raw, err := readFileRegularNoFollow(fp, 4<<20)
		if err != nil {
			continue
		}
		applyConfigTextToRehearsal(string(raw), fp, baseline, &ignored)
		if overlayText, ok := patchedOverlay[filepath.Clean(fp)]; ok {
			applyConfigTextToRehearsal(overlayText, fp, planned, budget)
			continue
		}
		applyConfigTextToRehearsal(string(raw), fp, planned, budget)
	}
	// Before lockshift fix the files still say what the step wants to change. Rehearse the
	// target then, and let the verdict say so, instead of failing today's setting.
	weak := planned.GroupMode == rehearse.GroupModeClassicalOnly || planned.GroupMode == rehearse.GroupModeHybridSupported
	if recipe != "" && len(patchedOverlay) == 0 && planned.GroupSource != "" && weak {
		unpatched = planned.GroupSource
		planned.GroupMode, planned.GroupSource = target, ""
	}
	return recipe, back, unpatched
}

// checkBackPatch applies back.patch to the patched text in memory and compares with the files on disk.
func checkBackPatch(root, stepID string, patched map[string]string) rehearse.BackPatchCheck {
	raw, err := readFileRegularNoFollow(filepath.Join(root, ".lockshift", "patches", stepID, "back.patch"), 16<<20)
	if err != nil {
		return rehearse.BackPatchFails
	}
	pfs, err := fix.ParseUnifiedDiff(raw)
	if err != nil {
		return rehearse.BackPatchFails
	}
	restored := make(map[string]bool, len(pfs))
	for _, pf := range pfs {
		abs := filepath.Clean(filepath.Join(root, filepath.FromSlash(pf.RelPath)))
		after, ok := patched[abs]
		if !ok {
			continue
		}
		orig, oerr := readFileRegularNoFollow(abs, 4<<20)
		got, aerr := fix.ApplyUnifiedDiffInMemory([]byte(after), pf)
		if oerr != nil || aerr != nil || !bytes.Equal(got, orig) {
			return rehearse.BackPatchFails
		}
		restored[abs] = true
	}
	if len(restored) != len(patched) {
		return rehearse.BackPatchFails
	}
	return rehearse.BackPatchRestores
}

func formatRehearsalText(rep *rehearse.RehearsalReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Verdict: %s (step=%s stage=%s)\n", rep.Verdict, report.SanitizeTerminal(rep.StepID), rep.Stage)
	fmt.Fprintf(&b, "  rehearsed groups: %s (from: %s)\n", rep.PlannedGroupMode, report.SanitizeTerminal(rep.PlannedSource))
	for _, c := range rep.PlannedClients {
		alertStr := ""
		if c.TLSAlert != nil {
			alertStr = fmt.Sprintf(" alert %d (%s)", c.TLSAlert.Code, c.TLSAlert.Name)
		}
		hrr := "no"
		if c.HRRTriggered {
			hrr = "yes"
		}
		grp := c.NegotiatedGroup
		if grp == "" {
			grp = "—"
		}
		result := c.Result
		if c.Result == "fail" && c.Expected == "reject" {
			result = "rejected-ok"
		} else if c.Result == "fail" && c.Expected == "optional" {
			result = "not offered"
		}
		fmt.Fprintf(&b, "  %-18s %-8s %-26s %-13s HRR=%-3s CH=%dB RTT=%d (measured)%s\n",
			c.Profile, c.NegotiatedVersion, grp, result, hrr, c.ClientHelloBytes, c.RoundTripsMeasured, alertStr)
	}
	for _, s := range rep.StopReasons {
		fmt.Fprintf(&b, "  STOP: %s\n", report.SanitizeTerminal(s))
	}
	for _, c := range rep.Conditions {
		fmt.Fprintf(&b, "  condition: %s\n", report.SanitizeTerminal(c))
	}
	fmt.Fprintf(&b, "  IW10 extra RTT: %d (%s)\n", rep.ExtraRTTIW10, rep.ExtraRTTIW10Basis)
	fmt.Fprintf(&b, "  split ClientHello: all_passed=%v\n", rep.SplitHello.AllPassed)
	rb := "no"
	if rep.RollbackVerified {
		rb = "yes"
	}
	if !strings.HasPrefix(rep.RollbackBasis, "back.patch") {
		rb = "not tested yet"
	}
	fmt.Fprintf(&b, "  rollback verified: %s (%s)\n", rb, rep.RollbackBasis)
	fmt.Fprintf(&b, "  caveat: %s\n", rep.UnobservedNotice)
	return b.String()
}

func formatSpeedText(sp *rehearse.SpeedReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Speed benchmark (%s/%s, %d CPUs, %s, %s)\n",
		sp.Machine.OS, sp.Machine.Arch, sp.Machine.NumCPU, sp.Machine.GoVersion, sp.Machine.Timestamp)
	for _, op := range sp.Ops {
		fmt.Fprintf(&b, "  %-12s %-8s median=%.0fus  p95=%.0fus  ops/s=%.0f\n",
			op.Algorithm, op.Operation, op.MedianUS, op.P95US, op.OpsPerSec)
	}
	for _, hs := range sp.Handshakes {
		fmt.Fprintf(&b, "  %-32s median=%.2fms  p95=%.2fms  rps=%.0f\n",
			hs.Label, hs.MedianMS, hs.P95MS, hs.RPS)
	}
	return b.String()
}

type explainDoc struct {
	ID         string         `json:"id"`
	Kind       string         `json:"kind"`
	Title      string         `json:"title"`
	Summary    string         `json:"summary"`
	Facts      []string       `json:"facts,omitempty"`
	Checked    string         `json:"checked"`
	Sources    []kb.SourceRef `json:"sources,omitempty"`
	Provenance string         `json:"provenance,omitempty"`
}

type termInfo struct {
	TitleEN string
	TitleTR string
	DescEN  string
	DescTR  string
	URL     string
	Prov    string
	FactsEN []string
	FactsTR []string
}

var builtinExplainTerms = map[string]termInfo{
	"x-groups-flat": {
		TitleEN: "X-GROUPS-FLAT — Flat ':' TLS group list trap",
		TitleTR: "X-GROUPS-FLAT — Düz ':' TLS grup listesi tuzağı",
		DescEN:  "OpenSSL/nginx group lists using ':' (e.g. X25519MLKEM768:X25519) treat both groups at equal preference. A client sending only an X25519 key_share stays on classical X25519 with no HelloRetryRequest. Use tiered '/' syntax (X25519MLKEM768 / X25519) to prefer hybrid key exchange.",
		DescTR:  "':' kullanan OpenSSL/nginx grup listeleri (ör. X25519MLKEM768:X25519) her iki grubu eşit öncelikte görür. Yalnızca X25519 key_share gönderen bir istemci, HelloRetryRequest olmadan klasik X25519'da kalır. Hibrit anahtar değişimini tercih etmek için kademeli '/' sözdizimini (X25519MLKEM768 / X25519) kullanın.",
		URL:     "https://docs.openssl.org/3.5/man3/SSL_CTX_set1_groups_list/",
		Prov:    "official",
	},
	"x-groups-nofallback": {
		TitleEN: "X-GROUPS-NOFALLBACK — Hybrid-only group list without classical fallback",
		TitleTR: "X-GROUPS-NOFALLBACK — Klasik geri dönüşsüz salt-hibrit grup listesi",
		DescEN:  "Configuring only hybrid groups (without classical fallback) breaks clients that do not yet support X25519MLKEM768. Only disable classical fallback at --stage disable after telemetry confirms client readiness.",
		DescTR:  "Yalnızca hibrit grupları yapılandırmak (klasik geri dönüş olmadan) X25519MLKEM768 desteklemeyen istemcileri bozar. Klasik geri dönüşü yalnızca telemetri hazır olduğunu doğruladıktan sonra --stage disable aşamasında kapatın.",
		URL:     "https://docs.openssl.org/3.5/man3/SSL_CTX_set1_groups_list/",
		Prov:    "official",
	},
	"cfg-ossl-default-bug": {
		TitleEN: "CFG-OSSL-DEFAULT-BUG — OpenSSL 3.5.0–3.5.5 / 3.6.0–3.6.1 DEFAULT bug (CVE-2026-2673)",
		TitleTR: "CFG-OSSL-DEFAULT-BUG — OpenSSL 3.5.0–3.5.5 / 3.6.0–3.6.1 DEFAULT hatası (CVE-2026-2673)",
		DescEN:  "Using DEFAULT in OpenSSL group lists on unpatched 3.5.0–3.5.5 or 3.6.0–3.6.1 may fail to trigger hybrid HRR properly. Verify behavior with T2 probing rather than relying solely on version strings, as distros may backport fixes.",
		DescTR:  "Yamalanmamış OpenSSL 3.5.0–3.5.5 veya 3.6.0–3.6.1 sürümlerinde grup listelerinde DEFAULT kullanmak hibrit HRR'yi doğru tetiklemeyebilir. Dağıtımlar yamayı geri taşıyabildiğinden yalnızca sürüm dizgesine güvenmek yerine T2 yoklamasıyla davranışı doğrulayın.",
		URL:     "https://openssl-library.org/news/openssl-3.5-notes/",
		Prov:    "official",
	},
	"go-tls-godebug": {
		TitleEN: "GO-TLS-GODEBUG — go.mod go-line trap for hybrid TLS",
		TitleTR: "GO-TLS-GODEBUG — Hibrit TLS için go.mod sürüm satırı tuzağı",
		DescEN:  "Even when compiled with Go 1.24+, a main module whose go.mod specifies go < 1.24 defaults GODEBUG tlskyber/tlsmlkem compatibility settings that can disable X25519MLKEM768 unless updated.",
		DescTR:  "Go 1.24+ ile derlense bile go.mod dosyasında go < 1.24 yazan bir ana modül, X25519MLKEM768'i devre dışı bırakabilen geriye dönük GODEBUG varsayılanlarını etkinleştirir.",
		URL:     "https://go.dev/doc/go1.24#cryptotls",
		Prov:    "official",
	},
	"net-tls-rsakt": {
		TitleEN: "NET-TLS-RSAKT — TLS 1.2 static RSA key transport",
		TitleTR: "NET-TLS-RSAKT — TLS 1.2 statik RSA anahtar taşıma",
		DescEN:  "Static RSA key transport lacks forward secrecy: a compromised server private key allows past recorded traffic to be decrypted immediately. Disable static RSA cipher suites and use TLS 1.3 or ECDHE.",
		DescTR:  "Statik RSA anahtar taşıma ileriye dönük gizlilikten yoksundur: sunucu özel anahtarının ele geçirilmesi geçmişte kaydedilmiş trafiğin hemen çözülmesine yol açar. Statik RSA şifre takımlarını kapatıp TLS 1.3 veya ECDHE kullanın.",
		URL:     "https://www.rfc-editor.org/rfc/rfc8446",
		Prov:    "official",
	},
	"cert-p256-ca": {
		TitleEN: "CERT-P256-CA — P-256 public CA key browser distrust deadline",
		TitleTR: "CERT-P256-CA — P-256 açık CA anahtarı tarayıcı güvensizlik son tarihi",
		DescEN:  "Major root programs are retiring public TLS chains containing P-256 CA keys (Apple/Chrome/Edge/Firefox 2027-03-15, Windows root 2027-02-23 [secondary]). Private internal PKI chains are outside browser root-program rules.",
		DescTR:  "Büyük kök programları P-256 CA anahtarı içeren açık TLS zincirlerini kullanımdan kaldırıyor (Apple/Chrome/Edge/Firefox 2027-03-15, Windows kökü 2027-02-23 [ikincil]). Özel iç PKI zincirleri tarayıcı kök programı kurallarının dışındadır.",
		URL:     "https://blog.google/security/keeping-https-connections-safe-in-chrome/",
		Prov:    "official",
	},
	"mosca": {
		TitleEN: "Mosca inequality (two separate clocks)",
		TitleTR: "Mosca eşitsizliği (iki ayrı saat)",
		DescEN:  "Lockshift evaluates two separate clocks and never blends them into one score: Read-later slack = Q_family - today - M - S (secret retention), and Forge-later slack = Q_family - today - M - V (trust/verification lifetime).",
		DescTR:  "Lockshift iki ayrı saati değerlendirir ve tek bir skora karıştırmaz: Sonra-oku payı = Q_family - bugün - M - S (gizlilik süresi) ve Sonra-taklit-et payı = Q_family - bugün - M - V (doğrulama/güven ömrü).",
		URL:     "https://csrc.nist.gov/pubs/ir/8547/ipd",
		Prov:    "standard-derived",
	},
	"hndl": {
		TitleEN: "HNDL — Harvest Now, Decrypt Later (read-later clock)",
		TitleTR: "HNDL — Şimdi Kaydet, Sonra Çöz (sonra-oku saati)",
		DescEN:  "Traffic or encrypted data recorded today could be decrypted once a cryptographically relevant quantum computer (CRQC) exists. Applies to transport-kex and data-encryption assets whenever migration + secrecy years reach the planning horizon.",
		DescTR:  "Bugün kaydedilen trafik veya şifreli veri, kriptografik açıdan yeterli bir kuantum bilgisayar (CRQC) ortaya çıktığında çözülebilir. Göç + gizlilik süresi planlama ufkuna ulaştığında transport-kex ve data-encryption varlıklarına uygulanır.",
		URL:     "https://csrc.nist.gov/pubs/ir/8547/ipd",
		Prov:    "official",
	},
	"hrr": {
		TitleEN: "HRR — TLS 1.3 HelloRetryRequest",
		TitleTR: "HRR — TLS 1.3 HelloRetryRequest",
		DescEN:  "When a client's first ClientHello does not include a key_share for the server's preferred group (e.g. X25519MLKEM768), the server sends a HelloRetryRequest asking the client to retry with that group — adding 1 RTT only when needed.",
		DescTR:  "İstemcinin ilk ClientHello mesajı sunucunun tercih ettiği grup için (ör. X25519MLKEM768) bir key_share içermiyorsa, sunucu yalnızca gerektiğinde +1 RTT ekleyerek o grupla yeniden denemeyi isteyen bir HelloRetryRequest gönderir.",
		URL:     "https://www.rfc-editor.org/rfc/rfc8446#section-4.1.4",
		Prov:    "official",
	},
	"size-intolerant": {
		TitleEN: "size-intolerant middlebox classification",
		TitleTR: "size-intolerant ara kutu sınıflandırması",
		DescEN:  "When a server completes a normal small ClientHello (T5) but drops or resets a padded ClientHello matching the hybrid size (T6, RFC 7685), the path is classified as size-intolerant rather than classical-only.",
		DescTR:  "Sunucu normal küçük ClientHello'yu (T5) tamamlayıp hibrit boyutuna doldurulmuş ClientHello'yu (T6, RFC 7685) düşürür veya sıfırlarsa, yol classical-only yerine size-intolerant olarak sınıflandırılır.",
		URL:     "https://www.rfc-editor.org/rfc/rfc7685",
		Prov:    "official",
	},
}

func cmdExplain(g globalOpts, args []string, stdout, stderr io.Writer) int {
	pos, flagArgs := splitPositionalAndFlags(args, nil)
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	if code, stop := parseFlags(fs, flagArgs, 0, g.lang, stdout, stderr); stop {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(stderr, "error: usage: lockshift explain <id> [--lang en|tr]")
		return ExitUsage
	}
	query := strings.TrimSpace(pos[0])
	db, err := kb.Default()
	if err != nil {
		fmt.Fprintf(stderr, "error: load kb: %v\n", err)
		return ExitUsage
	}
	tr := strings.EqualFold(g.lang, "tr")
	doc, ok := lookupExplain(db, query, tr)
	if !ok {
		hint := "; try a rule id from lockshift map --json, a recipe id from lockshift plan, a profile id, or a TLS group such as X25519MLKEM768"
		if tr {
			hint = "; lockshift map --json çıktısındaki bir kural, lockshift plan içindeki bir tarif, bir profil ya da X25519MLKEM768 gibi bir TLS grubu deneyin"
		}
		if near := explainSuggestions(db, query); len(near) > 0 {
			hint = "; similar: " + strings.Join(near, ", ")
			if tr {
				hint = "; benzerleri: " + strings.Join(near, ", ")
			}
		}
		fmt.Fprintf(stderr, "error: no KB entry found for %q%s\n", report.SanitizeTerminal(query), hint)
		return ExitUsage
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, doc)
	}
	fmt.Fprintf(stdout, "%s — %s\n", doc.ID, report.SanitizeTerminal(doc.Title))
	fmt.Fprintf(stdout, "Kind: %s | Checked: %s", doc.Kind, doc.Checked)
	if doc.Provenance != "" {
		fmt.Fprintf(stdout, " | Provenance: %s", doc.Provenance)
	}
	fmt.Fprintln(stdout)
	fmt.Fprintf(stdout, "\n%s\n", report.SanitizeTerminalMultiline(doc.Summary))
	if len(doc.Facts) > 0 {
		fmt.Fprintln(stdout)
		for _, f := range doc.Facts {
			fmt.Fprintf(stdout, "  - %s\n", report.SanitizeTerminal(f))
		}
	}
	if len(doc.Sources) > 0 {
		fmt.Fprintln(stdout)
		if tr {
			fmt.Fprintln(stdout, "Kaynaklar:")
		} else {
			fmt.Fprintln(stdout, "Sources:")
		}
		for _, s := range doc.Sources {
			urlStr := s.URL
			if !report.IsSafeHTTPSURL(urlStr) {
				urlStr = "(non-https omitted)"
			}
			fmt.Fprintf(stdout, "  - %s [%s, checked %s]\n", urlStr, s.Confidence, s.Checked)
		}
	}
	return ExitOK
}

// explainSuggestions lists up to six known ids that contain the query or are close to it.
func explainSuggestions(db *kb.DB, query string) []string {
	low := strings.ToLower(query)
	var ids []string
	for _, a := range db.Algorithms {
		ids = append(ids, a.ID)
	}
	for _, r := range db.Recipes {
		ids = append(ids, r.ID)
	}
	ids = append(ids, profileIDs(db)...)
	for k := range builtinExplainTerms {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	var out []string
	for _, id := range ids {
		// The second case is a plan step id such as default-nginx-tls-hybrid.
		if known := strings.ToLower(id); low != "" && len(out) < 6 &&
			(strings.Contains(known, low) || len(known) > 6 && strings.Contains(low, known)) {
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		if near := closestName(low, ids); near != "" {
			out = []string{near}
		}
	}
	return out
}

func lookupExplain(db *kb.DB, raw string, tr bool) (explainDoc, bool) {
	low := strings.ToLower(raw)
	checked := db.CheckedDate().Format("2006-01-02")

	// 1. Numeric TLS group ID or algorithm name/id/alias/OID.
	if n, err := strconv.Atoi(raw); err == nil {
		if alg, ok := db.AlgorithmByTLSGroup(n); ok {
			return algorithmExplainDoc(alg, tr), true
		}
	}
	if alg, ok := db.Algorithm(raw); ok {
		return algorithmExplainDoc(alg, tr), true
	}

	// 2. Exact recipe ID.
	if rec, ok := db.Recipe(raw); ok {
		return recipeExplainDoc(rec, tr), true
	}

	// 3. Built-in rule/concept terms (enriched with matching KB recipes when present).
	if ti, ok := builtinExplainTerms[low]; ok {
		doc := explainDoc{
			ID:         raw,
			Kind:       "rule-or-term",
			Title:      ti.TitleEN,
			Summary:    ti.DescEN,
			Checked:    checked,
			Provenance: ti.Prov,
			Sources: []kb.SourceRef{{
				URL:        ti.URL,
				Confidence: kb.Confidence(ti.Prov),
				Checked:    checked,
			}},
		}
		if tr {
			doc.Title = ti.TitleTR
			doc.Summary = ti.DescTR
		}
		// Attach matching recipe IDs for rule lookups.
		up := strings.ToUpper(raw)
		var matched []string
		for _, rec := range db.Recipes {
			for _, r := range rec.Rules {
				if strings.ToUpper(r) == up {
					matched = append(matched, rec.ID)
					break
				}
			}
		}
		if len(matched) > 0 {
			sort.Strings(matched)
			if tr {
				doc.Facts = append(doc.Facts, "İlgili tarifler: "+strings.Join(matched, ", "))
			} else {
				doc.Facts = append(doc.Facts, "Related recipes: "+strings.Join(matched, ", "))
			}
		}
		return doc, true
	}

	// 4. Any rule ID referenced in recipes.yaml.
	up := strings.ToUpper(raw)
	var matchedRecs []kb.RecipeEntry
	for _, rec := range db.Recipes {
		for _, r := range rec.Rules {
			if strings.ToUpper(r) == up {
				matchedRecs = append(matchedRecs, rec)
				break
			}
		}
	}
	if len(matchedRecs) > 0 {
		ids := make([]string, 0, len(matchedRecs))
		var srcs []kb.SourceRef
		seenURL := make(map[string]bool)
		for _, mr := range matchedRecs {
			ids = append(ids, mr.ID)
			for _, s := range mr.Sources {
				if !seenURL[s.URL] {
					seenURL[s.URL] = true
					srcs = append(srcs, s)
				}
			}
		}
		sort.Strings(ids)
		doc := explainDoc{
			ID:      up,
			Kind:    "rule",
			Title:   fmt.Sprintf("Detection rule %s", up),
			Summary: fmt.Sprintf("Rule %s maps to migration recipe(s): %s.", up, strings.Join(ids, ", ")),
			Facts:   []string{"Recipes: " + strings.Join(ids, ", "), "First recipe title: " + matchedRecs[0].Title},
			Checked: matchedRecs[0].Checked,
			Sources: srcs,
		}
		if tr {
			doc.Title = fmt.Sprintf("Tespit kuralı %s", up)
			doc.Summary = fmt.Sprintf("%s kuralı şu geçiş tariflerine karşılık gelir: %s.", up, strings.Join(ids, ", "))
			doc.Facts = []string{"Tarifler: " + strings.Join(ids, ", "), "İlk tarif: " + matchedRecs[0].Title}
		}
		if len(srcs) > 0 {
			doc.Provenance = string(srcs[0].Confidence)
		}
		return doc, true
	}

	// 5. Profile ID.
	if prof, ok := db.Profile(raw); ok {
		kex := "none"
		if prof.PlanningYearKEX != nil {
			kex = strconv.Itoa(*prof.PlanningYearKEX)
		}
		sig := "none"
		if prof.PlanningYearSig != nil {
			sig = strconv.Itoa(*prof.PlanningYearSig)
		}
		doc := explainDoc{
			ID:      prof.ID,
			Kind:    "profile",
			Title:   prof.Name,
			Summary: fmt.Sprintf("Profile %s (%s, binding=%v, status=%s). Default TLS group: %s. PQC signature default: %s.", prof.ID, prof.Jurisdiction, prof.Binding, prof.BindingStatus, prof.DefaultTLSGroup, prof.PQCSigDefault),
			Facts: []string{
				"Planning year KEX: " + kex,
				"Planning year Sig: " + sig,
				"Hybrid stance: " + prof.HybridStance,
				fmt.Sprintf("Symmetric/hash floor: %d / %d bits", prof.SymmetricFloorBits, prof.HashFloorBits),
			},
			Checked: prof.Checked,
			Sources: prof.Sources,
		}
		if tr {
			doc.Summary = fmt.Sprintf("Profil %s (%s, bağlayıcı=%v, durum=%s). Varsayılan TLS grubu: %s. Varsayılan PQC imzası: %s.", prof.ID, prof.Jurisdiction, prof.Binding, prof.BindingStatus, prof.DefaultTLSGroup, prof.PQCSigDefault)
			doc.Facts = []string{
				"Planlama yılı (KEX): " + kex,
				"Planlama yılı (İmza): " + sig,
				"Hibrit tutum: " + prof.HybridStance,
				fmt.Sprintf("Simetrik/özet tabanı: %d / %d bit", prof.SymmetricFloorBits, prof.HashFloorBits),
			}
		}
		if prof.Notes != "" {
			doc.Facts = append(doc.Facts, prof.Notes)
		}
		if len(prof.Sources) > 0 {
			doc.Provenance = string(prof.Sources[0].Confidence)
		}
		return doc, true
	}

	// 6. Operational deadline ID.
	for _, dl := range db.Deadlines {
		if strings.EqualFold(dl.ID, raw) {
			doc := explainDoc{
				ID:      dl.ID,
				Kind:    "deadline",
				Title:   fmt.Sprintf("%s (%s)", dl.Vendor, dl.Date),
				Summary: fmt.Sprintf("Operational deadline (%s, scope=%s, status=%s): %s.", dl.Kind, dl.Scope, dl.Status, dl.Action),
				Checked: dl.Checked,
				Sources: dl.Sources,
			}
			if tr {
				doc.Summary = fmt.Sprintf("Operasyonel son tarih (%s, kapsam=%s, durum=%s): %s.", dl.Kind, dl.Scope, dl.Status, dl.Action)
			}
			if len(dl.Sources) > 0 {
				doc.Provenance = string(dl.Sources[0].Confidence)
			}
			return doc, true
		}
	}

	// 7. Posture component gate (openssl, go, nodejs, etc.).
	for _, pr := range db.PostureRules {
		if strings.EqualFold(pr.Component, raw) {
			doc := explainDoc{
				ID:      pr.Component,
				Kind:    "posture-gate",
				Title:   fmt.Sprintf("Default hybrid TLS posture: %s", pr.Component),
				Summary: fmt.Sprintf("on_min=%s, opt_min=%s, off_below=%s, default_group=%s. %s", pr.OnMin, pr.OptMin, pr.OffBelow, pr.DefaultGroup, pr.Note),
				Checked: pr.Checked,
				Sources: pr.Sources,
			}
			if tr {
				doc.Title = fmt.Sprintf("Varsayılan hibrit TLS durumu: %s", pr.Component)
			}
			if len(pr.Sources) > 0 {
				doc.Provenance = string(pr.Sources[0].Confidence)
			}
			return doc, true
		}
	}

	return explainDoc{}, false
}

func algorithmExplainDoc(alg kb.AlgorithmEntry, tr bool) explainDoc {
	var facts []string
	if tr {
		facts = append(facts,
			fmt.Sprintf("Aile: %s | Standart: %s | Durum: %s", alg.Family, alg.Standard, alg.Status),
			fmt.Sprintf("Kuantum: %s | Klasik: %s | Çeşitlilik: %s", alg.Quantum, alg.Classical, alg.Diversity),
		)
	} else {
		facts = append(facts,
			fmt.Sprintf("Family: %s | Standard: %s | Status: %s", alg.Family, alg.Standard, alg.Status),
			fmt.Sprintf("Quantum: %s | Classical: %s | Diversity: %s", alg.Quantum, alg.Classical, alg.Diversity),
		)
	}
	if alg.TLSGroupID > 0 {
		facts = append(facts, fmt.Sprintf("TLS Group ID: %d (0x%04x)", alg.TLSGroupID, alg.TLSGroupID))
	}
	if alg.OID != "" {
		facts = append(facts, "OID: "+alg.OID)
	}
	if alg.PublicKeyBytes > 0 {
		facts = append(facts, fmt.Sprintf("Public key: %d B", alg.PublicKeyBytes))
	}
	if alg.CiphertextBytes > 0 {
		facts = append(facts, fmt.Sprintf("Ciphertext: %d B", alg.CiphertextBytes))
	}
	if alg.SignatureBytes > 0 {
		facts = append(facts, fmt.Sprintf("Signature: %d B", alg.SignatureBytes))
	}
	if alg.ClientShareBytes > 0 {
		facts = append(facts, fmt.Sprintf("Client key_share: %d B | Server key_share: %d B", alg.ClientShareBytes, alg.ServerShareBytes))
	}
	if len(alg.Flags) > 0 {
		facts = append(facts, "Flags: "+strings.Join(alg.Flags, ", "))
	}
	summary := fmt.Sprintf("%s (%s): quantum=%s, classical=%s, diversity=%s.", alg.Name, alg.Standard, alg.Quantum, alg.Classical, alg.Diversity)
	if tr {
		summary = fmt.Sprintf("%s (%s): kuantum=%s, klasik=%s, çeşitlilik=%s.", alg.Name, alg.Standard, alg.Quantum, alg.Classical, alg.Diversity)
	}
	prov := ""
	if len(alg.Sources) > 0 {
		prov = string(alg.Sources[0].Confidence)
	}
	return explainDoc{
		ID:         alg.ID,
		Kind:       "algorithm",
		Title:      alg.Name,
		Summary:    summary,
		Facts:      facts,
		Checked:    alg.Checked,
		Sources:    alg.Sources,
		Provenance: prov,
	}
}

func recipeExplainDoc(rec kb.RecipeEntry, tr bool) explainDoc {
	var facts []string
	if rec.MinVersions != "" {
		if tr {
			facts = append(facts, "Minimum sürümler: "+rec.MinVersions)
		} else {
			facts = append(facts, "Minimum versions: "+rec.MinVersions)
		}
	}
	if len(rec.Rules) > 0 {
		if tr {
			facts = append(facts, "Kurallar: "+strings.Join(rec.Rules, ", "))
		} else {
			facts = append(facts, "Rules: "+strings.Join(rec.Rules, ", "))
		}
	}
	if rec.HonestOutcome != "" {
		facts = append(facts, "Outcome: "+rec.HonestOutcome)
	}
	summary := fmt.Sprintf("Recipe %s (section %s): %s.", rec.ID, rec.Section, rec.Title)
	if tr {
		summary = fmt.Sprintf("Tarif %s (bölüm %s): %s.", rec.ID, rec.Section, rec.Title)
	}
	prov := ""
	if len(rec.Sources) > 0 {
		prov = string(rec.Sources[0].Confidence)
	}
	return explainDoc{
		ID:         rec.ID,
		Kind:       "recipe",
		Title:      rec.Title,
		Summary:    summary,
		Facts:      facts,
		Checked:    rec.Checked,
		Sources:    rec.Sources,
		Provenance: prov,
	}
}
