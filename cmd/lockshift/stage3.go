package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/kekurttel/lockshift/internal/evidence"
	"github.com/kekurttel/lockshift/internal/fix"
	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/plan"
	"github.com/kekurttel/lockshift/internal/probe"
	"github.com/kekurttel/lockshift/internal/rehearse"
	"github.com/kekurttel/lockshift/internal/report"
	"github.com/kekurttel/lockshift/internal/risk"
	"github.com/kekurttel/lockshift/internal/scan"
	"github.com/kekurttel/lockshift/internal/scan/keys"
)

func wallClockUTC() time.Time {
	return time.Now().UTC()
}

func evidenceLogPath(root string) string {
	return filepath.Join(root, ".lockshift", "evidence.jsonl")
}

func currentActor() string {
	for _, k := range []string{"USER", "LOGNAME", "USERNAME"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return report.SanitizeTerminal(v)
		}
	}
	return "lockshift-cli"
}

func workspaceIDFromRoot(root string) string {
	ws, _, err := loadWorkspaceIfExists(root)
	if err == nil && ws != nil && strings.TrimSpace(ws.Workspace.ID) != "" {
		return ws.Workspace.ID
	}
	return "local"
}

// newWorkspaceID returns a fresh ID, unless an evidence log already exists (commands run before
// init, or a lost workspace.yaml): its records carry an ID and accept no other.
func newWorkspaceID(root string) string {
	if _, _, id, err := evidence.Head(evidenceLogPath(root)); err == nil && id != "" {
		return id
	}
	return newUUIDv4()
}

func appendEvidenceEvent(root string, evType model.EvidenceType, actorKind model.ActorKind, subject string, facts map[string]any) (evidence.Record, string, error) {
	wsID := workspaceIDFromRoot(root)
	if facts == nil {
		facts = map[string]any{}
	}
	return evidence.Append(evidenceLogPath(root), evidence.AppendInput{
		WorkspaceID: wsID,
		Actor:       currentActor(),
		ActorKind:   actorKind,
		Type:        evType,
		Subject:     subject,
		Facts:       facts,
	}, wallClockUTC)
}

func findPlanStep(root, stepID string) (*model.Plan, *model.Step, error) {
	planPath := filepath.Join(root, ".lockshift", "plan.yaml")
	p, _, err := model.LoadPlanDoc(planPath)
	if err != nil {
		return nil, nil, err
	}
	for i := range p.Steps {
		if p.Steps[i].ID == stepID {
			return p, &p.Steps[i], nil
		}
	}
	return p, nil, fmt.Errorf("step %q not found in %s", stepID, planPath)
}

func updatePlanStepState(root, stepID string, newState model.StepState) error {
	planPath := filepath.Join(root, ".lockshift", "plan.yaml")
	existing, err := readFileRegularNoFollow(planPath, 16<<20)
	if err != nil {
		return err
	}
	p, _, err := model.ParsePlanBytes(existing)
	if err != nil {
		return err
	}
	changed := false
	for i := range p.Steps {
		if p.Steps[i].ID == stepID {
			if p.Steps[i].State != newState {
				p.Steps[i].State = newState
				p.Steps[i].Version++
				changed = true
			}
			break
		}
	}
	if !changed {
		return nil
	}
	merged, err := plan.MergeYAMLPreserving(existing, p)
	if err != nil {
		return err
	}
	return writeFileAtomicNoFollow(planPath, merged, 0o644)
}

func stepRepoFilesFromInventory(root string, step *model.Step, inv *model.Inventory) []string {
	if step == nil || inv == nil {
		return nil
	}
	assetSet := make(map[string]bool, len(step.Assets))
	for _, id := range step.Assets {
		assetSet[id] = true
	}
	seen := make(map[string]bool)
	var files []string
	for _, a := range inv.Assets {
		if !assetSet[a.ID] || a.Locator.File == "" {
			continue
		}
		rel := a.Locator.File
		if filepath.IsAbs(rel) {
			if r, err := filepath.Rel(root, rel); err == nil && !strings.HasPrefix(r, "..") {
				rel = r
			}
		}
		rel = filepath.ToSlash(filepath.Clean(rel))
		if !seen[rel] {
			seen[rel] = true
			files = append(files, rel)
		}
	}
	sort.Strings(files)
	return files
}

func loadRehearsalVerdict(root, stepID string) (string, string, bool) {
	rehPath := filepath.Join(root, ".lockshift", "rehearsals", stepID+".json")
	raw, err := readFileRegularNoFollow(rehPath, 8<<20)
	if err != nil {
		return "", "", false
	}
	var doc struct {
		Verdict string `json:"verdict"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Verdict == "" {
		return "", rehPath, false
	}
	return doc.Verdict, rehPath, true
}

func currentGitBranch(root string) string {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, gitBin, "--no-optional-locks", "-c", "core.fsmonitor=false", "rev-parse", "--abbrev-ref", "HEAD")
	cmd.Dir = root
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=/nonexistent", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func cmdFix(g globalOpts, args []string, stdout, stderr io.Writer) int {
	pos, flagArgs := splitPositionalAndFlags(args, map[string]bool{
		"--stage": true, "-stage": true,
		"--output": true, "-output": true,
	})
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	stageFlag := fs.String("stage", fix.StagePrefer, "rollout stage: observe|allow|prefer|disable")
	outDir := fs.String("output", "", "optional directory copy of generated patch bundle")
	dryRun := fs.Bool("dry-run", false, "print sanitized patch preview without updating evidence")
	issueDraft := fs.Bool("issue-draft", false, "print README.md issue draft text")
	if code, stop := parseFlags(fs, flagArgs, 0, g.lang, stdout, stderr); stop {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(stderr, "error: usage: lockshift fix <step-id> [--stage observe|allow|prefer|disable] [--output <dir>] [--dry-run] [--issue-draft]")
		return ExitUsage
	}
	stepID := pos[0]
	if err := fix.ValidateSlug(stepID); err != nil {
		fmt.Fprintf(stderr, "error: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}
	stage := strings.ToLower(strings.TrimSpace(*stageFlag))
	if err := fix.ValidateStage(stage); err != nil {
		fmt.Fprintf(stderr, "error: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}
	_, step, err := findPlanStep(root, stepID)
	if err != nil {
		fmt.Fprintf(stderr, "error: %s (run lockshift plan first)\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}
	inv, err := model.LoadInventory(filepath.Join(root, ".lockshift", "inventory.json"))
	if err != nil {
		fmt.Fprintf(stderr, "error: load inventory: %v (run lockshift scan first)\n", err)
		return ExitUsage
	}
	files := stepRepoFilesFromInventory(root, step, inv)
	rehVer, rehPath, hasReh := loadRehearsalVerdict(root, stepID)
	rehRef := ""
	if hasReh {
		if r, rerr := filepath.Rel(root, rehPath); rerr == nil {
			rehRef = filepath.ToSlash(r)
		}
	}

	res, err := fix.Generate(fix.GenerateOptions{
		RepoRoot:     root,
		StepID:       stepID,
		RecipeID:     step.Recipe,
		Stage:        stage,
		Files:        files,
		Notes:        step.Notes,
		BranchName:   currentGitBranch(root),
		RehearsalRef: rehRef,
		RehearsalVer: rehVer,
		Clock:        wallClockUTC,
		Check:        scan.NewServerCheck(root),
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: fix failed: %s\n", report.SanitizeTerminal(err.Error()))
		if errors.Is(err, fix.ErrSecretBearing) || errors.Is(err, fix.ErrDenylisted) || errors.Is(err, fix.ErrSymlink) || errors.Is(err, fix.ErrHardlink) || errors.Is(err, fix.ErrPathTraversal) || errors.Is(err, fix.ErrInvalidSlug) {
			return ExitUsage
		}
		return ExitFindings
	}

	if *outDir != "" {
		absOut, aerr := filepath.Abs(*outDir)
		if aerr != nil {
			fmt.Fprintf(stderr, "error: resolve --output: %v\n", aerr)
			return ExitUsage
		}
		if filepath.Clean(absOut) != filepath.Clean(res.BundleDir) {
			if err := writeFileAtomicNoFollow(filepath.Join(absOut, "forward.patch"), res.ForwardPatch, 0o644); err != nil {
				fmt.Fprintf(stderr, "error: write output forward.patch: %v\n", err)
				return ExitUsage
			}
			if err := writeFileAtomicNoFollow(filepath.Join(absOut, "back.patch"), res.BackPatch, 0o644); err != nil {
				fmt.Fprintf(stderr, "error: write output back.patch: %v\n", err)
				return ExitUsage
			}
			if err := writeFileAtomicNoFollow(filepath.Join(absOut, "README.md"), res.Readme, 0o644); err != nil {
				fmt.Fprintf(stderr, "error: write output README.md: %v\n", err)
				return ExitUsage
			}
		}
	}

	if !*dryRun {
		filePaths := make([]string, 0, len(res.Files))
		for _, f := range res.Files {
			filePaths = append(filePaths, f.Path)
		}
		if _, _, eerr := appendEvidenceEvent(root, model.EvidencePatchCreated, model.ActorMachine, stepID, map[string]any{
			"recipe":               res.RecipeID,
			"stage":                res.Stage,
			"forward_sha256":       res.ForwardSHA256,
			"back_sha256":          res.BackSHA256,
			"guidance_only":        res.GuidanceOnly,
			"manual_host_apply":    res.ManualHostApply,
			"irreversible":         res.Irreversible,
			"files":                filePaths,
			"secret_refused_files": res.SecretRefusedFiles,
		}); eerr != nil {
			fmt.Fprintf(stderr, "error: append evidence: %s\n", report.SanitizeTerminal(eerr.Error()))
			return ExitUsage
		}
		// A step whose every file was held back has nothing to apply yet.
		held := len(res.Files) == 0 && len(res.HeldFiles) > 0
		if !held && (step.State == model.StepTodo || step.State == model.StepRehearsed) {
			_ = updatePlanStepState(root, stepID, model.StepPatched)
		}
	}

	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	if *issueDraft {
		_, _ = stdout.Write([]byte(report.SanitizeTerminalMultiline(string(res.Readme))))
		return ExitOK
	}
	fmt.Fprintf(stdout, "Generated patch bundle for %s (recipe=%s, stage=%s, guidance_only=%v)\n",
		report.SanitizeTerminal(res.StepID), report.SanitizeTerminal(res.RecipeID), res.Stage, res.GuidanceOnly)
	fmt.Fprintf(stdout, "  forward: %s (sha256:%s)\n", report.SanitizeTerminal(res.ForwardPatchPath), res.ForwardSHA256)
	fmt.Fprintf(stdout, "  back   : %s (sha256:%s)\n", report.SanitizeTerminal(res.BackPatchPath), res.BackSHA256)
	fmt.Fprintf(stdout, "  readme : %s\n", report.SanitizeTerminal(res.ReadmePath))
	if res.IrreversibleWarning != "" {
		fmt.Fprintf(stderr, "WARNING: %s\n", report.SanitizeTerminal(res.IrreversibleWarning))
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(stderr, "warning: %s\n", report.SanitizeTerminal(w))
	}
	if *dryRun && len(res.ForwardPatch) > 0 {
		fmt.Fprintln(stdout)
		fmt.Fprint(stdout, fix.SanitizeTerminalMultiline(string(res.ForwardPatch)))
	}
	return ExitOK
}

func cmdApply(g globalOpts, args []string, stdout, stderr io.Writer) int {
	pos, flagArgs := splitPositionalAndFlags(args, map[string]bool{
		"--confirm-irreversible": true, "-confirm-irreversible": true,
		"--override-reason": true, "-override-reason": true,
	})
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "preview patch without modifying repository files")
	yes := fs.Bool("yes", false, "confirm non-interactive apply (never bypasses --confirm-irreversible)")
	confirmIrr := fs.String("confirm-irreversible", "", "explicit confirmation token for irreversible steps")
	overrideReason := fs.String("override-reason", "", "logged reason to override company rehearsal gate")
	if code, stop := parseFlags(fs, flagArgs, 0, g.lang, stdout, stderr); stop {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(stderr, "error: usage: lockshift apply <step-id> [--dry-run] [--yes] [--confirm-irreversible <token>] [--override-reason <text>]")
		return ExitUsage
	}
	stepID := pos[0]
	if err := fix.ValidateSlug(stepID); err != nil {
		fmt.Fprintf(stderr, "error: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}
	ws, _, werr := loadWorkspaceIfExists(root)
	if werr != nil {
		fmt.Fprintf(stderr, "error: load workspace.yaml: %v\n", werr)
		return ExitUsage
	}

	var allowedFiles []string
	if _, step, serr := findPlanStep(root, stepID); serr == nil && step != nil {
		if inv, ierr := model.LoadInventory(filepath.Join(root, ".lockshift", "inventory.json")); ierr == nil && inv != nil {
			allowedFiles = stepRepoFilesFromInventory(root, step, inv)
		}
	}

	// Company rehearsal/approval gate check (unless --dry-run or explicit --override-reason).
	if !*dryRun && ws != nil && ws.Workspace.Path == model.PathCompany {
		verdict, _, ok := loadRehearsalVerdict(root, stepID)
		gateOK := ok && (verdict == string(rehearse.VerdictGo) || verdict == string(rehearse.VerdictGoWithConditions))
		if !gateOK {
			reason := strings.TrimSpace(*overrideReason)
			if reason == "" {
				if !ok {
					fmt.Fprintf(stderr, "error: company gate blocked — no rehearsal verdict found for %s (run lockshift rehearse %s first, or supply --override-reason)\n",
						report.SanitizeTerminal(stepID), report.SanitizeTerminal(stepID))
				} else {
					fmt.Fprintf(stderr, "error: company gate blocked — rehearsal verdict for %s is %q (expected go or go with conditions; fix or supply --override-reason)\n",
						report.SanitizeTerminal(stepID), report.SanitizeTerminal(verdict))
				}
				return ExitFindings
			}
			_, _, _ = appendEvidenceEvent(root, model.EvidenceRehearsalOverride, model.ActorHuman, stepID, map[string]any{
				"verdict_before": verdict,
				"reason":         reason,
			})
			fmt.Fprintf(stderr, "warning: rehearsal gate overridden for %s (recorded in evidence.jsonl)\n", report.SanitizeTerminal(stepID))
		}
	}

	res, err := fix.Apply(fix.ApplyOptions{
		RepoRoot:            root,
		StepID:              stepID,
		DryRun:              *dryRun,
		Yes:                 *yes,
		ConfirmIrreversible: *confirmIrr,
		AllowedFiles:        allowedFiles,
		Clock:               wallClockUTC,
	})
	if err != nil {
		msg := report.SanitizeTerminal(err.Error())
		switch {
		case errors.Is(err, fix.ErrNeedsRecovery):
			_, _, _ = appendEvidenceEvent(root, model.EvidenceRecoveryRequired, model.ActorMachine, stepID, map[string]any{
				"error":      err.Error(),
				"journal_id": res.JournalID,
				"banner":     res.Banner,
			})
			fmt.Fprintf(stderr, "CRITICAL: %s\n", msg)
			fmt.Fprintf(stderr, "Run: lockshift back %s --recover%s\n", report.SanitizeTerminal(stepID), report.SanitizeTerminal(workspaceFlag(g)))
			return ExitIncomplete
		case errors.Is(err, fix.ErrDirtyTree):
			fmt.Fprintf(stderr, "error: working tree is dirty — commit or stash before lockshift apply (exit 2)\n%s\n", report.SanitizeTerminalMultiline(err.Error()))
			return ExitUsage
		case errors.Is(err, fix.ErrNotGitRepo),
			errors.Is(err, fix.ErrInvalidSlug),
			errors.Is(err, fix.ErrIrreversibleConfirm),
			errors.Is(err, fix.ErrDenylisted),
			errors.Is(err, fix.ErrSymlink),
			errors.Is(err, fix.ErrHardlink),
			errors.Is(err, fix.ErrPathTraversal),
			errors.Is(err, fix.ErrScopeViolation),
			errors.Is(err, fix.ErrSecretBearing),
			errors.Is(err, fix.ErrBinaryPatch),
			errors.Is(err, fix.ErrModeEscalation):
			fmt.Fprintf(stderr, "error: %s\n", msg)
			return ExitUsage
		default:
			_, _, _ = appendEvidenceEvent(root, model.EvidenceApplyFailed, model.ActorMachine, stepID, map[string]any{
				"error":            err.Error(),
				"auto_rolled_back": res.AutoRolledBack,
				"failed_file":      res.FailedFile,
			})
			fmt.Fprintf(stderr, "error: apply failed: %s\n", msg)
			return ExitFindings
		}
	}

	if *dryRun {
		if g.jsonOut {
			return writeJSON(stdout, stderr, res)
		}
		fmt.Fprintf(stdout, "Dry run for %s (patch sha256:%s)\n", report.SanitizeTerminal(stepID), res.PatchSHA256)
		if res.SanitizedPreview != "" {
			fmt.Fprint(stdout, res.SanitizedPreview)
		}
		return ExitOK
	}

	if _, _, eerr := appendEvidenceEvent(root, model.EvidenceApplied, model.ActorMachine, stepID, map[string]any{
		"patch_sha256":   res.PatchSHA256,
		"journal_id":     res.JournalID,
		"modified_files": res.ModifiedFiles,
	}); eerr != nil {
		fmt.Fprintf(stderr, "error: append evidence: %s\n", report.SanitizeTerminal(eerr.Error()))
		return ExitUsage
	}
	if len(res.ModifiedFiles) > 0 {
		_ = updatePlanStepState(root, stepID, model.StepApplied)
	}

	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	fmt.Fprintf(stdout, "Applied %s (%d file(s) modified, patch sha256:%s)\n",
		report.SanitizeTerminal(stepID), len(res.ModifiedFiles), res.PatchSHA256)
	for _, f := range res.ModifiedFiles {
		fmt.Fprintf(stdout, "  modified: %s\n", report.SanitizeTerminal(f))
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(stderr, "warning: %s\n", report.SanitizeTerminal(w))
	}
	fmt.Fprintf(stdout, "Next: reload affected service(s), then run: lockshift prove %s --expect post%s\n", report.SanitizeTerminal(stepID), report.SanitizeTerminal(workspaceFlag(g)))
	return ExitOK
}

// onlyPatchFilesDirty reports true if the git working tree is clean OR every
// uncommitted tracked change belongs strictly to the files listed in back.patch.
func onlyPatchFilesDirty(root, stepID string) bool {
	backPath := filepath.Join(root, ".lockshift", "patches", stepID, "back.patch")
	backBytes, err := readFileRegularNoFollow(backPath, 16<<20)
	if err != nil {
		return false
	}
	pfs, err := fix.ParseUnifiedDiff(backBytes)
	if err != nil || len(pfs) == 0 {
		return false
	}
	allowed := make(map[string]bool, len(pfs))
	for _, pf := range pfs {
		allowed[pf.RelPath] = true
	}

	gitBin, err := exec.LookPath("git")
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, gitBin, "--no-optional-locks", "-c", "core.fsmonitor=false", "diff", "--name-only", "HEAD")
	cmd.Dir = root
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=/nonexistent", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return true
	}
	for _, line := range lines {
		p := filepath.ToSlash(strings.TrimSpace(line))
		if p != "" && !allowed[p] {
			return false
		}
	}
	return true
}

func cmdBack(g globalOpts, args []string, stdout, stderr io.Writer) int {
	pos, flagArgs := splitPositionalAndFlags(args, nil)
	fs := flag.NewFlagSet("back", flag.ContinueOnError)
	rehearseFlag := fs.Bool("rehearse", false, "verify back.patch restores pre-change state without mutating repo")
	recoverFlag := fs.Bool("recover", false, "idempotently recover from interrupted apply / needs-recovery")
	resumeFlag := fs.Bool("resume", false, "complete an interrupted post-swap apply")
	yes := fs.Bool("yes", false, "confirm rollback non-interactively")
	if code, stop := parseFlags(fs, flagArgs, 0, g.lang, stdout, stderr); stop {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(stderr, "error: usage: lockshift back <step-id> [--rehearse] [--recover] [--resume] [--yes]")
		return ExitUsage
	}
	stepID := pos[0]
	if err := fix.ValidateSlug(stepID); err != nil {
		fmt.Fprintf(stderr, "error: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}

	skipClean := *rehearseFlag || *recoverFlag || *resumeFlag
	if !skipClean && onlyPatchFilesDirty(root, stepID) {
		// Allow immediate rollback after `lockshift apply` when ONLY the step's own patch files are modified.
		skipClean = true
	}

	if !*rehearseFlag {
		_, _, _ = appendEvidenceEvent(root, model.EvidenceRollbackStarted, model.ActorMachine, stepID, map[string]any{
			"recover": *recoverFlag,
			"resume":  *resumeFlag,
		})
	}

	res, err := fix.Rollback(fix.RollbackOptions{
		RepoRoot:           root,
		StepID:             stepID,
		Rehearse:           *rehearseFlag,
		Recover:            *recoverFlag,
		Resume:             *resumeFlag,
		Yes:                *yes,
		SkipCleanTreeCheck: skipClean,
		Clock:              wallClockUTC,
	})
	if err != nil {
		msg := report.SanitizeTerminal(err.Error())
		switch {
		case errors.Is(err, fix.ErrNeedsRecovery), errors.Is(err, fix.ErrDivergedFile):
			_, _, _ = appendEvidenceEvent(root, model.EvidenceRecoveryRequired, model.ActorMachine, stepID, map[string]any{
				"error":          err.Error(),
				"diverged_files": res.DivergedFiles,
			})
			fmt.Fprintf(stderr, "CRITICAL: %s\n", msg)
			return ExitIncomplete
		case errors.Is(err, fix.ErrDirtyTree), errors.Is(err, fix.ErrNotGitRepo), errors.Is(err, fix.ErrInvalidSlug):
			fmt.Fprintf(stderr, "error: %s\n", msg)
			return ExitUsage
		default:
			fmt.Fprintf(stderr, "error: rollback failed: %s\n", msg)
			return ExitFindings
		}
	}

	if *rehearseFlag {
		_, _, _ = appendEvidenceEvent(root, model.EvidenceRehearsal, model.ActorMachine, stepID, map[string]any{
			"kind":              "rollback-rehearsal",
			"rollback_verified": res.RestoredMatch,
			"warnings":          res.Warnings,
		})
	} else {
		_, _, _ = appendEvidenceEvent(root, model.EvidenceRolledBack, model.ActorMachine, stepID, map[string]any{
			"mode":           res.Mode,
			"restored_match": res.RestoredMatch,
			"resumed":        res.Resumed,
			"restored_files": res.RestoredFiles,
			"skipped_files":  res.SkippedFiles,
			"diverged_files": res.DivergedFiles,
		})
		if res.RestoredMatch && !res.Resumed {
			_ = updatePlanStepState(root, stepID, model.StepPatched)
		} else if res.Resumed {
			_ = updatePlanStepState(root, stepID, model.StepApplied)
		}
	}

	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	fmt.Fprintf(stdout, "Rollback %s (mode=%s, restored_match=%v, tree_clean=%v)\n",
		report.SanitizeTerminal(stepID), res.Mode, res.RestoredMatch, res.TreeClean)
	for _, f := range res.RestoredFiles {
		fmt.Fprintf(stdout, "  restored: %s\n", report.SanitizeTerminal(f))
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(stderr, "warning: %s\n", report.SanitizeTerminal(w))
	}
	if !res.RestoredMatch && !res.Resumed {
		return ExitFindings
	}
	return ExitOK
}

var (
	reGoModLine     = regexp.MustCompile(`(?m)^go\s+(\d+)\.(\d+)`)
	reGoTLS12Max    = regexp.MustCompile(`MaxVersion\s*:\s*tls\.VersionTLS12`)
	reGoCurvePrefs  = regexp.MustCompile(`CurvePreferences\s*:`)
	reGoMLKEMCurve  = regexp.MustCompile(`tls\.X25519MLKEM768`)
	reGoDebugOff    = regexp.MustCompile(`tlsmlkem\s*=\s*0`)
	reNginxLogPQC    = regexp.MustCompile(`(?i)log_format\s+tls_pqc`)
	reNginxCurveDir  = regexp.MustCompile(`(?im)^\s*ssl_ecdh_curve\s+([^;#]+);`)
	rePGSSLGroupsDir = regexp.MustCompile(`(?im)^[ \t]*ssl_groups\s*=?\s*['"]?([^'"#;\n]+)`)
	rePGSSLSetting   = regexp.MustCompile(`(?im)^[ \t]*ssl\s*=?\s*['"]?([a-z0-9]+)['"]?[ \t]*(?:#.*)?$`)
	rePGIndicator    = regexp.MustCompile(`(?im)^[ \t]*(?:ssl_cert_file|ssl_key_file|ssl_min_protocol_version|ssl_max_protocol_version|listen_addresses)\s*=`)
)

func isPostgresConf(base, text string) bool {
	if strings.Contains(base, "postgres") {
		return true
	}
	return strings.HasSuffix(base, ".conf") && rePGIndicator.MatchString(text)
}

func postgresSSLOn(text string) bool {
	matches := rePGSSLSetting.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		return false
	}
	last := strings.ToLower(strings.TrimSpace(matches[len(matches)-1][1]))
	return last == "on" || last == "true" || last == "yes" || last == "1"
}

var (
	reSSHKex    = regexp.MustCompile(`(?im)^\s*KexAlgorithms\s+([^#\n]+)`)
	reALBPolicy = regexp.MustCompile(`(?m)^\s*ssl_policy\s*=\s*"([^"]+)"`)
)

// postureUnclassified marks a file that was read but not judged: it cannot prove anything.
const (
	postureUnclassified = "unclassified"
	notJudgedDetail     = "nothing checked: Lockshift has no check for this kind of file"
)

type proofCheck struct {
	Target string `json:"target"`
	Kind   string `json:"kind"` // file | host
	Expect string `json:"expect"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

func evaluateFilePostureForProof(relPath string, data []byte, expect string) (passed bool, posture string, detail string) {
	text := string(data)
	base := strings.ToLower(filepath.Base(relPath))
	ext := strings.ToLower(filepath.Ext(relPath))

	// Every other server or runtime file whose group list the lab can read (06 §8, 09 §1).
	// Prefer ApplyGroupConfig whenever PostgreSQL ssl_groups is present, even if ssl_ecdh_curve
	// also appears in the same .conf file.
	if ext != ".go" && base != "go.mod" && (rePGSSLGroupsDir.MatchString(text) || !reNginxCurveDir.MatchString(text)) {
		var cfg rehearse.ServerConfig
		rehearse.ApplyGroupConfig(&cfg, text, relPath)
		if cfg.GroupSource != "" {
			on := cfg.GroupMode != rehearse.GroupModeClassicalOnly && cfg.GroupMode != rehearse.GroupModeHybridSupported
			detail = fmt.Sprintf("%s: %s", cfg.GroupSource, cfg.GroupMode)
			if expect == "post" {
				return on, string(cfg.GroupMode), detail
			}
			return cfg.GroupMode == rehearse.GroupModeClassicalOnly, string(cfg.GroupMode), detail
		}
		if isPostgresConf(base, text) && postgresSSLOn(text) {
			detail = "ssl_groups not set (PostgreSQL defaults to classical-only)"
			if expect == "post" {
				return false, string(model.PostureClassicalOnly), detail
			}
			return true, string(model.PostureClassicalOnly), detail
		}
	}
	if m := reSSHKex.FindStringSubmatch(text); m != nil && (strings.Contains(base, "sshd_config") || strings.Contains(base, "ssh_config")) {
		on := strings.Contains(m[1], "mlkem768") || strings.Contains(m[1], "mlkem1024") || strings.Contains(m[1], "sntrup761")
		return on == (expect == "post"), fmt.Sprintf("ssh-hybrid=%v", on), "KexAlgorithms " + strings.TrimSpace(m[1])
	}
	if m := reALBPolicy.FindAllStringSubmatch(text, -1); m != nil && ext == ".tf" {
		on := true
		for _, p := range m {
			on = on && strings.Contains(p[1], "-PQ-")
		}
		return on == (expect == "post"), fmt.Sprintf("alb-pq-policy=%v", on), "ssl_policy " + m[0][1]
	}

	switch {
	case base == "go.mod":
		m := reGoModLine.FindStringSubmatch(text)
		hasOff := reGoDebugOff.MatchString(text)
		if m != nil {
			maj, min := 0, 0
			_, _ = fmt.Sscanf(m[1], "%d", &maj)
			_, _ = fmt.Sscanf(m[2], "%d", &min)
			isHybridGo := (maj > 1 || (maj == 1 && min >= 24)) && !hasOff
			if isHybridGo {
				posture = "go-hybrid-enabled"
			} else {
				posture = fmt.Sprintf("go-%d.%d-pre-hybrid", maj, min)
			}
			if expect == "post" {
				return isHybridGo, posture, fmt.Sprintf("go %d.%d (tlsmlkem=0=%v)", maj, min, hasOff)
			}
			return !isHybridGo, posture, fmt.Sprintf("go %d.%d (tlsmlkem=0=%v)", maj, min, hasOff)
		}
		return false, "unknown", "no go version directive found in go.mod"

	case ext == ".go":
		hasMax12 := reGoTLS12Max.MatchString(text)
		hasDebugOff := reGoDebugOff.MatchString(text)
		hasCurvePrefs := reGoCurvePrefs.MatchString(text)
		hasMLKEM := reGoMLKEMCurve.MatchString(text)
		isPost := !hasMax12 && !hasDebugOff && (!hasCurvePrefs || hasMLKEM)
		if isPost {
			posture = "go-tls-hybrid-capable"
		} else {
			posture = "go-tls-classical-pinned"
		}
		detail = fmt.Sprintf("max_tls12=%v, tlsmlkem_off=%v, curve_prefs=%v, has_mlkem768=%v", hasMax12, hasDebugOff, hasCurvePrefs, hasMLKEM)
		if expect == "post" {
			return isPost, posture, detail
		}
		return !isPost, posture, detail

	case strings.Contains(base, "nginx") || ext == ".conf":
		if m := reNginxCurveDir.FindStringSubmatch(text); m != nil {
			val := strings.Trim(strings.TrimSpace(m[1]), `"'`)
			upper := strings.ToUpper(val)
			hasHybrid := strings.Contains(upper, "X25519MLKEM768") || strings.Contains(upper, "4588")
			isTiered := hasHybrid && (strings.Contains(val, "/") || !strings.Contains(val, ":"))
			switch {
			case isTiered && strings.Contains(val, "/"):
				posture = string(model.PostureHybridPreferred)
			case isTiered:
				posture = string(model.PostureHybridOnly)
			case hasHybrid:
				posture = string(model.PostureHybridSupported)
			default:
				posture = string(model.PostureClassicalOnly)
			}
			if expect == "post" {
				return isTiered || (hasHybrid && reNginxLogPQC.MatchString(text)), posture, fmt.Sprintf("ssl_ecdh_curve %s", val)
			}
			return !hasHybrid, posture, fmt.Sprintf("ssl_ecdh_curve %s", val)
		}
		if reNginxLogPQC.MatchString(text) {
			return expect == "post", "observe-telemetry", "log_format tls_pqc present"
		}
		return false, "unknown", "no ssl_ecdh_curve directive found"
	}

	return true, postureUnclassified, notJudgedDetail
}

func isHybridTLSProbedPosture(p model.Posture) bool {
	switch p {
	case model.PostureHybridPreferred, model.PostureHybridSupported, model.PostureHybridOnly, model.PostureCNSAHybridOnly, model.PostureCNSAPureOnly:
		return true
	default:
		return false
	}
}

func cmdProve(g globalOpts, args []string, stdout, stderr io.Writer) int {
	pos, flagArgs := splitPositionalAndFlags(args, map[string]bool{
		"--expect": true, "-expect": true,
	})
	fs := flag.NewFlagSet("prove", flag.ContinueOnError)
	expectFlag := fs.String("expect", "post", "expected posture state: pre|post")
	if code, stop := parseFlags(fs, flagArgs, 0, g.lang, stdout, stderr); stop {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(stderr, "error: usage: lockshift prove <step-id> [--expect pre|post]")
		return ExitUsage
	}
	stepID := pos[0]
	if err := fix.ValidateSlug(stepID); err != nil {
		fmt.Fprintf(stderr, "error: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}
	expect := strings.ToLower(strings.TrimSpace(*expectFlag))
	if expect != "pre" && expect != "post" {
		fmt.Fprintf(stderr, "error: invalid --expect %q (expected pre|post)\n", report.SanitizeTerminal(*expectFlag))
		return ExitUsage
	}

	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}
	ws, _, werr := loadWorkspaceIfExists(root)
	if werr != nil {
		fmt.Fprintf(stderr, "error: load workspace.yaml: %v\n", werr)
		return ExitUsage
	}
	_, step, serr := findPlanStep(root, stepID)
	if serr != nil {
		fmt.Fprintf(stderr, "error: %s\n", report.SanitizeTerminal(serr.Error()))
		return ExitUsage
	}
	prevInv, ierr := model.LoadInventory(filepath.Join(root, ".lockshift", "inventory.json"))
	if ierr != nil {
		fmt.Fprintf(stderr, "error: load inventory: %v (run lockshift scan first)\n", ierr)
		return ExitUsage
	}

	beforePostures := make(map[string]string)
	assetSet := make(map[string]bool, len(step.Assets))
	for _, aid := range step.Assets {
		assetSet[aid] = true
	}
	for _, a := range prevInv.Assets {
		if assetSet[a.ID] {
			beforePostures[a.ID] = string(a.Posture)
		}
	}

	targetFiles := stepRepoFilesFromInventory(root, step, prevInv)
	// Also include any files referenced by forward.patch (covers steps spanning multiple files).
	if fwdBytes, rerr := readFileRegularNoFollow(filepath.Join(root, ".lockshift", "patches", stepID, "forward.patch"), 16<<20); rerr == nil && len(bytes.TrimSpace(fwdBytes)) > 0 {
		if pfs, perr := fix.ParseUnifiedDiff(fwdBytes); perr == nil {
			seen := make(map[string]bool, len(targetFiles))
			for _, f := range targetFiles {
				seen[f] = true
			}
			for _, pf := range pfs {
				if !seen[pf.RelPath] {
					seen[pf.RelPath] = true
					targetFiles = append(targetFiles, pf.RelPath)
				}
			}
			sort.Strings(targetFiles)
		}
	}

	wsID := workspaceIDFromRoot(root)
	sys := g.system
	if sys == "" {
		sys = "default"
	}
	newInv, err := scan.New().Scan(context.Background(), scan.Options{
		Root:        root,
		WorkspaceID: wsID,
		RepoID:      "default",
		System:      sys,
		ToolVersion: toolVersion,
		Scope:       g.scope,
		Clock:       g.clock,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: prove re-scan failed: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	afterPostures := make(map[string]string)
	var checks []proofCheck
	allPassed := true
	incomplete := !newInv.Coverage.Complete
	judged := 0

	for _, rel := range targetFiles {
		fp := filepath.Join(root, filepath.FromSlash(rel))
		data, rerr := readFileRegularNoFollow(fp, 8<<20)
		if rerr != nil {
			checks = append(checks, proofCheck{Target: rel, Kind: "file", Expect: expect, Passed: false, Detail: rerr.Error()})
			allPassed = false
			continue
		}
		ok, post, detail := evaluateFilePostureForProof(rel, data, expect)
		afterPostures[rel] = post
		if post != postureUnclassified {
			judged++
		}
		checks = append(checks, proofCheck{Target: rel, Kind: "file", Expect: expect, Passed: ok, Detail: detail})
		if !ok {
			allPassed = false
		}
	}

	// Re-probe any locally confirmed endpoints defined in workspace.yaml.
	liveProbed := 0
	if ws != nil && len(ws.Hosts) > 0 {
		store, stErr := model.OpenConfirmationStore(model.ConfirmationConfig{
			IgnoreXDG:      g.ignoreXDG,
			ForbiddenRoots: []string{root},
			Clock:          g.clock,
		})
		if stErr == nil {
			wsKey := store.WorkspaceKey(wsID, root)
			db, _ := kb.Default()
			prober := probe.NewProber(store)
			var probedAssets []model.Asset
			for _, h := range ws.Hosts {
				hp := h.Protocol
				if hp == "" {
					hp = "tls"
				}
				if _, confirmed := store.IsConfirmed(wsKey, h.Address, h.Port, hp, h.SNI); !confirmed {
					continue
				}
				r, perr := prober.ProbeHost(context.Background(), h, probe.ProbeOptions{
					WorkspaceKey: wsKey,
					WorkspaceID:  wsID,
					Clock:        g.clock,
					HostTimeout:  probe.DefaultHostTimeout,
					WithCerts:    true,
					KB:           db,
				})
				targetName := fmt.Sprintf("%s:%d", h.Address, h.Port)
				if perr != nil {
					incomplete = true
					allPassed = false
					checks = append(checks, proofCheck{Target: targetName, Kind: "host", Expect: expect, Passed: false, Detail: perr.Error()})
					continue
				}
				liveProbed++
				probedAssets = append(probedAssets, r.Assets...)
				if r.TLS != nil {
					p := model.Posture(r.TLS.Verdict)
					afterPostures[targetName] = string(p)
					isHybrid := isHybridTLSProbedPosture(p)
					ok := (expect == "post" && isHybrid) || (expect == "pre" && !isHybrid)
					checks = append(checks, proofCheck{Target: targetName, Kind: "host", Expect: expect, Passed: ok, Detail: r.TLS.FormatTLSSummary()})
					if !ok {
						allPassed = false
					}
				}
			}
			if len(probedAssets) > 0 {
				newInv.Assets = mergeAssetsByID(newInv.Assets, probedAssets)
				newInv.Coverage.HostsProbed += liveProbed
				newInv.Coverage.AssetsFound = len(newInv.Assets)
			}
		}
	}

	if judged+liveProbed == 0 {
		allPassed = false // files that nobody judged prove nothing
	}

	invPath := filepath.Join(root, ".lockshift", "inventory.json")
	keepImportedAndProbed(invPath, newInv)
	if serr := model.SaveInventory(invPath, newInv); serr != nil {
		fmt.Fprintf(stderr, "error: save inventory.json: %v\n", serr)
		return ExitUsage
	}

	if allPassed && !incomplete {
		if expect == "post" {
			_ = updatePlanStepState(root, stepID, model.StepProved)
		} else {
			_ = updatePlanStepState(root, stepID, model.StepTodo)
		}
	}

	_, _, _ = appendEvidenceEvent(root, model.EvidenceProof, model.ActorMachine, stepID, map[string]any{
		"expect":            expect,
		"passed":            allPassed,
		"coverage_complete": !incomplete,
		"live_probed":       liveProbed,
		"checks":            checks,
		"before_postures":   beforePostures,
		"after_postures":    afterPostures,
	})

	payload := map[string]any{
		"step_id":           stepID,
		"expect":            expect,
		"passed":            allPassed,
		"coverage_complete": !incomplete,
		"live_probed":       liveProbed,
		"checks":            checks,
	}
	if g.jsonOut {
		_ = writeJSON(stdout, stderr, payload)
	} else {
		fmt.Fprintf(stdout, "Proof %s (expect=%s, passed=%v, complete=%v, live_probed=%d)\n",
			report.SanitizeTerminal(stepID), expect, allPassed, !incomplete, liveProbed)
		for _, c := range checks {
			status := "PASS"
			if !c.Passed {
				status = "FAIL"
			}
			if c.Passed && c.Detail == notJudgedDetail {
				status = "SKIP"
			}
			fmt.Fprintf(stdout, "  [%s] (%s) %s — %s\n", status, c.Kind, report.SanitizeTerminal(c.Target), report.SanitizeTerminal(c.Detail))
		}
	}

	if incomplete {
		return ExitIncomplete
	}
	if !allPassed {
		return ExitFindings
	}
	return ExitOK
}

// loadEvidenceSummary verifies the log and describes the outcome for reports. pinPath names an
// externally kept pub.json; without it a signature can only be reported as not checked.
func loadEvidenceSummary(root, pinPath string) (*report.EvidenceSummary, error) {
	logPath := evidenceLogPath(root)
	if _, err := os.Lstat(logPath); err != nil {
		return nil, nil
	}
	var opts evidence.VerifyOptions
	if pinPath != "" {
		pin, err := evidence.LoadPublicKeyPin(pinPath)
		if err != nil {
			return nil, err
		}
		if insideDir(root, pinPath) {
			return nil, fmt.Errorf("public key %s lies inside the workspace; whoever rewrites the log can replace it too, so keep it outside", pinPath)
		}
		opts.PinnedKey, opts.PinnedKeyPath = pin, pinPath
	}
	vr := evidence.Verify(logPath, opts)
	sum := &report.EvidenceSummary{
		HeadHash:     vr.HeadHash,
		TotalEntries: int(vr.Count),
		CountsByType: make(map[string]int, len(vr.EventCounts)),
		KeyPinned:    opts.PinnedKey != nil,
		Verified:     vr.Valid || vr.SignatureUnchecked,
		VerifyNote:   vr.Limitation,
	}
	switch {
	case vr.SignatureUnchecked:
		sum.SignatureStatus = report.SignatureUnchecked
	case !vr.Valid:
		sum.SignatureStatus = report.SignatureInvalid
		sum.Problem = vr.Error
		if vr.FailedLine > 0 {
			sum.Problem = fmt.Sprintf("line %d: %s", vr.FailedLine, vr.Error)
		}
	case vr.Signed && vr.SignedSeq == vr.HeadSeq:
		sum.SignatureStatus = report.SignatureValid
	case vr.Signed:
		sum.SignatureStatus = report.SignaturePartial
	default:
		sum.SignatureStatus = report.SignatureUnsigned
	}
	for k, v := range vr.EventCounts {
		sum.CountsByType[string(k)] = v
	}
	if recs, err := evidence.ReadAll(logPath); err == nil {
		sum.TotalEntries = len(recs)
		for _, r := range recs {
			switch r.Type {
			case model.EvidenceProfileChange:
				sum.ProfileChanges = append(sum.ProfileChanges, report.ProfileChangeEntry{
					Seq:        r.Seq,
					Time:       r.Time,
					Actor:      r.Actor,
					OldProfile: fmt.Sprint(r.Facts["old_profile"]),
					NewProfile: fmt.Sprint(r.Facts["new_profile"]),
					Reason:     fmt.Sprint(r.Facts["reason"]),
				})
			case model.EvidenceOverride, model.EvidenceRehearsalOverride:
				sum.Overrides = append(sum.Overrides, report.OverrideEntry{
					Seq:          r.Seq,
					Time:         r.Time,
					Actor:        r.Actor,
					Subject:      r.Subject,
					GateBypassed: string(r.Type),
					Reason:       fmt.Sprint(r.Facts["reason"]),
				})
			}
		}
	}
	return sum, nil
}

func loadStepRehearsals(root string) map[string]report.RehearsalInfo {
	out := make(map[string]report.RehearsalInfo)
	rehDir := filepath.Join(root, ".lockshift", "rehearsals")
	entries, err := os.ReadDir(rehDir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || e.Name() == "speed.json" {
			continue
		}
		stepID := strings.TrimSuffix(e.Name(), ".json")
		if v, _, ok := loadRehearsalVerdict(root, stepID); ok {
			out[stepID] = report.RehearsalInfo{Verdict: v}
		}
	}
	if recs, err := evidence.ReadAll(evidenceLogPath(root)); err == nil {
		for _, r := range recs {
			if r.Type == model.EvidenceProof && r.Subject != "" {
				info := out[r.Subject]
				info.ProofSeq = r.Seq
				out[r.Subject] = info
			}
		}
	}
	return out
}

func buildReportInput(g globalOpts, root string, inv *model.Inventory, format, pinPath string, redacted bool) (report.ReportInput, error) {
	ws, _, err := loadWorkspaceIfExists(root)
	if err != nil {
		return report.ReportInput{}, err
	}
	// An unreadable register must stop the report: leaving it out would print "0 exceptions".
	var exc *model.ExceptionsFile
	if loadedExc, _, eerr := model.LoadExceptionsDoc(filepath.Join(root, ".lockshift", "exceptions.yaml")); eerr == nil {
		exc = loadedExc
	} else if !errors.Is(eerr, os.ErrNotExist) {
		return report.ReportInput{}, fmt.Errorf("load exceptions.yaml: %w", eerr)
	}
	db, err := kb.Default()
	if err != nil {
		return report.ReportInput{}, err
	}
	asOf := g.asOf
	if asOf == "" {
		asOf = g.clock().UTC().Format("2006-01-02")
	}
	riskRep, err := risk.Evaluate(inv, ws, db, risk.Options{
		Clock:           g.clock,
		AsOf:            asOf,
		Profiles:        splitCSV(g.profile),
		Lang:            g.lang,
		IncludeAllScope: g.scope == "all",
	})
	if err != nil {
		return report.ReportInput{}, err
	}
	var existingYAML []byte
	if b, rerr := readFileRegularNoFollow(filepath.Join(root, ".lockshift", "plan.yaml"), 16<<20); rerr == nil {
		existingYAML = b
	}
	planRes, err := plan.Build(riskRep, ws, exc, db, plan.Options{
		Clock:        g.clock,
		AsOf:         asOf,
		ExistingPlan: existingYAML,
		Lang:         g.lang,
	})
	if err != nil {
		return report.ReportInput{}, err
	}

	evSummary, err := loadEvidenceSummary(root, pinPath)
	if err != nil {
		return report.ReportInput{}, err
	}
	return report.ReportInput{
		Workspace:      ws,
		Inventory:      inv,
		Risk:           riskRep,
		Plan:           planRes,
		Exceptions:     exc,
		Evidence:       evSummary,
		KB:             db,
		StepRehearsals: loadStepRehearsals(root),
		ToolVersion:    toolVersion,
		RulesVersion:   rulesVersion,
		GeneratedAt:    g.clock().UTC().Format(time.RFC3339),
		AsOf:           asOf,
		Lang:           g.lang,
		Format:         format,
		Redacted:       redacted,
	}, nil
}

func cmdReportStage3(g globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	repType := fs.String("type", "cbom", "report type: management|assessor|status|cbom|sarif|csv|openvex|prom|agent-rules")
	formatFlag := fs.String("format", "", "output format: md|html|json")
	redacted := fs.Bool("redacted", true, "leave local paths and the full evidence hash out of the public status page")
	pinPath := fs.String("key", "", "pinned pub.json, kept outside the repository, to check the evidence signature")
	fs.StringVar(pinPath, "pubkey", "", "alias for --key")
	cbomVer := fs.String("cbom-version", "1.6", "CycloneDX version: 1.6|1.7")
	cbomExt := fs.Bool("cbom-extensions", true, "include lockshift:* properties in CBOM")
	cbomStrict := fs.Bool("cbom-strict", false, "strict CycloneDX without lockshift:* properties (writes companion coverage JSON)")
	csvTarget := fs.String("csv-target", "inventory", "csv target: inventory|plan")
	delimFlag := fs.String("delimiter", "", "csv delimiter: ',' (default), ';' (Turkish/European Excel; adds a BOM and decimal commas) or 'tab'")
	outPath := fs.String("out", "", "output file path (stdout if empty)")
	if code, stop := parseFlags(fs, args, 0, g.lang, stdout, stderr); stop {
		return code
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

	rt := strings.ToLower(strings.TrimSpace(*repType))
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "redacted" && *redacted && rt != "status" {
			fmt.Fprintf(stderr, "warning: --redacted only applies to --type status; this %s report contains file paths and weak spots, do not publish it\n", report.SanitizeTerminal(rt))
		}
	})
	fmtStr := strings.ToLower(strings.TrimSpace(*formatFlag))
	if g.jsonOut && fmtStr == "" && rt != "csv" && *outPath == "" {
		fmtStr = "json"
	}
	// These types have one format each; another one must not be ignored quietly.
	if only := map[string]string{"cbom": "json", "sarif": "json", "openvex": "json", "csv": "csv", "prom": "text", "agent-rules": "md"}[rt]; only != "" && fmtStr != "" && fmtStr != only {
		fmt.Fprintf(stderr, "error: unsupported --format %q for %s report (expected %s)\n", report.SanitizeTerminal(fmtStr), rt, only)
		return ExitUsage
	}
	if (rt == "csv" || rt == "prom" || rt == "agent-rules") && g.jsonOut && *outPath == "" {
		fmt.Fprintf(stderr, "error: a %s report is not JSON; leave out --json, or write it to a file with --out\n", rt)
		return ExitUsage
	}

	var data []byte
	var companion []byte
	companionSuffix := ".coverage.json"

	switch rt {
	case "cbom":
		_, head, _, _ := evidence.Head(evidenceLogPath(root)) // empty when there is no readable log
		res, cerr := report.ExportCBOM(inv, report.CBOMOptions{
			Version:      report.CBOMVersion(*cbomVer),
			Extensions:   *cbomExt && !*cbomStrict,
			Strict:       *cbomStrict,
			ToolVersion:  toolVersion,
			EvidenceHead: head,
		})
		if cerr != nil {
			fmt.Fprintf(stderr, "error: export cbom: %v\n", cerr)
			return ExitUsage
		}
		data = res.CBOMJSON
		companion = res.CompanionCoverage

	case "sarif":
		var serr error
		data, serr = report.ExportSARIF(inv, toolVersion)
		if serr != nil {
			fmt.Fprintf(stderr, "error: export sarif: %v\n", serr)
			return ExitUsage
		}

	case "management":
		if fmtStr == "" {
			fmtStr = "md"
		}
		in, ierr := buildReportInput(g, root, inv, fmtStr, *pinPath, *redacted)
		if ierr != nil {
			fmt.Fprintf(stderr, "error: build report input: %v\n", ierr)
			return ExitUsage
		}
		switch fmtStr {
		case "md":
			data, err = report.RenderManagementMarkdown(in)
		case "html":
			data, err = report.RenderManagementHTML(in)
		case "json":
			b, merr := json.MarshalIndent(report.ComputeSummary(in), "", "  ")
			if merr != nil {
				err = merr
			} else {
				data = append(b, '\n')
			}
		default:
			fmt.Fprintf(stderr, "error: unsupported --format %q for management report (expected md|html|json)\n", report.SanitizeTerminal(fmtStr))
			return ExitUsage
		}
		if err != nil {
			fmt.Fprintf(stderr, "error: render management report: %v\n", err)
			return ExitUsage
		}

	case "assessor":
		if fmtStr == "" {
			fmtStr = "md"
		}
		in, ierr := buildReportInput(g, root, inv, fmtStr, *pinPath, *redacted)
		if ierr != nil {
			fmt.Fprintf(stderr, "error: build report input: %v\n", ierr)
			return ExitUsage
		}
		switch fmtStr {
		case "md":
			data, err = report.RenderAssessorMarkdown(in)
		case "html":
			data, err = report.RenderAssessorHTML(in)
		case "json":
			b, merr := json.MarshalIndent(report.ComputeSummary(in), "", "  ")
			if merr != nil {
				err = merr
			} else {
				data = append(b, '\n')
			}
		default:
			fmt.Fprintf(stderr, "error: unsupported --format %q for assessor report (expected md|html|json)\n", report.SanitizeTerminal(fmtStr))
			return ExitUsage
		}
		if err != nil {
			fmt.Fprintf(stderr, "error: render assessor report: %v\n", err)
			return ExitUsage
		}

	case "status":
		if fmtStr == "" {
			fmtStr = "md"
		}
		in, ierr := buildReportInput(g, root, inv, fmtStr, *pinPath, *redacted)
		if ierr != nil {
			fmt.Fprintf(stderr, "error: build report input: %v\n", ierr)
			return ExitUsage
		}
		bundle, serr := report.ExportStatus(in)
		if serr != nil {
			fmt.Fprintf(stderr, "error: export status: %v\n", serr)
			return ExitUsage
		}
		switch fmtStr {
		case "json":
			data = append(bundle.BadgeJSON, '\n')
		case "md":
			data = bundle.Markdown
			companion = append(bundle.BadgeJSON, '\n')
			companionSuffix = ".badge.json"
		default:
			fmt.Fprintf(stderr, "error: unsupported --format %q for status report (expected md|json)\n", report.SanitizeTerminal(fmtStr))
			return ExitUsage
		}

	case "csv":
		in, ierr := buildReportInput(g, root, inv, "csv", *pinPath, *redacted)
		if ierr != nil {
			fmt.Fprintf(stderr, "error: build report input: %v\n", ierr)
			return ExitUsage
		}
		opts := report.CSVOptions{Delimiter: ','}
		switch *delimFlag {
		case "", ",":
		case ";":
			// Only spreadsheet programs ask for ';', and Excel needs the BOM to read Turkish letters.
			opts.Delimiter, opts.IncludeBOM = ';', true
		case "tab", "\t", `\t`:
			opts.Delimiter = '\t'
		default:
			fmt.Fprintf(stderr, "error: unsupported --delimiter %q (expected ',', ';' or tab)\n", report.SanitizeTerminal(*delimFlag))
			return ExitUsage
		}
		switch strings.ToLower(strings.TrimSpace(*csvTarget)) {
		case "plan":
			data, err = report.ExportPlanCSV(in.Plan, opts)
		case "inventory":
			data, err = report.ExportInventoryCSV(inv, in.Risk, opts)
		default:
			fmt.Fprintf(stderr, "error: unsupported --csv-target %q (expected inventory|plan)\n", report.SanitizeTerminal(*csvTarget))
			return ExitUsage
		}
		if err != nil {
			fmt.Fprintf(stderr, "error: export csv: %v\n", err)
			return ExitUsage
		}

	case "openvex":
		in, ierr := buildReportInput(g, root, inv, "json", *pinPath, *redacted)
		if ierr != nil {
			fmt.Fprintf(stderr, "error: build report input: %v\n", ierr)
			return ExitUsage
		}
		data, err = report.ExportOpenVEX(in)
		if err != nil {
			fmt.Fprintf(stderr, "error: export openvex: %v\n", err)
			return ExitUsage
		}

	case "prom":
		in, ierr := buildReportInput(g, root, inv, "text", *pinPath, *redacted)
		if ierr != nil {
			fmt.Fprintf(stderr, "error: build report input: %v\n", ierr)
			return ExitUsage
		}
		data, err = report.ExportPrometheus(in)
		if err != nil {
			fmt.Fprintf(stderr, "error: export prometheus metrics: %v\n", err)
			return ExitUsage
		}

	case "agent-rules":
		in, ierr := buildReportInput(g, root, inv, "md", *pinPath, *redacted)
		if ierr != nil {
			fmt.Fprintf(stderr, "error: build report input: %v\n", ierr)
			return ExitUsage
		}
		data, err = report.RenderAgentRules(in)
		if err != nil {
			fmt.Fprintf(stderr, "error: render agent rules: %v\n", err)
			return ExitUsage
		}

	default:
		fmt.Fprintf(stderr, "error: unsupported --type %q (expected management|assessor|status|cbom|sarif|csv|openvex|prom|agent-rules)\n", report.SanitizeTerminal(*repType))
		return ExitUsage
	}

	if *outPath == "" {
		_, _ = stdout.Write(data)
		return ExitOK
	}
	if err := writeFileAtomicNoFollow(*outPath, data, 0o644); err != nil {
		fmt.Fprintf(stderr, "error: write %s: %v\n", report.SanitizeTerminal(*outPath), err)
		return ExitUsage
	}
	if len(companion) > 0 {
		compPath := *outPath + companionSuffix
		if err := writeFileAtomicNoFollow(compPath, companion, 0o644); err != nil {
			fmt.Fprintf(stderr, "error: write %s: %v\n", report.SanitizeTerminal(compPath), err)
			return ExitUsage
		}
		if rt == "cbom" && *cbomStrict {
			fmt.Fprintf(stderr, "warning: --cbom-strict stripped lockshift:* properties; companion coverage written to %s\n", report.SanitizeTerminal(compPath))
		}
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, map[string]any{"type": rt, "path": *outPath, "bytes": len(data)})
	}
	fmt.Fprintf(stdout, "Wrote %s report to %s (%d bytes)\n", rt, report.SanitizeTerminal(*outPath), len(data))
	return ExitOK
}

// lockWorkspace takes the lock the dashboard holds while it edits workspace.yaml (spec 12 §5.3),
// so that two edits at the same time don't erase one another.
func lockWorkspace(root string) (unlock func(), err error) {
	if _, err := os.Lstat(filepath.Join(root, ".lockshift", "workspace.yaml")); err != nil {
		return func() {}, nil // nothing to protect; the command reports the missing file itself
	}
	stateDir := filepath.Join(root, ".lockshift", "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(stateDir, "workspace.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

// vendorReplyDays is the default time a vendor has to answer (spec 11 §3).
const vendorReplyDays = 30

// vendorStatuses are the values `vendor record` accepts (spec 11 §3).
var vendorStatuses = []string{"identified", "contacted", "answered", "verified", "overdue", "refused", "eol"}

func cmdVendor(g globalOpts, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && wantsHelp(args[:1]) {
		printCommandHelp(stdout, flag.NewFlagSet("vendor", flag.ContinueOnError), g.lang)
		return ExitOK
	}
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(args[0])
		rest = args[1:]
	}
	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}
	wsPath := filepath.Join(root, ".lockshift", "workspace.yaml")
	if sub == "add" || sub == "record" {
		unlock, err := lockWorkspace(root)
		if err != nil {
			fmt.Fprintf(stderr, "error: lock workspace: %s\n", report.SanitizeTerminal(err.Error()))
			return ExitUsage
		}
		defer unlock()
	}
	// Keep the parsed document: saving through it preserves the owner's comments and extra fields.
	ws, wsDoc, werr := model.LoadWorkspaceDoc(wsPath)
	if errors.Is(werr, os.ErrNotExist) {
		ws, wsDoc = nil, nil
	} else if werr != nil {
		fmt.Fprintf(stderr, "error: load workspace.yaml: %v\n", werr)
		return ExitUsage
	}
	asOf := g.asOf
	if asOf == "" {
		asOf = g.clock().UTC().Format("2006-01-02")
	}

	switch sub {
	case "list", "overdue":
		if code, stop := parseFlags(flag.NewFlagSet("vendor "+sub, flag.ContinueOnError), rest, 0, g.lang, stdout, stderr); stop {
			return code
		}
		vendors := []model.Vendor{}
		if ws != nil {
			for _, v := range ws.Vendors {
				if sub == "overdue" && !report.VendorOverdue(v, asOf) {
					continue
				}
				vendors = append(vendors, v)
			}
		}
		if g.jsonOut {
			return writeJSON(stdout, stderr, vendors)
		}
		if len(vendors) == 0 {
			if sub == "overdue" {
				fmt.Fprintln(stdout, "No overdue vendors.")
			} else {
				fmt.Fprintln(stdout, "No vendors recorded.")
			}
			return ExitOK
		}
		for _, v := range vendors {
			ov := ""
			if report.VendorOverdue(v, asOf) {
				ov = " [OVERDUE]"
			} else if _, derr := time.Parse(time.DateOnly, v.Due); v.Due != "" && derr != nil {
				ov = " [DUE DATE NOT READABLE, expected YYYY-MM-DD]"
			}
			fmt.Fprintf(stdout, "%-20s %-24s status=%-10s due=%s%s\n",
				report.SanitizeTerminal(v.ID), report.SanitizeTerminal(v.Name), report.SanitizeTerminal(v.Status), report.SanitizeTerminal(v.Due), ov)
		}
		return ExitOK

	case "draft":
		pos, flagArgs := splitPositionalAndFlags(rest, nil)
		fs := flag.NewFlagSet("vendor draft", flag.ContinueOnError)
		if code, stop := parseFlags(fs, flagArgs, 0, g.lang, stdout, stderr); stop {
			return code
		}
		if len(pos) != 1 {
			fmt.Fprintln(stderr, "error: usage: lockshift vendor draft <vendor-id> [--lang en|tr]")
			return ExitUsage
		}
		vid := pos[0]
		params := report.VendorQuestionnaireParams{
			VendorName: vid,
			Lang:       g.lang,
		}
		if ws != nil {
			params.CompanyName = ws.Workspace.Name
			params.SystemName = ws.Workspace.Name
			known := false
			for _, v := range ws.Vendors {
				if v.ID == vid {
					known = true
					params.VendorName = v.Name
					params.ProductName = v.Product
					params.VendorContact = v.Contact
					params.DueDate = v.Due
					break
				}
			}
			if !known {
				fmt.Fprintf(stderr, "note: no vendor %q in workspace.yaml; the draft uses this text as its name\n", report.SanitizeTerminal(vid))
			}
		}
		if g.jsonOut {
			return writeJSON(stdout, stderr, map[string]any{"vendor_id": vid, "lang": g.lang, "text": report.RenderVendorQuestionnaire(params)})
		}
		fmt.Fprint(stdout, report.RenderVendorQuestionnaire(params))
		return ExitOK

	case "add":
		pos, flagArgs := splitPositionalAndFlags(rest, map[string]bool{
			"--id": true, "--name": true, "--product": true, "--contact": true, "--due": true, "--endpoint": true,
		})
		fs := flag.NewFlagSet("vendor add", flag.ContinueOnError)
		id := fs.String("id", "", "vendor slug id")
		name := fs.String("name", "", "vendor display name")
		product := fs.String("product", "", "product name")
		contact := fs.String("contact", "", "contact email/name")
		due := fs.String("due", "", "response due date (YYYY-MM-DD)")
		endpoint := fs.String("endpoint", "", "hosted endpoint URL/host (never probed)")
		if code, stop := parseFlags(fs, flagArgs, 0, g.lang, stdout, stderr); stop {
			return code
		}
		if *id == "" && len(pos) == 1 {
			*id = pos[0]
		}
		if err := fix.ValidateSlug(*id); err != nil {
			fmt.Fprintf(stderr, "error: %s\n", report.SanitizeTerminal(err.Error()))
			return ExitUsage
		}
		if *due != "" {
			if _, err := time.Parse(time.DateOnly, *due); err != nil {
				fmt.Fprintf(stderr, "error: invalid --due %q (expected YYYY-MM-DD); with an unreadable date the vendor would never show as overdue\n", report.SanitizeTerminal(*due))
				return ExitUsage
			}
		}
		if ws == nil {
			fmt.Fprintln(stderr, "error: workspace.yaml not found (run lockshift init first)")
			return ExitUsage
		}
		if *name == "" {
			*name = *id
		}
		updated := false
		for i := range ws.Vendors {
			if ws.Vendors[i].ID == *id {
				if *name != *id || ws.Vendors[i].Name == "" || ws.Vendors[i].Name == *id {
					ws.Vendors[i].Name = *name
				}
				if *product != "" {
					ws.Vendors[i].Product = *product
				}
				if *contact != "" {
					ws.Vendors[i].Contact = *contact
				}
				if ws.Vendors[i].Status == "" {
					ws.Vendors[i].Status = "contacted"
				}
				if ws.Vendors[i].AskedAt == "" {
					ws.Vendors[i].AskedAt = asOf
				}
				if *due != "" {
					ws.Vendors[i].Due = *due
				}
				if *endpoint != "" {
					ws.Vendors[i].Endpoint = *endpoint
				}
				updated = true
				break
			}
		}
		if !updated {
			if *due == "" {
				if asked, err := time.Parse(time.DateOnly, asOf); err == nil {
					*due = asked.AddDate(0, 0, vendorReplyDays).Format(time.DateOnly)
				}
			}
			ws.Vendors = append(ws.Vendors, model.Vendor{
				ID:       *id,
				Name:     *name,
				Product:  *product,
				Contact:  *contact,
				Status:   "contacted",
				AskedAt:  asOf,
				Due:      *due,
				Endpoint: *endpoint,
			})
		}
		if err := model.SaveWorkspaceDoc(wsPath, ws, wsDoc); err != nil {
			fmt.Fprintf(stderr, "error: save workspace.yaml: %v\n", err)
			return ExitUsage
		}
		if g.jsonOut {
			return writeJSON(stdout, stderr, map[string]any{"vendor_id": *id, "updated": updated})
		}
		if updated {
			fmt.Fprintf(stdout, "Updated vendor %s (%s)\n", report.SanitizeTerminal(*id), report.SanitizeTerminal(*name))
		} else {
			fmt.Fprintf(stdout, "Added vendor %s (%s), reply due %s\n", report.SanitizeTerminal(*id), report.SanitizeTerminal(*name), report.SanitizeTerminal(*due))
		}
		return ExitOK

	case "record":
		pos, flagArgs := splitPositionalAndFlags(rest, map[string]bool{
			"--answer": true, "--summary": true, "--evidence": true, "--status": true, "--cbom-ref": true, "--conflict": true,
		})
		fs := flag.NewFlagSet("vendor record", flag.ContinueOnError)
		answer := fs.String("answer", "", "vendor answer summary")
		summary := fs.String("summary", "", "alias for --answer")
		evidenceRef := fs.String("evidence", "", "supporting evidence file/URL reference")
		status := fs.String("status", "answered", "vendor status")
		cbomRef := fs.String("cbom-ref", "", "vendor CBOM reference")
		conflict := fs.String("conflict", "", "conflict note if answer contradicts observed behavior")
		if code, stop := parseFlags(fs, flagArgs, 0, g.lang, stdout, stderr); stop {
			return code
		}
		if len(pos) != 1 {
			fmt.Fprintln(stderr, "error: usage: lockshift vendor record <vendor-id> --answer <text> --evidence <file>")
			return ExitUsage
		}
		vid := pos[0]
		if err := fix.ValidateSlug(vid); err != nil {
			fmt.Fprintf(stderr, "error: %s\n", report.SanitizeTerminal(err.Error()))
			return ExitUsage
		}
		ans := strings.TrimSpace(*answer)
		if ans == "" {
			ans = strings.TrimSpace(*summary)
		}
		if ans == "" {
			fmt.Fprintln(stderr, "error: --answer (or --summary) is required")
			return ExitUsage
		}
		if keys.ContainsPrivatePEMMarker([]byte(ans + "\n" + *conflict)) {
			fmt.Fprintln(stderr, "error: the answer contains a private key; nothing was recorded. Remove the key, and ask the vendor to replace it")
			return ExitUsage
		}
		*status = strings.ToLower(strings.TrimSpace(*status))
		if !slices.Contains(vendorStatuses, *status) {
			fmt.Fprintf(stderr, "error: unsupported --status %q (expected %s)\n", report.SanitizeTerminal(*status), strings.Join(vendorStatuses, "|"))
			return ExitUsage
		}
		if ws == nil {
			fmt.Fprintln(stderr, "error: workspace.yaml not found (run lockshift init first)")
			return ExitUsage
		}
		found := false
		for i := range ws.Vendors {
			if ws.Vendors[i].ID == vid {
				ws.Vendors[i].Status = *status
				ws.Vendors[i].Answer = ans
				if *evidenceRef != "" {
					ws.Vendors[i].Evidence = *evidenceRef
				}
				if *cbomRef != "" {
					ws.Vendors[i].CBOMRef = *cbomRef
				}
				if *conflict != "" {
					ws.Vendors[i].Conflict = *conflict
				}
				found = true
				break
			}
		}
		if !found {
			ws.Vendors = append(ws.Vendors, model.Vendor{
				ID:       vid,
				Name:     vid,
				Status:   *status,
				Answer:   ans,
				Evidence: *evidenceRef,
				CBOMRef:  *cbomRef,
				Conflict: *conflict,
			})
		}
		// Evidence first, so an answer is never shown in reports without its record in the log.
		if _, _, eerr := appendEvidenceEvent(root, model.EvidenceVendorAnswer, model.ActorHuman, vid, map[string]any{
			"status":   *status,
			"answer":   ans,
			"evidence": *evidenceRef,
			"cbom_ref": *cbomRef,
			"conflict": *conflict,
		}); eerr != nil {
			fmt.Fprintf(stderr, "error: answer not recorded, append evidence: %s\n", report.SanitizeTerminal(eerr.Error()))
			return ExitUsage
		}
		if err := model.SaveWorkspaceDoc(wsPath, ws, wsDoc); err != nil {
			fmt.Fprintf(stderr, "error: save workspace.yaml: %v\n", err)
			return ExitUsage
		}
		if g.jsonOut {
			return writeJSON(stdout, stderr, map[string]any{"vendor_id": vid, "status": *status, "added": !found})
		}
		if !found {
			fmt.Fprintf(stdout, "Added vendor %s, which was not in workspace.yaml before\n", report.SanitizeTerminal(vid))
		}
		fmt.Fprintf(stdout, "Recorded answer for vendor %s (status=%s)\n", report.SanitizeTerminal(vid), report.SanitizeTerminal(*status))
		return ExitOK

	default:
		fmt.Fprintf(stderr, "error: unknown vendor subcommand %q (expected list|draft|add|record|overdue)\n", report.SanitizeTerminal(sub))
		return ExitUsage
	}
}

// insideDir reports whether path is dir or lies below it, following symlinks.
func insideDir(dir, path string) bool {
	rel, err := filepath.Rel(evidence.ResolvePath(dir), evidence.ResolvePath(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func cmdEvidence(g globalOpts, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && wantsHelp(args[:1]) {
		printCommandHelp(stdout, flag.NewFlagSet("evidence", flag.ContinueOnError), g.lang)
		return ExitOK
	}
	sub := "verify"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(args[0])
		rest = args[1:]
	}
	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}
	logPath := evidenceLogPath(root)

	switch sub {
	case "head":
		if code, stop := parseFlags(flag.NewFlagSet("evidence head", flag.ContinueOnError), rest, 0, g.lang, stdout, stderr); stop {
			return code
		}
		seq, hash, wsID, herr := evidence.Head(logPath)
		if herr != nil {
			fmt.Fprintf(stderr, "error: evidence head: %s\n", report.SanitizeTerminal(herr.Error()))
			return ExitFindings
		}
		if g.jsonOut {
			return writeJSON(stdout, stderr, map[string]any{
				"workspace_id": wsID,
				"head_seq":     seq,
				"head_hash":    hash,
				"limitation":   evidence.LimitationNotice(hash),
			})
		}
		fmt.Fprintf(stdout, "seq=%d head=%s workspace=%s\n", seq, hash, report.SanitizeTerminal(wsID))
		fmt.Fprintf(stdout, "%s\n", evidence.LimitationNotice(hash))
		return ExitOK

	case "log":
		fs := flag.NewFlagSet("evidence log", flag.ContinueOnError)
		evType := fs.String("type", "", "filter by event type")
		limit := fs.Int("limit", 0, "max trailing entries to display")
		if code, stop := parseFlags(fs, rest, 0, g.lang, stdout, stderr); stop {
			return code
		}
		recs, rerr := evidence.ReadAll(logPath)
		if rerr != nil {
			fmt.Fprintf(stderr, "error: read evidence log: %s\n", report.SanitizeTerminal(rerr.Error()))
			return ExitFindings
		}
		filtered := []evidence.Record{}
		for _, r := range recs {
			if *evType != "" && string(r.Type) != *evType {
				continue
			}
			filtered = append(filtered, r)
		}
		if *limit > 0 && len(filtered) > *limit {
			filtered = filtered[len(filtered)-*limit:]
		}
		if g.jsonOut {
			return writeJSON(stdout, stderr, filtered)
		}
		for _, r := range filtered {
			fmt.Fprintf(stdout, "#%d %s %-20s %-18s %s\n", r.Seq, r.Time, r.Type, report.SanitizeTerminal(r.Subject), report.SanitizeTerminal(r.Actor))
		}
		return ExitOK

	case "keygen":
		fs := flag.NewFlagSet("evidence keygen", flag.ContinueOnError)
		outDir := fs.String("out", "", "output directory outside .lockshift/ for key.json (0600) and pub.json")
		if code, stop := parseFlags(fs, rest, 0, g.lang, stdout, stderr); stop {
			return code
		}
		if strings.TrimSpace(*outDir) == "" {
			fmt.Fprintln(stderr, "error: usage: lockshift evidence keygen --out <dir>")
			return ExitUsage
		}
		if insideDir(root, *outDir) {
			fmt.Fprintf(stderr, "error: refusing to write a private key into the workspace %s, where it could be committed; choose a directory outside it, e.g. ~/.config/lockshift/keys\n", report.SanitizeTerminal(root))
			return ExitUsage
		}
		_, pub, privPath, pubPath, kerr := evidence.Keygen(*outDir, wallClockUTC)
		if kerr != nil {
			fmt.Fprintf(stderr, "error: keygen failed: %s\n", report.SanitizeTerminal(kerr.Error()))
			return ExitUsage
		}
		if g.jsonOut {
			return writeJSON(stdout, stderr, map[string]any{
				"key_id":      pub.KeyID,
				"private_key": privPath,
				"public_key":  pubPath,
			})
		}
		fmt.Fprintf(stdout, "Generated dual Ed25519 + ML-DSA-65 keypair\n")
		fmt.Fprintf(stdout, "  key_id     : %s\n", pub.KeyID)
		fmt.Fprintf(stdout, "  private_key: %s (mode 0600 — keep outside repo)\n", report.SanitizeTerminal(privPath))
		fmt.Fprintf(stdout, "  public_key : %s\n", report.SanitizeTerminal(pubPath))
		return ExitOK

	case "sign":
		fs := flag.NewFlagSet("evidence sign", flag.ContinueOnError)
		keyPath := fs.String("key", "", "path to dual private key.json (outside .lockshift/)")
		sigPath := fs.String("sig", "", "optional detached signature output path")
		if code, stop := parseFlags(fs, rest, 0, g.lang, stdout, stderr); stop {
			return code
		}
		if strings.TrimSpace(*keyPath) == "" {
			fmt.Fprintln(stderr, "error: usage: lockshift evidence sign --key <priv-path>")
			return ExitUsage
		}
		priv, lerr := evidence.LoadPrivateKey(*keyPath)
		if lerr != nil {
			fmt.Fprintf(stderr, "error: load private key: %s\n", report.SanitizeTerminal(lerr.Error()))
			return ExitUsage
		}
		env, serr := evidence.SignHead(logPath, priv, evidence.SignOptions{
			Clock:   wallClockUTC,
			SigPath: *sigPath,
		})
		if serr != nil {
			fmt.Fprintf(stderr, "error: sign evidence head: %s\n", report.SanitizeTerminal(serr.Error()))
			return ExitFindings
		}
		if g.jsonOut {
			return writeJSON(stdout, stderr, env)
		}
		fmt.Fprintf(stdout, "Signed evidence head (seq=%d, head=%s, key_id=%s)\n", env.Seq, env.HeadHash, env.KeyID)
		return ExitOK

	case "verify":
		fs := flag.NewFlagSet("evidence verify", flag.ContinueOnError)
		pubkeyPath := fs.String("pubkey", "", "path to externally pinned pub.json")
		keyAlias := fs.String("key", "", "alias for --pubkey (externally pinned pub.json)")
		sigPath := fs.String("sig", "", "optional detached signature envelope path")
		expectedHead := fs.String("expected-head", "", "external head hash anchor")
		anchorAlias := fs.String("anchor", "", "alias for --expected-head")
		minSeq := fs.Int64("min-seq", 0, "external minimum sequence anchor")
		requireSigned := fs.Bool("require-signed", false, "require valid dual signature (reject unsigned/downgraded log)")
		if code, stop := parseFlags(fs, rest, 0, g.lang, stdout, stderr); stop {
			return code
		}
		pinPath := strings.TrimSpace(*pubkeyPath)
		if pinPath == "" {
			pinPath = strings.TrimSpace(*keyAlias)
		}
		anchor := strings.TrimSpace(*expectedHead)
		if anchor == "" {
			anchor = strings.TrimSpace(*anchorAlias)
		}
		opts := evidence.VerifyOptions{
			SigPath:       *sigPath,
			RequireSigned: *requireSigned,
			ExpectedHead:  anchor,
			MinSeq:        *minSeq,
			Clock:         wallClockUTC,
		}
		if pinPath != "" {
			pin, perr := evidence.LoadPublicKeyPin(pinPath)
			if perr != nil {
				fmt.Fprintf(stderr, "error: load pinned public key: %s\n", report.SanitizeTerminal(perr.Error()))
				return ExitUsage
			}
			opts.PinnedKey = pin
			opts.PinnedKeyPath = pinPath
		}
		vr := evidence.Verify(logPath, opts)
		if g.jsonOut {
			_ = writeJSON(stdout, stderr, vr)
			if !vr.Valid {
				return ExitFindings
			}
			return ExitOK
		}
		if vr.SignatureUnchecked {
			fmt.Fprintf(stderr, "error: signature NOT CHECKED: the hash chain of %d record(s) is intact (head_seq=%d, head=%s), but the log carries a signature and no public key was given to check it against.\n",
				vr.Count, vr.HeadSeq, vr.HeadHash)
			fmt.Fprintf(stderr, "  reason: %s\n", report.SanitizeTerminal(vr.Error))
			fmt.Fprintln(stderr, "  Run `lockshift evidence verify --key <pub.json>` with a public key you keep outside this repository.")
			fmt.Fprintf(stderr, "%s\n", vr.Limitation)
			return ExitFindings
		}
		if !vr.Valid {
			at := ""
			if vr.FailedLine > 0 {
				at = fmt.Sprintf(" at line %d", vr.FailedLine)
			}
			fmt.Fprintf(stderr, "error: evidence verify failed%s: %s\n", at, report.SanitizeTerminal(vr.Error))
			fmt.Fprintf(stderr, "%s\n", vr.Limitation)
			return ExitFindings
		}
		if vr.Count == 0 {
			fmt.Fprintln(stdout, "EMPTY: no records in the evidence log")
		} else {
			signed := "unsigned"
			if vr.Signed {
				signed = fmt.Sprintf("signed up to seq %d (%s, pinned key)", vr.SignedSeq, vr.SignatureSource)
			}
			fmt.Fprintf(stdout, "VALID: %d record(s), head_seq=%d, head=%s, %s\n", vr.Count, vr.HeadSeq, vr.HeadHash, signed)
		}
		for _, n := range vr.Notes {
			fmt.Fprintf(stdout, "  note: %s\n", report.SanitizeTerminal(n))
		}
		for _, w := range vr.Warnings {
			fmt.Fprintf(stderr, "  warning: %s\n", report.SanitizeTerminal(w))
		}
		fmt.Fprintf(stdout, "%s\n", vr.Limitation)
		return ExitOK

	case "merge":
		pos, flagArgs := splitPositionalAndFlags(rest, map[string]bool{
			"--out": true, "--key": true, "--pubkey": true,
		})
		fs := flag.NewFlagSet("evidence merge", flag.ContinueOnError)
		outPath := fs.String("out", logPath, "merged output path (default .lockshift/evidence.jsonl)")
		keyPath := fs.String("key", "", "optional private key.json to dual-sign merge event")
		pubPath := fs.String("pubkey", "", "optional pinned pub.json")
		requireSigned := fs.Bool("require-signed", false, "require signed merge")
		if code, stop := parseFlags(fs, flagArgs, 0, g.lang, stdout, stderr); stop {
			return code
		}
		if len(pos) != 2 {
			fmt.Fprintln(stderr, "error: usage: lockshift evidence merge <ours> <theirs> [--out <path>] [--key <priv>] [--pubkey <pub>] [--require-signed]")
			return ExitUsage
		}
		mopts := evidence.MergeOptions{
			Actor:         currentActor(),
			ActorKind:     model.ActorHuman,
			Clock:         wallClockUTC,
			RequireSigned: *requireSigned,
		}
		if *keyPath != "" {
			priv, lerr := evidence.LoadPrivateKey(*keyPath)
			if lerr != nil {
				fmt.Fprintf(stderr, "error: load private key: %s\n", report.SanitizeTerminal(lerr.Error()))
				return ExitUsage
			}
			mopts.Signer = priv
		}
		if *pubPath != "" {
			pin, perr := evidence.LoadPublicKeyPin(*pubPath)
			if perr != nil {
				fmt.Fprintf(stderr, "error: load pinned pubkey: %s\n", report.SanitizeTerminal(perr.Error()))
				return ExitUsage
			}
			mopts.PinnedKey = pin
		}
		mres, merr := evidence.Merge(pos[0], pos[1], *outPath, mopts)
		if merr != nil {
			fmt.Fprintf(stderr, "error: evidence merge failed: %s\n", report.SanitizeTerminal(merr.Error()))
			return ExitFindings
		}
		if g.jsonOut {
			return writeJSON(stdout, stderr, mres)
		}
		fmt.Fprintf(stdout, "Merged evidence to %s (merged=%v, head_seq=%d, head=%s, conflicts=%d)\n",
			report.SanitizeTerminal(mres.OutPath), mres.Merged, mres.HeadSeq, mres.HeadHash, len(mres.Fork.Conflicts))
		fmt.Fprintf(stdout, "%s\n", mres.Limitation)
		return ExitOK

	default:
		fmt.Fprintf(stderr, "error: unknown evidence subcommand %q (expected log|head|verify|merge|sign|keygen)\n", report.SanitizeTerminal(sub))
		return ExitUsage
	}
}
