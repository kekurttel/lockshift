package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kekurttel/lockshift/internal/evidence"
	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/report"
	"github.com/kekurttel/lockshift/internal/risk"
	"github.com/kekurttel/lockshift/internal/scan"
)

type ciBaseline struct {
	SchemaVersion string   `json:"schema_version"`
	AssetIDs      []string `json:"asset_ids"`
	// SuppressedIDs are the accepted assets that carried an in-code lockshift:ignore
	// when the baseline was written; any other suppression is reported as new.
	SuppressedIDs []string `json:"suppressed_ids,omitempty"`
}

// ciFailure is one reason to fail the gate.
type ciFailure struct {
	model.Asset
	FailReason string `json:"fail_reason"` // broken | now | expired | new
}

// loadCIBaseline returns nil without an error only when the file does not exist.
func loadCIBaseline(path string) (*ciBaseline, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var b ciBaseline
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("not a Lockshift baseline: %w", err)
	}
	if b.SchemaVersion == "" {
		return nil, errors.New("not a Lockshift baseline: schema_version is missing")
	}
	return &b, nil
}

func stringSet(sl []string) map[string]bool {
	m := make(map[string]bool, len(sl))
	for _, s := range sl {
		m[s] = true
	}
	return m
}

var ciFailKinds = []string{"broken", "now", "expired", "new"}

func cmdCI(g globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ci", flag.ContinueOnError)
	writeBase := fs.Bool("write-baseline", false, "accept the current findings: write them to the baseline")
	basePath := fs.String("baseline", "", "baseline `path` (default .lockshift/baseline.json)")
	format := fs.String("format", "text", "output format: text|json|sarif|github")
	failOn := fs.String("fail-on", "broken,expired,new", "what fails the gate: comma-separated `list` of broken|now|expired|new")
	requireSigned := fs.Bool("require-signed", false, "fail unless the evidence log has a valid dual signature")
	keyPath := fs.String("key", "", "pinned public key (pub.json) `path` for the evidence log")
	minHead := fs.String("min-evidence-head", "", "fail unless the evidence log contains this `hash`")
	if code, stop := parseFlags(fs, args, 0, g.lang, stdout, stderr); stop {
		return code
	}
	tr := g.lang == "tr"

	outFmt := strings.ToLower(*format)
	if g.jsonOut {
		outFmt = "json"
	}
	switch outFmt {
	case "text", "json", "sarif", "github":
	default:
		fmt.Fprintf(stderr, "error: unsupported --format %q (expected text|json|sarif|github)\n", report.SanitizeTerminal(*format))
		return ExitUsage
	}
	gate := make(map[string]bool)
	for _, k := range splitCSV(strings.ToLower(*failOn)) {
		if !containsString(ciFailKinds, k) {
			fmt.Fprintf(stderr, "error: unknown --fail-on %q (expected a list of %s)\n", report.SanitizeTerminal(k), strings.Join(ciFailKinds, "|"))
			return ExitUsage
		}
		gate[k] = true
	}
	if len(gate) == 0 {
		fmt.Fprintf(stderr, "error: --fail-on is empty, so nothing could ever fail (expected a list of %s)\n", strings.Join(ciFailKinds, "|"))
		return ExitUsage
	}

	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}
	explicitBase := *basePath != ""
	if !explicitBase {
		*basePath = filepath.Join(root, ".lockshift", "baseline.json")
	}
	shownBase := report.SanitizeTerminal(*basePath)

	// Read the baseline before scanning: a gate that cannot tell old from new must
	// say so instead of passing.
	var base *ciBaseline
	if !*writeBase {
		base, err = loadCIBaseline(*basePath)
		if err != nil {
			fmt.Fprintf(stderr, "error: baseline %s cannot be used: %s (write a new one with: lockshift ci --write-baseline%s)\n",
				shownBase, report.SanitizeTerminal(err.Error()), report.SanitizeTerminal(workspaceFlag(g)))
			return ExitUsage
		}
		if base == nil && explicitBase {
			fmt.Fprintf(stderr, "error: baseline %s does not exist (write it with: lockshift ci --write-baseline --baseline %s%s)\n",
				shownBase, report.SanitizeTerminal(shellQuote(*basePath)), report.SanitizeTerminal(workspaceFlag(g)))
			return ExitUsage
		}
	}
	exceptions, _, eerr := model.LoadExceptionsDoc(filepath.Join(root, ".lockshift", "exceptions.yaml"))
	if eerr != nil && !os.IsNotExist(eerr) {
		fmt.Fprintf(stderr, "error: load exceptions.yaml: %s\n", report.SanitizeTerminal(eerr.Error()))
		return ExitUsage
	}

	sys := g.system
	if sys == "" {
		sys = "default"
	}
	inv, err := scan.New().Scan(context.Background(), scan.Options{
		Root:        root,
		WorkspaceID: "ci",
		RepoID:      "default",
		System:      sys,
		ToolVersion: toolVersion,
		Scope:       g.scope,
		Clock:       g.clock,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: ci scan failed: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}
	warnStaleKB(g, stderr)

	if *writeBase {
		return writeCIBaseline(g, inv, *basePath, outFmt, stdout, stderr)
	}

	var baseIDs, baseSuppressed map[string]bool
	if base != nil {
		baseIDs, baseSuppressed = stringSet(base.AssetIDs), stringSet(base.SuppressedIDs)
	} else if !gate["new"] {
		// Without the "new" gate a baseline is not needed.
	} else if tr {
		fmt.Fprintf(stderr, "note: %s yok, bu yüzden her bulgu yeni sayılıyor. Bugünkü durumu kabul etmek için: lockshift ci --write-baseline%s\n", shownBase, report.SanitizeTerminal(workspaceFlag(g)))
	} else {
		fmt.Fprintf(stderr, "note: no %s, so every finding counts as new. To accept today's findings: lockshift ci --write-baseline%s\n", shownBase, report.SanitizeTerminal(workspaceFlag(g)))
	}

	today := g.clock().UTC().Format("2006-01-02")
	var nowIDs map[string]bool
	if gate["now"] {
		if nowIDs, err = ciNowBand(g, root, inv); err != nil {
			fmt.Fprintf(stderr, "error: risk evaluation failed: %s\n", report.SanitizeTerminal(err.Error()))
			return ExitUsage
		}
	}
	activeExc := make(map[string]string)
	expiredExc := make(map[string]string)
	if exceptions != nil {
		for _, ex := range exceptions.Exceptions {
			switch {
			case ex.State == model.ExceptionRevoked:
			case ex.Until != "" && ex.Until < today:
				expiredExc[ex.AssetID] = ex.ID
			case ex.State == model.ExceptionExpired:
				expiredExc[ex.AssetID] = ex.ID
			default:
				activeExc[ex.AssetID] = ex.ID
			}
		}
	}

	directives := newDirectiveCache(root)
	failing := []ciFailure{}
	newSuppressions := []model.Asset{}
	var notes []string
	for _, a := range inv.Assets {
		if !inScope(g, a) || a.State == model.StateGone {
			continue
		}
		if a.State == model.StateSuppressed {
			if !baseSuppressed[a.ID] {
				newSuppressions = append(newSuppressions, a)
			}
			continue
		}
		if id, ok := activeExc[a.ID]; ok {
			notes = append(notes, fmt.Sprintf("EXCEPTED %s %s exception=%s", a.ID, ciPlace(a), id))
			continue
		}
		expired, rejected := directives.lookup(a, g.clock())
		reason := ""
		switch {
		case gate["broken"] && a.Classical == model.ClassicalBroken:
			reason = "broken"
		case gate["expired"] && (expired || expiredExc[a.ID] != ""):
			reason = "expired"
		case gate["new"] && !baseIDs[a.ID]:
			reason = "new"
		case gate["now"] && nowIDs[a.ID]:
			reason = "now"
		}
		if reason == "" {
			continue
		}
		failing = append(failing, ciFailure{Asset: a, FailReason: reason})
		if rejected != "" {
			notes = append(notes, fmt.Sprintf("lockshift:ignore at %s was not accepted: %s", ciPlace(a), rejected))
		}
	}

	evidenceErr := checkCIEvidence(root, *requireSigned, *keyPath, *minHead)

	switch outFmt {
	case "sarif":
		data, err := report.ExportSARIF(inv, toolVersion)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitUsage
		}
		_, _ = stdout.Write(data)
	case "json":
		out := map[string]any{
			"complete":         inv.Coverage.Complete,
			"baseline":         base != nil,
			"failing":          failing,
			"new_suppressions": newSuppressions,
		}
		if evidenceErr != nil {
			out["evidence_error"] = evidenceErr.Error()
		}
		_ = writeJSON(stdout, stderr, out)
	case "github":
		for _, a := range failing {
			msg := report.EscapeGitHubMessage(fmt.Sprintf("%s %s (%s; classical=%s quantum=%s)", a.Algorithm.Family, a.Algorithm.Name, a.FailReason, a.Classical, a.Quantum))
			fmt.Fprintf(stdout, "::error file=%s,line=%d::%s\n", report.EscapeGitHubProperty(a.Locator.File), a.Locator.Line, msg)
		}
		for _, a := range newSuppressions {
			msg := report.EscapeGitHubMessage(fmt.Sprintf("new lockshift:ignore hides %s %s: %s", a.Algorithm.Family, a.Algorithm.Name, suppressionReason(a)))
			fmt.Fprintf(stdout, "::warning file=%s,line=%d::%s\n", report.EscapeGitHubProperty(a.Locator.File), a.Locator.Line, msg)
		}
	default:
		for _, a := range failing {
			fmt.Fprintf(stdout, "FAIL %s %s (%s) reason=%s classical=%s quantum=%s\n",
				a.ID, report.SanitizeTerminal(a.Algorithm.Family), report.SanitizeTerminal(ciPlace(a.Asset)), a.FailReason, a.Classical, a.Quantum)
		}
		for _, a := range newSuppressions {
			fmt.Fprintf(stdout, "SUPPRESSED %s %s (%s) new lockshift:ignore, reason: %s\n",
				a.ID, report.SanitizeTerminal(a.Algorithm.Family), report.SanitizeTerminal(ciPlace(a)), report.SanitizeTerminal(suppressionReason(a)))
		}
	}
	for _, n := range notes {
		fmt.Fprintf(stderr, "note: %s\n", report.SanitizeTerminal(n))
	}
	if evidenceErr != nil {
		fmt.Fprintf(stderr, "error: evidence log: %s\n", report.SanitizeTerminal(evidenceErr.Error()))
	}

	if !inv.Coverage.Complete {
		printIncomplete(stderr, inv.Coverage, tr)
		return ExitIncomplete
	}
	if len(failing) > 0 || evidenceErr != nil {
		return ExitFindings
	}
	if outFmt == "text" && !g.quiet {
		if tr {
			fmt.Fprintf(stdout, "Tamam: kapıya takılan bulgu yok (%d dosya ayrıştırıldı, %d varlık).\n", inv.Coverage.FilesParsed, len(inv.Assets))
		} else {
			fmt.Fprintf(stdout, "OK: nothing over the gate (%d files parsed, %d assets).\n", inv.Coverage.FilesParsed, len(inv.Assets))
		}
	}
	return ExitOK
}

func writeCIBaseline(g globalOpts, inv *model.Inventory, path, outFmt string, stdout, stderr io.Writer) int {
	b := ciBaseline{SchemaVersion: model.SchemaVersion, AssetIDs: make([]string, 0, len(inv.Assets))}
	for _, a := range inv.Assets {
		b.AssetIDs = append(b.AssetIDs, a.ID)
		if a.State == model.StateSuppressed {
			b.SuppressedIDs = append(b.SuppressedIDs, a.ID)
		}
	}
	sort.Strings(b.AssetIDs)
	sort.Strings(b.SuppressedIDs)
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "error: write baseline: %v\n", err)
		return ExitUsage
	}
	if err := writeFileAtomicNoFollow(path, append(data, '\n'), 0o644); err != nil {
		fmt.Fprintf(stderr, "error: write baseline: %v\n", err)
		return ExitUsage
	}
	switch {
	case outFmt == "json":
		_ = writeJSON(stdout, stderr, map[string]any{
			"baseline": path, "assets": len(b.AssetIDs), "complete": inv.Coverage.Complete,
		})
	case g.lang == "tr":
		fmt.Fprintf(stdout, "%d varlıkla taban çizgisi yazıldı: %s\n", len(b.AssetIDs), report.SanitizeTerminal(path))
	default:
		fmt.Fprintf(stdout, "Wrote baseline with %d asset(s) to %s\n", len(b.AssetIDs), report.SanitizeTerminal(path))
	}
	if !inv.Coverage.Complete {
		printIncomplete(stderr, inv.Coverage, g.lang == "tr")
		return ExitIncomplete
	}
	return ExitOK
}

// ciNowBand returns the assets whose risk band is "now".
func ciNowBand(g globalOpts, root string, inv *model.Inventory) (map[string]bool, error) {
	ws, _, err := loadWorkspaceIfExists(root)
	if err != nil {
		return nil, err
	}
	db, err := kb.Default()
	if err != nil {
		return nil, err
	}
	rep, err := risk.Evaluate(inv, ws, db, risk.Options{
		Clock:           g.clock,
		AsOf:            g.asOf,
		Profiles:        splitCSV(g.profile),
		Lang:            g.lang,
		IncludeAllScope: g.scope != "prod",
	})
	if err != nil {
		return nil, err
	}
	ids := make(map[string]bool)
	for _, it := range rep.Items {
		if it.Band == risk.BandNow {
			ids[it.AssetID] = true
		}
	}
	return ids, nil
}

// checkCIEvidence verifies the evidence log when one of its flags was given.
func checkCIEvidence(root string, requireSigned bool, keyPath, minHead string) error {
	if !requireSigned && keyPath == "" && minHead == "" {
		return nil
	}
	opts := evidence.VerifyOptions{RequireSigned: requireSigned, Clock: wallClockUTC}
	if keyPath != "" {
		pin, err := evidence.LoadPublicKeyPin(keyPath)
		if err != nil {
			return fmt.Errorf("load pinned public key: %w", err)
		}
		opts.PinnedKey = pin
		opts.PinnedKeyPath = keyPath
	}
	logPath := evidenceLogPath(root)
	vr := evidence.Verify(logPath, opts)
	if !vr.Valid {
		return fmt.Errorf("verify failed at line %d: %s", vr.FailedLine, vr.Error)
	}
	if minHead == "" {
		return nil
	}
	want, err := evidence.NormalizeHash(minHead)
	if err != nil {
		return fmt.Errorf("--min-evidence-head: %w", err)
	}
	if vr.HeadHash == want {
		return nil
	}
	// Every earlier head is the prev_hash of the entry that followed it.
	recs, err := evidence.ReadAll(logPath)
	if err != nil {
		return err
	}
	for _, r := range recs {
		if r.PrevHash == want {
			return nil
		}
	}
	return fmt.Errorf("does not contain the anchored head %s (entries were removed or rewritten)", want)
}

func ciPlace(a model.Asset) string {
	if a.Locator.File == "" {
		return a.Locator.Canonical
	}
	if a.Locator.Line > 0 {
		return fmt.Sprintf("%s:%d", a.Locator.File, a.Locator.Line)
	}
	return a.Locator.File
}

func suppressionReason(a model.Asset) string {
	if a.Suppression == nil {
		return "unknown"
	}
	return a.Suppression.Reason
}

// directiveCache re-reads lockshift:ignore comments. The scan drops expired and
// malformed ones, and the gate has to explain both.
type directiveCache struct {
	root  string
	files map[string]scan.SuppressionFile
}

func newDirectiveCache(root string) *directiveCache {
	return &directiveCache{root: root, files: make(map[string]scan.SuppressionFile)}
}

// lookup reports whether a finding is covered by an expired lockshift:ignore, or
// by one next to it that Lockshift did not accept (and why).
func (c *directiveCache) lookup(a model.Asset, now time.Time) (expired bool, rejected string) {
	if a.Locator.File == "" || len(a.Sources) == 0 {
		return false, ""
	}
	sf, ok := c.files[a.Locator.File]
	if !ok {
		if data, err := readFileRegularNoFollow(filepath.Join(c.root, filepath.FromSlash(a.Locator.File)), 2<<20); err == nil {
			sf = scan.ParseDirectives(data)
		}
		c.files[a.Locator.File] = sf
	}
	if _, matched, exp := sf.MatchIgnore(a.Sources[0].RuleID, a.Locator.Line, string(a.Classical), now); matched && exp {
		return true, ""
	}
	for _, r := range sf.Rejected {
		if r.Line == a.Locator.Line || r.Line == a.Locator.Line-1 {
			return false, r.Reason
		}
	}
	return false, ""
}
