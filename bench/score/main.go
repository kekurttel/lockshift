package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Report struct {
	Version    string           `json:"version"`
	Date       string           `json:"date"`
	Set        string           `json:"set"`
	Note       string           `json:"note"`
	CodeMacro  StratumMetrics   `json:"code_macro"`
	Languages  []StratumMetrics `json:"languages"`
	Infra      []StratumMetrics `json:"infra"`
	Keys       *StratumMetrics  `json:"keys,omitempty"`
	CanaryHits int              `json:"canary_hits"`
}

func main() {
	setName := flag.String("set", "dev", "dataset split: dev | held-out")
	devDir := flag.String("dev-dir", "bench/dev", "path to dev corpus")
	heldOutDir := flag.String("held-out-dir", filepath.Join(os.Getenv("HOME"), ".local/share/relock-held-out"), "path to external held-out corpus")
	manifestPath := flag.String("manifest", "bench/held-out.sha256", "path to held-out SHA-256 manifest")
	invPath := flag.String("inventory", "", "existing Lockshift inventory.json to score (skips running lockshift)")
	lockshiftCmd := flag.String("cmd", "", "path to lockshift binary to invoke (e.g. ./lockshift)")
	genKeys := flag.Bool("gen-keys", false, "generate ephemeral synthetic key/cert fixtures at runtime")
	validateOnly := flag.Bool("validate-only", false, "only validate corpus labels and held-out manifest, do not invoke lockshift")
	version := flag.String("version", "dev", "Lockshift version label for bench/results/<version>-<set>.json")
	outPath := flag.String("out", "", "output JSON path (default bench/results/<version>-<set>.json)")
	flag.Parse()

	var corpusDir string
	switch *setName {
	case "dev":
		corpusDir = *devDir
	case "held-out":
		if err := VerifyManifest(*heldOutDir, *manifestPath); err != nil {
			fmt.Fprintf(os.Stderr, "held-out manifest check failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Verified held-out manifest: %s\n", *manifestPath)
		corpusDir = *heldOutDir
	default:
		fmt.Fprintf(os.Stderr, "invalid -set %q (expected dev or held-out)\n", *setName)
		os.Exit(2)
	}

	cases, err := LoadCorpus(corpusDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load corpus failed: %v\n", err)
		os.Exit(1)
	}
	if err := ValidateCorpus(corpusDir, cases); err != nil {
		fmt.Fprintf(os.Stderr, "corpus validation failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Loaded & validated %d cases from %s\n", len(cases), corpusDir)

	var genKeysRes *GeneratedKeys
	if *genKeys {
		gk, err := GenerateSyntheticKeyCases("")
		if err != nil {
			fmt.Fprintf(os.Stderr, "keygen failed: %v\n", err)
			os.Exit(1)
		}
		defer os.RemoveAll(gk.Dir)
		genKeysRes = gk
		kCases, err := LoadCorpus(gk.Dir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "load generated keys corpus failed: %v\n", err)
			os.Exit(1)
		}
		cases = append(cases, kCases...)
		fmt.Printf("Generated %d ephemeral synthetic key/cert cases\n", len(kCases))
	}

	if *validateOnly {
		if err := VerifyManifest(*heldOutDir, *manifestPath); err != nil {
			fmt.Fprintf(os.Stderr, "manifest verification note: %v\n", err)
		} else {
			fmt.Printf("Held-out manifest OK: %s\n", *manifestPath)
		}
		return
	}

	var invFile string
	var canaryHits int
	if *invPath != "" {
		invFile = *invPath
	} else {
		if *lockshiftCmd == "" {
			fmt.Fprintln(os.Stderr, "no -inventory or -cmd provided; pass -cmd ./lockshift or -inventory .lockshift/inventory.json (or -validate-only)")
			os.Exit(2)
		}
		tmpOut, err := os.MkdirTemp("", "lockshift-bench-run-*")
		if err != nil {
			fmt.Fprintf(os.Stderr, "temp dir failed: %v\n", err)
			os.Exit(1)
		}
		defer os.RemoveAll(tmpOut)
		scanTarget := corpusDir
		if genKeysRes != nil {
			// Scan corpus and generated keys via temp combined symlink-free copy
			combined := filepath.Join(tmpOut, "target")
			if err := copyDir(corpusDir, combined); err != nil {
				fmt.Fprintf(os.Stderr, "copy corpus failed: %v\n", err)
				os.Exit(1)
			}
			if err := copyDir(genKeysRes.Dir, combined); err != nil {
				fmt.Fprintf(os.Stderr, "copy keygen dir failed: %v\n", err)
				os.Exit(1)
			}
			scanTarget = combined
		}
		cmd := exec.Command(*lockshiftCmd, "scan", "--scope", "all")
		cmd.Dir = scanTarget
		out, runErr := cmd.CombinedOutput()
		if runErr != nil {
			if ee, ok := runErr.(*exec.ExitError); !ok || (ee.ExitCode() != 1 && ee.ExitCode() != 3) {
				fmt.Fprintf(os.Stderr, "lockshift scan failed: %v\n%s\n", runErr, string(out))
				os.Exit(1)
			}
		}
		invFile = filepath.Join(scanTarget, ".lockshift", "inventory.json")
		if genKeysRes != nil {
			invBytes, _ := os.ReadFile(invFile)
			combinedText := string(out) + string(invBytes)
			for _, c := range genKeysRes.Canaries {
				if c != "" && strings.Contains(combinedText, c) {
					canaryHits++
				}
			}
		}
	}

	findings, cov, err := LoadInventory(invFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load inventory %s failed: %v\n", invFile, err)
		os.Exit(1)
	}

	note := "tuned on this set, expect less"
	if *setName == "held-out" {
		note = "held-out milestone evaluation"
	}
	report := BuildReport(*version, *setName, note, cases, findings, cov)
	report.CanaryHits = canaryHits

	PrintReport(report)

	dest := *outPath
	if dest == "" {
		dest = filepath.Join("bench", "results", fmt.Sprintf("%s-%s.json", *version, *setName))
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir results failed: %v\n", err)
		os.Exit(1)
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal report failed: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(dest, append(data, '\n'), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write report failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("\nWrote %s\n", dest)
}

func BuildReport(version, setName, note string, cases []CaseData, findings []Finding, cov CoverageInfo) Report {
	langSet := map[string]bool{
		"go": true, "python": true, "js": true, "java": true, "kotlin": true,
		"csharp": true, "cpp": true, "rust": true, "php": true, "ruby": true,
	}
	byStratum := make(map[string][]CaseData)
	for _, c := range cases {
		byStratum[c.Stratum] = append(byStratum[c.Stratum], c)
	}
	rep := Report{
		Version: version,
		Date:    time.Now().UTC().Format("2006-01-02"),
		Set:     setName,
		Note:    note,
	}
	var strata []string
	for s := range byStratum {
		strata = append(strata, s)
	}
	sort.Strings(strata)
	for _, s := range strata {
		sm := ScoreStratum(s, byStratum[s], findings, cov)
		switch {
		case langSet[s]:
			rep.Languages = append(rep.Languages, sm)
		case s == "keys":
			copySM := sm
			rep.Keys = &copySM
		default:
			rep.Infra = append(rep.Infra, sm)
		}
	}
	rep.CodeMacro = MacroAverage("code-macro", rep.Languages)
	return rep
}

func PrintReport(r Report) {
	fmt.Printf("\n=== Lockshift Benchmark (%s / %s) — %s ===\n", r.Version, r.Set, r.Note)
	printTable := func(title string, rows []StratumMetrics) {
		if len(rows) == 0 {
			return
		}
		fmt.Printf("\n%s:\n", title)
		fmt.Printf("%-12s %4s %5s %5s %18s %18s %6s %8s %8s %8s\n",
			"Stratum", "Case", "TP", "FP/FN", "Precision(95%CI)", "Recall(95%CI)", "F1", "HN-Rate", "FalseCrt", "UseAcc")
		for _, m := range rows {
			fmt.Printf("%-12s %4d %5d %2d/%-2d %.2f (%.2f-%.2f)  %.2f (%.2f-%.2f)  %.2f   %5.1f%%   %5.1f%%   %5.1f%%\n",
				m.Name, m.Cases, m.TP, m.FP, m.FN,
				m.Precision.Value, m.Precision.Low, m.Precision.High,
				m.Recall.Value, m.Recall.Low, m.Recall.High,
				m.F1,
				m.HardNegativeRate.Value*100,
				m.FalseCertainty.Value*100,
				m.UseAccuracy.Value*100,
			)
		}
	}
	codeRows := append([]StratumMetrics{}, r.Languages...)
	if len(codeRows) > 0 {
		codeRows = append(codeRows, r.CodeMacro)
	}
	printTable("Code (per language + macro average)", codeRows)
	printTable("Configs, Deps, SQL, Imports (separate table)", r.Infra)
	if r.Keys != nil {
		printTable("Synthetic Keys & Certs (dynamic)", []StratumMetrics{*r.Keys})
	}
	if r.CanaryHits > 0 {
		fmt.Printf("\nERROR: %d canary private-key leak(s) detected!\n", r.CanaryHits)
	}
}

func LoadCorpus(root string) ([]CaseData, error) {
	var out []CaseData
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".labels.yaml") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var lf LabelFile
		if err := yaml.Unmarshal(raw, &lf); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		relDir, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		relFile := filepath.ToSlash(filepath.Join(relDir, lf.File))
		stratum := stratumFromRel(relFile)
		out = append(out, CaseData{RelPath: relFile, Stratum: stratum, Labels: lf})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].RelPath < out[j].RelPath })
	return out, err
}

func stratumFromRel(rel string) string {
	parts := strings.Split(rel, "/")
	if len(parts) >= 2 && parts[0] == "lang" {
		return parts[1]
	}
	if len(parts) >= 1 {
		return parts[0]
	}
	return "other"
}

var privKeyRe = regexp.MustCompile(`BEGIN [A-Z0-9 ]*PRIVATE KEY`)

var validClasses = map[string]bool{"quantum": true, "weak": true, "pqc": true, "inventory": true}
var validUses = map[string]bool{
	"transport-kex": true, "data-encryption": true, "transport-auth": true,
	"code-signing": true, "document-signing": true, "token": true,
	"unknown": true, "none": true,
}

func ValidateCorpus(root string, cases []CaseData) error {
	seenIDs := make(map[string]string)
	for _, c := range cases {
		full := filepath.Join(root, filepath.FromSlash(c.RelPath))
		raw, err := os.ReadFile(full)
		if err != nil {
			return fmt.Errorf("missing case file %s: %w", c.RelPath, err)
		}
		if privKeyRe.Match(raw) {
			return fmt.Errorf("forbidden PRIVATE KEY header in %s", c.RelPath)
		}
		lines := strings.Split(string(raw), "\n")
		maxLine := len(lines)
		for _, lb := range c.Labels.Labels {
			if lb.ID == "" {
				return fmt.Errorf("%s: empty label id", c.RelPath)
			}
			if prev, dup := seenIDs[lb.ID]; dup {
				return fmt.Errorf("duplicate label id %q in %s and %s", lb.ID, prev, c.RelPath)
			}
			seenIDs[lb.ID] = c.RelPath
			if lb.Span[0] < 1 || lb.Span[1] < lb.Span[0] || lb.Span[1] > maxLine {
				return fmt.Errorf("%s (%s): span %v out of range 1..%d", c.RelPath, lb.ID, lb.Span, maxLine)
			}
			if !validClasses[lb.Class] {
				return fmt.Errorf("%s (%s): invalid class %q", c.RelPath, lb.ID, lb.Class)
			}
			if !validUses[lb.Use] {
				return fmt.Errorf("%s (%s): invalid use %q", c.RelPath, lb.ID, lb.Use)
			}
		}
		for _, neg := range c.Labels.Negatives {
			if neg.Span[0] < 1 || neg.Span[1] < neg.Span[0] || neg.Span[1] > maxLine {
				return fmt.Errorf("%s: negative span %v out of range 1..%d", c.RelPath, neg.Span, maxLine)
			}
			if strings.TrimSpace(neg.Why) == "" {
				return fmt.Errorf("%s: negative missing why", c.RelPath)
			}
		}
	}
	return nil
}

// VerifyManifest verifies every file in heldOutDir matches bench/held-out.sha256.
func VerifyManifest(heldOutDir, manifestPath string) error {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	expected := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 {
			return fmt.Errorf("malformed manifest line: %q", line)
		}
		expected[parts[1]] = parts[0]
	}
	actualCount := 0
	err = filepath.WalkDir(heldOutDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(heldOutDir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		want, ok := expected[rel]
		if !ok {
			return fmt.Errorf("unexpected extra file in held-out dir: %s", rel)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if got != want {
			return fmt.Errorf("sha256 mismatch for %s: got %s want %s", rel, got, want)
		}
		actualCount++
		return nil
	})
	if err != nil {
		return err
	}
	if actualCount != len(expected) {
		return fmt.Errorf("held-out file count mismatch: got %d manifest expects %d", actualCount, len(expected))
	}
	return nil
}

// LoadInventory parses Lockshift's canonical .lockshift/inventory.json (model.Inventory)
// into normalized scorer findings and coverage info.
func LoadInventory(path string) ([]Finding, CoverageInfo, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, CoverageInfo{}, err
	}
	var doc struct {
		Assets []struct {
			Kind          string `json:"kind"`
			Role          string `json:"role"`
			Use           string `json:"use"`
			Scope         string `json:"scope"`
			Confidence    string `json:"confidence"`
			Posture       string `json:"posture"`
			ConfigPosture string `json:"config_posture"`
			Quantum       string `json:"quantum"`
			Classical     string `json:"classical"`
			Algorithm     struct {
				Family string  `json:"family"`
				Name   string  `json:"name"`
				Bits   *int    `json:"bits"`
				Curve  *string `json:"curve"`
				Params string  `json:"params"`
			} `json:"algorithm"`
			Locator struct {
				File string `json:"file"`
				Path string `json:"path"`
				Line int    `json:"line"`
			} `json:"locator"`
		} `json:"assets"`
		Coverage struct {
			Skipped []struct {
				File string `json:"file"`
				Path string `json:"path"`
			} `json:"skipped"`
		} `json:"coverage"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, CoverageInfo{}, err
	}
	var findings []Finding
	for _, a := range doc.Assets {
		file := a.Locator.File
		if file == "" {
			file = a.Locator.Path
		}
		file = filepath.ToSlash(file)
		class := "quantum"
		switch strings.ToLower(a.Classical) {
		case "weak", "broken":
			class = "weak"
		}
		switch strings.ToLower(a.Quantum) {
		case "pqc", "ok", "safe":
			class = "pqc"
		}
		switch strings.ToLower(a.Kind) {
		case "library", "dependency":
			class = "inventory"
		}
		var params any = "unresolved"
		if a.Algorithm.Bits != nil && *a.Algorithm.Bits > 0 {
			params = map[string]any{"bits": *a.Algorithm.Bits}
		} else if a.Algorithm.Curve != nil && *a.Algorithm.Curve != "" {
			params = map[string]any{"curve": *a.Algorithm.Curve}
		} else if strings.HasPrefix(strings.ToLower(a.Algorithm.Params), "unresolved") {
			params = "unresolved"
		}
		posture := a.Posture
		if posture == "" || posture == "n/a" {
			posture = a.ConfigPosture
		}
		fam := a.Algorithm.Family
		if fam == "" {
			fam = a.Algorithm.Name
		}
		findings = append(findings, Finding{
			File:       file,
			Line:       a.Locator.Line,
			Family:     fam,
			Params:     params,
			Kind:       a.Kind,
			Role:       a.Role,
			Use:        a.Use,
			Class:      class,
			Confidence: a.Confidence,
			Scope:      a.Scope,
			Posture:    posture,
		})
	}
	var cov CoverageInfo
	for _, s := range doc.Coverage.Skipped {
		p := s.File
		if p == "" {
			p = s.Path
		}
		if p != "" {
			cov.SkippedFiles = append(cov.SkippedFiles, filepath.ToSlash(p))
		}
	}
	return findings, cov, nil
}

func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
}
