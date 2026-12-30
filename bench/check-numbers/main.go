package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
)

type interval struct {
	Value float64 `json:"value"`
	Low   float64 `json:"low"`
	High  float64 `json:"high"`
	Num   int     `json:"num"`
	Den   int     `json:"den"`
}

type stratum struct {
	Name             string   `json:"name"`
	Cases            int      `json:"cases"`
	TP               int      `json:"tp"`
	FP               int      `json:"fp"`
	FN               int      `json:"fn"`
	Precision        interval `json:"precision"`
	Recall           interval `json:"recall"`
	F1               float64  `json:"f1"`
	HardNegativeRate interval `json:"hard_negative_rate"`
	UseAccuracy      interval `json:"use_accuracy"`
	FalseCertainty   interval `json:"false_certainty"`
	HonestUnknown    interval `json:"honest_unknown"`
	ParamsAccuracy   interval `json:"params_accuracy"`
	PostureAccuracy  interval `json:"posture_accuracy"`
	CoverageHonesty  interval `json:"coverage_honesty"`
}

type benchReport struct {
	Version    string    `json:"version"`
	Set        string    `json:"set"`
	CodeMacro  stratum   `json:"code_macro"`
	Languages  []stratum `json:"languages"`
	Infra      []stratum `json:"infra"`
	Keys       *stratum  `json:"keys"`
	CanaryHits *int      `json:"canary_hits"`
}

type citedPct struct {
	Line     int
	Raw      string
	Value    float64 // 0..100
	Decimals int
	Context  string
}

var (
	pctRe          = regexp.MustCompile(`(\d+(?:\.\d+)?)\s*%`)
	headingRe      = regexp.MustCompile(`^(#{1,6})\s+(.*)$`)
	ciSuffixRe     = regexp.MustCompile(`^\s*(?:CI\b|confidence\b|Wilson\b)`)
	splitContextRe = regexp.MustCompile(`(?i)\b(?:70\s*%?\s*/\s*30\s*%|split|held-out split)\b`)
)

func main() {
	readmePath := flag.String("readme", "README.md", "path to README.md")
	resultsCSV := flag.String("results", "", "comma-separated paths to benchmark result JSON files")
	flag.Parse()

	if strings.TrimSpace(*resultsCSV) == "" {
		fmt.Fprintln(os.Stderr, "error: -results is required (comma-separated JSON paths)")
		os.Exit(2)
	}
	readmeBytes, err := os.ReadFile(*readmePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: read %s: %v\n", *readmePath, err)
		os.Exit(1)
	}
	var resultPaths []string
	for _, p := range strings.Split(*resultsCSV, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			resultPaths = append(resultPaths, p)
		}
	}
	if len(resultPaths) == 0 {
		fmt.Fprintln(os.Stderr, "error: no valid result paths provided")
		os.Exit(2)
	}

	known, err := loadKnownPercentages(resultPaths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	checked, mismatches, err := checkReadme(string(readmeBytes), known)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if len(mismatches) > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: %d unmatched percentage(s) in %s benchmark section:\n", len(mismatches), *readmePath)
		for _, m := range mismatches {
			fmt.Fprintf(os.Stderr, "  line %d: %s (context: %s)\n", m.Line, m.Raw, m.Context)
		}
		os.Exit(1)
	}
	fmt.Printf("OK: verified %d percentage(s) in %s benchmark section against %d result file(s)\n", checked, *readmePath, len(resultPaths))
}

func addStratumPcts(out map[string]float64, prefix string, s stratum) {
	add := func(field string, v float64) {
		out[prefix+"."+field] = v * 100.0
	}
	add("precision", s.Precision.Value)
	add("precision_low", s.Precision.Low)
	add("precision_high", s.Precision.High)
	add("recall", s.Recall.Value)
	add("recall_low", s.Recall.Low)
	add("recall_high", s.Recall.High)
	add("f1", s.F1)
	add("hard_negative_rate", s.HardNegativeRate.Value)
	add("hard_negative_rate_high", s.HardNegativeRate.High)
	add("use_accuracy", s.UseAccuracy.Value)
	add("false_certainty", s.FalseCertainty.Value)
	add("honest_unknown", s.HonestUnknown.Value)
	add("params_accuracy", s.ParamsAccuracy.Value)
	add("posture_accuracy", s.PostureAccuracy.Value)
	add("coverage_honesty", s.CoverageHonesty.Value)
}

func loadKnownPercentages(paths []string) (map[string]float64, error) {
	known := make(map[string]float64)
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		var rep benchReport
		if err := json.Unmarshal(raw, &rep); err != nil {
			return nil, fmt.Errorf("parse %s: %w", p, err)
		}
		tag := rep.Set
		if tag == "" {
			tag = p
		}
		// Only harvest percentages from scorer reports (perf JSONs have no strata).
		if rep.CodeMacro.Cases > 0 || len(rep.Languages) > 0 || len(rep.Infra) > 0 || rep.Keys != nil {
			addStratumPcts(known, tag+".code_macro", rep.CodeMacro)
			for _, l := range rep.Languages {
				addStratumPcts(known, tag+".lang."+l.Name, l)
			}
			for _, inf := range rep.Infra {
				addStratumPcts(known, tag+".infra."+inf.Name, inf)
			}
			if rep.Keys != nil {
				addStratumPcts(known, tag+".keys", *rep.Keys)
			}
		}
	}
	return known, nil
}

func extractBenchmarkSection(readme string) (lines []string, startLine int, ok bool) {
	all := strings.Split(readme, "\n")
	inSec := false
	secLevel := 0
	for i, line := range all {
		if m := headingRe.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			lvl := len(m[1])
			title := strings.ToLower(m[2])
			if !inSec && strings.Contains(title, "benchmark") {
				inSec = true
				secLevel = lvl
				startLine = i + 1
				lines = append(lines, line)
				continue
			}
			if inSec && lvl <= secLevel {
				break
			}
		}
		if inSec {
			lines = append(lines, line)
		}
	}
	return lines, startLine, inSec
}

func checkReadme(readme string, known map[string]float64) (checked int, mismatches []citedPct, err error) {
	secLines, startLine, ok := extractBenchmarkSection(readme)
	if !ok {
		return 0, nil, fmt.Errorf("no benchmark section heading found in README")
	}
	for off, line := range secLines {
		lineNum := startLine + off
		idxs := pctRe.FindAllStringSubmatchIndex(line, -1)
		for _, loc := range idxs {
			raw := line[loc[0]:loc[1]]
			numStr := line[loc[2]:loc[3]]
			after := line[loc[1]:]
			if ciSuffixRe.MatchString(after) {
				continue
			}
			if (numStr == "70" || numStr == "30") && splitContextRe.MatchString(line) {
				continue
			}
			val, perr := strconv.ParseFloat(numStr, 64)
			if perr != nil {
				continue
			}
			decimals := 0
			if dot := strings.IndexByte(numStr, '.'); dot >= 0 {
				decimals = len(numStr) - dot - 1
			}
			tol := 0.5*math.Pow(10, -float64(decimals)) + 1e-9
			matched := false
			for _, kv := range known {
				if math.Abs(val-kv) <= tol {
					matched = true
					break
				}
			}
			checked++
			if !matched {
				ctx := strings.TrimSpace(line)
				if len(ctx) > 100 {
					ctx = ctx[:100] + "..."
				}
				mismatches = append(mismatches, citedPct{
					Line:     lineNum,
					Raw:      raw,
					Value:    val,
					Decimals: decimals,
					Context:  ctx,
				})
			}
		}
	}
	return checked, mismatches, nil
}
