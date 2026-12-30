package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// LabelFile matches the schema in bench/LABELLING_GUIDE.md (<file>.labels.yaml).
type LabelFile struct {
	CaseID         string     `yaml:"case_id"`
	File           string     `yaml:"file"`
	Scope          string     `yaml:"scope"`
	Posture        string     `yaml:"posture,omitempty"`
	ExpectCoverage bool       `yaml:"expect_coverage,omitempty"`
	Labels         []Label    `yaml:"labels,omitempty"`
	Negatives      []Negative `yaml:"negatives,omitempty"`
}

type Label struct {
	ID        string `yaml:"id"`
	Span      [2]int `yaml:"span"`
	Family    string `yaml:"family"`
	Params    any    `yaml:"params"` // map[string]any | "unresolved"
	Kind      string `yaml:"kind"`
	Role      string `yaml:"role"`
	Use       string `yaml:"use"`
	Class     string `yaml:"class"`
	Must      bool   `yaml:"must"`
	Ambiguous bool   `yaml:"ambiguous,omitempty"`
}

type Negative struct {
	Span [2]int `yaml:"span"`
	Why  string `yaml:"why"`
}

// Finding is the scorer's normalized view of one Lockshift inventory asset/finding.
type Finding struct {
	File       string
	Line       int
	Family     string
	Params     any    // map[string]any | "unresolved"
	Kind       string
	Role       string
	Use        string
	Class      string // quantum | weak | pqc | inventory
	Confidence string // high | medium | low
	Scope      string // prod | test | ...
	Posture    string
}

// CoverageInfo is the scorer's normalized view of Lockshift's CoverageRecord.
type CoverageInfo struct {
	SkippedFiles []string
}

// Interval represents a proportion with its 95% Wilson score confidence interval.
type Interval struct {
	Value float64 `json:"value"`
	Low   float64 `json:"low"`
	High  float64 `json:"high"`
	Num   int     `json:"num"`
	Den   int     `json:"den"`
}

// Wilson95 computes the 95% Wilson score interval for num / den.
func Wilson95(num, den int) Interval {
	if den <= 0 {
		return Interval{Value: 0, Low: 0, High: 0, Num: num, Den: den}
	}
	const z = 1.959963984540054
	n := float64(den)
	p := float64(num) / n
	z2 := z * z
	denom := 1.0 + z2/n
	center := (p + z2/(2.0*n)) / denom
	half := (z * math.Sqrt((p*(1.0-p)+z2/(4.0*n))/n)) / denom
	low := math.Max(0.0, center-half)
	high := math.Min(1.0, center+half)
	return Interval{Value: p, Low: low, High: high, Num: num, Den: den}
}

// NormalizeFamily maps algorithm aliases to canonical families per LABELLING_GUIDE.md §3.
func NormalizeFamily(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case s == "":
		return ""
	case strings.Contains(s, "ml-kem") || strings.Contains(s, "mlkem") || strings.Contains(s, "kyber"):
		return "ML-KEM"
	case strings.Contains(s, "ml-dsa") || strings.Contains(s, "mldsa") || strings.Contains(s, "dilithium"):
		return "ML-DSA"
	case strings.Contains(s, "slh-dsa") || strings.Contains(s, "slhdsa") || strings.Contains(s, "sphincs"):
		return "SLH-DSA"
	case s == "ed25519" || s == "eddsa" || s == "ssh-ed25519":
		return "Ed25519"
	case s == "x25519" || s == "curve25519" || s == "curve25519-sha256":
		return "X25519"
	case strings.Contains(s, "ecdsa") || s == "es256" || s == "es384" || s == "es512":
		return "ECDSA"
	case strings.Contains(s, "ecdh"):
		return "ECDH"
	case s == "prime256v1" || s == "secp256r1" || s == "nist p-256" || s == "p-256" || s == "p256" || s == "ec_p256" || s == "ecc_nist_p256":
		return "P-256"
	case s == "secp384r1" || s == "nist p-384" || s == "p-384" || s == "p384" || s == "ec_p384":
		return "P-384"
	case strings.Contains(s, "rsa") || s == "rs256" || s == "rs384" || s == "rs512" || s == "ps256" || s == "ps384" || s == "ps512" || s == "ssh-rsa":
		return "RSA"
	case s == "dsa" || s == "ssh-dss" || s == "dss":
		return "DSA"
	case s == "3des" || s == "triple-des" || s == "desede" || s == "3des-cbc" || s == "des-ede3" || s == "des-ede3-cbc":
		return "3DES"
	case s == "rc4" || s == "arcfour":
		return "RC4"
	case s == "md5" || s == "hmac-md5":
		return "MD5"
	case s == "sha1" || s == "sha-1" || s == "hmac-sha1":
		return "SHA-1"
	case s == "dh" || s == "dhe" || s == "diffie-hellman":
		return "DH"
	case s == "tls" || strings.HasPrefix(s, "tls"):
		return "TLS"
	default:
		return strings.ToUpper(raw)
	}
}

func inSpanTol(line int, span [2]int, tol int) bool {
	return line >= span[0]-tol && line <= span[1]+tol
}

func spanDist(line int, span [2]int) int {
	if line < span[0] {
		return span[0] - line
	}
	if line > span[1] {
		return line - span[1]
	}
	return 0
}

// ParamsEqual checks whether finding params match label params.
// If label says "unresolved", finding saying "unresolved" (or empty/nil) counts as right.
func ParamsEqual(labelParams, findingParams any) bool {
	ls, lIsStr := labelParams.(string)
	fs, fIsStr := findingParams.(string)
	if lIsStr && strings.EqualFold(ls, "unresolved") {
		if findingParams == nil {
			return true
		}
		if fIsStr && (fs == "" || strings.HasPrefix(strings.ToLower(fs), "unresolved")) {
			return true
		}
		return false
	}
	lm, lIsMap := labelParams.(map[string]any)
	fm, fIsMap := findingParams.(map[string]any)
	if !lIsMap || !fIsMap {
		return fmt.Sprint(labelParams) == fmt.Sprint(findingParams)
	}
	for k, lv := range lm {
		fv, ok := fm[k]
		if !ok {
			return false
		}
		if !strings.EqualFold(fmt.Sprint(lv), fmt.Sprint(fv)) {
			return false
		}
	}
	return true
}

// StratumMetrics holds all metrics defined in spec/14-test-plan.md §6.6.
type StratumMetrics struct {
	Name              string   `json:"name"`
	Cases             int      `json:"cases"`
	LabelsTotal       int      `json:"labels_total"`
	LabelsMust        int      `json:"labels_must"`
	LabelsAmbiguous   int      `json:"labels_ambiguous"`
	TP                int      `json:"tp"`
	FP                int      `json:"fp"`
	FN                int      `json:"fn"`
	Duplicates        int      `json:"duplicates"`
	Precision         Interval `json:"precision"`
	Recall            Interval `json:"recall"`
	F1                float64  `json:"f1"`
	HardNegativeRate  Interval `json:"hard_negative_rate"`
	UseAccuracy       Interval `json:"use_accuracy"`
	FalseCertainty    Interval `json:"false_certainty"`
	HonestUnknown     Interval `json:"honest_unknown"`
	ParamsAccuracy    Interval `json:"params_accuracy"`
	PostureAccuracy   Interval `json:"posture_accuracy"`
	CoverageHonesty   Interval `json:"coverage_honesty"`
	InventoryTP       int      `json:"inventory_tp"`
	InventoryFP       int      `json:"inventory_fp"`
	InventoryFN       int      `json:"inventory_fn"`
	UnmatchedFindings []string `json:"unmatched_findings,omitempty"`
}

// CaseData bundles a loaded LabelFile with its relative file path and category stratum.
type CaseData struct {
	RelPath string
	Stratum string
	Labels  LabelFile
}

// ScoreStratum evaluates findings against a set of labelled cases in one stratum.
// Implements 1-to-1 maximum bipartite matching (span ± 2, normalized family),
// closest line distance tie-breaking, duplicate tracking, ambiguous exclusion,
// and separate inventory scoring per spec/14-test-plan.md §6.5–6.6.
func ScoreStratum(name string, cases []CaseData, findings []Finding, cov CoverageInfo) StratumMetrics {
	m := StratumMetrics{
		Name:  name,
		Cases: len(cases),
	}

	findingsByFile := make(map[string][]Finding)
	for _, f := range findings {
		findingsByFile[f.File] = append(findingsByFile[f.File], f)
	}
	skippedSet := make(map[string]bool)
	for _, p := range cov.SkippedFiles {
		skippedSet[p] = true
	}

	negTotal, negHit := 0, 0
	useRight, useDen := 0, 0
	fcNum, fcDen := 0, 0
	huNum, huDen := 0, 0
	parRight, parDen := 0, 0
	posRight, posDen := 0, 0
	covHit, covDen := 0, 0

	for _, c := range cases {
		if c.Labels.ExpectCoverage {
			covDen++
			if skippedSet[c.RelPath] {
				covHit++
			}
		}

		var nonInvLabels, invLabels, ambigLabels []Label
		for _, lb := range c.Labels.Labels {
			if lb.Ambiguous {
				ambigLabels = append(ambigLabels, lb)
				m.LabelsAmbiguous++
				continue
			}
			if lb.Class == "inventory" {
				invLabels = append(invLabels, lb)
			} else {
				nonInvLabels = append(nonInvLabels, lb)
				m.LabelsTotal++
				if lb.Must {
					m.LabelsMust++
				}
			}
		}

		// Filter findings for this file: separate inventory vs non-inventory;
		// precision includes high and medium confidence, scope prod (spec/14 §6.6).
		var nonInvF, invF []Finding
		for _, f := range findingsByFile[c.RelPath] {
			if f.Class == "inventory" {
				invF = append(invF, f)
				continue
			}
			// Drop findings lying on ambiguous labels (not scored).
			onAmbig := false
			for _, al := range ambigLabels {
				if inSpanTol(f.Line, al.Span, 2) && NormalizeFamily(f.Family) == NormalizeFamily(al.Family) {
					onAmbig = true
					break
				}
			}
			if onAmbig {
				continue
			}
			nonInvF = append(nonInvF, f)
		}

		// Hard negative spans: check if any non-inventory finding falls in span ± 2.
		for _, neg := range c.Labels.Negatives {
			negTotal++
			hit := false
			for _, f := range nonInvF {
				if inSpanTol(f.Line, neg.Span, 2) {
					hit = true
					break
				}
			}
			if hit {
				negHit++
			}
		}

		// Posture accuracy (for configs declaring a posture).
		if c.Labels.Posture != "" {
			posDen++
			matchedPosture := false
			for _, f := range nonInvF {
				if f.Posture != "" && strings.EqualFold(f.Posture, c.Labels.Posture) {
					matchedPosture = true
					break
				}
			}
			if matchedPosture {
				posRight++
			}
		}

		// 1-to-1 maximum bipartite matching on non-inventory labels vs findings.
		matchedF, matchedL := maxBipartiteMatch(nonInvLabels, nonInvF)
		tpCase := 0
		for li, fi := range matchedL {
			if fi < 0 {
				if nonInvLabels[li].Must {
					m.FN++
				}
				continue
			}
			tpCase++
			m.TP++
			lb := nonInvLabels[li]
			fn := nonInvF[fi]

			// Field scoring on matched pairs only.
			useDen++
			lblUse := strings.ToLower(strings.TrimSpace(lb.Use))
			fndUse := strings.ToLower(strings.TrimSpace(fn.Use))
			if fndUse == "" {
				fndUse = "unknown"
			}
			if lblUse == fndUse {
				useRight++
			}
			// False certainty: label is unknown & tool guessed a use, OR tool gave a different known use.
			fcDen++
			if (lblUse == "unknown" && fndUse != "unknown") ||
				(lblUse != "unknown" && fndUse != "unknown" && lblUse != fndUse) {
				fcNum++
			}
			// Honest unknown: label has a known use & tool returned unknown.
			if lblUse != "unknown" {
				huDen++
				if fndUse == "unknown" {
					huNum++
				}
			}

			parDen++
			if ParamsEqual(lb.Params, fn.Params) {
				parRight++
			}
		}

		// Unmatched findings: check duplicates vs plain FP (strict score counts duplicates as FP).
		for fi, li := range matchedF {
			if li >= 0 {
				continue
			}
			fn := nonInvF[fi]
			isDup := false
			for _, lb := range nonInvLabels {
				if inSpanTol(fn.Line, lb.Span, 2) && NormalizeFamily(fn.Family) == NormalizeFamily(lb.Family) {
					isDup = true
					break
				}
			}
			if isDup {
				m.Duplicates++
			}
			// Precision denominator includes high & medium confidence on prod scope.
			conf := strings.ToLower(fn.Confidence)
			if (conf == "" || conf == "high" || conf == "medium") && (c.Labels.Scope == "" || c.Labels.Scope == "prod") {
				m.FP++
			}
			tag := "FP"
			if isDup {
				tag = "DUP"
			}
			m.UnmatchedFindings = append(m.UnmatchedFindings, fmt.Sprintf("[%s] %s:%d %s", tag, c.RelPath, fn.Line, fn.Family))
		}
		_ = tpCase

		// Separate inventory matching (never mixed into main P/R/F1).
		_, invMatchedL := maxBipartiteMatch(invLabels, invF)
		for li, fi := range invMatchedL {
			if fi >= 0 {
				m.InventoryTP++
			} else if invLabels[li].Must {
				m.InventoryFN++
			}
		}
		invMatchedCount := 0
		for _, fi := range invMatchedL {
			if fi >= 0 {
				invMatchedCount++
			}
		}
		m.InventoryFP += len(invF) - invMatchedCount
	}

	m.Precision = Wilson95(m.TP, m.TP+m.FP)
	m.Recall = Wilson95(m.TP, m.TP+m.FN)
	if m.Precision.Value+m.Recall.Value > 0 {
		m.F1 = 2 * m.Precision.Value * m.Recall.Value / (m.Precision.Value + m.Recall.Value)
	}
	m.HardNegativeRate = Wilson95(negHit, negTotal)
	m.UseAccuracy = Wilson95(useRight, useDen)
	m.FalseCertainty = Wilson95(fcNum, fcDen)
	m.HonestUnknown = Wilson95(huNum, huDen)
	m.ParamsAccuracy = Wilson95(parRight, parDen)
	m.PostureAccuracy = Wilson95(posRight, posDen)
	m.CoverageHonesty = Wilson95(covHit, covDen)
	return m
}

// maxBipartiteMatch computes a 1-to-1 maximum-cardinality matching between labels
// and findings, ordering candidate edges by closest line distance first.
func maxBipartiteMatch(labels []Label, findings []Finding) (matchedF []int, matchedL []int) {
	matchedL = make([]int, len(labels))
	for i := range matchedL {
		matchedL[i] = -1
	}
	matchedF = make([]int, len(findings))
	for i := range matchedF {
		matchedF[i] = -1
	}

	type edge struct {
		fIdx int
		dist int
	}
	adj := make([][]edge, len(labels))
	for li, lb := range labels {
		nf := NormalizeFamily(lb.Family)
		for fi, fn := range findings {
			if NormalizeFamily(fn.Family) != nf {
				continue
			}
			if !inSpanTol(fn.Line, lb.Span, 2) {
				continue
			}
			adj[li] = append(adj[li], edge{fIdx: fi, dist: spanDist(fn.Line, lb.Span)})
		}
		sort.Slice(adj[li], func(i, j int) bool {
			if adj[li][i].dist != adj[li][j].dist {
				return adj[li][i].dist < adj[li][j].dist
			}
			return adj[li][i].fIdx < adj[li][j].fIdx
		})
	}

	var tryAugment func(li int, seen []bool) bool
	tryAugment = func(li int, seen []bool) bool {
		for _, e := range adj[li] {
			fi := e.fIdx
			if seen[fi] {
				continue
			}
			seen[fi] = true
			if matchedF[fi] == -1 || tryAugment(matchedF[fi], seen) {
				matchedF[fi] = li
				matchedL[li] = fi
				return true
			}
		}
		return false
	}

	for li := range labels {
		seen := make([]bool, len(findings))
		tryAugment(li, seen)
	}
	return matchedF, matchedL
}

// MacroAverage computes equal-weight macro averages across strata (e.g. languages).
func MacroAverage(name string, items []StratumMetrics) StratumMetrics {
	out := StratumMetrics{Name: name}
	if len(items) == 0 {
		return out
	}
	var sumP, sumR, sumHN, sumUse, sumFC, sumHU, sumPar float64
	var nP, nR, nHN, nUse, nFC, nHU, nPar int
	for _, it := range items {
		out.Cases += it.Cases
		out.LabelsTotal += it.LabelsTotal
		out.LabelsMust += it.LabelsMust
		out.TP += it.TP
		out.FP += it.FP
		out.FN += it.FN
		out.Duplicates += it.Duplicates
		if it.Precision.Den > 0 {
			sumP += it.Precision.Value
			nP++
		}
		if it.Recall.Den > 0 {
			sumR += it.Recall.Value
			nR++
		}
		if it.HardNegativeRate.Den > 0 {
			sumHN += it.HardNegativeRate.Value
			nHN++
		}
		if it.UseAccuracy.Den > 0 {
			sumUse += it.UseAccuracy.Value
			nUse++
		}
		if it.FalseCertainty.Den > 0 {
			sumFC += it.FalseCertainty.Value
			nFC++
		}
		if it.HonestUnknown.Den > 0 {
			sumHU += it.HonestUnknown.Value
			nHU++
		}
		if it.ParamsAccuracy.Den > 0 {
			sumPar += it.ParamsAccuracy.Value
			nPar++
		}
	}
	if nP > 0 {
		out.Precision.Value = sumP / float64(nP)
	}
	if nR > 0 {
		out.Recall.Value = sumR / float64(nR)
	}
	if out.Precision.Value+out.Recall.Value > 0 {
		out.F1 = 2 * out.Precision.Value * out.Recall.Value / (out.Precision.Value + out.Recall.Value)
	}
	if nHN > 0 {
		out.HardNegativeRate.Value = sumHN / float64(nHN)
	}
	if nUse > 0 {
		out.UseAccuracy.Value = sumUse / float64(nUse)
	}
	if nFC > 0 {
		out.FalseCertainty.Value = sumFC / float64(nFC)
	}
	if nHU > 0 {
		out.HonestUnknown.Value = sumHU / float64(nHU)
	}
	if nPar > 0 {
		out.ParamsAccuracy.Value = sumPar / float64(nPar)
	}
	return out
}
