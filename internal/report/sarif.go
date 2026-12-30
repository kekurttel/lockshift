package report

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/kekurttel/lockshift/internal/model"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool     `json:"tool"`
	Results    []sarifResult `json:"results"`
	Properties sarifRunProps `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string          `json:"id"`
	ShortDescription sarifMessage    `json:"shortDescription"`
	DefaultConfig    sarifRuleConfig `json:"defaultConfiguration"`
	Properties       map[string]any  `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string             `json:"ruleId"`
	Level               string             `json:"level"`
	Message             sarifMessage       `json:"message"`
	Locations           []sarifLocation    `json:"locations,omitempty"`
	PartialFingerprints map[string]string  `json:"partialFingerprints,omitempty"`
	Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
	Properties          map[string]any     `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation  `json:"physicalLocation"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifLogicalLocation struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

type sarifRunProps struct {
	CoverageComplete bool     `json:"coverageComplete"`
	FilesParsed      int      `json:"filesParsed"`
	HostsProbed      int      `json:"hostsProbed"`
	NotLookedAt      []string `json:"notLookedAt"`
	KBDate           string   `json:"kbDate"`
	KBStale          bool     `json:"kbStale"`
	Disclaimer       string   `json:"disclaimer"`
}

// ExportSARIF renders a SARIF 2.1.0 JSON report mapping Lockshift findings, severities,
// CWEs, locations, partialFingerprints (from asset.id), and coverage summary.
func ExportSARIF(inv *model.Inventory, toolVersion string) ([]byte, error) {
	if inv == nil {
		return nil, fmt.Errorf("nil inventory")
	}
	if toolVersion == "" {
		toolVersion = inv.ToolVersion
	}
	if toolVersion == "" {
		toolVersion = "dev"
	}

	ruleMap := make(map[string]sarifRule)
	results := []sarifResult{} // "results": null is not valid SARIF

	for _, a := range exportAssets(inv) {
		ruleID := primaryRuleID(a)
		level := sarifLevel(a)
		cwes := sarifCWEs(a)

		if _, exists := ruleMap[ruleID]; !exists {
			tags := []string{"cryptography", "pqc"}
			for _, c := range cwes {
				tags = append(tags, "external/cwe/"+strings.ToLower(c)) // the form GitHub reads
			}
			ruleMap[ruleID] = sarifRule{
				ID:               ruleID,
				ShortDescription: sarifMessage{Text: ruleDescription(a, ruleID)},
				DefaultConfig:    sarifRuleConfig{Level: level},
				Properties: map[string]any{
					"tags": tags,
					"cwe":  cwes,
				},
			}
		}

		msg := fmt.Sprintf("%s %s (quantum=%s classical=%s posture=%s use=%s params=%s)",
			a.Algorithm.Family, a.Algorithm.Name, a.Quantum, a.Classical, a.Posture, a.Use, a.Algorithm.Params)
		if a.Classical == model.ClassicalWarned {
			msg += " — agencies advise 384-bit as a precaution; no public break"
		}
		if a.Locator.File == "" {
			msg += " at " + a.Locator.Canonical
		}

		results = append(results, sarifResult{
			RuleID:       ruleID,
			Level:        level,
			Message:      sarifMessage{Text: msg},
			Locations:    []sarifLocation{sarifLocationOf(a)},
			Suppressions: sarifSuppressions(a),
			PartialFingerprints: map[string]string{
				"lockshiftAssetId/v1": a.ID,
			},
			Properties: map[string]any{
				"assetId":    a.ID,
				"system":     a.System,
				"scope":      string(a.Scope),
				"quantum":    string(a.Quantum),
				"classical":  string(a.Classical),
				"state":      string(a.State),
				"confidence": string(a.Confidence),
			},
		})
	}

	rules := make([]sarifRule, 0, len(ruleMap))
	for _, r := range ruleMap {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	notLookedAt := inv.Coverage.NotLookedAt
	if notLookedAt == nil {
		notLookedAt = []string{}
	}

	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:    "Lockshift",
					Version: toolVersion,
					Rules:   rules,
				},
			},
			Results: results,
			Properties: sarifRunProps{
				CoverageComplete: inv.Coverage.Complete,
				FilesParsed:      inv.Coverage.FilesParsed,
				HostsProbed:      inv.Coverage.HostsProbed,
				NotLookedAt:      notLookedAt,
				KBDate:           inv.KBDate,
				KBStale:          inv.KBStale,
				Disclaimer:       CBOMDisclaimer,
			},
		}},
	}

	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// sarifLocationOf points at the file and line of a finding. Code scanning needs a file for every
// result, so a finding without one (live endpoint, import) points at the workspace file it
// comes from and names the real place as a logical location.
func sarifLocationOf(a model.Asset) sarifLocation {
	if a.Locator.File != "" {
		return sarifLocation{PhysicalLocation: sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{URI: fileURI(a.Locator.File)},
			Region:           &sarifRegion{StartLine: max(1, a.Locator.Line), StartColumn: max(0, a.Locator.Col)},
		}}
	}
	file := ".lockshift/inventory.json"
	if a.Locator.Host != "" {
		file = ".lockshift/workspace.yaml"
	}
	return sarifLocation{
		PhysicalLocation: sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{URI: file},
			Region:           &sarifRegion{StartLine: 1},
		},
		LogicalLocations: []sarifLogicalLocation{{FullyQualifiedName: a.Locator.Canonical, Kind: "resource"}},
	}
}

// fileURI turns a repository path into a valid relative URI reference (spaces, %, #, non-ASCII).
func fileURI(p string) string {
	u := url.URL{Path: strings.ReplaceAll(p, "\\", "/")}
	if strings.HasPrefix(u.Path, "/") {
		u.Scheme = "file"
	}
	uri := u.String()
	if rest, ok := strings.CutPrefix(uri, "./"); ok && !strings.HasPrefix(p, "./") {
		// url.URL adds "./" when the first segment holds a colon; encode the colon instead,
		// so the path still matches the one in the repository.
		return strings.Replace(rest, ":", "%3A", 1)
	}
	return uri
}

func sarifSuppressions(a model.Asset) []sarifSuppression {
	switch {
	case a.Suppression != nil && !a.Suppression.Expired:
		return []sarifSuppression{{Kind: "inSource", Justification: a.Suppression.Reason}}
	case a.State == model.StateExcepted:
		just := "formal exception"
		if a.ExceptionID != nil && *a.ExceptionID != "" {
			just += " " + *a.ExceptionID
		}
		return []sarifSuppression{{Kind: "external", Justification: just}}
	}
	return nil
}

func primaryRuleID(a model.Asset) string {
	for _, s := range a.Sources {
		if s.RuleID != "" {
			return s.RuleID
		}
	}
	return "LOCKSHIFT-" + strings.ToUpper(string(a.Kind))
}

func sarifLevel(a model.Asset) string {
	if a.Classical == model.ClassicalBroken {
		return "error"
	}
	if a.Classical == model.ClassicalWeak || a.Quantum == model.QuantumBroken || a.Quantum == model.QuantumWeakened {
		return "warning"
	}
	return "note"
}

func sarifCWEs(a model.Asset) []string {
	var cwes []string
	fam := strings.ToUpper(a.Algorithm.Family)
	switch {
	case a.Classical == model.ClassicalBroken && (fam == "MD5" || fam == "SHA-1"):
		cwes = append(cwes, "CWE-328")
	case a.Classical == model.ClassicalBroken && a.Algorithm.Bits != nil && *a.Algorithm.Bits < 2048:
		cwes = append(cwes, "CWE-326")
	case a.Kind == model.KindCertificate:
		cwes = append(cwes, "CWE-295")
	case a.Kind == model.KindPasswordHash:
		cwes = append(cwes, "CWE-916")
	default:
		cwes = append(cwes, "CWE-327")
	}
	return cwes
}

func ruleDescription(a model.Asset, ruleID string) string {
	if a.Classical == model.ClassicalWarned {
		return fmt.Sprintf("%s: precautionary 256-bit curve notice (no public break)", ruleID)
	}
	return fmt.Sprintf("%s: cryptographic finding (%s)", ruleID, a.Algorithm.Family)
}
