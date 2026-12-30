package diff

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/kekurttel/lockshift/internal/report"
)

// MaxSnapshotBytes bounds snapshot input size to prevent unbounded memory growth.
const MaxSnapshotBytes = 64 << 20

// Severity classifies a diff change or drift finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityWarning  Severity = "warning"
	SeverityInfo     Severity = "info"
)

// FieldChange records one changed attribute between two snapshots.
type FieldChange struct {
	Field      string   `json:"field"`
	Old        string   `json:"old"`
	New        string   `json:"new"`
	Regression bool     `json:"regression"`
	Severity   Severity `json:"severity"`
	Note       string   `json:"note,omitempty"`
}

// InventoryAssetRef is a deterministic summary of one inventory asset.
type InventoryAssetRef struct {
	ID         string `json:"id"`
	System     string `json:"system"`
	Kind       string `json:"kind"`
	Use        string `json:"use"`
	Family     string `json:"family"`
	Name       string `json:"name,omitempty"`
	Quantum    string `json:"quantum"`
	Classical  string `json:"classical"`
	Posture    string `json:"posture"`
	State      string `json:"state"`
	Conflict   string `json:"conflict,omitempty"`
	Location   string `json:"location,omitempty"`
	Regression bool   `json:"regression,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// InventoryAssetChange holds all field changes for one asset present in both snapshots.
type InventoryAssetChange struct {
	ID         string        `json:"id"`
	System     string        `json:"system"`
	Kind       string        `json:"kind"`
	Location   string        `json:"location,omitempty"`
	Regression bool          `json:"regression"`
	Severity   Severity      `json:"severity"`
	Changes    []FieldChange `json:"changes"`
}

// InventoryDiffSummary summarizes an inventory diff.
type InventoryDiffSummary struct {
	OldAssets     int  `json:"old_assets"`
	NewAssets     int  `json:"new_assets"`
	Added         int  `json:"added"`
	Removed       int  `json:"removed"`
	Changed       int  `json:"changed"`
	Regressions   int  `json:"regressions"`
	Improvements  int  `json:"improvements"`
	HasRegression bool `json:"has_regression"`
}

// InventoryDiff is the deterministic comparison of two inventory.json snapshots.
type InventoryDiff struct {
	Kind    string                 `json:"kind"` // "inventory"
	Summary InventoryDiffSummary   `json:"summary"`
	Added   []InventoryAssetRef    `json:"added"`
	Removed []InventoryAssetRef    `json:"removed"`
	Changed []InventoryAssetChange `json:"changed"`
}

// HostProbeChange describes changes for one probed endpoint between two probe snapshots.
type HostProbeChange struct {
	HostKey    string        `json:"host_key"`
	Host       string        `json:"host"`
	Protocol   string        `json:"protocol"`
	SNI        string        `json:"sni,omitempty"`
	Status     string        `json:"status"` // added | removed | changed
	Regression bool          `json:"regression"`
	Severity   Severity      `json:"severity"`
	Changes    []FieldChange `json:"changes,omitempty"`
}

// ProbeDiffSummary summarizes a probe diff.
type ProbeDiffSummary struct {
	OldHosts      int  `json:"old_hosts"`
	NewHosts      int  `json:"new_hosts"`
	Added         int  `json:"added"`
	Removed       int  `json:"removed"`
	Changed       int  `json:"changed"`
	Regressions   int  `json:"regressions"`
	HasRegression bool `json:"has_regression"`
}

// ProbeDiff is the deterministic comparison of two probe JSON outputs.
type ProbeDiff struct {
	Kind    string            `json:"kind"` // "probe"
	Summary ProbeDiffSummary  `json:"summary"`
	Hosts   []HostProbeChange `json:"hosts"`
}

// DriftStatus classifies config-vs-live drift for an endpoint.
type DriftStatus string

const (
	DriftInSync  DriftStatus = "IN_SYNC"
	DriftFound   DriftStatus = "DRIFT"
	DriftDepends DriftStatus = "DEPENDS"
	DriftUnknown DriftStatus = "UNKNOWN"
)

// DriftFinding reports config-vs-live comparison for a single host.
type DriftFinding struct {
	HostKey         string      `json:"host_key"`
	Host            string      `json:"host"`
	Protocol        string      `json:"protocol"`
	SNI             string      `json:"sni,omitempty"`
	Status          DriftStatus `json:"status"`
	Conflict        string      `json:"conflict,omitempty"` // "X-POSTURE-CONFLICT" when status == DRIFT
	Severity        Severity    `json:"severity"`
	IntendedPosture string      `json:"intended_posture"`
	IntendedFamily  string      `json:"intended_family"`
	IntendedTiered  bool        `json:"intended_tiered"`
	LiveVerdict     string      `json:"live_verdict"`
	LiveGroup       string      `json:"live_group,omitempty"`
	LiveVersion     string      `json:"live_version,omitempty"`
	Reason          string      `json:"reason"`
}

// DriftSummary aggregates drift findings.
type DriftSummary struct {
	HostsChecked int  `json:"hosts_checked"`
	InSync       int  `json:"in_sync"`
	Drifted      int  `json:"drifted"`
	Depends      int  `json:"depends"`
	Unknown      int  `json:"unknown"`
	HasDrift     bool `json:"has_drift"`
}

// DriftReport is the deterministic output of CheckDrift.
type DriftReport struct {
	Kind                string         `json:"kind"` // "drift"
	IntendedConfigGroup string         `json:"intended_config_group"`
	IntendedPosture     string         `json:"intended_posture"`
	IntendedFamily      string         `json:"intended_family"`
	IntendedTiered      bool           `json:"intended_tiered"`
	IntendedFlags       []string       `json:"intended_flags,omitempty"`
	Summary             DriftSummary   `json:"summary"`
	Findings            []DriftFinding `json:"findings"`
}

// MarshalJSONDeterministic marshals v with 2-space indentation and a trailing newline.
func MarshalJSONDeterministic(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// AutoDetectKind detects whether two JSON snapshots are "inventory" or "probe".
func AutoDetectKind(oldBytes, newBytes []byte) (string, error) {
	k1, err := detectSingleKind(oldBytes)
	if err != nil {
		return "", fmt.Errorf("old snapshot: %w", err)
	}
	k2, err := detectSingleKind(newBytes)
	if err != nil {
		return "", fmt.Errorf("new snapshot: %w", err)
	}
	if k1 != k2 {
		return "", fmt.Errorf("snapshot kind mismatch: old is %s, new is %s", k1, k2)
	}
	return k1, nil
}

func detectSingleKind(data []byte) (string, error) {
	if len(data) > MaxSnapshotBytes {
		return "", fmt.Errorf("snapshot exceeds %d bytes cap", MaxSnapshotBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return "", errors.New("empty snapshot")
	}
	if trimmed[0] == '[' {
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return "", fmt.Errorf("invalid JSON array: %w", err)
		}
		if len(arr) == 0 {
			return "probe", nil
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(arr[0], &obj); err != nil {
			return "", errors.New("array element is not a JSON object")
		}
		if _, ok := obj["host"]; ok {
			return "probe", nil
		}
		return "", errors.New("unrecognized JSON array snapshot (expected probe results)")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return "", fmt.Errorf("invalid JSON object: %w", err)
	}
	if _, hasAssets := obj["assets"]; hasAssets {
		return "inventory", nil
	}
	if _, hasHost := obj["host"]; hasHost {
		return "probe", nil
	}
	return "", errors.New("unrecognized snapshot format (expected inventory.json or probe JSON)")
}

// FormatMarkdown renders an InventoryDiff as safe-escaped Markdown.
func (d *InventoryDiff) FormatMarkdown() string {
	var b strings.Builder
	b.WriteString("## Inventory Snapshot Diff\n\n")
	fmt.Fprintf(&b, "- Assets: %d → %d\n", d.Summary.OldAssets, d.Summary.NewAssets)
	fmt.Fprintf(&b, "- Added: %d | Removed/Resolved: %d | Changed: %d\n",
		d.Summary.Added, d.Summary.Removed, d.Summary.Changed)
	if d.Summary.HasRegression {
		fmt.Fprintf(&b, "- **Regressions: %d** | Improvements: %d\n\n",
			d.Summary.Regressions, d.Summary.Improvements)
	} else {
		fmt.Fprintf(&b, "- Regressions: 0 | Improvements: %d\n\n", d.Summary.Improvements)
	}

	if len(d.Changed) > 0 {
		b.WriteString("### Changed Assets\n\n")
		b.WriteString("| Asset | System | Status | Field | Old | New | Note |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, ch := range d.Changed {
			for _, fc := range ch.Changes {
				status := "changed"
				if fc.Regression {
					status = fmt.Sprintf("**REGRESSION (%s)**", fc.Severity)
				}
				fmt.Fprintf(&b, "| `%s` | %s | %s | `%s` | `%s` | `%s` | %s |\n",
					md(ch.ID), md(ch.System), status, md(fc.Field), md(fc.Old), md(fc.New), md(fc.Note))
			}
		}
		b.WriteByte('\n')
	}

	if len(d.Added) > 0 {
		b.WriteString("### Added Assets\n\n")
		b.WriteString("| Asset | System | Kind | Family | Quantum | Classical | Posture | Flag |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, a := range d.Added {
			flag := "added"
			if a.Regression {
				flag = "**REGRESSION**"
				if a.Reason != "" {
					flag += ": " + md(a.Reason)
				}
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s | %s | %s |\n",
				md(a.ID), md(a.System), md(a.Kind), md(a.Family), md(a.Quantum), md(a.Classical), md(a.Posture), flag)
		}
		b.WriteByte('\n')
	}

	if len(d.Removed) > 0 {
		b.WriteString("### Removed / Resolved Assets\n\n")
		b.WriteString("| Asset | System | Kind | Family | Quantum | Classical | Posture |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, a := range d.Removed {
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s | %s |\n",
				md(a.ID), md(a.System), md(a.Kind), md(a.Family), md(a.Quantum), md(a.Classical), md(a.Posture))
		}
		b.WriteByte('\n')
	}

	if len(d.Added) == 0 && len(d.Removed) == 0 && len(d.Changed) == 0 {
		b.WriteString("No differences detected.\n")
	}
	return b.String()
}

// FormatText renders an InventoryDiff as terminal-safe plain text.
func (d *InventoryDiff) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Inventory diff: assets %d -> %d | added=%d removed=%d changed=%d regressions=%d improvements=%d\n",
		d.Summary.OldAssets, d.Summary.NewAssets,
		d.Summary.Added, d.Summary.Removed, d.Summary.Changed,
		d.Summary.Regressions, d.Summary.Improvements)
	for _, ch := range d.Changed {
		tag := "CHANGED"
		if ch.Regression {
			tag = "REGRESSION"
		}
		for _, fc := range ch.Changes {
			rowTag := tag
			if !fc.Regression {
				rowTag = "CHANGED"
			}
			line := fmt.Sprintf("  [%s] %s %s: %s -> %s",
				rowTag, term(ch.ID), term(fc.Field), term(fc.Old), term(fc.New))
			if fc.Note != "" {
				line += " (" + term(fc.Note) + ")"
			}
			b.WriteString(line + "\n")
		}
	}
	for _, a := range d.Added {
		tag := "ADDED"
		if a.Regression {
			tag = "REGRESSION-ADDED"
		}
		fmt.Fprintf(&b, "  [%s] %s %s q=%s c=%s p=%s\n",
			tag, term(a.ID), term(a.Family), term(a.Quantum), term(a.Classical), term(a.Posture))
	}
	for _, a := range d.Removed {
		fmt.Fprintf(&b, "  [REMOVED] %s %s q=%s c=%s p=%s\n",
			term(a.ID), term(a.Family), term(a.Quantum), term(a.Classical), term(a.Posture))
	}
	return b.String()
}

// FormatMarkdown renders a ProbeDiff as safe-escaped Markdown.
func (d *ProbeDiff) FormatMarkdown() string {
	var b strings.Builder
	b.WriteString("## Probe Snapshot Diff\n\n")
	fmt.Fprintf(&b, "- Hosts: %d → %d\n", d.Summary.OldHosts, d.Summary.NewHosts)
	fmt.Fprintf(&b, "- Added: %d | Removed: %d | Changed: %d\n",
		d.Summary.Added, d.Summary.Removed, d.Summary.Changed)
	if d.Summary.HasRegression {
		fmt.Fprintf(&b, "- **Regressions: %d**\n\n", d.Summary.Regressions)
	} else {
		b.WriteString("- Regressions: 0\n\n")
	}
	if len(d.Hosts) == 0 {
		b.WriteString("No differences detected.\n")
		return b.String()
	}
	b.WriteString("| Host | Protocol | Status | Field | Old | New | Note |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, h := range d.Hosts {
		if len(h.Changes) == 0 {
			fmt.Fprintf(&b, "| `%s` | %s | %s | - | - | - | - |\n",
				md(h.Host), md(h.Protocol), md(h.Status))
			continue
		}
		for _, fc := range h.Changes {
			status := h.Status
			if fc.Regression {
				status = fmt.Sprintf("**REGRESSION (%s)**", fc.Severity)
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s | `%s` | `%s` | `%s` | %s |\n",
				md(h.Host), md(h.Protocol), status, md(fc.Field), md(fc.Old), md(fc.New), md(fc.Note))
		}
	}
	return b.String()
}

// FormatText renders a ProbeDiff as terminal-safe plain text.
func (d *ProbeDiff) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Probe diff: hosts %d -> %d | added=%d removed=%d changed=%d regressions=%d\n",
		d.Summary.OldHosts, d.Summary.NewHosts,
		d.Summary.Added, d.Summary.Removed, d.Summary.Changed, d.Summary.Regressions)
	for _, h := range d.Hosts {
		if len(h.Changes) == 0 {
			fmt.Fprintf(&b, "  [%s] %s (%s)\n", strings.ToUpper(h.Status), term(h.Host), term(h.Protocol))
			continue
		}
		for _, fc := range h.Changes {
			tag := strings.ToUpper(h.Status)
			if fc.Regression {
				tag = "REGRESSION"
			}
			line := fmt.Sprintf("  [%s] %s (%s) %s: %s -> %s",
				tag, term(h.Host), term(h.Protocol), term(fc.Field), term(fc.Old), term(fc.New))
			if fc.Note != "" {
				line += " (" + term(fc.Note) + ")"
			}
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

// FormatMarkdown renders a DriftReport as safe-escaped Markdown.
func (d *DriftReport) FormatMarkdown() string {
	var b strings.Builder
	b.WriteString("## Config-vs-Live Drift Report\n\n")
	fmt.Fprintf(&b, "- Intended group config: `%s` (posture=`%s`, family=`%s`, tiered=`%v`)\n",
		md(d.IntendedConfigGroup), md(d.IntendedPosture), md(d.IntendedFamily), d.IntendedTiered)
	fmt.Fprintf(&b, "- Hosts checked: %d | In sync: %d | **Drift: %d** | Depends: %d | Unknown: %d\n\n",
		d.Summary.HostsChecked, d.Summary.InSync, d.Summary.Drifted, d.Summary.Depends, d.Summary.Unknown)
	if len(d.Findings) == 0 {
		b.WriteString("No hosts to evaluate.\n")
		return b.String()
	}
	b.WriteString("| Host | Status | Conflict | Intended | Live Verdict | Live Group | Reason |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, f := range d.Findings {
		status := string(f.Status)
		if f.Status == DriftFound {
			status = "**DRIFT**"
		}
		conflict := "-"
		if f.Conflict != "" {
			conflict = "`" + md(f.Conflict) + "`"
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | `%s` | `%s` | `%s` | %s |\n",
			md(f.Host), status, conflict, md(f.IntendedPosture), md(f.LiveVerdict), md(f.LiveGroup), md(f.Reason))
	}
	return b.String()
}

// FormatText renders a DriftReport as terminal-safe plain text.
func (d *DriftReport) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Drift check: intended=%q (posture=%s, family=%s, tiered=%v) | checked=%d in_sync=%d drifted=%d depends=%d unknown=%d\n",
		term(d.IntendedConfigGroup), term(d.IntendedPosture), term(d.IntendedFamily), d.IntendedTiered,
		d.Summary.HostsChecked, d.Summary.InSync, d.Summary.Drifted, d.Summary.Depends, d.Summary.Unknown)
	for _, f := range d.Findings {
		conflict := ""
		if f.Conflict != "" {
			conflict = " " + term(f.Conflict)
		}
		fmt.Fprintf(&b, "  [%s%s] %s live=%s group=%s: %s\n",
			f.Status, conflict, term(f.Host), term(f.LiveVerdict), term(f.LiveGroup), term(f.Reason))
	}
	return b.String()
}

func md(s string) string   { return report.EscapeMarkdown(s) }
func term(s string) string { return report.SanitizeTerminal(s) }

func sortFieldChanges(changes []FieldChange) {
	sort.Slice(changes, func(i, j int) bool {
		return changes[i].Field < changes[j].Field
	})
}

func maxSeverity(a, b Severity) Severity {
	rank := func(s Severity) int {
		switch s {
		case SeverityCritical:
			return 3
		case SeverityWarning:
			return 2
		default:
			return 1
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}
