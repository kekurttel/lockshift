package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/plan"
	"github.com/kekurttel/lockshift/internal/risk"
)

// CSVOptions controls RFC 4180 CSV export behavior, including Turkish/European
// semicolon delimiter support (spec 11 §6, AT-20).
type CSVOptions struct {
	Delimiter      rune // default ',' ; use ';' for Turkish/European Excel locales
	IncludeBOM     bool // optional UTF-8 BOM for Excel
	IncludeSepHint bool // optional "sep=<delim>\r\n" header line for Excel
}

func (o CSVOptions) delimiter() rune {
	if o.Delimiter == 0 {
		return ','
	}
	return o.Delimiter
}

func newCSVWriter(buf *bytes.Buffer, opts CSVOptions) *csv.Writer {
	if opts.IncludeBOM {
		buf.Write([]byte{0xEF, 0xBB, 0xBF})
	}
	delim := opts.delimiter()
	if opts.IncludeSepHint {
		fmt.Fprintf(buf, "sep=%c\r\n", delim)
	}
	w := csv.NewWriter(buf)
	w.Comma = delim
	w.UseCRLF = true
	return w
}

// showControls makes escape sequences and bidi overrides in file names visible, so a CSV can
// be printed in a terminal and no name reads as another one. Tabs and line breaks stay.
func showControls(s string) string {
	return strings.Map(func(r rune) rune {
		if isTerminalControl(r) && !strings.ContainsRune("\t\r\n", r) {
			return unicode.ReplacementChar
		}
		return r
	}, s)
}

var plainNumberRe = regexp.MustCompile(`^-?[0-9]+([.,][0-9]+)?$`)

// decimal formats f for the locale the delimiter belongs to. Excel installs that split columns
// at ';' (Turkish, German, ...) use a decimal comma and read "7.01" as the date 7 January.
func (o CSVOptions) decimal(f float64) string {
	s := strconv.FormatFloat(f, 'f', 2, 64)
	if o.delimiter() == ';' {
		s = strings.Replace(s, ".", ",", 1)
	}
	return s
}

func writeSanitizedRow(w *csv.Writer, fields []string) error {
	row := make([]string, len(fields))
	for i, f := range fields {
		if plainNumberRe.MatchString(f) {
			row[i] = f // "-3.99" is a value, not a formula; a leading ' would turn it into text
			continue
		}
		row[i] = SanitizeCSVCell(showControls(f))
	}
	return w.Write(row)
}

// ExportInventoryCSV exports the inventory (enriched with risk fields when r is non-nil)
// using SanitizeCSVCell formula-injection neutralization and RFC 4180 quoting.
func ExportInventoryCSV(inv *model.Inventory, r *risk.Report, opts CSVOptions) ([]byte, error) {
	if inv == nil {
		return nil, fmt.Errorf("nil inventory")
	}
	riskByAsset := make(map[string]risk.Item)
	if r != nil {
		for _, it := range r.Items {
			riskByAsset[it.AssetID] = it
		}
	}

	var buf bytes.Buffer
	w := newCSVWriter(&buf, opts)

	header := []string{
		"asset_id", "system", "kind", "use", "role", "scope",
		"algorithm_family", "algorithm_name", "bits", "curve", "params",
		"quantum", "classical", "posture", "diversity", "state", "confidence",
		"lane", "clock", "band", "slack_years", "driving_profile", "driving_q_date", "assumed",
		"file", "line", "host", "port", "protocol", "package", "package_version",
		"operational_deadline", "exception_id", "suppression_rule", "flags", "notes",
	}
	if err := w.Write(header); err != nil {
		return nil, fmt.Errorf("write inventory csv header: %w", err)
	}

	for _, a := range exportAssets(inv) {
		bitsStr := ""
		if a.Algorithm.Bits != nil {
			bitsStr = strconv.Itoa(*a.Algorithm.Bits)
		}
		curveStr := ""
		if a.Algorithm.Curve != nil {
			curveStr = *a.Algorithm.Curve
		}
		lineStr := ""
		if a.Locator.Line > 0 {
			lineStr = strconv.Itoa(a.Locator.Line)
		}
		portStr := ""
		if a.Locator.Port > 0 {
			portStr = strconv.Itoa(a.Locator.Port)
		}
		opDate := ""
		if a.OperationalDeadline != nil {
			opDate = a.OperationalDeadline.Date
		}
		excID := ""
		if a.ExceptionID != nil {
			excID = *a.ExceptionID
		}
		suppRule := ""
		notes := ""
		if a.Suppression != nil {
			suppRule = a.Suppression.RuleID
			notes = a.Suppression.Reason
		}

		lane, clk, band, slack, prof, qDate, assumed := "", "", "", "", "", "", "false"
		if it, ok := riskByAsset[a.ID]; ok {
			lane = string(it.Lane)
			clk = string(it.Clock)
			band = string(it.Band)
			if it.SlackYears != nil {
				slack = opts.decimal(*it.SlackYears)
			}
			prof = it.DrivingProfile
			qDate = it.DrivingQDate
			if it.Assumed {
				assumed = "true"
			}
			if opDate == "" && it.Operational != nil {
				opDate = it.Operational.Date
			}
			if notes == "" && len(it.Notes) > 0 {
				notes = strings.Join(it.Notes, " | ")
			}
		}

		row := []string{
			a.ID, a.System, string(a.Kind), string(a.Use), string(a.Role), string(a.Scope),
			a.Algorithm.Family, a.Algorithm.Name, bitsStr, curveStr, a.Algorithm.Params,
			string(a.Quantum), string(a.Classical), string(a.Posture), string(a.Diversity), string(a.State), string(a.Confidence),
			lane, clk, band, slack, prof, qDate, assumed,
			a.Locator.File, lineStr, a.Locator.Host, portStr, a.Locator.Protocol, a.Locator.Package, a.Locator.PackageVersion,
			opDate, excID, suppRule, strings.Join(a.Flags, "|"), notes,
		}
		if err := writeSanitizedRow(w, row); err != nil {
			return nil, fmt.Errorf("write inventory csv row: %w", err)
		}
	}

	w.Flush()
	if err := w.Error(); err != nil {
		return nil, fmt.Errorf("flush inventory csv: %w", err)
	}
	return buf.Bytes(), nil
}

// ExportPlanCSV exports migration plan steps using SanitizeCSVCell formula-injection
// neutralization and RFC 4180 quoting.
func ExportPlanCSV(p *plan.Result, opts CSVOptions) ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("nil plan")
	}

	var buf bytes.Buffer
	w := newCSVWriter(&buf, opts)

	header := []string{
		"step_id", "title", "recipe", "wave", "band", "slack", "effort",
		"state", "owner", "due", "system", "tier", "lane",
		"operational_deadline", "assets", "depends_on", "honest_outcome", "notes",
	}
	if err := w.Write(header); err != nil {
		return nil, fmt.Errorf("write plan csv header: %w", err)
	}

	steps := make([]model.Step, len(p.Plan.Steps))
	copy(steps, p.Plan.Steps)
	sort.SliceStable(steps, func(i, j int) bool {
		if steps[i].Wave != steps[j].Wave {
			return steps[i].Wave < steps[j].Wave
		}
		return steps[i].ID < steps[j].ID
	})

	for _, st := range steps {
		slack := ""
		if st.Slack != nil {
			slack = opts.decimal(*st.Slack)
		}
		var meta plan.StepMeta
		if p.StepMeta != nil {
			meta = p.StepMeta[st.ID]
		}
		row := []string{
			st.ID, st.Title, st.Recipe, strconv.Itoa(st.Wave), st.Band, slack, st.Effort,
			string(st.State), st.Owner, st.Due, meta.System, meta.Tier, meta.Lane,
			meta.OperationalDeadline, strings.Join(st.Assets, "|"), strings.Join(st.DependsOn, "|"), meta.HonestOutcome, st.Notes,
		}
		if err := writeSanitizedRow(w, row); err != nil {
			return nil, fmt.Errorf("write plan csv row: %w", err)
		}
	}

	w.Flush()
	if err := w.Error(); err != nil {
		return nil, fmt.Errorf("flush plan csv: %w", err)
	}
	return buf.Bytes(), nil
}
