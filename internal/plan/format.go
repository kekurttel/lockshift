package plan

import (
	"fmt"
	"strings"

	"github.com/kekurttel/lockshift/internal/model"
)

// MergeYAMLPreserving updates Lockshift-owned fields in existing plan.yaml bytes while preserving
// comments, key order, unknown keys, and hand-edited owner/due/notes fields.
func MergeYAMLPreserving(existingYAML []byte, p *model.Plan) ([]byte, error) {
	var doc *model.YAMLDoc
	if len(existingYAML) > 0 {
		_, parsedDoc, err := model.ParsePlanBytes(existingYAML)
		if err != nil {
			return nil, fmt.Errorf("plan: parse existing YAML: %w", err)
		}
		doc = parsedDoc
	}
	return model.UpdatePlanDoc(doc, p)
}

// SaveYAMLPreserving writes plan.yaml atomically while preserving existing comments,
// key order, unknown keys, and hand-edited owner/due/notes fields.
func SaveYAMLPreserving(path string, existingYAML []byte, res *Result) error {
	var doc *model.YAMLDoc
	if len(existingYAML) > 0 {
		_, parsedDoc, err := model.ParsePlanBytes(existingYAML)
		if err != nil {
			return fmt.Errorf("plan: parse existing YAML: %w", err)
		}
		doc = parsedDoc
	}
	return model.SavePlanDoc(path, doc, &res.Plan)
}

// FormatMarkdown renders the migration plan as Markdown (`--format md`) in EN or TR.
func FormatMarkdown(res *Result, lang string) string {
	tr := strings.EqualFold(lang, "tr")
	var b strings.Builder

	if tr {
		fmt.Fprintf(&b, "# Lockshift Geçiş Planı — %s\n\n", res.WorkspaceName)
		fmt.Fprintf(&b, "**Tarih:** %s | **Çalışma yolu:** `%s` | **Profiller:** %s | **Bilgi tabanı:** %s\n\n",
			res.AsOf, res.Path, strings.Join(res.Profiles, ", "), res.KBCheckedDate)
		fmt.Fprintf(&b, "> **Sorumluluk reddi:** %s\n\n", res.DisclaimerTR)
		if res.KBStale {
			fmt.Fprintf(&b, "> **UYARI:** %s\n\n", res.KBWarningTR)
		}
	} else {
		fmt.Fprintf(&b, "# Lockshift Migration Plan — %s\n\n", res.WorkspaceName)
		fmt.Fprintf(&b, "**Date:** %s | **Path:** `%s` | **Profiles:** %s | **KB checked:** %s\n\n",
			res.AsOf, res.Path, strings.Join(res.Profiles, ", "), res.KBCheckedDate)
		fmt.Fprintf(&b, "> **Disclaimer:** %s\n\n", res.DisclaimerEN)
		if res.KBStale {
			fmt.Fprintf(&b, "> **WARNING:** %s\n\n", res.KBWarningEN)
		}
	}

	if len(res.VendorAlerts) > 0 {
		if tr {
			b.WriteString("## Tedarikçi Uyarıları\n\n")
		} else {
			b.WriteString("## Vendor Alerts\n\n")
		}
		for _, va := range res.VendorAlerts {
			fmt.Fprintf(&b, "- **%s** (`%s`, `%s`): %s\n", va.Name, va.VendorID, va.Status, va.Note)
		}
		b.WriteString("\n")
	}

	if len(res.ExceptionAlerts) > 0 {
		if tr {
			b.WriteString("## İstisna Durumu\n\n")
		} else {
			b.WriteString("## Exception Alerts\n\n")
		}
		for _, ea := range res.ExceptionAlerts {
			extra := ""
			if ea.Reopened {
				extra = " **[REOPENED]**"
			}
			fmt.Fprintf(&b, "- **%s** (`%s`, `%s`, until `%s`)%s: %s\n", ea.ExceptionID, ea.System, ea.Status, ea.Until, extra, ea.Note)
		}
		b.WriteString("\n")
	}

	if len(res.ApprovalFlags) > 0 {
		if tr {
			b.WriteString("## Onay ve Görevler Ayrılığı Uyarıları\n\n")
		} else {
			b.WriteString("## Self-Approval & Separation-of-Duties Flags\n\n")
		}
		for _, af := range res.ApprovalFlags {
			fmt.Fprintf(&b, "- **%s** (`%s`, tier `%s`): %s\n", af.Subject, af.System, af.Tier, af.Reason)
		}
		b.WriteString("\n")
	}

	if tr {
		b.WriteString("## Dalgalar ve Adımlar\n\n")
		b.WriteString("| Dalga | Adım | Başlık | Tarif | Durum | Sorumlu | Hedef | Bağımlılık | Kapı |\n")
	} else {
		b.WriteString("## Waves and Steps\n\n")
		b.WriteString("| Wave | Step | Title | Recipe | State | Owner | Due | Depends On | Gate |\n")
	}
	b.WriteString("|---|---|---|---|---|---|---|---|---|\n")
	for _, st := range res.Plan.Steps {
		owner := st.Owner
		if owner == "" {
			owner = "—"
		}
		due := st.Due
		if due == "" {
			due = "—"
		}
		deps := "—"
		if len(st.DependsOn) > 0 {
			deps = strings.Join(st.DependsOn, ", ")
		}
		fmt.Fprintf(&b, "| %d | `%s` | %s | `%s` | `%s` | %s | %s | %s | %s |\n",
			st.Wave, st.ID, escapeMDCell(st.Title), st.Recipe, st.State, escapeMDCell(owner), escapeMDCell(due), escapeMDCell(deps), escapeMDCell(st.Gate))
	}
	return b.String()
}

// FormatIssuesMarkdown renders ready-to-paste GitHub issue drafts (`--format md-issues`).
func FormatIssuesMarkdown(res *Result, lang string) string {
	tr := strings.EqualFold(lang, "tr")
	var b strings.Builder

	for i, st := range res.Plan.Steps {
		if i > 0 {
			b.WriteString("\n---\n\n")
		}
		meta := res.StepMeta[st.ID]
		fmt.Fprintf(&b, "### [Wave %d] %s (`%s`)\n\n", st.Wave, st.Title, st.ID)
		if st.Owner != "" {
			fmt.Fprintf(&b, "- **Owner:** @%s\n", st.Owner)
		}
		if st.Due != "" {
			fmt.Fprintf(&b, "- **Due:** %s\n", st.Due)
		}
		fmt.Fprintf(&b, "- **Recipe:** `%s`\n", st.Recipe)
		fmt.Fprintf(&b, "- **Assets:** %s\n", strings.Join(st.Assets, ", "))
		fmt.Fprintf(&b, "- **State:** `%s`\n", st.State)
		if st.Band != "" {
			fmt.Fprintf(&b, "- **Band:** `%s`\n", st.Band)
		}
		if len(st.DependsOn) > 0 {
			fmt.Fprintf(&b, "- **Depends on:** %s\n", strings.Join(st.DependsOn, ", "))
		}
		if st.Gate != "" {
			fmt.Fprintf(&b, "- **Gate:** %s\n", st.Gate)
		}
		if meta.OperationalDeadline != "" {
			fmt.Fprintf(&b, "- **Operational deadline:** `%s`\n", meta.OperationalDeadline)
		}
		if meta.HonestOutcome != "" {
			fmt.Fprintf(&b, "- **Honest outcome:** %s\n", meta.HonestOutcome)
		}
		if tr && meta.RationaleTR != "" {
			fmt.Fprintf(&b, "\n%s\n", meta.RationaleTR)
		} else if meta.RationaleEN != "" {
			fmt.Fprintf(&b, "\n%s\n", meta.RationaleEN)
		}
		if st.Notes != "" {
			fmt.Fprintf(&b, "\n> Notes: %s\n", st.Notes)
		}
		b.WriteString("\n#### Checklist\n")
		fmt.Fprintf(&b, "- [ ] Generate patch: `lockshift fix %s`\n", st.ID)
		fmt.Fprintf(&b, "- [ ] Rehearse: `lockshift rehearse %s --stage prefer`\n", st.ID)
		fmt.Fprintf(&b, "- [ ] Apply & reload: `lockshift apply %s`\n", st.ID)
		fmt.Fprintf(&b, "- [ ] Prove: `lockshift prove %s`\n", st.ID)
	}
	return b.String()
}

// FormatText renders a concise CLI summary of the plan.
func FormatText(res *Result, lang string) string {
	tr := strings.EqualFold(lang, "tr")
	var b strings.Builder
	if tr {
		fmt.Fprintf(&b, "Lockshift Plan (%s, yol: %s, %d adım)\n", res.AsOf, res.Path, len(res.Plan.Steps))
		if res.KBStale {
			fmt.Fprintf(&b, "UYARI: %s\n", res.KBWarningTR)
		}
	} else {
		fmt.Fprintf(&b, "Lockshift Plan (%s, path: %s, %d steps)\n", res.AsOf, res.Path, len(res.Plan.Steps))
		if res.KBStale {
			fmt.Fprintf(&b, "WARNING: %s\n", res.KBWarningEN)
		}
	}
	for _, st := range res.Plan.Steps {
		deps := ""
		if len(st.DependsOn) > 0 {
			deps = " [deps: " + strings.Join(st.DependsOn, ",") + "]"
		}
		fmt.Fprintf(&b, "W%d %-28s %-22s state=%-9s owner=%s%s\n",
			st.Wave, st.ID, st.Recipe, st.State, st.Owner, deps)
	}
	if len(res.VendorAlerts) > 0 {
		fmt.Fprintf(&b, "Vendor alerts: %d\n", len(res.VendorAlerts))
		for _, va := range res.VendorAlerts {
			fmt.Fprintf(&b, "  - %s: %s\n", va.VendorID, va.Note)
		}
	}
	if len(res.ExceptionAlerts) > 0 {
		fmt.Fprintf(&b, "Exception alerts: %d\n", len(res.ExceptionAlerts))
		for _, ea := range res.ExceptionAlerts {
			fmt.Fprintf(&b, "  - %s [%s]: %s\n", ea.ExceptionID, ea.Status, ea.Note)
		}
	}
	if len(res.ApprovalFlags) > 0 {
		fmt.Fprintf(&b, "Approval flags: %d\n", len(res.ApprovalFlags))
		for _, af := range res.ApprovalFlags {
			fmt.Fprintf(&b, "  - %s: %s\n", af.Subject, af.Reason)
		}
	}
	return b.String()
}

func escapeMDCell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}
