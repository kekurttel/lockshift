package risk

import (
	"fmt"
	"strings"
)

// FormatText renders a human-readable risk report in English ("en") or Turkish ("tr").
func FormatText(rep *Report, lang string) string {
	tr := strings.EqualFold(lang, "tr")
	var b strings.Builder

	if tr {
		fmt.Fprintf(&b, "Lockshift Risk Raporu (değerlendirme tarihi: %s | profiller: %s | bilgi tabanı: %s)\n",
			rep.AsOf, strings.Join(rep.Profiles, ", "), rep.KBCheckedDate)
		fmt.Fprintf(&b, "Sorumluluk reddi: %s\n", rep.DisclaimerTR)
		if rep.KBStale {
			fmt.Fprintf(&b, "UYARI: %s\n", rep.KBWarningTR)
		}
	} else {
		fmt.Fprintf(&b, "Lockshift Risk Report (as of: %s | profiles: %s | KB checked: %s)\n",
			rep.AsOf, strings.Join(rep.Profiles, ", "), rep.KBCheckedDate)
		fmt.Fprintf(&b, "Disclaimer: %s\n", rep.DisclaimerEN)
		if rep.KBStale {
			fmt.Fprintf(&b, "WARNING: %s\n", rep.KBWarningEN)
		}
	}

	for _, n := range rep.ProfileNotes {
		fmt.Fprintf(&b, "Note: %s\n", n)
	}

	b.WriteString("\n")
	var currentLane Lane
	for _, it := range rep.Items {
		if it.Lane != currentLane {
			currentLane = it.Lane
			fmt.Fprintf(&b, "=== %s (%d) ===\n", currentLane, rep.LaneCounts[currentLane])
		}
		rationale := it.RationaleEN
		if tr {
			rationale = it.RationaleTR
		}
		fmt.Fprintf(&b, "- [%s] %s (%s / %s / %s)\n", it.AssetID, it.System, it.Algorithm.Name, it.Use, it.Role)
		fmt.Fprintf(&b, "  %s\n", rationale)
		if it.StopgapAdvisory != "" {
			if tr {
				which := "P-384 ile"
				if strings.HasPrefix(it.StopgapAdvisory, "RSA") {
					which = "RSA-3072+ ile"
				}
				fmt.Fprintf(&b, "  Geçici çözüm: %s ara adım mümkün. %s\n", which, stopgapTR)
			} else {
				fmt.Fprintf(&b, "  Stopgap: %s\n", it.StopgapAdvisory)
			}
		}
		if len(it.Badges) > 0 {
			fmt.Fprintf(&b, "  Badges: %s\n", strings.Join(it.Badges, ", "))
		}
		if len(it.Flags) > 0 {
			fmt.Fprintf(&b, "  Flags: %s\n", strings.Join(it.Flags, ", "))
		}
		if it.RecommendedTarget != "" {
			fmt.Fprintf(&b, "  Target: %s\n", it.RecommendedTarget)
		}
		for _, n := range it.Notes {
			fmt.Fprintf(&b, "  Note: %s\n", n)
		}
	}

	if len(rep.Questions) > 0 {
		if tr {
			fmt.Fprintf(&b, "\n=== Yanıtlanması Gereken Sorular (%d) ===\n", len(rep.Questions))
		} else {
			fmt.Fprintf(&b, "\n=== Owner Questions (%d) ===\n", len(rep.Questions))
		}
		for _, q := range rep.Questions {
			txt := q.QuestionEN
			if tr {
				txt = q.QuestionTR
			}
			fmt.Fprintf(&b, "- [%s/%s] %s\n", q.System, q.AssetID, txt)
		}
	}
	return b.String()
}
