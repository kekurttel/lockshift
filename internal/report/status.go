package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// StatusBadge matches the shields.io endpoint JSON schema (no external assets).
type StatusBadge struct {
	SchemaVersion int    `json:"schemaVersion"`
	Label         string `json:"label"`
	Message       string `json:"message"`
	Color         string `json:"color"`
}

// StatusBundle carries both the redacted community STATUS Markdown and its companion badge JSON.
type StatusBundle struct {
	Markdown  []byte
	BadgeJSON []byte
	Badge     StatusBadge
}

// Absolute and home paths, up to the next delimiter: directory names may hold spaces, so
// stopping at the first space would publish the rest of the path.
var localPathRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)file://[^,;|)\]]*`),
	regexp.MustCompile(`(?i)\b[A-Z]:[\\/][^,;|)\]]*`),
	regexp.MustCompile(`\\\\[^\s\\]+\\[^,;|)\]]*`),
}

var reUnixAbsPath = regexp.MustCompile(`(^|[\s("'=\[,;:])(?:~[\w.-]*)?/[^\s/,;|)\]][^,;|)\]]*`)

// redactLocalPaths strips local absolute machine/contributor filesystem paths so
// redacted community STATUS exports never leak host layout (spec 04 §4, 11 §6, AT-17).
func redactLocalPaths(s string) string {
	for _, re := range localPathRes {
		s = re.ReplaceAllString(s, "[redacted-path]")
	}
	return reUnixAbsPath.ReplaceAllString(s, "${1}[redacted-path]")
}

// publicGaps drops what would point a stranger at a weak spot: local paths and the names of
// single files. Only the kind of gap and its count are kept.
func publicGaps(gaps []string, lang string) []string {
	out := make([]string, 0, len(gaps))
	obfuscated := 0
	for _, g := range gaps {
		if strings.HasPrefix(g, "obfuscated ") {
			obfuscated++
			continue
		}
		out = append(out, redactLocalPaths(g))
	}
	if obfuscated > 0 {
		if lang == "tr" {
			out = append(out, fmt.Sprintf("okunamayacak biçimde karıştırılmış %d kaynak dosya", obfuscated))
		} else {
			out = append(out, count(obfuscated, "obfuscated source file", "obfuscated source files"))
		}
	}
	return out
}

// RenderStatus renders the community STATUS.md page (redacted when in.Redacted is true).
func RenderStatus(in ReportInput) ([]byte, error) {
	lang := normalizeLang(in.Lang)
	s := ComputeSummary(in)
	return renderStatusMarkdown(s, lang, in.Redacted), nil
}

// RenderStatusBadge renders a shields-compatible endpoint badge JSON derived from Summary.
// Never uses fear terms, "quantum-proof", "100% safe", or "certified".
func RenderStatusBadge(in ReportInput) ([]byte, error) {
	s := ComputeSummary(in)
	badge := buildStatusBadge(s, normalizeLang(in.Lang))
	return json.MarshalIndent(badge, "", "  ")
}

// ExportStatus generates both the community STATUS Markdown page and badge JSON from one Summary.
func ExportStatus(in ReportInput) (*StatusBundle, error) {
	lang := normalizeLang(in.Lang)
	s := ComputeSummary(in)
	badge := buildStatusBadge(s, lang)
	badgeJSON, err := json.MarshalIndent(badge, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal status badge json: %w", err)
	}
	return &StatusBundle{
		Markdown:  renderStatusMarkdown(s, lang, in.Redacted),
		BadgeJSON: badgeJSON,
		Badge:     badge,
	}, nil
}

func buildStatusBadge(s Summary, lang string) StatusBadge {
	label := "pqc status"
	if lang == "tr" {
		label = "pqc durumu"
	}

	var msg string
	color := "blue"
	switch {
	case s.EvidenceProblem != "":
		msg = "evidence check failed"
		if lang == "tr" {
			msg = "kanıt denetimi başarısız"
		}
		color = "red"
	case !s.CoverageComplete:
		if lang == "tr" {
			msg = fmt.Sprintf("eksik tarama | %%%d kapsam", s.CoveragePercent)
		} else {
			msg = fmt.Sprintf("incomplete scan | %d%% covered", s.CoveragePercent)
		}
		color = "orange"
	case s.KBStale:
		if lang == "tr" {
			msg = fmt.Sprintf("%d/%d doğrulandı | kb eski", s.ProvedSteps, s.StepsTotal)
		} else {
			msg = fmt.Sprintf("%d/%d proved | kb stale", s.ProvedSteps, s.StepsTotal)
		}
		color = "yellow"
	case s.BrokenCount > 0:
		if lang == "tr" {
			msg = fmt.Sprintf("%d acil | %d/%d doğrulandı", s.BrokenCount, s.ProvedSteps, s.StepsTotal)
		} else {
			msg = fmt.Sprintf("%d broken today | %d/%d proved", s.BrokenCount, s.ProvedSteps, s.StepsTotal)
		}
		color = "red"
	case s.AssetsTotal == 0:
		// "0/0 proved" would read like a finished job; say what was measured instead.
		if lang == "tr" {
			msg = fmt.Sprintf("bulgu yok | dosyaların %%%d kadarı okundu", s.CoveragePercent)
		} else {
			msg = fmt.Sprintf("nothing found | %d%% of files read", s.CoveragePercent)
		}
	case s.StepsTotal > 0 && s.ProvedSteps == s.StepsTotal:
		if lang == "tr" {
			msg = fmt.Sprintf("%d/%d doğrulandı | %%%d kapsam", s.ProvedSteps, s.StepsTotal, s.CoveragePercent)
		} else {
			msg = fmt.Sprintf("%d/%d proved | %d%% covered", s.ProvedSteps, s.StepsTotal, s.CoveragePercent)
		}
		color = "green"
	default:
		if lang == "tr" {
			msg = fmt.Sprintf("%d/%d doğrulandı | %%%d kapsam", s.ProvedSteps, s.StepsTotal, s.CoveragePercent)
		} else {
			msg = fmt.Sprintf("%d/%d proved | %d%% covered", s.ProvedSteps, s.StepsTotal, s.CoveragePercent)
		}
		color = "blue"
	}

	return StatusBadge{
		SchemaVersion: 1,
		Label:         label,
		Message:       msg,
		Color:         color,
	}
}

func renderStatusMarkdown(s Summary, lang string, redacted bool) []byte {
	var b strings.Builder
	isTR := lang == "tr"

	name := s.WorkspaceName
	if redacted {
		name = redactLocalPaths(name)
	}
	gaps := s.TopGaps
	if redacted {
		gaps = publicGaps(gaps, lang)
	}
	if s.GapsOmitted > 0 {
		if isTR {
			gaps = append(gaps, fmt.Sprintf("ayrıca %d madde", s.GapsOmitted))
		} else {
			gaps = append(gaps, fmt.Sprintf("%d more", s.GapsOmitted))
		}
	}
	banners := pageBanners(s, lang)
	if redacted && s.EvidenceProblem != "" {
		// The reason can name local files; the public page only says that the check failed.
		pub := s
		pub.EvidenceProblem = map[bool]string{true: "ayrıntılar yerel raporda", false: "details are in the local report"}[isTR]
		banners = pageBanners(pub, lang)
	}

	covLabel := "COMPLETE"
	if isTR {
		covLabel = "TAM"
	}
	if !s.CoverageComplete {
		if isTR {
			covLabel = "EKSİK"
		} else {
			covLabel = "INCOMPLETE"
		}
	}

	headLink := "`" + escMD(s.EvidenceHeadShort) + "`"
	if s.EvidenceHead != "" && !redacted {
		headLink = fmt.Sprintf("`%s` (`%s`)", escMD(s.EvidenceHeadShort), escMD(s.EvidenceHead))
	}

	if isTR {
		fmt.Fprintf(&b, "# Kuantum Sonrası Hazırlık Durumu — %s\n\n", escMD(name))
		fmt.Fprintf(&b, "> **Sorumluluk reddi:** %s\n", DisclaimerTR)
		writeBannersMD(&b, banners)
		if redacted {
			fmt.Fprintf(&b, "\n*Bu özet herkese açık paylaşım için temizlenmiştir: yerel makine yolları, katılımcı yolları ve zayıf nokta satır numaraları yer almaz.*\n")
		}
		fmt.Fprintf(&b, "\n| Gösterge | Değer |\n|---|---|\n")
		fmt.Fprintf(&b, "| Profil(ler) | `%s` (planlama tarihi: `%s`) |\n", escMD(s.ProfilesDisplay), escMD(s.ProfileDate))
		fmt.Fprintf(&b, "| Bilgi tabanı kontrol tarihi | `%s` (yaş: %d gün) |\n", escMD(s.KBDate), s.KBAgeDays)
		fmt.Fprintf(&b, "| Kapsam | `%s` (%%%d — %d/%d dosya) |\n", covLabel, s.CoveragePercent, s.FilesParsed, s.FilesSeen)
		fmt.Fprintf(&b, "| Toplam bulgu sayısı | %d |\n", s.AssetsTotal)
		fmt.Fprintf(&b, "| Doğrulanan / prova edilen adım | %d / %d (toplam: %d) |\n", s.ProvedSteps, s.RehearsedSteps, s.StepsTotal)
		fmt.Fprintf(&b, "| Varsayılan (`assumed`) girdi | %d |\n", s.AssumedCount)
		fmt.Fprintf(&b, "| `lattice-only` çeşitlilik öğesi | %d |\n", s.LatticeOnlyCount)
		fmt.Fprintf(&b, "| Resmî istisna / kod içi bastırma | %d / %d |\n", s.ExceptionsTotal, s.SuppressedCount)
		fmt.Fprintf(&b, "| Kanıt zinciri özeti | %s |\n", headLink)
		if s.BrokenCount > 0 {
			fmt.Fprintf(&b, "\n*Not: %d öğe bugün kırık (`classical: broken`); konumları özel inceleme için bu herkese açık özetin dışında tutulmuştur.*\n", s.BrokenCount)
		}
		if len(gaps) > 0 {
			fmt.Fprintf(&b, "\n## Kapsanmayan alanlar\n")
			for _, g := range gaps {
				fmt.Fprintf(&b, "- %s\n", escMD(g))
			}
		}
		fmt.Fprintf(&b, "\n*Not: RSA-2048'in bugün bilindiği kadarıyla kırıldığına dair kamuya açık bir kanıt yoktur. Bu sayfa bir sertifikasyon veya hukuki uyum beyanı değildir.*\n")
		return []byte(b.String())
	}

	fmt.Fprintf(&b, "# Post-Quantum Readiness STATUS — %s\n\n", escMD(name))
	fmt.Fprintf(&b, "> **Disclaimer:** %s\n", DisclaimerEN)
	writeBannersMD(&b, banners)
	if redacted {
		fmt.Fprintf(&b, "\n*This summary is redacted for public sharing: local machine paths, contributor paths, and weak-spot line numbers are omitted.*\n")
	}
	fmt.Fprintf(&b, "\n| Metric | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Profile(s) | `%s` (planning date: `%s`) |\n", escMD(s.ProfilesDisplay), escMD(s.ProfileDate))
	fmt.Fprintf(&b, "| Knowledge base checked | `%s` (age: %s) |\n", escMD(s.KBDate), count(s.KBAgeDays, "day", "days"))
	fmt.Fprintf(&b, "| Coverage | `%s` (%d%% — %d/%d files) |\n", covLabel, s.CoveragePercent, s.FilesParsed, s.FilesSeen)
	fmt.Fprintf(&b, "| Total findings | %d |\n", s.AssetsTotal)
	fmt.Fprintf(&b, "| Proved / rehearsed steps | %d / %d (total: %d) |\n", s.ProvedSteps, s.RehearsedSteps, s.StepsTotal)
	fmt.Fprintf(&b, "| Conservative `assumed` inputs | %d |\n", s.AssumedCount)
	fmt.Fprintf(&b, "| `lattice-only` agility items | %d |\n", s.LatticeOnlyCount)
	fmt.Fprintf(&b, "| Formal exceptions / suppressions | %d / %d |\n", s.ExceptionsTotal, s.SuppressedCount)
	fmt.Fprintf(&b, "| Evidence head | %s |\n", headLink)
	if s.BrokenCount > 0 {
		fmt.Fprintf(&b, "\n*Note: %s broken today (`classical: broken`) — the locations are kept out of this public summary for private review.*\n", count(s.BrokenCount, "item is", "items are"))
	}
	if len(gaps) > 0 {
		fmt.Fprintf(&b, "\n## Not covered\n")
		for _, g := range gaps {
			fmt.Fprintf(&b, "- %s\n", escMD(g))
		}
	}
	fmt.Fprintf(&b, "\n*Note: RSA-2048 is not publicly known to be broken today. This status page is not a certification or legal compliance statement.*\n")
	return []byte(b.String())
}
