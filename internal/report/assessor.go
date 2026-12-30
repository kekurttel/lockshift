package report

import (
	"bytes"
	"fmt"
	"html/template"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/risk"
)

type kvRow struct {
	Key   string
	Value string
}

type areaRow struct {
	Area        string
	Files       int
	Parsed      int
	Hosts       int
	Probed      int
	SkipSummary string
}

type skippedRow struct {
	Path   string
	Why    string
	Detail string
}

type deadlineRow struct {
	Date       string
	Vendor     string
	Action     string
	Scope      string
	Status     string
	Provenance string
}

type stepRow struct {
	ID               string
	Title            string
	Recipe           string
	Wave             int
	Owner            string
	Due              string
	State            string
	RehearsalVerdict string
	ProofSeq         string
}

type exceptionRow struct {
	ID                  string
	AssetID             string
	System              string
	Owner               string
	RuleID              string
	Reason              string
	CompensatingControl string
	ApprovedBy          string
	ApprovedAt          string
	Until               string
	SelfApproved        string
	RenewedFrom         string
	ApprovalRef         string
	State               string
}

type suppressionRow struct {
	File    string
	Line    string
	RuleID  string
	Reason  string
	AddedAt string
	Until   string
	State   string
}

type vendorRow struct {
	Vendor   string
	Product  string
	Status   string
	AskedAt  string
	Due      string
	Answer   string
	Evidence string
	Conflict string
}

type flagRow struct {
	Subject  string
	System   string
	Tier     string
	Reason   string
	Critical string
}

type assessorView struct {
	CSP             string
	Lang            string
	IsTR            bool
	Title           string
	Summary         Summary
	Disclaimer      string
	Banners         []string
	CoverageText    string
	SigStatus       string
	FullHeadHash    string
	AnchorTag       string
	KeyPinText      string
	VerifyText      string
	Caveat          string
	Repos           []string
	ProbedHosts     []string
	UnprobedHosts   []string
	Exclusions      []string
	Areas           []areaRow
	Skipped         []skippedRow
	NotLookedAt     []string
	UnresolvedBits  int
	UnresolvedCurve int
	UnresolvedAlg   int
	UnresolvedUse   int
	ByKind          []kvRow
	ByUse           []kvRow
	ByQuantum       []kvRow
	ByClassical     []kvRow
	ByDiversity     []kvRow
	ByState         []kvRow
	ByLane          []kvRow
	Deadlines       []deadlineRow
	ProfileNotes    []string
	ProfileChanges  []ProfileChangeEntry
	Steps           []stepRow
	ApprovalFlags   []flagRow
	Overrides       []OverrideEntry
	Exceptions      []exceptionRow
	Suppressions    []suppressionRow
	Vendors         []vendorRow
	EvidenceCounts  []kvRow
	EvidenceTotal   int
	AssumedCount    int
}

// RenderAssessor renders the Assessor Evidence Package (EN) / Değerlendirme Kanıt Paketi (TR)
// in Markdown or standalone HTML (spec 11 §5.3, §5.4).
// Totals are computed via ComputeSummary so they match RenderManagement identically.
func RenderAssessor(in ReportInput) ([]byte, error) {
	lang := normalizeLang(in.Lang)
	format := normalizeFormat(in.Format)
	s := ComputeSummary(in)
	v := buildAssessorView(in, s, lang)
	if format == "html" {
		return renderAssessorHTML(v)
	}
	return renderAssessorMarkdown(v), nil
}

// RenderAssessorMarkdown is a convenience wrapper for Markdown output.
func RenderAssessorMarkdown(in ReportInput) ([]byte, error) {
	in.Format = "md"
	return RenderAssessor(in)
}

// RenderAssessorHTML is a convenience wrapper for standalone HTML output.
func RenderAssessorHTML(in ReportInput) ([]byte, error) {
	in.Format = "html"
	return RenderAssessor(in)
}

func buildAssessorView(in ReportInput, s Summary, lang string) assessorView {
	isTR := lang == "tr"
	title := "Cryptography Transition Assessor Evidence Package"
	if isTR {
		title = "Kriptografi Geçiş Değerlendirme Kanıt Paketi"
	}

	covText := "YES"
	if isTR {
		covText = "EVET"
	}
	if !s.CoverageComplete {
		if isTR {
			covText = "HAYIR — EKSİK (çıkış 3)"
		} else {
			covText = "NO — INCOMPLETE (exit 3)"
		}
	}

	sigStatus := "UNSIGNED"
	if isTR {
		sigStatus = "İMZASIZ"
	}
	fullHead := s.EvidenceHead
	if fullHead == "" {
		fullHead = "none"
	}
	anchorTag := "none"
	keyPin := "no external key pinned"
	verifyText := "not run"
	evTotal := 0
	var evCounts []kvRow
	var profChanges []ProfileChangeEntry
	var overrides []OverrideEntry
	if isTR {
		anchorTag = "yok"
		keyPin = "dış anahtar sabitlenmedi"
		verifyText = "çalıştırılmadı"
	}
	if in.Evidence != nil {
		if t := safeText(in.Evidence.SignatureStatus); t != "" {
			sigStatus = localizeSignatureStatus(t, lang)
		}
		if t := safeText(in.Evidence.LatestAnchorTag); t != "" {
			anchorTag = t
		}
		if in.Evidence.KeyPinned {
			if isTR {
				keyPin = "sabitlendi (dış anahtar)"
			} else {
				keyPin = "pinned (external key)"
			}
		}
		if in.Evidence.Problem != "" {
			verifyText = "FAILED: " + safeText(in.Evidence.Problem)
			if isTR {
				verifyText = "BAŞARISIZ: " + safeText(in.Evidence.Problem)
			}
		} else if in.Evidence.Verified {
			verifyText = verifiedText(in.Evidence.SignatureStatus, lang)
		} else if t := safeText(in.Evidence.VerifyNote); t != "" {
			verifyText = t
		}
		evTotal = in.Evidence.TotalEntries
		evCounts = sortedKV(in.Evidence.CountsByType)
		for _, pc := range in.Evidence.ProfileChanges {
			profChanges = append(profChanges, ProfileChangeEntry{
				Seq:        pc.Seq,
				Time:       safeText(pc.Time),
				Actor:      safeText(pc.Actor),
				OldProfile: safeText(pc.OldProfile),
				NewProfile: safeText(pc.NewProfile),
				Reason:     safeText(pc.Reason),
			})
		}
		for _, ov := range in.Evidence.Overrides {
			overrides = append(overrides, OverrideEntry{
				Seq:          ov.Seq,
				Time:         safeText(ov.Time),
				Actor:        safeText(ov.Actor),
				Subject:      safeText(ov.Subject),
				GateBypassed: safeText(ov.GateBypassed),
				Reason:       safeText(ov.Reason),
				SecondActor:  safeText(ov.SecondActor),
			})
		}
	}

	caveat := evidenceCaveat(lang, fullHead)
	if in.Evidence == nil || in.Evidence.Problem != "" {
		caveat = evidenceNotVerifiedNote(lang, in.Evidence == nil)
	}

	v := assessorView{
		CSP:            ReportCSP,
		Lang:           lang,
		IsTR:           isTR,
		Title:          title,
		Summary:        s,
		Disclaimer:     disclaimerText(lang),
		Banners:        pageBanners(s, lang),
		CoverageText:   covText,
		SigStatus:      sigStatus,
		FullHeadHash:   fullHead,
		AnchorTag:      anchorTag,
		KeyPinText:     keyPin,
		VerifyText:     verifyText,
		Caveat:         caveat,
		ByKind:         sortedKV(s.ByKind),
		ByUse:          sortedKV(s.ByUse),
		ByQuantum:      sortedKV(s.ByQuantum),
		ByClassical:    sortedKV(s.ByClassical),
		ByDiversity:    sortedKV(s.ByDiversity),
		ByState:        sortedKV(s.ByState),
		ByLane:         orderedLaneKV(s.ByLane),
		ProfileChanges: profChanges,
		Overrides:      overrides,
		EvidenceCounts: evCounts,
		EvidenceTotal:  evTotal,
		AssumedCount:   s.AssumedCount,
	}

	// Scope: repos, probed hosts, exclusions.
	if in.Workspace != nil {
		for _, r := range in.Workspace.Repos {
			line := safeText(r.ID) + ": " + safeText(r.Path)
			if r.Remote != "" {
				line += " (" + safeText(r.Remote) + ")"
			}
			v.Repos = append(v.Repos, line)
		}
	}
	if in.Inventory != nil && in.Inventory.Coverage.Commit != "" {
		dirty := "clean"
		if in.Inventory.Coverage.Dirty {
			dirty = "uncommitted changes"
		}
		if isTR {
			dirty = map[string]string{"clean": "temiz", "uncommitted changes": "kaydedilmemiş değişiklik var"}[dirty]
		}
		v.Repos = append(v.Repos, fmt.Sprintf("commit: %s (%s)", safeText(in.Inventory.Coverage.Commit), dirty))
	}
	for _, h := range in.ProbedHosts {
		if t := safeText(h); t != "" {
			v.ProbedHosts = append(v.ProbedHosts, t)
		}
	}
	if len(v.ProbedHosts) == 0 {
		v.ProbedHosts = safeList(probedEndpoints(in.Inventory))
	}
	if in.Workspace != nil {
		for _, h := range in.Workspace.Hosts {
			addr := safeText(net.JoinHostPort(h.Address, strconv.Itoa(h.Port)))
			if !slices.ContainsFunc(v.ProbedHosts, func(p string) bool { return strings.EqualFold(p, addr) }) {
				v.UnprobedHosts = append(v.UnprobedHosts, addr)
			}
		}
	}
	if len(in.ExcludedNotes) > 0 {
		for _, ex := range in.ExcludedNotes {
			if t := safeText(ex); t != "" {
				v.Exclusions = append(v.Exclusions, t)
			}
		}
	} else if isTR {
		v.Exclusions = []string{
			"Keşif taramaları ve onaysız canlı ağ yoklamaları",
			"Özel anahtar içerikleri (yalnızca yol, tür, boyut ve izinler kaydedilir)",
			"Canlı veri tabanı satırları, HSM içleri ve açılmayan arşivler",
		}
	} else {
		v.Exclusions = []string{
			"Discovery scans and unconfirmed live network probing",
			"Private key contents (only path, type, size, and permissions are recorded)",
			"Live database rows, HSM internals, and archives that were not unpacked",
		}
	}

	// Coverage details & inline suppressions from inventory.
	if in.Inventory != nil {
		cov := in.Inventory.Coverage
		v.UnresolvedBits = cov.Unresolved.Bits
		v.UnresolvedCurve = cov.Unresolved.Curve
		v.UnresolvedAlg = cov.Unresolved.Algorithm
		v.UnresolvedUse = cov.Unresolved.Use
		for _, a := range cov.Areas {
			var reasons []string
			var keys []string
			for k, n := range a.Skipped {
				if n > 0 {
					keys = append(keys, string(k))
				}
			}
			sort.Strings(keys)
			for _, k := range keys {
				reasons = append(reasons, fmt.Sprintf("%s=%d", k, a.Skipped[model.SkipReason(k)]))
			}
			skipSum := "0"
			if len(reasons) > 0 {
				skipSum = strings.Join(reasons, ", ")
			}
			v.Areas = append(v.Areas, areaRow{
				Area:        safeText(a.Area),
				Files:       a.Files,
				Parsed:      a.Parsed,
				Hosts:       a.Hosts,
				Probed:      a.Probed,
				SkipSummary: safeText(skipSum),
			})
		}
		for _, sk := range cov.Skipped {
			v.Skipped = append(v.Skipped, skippedRow{
				Path:   safeText(sk.Path),
				Why:    safeText(string(sk.Why)),
				Detail: safeText(sk.Detail),
			})
		}
		for _, nl := range cov.NotLookedAt {
			v.NotLookedAt = append(v.NotLookedAt, localizeGap(safeText(nl), lang))
		}
		for _, a := range in.Inventory.Assets {
			if a.State == model.StateGone || a.Suppression == nil {
				continue
			}
			until := v.L("no-expiry")
			if a.Suppression.Until != nil && strings.TrimSpace(*a.Suppression.Until) != "" {
				until = safeText(*a.Suppression.Until)
			}
			state := "active"
			if a.Suppression.Expired {
				state = "expired"
			}
			lineStr := ""
			if a.Locator.Line > 0 {
				lineStr = strconv.Itoa(a.Locator.Line)
			}
			v.Suppressions = append(v.Suppressions, suppressionRow{
				File:    safeText(a.Locator.File),
				Line:    lineStr,
				RuleID:  safeText(a.Suppression.RuleID),
				Reason:  safeText(a.Suppression.Reason),
				AddedAt: safeText(a.Suppression.AddedAt),
				Until:   until,
				State:   v.L(state),
			})
		}
	}

	// Risk deadlines & profile notes.
	if in.Risk != nil {
		for _, d := range in.Risk.Deadlines {
			v.Deadlines = append(v.Deadlines, deadlineRow{
				Date:       safeText(d.Date),
				Vendor:     safeText(d.Vendor),
				Action:     safeText(d.Action),
				Scope:      safeText(d.Scope),
				Status:     safeText(d.Status),
				Provenance: safeText(d.Provenance),
			})
		}
		for _, n := range in.Risk.ProfileNotes {
			if t := safeText(n); t != "" {
				v.ProfileNotes = append(v.ProfileNotes, t)
			}
		}
	} else if in.KB != nil {
		for _, d := range in.KB.OperationalDeadlines("") {
			prov := ""
			if len(d.Sources) > 0 {
				prov = string(d.Sources[0].Confidence)
			}
			v.Deadlines = append(v.Deadlines, deadlineRow{
				Date:       safeText(d.Date),
				Vendor:     safeText(d.Vendor),
				Action:     safeText(d.Action),
				Scope:      safeText(d.Scope),
				Status:     safeText(d.Status),
				Provenance: safeText(prov),
			})
		}
	}

	// Plan steps & separation-of-duties flags.
	if in.Plan != nil {
		steps := make([]model.Step, len(in.Plan.Plan.Steps))
		copy(steps, in.Plan.Plan.Steps)
		sort.SliceStable(steps, func(i, j int) bool {
			if steps[i].Wave != steps[j].Wave {
				return steps[i].Wave < steps[j].Wave
			}
			return steps[i].ID < steps[j].ID
		})
		for _, st := range steps {
			reh := ""
			proofSeq := ""
			if in.StepRehearsals != nil {
				if info, ok := in.StepRehearsals[st.ID]; ok {
					reh = safeText(info.Verdict)
					if info.ProofSeq > 0 {
						proofSeq = strconv.FormatInt(info.ProofSeq, 10)
					}
				}
			}
			v.Steps = append(v.Steps, stepRow{
				ID:               safeText(st.ID),
				Title:            safeText(st.Title),
				Recipe:           safeText(st.Recipe),
				Wave:             st.Wave,
				Owner:            safeText(st.Owner),
				Due:              safeText(st.Due),
				State:            safeText(string(st.State)),
				RehearsalVerdict: reh,
				ProofSeq:         proofSeq,
			})
		}
		for _, f := range in.Plan.ApprovalFlags {
			crit := map[bool]string{true: "yes", false: "no"}[f.Critical]
			if isTR {
				crit = map[bool]string{true: "evet", false: "hayır"}[f.Critical]
			}
			v.ApprovalFlags = append(v.ApprovalFlags, flagRow{
				Subject:  safeText(f.Subject),
				System:   safeText(f.System),
				Tier:     safeText(f.Tier),
				Reason:   safeText(f.Reason),
				Critical: crit,
			})
		}
	}

	// Formal exceptions.
	if in.Exceptions != nil {
		for _, exc := range in.Exceptions.Exceptions {
			self := "false"
			if exc.SelfApproved || (exc.Owner != "" && exc.Owner == exc.ApprovedBy) {
				self = "true"
			}
			v.Exceptions = append(v.Exceptions, exceptionRow{
				ID:                  safeText(exc.ID),
				AssetID:             safeText(exc.AssetID),
				System:              safeText(exc.System),
				Owner:               safeText(exc.Owner),
				RuleID:              safeText(exc.RuleID),
				Reason:              safeText(exc.Reason),
				CompensatingControl: safeText(exc.CompensatingControl),
				ApprovedBy:          safeText(exc.ApprovedBy),
				ApprovedAt:          safeText(exc.ApprovedAt),
				Until:               safeText(exc.Until),
				SelfApproved:        self,
				RenewedFrom:         safeText(exc.RenewedFrom),
				ApprovalRef:         safeText(exc.ApprovalRef),
				State:               v.L(string(effectiveExceptionState(exc, s.AsOf))),
			})
		}
	}

	// Vendor status register.
	if in.Workspace != nil {
		for _, vd := range in.Workspace.Vendors {
			status := safeText(vd.Status)
			if VendorOverdue(vd, s.AsOf) {
				status = v.L("overdue")
			}
			v.Vendors = append(v.Vendors, vendorRow{
				Vendor:   safeText(vd.Name),
				Product:  safeText(vd.Product),
				Status:   status,
				AskedAt:  safeText(vd.AskedAt),
				Due:      safeText(vd.Due),
				Answer:   safeText(vd.Answer),
				Evidence: safeText(vd.Evidence),
				Conflict: safeText(vd.Conflict),
			})
		}
	}

	return v
}

func safeList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		out = append(out, safeText(v))
	}
	return out
}

// Evidence signature states set by callers in EvidenceSummary.SignatureStatus.
const (
	SignatureUnsigned  = "UNSIGNED"
	SignatureValid     = "VALID (Ed25519 + ML-DSA-65, pinned key)"
	SignaturePartial   = "VALID FOR EARLIER RECORDS ONLY (Ed25519 + ML-DSA-65, pinned key)"
	SignatureUnchecked = "PRESENT, NOT CHECKED (no pinned key given)"
	SignatureInvalid   = "INVALID"
)

func localizeSignatureStatus(status, lang string) string {
	if lang != "tr" {
		return status
	}
	switch status {
	case SignatureUnsigned:
		return "İMZASIZ"
	case SignatureValid:
		return "GEÇERLİ (Ed25519 + ML-DSA-65, sabitlenmiş anahtar)"
	case SignaturePartial:
		return "YALNIZCA ÖNCEKİ KAYITLAR İÇİN GEÇERLİ (Ed25519 + ML-DSA-65, sabitlenmiş anahtar)"
	case SignatureUnchecked:
		return "VAR, DENETLENMEDİ (sabitlenmiş anahtar verilmedi)"
	case SignatureInvalid:
		return "GEÇERSİZ"
	}
	return status
}

// verifiedText says what the check covered. A hash chain without a checked signature only shows
// that the file is consistent with itself, which a complete rewrite would be too.
func verifiedText(sigStatus, lang string) string {
	tr := lang == "tr"
	switch {
	case sigStatus == SignatureUnchecked && tr:
		return "karma zinciri tutarlı; imza denetlenmedi"
	case sigStatus == SignatureUnchecked:
		return "hash chain consistent; signature not checked"
	case sigStatus == SignatureUnsigned && tr:
		return "karma zinciri tutarlı; imzasız, bu yüzden baştan yazılmış bir dosya fark edilmez"
	case sigStatus == SignatureUnsigned:
		return "hash chain consistent; unsigned, so a complete rewrite would not be noticed"
	case tr:
		return "doğrulandı"
	}
	return "verified"
}

func evidenceNotVerifiedNote(lang string, missing bool) string {
	switch {
	case lang == "tr" && missing:
		return "Kanıt kaydı yok: bu rapordaki hiçbir bilgi kanıt zinciriyle desteklenmiyor."
	case lang == "tr":
		return "Kanıt kaydı doğrulamadan geçemedi: kayıtların bütünlüğü ve sırası kanıtlanmış değildir."
	case missing:
		return "There is no evidence log: nothing in this report is backed by an evidence chain."
	}
	return "The evidence log failed verification: the integrity and order of its records are not established."
}

// assessorTR translates the fixed table labels and states of the package; field slugs that
// name file keys (owner, until, proof_seq, ...) stay as they are in both languages (spec 11 §5.4).
var assessorTR = map[string]string{
	"Area": "Alan", "Files": "Dosya", "Parsed": "Ayrıştırılan", "Hosts": "Uç nokta", "Probed": "Yoklanan", "Skipped": "Atlanan",
	"Skipped Path": "Atlanan yol", "Reason": "Neden", "Detail": "Ayrıntı",
	"Kind": "Tür", "Use": "Kullanım", "Quantum": "Kuantum durumu", "Classical": "Klasik durum", "Diversity": "Çeşitlilik", "State": "Durum",
	"Lane": "Şerit", "Count": "Sayı", "Event Type": "Olay türü",
	"Date": "Tarih", "Vendor": "Üretici", "Action": "İşlem", "Scope": "Kapsam", "Status": "Durum", "Provenance": "Kaynak düzeyi",
	"Repo": "Depo", "Confirmed host probed": "Onaylı ve yoklanan uç nokta", "Configured host, never probed": "Yapılandırılmış ama hiç yoklanmamış uç nokta",
	"Separation-of-duties flags": "Görevler ayrılığı uyarıları", "Override records": "Geçersiz kılma kayıtları",
	"no-expiry": "bitiş tarihi yok", "active": "etkin", "expired": "süresi doldu", "expiring-soon": "süresi yakında doluyor", "revoked": "geri alındı",
	"overdue": "gecikti",
}

// L returns the label in the report language.
func (v assessorView) L(label string) string {
	if v.IsTR {
		if t, ok := assessorTR[label]; ok {
			return t
		}
	}
	return safeText(label)
}

func sortedKV(m map[string]int) []kvRow {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]kvRow, 0, len(keys))
	for _, k := range keys {
		out = append(out, kvRow{Key: safeText(k), Value: strconv.Itoa(m[k])})
	}
	return out
}

func orderedLaneKV(m map[string]int) []kvRow {
	lanes := []risk.Lane{
		risk.LaneBrokenToday,
		risk.LaneOperationalDeadline,
		risk.LaneClassicalWeak,
		risk.LaneQuantumReadLater,
		risk.LaneClassicalWarned,
		risk.LaneQuantumForgeLater,
		risk.LaneDiversityAndPolicy,
		risk.LaneProfileOnly,
		risk.LaneTellUs,
		risk.LaneInventory,
	}
	out := make([]kvRow, 0, len(lanes))
	for _, l := range lanes {
		out = append(out, kvRow{Key: string(l), Value: strconv.Itoa(m[string(l)])})
	}
	return out
}

func renderAssessorMarkdown(v assessorView) []byte {
	var b strings.Builder
	s := v.Summary

	fmt.Fprintf(&b, "# %s — %s\n\n", v.Title, escMD(s.WorkspaceName))
	if v.IsTR {
		fmt.Fprintf(&b, "| Üst Bilgi | Değer |\n|---|---|\n")
		fmt.Fprintf(&b, "| Üretim zamanı | %s (değerlendirme saati: `%s`) |\n", escMD(s.GeneratedAt), escMD(s.AsOf))
		fmt.Fprintf(&b, "| Araç / Kurallar / Bilgi tabanı | Lockshift `%s` / kurallar `%s` / bilgi tabanı `%s` (yaş: %d gün) |\n",
			escMD(s.ToolVersion), escMD(s.RulesVersion), escMD(s.KBDate), s.KBAgeDays)
		fmt.Fprintf(&b, "| Aktif profil(ler) | `%s` |\n", escMD(s.ProfilesDisplay))
		fmt.Fprintf(&b, "| Kanıt zinciri özeti (head hash) | `%s` |\n", escMD(v.FullHeadHash))
		fmt.Fprintf(&b, "| Kanıt imzası | `%s` |\n", escMD(v.SigStatus))
		fmt.Fprintf(&b, "| Kapsam tam mı? | `%s` |\n", escMD(v.CoverageText))
		fmt.Fprintf(&b, "\n> **Birinci sayfa sorumluluk reddi:** %s\n", v.Disclaimer)
	} else {
		fmt.Fprintf(&b, "| Metadata | Value |\n|---|---|\n")
		fmt.Fprintf(&b, "| Generated at | %s (evaluation clock: `%s`) |\n", escMD(s.GeneratedAt), escMD(s.AsOf))
		fmt.Fprintf(&b, "| Tool / Rules / Knowledge base | Lockshift `%s` / rules `%s` / KB `%s` (age: %s) |\n",
			escMD(s.ToolVersion), escMD(s.RulesVersion), escMD(s.KBDate), count(s.KBAgeDays, "day", "days"))
		fmt.Fprintf(&b, "| Active profile(s) | `%s` |\n", escMD(s.ProfilesDisplay))
		fmt.Fprintf(&b, "| Evidence head hash | `%s` |\n", escMD(v.FullHeadHash))
		fmt.Fprintf(&b, "| Evidence signature | `%s` |\n", escMD(v.SigStatus))
		fmt.Fprintf(&b, "| Coverage complete? | `%s` |\n", escMD(v.CoverageText))
		fmt.Fprintf(&b, "\n> **Page-one disclaimer:** %s\n", v.Disclaimer)
	}
	writeBannersMD(&b, v.Banners)

	// Section 1: Scope and method
	if v.IsTR {
		fmt.Fprintf(&b, "\n## 1. Kapsam ve yöntem\n")
		fmt.Fprintf(&b, "- Kapsamdaki sistem sayısı: %d\n", s.SystemsTotal)
	} else {
		fmt.Fprintf(&b, "\n## 1. Scope and method\n")
		fmt.Fprintf(&b, "- Systems in scope: %d\n", s.SystemsTotal)
	}
	for _, r := range v.Repos {
		fmt.Fprintf(&b, "- %s: %s\n", v.L("Repo"), escMD(r))
	}
	for _, h := range v.ProbedHosts {
		fmt.Fprintf(&b, "- %s: %s\n", v.L("Confirmed host probed"), escMD(h))
	}
	for _, h := range v.UnprobedHosts {
		fmt.Fprintf(&b, "- **%s:** %s\n", v.L("Configured host, never probed"), escMD(h))
	}
	if v.IsTR {
		fmt.Fprintf(&b, "- **Kapsam dışı bırakılanlar:**\n")
	} else {
		fmt.Fprintf(&b, "- **Explicitly excluded:**\n")
	}
	for _, ex := range v.Exclusions {
		fmt.Fprintf(&b, "  - %s\n", escMD(ex))
	}

	// Section 2: Coverage and gaps
	if v.IsTR {
		fmt.Fprintf(&b, "\n## 2. Kapsam ve boşluklar (\"kapsanmadı\")\n")
		fmt.Fprintf(&b, "- Dosya: %d görüldü / %d ayrıştırıldı (%%%d) | Uç nokta: %d yapılandırıldı / %d yoklandı | Kapsanmayan: %d\n",
			s.FilesSeen, s.FilesParsed, s.CoveragePercent, s.HostsConfigured, s.HostsProbed, s.NotCoveredCount)
		fmt.Fprintf(&b, "- Çözülemeyen parametreler: bit=`%d`, eğri=`%d`, algoritma=`%d`, kullanım=`%d`\n",
			v.UnresolvedBits, v.UnresolvedCurve, v.UnresolvedAlg, v.UnresolvedUse)
		if s.AssetsTotal == 0 && !s.CoverageComplete {
			fmt.Fprintf(&b, "- **Uyarı:** Boş envanter güvenli anlamına gelmez; tarama eksiktir.\n")
		}
	} else {
		fmt.Fprintf(&b, "\n## 2. Coverage and gaps (\"not covered\")\n")
		fmt.Fprintf(&b, "- Files: %d seen / %d parsed (%d%%) | Hosts: %d configured / %d probed | Not covered: %d\n",
			s.FilesSeen, s.FilesParsed, s.CoveragePercent, s.HostsConfigured, s.HostsProbed, s.NotCoveredCount)
		fmt.Fprintf(&b, "- Unresolved parameters: bits=`%d`, curve=`%d`, algorithm=`%d`, use=`%d`\n",
			v.UnresolvedBits, v.UnresolvedCurve, v.UnresolvedAlg, v.UnresolvedUse)
		if s.AssetsTotal == 0 && !s.CoverageComplete {
			fmt.Fprintf(&b, "- **Warning:** An empty inventory does not mean a system is safe; the scan is incomplete.\n")
		}
	}
	if len(v.Areas) > 0 {
		fmt.Fprintf(&b, "\n| %s | %s | %s | %s | %s | %s |\n|---|---|---|---|---|---|\n", v.L("Area"), v.L("Files"), v.L("Parsed"), v.L("Hosts"), v.L("Probed"), v.L("Skipped"))
		for _, a := range v.Areas {
			fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %s |\n",
				escMD(a.Area), a.Files, a.Parsed, a.Hosts, a.Probed, escMD(a.SkipSummary))
		}
	}
	if len(v.NotLookedAt) > 0 {
		if v.IsTR {
			fmt.Fprintf(&b, "\n**Bakılmayan alanlar (`not_looked_at`):**\n")
		} else {
			fmt.Fprintf(&b, "\n**Not looked at (`not_looked_at`):**\n")
		}
		for _, nl := range v.NotLookedAt {
			fmt.Fprintf(&b, "- %s\n", escMD(nl))
		}
	}
	if len(v.Skipped) > 0 {
		fmt.Fprintf(&b, "\n| %s | %s | %s |\n|---|---|---|\n", v.L("Skipped Path"), v.L("Reason"), v.L("Detail"))
		for _, sk := range v.Skipped {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", escMD(sk.Path), escMD(sk.Why), escMD(sk.Detail))
		}
	}

	// Section 3: Inventory summary (identical counts to Management!)
	if v.IsTR {
		fmt.Fprintf(&b, "\n## 3. Envanter özeti\n")
		fmt.Fprintf(&b, "- Toplam bulgu: **%d** | Üretim: **%d** | Varsayılan (`assumed`): **%d** | `lattice-only`: **%d** | İstisna: **%d** | Bastırma: **%d**\n",
			s.AssetsTotal, s.ProdAssets, s.AssumedCount, s.LatticeOnlyCount, s.ExceptionsTotal, s.SuppressedCount)
		fmt.Fprintf(&b, "- Çelişkiler (`X-POSTURE-CONFLICT`): **%d** | `mlkem-512-discouraged`: **%d**\n",
			s.ConflictsCount, s.MLKEM512Count)
	} else {
		fmt.Fprintf(&b, "\n## 3. Inventory summary\n")
		fmt.Fprintf(&b, "- Total findings: **%d** | Production: **%d** | Assumed: **%d** | `lattice-only`: **%d** | Exceptions: **%d** | Suppressions: **%d**\n",
			s.AssetsTotal, s.ProdAssets, s.AssumedCount, s.LatticeOnlyCount, s.ExceptionsTotal, s.SuppressedCount)
		fmt.Fprintf(&b, "- Conflicts (`X-POSTURE-CONFLICT`): **%d** | `mlkem-512-discouraged`: **%d**\n",
			s.ConflictsCount, s.MLKEM512Count)
	}
	writeKVTable(&b, v.L("Kind"), v.L("Count"), v.ByKind)
	writeKVTable(&b, v.L("Use"), v.L("Count"), v.ByUse)
	writeKVTable(&b, v.L("Quantum"), v.L("Count"), v.ByQuantum)
	writeKVTable(&b, v.L("Classical"), v.L("Count"), v.ByClassical)
	writeKVTable(&b, v.L("Diversity"), v.L("Count"), v.ByDiversity)
	writeKVTable(&b, v.L("State"), v.L("Count"), v.ByState)

	// Section 4: Risk reasoning
	if v.IsTR {
		fmt.Fprintf(&b, "\n## 4. Risk gerekçesi (iki saat + sabit operasyonel tarihler)\n")
		fmt.Fprintf(&b, "- Profil planlama tarihi (kriptografik kırılma tahmini değil): `%s` | Aktif profil(ler): `%s`\n",
			escMD(s.ProfileDate), escMD(s.ProfilesDisplay))
		fmt.Fprintf(&b, "- Bugün kırık (`broken-today`): **%d** | Şimdi kaydet, sonra çöz (`now`/`next`): **%d** / **%d** | Sonra taklit et (`now`): **%d** | Herkese açık P-256 CA: **%d** | Varsayılan (`assumed`): **%d**\n",
			s.BrokenCount, s.ReadNowCount, s.ReadNextCount, s.ForgeNowCount, s.P256PublicCACount, s.AssumedCount)
	} else {
		fmt.Fprintf(&b, "\n## 4. Risk reasoning (two clocks + operational deadlines)\n")
		fmt.Fprintf(&b, "- Profile planning date (not a cryptographic breakthrough prediction): `%s` | Active profile(s): `%s`\n",
			escMD(s.ProfileDate), escMD(s.ProfilesDisplay))
		fmt.Fprintf(&b, "- Broken today (`broken-today`): **%d** | Read-later (`now`/`next`): **%d** / **%d** | Forge-later (`now`): **%d** | Public P-256 CA: **%d** | Assumed: **%d**\n",
			s.BrokenCount, s.ReadNowCount, s.ReadNextCount, s.ForgeNowCount, s.P256PublicCACount, s.AssumedCount)
	}
	for _, n := range v.ProfileNotes {
		fmt.Fprintf(&b, "- %s\n", escMD(n))
	}
	writeKVTable(&b, v.L("Lane"), v.L("Count"), v.ByLane)
	if len(v.Deadlines) > 0 {
		fmt.Fprintf(&b, "\n| %s | %s | %s | %s | %s | %s |\n|---|---|---|---|---|---|\n", v.L("Date"), v.L("Vendor"), v.L("Action"), v.L("Scope"), v.L("Status"), v.L("Provenance"))
		for _, d := range v.Deadlines {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
				escMD(d.Date), escMD(d.Vendor), escMD(d.Action), escMD(d.Scope), escMD(d.Status), escMD(d.Provenance))
		}
	}

	// Section 5: Profile change history
	if v.IsTR {
		fmt.Fprintf(&b, "\n## 5. Profil ve planlama tarihi değişiklik geçmişi (`AU-10`)\n")
	} else {
		fmt.Fprintf(&b, "\n## 5. Profile and planning-date change history (`AU-10`)\n")
	}
	if len(v.ProfileChanges) == 0 {
		if v.IsTR {
			fmt.Fprintf(&b, "- Kayıtlı profil değişikliği yok.\n")
		} else {
			fmt.Fprintf(&b, "- No profile changes recorded.\n")
		}
	} else {
		fmt.Fprintf(&b, "| seq | time | actor | old_profile | new_profile | reason |\n|---|---|---|---|---|---|\n")
		for _, pc := range v.ProfileChanges {
			fmt.Fprintf(&b, "| %d | %s | %s | %s | %s | %s |\n",
				pc.Seq, escMD(pc.Time), escMD(pc.Actor), escMD(pc.OldProfile), escMD(pc.NewProfile), escMD(pc.Reason))
		}
	}

	// Section 6: Migration plan and waves
	if v.IsTR {
		fmt.Fprintf(&b, "\n## 6. Geçiş planı ve dalgalar\n")
		fmt.Fprintf(&b, "- Toplam adım: **%d** | Doğrulanan (`proved`): **%d** | Prova edilen: **%d** | Uygulanan: **%d**\n",
			s.StepsTotal, s.ProvedSteps, s.RehearsedSteps, s.AppliedSteps)
	} else {
		fmt.Fprintf(&b, "\n## 6. Migration plan and waves\n")
		fmt.Fprintf(&b, "- Total steps: **%d** | Proved: **%d** | Rehearsed: **%d** | Applied: **%d**\n",
			s.StepsTotal, s.ProvedSteps, s.RehearsedSteps, s.AppliedSteps)
	}
	if len(v.Steps) > 0 {
		fmt.Fprintf(&b, "\n| id | title | recipe | wave | owner | due | state | rehearsal_verdict | proof_seq |\n|---|---|---|---|---|---|---|---|---|\n")
		for _, st := range v.Steps {
			fmt.Fprintf(&b, "| %s | %s | %s | %d | %s | %s | %s | %s | %s |\n",
				escMD(st.ID), escMD(st.Title), escMD(st.Recipe), st.Wave, escMD(st.Owner), escMD(st.Due), escMD(st.State), escMD(st.RehearsalVerdict), escMD(st.ProofSeq))
		}
	}
	if len(v.ApprovalFlags) > 0 {
		fmt.Fprintf(&b, "\n**%s:**\n\n| subject | system | tier | critical | reason |\n|---|---|---|---|---|\n", v.L("Separation-of-duties flags"))
		for _, f := range v.ApprovalFlags {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				escMD(f.Subject), escMD(f.System), escMD(f.Tier), escMD(f.Critical), escMD(f.Reason))
		}
	}
	if len(v.Overrides) > 0 {
		fmt.Fprintf(&b, "\n**%s:**\n\n| seq | time | actor | subject | gate_bypassed | second_actor | reason |\n|---|---|---|---|---|---|---|\n", v.L("Override records"))
		for _, ov := range v.Overrides {
			fmt.Fprintf(&b, "| %d | %s | %s | %s | %s | %s | %s |\n",
				ov.Seq, escMD(ov.Time), escMD(ov.Actor), escMD(ov.Subject), escMD(ov.GateBypassed), escMD(ov.SecondActor), escMD(ov.Reason))
		}
	}

	// Section 7: Exceptions & suppressions register
	if v.IsTR {
		fmt.Fprintf(&b, "\n## 7. İstisnalar ve kod içi bastırmalar sicili\n")
		fmt.Fprintf(&b, "- Resmî istisnalar (`.lockshift/exceptions.yaml`): **%d** (30 gün içinde dolan: **%d**, süresi dolmuş: **%d**)\n",
			s.ExceptionsTotal, s.ExceptionsExpiringSoon, s.ExceptionsExpired)
	} else {
		fmt.Fprintf(&b, "\n## 7. Exceptions and in-code suppressions register\n")
		fmt.Fprintf(&b, "- Formal exceptions (`.lockshift/exceptions.yaml`): **%d** (expiring within 30 days: **%d**, expired: **%d**)\n",
			s.ExceptionsTotal, s.ExceptionsExpiringSoon, s.ExceptionsExpired)
	}
	if len(v.Exceptions) > 0 {
		fmt.Fprintf(&b, "\n| id | asset_id | system | owner | rule_id | reason | compensating_control | approved_by | approved_at | until | self_approved | renewed_from | approval_ref | state |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
		for _, e := range v.Exceptions {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
				escMD(e.ID), escMD(e.AssetID), escMD(e.System), escMD(e.Owner), escMD(e.RuleID), escMD(e.Reason), escMD(e.CompensatingControl), escMD(e.ApprovedBy), escMD(e.ApprovedAt), escMD(e.Until), escMD(e.SelfApproved), escMD(e.RenewedFrom), escMD(e.ApprovalRef), escMD(e.State))
		}
	}
	if v.IsTR {
		fmt.Fprintf(&b, "\n- Kod içi bastırmalar (`lockshift:ignore`): **%d**\n", s.SuppressedCount)
	} else {
		fmt.Fprintf(&b, "\n- In-code suppressions (`lockshift:ignore`): **%d**\n", s.SuppressedCount)
	}
	if len(v.Suppressions) > 0 {
		fmt.Fprintf(&b, "\n| file | line | rule_id | reason | added_at | until | state |\n|---|---|---|---|---|---|---|\n")
		for _, sp := range v.Suppressions {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n",
				escMD(sp.File), escMD(sp.Line), escMD(sp.RuleID), escMD(sp.Reason), escMD(sp.AddedAt), escMD(sp.Until), escMD(sp.State))
		}
	}

	// Section 8: Vendor status register
	if v.IsTR {
		fmt.Fprintf(&b, "\n## 8. Tedarikçi durum sicili\n")
		fmt.Fprintf(&b, "- Toplam tedarikçi: **%d** | Yanıtı geciken: **%d**\n", s.VendorsTotal, s.VendorsOverdue)
	} else {
		fmt.Fprintf(&b, "\n## 8. Vendor status register\n")
		fmt.Fprintf(&b, "- Total vendors: **%d** | Overdue: **%d**\n", s.VendorsTotal, s.VendorsOverdue)
	}
	if len(v.Vendors) > 0 {
		fmt.Fprintf(&b, "\n| vendor | product | status | asked_at | due | answer | evidence_file | conflict |\n|---|---|---|---|---|---|---|---|\n")
		for _, vd := range v.Vendors {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n",
				escMD(vd.Vendor), escMD(vd.Product), escMD(vd.Status), escMD(vd.AskedAt), escMD(vd.Due), escMD(vd.Answer), escMD(vd.Evidence), escMD(vd.Conflict))
		}
	}

	// Section 9: Evidence index and integrity
	if v.IsTR {
		fmt.Fprintf(&b, "\n## 9. Kanıt dizini ve bütünlük\n")
		fmt.Fprintf(&b, "- Toplam kayıt: **%d** | Head hash: `%s` | Doğrulama: `%s` | Dış anahtar sabitleme: `%s` | Son imzalı git etiketi: `%s`\n",
			v.EvidenceTotal, escMD(v.FullHeadHash), escMD(v.VerifyText), escMD(v.KeyPinText), escMD(v.AnchorTag))
	} else {
		fmt.Fprintf(&b, "\n## 9. Evidence index and integrity\n")
		fmt.Fprintf(&b, "- Total entries: **%d** | Head hash: `%s` | Verification: `%s` | External key pin: `%s` | Latest signed git tag anchor: `%s`\n",
			v.EvidenceTotal, escMD(v.FullHeadHash), escMD(v.VerifyText), escMD(v.KeyPinText), escMD(v.AnchorTag))
	}
	if len(v.EvidenceCounts) > 0 {
		writeKVTable(&b, v.L("Event Type"), v.L("Count"), v.EvidenceCounts)
	}
	fmt.Fprintf(&b, "\n> *%s*\n", escMD(v.Caveat))

	return []byte(b.String())
}

func writeKVTable(b *strings.Builder, label, countLabel string, rows []kvRow) {
	if len(rows) == 0 {
		return
	}
	fmt.Fprintf(b, "\n| %s | %s |\n|---|---|\n", label, countLabel)
	for _, r := range rows {
		fmt.Fprintf(b, "| %s | %s |\n", escMD(r.Key), escMD(r.Value))
	}
}

var assessorHTMLTmpl = template.Must(template.New("assessor").Parse(`<!DOCTYPE html>
<html lang="{{.Lang}}">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{{.CSP}}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} — {{.Summary.WorkspaceName}}</title>
<style>
  @page { size: A4; margin: 12mm; }
  :root { color-scheme: light; --ink: #16202a; --muted: #52606d; --line: #d9e2ec; --bg: #ffffff; --panel: #f7fafc; --accent: #0f4c81; --warn-bg: #fff8e1; --warn-line: #d97706; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: var(--ink); background: var(--bg); line-height: 1.4; font-size: 12px; }
  main { max-width: 1020px; margin: 0 auto; padding: 20px 24px; }
  h1 { font-size: 20px; margin: 0 0 10px 0; color: var(--accent); border-bottom: 2px solid var(--accent); padding-bottom: 6px; }
  h2 { font-size: 14px; margin: 18px 0 6px 0; border-bottom: 1px solid var(--line); padding-bottom: 3px; color: var(--accent); }
  h3 { font-size: 12px; margin: 10px 0 4px 0; color: var(--ink); }
  table { width: 100%; border-collapse: collapse; margin: 6px 0 10px 0; font-size: 11px; }
  th, td { border: 1px solid var(--line); padding: 4px 6px; text-align: left; vertical-align: top; word-break: break-word; }
  th { background: var(--panel); font-weight: 600; }
  .notice { border-left: 4px solid var(--accent); background: var(--panel); padding: 8px 12px; margin: 10px 0; font-size: 12px; }
  .stale { border-left: 4px solid var(--warn-line); background: var(--warn-bg); padding: 8px 12px; margin: 10px 0; font-size: 12px; font-weight: 600; }
  .caveat { border-left: 4px solid #627d98; background: var(--panel); padding: 8px 12px; margin: 10px 0; font-style: italic; font-size: 11px; }
  .kv-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; background: #eef2f6; padding: 1px 4px; border-radius: 3px; }
  @media print { main { padding: 0; } table { break-inside: auto; } tr { break-inside: avoid; } h2 { break-after: avoid; } }
</style>
</head>
<body>
<main>
  <h1>{{.Title}} — {{.Summary.WorkspaceName}}</h1>
  <table>
    <tbody>
      {{if .IsTR}}
      <tr><th>Üretim zamanı</th><td>{{.Summary.GeneratedAt}} (değerlendirme saati: <code>{{.Summary.AsOf}}</code>)</td></tr>
      <tr><th>Araç / Kurallar / Bilgi tabanı</th><td>Lockshift <code>{{.Summary.ToolVersion}}</code> / kurallar <code>{{.Summary.RulesVersion}}</code> / bilgi tabanı <code>{{.Summary.KBDate}}</code> (yaş: {{.Summary.KBAgeDays}} gün)</td></tr>
      <tr><th>Aktif profil(ler)</th><td><code>{{.Summary.ProfilesDisplay}}</code></td></tr>
      <tr><th>Kanıt zinciri özeti (head hash)</th><td><code>{{.FullHeadHash}}</code></td></tr>
      <tr><th>Kanıt imzası</th><td><code>{{.SigStatus}}</code></td></tr>
      <tr><th>Kapsam tam mı?</th><td><code>{{.CoverageText}}</code></td></tr>
      {{else}}
      <tr><th>Generated at</th><td>{{.Summary.GeneratedAt}} (evaluation clock: <code>{{.Summary.AsOf}}</code>)</td></tr>
      <tr><th>Tool / Rules / Knowledge base</th><td>Lockshift <code>{{.Summary.ToolVersion}}</code> / rules <code>{{.Summary.RulesVersion}}</code> / KB <code>{{.Summary.KBDate}}</code> (age: {{.Summary.KBAgeDays}} {{if eq .Summary.KBAgeDays 1}}day{{else}}days{{end}})</td></tr>
      <tr><th>Active profile(s)</th><td><code>{{.Summary.ProfilesDisplay}}</code></td></tr>
      <tr><th>Evidence head hash</th><td><code>{{.FullHeadHash}}</code></td></tr>
      <tr><th>Evidence signature</th><td><code>{{.SigStatus}}</code></td></tr>
      <tr><th>Coverage complete?</th><td><code>{{.CoverageText}}</code></td></tr>
      {{end}}
    </tbody>
  </table>
  <div class="notice">
    {{if .IsTR}}<strong>Birinci sayfa sorumluluk reddi:</strong>{{else}}<strong>Page-one disclaimer:</strong>{{end}} {{.Disclaimer}}
  </div>
  {{range .Banners}}<div class="stale">{{.}}</div>{{end}}

  <h2>{{if .IsTR}}1. Kapsam ve yöntem{{else}}1. Scope and method{{end}}</h2>
  <ul>
    <li>{{if .IsTR}}Kapsamdaki sistem sayısı:{{else}}Systems in scope:{{end}} {{.Summary.SystemsTotal}}</li>
    {{range .Repos}}<li>{{$.L "Repo"}}: {{.}}</li>{{end}}
    {{range .ProbedHosts}}<li>{{$.L "Confirmed host probed"}}: {{.}}</li>{{end}}
    {{range .UnprobedHosts}}<li><strong>{{$.L "Configured host, never probed"}}:</strong> {{.}}</li>{{end}}
  </ul>
  <h3>{{if .IsTR}}Kapsam dışı bırakılanlar{{else}}Explicitly excluded{{end}}</h3>
  <ul>{{range .Exclusions}}<li>{{.}}</li>{{end}}</ul>

  <h2>{{if .IsTR}}2. Kapsam ve boşluklar ("kapsanmadı"){{else}}2. Coverage and gaps ("not covered"){{end}}</h2>
  <p>
    {{if .IsTR}}
    Dosya: {{.Summary.FilesSeen}} görüldü / {{.Summary.FilesParsed}} ayrıştırıldı (%{{.Summary.CoveragePercent}}) | Uç nokta: {{.Summary.HostsConfigured}} yapılandırıldı / {{.Summary.HostsProbed}} yoklandı | Kapsanmayan: {{.Summary.NotCoveredCount}}
    {{else}}
    Files: {{.Summary.FilesSeen}} seen / {{.Summary.FilesParsed}} parsed ({{.Summary.CoveragePercent}}%) | Hosts: {{.Summary.HostsConfigured}} configured / {{.Summary.HostsProbed}} probed | Not covered: {{.Summary.NotCoveredCount}}
    {{end}}
  </p>
  <p>
    {{if .IsTR}}Çözülemeyen parametreler:{{else}}Unresolved parameters:{{end}}
    {{if .IsTR}}bit=<code>{{.UnresolvedBits}}</code>, eğri=<code>{{.UnresolvedCurve}}</code>, algoritma=<code>{{.UnresolvedAlg}}</code>, kullanım=<code>{{.UnresolvedUse}}</code>{{else}}bits=<code>{{.UnresolvedBits}}</code>, curve=<code>{{.UnresolvedCurve}}</code>, algorithm=<code>{{.UnresolvedAlg}}</code>, use=<code>{{.UnresolvedUse}}</code>{{end}}
  </p>
  {{if and (eq .Summary.AssetsTotal 0) (not .Summary.CoverageComplete)}}
  <div class="stale">{{if .IsTR}}Uyarı: Boş envanter güvenli anlamına gelmez; tarama eksiktir.{{else}}Warning: An empty inventory does not mean a system is safe; the scan is incomplete.{{end}}</div>
  {{end}}
  {{if .Areas}}
  <table>
    <thead><tr><th>{{$.L "Area"}}</th><th>{{$.L "Files"}}</th><th>{{$.L "Parsed"}}</th><th>{{$.L "Hosts"}}</th><th>{{$.L "Probed"}}</th><th>{{$.L "Skipped"}}</th></tr></thead>
    <tbody>{{range .Areas}}<tr><td>{{.Area}}</td><td>{{.Files}}</td><td>{{.Parsed}}</td><td>{{.Hosts}}</td><td>{{.Probed}}</td><td>{{.SkipSummary}}</td></tr>{{end}}</tbody>
  </table>
  {{end}}
  {{if .NotLookedAt}}
  <h3>{{if .IsTR}}Bakılmayan alanlar (not_looked_at){{else}}Not looked at (not_looked_at){{end}}</h3>
  <ul>{{range .NotLookedAt}}<li>{{.}}</li>{{end}}</ul>
  {{end}}
  {{if .Skipped}}
  <table>
    <thead><tr><th>{{$.L "Skipped Path"}}</th><th>{{$.L "Reason"}}</th><th>{{$.L "Detail"}}</th></tr></thead>
    <tbody>{{range .Skipped}}<tr><td>{{.Path}}</td><td>{{.Why}}</td><td>{{.Detail}}</td></tr>{{end}}</tbody>
  </table>
  {{end}}

  <h2>{{if .IsTR}}3. Envanter özeti{{else}}3. Inventory summary{{end}}</h2>
  <p>
    {{if .IsTR}}
    Toplam bulgu: <strong>{{.Summary.AssetsTotal}}</strong> | Üretim: <strong>{{.Summary.ProdAssets}}</strong> | Varsayılan (assumed): <strong>{{.Summary.AssumedCount}}</strong> | <code>lattice-only</code>: <strong>{{.Summary.LatticeOnlyCount}}</strong> | İstisna: <strong>{{.Summary.ExceptionsTotal}}</strong> | Bastırma: <strong>{{.Summary.SuppressedCount}}</strong> | Çelişki (<code>X-POSTURE-CONFLICT</code>): <strong>{{.Summary.ConflictsCount}}</strong> | <code>mlkem-512-discouraged</code>: <strong>{{.Summary.MLKEM512Count}}</strong>
    {{else}}
    Total findings: <strong>{{.Summary.AssetsTotal}}</strong> | Production: <strong>{{.Summary.ProdAssets}}</strong> | Assumed: <strong>{{.Summary.AssumedCount}}</strong> | <code>lattice-only</code>: <strong>{{.Summary.LatticeOnlyCount}}</strong> | Exceptions: <strong>{{.Summary.ExceptionsTotal}}</strong> | Suppressions: <strong>{{.Summary.SuppressedCount}}</strong> | Conflicts (<code>X-POSTURE-CONFLICT</code>): <strong>{{.Summary.ConflictsCount}}</strong> | <code>mlkem-512-discouraged</code>: <strong>{{.Summary.MLKEM512Count}}</strong>
    {{end}}
  </p>
  <div class="kv-grid">
    {{if .ByKind}}<table><thead><tr><th>{{$.L "Kind"}}</th><th>{{$.L "Count"}}</th></tr></thead><tbody>{{range .ByKind}}<tr><td>{{.Key}}</td><td>{{.Value}}</td></tr>{{end}}</tbody></table>{{end}}
    {{if .ByUse}}<table><thead><tr><th>{{$.L "Use"}}</th><th>{{$.L "Count"}}</th></tr></thead><tbody>{{range .ByUse}}<tr><td>{{.Key}}</td><td>{{.Value}}</td></tr>{{end}}</tbody></table>{{end}}
    {{if .ByQuantum}}<table><thead><tr><th>{{$.L "Quantum"}}</th><th>{{$.L "Count"}}</th></tr></thead><tbody>{{range .ByQuantum}}<tr><td>{{.Key}}</td><td>{{.Value}}</td></tr>{{end}}</tbody></table>{{end}}
    {{if .ByClassical}}<table><thead><tr><th>{{$.L "Classical"}}</th><th>{{$.L "Count"}}</th></tr></thead><tbody>{{range .ByClassical}}<tr><td>{{.Key}}</td><td>{{.Value}}</td></tr>{{end}}</tbody></table>{{end}}
    {{if .ByDiversity}}<table><thead><tr><th>{{$.L "Diversity"}}</th><th>{{$.L "Count"}}</th></tr></thead><tbody>{{range .ByDiversity}}<tr><td>{{.Key}}</td><td>{{.Value}}</td></tr>{{end}}</tbody></table>{{end}}
    {{if .ByState}}<table><thead><tr><th>{{$.L "State"}}</th><th>{{$.L "Count"}}</th></tr></thead><tbody>{{range .ByState}}<tr><td>{{.Key}}</td><td>{{.Value}}</td></tr>{{end}}</tbody></table>{{end}}
  </div>

  <h2>{{if .IsTR}}4. Risk gerekçesi (iki saat + sabit operasyonel tarihler){{else}}4. Risk reasoning (two clocks + operational deadlines){{end}}</h2>
  <p>
    {{if .IsTR}}
    Profil planlama tarihi (kriptografik kırılma tahmini değil): <code>{{.Summary.ProfileDate}}</code> | Bugün kırık: <strong>{{.Summary.BrokenCount}}</strong> | Şimdi kaydet, sonra çöz (now/next): <strong>{{.Summary.ReadNowCount}}</strong> / <strong>{{.Summary.ReadNextCount}}</strong> | Sonra taklit et (now): <strong>{{.Summary.ForgeNowCount}}</strong> | Herkese açık P-256 CA: <strong>{{.Summary.P256PublicCACount}}</strong> | Varsayılan: <strong>{{.AssumedCount}}</strong>
    {{else}}
    Profile planning date (not a cryptographic breakthrough prediction): <code>{{.Summary.ProfileDate}}</code> | Broken today: <strong>{{.Summary.BrokenCount}}</strong> | Read-later (now/next): <strong>{{.Summary.ReadNowCount}}</strong> / <strong>{{.Summary.ReadNextCount}}</strong> | Forge-later (now): <strong>{{.Summary.ForgeNowCount}}</strong> | Public P-256 CA: <strong>{{.Summary.P256PublicCACount}}</strong> | Assumed: <strong>{{.AssumedCount}}</strong>
    {{end}}
  </p>
  {{if .ProfileNotes}}<ul>{{range .ProfileNotes}}<li>{{.}}</li>{{end}}</ul>{{end}}
  <table>
    <thead><tr><th>{{$.L "Lane"}}</th><th>{{$.L "Count"}}</th></tr></thead>
    <tbody>{{range .ByLane}}<tr><td>{{.Key}}</td><td>{{.Value}}</td></tr>{{end}}</tbody>
  </table>
  {{if .Deadlines}}
  <table>
    <thead><tr><th>{{$.L "Date"}}</th><th>{{$.L "Vendor"}}</th><th>{{$.L "Action"}}</th><th>{{$.L "Scope"}}</th><th>{{$.L "Status"}}</th><th>{{$.L "Provenance"}}</th></tr></thead>
    <tbody>{{range .Deadlines}}<tr><td>{{.Date}}</td><td>{{.Vendor}}</td><td>{{.Action}}</td><td>{{.Scope}}</td><td>{{.Status}}</td><td>{{.Provenance}}</td></tr>{{end}}</tbody>
  </table>
  {{end}}

  <h2>{{if .IsTR}}5. Profil ve planlama tarihi değişiklik geçmişi (AU-10){{else}}5. Profile and planning-date change history (AU-10){{end}}</h2>
  {{if .ProfileChanges}}
  <table>
    <thead><tr><th>seq</th><th>time</th><th>actor</th><th>old_profile</th><th>new_profile</th><th>reason</th></tr></thead>
    <tbody>{{range .ProfileChanges}}<tr><td>{{.Seq}}</td><td>{{.Time}}</td><td>{{.Actor}}</td><td>{{.OldProfile}}</td><td>{{.NewProfile}}</td><td>{{.Reason}}</td></tr>{{end}}</tbody>
  </table>
  {{else}}<p>{{if .IsTR}}Kayıtlı profil değişikliği yok.{{else}}No profile changes recorded.{{end}}</p>{{end}}

  <h2>{{if .IsTR}}6. Geçiş planı ve dalgalar{{else}}6. Migration plan and waves{{end}}</h2>
  <p>
    {{if .IsTR}}Toplam adım: <strong>{{.Summary.StepsTotal}}</strong> | Doğrulanan: <strong>{{.Summary.ProvedSteps}}</strong> | Prova edilen: <strong>{{.Summary.RehearsedSteps}}</strong> | Uygulanan: <strong>{{.Summary.AppliedSteps}}</strong>
    {{else}}Total steps: <strong>{{.Summary.StepsTotal}}</strong> | Proved: <strong>{{.Summary.ProvedSteps}}</strong> | Rehearsed: <strong>{{.Summary.RehearsedSteps}}</strong> | Applied: <strong>{{.Summary.AppliedSteps}}</strong>{{end}}
  </p>
  {{if .Steps}}
  <table>
    <thead><tr><th>id</th><th>title</th><th>recipe</th><th>wave</th><th>owner</th><th>due</th><th>state</th><th>rehearsal_verdict</th><th>proof_seq</th></tr></thead>
    <tbody>{{range .Steps}}<tr><td>{{.ID}}</td><td>{{.Title}}</td><td>{{.Recipe}}</td><td>{{.Wave}}</td><td>{{.Owner}}</td><td>{{.Due}}</td><td>{{.State}}</td><td>{{.RehearsalVerdict}}</td><td>{{.ProofSeq}}</td></tr>{{end}}</tbody>
  </table>
  {{end}}
  {{if .ApprovalFlags}}
  <h3>{{$.L "Separation-of-duties flags"}}</h3>
  <table>
    <thead><tr><th>subject</th><th>system</th><th>tier</th><th>critical</th><th>reason</th></tr></thead>
    <tbody>{{range .ApprovalFlags}}<tr><td>{{.Subject}}</td><td>{{.System}}</td><td>{{.Tier}}</td><td>{{.Critical}}</td><td>{{.Reason}}</td></tr>{{end}}</tbody>
  </table>
  {{end}}
  {{if .Overrides}}
  <h3>{{$.L "Override records"}}</h3>
  <table>
    <thead><tr><th>seq</th><th>time</th><th>actor</th><th>subject</th><th>gate_bypassed</th><th>second_actor</th><th>reason</th></tr></thead>
    <tbody>{{range .Overrides}}<tr><td>{{.Seq}}</td><td>{{.Time}}</td><td>{{.Actor}}</td><td>{{.Subject}}</td><td>{{.GateBypassed}}</td><td>{{.SecondActor}}</td><td>{{.Reason}}</td></tr>{{end}}</tbody>
  </table>
  {{end}}

  <h2>{{if .IsTR}}7. İstisnalar ve kod içi bastırmalar sicili{{else}}7. Exceptions and in-code suppressions register{{end}}</h2>
  <p>{{if .IsTR}}Resmî istisnalar:{{else}}Formal exceptions:{{end}} <strong>{{.Summary.ExceptionsTotal}}</strong> ({{if .IsTR}}30 gün içinde dolan:{{else}}expiring within 30 days:{{end}} <strong>{{.Summary.ExceptionsExpiringSoon}}</strong>, {{if .IsTR}}süresi dolmuş:{{else}}expired:{{end}} <strong>{{.Summary.ExceptionsExpired}}</strong>)</p>
  {{if .Exceptions}}
  <table>
    <thead><tr><th>id</th><th>asset_id</th><th>system</th><th>owner</th><th>rule_id</th><th>reason</th><th>compensating_control</th><th>approved_by</th><th>approved_at</th><th>until</th><th>self_approved</th><th>renewed_from</th><th>approval_ref</th><th>state</th></tr></thead>
    <tbody>{{range .Exceptions}}<tr><td>{{.ID}}</td><td>{{.AssetID}}</td><td>{{.System}}</td><td>{{.Owner}}</td><td>{{.RuleID}}</td><td>{{.Reason}}</td><td>{{.CompensatingControl}}</td><td>{{.ApprovedBy}}</td><td>{{.ApprovedAt}}</td><td>{{.Until}}</td><td>{{.SelfApproved}}</td><td>{{.RenewedFrom}}</td><td>{{.ApprovalRef}}</td><td>{{.State}}</td></tr>{{end}}</tbody>
  </table>
  {{end}}
  <p>{{if .IsTR}}Kod içi bastırmalar (lockshift:ignore):{{else}}In-code suppressions (lockshift:ignore):{{end}} <strong>{{.Summary.SuppressedCount}}</strong></p>
  {{if .Suppressions}}
  <table>
    <thead><tr><th>file</th><th>line</th><th>rule_id</th><th>reason</th><th>added_at</th><th>until</th><th>state</th></tr></thead>
    <tbody>{{range .Suppressions}}<tr><td>{{.File}}</td><td>{{.Line}}</td><td>{{.RuleID}}</td><td>{{.Reason}}</td><td>{{.AddedAt}}</td><td>{{.Until}}</td><td>{{.State}}</td></tr>{{end}}</tbody>
  </table>
  {{end}}

  <h2>{{if .IsTR}}8. Tedarikçi durum sicili{{else}}8. Vendor status register{{end}}</h2>
  <p>{{if .IsTR}}Toplam tedarikçi:{{else}}Total vendors:{{end}} <strong>{{.Summary.VendorsTotal}}</strong> | {{if .IsTR}}Yanıtı geciken:{{else}}Overdue:{{end}} <strong>{{.Summary.VendorsOverdue}}</strong></p>
  {{if .Vendors}}
  <table>
    <thead><tr><th>vendor</th><th>product</th><th>status</th><th>asked_at</th><th>due</th><th>answer</th><th>evidence_file</th><th>conflict</th></tr></thead>
    <tbody>{{range .Vendors}}<tr><td>{{.Vendor}}</td><td>{{.Product}}</td><td>{{.Status}}</td><td>{{.AskedAt}}</td><td>{{.Due}}</td><td>{{.Answer}}</td><td>{{.Evidence}}</td><td>{{.Conflict}}</td></tr>{{end}}</tbody>
  </table>
  {{end}}

  <h2>{{if .IsTR}}9. Kanıt dizini ve bütünlük{{else}}9. Evidence index and integrity{{end}}</h2>
  <p>
    {{if .IsTR}}Toplam kayıt:{{else}}Total entries:{{end}} <strong>{{.EvidenceTotal}}</strong> |
    Head hash: <code>{{.FullHeadHash}}</code> |
    {{if .IsTR}}Doğrulama:{{else}}Verification:{{end}} <code>{{.VerifyText}}</code> |
    {{if .IsTR}}Dış anahtar sabitleme:{{else}}External key pin:{{end}} <code>{{.KeyPinText}}</code> |
    {{if .IsTR}}Son imzalı git etiketi:{{else}}Latest signed git tag anchor:{{end}} <code>{{.AnchorTag}}</code>
  </p>
  {{if .EvidenceCounts}}
  <table>
    <thead><tr><th>{{$.L "Event Type"}}</th><th>{{$.L "Count"}}</th></tr></thead>
    <tbody>{{range .EvidenceCounts}}<tr><td>{{.Key}}</td><td>{{.Value}}</td></tr>{{end}}</tbody>
  </table>
  {{end}}
  <div class="caveat">{{.Caveat}}</div>
</main>
</body>
</html>
`))

func renderAssessorHTML(v assessorView) ([]byte, error) {
	var buf bytes.Buffer
	if err := assessorHTMLTmpl.Execute(&buf, v); err != nil {
		return nil, fmt.Errorf("render assessor html: %w", err)
	}
	return buf.Bytes(), nil
}
