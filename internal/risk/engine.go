package risk

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
)

var errMissingClock = errors.New("risk: injected Clock or AsOf (YYYY-MM-DD) is required; engine never calls time.Now()")

const (
	daysPerYear = 365.25

	disclaimerEN = "Lockshift is a planning and technical tracking tool — NOT a formal audit, accreditation, certification, or legal advice. Regulatory profiles do not establish legal compliance. Planning dates are profile targets, not predicted Q-days."
	disclaimerTR = "Lockshift bir planlama ve teknik takip aracıdır; resmî bir güvenlik denetimi, akreditasyon, sertifikasyon veya hukuki görüş değildir. Düzenleyici profiller hukuki uyumu kanıtlamaz. Planlama tarihleri profil hedefidir, Q-day tahmini değildir."

	stopgapEN = "Stopgap only — does nothing against harvest-now-decrypt-later."
	stopgapTR = "Yalnızca geçici tedbirdir — şimdi-kaydet-sonra-çöz riskine karşı koruma sağlamaz."

	privatePKINoteEN = "browser P-256 CA deadlines do not cover private PKI"
	privatePKINoteTR = "tarayıcı P-256 sertifika otoritesi (CA) son tarihleri özel PKI zincirlerini kapsamaz"

	hybridWarnedBadge = "hybrid-classical-component: warned (X25519)"
	mlkem512BanFlag   = "mlkem-512-discouraged"
	latticeOnlyFlag   = "lattice-only"
	needsParamsFlag   = "needs-params"
	hybridPureFlag    = "profile-conflict: hybrid-vs-pure"
)

var (
	durationRe = regexp.MustCompile(`(?i)^\s*(\d+(?:[.,]\d+)?)\s*\+?\s*(y|yr|yrs|year|years|yıl|yil|sene|m|mo|mos|month|months|ay|w|wk|week|weeks|hafta|d|day|days|gün|gun|h|hr|hrs|hour|hours|saat)?\s*$`)
	foreverRe  = regexp.MustCompile(`(?i)^\s*(forever|permanent|permanently|indefinite|indefinitely|unlimited|süresiz|sonsuz|kalıcı|sınırsız)\s*$`)

	// ES256 is a JWT signature on P-256; the same letters end AES256, which is no curve.
	es256Re = regexp.MustCompile(`(?:^|[^A-Z])ES256`)
)

const foreverYears = 100

// Evaluate computes the deterministic, non-blended risk report for inv under ws and kdb.
// It never calls time.Now() and never recommends ML-KEM-512 by default.
func Evaluate(inv *model.Inventory, ws *model.Workspace, kdb *kb.DB, opts Options) (*Report, error) {
	if inv == nil {
		return nil, errors.New("risk: nil inventory")
	}
	if kdb == nil {
		var err error
		kdb, err = kb.Default()
		if err != nil {
			return nil, fmt.Errorf("risk: load default kb: %w", err)
		}
	}
	today, err := resolveClockDate(opts)
	if err != nil {
		return nil, err
	}

	// Build workspace lookup maps.
	systems := make(map[string]model.System)
	dataClasses := make(map[string]model.DataClass)
	useAnswers := make(map[string]model.UseAnswer)
	blastRadius := make(map[string]int)
	if ws != nil {
		for _, s := range ws.Systems {
			systems[s.ID] = s
			for _, dep := range s.DependsOn {
				blastRadius[dep]++
			}
		}
		for _, dc := range ws.DataClasses {
			dataClasses[dc.ID] = dc
		}
		for _, ua := range ws.UseAnswers {
			useAnswers[ua.AssetID] = ua
		}
	}

	// Resolve active profiles (strictest deadline wins; advisory profiles must pair with planning profile).
	activeProfiles, pairedDefault, profileNotes, err := resolveProfiles(opts, ws, kdb)
	if err != nil {
		return nil, err
	}
	hasHybridProfile, hasPureProfile := detectHybridPureConflict(activeProfiles)
	hybridPureConflict := hasHybridProfile && hasPureProfile

	if ch := opts.CustomHorizons; ch != nil {
		for _, q := range []string{ch.QECC256, ch.QRSA2048, ch.QECC384, ch.QRSA3072, ch.QOther} {
			if _, err := time.Parse("2006-01-02", q); q != "" && err != nil {
				return nil, fmt.Errorf("risk: custom planning date %q is not a date (YYYY-MM-DD)", q)
			}
		}
	}

	// KB freshness check (45-day limit).
	fresh := kdb.FreshnessCheck(today)
	rep := &Report{
		SchemaVersion:      model.SchemaVersion,
		WorkspaceID:        inv.WorkspaceID,
		AsOf:               today.Format("2006-01-02"),
		KBCheckedDate:      fresh.CheckedDate,
		KBAgeDays:          fresh.AgeDays,
		KBStale:            fresh.Stale,
		PairedDefaultAdded: pairedDefault,
		ProfileNotes:       profileNotes,
		LaneCounts:         make(map[Lane]int),
		DisclaimerEN:       disclaimerEN,
		DisclaimerTR:       disclaimerTR,
	}
	if ws != nil {
		rep.WorkspaceName = ws.Workspace.Name
	}
	for _, p := range activeProfiles {
		rep.Profiles = append(rep.Profiles, p.ID)
	}
	if fresh.Stale {
		rep.KBWarningEN = fmt.Sprintf(
			"KB freshness warning: Shipped knowledge-base data is %d days old (last checked %s). NIST announced a revised deprecation timeline on 3 Dec 2026 without dates, and the Dec 2026 ECC-256 question remains open. Verify deadlines against official sources before committing budgets.",
			fresh.AgeDays, fresh.CheckedDate,
		)
		rep.KBWarningTR = fmt.Sprintf(
			"Bilgi tabanı güncellik uyarısı: Gömülü bilgi tabanı verileri %d günlüktür (son kontrol: %s). NIST 3 Aralık 2026'da tarihsiz yeni bir kullanım dışı bırakma takvimi duyurdu ve Aralık 2026 ECC-256 sorusu açık kalmaya devam ediyor. Bütçe taahhüdü öncesi son tarihleri resmî kaynaklardan doğrulayın.",
			fresh.AgeDays, fresh.CheckedDate,
		)
	}

	// Build operational P-256 CA browser deadline summary from KB.
	rep.Deadlines = buildDeadlineRefs(kdb, today)

	// Evaluate every asset.
	for _, asset := range inv.Assets {
		if !opts.IncludeAllScope && asset.Scope != "" && asset.Scope != model.ScopeProd {
			continue
		}
		if asset.State == model.StateGone || asset.State == model.StateSuppressed {
			continue
		}
		sys, hasSys := systems[asset.System]
		item := evaluateAsset(asset, sys, hasSys, dataClasses, useAnswers, blastRadius[asset.System], activeProfiles, opts.CustomHorizons, rep.Deadlines, hybridPureConflict, today)
		rep.Items = append(rep.Items, item)
		rep.Questions = append(rep.Questions, item.Questions...)
	}

	// Strict deterministic total-order sort.
	SortItems(rep.Items)

	// Deterministic question ordering.
	sort.Slice(rep.Questions, func(i, j int) bool {
		if rep.Questions[i].AssetID != rep.Questions[j].AssetID {
			return rep.Questions[i].AssetID < rep.Questions[j].AssetID
		}
		return rep.Questions[i].Field < rep.Questions[j].Field
	})

	for _, it := range rep.Items {
		rep.LaneCounts[it.Lane]++
	}
	return rep, nil
}

func resolveProfiles(opts Options, ws *model.Workspace, kdb *kb.DB) ([]kb.ProfileEntry, bool, []string, error) {
	var ids []string
	var notes []string
	pairedDefault := false

	if len(opts.Profiles) > 0 {
		ids = append(ids, opts.Profiles...)
	} else if ws != nil && len(ws.Workspace.Profiles) > 0 {
		ids = append(ids, ws.Workspace.Profiles...)
	} else {
		ids = []string{"baseline-nist"}
		notes = append(notes, "profile: baseline-nist (default — confirm with security lead)")
	}

	seen := make(map[string]bool)
	var profiles []kb.ProfileEntry
	hasPlanning := false
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" || seen[strings.ToLower(id)] {
			continue
		}
		seen[strings.ToLower(id)] = true
		p, ok := kdb.Profile(id)
		if !ok {
			return nil, false, nil, fmt.Errorf("risk: unknown profile %q", id)
		}
		profiles = append(profiles, p)
		if p.PlanningYearKEX != nil || p.PlanningYearSig != nil {
			hasPlanning = true
		}
		if p.ID == "tr-advisory" || p.RequiresPairedPlanningProfile {
			notes = append(notes, fmt.Sprintf("%s: no official text found (resmî metin bulunamadı) for a binding migration deadline; advisory only", p.ID))
		}
	}

	// Sort profiles deterministically by ID.
	sort.Slice(profiles, func(i, j int) bool { return profiles[i].ID < profiles[j].ID })

	if !hasPlanning {
		base, ok := kdb.Profile("baseline-nist")
		if !ok {
			return nil, false, nil, errors.New("risk: baseline-nist profile missing from KB")
		}
		profiles = append(profiles, base)
		pairedDefault = true
		notes = append(notes, "advisory profile has null planning years; paired automatically with baseline-nist (2030/2035)")
		sort.Slice(profiles, func(i, j int) bool { return profiles[i].ID < profiles[j].ID })
	}

	return profiles, pairedDefault, notes, nil
}

func detectHybridPureConflict(profiles []kb.ProfileEntry) (hasHybrid, hasPure bool) {
	for _, p := range profiles {
		switch strings.ToLower(p.HybridStance) {
		case "preferred", "required":
			hasHybrid = true
		case "pure-only":
			hasPure = true
		}
	}
	return hasHybrid, hasPure
}

func buildDeadlineRefs(kdb *kb.DB, today time.Time) []DeadlineRef {
	raw := kdb.OperationalDeadlines("p256-ca-distrust")
	out := make([]DeadlineRef, 0, len(raw))
	for _, d := range raw {
		t, err := time.Parse("2006-01-02", d.Date)
		if err != nil {
			continue
		}
		days := int(math.Round(t.UTC().Sub(today).Hours() / 24.0))
		status := "upcoming"
		if days <= 0 {
			status = "in-effect"
		}
		prov := "secondary"
		srcURL := ""
		for _, s := range d.Sources {
			if srcURL == "" {
				srcURL = s.URL
			}
			if s.Confidence == kb.ConfOfficial {
				prov = "official"
			}
		}
		out = append(out, DeadlineRef{
			ID:            d.ID,
			Date:          d.Date,
			Vendor:        d.Vendor,
			Action:        d.Action,
			Effect:        d.Effect,
			Scope:         d.Scope,
			Status:        status,
			DaysRemaining: days,
			Provenance:    prov,
			SourceURL:     srcURL,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date < out[j].Date
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func evaluateAsset(
	a model.Asset,
	sys model.System,
	hasSys bool,
	dataClasses map[string]model.DataClass,
	useAnswers map[string]model.UseAnswer,
	blastRadius int,
	profiles []kb.ProfileEntry,
	custom *CustomHorizons,
	allDeadlines []DeadlineRef,
	hybridPureConflict bool,
	today time.Time,
) Item {
	use := a.Use
	if ua, ok := useAnswers[a.ID]; ok && ua.Use != "" {
		use = ua.Use
	}
	if use == "" {
		use = model.UseUnknown
	}

	item := Item{
		AssetID:          a.ID,
		System:           a.System,
		Kind:             a.Kind,
		Use:              use,
		Role:             a.Role,
		Scope:            a.Scope,
		Algorithm:        a.Algorithm,
		Quantum:          a.Quantum,
		Classical:        a.Classical,
		Posture:          a.Posture,
		Diversity:        a.Diversity,
		State:            a.State,
		BlastRadius:      blastRadius,
		Flags:            append([]string(nil), a.Flags...),
		LocatorCanonical: a.Locator.Canonical,
		LocatorFile:      a.Locator.File,
		LocatorLine:      a.Locator.Line,
	}

	// Collect rule IDs from sources.
	ruleSeen := make(map[string]bool)
	for _, sr := range a.Sources {
		if sr.RuleID != "" && !ruleSeen[sr.RuleID] {
			ruleSeen[sr.RuleID] = true
			item.RuleIDs = append(item.RuleIDs, sr.RuleID)
		}
	}
	sort.Strings(item.RuleIDs)

	// Exposure and tier with conservative fallbacks (spec/07-risk.md §6).
	if hasSys && sys.Exposure != "" {
		item.Exposure = normalizeExposure(sys.Exposure)
	} else {
		item.Exposure = "internet"
		item.Assumed = true
		item.AssumedFields = append(item.AssumedFields, "exposure=internet")
	}
	if hasSys && sys.Tier != "" {
		item.Tier = normalizeTier(sys.Tier)
	} else {
		item.Tier = "important"
		item.Assumed = true
		item.AssumedFields = append(item.AssumedFields, "tier=important")
	}
	if extExp := extString(a.Extensions, "lockshift:exposure"); extExp != "" {
		item.Exposure = normalizeExposure(extExp)
	}
	if extTier := extString(a.Extensions, "lockshift:tier"); extTier != "" {
		item.Tier = normalizeTier(extTier)
	}

	// Determine effort / ease for tie-breaking.
	item.Effort = inferEffort(a, item.RuleIDs)

	// Check unresolved parameters (never fabricate RSA-1024 or P-256).
	isUnresolved := strings.HasPrefix(a.Algorithm.Params, "unresolved")
	if isUnresolved {
		addFlag(&item, needsParamsFlag)
		item.Questions = append(item.Questions, Question{
			AssetID:    a.ID,
			System:     a.System,
			Field:      "params",
			QuestionEN: fmt.Sprintf("What are the exact key size/curve parameters for %s (%s)? Currently %s.", a.Algorithm.Family, a.Locator.Canonical, a.Algorithm.Params),
			QuestionTR: fmt.Sprintf("%s (%s) için kesin anahtar boyutu/eğri parametreleri nedir? Şu anki durum: %s.", a.Algorithm.Family, a.Locator.Canonical, a.Algorithm.Params),
		})
	}

	// Posture conflict flag.
	if a.Conflict != nil && *a.Conflict != "" {
		addFlag(&item, *a.Conflict)
	}

	// Classify classical standing strictly (spec/07-risk.md §2).
	isHybridX25519 := isX25519Hybrid(a.Algorithm)
	classical := classifyClassical(a, item.RuleIDs)
	item.Classical = classical

	// Secondary badge for active hybrid X25519MLKEM768 (keeps it OUT of classical-warned action lane).
	if isHybridX25519 {
		addBadge(&item, hybridWarnedBadge)
	}

	// ML-KEM-512 ban (never recommend ML-KEM-512; flag deployed usage).
	isMLKEM512 := isMLKEM512Asset(a.Algorithm)
	if isMLKEM512 {
		addFlag(&item, mlkem512BanFlag)
	}

	// Lattice-only diversity risk item.
	isLatticeOnly := a.Diversity == model.DiversityLatticeOnly || isPureLatticeAsset(a.Algorithm)
	if isLatticeOnly {
		addFlag(&item, latticeOnlyFlag)
	}

	// Determine family key for Q_family lookups (never collapse ECC-256 and RSA-2048).
	famKey := algorithmFamilyKey(a.Algorithm)
	item.FamilyKey = famKey

	// Determine PKI scope (public-pki vs private-pki vs unknown) for P-256 CA browser deadlines.
	pkiScope := resolvePKIScope(a)
	isP256CA := isP256CAAsset(a, item.RuleIDs)

	// Check if symmetric / hash / password hash (never quantum-broken findings; profile-only if floor exceeded).
	if isSymmetricOrHash(a) {
		matching := checkProfileFloorAll(a, profiles)
		if len(matching) > 0 {
			item.Lane = LaneProfileOnly
			item.Clock = ClockNone
			item.Band = BandNA
			item.DrivingProfile = matching[0]
			allCited := strings.Join(matching, ", ")
			if len(matching) > 1 {
				item.Notes = append(item.Notes, "profiles requesting higher floor: "+allCited)
			}
			item.RationaleEN = fmt.Sprintf("Not a cryptographic weakness; your profile %s requests stronger symmetric/hash sizing for %s.", allCited, a.Algorithm.Name)
			item.RationaleTR = fmt.Sprintf("Kriptografik bir zafiyet değildir; %s profiliniz %s için daha yüksek simetrik/özet boyutu talep etmektedir.", allCited, a.Algorithm.Name)
		} else {
			item.Lane = LaneInventory
			item.Clock = ClockNone
			item.Band = BandNA
			item.RationaleEN = fmt.Sprintf("No classical or quantum finding for %s (inventory item).", a.Algorithm.Name)
			item.RationaleTR = fmt.Sprintf("%s için klasik veya kuantum bulgusu yok (envanter öğesi).", a.Algorithm.Name)
		}
		return item
	}

	// Compute two separate clocks (read-later vs forge-later) whenever quantum-relevant.
	isQuantumRelevant := a.Quantum == model.QuantumBroken || a.Quantum == model.QuantumWeakened ||
		a.Quantum == model.QuantumUnknown || isAsymmetricFamily(a.Algorithm.Family) || isUnresolved

	// A library or key with no use of its own protects no data and signs nothing: no clock runs.
	clock := resolveClock(use, a.Role)
	if isQuantumRelevant && clock != ClockNone {
		if use == model.UseUnknown {
			item.Assumed = true
			item.AssumedFields = append(item.AssumedFields, "use=unknown")
			item.Questions = append(item.Questions, Question{
				AssetID:    a.ID,
				System:     a.System,
				Field:      "use",
				QuestionEN: fmt.Sprintf("What is %s (%s) used for and how long must its output stay secret or verifiable?", a.Algorithm.Name, a.Locator.Canonical),
				QuestionTR: fmt.Sprintf("%s (%s) ne amaçla kullanılıyor ve çıktısının ne kadar süre gizli veya doğrulanabilir kalması gerekiyor?", a.Algorithm.Name, a.Locator.Canonical),
			})
		}
		item.Clock = clock

		// Resolve S or V and M with conservative fallbacks.
		retentionYears, retAssumed := resolveRetention(clock, use, a, sys, hasSys, dataClasses)
		if retAssumed {
			item.Assumed = true
			if clock == ClockReadLater {
				item.AssumedFields = append(item.AssumedFields, fmt.Sprintf("S=%g yr", round2(retentionYears)))
				item.Questions = append(item.Questions, Question{
					AssetID:    a.ID,
					System:     a.System,
					Field:      "secret_for",
					QuestionEN: fmt.Sprintf("How many years must data protected by %s stay confidential?", a.Locator.Canonical),
					QuestionTR: fmt.Sprintf("%s tarafından korunan verilerin kaç yıl gizli kalması gerekiyor?", a.Locator.Canonical),
				})
			} else {
				item.AssumedFields = append(item.AssumedFields, fmt.Sprintf("V=%g yr", round2(retentionYears)))
				item.Questions = append(item.Questions, Question{
					AssetID:    a.ID,
					System:     a.System,
					Field:      "signature_valid_for",
					QuestionEN: fmt.Sprintf("How many years must signatures from %s remain trustworthy?", a.Locator.Canonical),
					QuestionTR: fmt.Sprintf("%s tarafından üretilen imzaların kaç yıl güvenilir kalması gerekiyor?", a.Locator.Canonical),
				})
			}
		}

		migYears, migAssumed := resolveMigrationYears(a, use, item.Effort)
		if migAssumed {
			item.Assumed = true
			item.AssumedFields = append(item.AssumedFields, fmt.Sprintf("M=%.1f yr", migYears))
		}

		retRounded := round2(retentionYears)
		migRounded := round2(migYears)
		item.RetentionYears = &retRounded
		item.MigrationYears = &migRounded

		// Evaluate Mosca slack under EVERY active profile + optional custom family horizons.
		evals := evaluateAllProfiles(clock, famKey, retentionYears, migYears, profiles, custom, today)
		item.ProfileEvaluations = evals
		if len(evals) > 0 {
			// Strictest (lowest slack / earliest Q) wins!
			driving := evals[0]
			for _, ev := range evals[1:] {
				if ev.SlackYears < driving.SlackYears || (ev.SlackYears == driving.SlackYears && ev.QDate < driving.QDate) {
					driving = ev
				}
			}
			item.DrivingProfile = driving.ProfileID
			item.DrivingQDate = driving.QDate
			item.ExactSlack = exactSlackFor(driving.QDate, retentionYears, migYears, today)
			slRounded := round2(item.ExactSlack)
			item.SlackYears = &slRounded
			remRounded := round2(driving.RemainingYears)
			item.RemainingYears = &remRounded
			item.Band = bandForSlack(item.ExactSlack)
		} else {
			item.Band = BandNA
		}

		// Profile conflict: hybrid vs pure.
		if hybridPureConflict && !isSymmetricOrHash(a) {
			addFlag(&item, hybridPureFlag)
			item.Notes = append(item.Notes, "Active profiles disagree on hybrid vs pure PQ; record chosen mode (SecP384r1MLKEM1024 vs MLKEM1024) in workspace.yaml.")
		}

		// Special domain notes from spec/07-risk.md worked examples.
		if use == model.UseTransportKEX && item.Band == BandNow {
			item.Notes = append(item.Notes, "Recorded traffic cannot be retroactively protected.")
		}
		if use == model.UseDocumentSigning {
			item.Notes = append(item.Notes, "Timestamp nuance: signatures anchored with full LTV and a pre-Q RFC 3161 timestamp (re-timestamped with a PQ-safe TSA) may retain historical validity — verify explicitly, never an automatic pass.")
		}
		if use == model.UseToken && strings.EqualFold(a.Algorithm.Family, "RSA") {
			item.Notes = append(item.Notes, "Cookie size trap: ML-DSA-65 JWT (~4,764 B Set-Cookie) exceeds the 4,096 B browser cookie limit; prefer short TTL or opaque server-side sessions.")
		}
		if use == model.UseCodeSigning && a.Role == model.RoleVerify {
			item.Notes = append(item.Notes, "Long-lived root diversity: target hash-based signatures (LMS/XMSS with strict state discipline, or SLH-DSA where profile allows) rather than lattice-only.")
		}
		if containsRule(item.RuleIDs, "CFG-WG-KEX") || strings.Contains(strings.ToLower(a.Algorithm.Name), "wireguard") {
			item.Notes = append(item.Notes, "WireGuard has no native ML-KEM handshake yet; configure out-of-band PresharedKey (mitigation only) or tunnel over hybrid IKEv2 (strongSwan 6.0.2+).")
		}
	} else {
		item.Clock = ClockNone
		item.Band = BandNA
	}

	// Operational deadline attachment for P-256 CA chains (public vs private vs unknown).
	if isP256CA {
		switch pkiScope {
		case "public-pki":
			item.AllDeadlines = allDeadlines
			op := selectPrimaryDeadline(allDeadlines)
			item.Operational = &op
		case "private-pki":
			item.Notes = append(item.Notes, privatePKINoteEN)
			opDate := ""
			if a.OperationalDeadline != nil {
				opDate = a.OperationalDeadline.Date
			}
			item.Operational = &DeadlineRef{
				Date:   opDate,
				Scope:  "private-pki",
				Status: "outside-browser-rule",
			}
		default:
			item.Notes = append(item.Notes, "PKI root scope could not be determined (public vs private); verify root against trust store.")
			if d := selectPrimaryDeadline(allDeadlines); d.Date != "" {
				item.Notes = append(item.Notes, fmt.Sprintf("If the root is public, browsers stop accepting chains through this CA on %s: answer this first.", d.Date))
			}
			item.Questions = append(item.Questions, Question{
				AssetID:    a.ID,
				System:     a.System,
				Field:      "pki_scope",
				QuestionEN: fmt.Sprintf("Does P-256 CA chain %s terminate in a public trust-store root or a private PKI root?", a.Locator.Canonical),
				QuestionTR: fmt.Sprintf("%s P-256 sertifika otoritesi (CA) zinciri herkese açık bir kök sertifikada mı yoksa özel PKI kökünde mi sonlanıyor?", a.Locator.Canonical),
			})
			item.Operational = &DeadlineRef{
				Scope:  "unknown",
				Status: "unknown",
			}
		}
	} else if a.OperationalDeadline != nil {
		if a.OperationalDeadline.Scope == "public-pki" {
			t, err := time.Parse("2006-01-02", a.OperationalDeadline.Date)
			days := 0
			status := a.OperationalDeadline.Status
			if err == nil {
				days = int(math.Round(t.UTC().Sub(today).Hours() / 24.0))
				if status == "" {
					if days <= 0 {
						status = "in-effect"
					} else {
						status = "upcoming"
					}
				}
			}
			item.Operational = &DeadlineRef{
				Date:          a.OperationalDeadline.Date,
				Vendor:        a.OperationalDeadline.Vendor,
				Action:        a.OperationalDeadline.Kind,
				Scope:         a.OperationalDeadline.Scope,
				Status:        status,
				DaysRemaining: days,
				SourceURL:     a.OperationalDeadline.SourceURL,
			}
		} else if a.OperationalDeadline.Scope == "private-pki" {
			item.Notes = append(item.Notes, privatePKINoteEN)
		}
	}

	// Stopgap advisory for 256-bit ECC and RSA-2048 (never marks asset pqc/migrated).
	if classical == model.ClassicalWarned {
		item.StopgapAdvisory = "P-384 stopgap available. " + stopgapEN
	} else if strings.EqualFold(a.Algorithm.Family, "RSA") && a.Algorithm.Bits != nil && *a.Algorithm.Bits == 2048 {
		item.StopgapAdvisory = "RSA-3072+ stopgap available. " + stopgapEN
	}

	// Recommended target (HARD RULE: NEVER ML-KEM-512!).
	item.RecommendedTarget = recommendTarget(a, item.Use, item.RetentionYears, profiles)

	// Assign primary lane (and secondary cross-reference lanes) per spec/07-risk.md §4.
	assignLane(&item, isMLKEM512, isLatticeOnly, isHybridX25519, isUnresolved, pkiScope, isP256CA)

	// Human-readable English & Turkish rationales (strict wording hygiene for warned!).
	item.RationaleEN, item.RationaleTR = buildRationales(item)

	return item
}

func assignLane(item *Item, isMLKEM512, isLatticeOnly, isHybridX25519, isUnresolved bool, pkiScope string, isP256CA bool) {
	// Secondary badges for cross-referencing.
	if item.Classical == model.ClassicalWarned {
		addBadge(item, "classical: warned")
	}
	if item.Clock == ClockReadLater && item.Band != BandNA {
		addBadge(item, string(LaneQuantumReadLater))
	}
	if item.Clock == ClockForgeLater && item.Band != BandNA {
		addBadge(item, string(LaneQuantumForgeLater))
	}
	if isP256CA && pkiScope == "private-pki" {
		addBadge(item, "private-pki: outside-browser-rule")
	}
	if isMLKEM512 {
		addBadge(item, mlkem512BanFlag)
	}
	if isLatticeOnly {
		addBadge(item, latticeOnlyFlag)
	}

	// Lane 1: broken-today
	if item.Classical == model.ClassicalBroken || containsRule(item.RuleIDs, "KEY-EXPOSED") || containsRule(item.RuleIDs, "X-JWT-NONE") {
		item.Lane = LaneBrokenToday
		return
	}

	// Lane 2: operational-deadline (public PKI P-256 CA chains)
	if item.Operational != nil && item.Operational.Scope == "public-pki" && item.Operational.Date != "" {
		item.Lane = LaneOperationalDeadline
		if item.Classical == model.ClassicalWarned {
			item.SecondaryLanes = append(item.SecondaryLanes, LaneClassicalWarned)
		}
		if item.Clock == ClockForgeLater {
			item.SecondaryLanes = append(item.SecondaryLanes, LaneQuantumForgeLater)
		}
		return
	}

	// Lane 3: classical-weak
	if item.Classical == model.ClassicalWeak {
		item.Lane = LaneClassicalWeak
		return
	}

	// Lane 7 for pure PQ diversity/policy items (already PQC, so not in quantum read/forge-later).
	if item.Quantum == model.QuantumPQC {
		if isMLKEM512 || isLatticeOnly || hasFlag(item.Flags, "X-POSTURE-CONFLICT") {
			item.Lane = LaneDiversityAndPolicy
			return
		}
		// Active hybrid X25519MLKEM768 stays OUT of classical-warned action lane (carries secondary badge).
		item.Lane = LaneInventory
		return
	}

	// Lane 9: tell-us for unknown use / unresolved params when NOT classically broken/weak/operational.
	// Note: keep conservative read-later slack & band computed above so it escalates properly!
	if item.Use == model.UseUnknown || isUnresolved {
		item.Lane = LaneTellUs
		if item.Classical == model.ClassicalWarned {
			item.SecondaryLanes = append(item.SecondaryLanes, LaneClassicalWarned)
		}
		return
	}

	// Lane 4: quantum-read-later
	if item.Clock == ClockReadLater {
		item.Lane = LaneQuantumReadLater
		if item.Classical == model.ClassicalWarned {
			item.SecondaryLanes = append(item.SecondaryLanes, LaneClassicalWarned)
		}
		return
	}

	// Lane 5: classical-warned (strictly above plain forge-later per 01 §8.9!)
	if item.Classical == model.ClassicalWarned && !isHybridX25519 {
		item.Lane = LaneClassicalWarned
		if item.Clock == ClockForgeLater {
			item.SecondaryLanes = append(item.SecondaryLanes, LaneQuantumForgeLater)
		}
		return
	}

	// Lane 6: quantum-forge-later
	if item.Clock == ClockForgeLater {
		item.Lane = LaneQuantumForgeLater
		return
	}

	// Lane 7: diversity-and-policy
	if isMLKEM512 || isLatticeOnly || hasFlag(item.Flags, "X-POSTURE-CONFLICT") || hasFlag(item.Flags, hybridPureFlag) {
		item.Lane = LaneDiversityAndPolicy
		return
	}

	item.Lane = LaneInventory
}

func classifyClassical(a model.Asset, rules []string) model.ClassicalStatus {
	// Explicit broken indicators.
	if a.Classical == model.ClassicalBroken {
		return model.ClassicalBroken
	}
	if containsRule(rules, "KEY-EXPOSED") || containsRule(rules, "X-JWT-NONE") {
		return model.ClassicalBroken
	}
	fam := strings.ToUpper(a.Algorithm.Family)
	name := strings.ToUpper(a.Algorithm.Name)
	curve := ""
	if a.Algorithm.Curve != nil {
		curve = strings.ToLower(strings.TrimSpace(*a.Algorithm.Curve))
	}
	// RSA / DH / DSA < 2048
	if (fam == "RSA" || fam == "DH" || fam == "DSA") && a.Algorithm.Bits != nil && *a.Algorithm.Bits > 0 && *a.Algorithm.Bits < 2048 {
		return model.ClassicalBroken
	}
	// ECC < 224
	if isECCFamily(fam) && a.Algorithm.Bits != nil && *a.Algorithm.Bits > 0 && *a.Algorithm.Bits < 224 {
		return model.ClassicalBroken
	}
	// MD5 / SHA-1 in signatures/certs, DES, RC4, SSLv3, TLS 1.0/1.1
	if fam == "DES" || fam == "RC4" || strings.Contains(name, "SSLV3") || strings.Contains(name, "TLS 1.0") || strings.Contains(name, "TLS 1.1") ||
		strings.Contains(name, "TLSV1.0") || strings.Contains(name, "TLSV1.1") || strings.Contains(name, "ALG: NONE") {
		return model.ClassicalBroken
	}
	if (fam == "SHA-1" || fam == "MD5") && (a.Kind == model.KindSignature || a.Kind == model.KindCertificate || a.Role == model.RoleSign || a.Role == model.RoleVerify) {
		return model.ClassicalBroken
	}
	if strings.Contains(name, "SHA1WITHRSA") || strings.Contains(name, "SHA1-WITH-RSA") || strings.Contains(name, "MD5WITHRSA") {
		return model.ClassicalBroken
	}

	// Explicit weak indicators.
	if a.Classical == model.ClassicalWeak {
		return model.ClassicalWeak
	}
	if fam == "3DES" || strings.Contains(name, "3DES") || strings.Contains(name, "DES-EDE3") {
		return model.ClassicalWeak
	}
	if fam == "DSA" && (a.Algorithm.Bits == nil || *a.Algorithm.Bits >= 2048) {
		return model.ClassicalWeak
	}
	for _, r := range rules {
		if strings.HasPrefix(r, "DEP-") && strings.HasSuffix(r, "-W") {
			return model.ClassicalWeak
		}
	}

	// Active hybrid X25519MLKEM768 is NOT classical: warned (gets secondary badge instead).
	if isX25519Hybrid(a.Algorithm) {
		return model.ClassicalOK
	}

	// Standalone 256-bit elliptic curves -> classical: warned (Dec 2026 precautionary advice).
	if a.Classical == model.ClassicalWarned {
		return model.ClassicalWarned
	}
	if isWarned256Curve(curve, name, fam) {
		return model.ClassicalWarned
	}

	if a.Classical == model.ClassicalOK || a.Classical == model.ClassicalNA {
		return a.Classical
	}
	return model.ClassicalOK
}

func isWarned256Curve(curve, nameUpper, famUpper string) bool {
	if strings.Contains(nameUpper, "MLKEM") || strings.Contains(famUpper, "MLKEM") || strings.Contains(nameUpper, "SNTRUP") {
		return false
	}
	switch curve {
	case "p-256", "prime256v1", "secp256r1", "secp256k1", "brainpoolp256r1", "x25519", "ed25519":
		return true
	}
	for _, tok := range []string{"P-256", "PRIME256V1", "SECP256R1", "SECP256K1", "BRAINPOOLP256R1", "X25519", "ED25519"} {
		if nameUpper == tok || strings.Contains(nameUpper, tok) {
			if strings.Contains(nameUpper, "MLKEM") || strings.Contains(nameUpper, "ML-KEM") {
				return false
			}
			return true
		}
	}
	return es256Re.MatchString(nameUpper)
}

func isX25519Hybrid(alg model.Algorithm) bool {
	s := strings.ToUpper(alg.Family + " " + alg.Name)
	return strings.Contains(s, "X25519MLKEM768") || strings.Contains(s, "MLKEM768X25519") || strings.Contains(s, "X25519-MLKEM768")
}

func isMLKEM512Asset(alg model.Algorithm) bool {
	s := strings.ToUpper(alg.Family + " " + alg.Name)
	return strings.Contains(s, "ML-KEM-512") || strings.Contains(s, "MLKEM512") || strings.Contains(s, "ML_KEM_512")
}

func isPureLatticeAsset(alg model.Algorithm) bool {
	fam := strings.ToUpper(alg.Family)
	name := strings.ToUpper(alg.Name)
	if strings.Contains(name, "MLKEM") && (strings.Contains(name, "X25519") || strings.Contains(name, "SECP") || strings.Contains(name, "P256") || strings.Contains(name, "P384")) {
		return false
	}
	if strings.Contains(name, "COMPOSITE") {
		return false
	}
	return fam == "ML-KEM" || fam == "ML-DSA" ||
		name == "MLKEM768" || name == "MLKEM1024" || name == "MLKEM512" ||
		strings.HasPrefix(name, "ML-KEM-") || strings.HasPrefix(name, "ML-DSA-")
}

func isECCFamily(famUpper string) bool {
	return famUpper == "ECDH" || famUpper == "ECDSA" || famUpper == "EDDSA" || famUpper == "XDH" || famUpper == "ECC"
}

func isAsymmetricFamily(fam string) bool {
	u := strings.ToUpper(fam)
	switch u {
	case "RSA", "DH", "DSA", "ECDH", "ECDSA", "EDDSA", "XDH", "ECC":
		return true
	}
	return false
}

func isSymmetricOrHash(a model.Asset) bool {
	switch a.Kind {
	case model.KindSymmetric, model.KindHash, model.KindMAC, model.KindKDF, model.KindPasswordHash, model.KindRandom:
		// SHA-1/MD5 used in signatures/certs are handled as classical: broken above.
		if (strings.EqualFold(a.Algorithm.Family, "SHA-1") || strings.EqualFold(a.Algorithm.Family, "MD5")) &&
			(a.Role == model.RoleSign || a.Role == model.RoleVerify) {
			return false
		}
		if a.Classical == model.ClassicalBroken || a.Classical == model.ClassicalWeak {
			return false
		}
		return true
	}
	return false
}

func checkProfileFloorAll(a model.Asset, profiles []kb.ProfileEntry) []string {
	fam := strings.ToUpper(a.Algorithm.Family)
	bits := 0
	if a.Algorithm.Bits != nil {
		bits = *a.Algorithm.Bits
	}
	if bits == 0 {
		switch {
		case strings.Contains(strings.ToUpper(a.Algorithm.Name), "128"):
			bits = 128
		case strings.Contains(strings.ToUpper(a.Algorithm.Name), "192"):
			bits = 192
		case strings.Contains(strings.ToUpper(a.Algorithm.Name), "256"):
			bits = 256
		case strings.Contains(strings.ToUpper(a.Algorithm.Name), "384"):
			bits = 384
		case strings.Contains(strings.ToUpper(a.Algorithm.Name), "512"):
			bits = 512
		}
	}
	// Password hashes are out of quantum scope.
	if a.Kind == model.KindPasswordHash {
		return nil
	}
	var planningMatch, advisoryMatch []string
	for _, p := range profiles {
		matched := false
		if a.Kind == model.KindSymmetric && (fam == "AES" || strings.HasPrefix(fam, "CHACHA")) {
			if bits > 0 && p.SymmetricFloorBits > bits {
				matched = true
			}
		}
		if a.Kind == model.KindHash && (strings.HasPrefix(fam, "SHA-2") || strings.HasPrefix(fam, "SHA-3") || fam == "SHA-256" || fam == "SHA-384" || fam == "SHA-512") {
			if bits > 0 && p.HashFloorBits > bits {
				matched = true
			}
		}
		if matched {
			if p.RequiresPairedPlanningProfile {
				advisoryMatch = append(advisoryMatch, p.ID)
			} else {
				planningMatch = append(planningMatch, p.ID)
			}
		}
	}
	return append(planningMatch, advisoryMatch...)
}

func algorithmFamilyKey(alg model.Algorithm) string {
	fam := strings.ToUpper(alg.Family)
	curve := ""
	if alg.Curve != nil {
		curve = strings.ToLower(*alg.Curve)
	}
	name := strings.ToUpper(alg.Name)
	if curve == "p-384" || curve == "secp384r1" || curve == "p-521" || curve == "secp521r1" || curve == "x448" || curve == "ed448" ||
		strings.Contains(name, "P-384") || strings.Contains(name, "P-521") || strings.Contains(name, "X448") || strings.Contains(name, "ED448") {
		return "ecc384"
	}
	if isWarned256Curve(curve, name, fam) || (isECCFamily(fam) && alg.Bits != nil && *alg.Bits <= 256) {
		return "ecc256"
	}
	if fam == "RSA" || fam == "DH" || fam == "DSA" {
		if alg.Bits != nil && *alg.Bits >= 3072 {
			return "rsa3072"
		}
		return "rsa2048"
	}
	return "other"
}

func resolveClock(use model.Use, role model.Role) ClockKind {
	switch use {
	case model.UseTransportKEX, model.UseDataEncryption:
		return ClockReadLater
	case model.UseTransportAuth, model.UseCodeSigning, model.UseDocumentSigning, model.UseToken:
		return ClockForgeLater
	case model.UseUnknown:
		// Conservative fallback: read-later (harsher clock) unless verify-only.
		if role == model.RoleVerify {
			return ClockForgeLater
		}
		return ClockReadLater
	default:
		return ClockNone
	}
}

func resolveRetention(clock ClockKind, use model.Use, a model.Asset, sys model.System, hasSys bool, dataClasses map[string]model.DataClass) (years float64, assumed bool) {
	// Direct override via extensions (used by callers/tests/annotations).
	if clock == ClockReadLater {
		if v, ok := extFloat(a.Extensions, "lockshift:secret_for_years"); ok {
			return v, false
		}
	} else {
		if v, ok := extFloat(a.Extensions, "lockshift:signature_valid_for_years"); ok {
			return v, false
		}
	}
	// Workspace DataClass horizon: the longest of all attached classes. A class without a
	// usable horizon counts as the fallback, so an unknown never makes the known one look final.
	known, gap := 0.0, !hasSys || len(sys.Data) == 0
	for _, dcID := range sys.Data {
		dc := dataClasses[dcID]
		raw := dc.SecretFor
		if clock == ClockForgeLater {
			raw = dc.SignatureValidFor
		}
		if y, ok := parseDurationYears(raw); ok {
			known = math.Max(known, y)
		} else {
			gap = true
		}
	}
	if !gap {
		return known, false
	}
	return math.Max(known, assumedRetention(clock, use, a, sys, hasSys)), true
}

// assumedRetention gives the conservative S or V of spec/07-risk.md §6.
func assumedRetention(clock ClockKind, use model.Use, a model.Asset, sys model.System, hasSys bool) float64 {
	tier := "" // unknown: the longest of the three
	if hasSys && sys.Tier != "" {
		tier = normalizeTier(sys.Tier)
	}
	if extTier := extString(a.Extensions, "lockshift:tier"); extTier != "" {
		tier = normalizeTier(extTier)
	}

	if clock == ClockReadLater {
		switch tier {
		case "critical":
			return 10.0
		case "important":
			return 7.0
		case "normal":
			return 5.0
		default:
			return 10.0
		}
	}

	// Forge-later conservative defaults (spec/07-risk.md §6).
	switch use {
	case model.UseCodeSigning:
		return 15.0
	case model.UseDocumentSigning:
		return 20.0
	case model.UseTransportAuth:
		if isCAOrRoot(a) {
			return 15.0
		}
		return 2.0
	case model.UseToken:
		return 1.0
	default:
		return 10.0
	}
}

func resolveMigrationYears(a model.Asset, use model.Use, effort string) (float64, bool) {
	if v, ok := extFloat(a.Extensions, "lockshift:migration_years"); ok {
		return v, false
	}
	if effort == "vendor" || effort == "pki/hardware" || use == model.UseCodeSigning {
		return 2.0, true
	}
	return 1.0, true
}

func evaluateAllProfiles(clock ClockKind, famKey string, retentionYears, migYears float64, profiles []kb.ProfileEntry, custom *CustomHorizons, today time.Time) []ProfileEvaluation {
	var out []ProfileEvaluation

	if custom != nil {
		qStr := custom.QOther
		switch famKey {
		case "ecc256":
			if custom.QECC256 != "" {
				qStr = custom.QECC256
			}
		case "rsa2048":
			if custom.QRSA2048 != "" {
				qStr = custom.QRSA2048
			}
		case "ecc384":
			if custom.QECC384 != "" {
				qStr = custom.QECC384
			}
		case "rsa3072":
			if custom.QRSA3072 != "" {
				qStr = custom.QRSA3072
			}
		}
		if qStr != "" {
			if t, err := time.Parse("2006-01-02", qStr); err == nil {
				rem := t.UTC().Sub(today).Hours() / 24.0 / daysPerYear
				sl := rem - migYears - retentionYears
				id := custom.ProfileID
				if id == "" {
					id = "custom"
				}
				out = append(out, ProfileEvaluation{
					ProfileID:      id,
					Binding:        false,
					BindingStatus:  "custom-scenario",
					FamilyKey:      famKey,
					QDate:          qStr,
					RemainingYears: round2(rem),
					SlackYears:     round2(sl),
					Band:           bandForSlack(sl),
					Note:           fmt.Sprintf("custom family-specific planning date for %s (not a predicted Q-day)", famKey),
				})
			}
		}
	}

	for _, p := range profiles {
		var yr *int
		if clock == ClockReadLater {
			yr = p.PlanningYearKEX
		} else {
			yr = p.PlanningYearSig
		}
		if yr == nil {
			continue
		}
		qStr := fmt.Sprintf("%04d-12-31", *yr)
		t, err := time.Parse("2006-01-02", qStr)
		if err != nil {
			continue
		}
		rem := t.UTC().Sub(today).Hours() / 24.0 / daysPerYear
		sl := rem - migYears - retentionYears
		out = append(out, ProfileEvaluation{
			ProfileID:      p.ID,
			Binding:        p.Binding,
			BindingStatus:  p.BindingStatus,
			FamilyKey:      famKey,
			QDate:          qStr,
			RemainingYears: round2(rem),
			SlackYears:     round2(sl),
			Band:           bandForSlack(sl),
			Note:           "profile planning date, not a predicted Q-day",
		})
	}

	// Sort deterministically by QDate then ProfileID.
	sort.Slice(out, func(i, j int) bool {
		if out[i].QDate != out[j].QDate {
			return out[i].QDate < out[j].QDate
		}
		return out[i].ProfileID < out[j].ProfileID
	})
	return out
}

func exactSlackFor(qDate string, retentionYears, migYears float64, today time.Time) float64 {
	t, err := time.Parse("2006-01-02", qDate)
	if err != nil {
		return 0
	}
	rem := t.UTC().Sub(today).Hours() / 24.0 / daysPerYear
	return rem - migYears - retentionYears
}

func bandForSlack(slack float64) Band {
	switch {
	case slack < 0:
		return BandNow
	case slack < 3:
		return BandNext
	case slack < 8:
		return BandLater
	default:
		return BandWatch
	}
}

func resolvePKIScope(a model.Asset) string {
	if a.OperationalDeadline != nil && a.OperationalDeadline.Scope != "" {
		return a.OperationalDeadline.Scope
	}
	if s := extString(a.Extensions, "lockshift:pki_scope"); s != "" {
		return s
	}
	return "unknown"
}

func isP256CAAsset(a model.Asset, rules []string) bool {
	if containsRule(rules, "CERT-P256-CA") {
		return true
	}
	if a.OperationalDeadline != nil && strings.Contains(strings.ToLower(a.OperationalDeadline.Kind), "p256") {
		return true
	}
	if isCAOrRoot(a) && a.Algorithm.Curve != nil {
		c := strings.ToLower(*a.Algorithm.Curve)
		if c == "p-256" || c == "prime256v1" || c == "secp256r1" {
			return true
		}
	}
	return false
}

func isCAOrRoot(a model.Asset) bool {
	if b, ok := extBool(a.Extensions, "lockshift:is_ca"); ok {
		return b
	}
	if hasFlag(a.Flags, "is-ca") || hasFlag(a.Flags, "ca") || hasFlag(a.Flags, "root") {
		return true
	}
	if a.OperationalDeadline != nil && strings.Contains(strings.ToLower(a.OperationalDeadline.Kind), "ca") {
		return true
	}
	return false
}

// selectPrimaryDeadline picks the day a chain in use stops working: the earliest one with an
// official source, else the earliest at all. Dates that only limit new certificates stay
// in AllDeadlines, because calling them an outage would be wrong.
func selectPrimaryDeadline(all []DeadlineRef) DeadlineRef {
	for _, official := range []bool{true, false} {
		for _, d := range all { // sorted by date
			if d.Effect == "existing-chains" && (!official || d.Provenance == "official") {
				return d
			}
		}
	}
	return DeadlineRef{Scope: "public-pki", Status: "upcoming"}
}

func recommendTarget(a model.Asset, use model.Use, retYears *float64, profiles []kb.ProfileEntry) string {
	longLived := retYears != nil && *retYears >= 10
	switch use {
	case model.UseTransportKEX:
		for _, p := range profiles {
			if p.ID == "us-cnsa-2" {
				return "SecP384r1MLKEM1024 (or MLKEM1024 if pure-only approved by security lead)"
			}
		}
		if longLived {
			return "SecP384r1MLKEM1024 (never ML-KEM-512)"
		}
		return "X25519MLKEM768 (never ML-KEM-512)"
	case model.UseDataEncryption:
		if longLived {
			return "HPKE MLKEM1024P384 / age -pq hybrid (never ML-KEM-512)"
		}
		return "HPKE MLKEM768X25519 / hybrid envelope (never ML-KEM-512)"
	case model.UseCodeSigning:
		if a.Role == model.RoleVerify {
			return "Hash-based LMS/XMSS (stateful HSM) or SLH-DSA where profile allows"
		}
		return "Hash-based LMS/XMSS or ML-DSA-65/87 (composite where supported)"
	case model.UseDocumentSigning:
		return "Composite ML-DSA + RFC 3161 LTV timestamping (wait and monitor viewer support)"
	case model.UseToken:
		return "Short-TTL JWT or opaque server-side sessions (avoid ML-DSA-65 in 4 KB cookies)"
	case model.UseTransportAuth:
		if isP256CAAsset(a, nil) && resolvePKIScope(a) == "public-pki" {
			return "P-384 / RSA-3072 CA chain before browser cutoff"
		}
		return "P-384 stopgap or private ML-DSA-65/87"
	default:
		if isMLKEM512Asset(a.Algorithm) {
			return "Upgrade to X25519MLKEM768 or ML-KEM-768 minimum (ML-KEM-1024 for 10+ yr secrecy)"
		}
		return "Classify use first; default KEM target is X25519MLKEM768 (never ML-KEM-512)"
	}
}

func buildRationales(it Item) (en, tr string) {
	switch it.Lane {
	case LaneBrokenToday:
		if hasFlag(it.Flags, "KEY-EXPOSED") || containsRule(it.RuleIDs, "KEY-EXPOSED") {
			return "Private key exposed (tracked by git or readable by everyone): replace it now and stop using the old one. The algorithm itself is not the problem.",
				"Özel anahtar açıkta (git tarafından izleniyor ya da herkes okuyabiliyor): hemen yenisiyle değiştirin ve eskisini kullanmayı bırakın. Sorun algoritmanın kendisi değil."
		}
		if containsRule(it.RuleIDs, "X-JWT-NONE") {
			return "Tokens with alg \"none\" carry no signature, so anyone can write one; fix regardless of quantum.",
				"alg \"none\" olan belirteçlerde imza yoktur, herkes yazabilir; kuantumdan bağımsız olarak düzeltin."
		}
		return fmt.Sprintf("Broken classically today (%s); fix regardless of quantum.", it.Algorithm.Name),
			fmt.Sprintf("Bugün klasik yöntemlerle kırılabilir (%s); kuantumdan bağımsız olarak düzeltin.", it.Algorithm.Name)
	case LaneOperationalDeadline:
		if it.Operational != nil && it.Operational.Date != "" {
			return fmt.Sprintf("Operational outage deadline %s (%d days, %s; %s). Outranks forge-later clock. Agencies advise 384-bit curves as a precaution; no public cryptanalytic flaw has been demonstrated.",
					it.Operational.Date, it.Operational.DaysRemaining, it.Operational.Status, it.Operational.Provenance),
				fmt.Sprintf("Operasyonel kesinti son tarihi %s (%d gün, %s; %s). Sonra taklit et saatinden önceliklidir. Kurumlar tedbir amaçlı 384-bit eğrileri önermektedir; kamuya açık bir kriptoanalitik zafiyet gösterilmemiştir.",
					it.Operational.Date, it.Operational.DaysRemaining, it.Operational.Status, it.Operational.Provenance)
		}
	case LaneClassicalWeak:
		return fmt.Sprintf("Classically weak / legacy (%s); phase out.", it.Algorithm.Name),
			fmt.Sprintf("Klasik olarak zayıf / eski (%s); kullanımdan kaldırın.", it.Algorithm.Name)
	case LaneClassicalWarned:
		baseEN := fmt.Sprintf("Agencies advise 384-bit as a precaution for %s; no public cryptanalytic flaw has been demonstrated.", it.Algorithm.Name)
		baseTR := fmt.Sprintf("%s için kurumlar tedbir amaçlı 384-bit eğrileri önermektedir; kamuya açık bir kriptoanalitik zafiyet gösterilmemiştir.", it.Algorithm.Name)
		if it.SlackYears != nil {
			baseEN += fmt.Sprintf(" Forge-later slack: %+.2f yr (%s, profile %s planning date %s).", *it.SlackYears, it.Band, it.DrivingProfile, it.DrivingQDate)
			baseTR += fmt.Sprintf(" Sonra taklit et payı: %+.2f yıl (%s, %s profil planlama tarihi %s).", *it.SlackYears, it.Band, it.DrivingProfile, it.DrivingQDate)
		}
		return baseEN, baseTR
	case LaneQuantumReadLater:
		if it.SlackYears != nil {
			return fmt.Sprintf("Read-later clock (%s): slack %+.2f yr (%s) against %s planning date %s.", it.Algorithm.Name, *it.SlackYears, it.Band, it.DrivingProfile, it.DrivingQDate),
				fmt.Sprintf("Şimdi kaydet, sonra çöz saati (%s): %s profil planlama tarihi %s için pay %+.2f yıl (%s).", it.Algorithm.Name, it.DrivingProfile, it.DrivingQDate, *it.SlackYears, it.Band)
		}
	case LaneQuantumForgeLater:
		if it.SlackYears != nil {
			return fmt.Sprintf("Forge-later clock (%s): slack %+.2f yr (%s) against %s planning date %s.", it.Algorithm.Name, *it.SlackYears, it.Band, it.DrivingProfile, it.DrivingQDate),
				fmt.Sprintf("Sonra taklit et saati (%s): %s profil planlama tarihi %s için pay %+.2f yıl (%s).", it.Algorithm.Name, it.DrivingProfile, it.DrivingQDate, *it.SlackYears, it.Band)
		}
	case LaneDiversityAndPolicy:
		if hasFlag(it.Flags, mlkem512BanFlag) {
			return "ML-KEM-512 is discouraged by policy; upgrade to ML-KEM-768 / X25519MLKEM768 minimum (ML-KEM-1024 for 10+ yr secrecy).",
				"ML-KEM-512 politika gereği önerilmez; en az ML-KEM-768 / X25519MLKEM768 (10+ yıl gizlilik için ML-KEM-1024) sürümüne geçin."
		}
		if hasFlag(it.Flags, latticeOnlyFlag) {
			return "Pure lattice deployment (lattice-only): portfolio agility/diversity risk separate from Mosca slack. Pair with classical hybrid or hash-based option for long-lived roots.",
				"Yalnızca kafes tabanlı dağıtım (lattice-only): Mosca payından ayrı portföy çeşitlilik/çeviklik riskidir. Uzun ömürlü köklerde klasik hibrit veya özet tabanlı seçeneklerle destekleyin."
		}
	case LaneTellUs:
		if it.SlackYears != nil {
			return fmt.Sprintf("Conservative assumed inputs applied (%s): slack %+.2f yr (%s, assumed) against %s planning date %s. Answer owner question to refine.",
					strings.Join(it.AssumedFields, ", "), *it.SlackYears, it.Band, it.DrivingProfile, it.DrivingQDate),
				fmt.Sprintf("İhtiyatlı varsayımlar kullanıldı (%s): %s profil planlama tarihi %s için pay %+.2f yıl (%s, varsayılan). Kesin sonuç için soruyu yanıtlayın.",
					strings.Join(it.AssumedFields, ", "), it.DrivingProfile, it.DrivingQDate, *it.SlackYears, it.Band)
		}
	}
	return fmt.Sprintf("Inventory item (%s).", it.Algorithm.Name),
		fmt.Sprintf("Envanter öğesi (%s).", it.Algorithm.Name)
}

// SortItems applies the strict total-order comparator from spec/07-risk.md §4.2.
func SortItems(items []Item) {
	sort.SliceStable(items, func(i, j int) bool {
		return compareItems(items[i], items[j]) < 0
	})
}

func compareItems(a, b Item) int {
	// 0. Lane order
	if la, lb := LaneOrder(a.Lane), LaneOrder(b.Lane); la != lb {
		return cmpInt(la, lb)
	}
	// 1. Operational deadline status (overdue/in-effect before upcoming; earlier ISO date first)
	if a.Lane == LaneOperationalDeadline && a.Operational != nil && b.Operational != nil && a.Operational.Date != "" && b.Operational.Date != "" {
		sa := deadlineStatusOrder(a.Operational.Status)
		sb := deadlineStatusOrder(b.Operational.Status)
		if sa != sb {
			return cmpInt(sa, sb)
		}
		if a.Operational.Date != b.Operational.Date {
			return strings.Compare(a.Operational.Date, b.Operational.Date)
		}
	}
	// 2. Band
	if ba, bb := BandOrder(a.Band), BandOrder(b.Band); ba != bb {
		return cmpInt(ba, bb)
	}
	// 3. Exact slack ascending
	if a.SlackYears != nil && b.SlackYears != nil && a.ExactSlack != b.ExactSlack {
		if a.ExactSlack < b.ExactSlack {
			return -1
		}
		return 1
	}
	// 4. Exposure
	if ea, eb := exposureOrder(a.Exposure), exposureOrder(b.Exposure); ea != eb {
		return cmpInt(ea, eb)
	}
	// 5. System tier
	if ta, tb := tierOrder(a.Tier), tierOrder(b.Tier); ta != tb {
		return cmpInt(ta, tb)
	}
	// 6. Migration effort / ease
	if fa, fb := effortOrder(a.Effort), effortOrder(b.Effort); fa != fb {
		return cmpInt(fa, fb)
	}
	// 7. Algorithm family precedence (256-bit ECC before RSA-2048/DH-2048 before P-384/RSA-3072+)
	if fa, fb := familyOrder(a.FamilyKey), familyOrder(b.FamilyKey); fa != fb {
		return cmpInt(fa, fb)
	}
	// 8. Blast radius (higher count first)
	if a.BlastRadius != b.BlastRadius {
		return cmpInt(b.BlastRadius, a.BlastRadius)
	}
	// 9. Canonical asset ID ascending
	return strings.Compare(a.AssetID, b.AssetID)
}

func deadlineStatusOrder(s string) int {
	if s == "in-effect" || s == "overdue" {
		return 0
	}
	if s == "upcoming" {
		return 1
	}
	return 2
}

func exposureOrder(e string) int {
	switch normalizeExposure(e) {
	case "internet":
		return 0
	case "partner":
		return 1
	case "internal":
		return 2
	case "offline":
		return 3
	default:
		return 0
	}
}

func tierOrder(t string) int {
	switch normalizeTier(t) {
	case "critical":
		return 0
	case "important":
		return 1
	case "normal":
		return 2
	default:
		return 1
	}
}

func effortOrder(e string) int {
	switch strings.ToLower(strings.TrimSpace(e)) {
	case "config":
		return 0
	case "dep-bump":
		return 1
	case "code":
		return 2
	case "schema/data":
		return 3
	case "pki/hardware":
		return 4
	case "vendor":
		return 5
	default:
		return 2
	}
}

func familyOrder(k string) int {
	switch k {
	case "ecc256":
		return 0
	case "rsa2048":
		return 1
	case "ecc384", "rsa3072":
		return 2
	default:
		return 3
	}
}

func inferEffort(a model.Asset, rules []string) string {
	if a.Scope == model.ScopeVendor {
		return "vendor"
	}
	for _, r := range rules {
		switch {
		case strings.HasPrefix(r, "CFG-"):
			return "config"
		case strings.HasPrefix(r, "DEP-"):
			return "dep-bump"
		case strings.HasPrefix(r, "SQL-"):
			return "schema/data"
		case strings.HasPrefix(r, "CERT-"), strings.HasPrefix(r, "STORE-"):
			return "pki/hardware"
		case strings.HasPrefix(r, "IAC-"), strings.HasPrefix(r, "K8S-"):
			return "config"
		}
	}
	if a.Kind == model.KindProtocolConfig {
		return "config"
	}
	if a.Kind == model.KindLibrary {
		return "dep-bump"
	}
	if a.Kind == model.KindCertificate || a.Use == model.UseCodeSigning {
		return "pki/hardware"
	}
	return "code"
}

func normalizeExposure(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "internet", "public", "external":
		return "internet"
	case "partner", "b2b":
		return "partner"
	case "internal", "private":
		return "internal"
	case "offline", "airgapped", "cold":
		return "offline"
	default:
		return "internet"
	}
}

func normalizeTier(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "tier-0", "p0":
		return "critical"
	case "important", "high", "tier-1", "p1":
		return "important"
	case "normal", "low", "standard", "tier-2", "p2":
		return "normal"
	default:
		return "important"
	}
}

func parseDurationYears(raw string) (float64, bool) {
	if foreverRe.MatchString(raw) {
		return foreverYears, true
	}
	m := durationRe.FindStringSubmatch(raw)
	if m == nil {
		return 0, false
	}
	val, err := strconv.ParseFloat(strings.Replace(m[1], ",", ".", 1), 64)
	if err != nil {
		return 0, false
	}
	unit := strings.ToLower(m[2])
	switch unit {
	case "", "y", "yr", "yrs", "year", "years", "yıl", "yil", "sene":
		return val, true
	case "m", "mo", "mos", "month", "months", "ay":
		return val / 12.0, true
	case "w", "wk", "week", "weeks", "hafta":
		return val * 7 / daysPerYear, true
	case "d", "day", "days", "gün", "gun":
		return val / daysPerYear, true
	case "h", "hr", "hrs", "hour", "hours", "saat":
		return val / (24.0 * daysPerYear), true
	default:
		return 0, false
	}
}

func extFloat(ext map[string]any, key string) (float64, bool) {
	if ext == nil {
		return 0, false
	}
	v, ok := ext[key]
	if !ok {
		return 0, false
	}
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case string:
		return parseDurationYears(x)
	default:
		return 0, false
	}
}

func extString(ext map[string]any, key string) string {
	if ext == nil {
		return ""
	}
	if s, ok := ext[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func extBool(ext map[string]any, key string) (bool, bool) {
	if ext == nil {
		return false, false
	}
	b, ok := ext[key].(bool)
	return b, ok
}

func containsRule(rules []string, target string) bool {
	for _, r := range rules {
		if r == target {
			return true
		}
	}
	return false
}

func hasFlag(flags []string, target string) bool {
	for _, f := range flags {
		if f == target {
			return true
		}
	}
	return false
}

func addFlag(it *Item, f string) {
	if !hasFlag(it.Flags, f) {
		it.Flags = append(it.Flags, f)
		sort.Strings(it.Flags)
	}
}

func addBadge(it *Item, b string) {
	if !hasFlag(it.Badges, b) {
		it.Badges = append(it.Badges, b)
		sort.Strings(it.Badges)
	}
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// OperationalDeadlineDate is a tiny helper for private PKI display.
func (it *Item) OperationalDeadlineDate() string {
	if it.Operational != nil {
		return it.Operational.Date
	}
	return ""
}
