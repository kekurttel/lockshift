package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/risk"
)

const (
	// OpenVEXContextV020 is the canonical JSON-LD context URI for OpenVEX v0.2.0.
	OpenVEXContextV020 = "https://openvex.dev/ns/v0.2.0"

	openVEXNonCertNote = "Planning and technical tracking export only — NOT a certification, formal audit, accreditation, or legal compliance statement."
)

var (
	rePrivateKeyBlock = regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	rePrivateKeyHdr   = regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	rePrivateKeyTail  = regexp.MustCompile(`(?i)-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
)

// sanitizeSecretsAndPaths strips PEM/PGP private key blocks/headers first and
// redacts local absolute paths in the remaining text so neither can swallow the other.
func sanitizeSecretsAndPaths(s string) string {
	s = rePrivateKeyBlock.ReplaceAllString(s, "[redacted-secret]")
	s = rePrivateKeyHdr.ReplaceAllString(s, "[redacted-secret]")
	s = rePrivateKeyTail.ReplaceAllString(s, "[redacted-secret]")
	parts := strings.Split(s, "[redacted-secret]")
	for i, p := range parts {
		parts[i] = redactLocalPaths(p)
	}
	return strings.Join(parts, "[redacted-secret]")
}

// sanitizeExportText strips PEM/PGP private key blocks/headers, redacts local
// absolute filesystem paths, folds newlines, and renders terminal/bidi controls
// visibly so exports never leak secrets or host layout.
func sanitizeExportText(s string) string {
	return safeText(sanitizeSecretsAndPaths(s))
}

type openVEXDocument struct {
	Context     string             `json:"@context"`
	ID          string             `json:"@id"`
	Author      string             `json:"author"`
	Role        string             `json:"role"`
	Tooling     string             `json:"tooling,omitempty"`
	Timestamp   string             `json:"timestamp"`
	LastUpdated string             `json:"last_updated"`
	Version     int                `json:"version"`
	Statements  []openVEXStatement `json:"statements"`
}

type openVEXStatement struct {
	Vulnerability       openVEXVulnerability `json:"vulnerability"`
	Timestamp           string               `json:"timestamp"`
	Products            []openVEXProduct     `json:"products"`
	Status              string               `json:"status"`
	StatusNotes         string               `json:"status_notes,omitempty"`
	Justification       string               `json:"justification,omitempty"`
	ImpactStatement     string               `json:"impact_statement,omitempty"`
	ActionStatement     string               `json:"action_statement,omitempty"`
	ActionStatementTime string               `json:"action_statement_timestamp,omitempty"`
}

type openVEXVulnerability struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type openVEXProduct struct {
	ID          string            `json:"@id"`
	Identifiers map[string]string `json:"identifiers,omitempty"`
}

// ExportOpenVEX renders a valid OpenVEX v0.2.0 JSON document derived honestly
// from the workspace inventory, risk lanes, formal exceptions, and coverage gaps.
//
// It never calls time.Now(), never claims safety or certification, strips private
// key material and local absolute paths, and treats expired/revoked exceptions as
// non-active.
func ExportOpenVEX(in ReportInput) ([]byte, error) {
	if in.Inventory == nil {
		return nil, fmt.Errorf("nil inventory")
	}

	s := ComputeSummary(in)
	ts := resolveOpenVEXTimestamp(s, in.Inventory)

	riskByAsset := make(map[string]risk.Item)
	if in.Risk != nil {
		for _, it := range in.Risk.Items {
			riskByAsset[it.AssetID] = it
		}
	}

	excByID := make(map[string]model.Exception)
	excByAsset := make(map[string]model.Exception)
	if in.Exceptions != nil {
		for _, exc := range in.Exceptions.Exceptions {
			if exc.ID != "" {
				excByID[exc.ID] = exc
			}
			if exc.AssetID != "" {
				// Prefer an active/expiring-soon record if multiple entries share an asset ID.
				prev, exists := excByAsset[exc.AssetID]
				if !exists || isValidExceptionState(effectiveExceptionState(exc, s.AsOf)) && !isValidExceptionState(effectiveExceptionState(prev, s.AsOf)) {
					excByAsset[exc.AssetID] = exc
				}
			}
		}
	}

	statements := make([]openVEXStatement, 0, len(in.Inventory.Assets)+1)
	for _, a := range exportAssets(in.Inventory) {
		it, hasRisk := riskByAsset[a.ID]
		exc, hasExc := lookupAssetException(a, excByID, excByAsset)
		stmt := buildAssetVEXStatement(a, it, hasRisk, exc, hasExc, s.AsOf, ts)
		statements = append(statements, stmt)
	}

	gaps := sanitizeVEXGaps(coverageGaps(in.Inventory.Coverage, s.HostsNotProbed, "en"))
	notCoveredMeta := "none recorded (still not exhaustive; Lockshift only inspects supported artifacts and confirmed probes)"
	if !s.CoverageComplete || len(gaps) > 0 {
		if len(gaps) > 0 {
			notCoveredMeta = strings.Join(gaps, "; ")
		} else {
			notCoveredMeta = "scan coverage incomplete"
		}
		notes := fmt.Sprintf("Coverage is incomplete or excludes scope; not_covered: %s. Uninspected artifacts are NOT assessed or cleared. %s", notCoveredMeta, openVEXNonCertNote)
		statements = append(statements, openVEXStatement{
			Vulnerability: openVEXVulnerability{
				Name:        "LOCKSHIFT-NOT-COVERED",
				Description: "Uninspected or excluded cryptographic scope in workspace scan",
			},
			Timestamp: ts,
			Products: []openVEXProduct{{
				ID: vexWorkspaceProductID(s.WorkspaceID),
			}},
			Status:      "under_investigation",
			StatusNotes: sanitizeExportText(notes),
		})
	}

	wsID := sanitizeExportText(s.WorkspaceID)
	if wsID == "" {
		wsID = "workspace"
	}
	docID := openVEXDocID(wsID, ts, statements)

	tooling := fmt.Sprintf("lockshift/%s | not_covered: %s | %s",
		sanitizeExportText(s.ToolVersion),
		notCoveredMeta,
		openVEXNonCertNote,
	)

	doc := openVEXDocument{
		Context:     OpenVEXContextV020,
		ID:          docID,
		Author:      "Lockshift " + sanitizeExportText(s.ToolVersion),
		Role:        sanitizeExportText("Lockshift PQC inventory export — " + openVEXNonCertNote),
		Tooling:     sanitizeExportText(tooling),
		Timestamp:   ts,
		LastUpdated: ts,
		Version:     1,
		Statements:  statements,
	}

	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal openvex: %w", err)
	}
	return append(b, '\n'), nil
}

func resolveOpenVEXTimestamp(s Summary, inv *model.Inventory) string {
	candidates := []string{s.GeneratedAt}
	if inv != nil {
		candidates = append(candidates, inv.GeneratedAt)
	}
	if s.AsOf != "" && len(s.AsOf) >= 10 {
		candidates = append(candidates, s.AsOf[:10]+"T00:00:00Z")
	}
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c != "" {
			return c
		}
	}
	return "1970-01-01T00:00:00Z"
}

func openVEXDocID(wsID, ts string, stmts []openVEXStatement) string {
	raw, _ := json.Marshal(stmts)
	sum := sha256.Sum256(append([]byte(wsID+"\n"+ts+"\n"), raw...))
	return fmt.Sprintf("https://lockshift.invalid/openvex/%s/%s", url.PathEscape(wsID), hex.EncodeToString(sum[:8]))
}

func vexWorkspaceProductID(wsID string) string {
	id := sanitizeExportText(wsID)
	if id == "" {
		id = "workspace"
	}
	return "urn:lockshift:workspace:" + url.PathEscape(id)
}

func vexProductForAsset(a model.Asset) openVEXProduct {
	assetID := sanitizeExportText(a.ID)
	if assetID == "" {
		assetID = "unknown"
	}
	identifiers := map[string]string{
		"lockshift:asset_id": assetID,
	}
	if pkg := sanitizeExportText(a.Locator.Package); pkg != "" {
		purl := "pkg:generic/" + url.PathEscape(pkg)
		if ver := sanitizeExportText(a.Locator.PackageVersion); ver != "" {
			purl += "@" + url.PathEscape(ver)
		}
		identifiers["purl"] = purl
		return openVEXProduct{
			ID:          purl,
			Identifiers: identifiers,
		}
	}
	return openVEXProduct{
		ID:          "urn:lockshift:asset:" + url.PathEscape(assetID),
		Identifiers: identifiers,
	}
}

func isValidExceptionState(st model.ExceptionState) bool {
	return st == model.ExceptionActive || st == model.ExceptionExpiringSoon
}

func lookupAssetException(a model.Asset, byID, byAsset map[string]model.Exception) (model.Exception, bool) {
	if a.ExceptionID != nil && strings.TrimSpace(*a.ExceptionID) != "" {
		if exc, ok := byID[strings.TrimSpace(*a.ExceptionID)]; ok {
			return exc, true
		}
	}
	if exc, ok := byAsset[a.ID]; ok {
		return exc, true
	}
	return model.Exception{}, false
}

func sanitizeVEXGaps(gaps []string) []string {
	out := make([]string, 0, len(gaps))
	for _, g := range gaps {
		s := sanitizeExportText(g)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func assetAlgLabel(a model.Asset) string {
	fam := sanitizeExportText(a.Algorithm.Family)
	name := sanitizeExportText(a.Algorithm.Name)
	switch {
	case fam != "" && name != "" && !strings.EqualFold(fam, name):
		return fam + " " + name
	case name != "":
		return name
	case fam != "":
		return fam
	default:
		return "unknown algorithm"
	}
}

func buildAssetVEXStatement(a model.Asset, it risk.Item, hasRisk bool, exc model.Exception, hasExc bool, asOf, ts string) openVEXStatement {
	alg := assetAlgLabel(a)
	prod := vexProductForAsset(a)
	base := openVEXStatement{
		Timestamp: ts,
		Products:  []openVEXProduct{prod},
	}

	// Track expired/revoked exception context without letting it suppress risk.
	var staleExcNote string
	if hasExc {
		eff := effectiveExceptionState(exc, asOf)
		if isValidExceptionState(eff) {
			reason := sanitizeExportText(exc.Reason)
			if reason == "" {
				reason = "no reason recorded"
			}
			until := sanitizeExportText(exc.Until)
			if until == "" {
				until = "unspecified"
			}
			excID := sanitizeExportText(exc.ID)
			if excID == "" {
				excID = "exception"
			}
			msg := fmt.Sprintf("Formal exception %s (%s, expires %s): %s. This exception does not eliminate cryptographic risk and is not a certification.",
				excID, eff, until, reason)
			base.Vulnerability = openVEXVulnerability{
				Name:        "LOCKSHIFT-EXCEPTION",
				Description: fmt.Sprintf("Formally excepted cryptographic finding (%s)", alg),
			}
			base.Status = "under_investigation"
			base.ImpactStatement = msg
			base.StatusNotes = msg
			return base
		}
		staleExcNote = fmt.Sprintf(" Prior exception %s is %s (until %s).", sanitizeExportText(exc.ID), eff, sanitizeExportText(exc.Until))
	} else if a.State == model.StateExcepted {
		excRef := "unspecified"
		if a.ExceptionID != nil && strings.TrimSpace(*a.ExceptionID) != "" {
			excRef = sanitizeExportText(*a.ExceptionID)
		}
		msg := fmt.Sprintf("Asset is marked excepted (ref: %s), but no matching active exception record with expiry was found in exceptions.yaml. Verify exception status and expiry; this is not a certification.", excRef)
		base.Vulnerability = openVEXVulnerability{
			Name:        "LOCKSHIFT-EXCEPTION",
			Description: fmt.Sprintf("Excepted cryptographic finding awaiting verification (%s)", alg),
		}
		base.Status = "under_investigation"
		base.ImpactStatement = msg
		base.StatusNotes = msg
		return base
	}

	// 1. Proved remediation.
	if a.State == model.StateProved {
		base.Vulnerability = openVEXVulnerability{
			Name:        "LOCKSHIFT-REMEDIATION-PROVED",
			Description: fmt.Sprintf("Cryptographic remediation verified for %s", alg),
		}
		base.Status = "fixed"
		base.StatusNotes = sanitizeExportText("Remediation proved in workspace evidence (" + alg + "). " + openVEXNonCertNote + staleExcNote)
		return base
	}

	// 2. Suppressed in source (never claims "fixed" or "not_affected").
	if a.State == model.StateSuppressed || (a.Suppression != nil && !a.Suppression.Expired) {
		reason := "no reason recorded"
		rule := "unknown"
		if a.Suppression != nil {
			if r := sanitizeExportText(a.Suppression.Reason); r != "" {
				reason = r
			}
			if id := sanitizeExportText(a.Suppression.RuleID); id != "" {
				rule = id
			}
		}
		base.Vulnerability = openVEXVulnerability{
			Name:        "LOCKSHIFT-SUPPRESSED",
			Description: fmt.Sprintf("In-source suppressed cryptographic finding (%s)", alg),
		}
		base.Status = "under_investigation"
		base.StatusNotes = sanitizeExportText(fmt.Sprintf("Suppressed by %s: %s. Suppression does not eliminate cryptographic risk and is not a certification.%s", rule, reason, staleExcNote))
		return base
	}

	// 3. Determine effective lane (prefer risk engine output when present).
	lane := risk.Lane("")
	if hasRisk {
		lane = it.Lane
	}

	warnedNote := ""
	if a.Classical == model.ClassicalWarned {
		warnedNote = " Note: agencies advise 384-bit as a precaution; no public break of 256-bit curves is known."
	}

	// 4. Affected states: broken-today, classical-weak, operational-deadline, quantum-read-later, quantum-forge-later.
	//    tell-us stays under_investigation unless classically broken/weak.
	switch {
	case lane == risk.LaneBrokenToday || a.Classical == model.ClassicalBroken:
		base.Vulnerability = openVEXVulnerability{
			Name:        "LOCKSHIFT-BROKEN-TODAY",
			Description: fmt.Sprintf("Classically broken cryptographic primitive (%s)", alg),
		}
		base.Status = "affected"
		base.ActionStatement = sanitizeExportText(fmt.Sprintf("Replace classically broken primitive (%s) immediately and rotate affected keys or certificates.%s", alg, staleExcNote))
		base.ActionStatementTime = ts
		base.StatusNotes = sanitizeExportText(fmt.Sprintf("quantum=%s classical=%s.%s", a.Quantum, a.Classical, staleExcNote))
		return base

	case lane == risk.LaneClassicalWeak || a.Classical == model.ClassicalWeak:
		base.Vulnerability = openVEXVulnerability{
			Name:        "LOCKSHIFT-CLASSICAL-WEAK",
			Description: fmt.Sprintf("Classically weak cryptographic primitive (%s)", alg),
		}
		base.Status = "affected"
		base.ActionStatement = sanitizeExportText(fmt.Sprintf("Upgrade classically weak primitive (%s) to currently approved parameters.%s", alg, staleExcNote))
		base.ActionStatementTime = ts
		base.StatusNotes = sanitizeExportText(fmt.Sprintf("quantum=%s classical=%s.%s", a.Quantum, a.Classical, staleExcNote))
		return base

	case lane == risk.LaneOperationalDeadline:
		dlNote := ""
		if it.Operational != nil && it.Operational.Date != "" {
			dlNote = fmt.Sprintf(" Operational public PKI deadline: %s.", sanitizeExportText(it.Operational.Date))
		} else if a.OperationalDeadline != nil && a.OperationalDeadline.Date != "" {
			dlNote = fmt.Sprintf(" Operational public PKI deadline: %s.", sanitizeExportText(a.OperationalDeadline.Date))
		}
		base.Vulnerability = openVEXVulnerability{
			Name:        "LOCKSHIFT-OPERATIONAL-DEADLINE",
			Description: fmt.Sprintf("Public PKI operational deadline affects %s", alg),
		}
		base.Status = "affected"
		base.ActionStatement = sanitizeExportText(fmt.Sprintf("Plan certificate/chain migration before the operational deadline.%s Browser P-256 CA deadlines do not cover private PKI.%s%s", dlNote, warnedNote, staleExcNote))
		base.ActionStatementTime = ts
		return base

	case lane == risk.LaneQuantumReadLater:
		base.Vulnerability = openVEXVulnerability{
			Name:        "LOCKSHIFT-QUANTUM-READ-LATER",
			Description: fmt.Sprintf("Harvest-now-decrypt-later exposure (%s)", alg),
		}
		base.Status = "affected"
		base.ActionStatement = sanitizeExportText(fmt.Sprintf("Migrate key establishment (%s) to hybrid post-quantum group X25519MLKEM768 against profile planning dates (not a predicted Q-day).%s%s", alg, warnedNote, staleExcNote))
		base.ActionStatementTime = ts
		return base

	case lane == risk.LaneQuantumForgeLater:
		base.Vulnerability = openVEXVulnerability{
			Name:        "LOCKSHIFT-QUANTUM-FORGE-LATER",
			Description: fmt.Sprintf("Long-term signature/authentication quantum exposure (%s)", alg),
		}
		base.Status = "affected"
		base.ActionStatement = sanitizeExportText(fmt.Sprintf("Track migration of %s toward standardized post-quantum or hybrid signatures as ecosystem support matures (profile planning date, not a predicted Q-day).%s%s", alg, warnedNote, staleExcNote))
		base.ActionStatementTime = ts
		return base

	case lane == risk.LaneTellUs:
		base.Vulnerability = openVEXVulnerability{
			Name:        "LOCKSHIFT-UNDER-INVESTIGATION",
			Description: fmt.Sprintf("Cryptographic asset awaiting context (%s)", alg),
		}
		base.Status = "under_investigation"
		base.StatusNotes = sanitizeExportText(fmt.Sprintf("Missing or unresolved parameters/usage for %s (quantum=%s, classical=%s, params=%s); answer follow-up questions before classifying. %s%s",
			alg, a.Quantum, a.Classical, sanitizeExportText(a.Algorithm.Params), openVEXNonCertNote, staleExcNote))
		return base
	}

	// 5. Fallback when no risk report lane exists or lane is diversity/profile-only/inventory.
	switch a.Quantum {
	case model.QuantumPQC:
		base.Vulnerability = openVEXVulnerability{
			Name:        "LOCKSHIFT-PQC-ASSESSMENT",
			Description: fmt.Sprintf("Post-quantum algorithm inventory entry (%s)", alg),
		}
		base.Status = "not_affected"
		base.Justification = "vulnerable_code_not_present"
		base.ImpactStatement = sanitizeExportText(fmt.Sprintf("Asset uses post-quantum algorithm %s. %s", alg, openVEXNonCertNote))
		var notes []string
		norm := strings.ToUpper(strings.ReplaceAll(a.Algorithm.Name, "-", ""))
		if containsFlag(a.Flags, "mlkem-512-discouraged") || strings.Contains(norm, "MLKEM512") {
			notes = append(notes, "ML-KEM-512 is discouraged by default; prefer ML-KEM-768 or ML-KEM-1024.")
		}
		if a.Diversity == model.DiversityLatticeOnly {
			notes = append(notes, "Diversity is lattice-only; track crypto-agility roadmap.")
		}
		if warnedNote != "" {
			notes = append(notes, strings.TrimSpace(warnedNote))
		}
		if staleExcNote != "" {
			notes = append(notes, strings.TrimSpace(staleExcNote))
		}
		base.StatusNotes = sanitizeExportText(strings.Join(notes, " "))
		return base

	case model.QuantumOK:
		base.Vulnerability = openVEXVulnerability{
			Name:        "LOCKSHIFT-PQC-ASSESSMENT",
			Description: fmt.Sprintf("Quantum-adequate algorithm inventory entry (%s)", alg),
		}
		base.Status = "not_affected"
		base.Justification = "vulnerable_code_not_present"
		base.ImpactStatement = sanitizeExportText(fmt.Sprintf("Algorithm %s is assessed as quantum-ok and classically acceptable. %s", alg, openVEXNonCertNote))
		if warnedNote != "" || staleExcNote != "" {
			base.StatusNotes = sanitizeExportText(strings.TrimSpace(warnedNote + staleExcNote))
		}
		return base

	case model.QuantumBroken, model.QuantumWeakened:
		vulnName := "LOCKSHIFT-QUANTUM-EXPOSED"
		action := fmt.Sprintf("Plan migration of %s toward hybrid post-quantum or quantum-adequate alternatives against profile planning dates (not a predicted Q-day).%s%s", alg, warnedNote, staleExcNote)
		if a.Kind == model.KindKeyExchange || a.Kind == model.KindPublicKeyEncryption || a.Role == model.RoleAgree || a.Use == model.UseTransportKEX || a.Use == model.UseDataEncryption {
			vulnName = "LOCKSHIFT-QUANTUM-READ-LATER"
			action = fmt.Sprintf("Migrate key establishment (%s) to hybrid post-quantum group X25519MLKEM768 against profile planning dates (not a predicted Q-day).%s%s", alg, warnedNote, staleExcNote)
		} else if a.Kind == model.KindSignature || a.Kind == model.KindCertificate || a.Kind == model.KindToken || a.Role == model.RoleSign || a.Role == model.RoleVerify {
			vulnName = "LOCKSHIFT-QUANTUM-FORGE-LATER"
			action = fmt.Sprintf("Track migration of %s toward standardized post-quantum or hybrid signatures (profile planning date, not a predicted Q-day).%s%s", alg, warnedNote, staleExcNote)
		}
		base.Vulnerability = openVEXVulnerability{
			Name:        vulnName,
			Description: fmt.Sprintf("Quantum-exposed cryptographic primitive (%s)", alg),
		}
		base.Status = "affected"
		base.ActionStatement = sanitizeExportText(action)
		base.ActionStatementTime = ts
		return base

	default:
		// unknown, n/a without risk lane, classical-warned only, etc.
		note := fmt.Sprintf("Asset (%s) requires further review (quantum=%s, classical=%s, params=%s). %s%s",
			alg, a.Quantum, a.Classical, sanitizeExportText(a.Algorithm.Params), openVEXNonCertNote, staleExcNote)
		if lane == risk.LaneClassicalWarned {
			note = fmt.Sprintf("Precautionary 256-bit curve advisory (%s); agencies advise 384-bit as a precaution, no public break is known.%s", alg, staleExcNote)
		}
		base.Vulnerability = openVEXVulnerability{
			Name:        "LOCKSHIFT-UNDER-INVESTIGATION",
			Description: fmt.Sprintf("Cryptographic asset pending assessment (%s)", alg),
		}
		base.Status = "under_investigation"
		base.StatusNotes = sanitizeExportText(note)
		return base
	}
}
