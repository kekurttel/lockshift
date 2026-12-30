package diff

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"github.com/kekurttel/lockshift/internal/model"
)

func parseInventory(data []byte) (*model.Inventory, error) {
	if len(data) > MaxSnapshotBytes {
		return nil, fmt.Errorf("inventory snapshot exceeds %d bytes cap", MaxSnapshotBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty inventory snapshot")
	}
	// Ensure required envelope looks like an inventory object (reject {} or probe JSON).
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, fmt.Errorf("invalid inventory JSON: %w", err)
	}
	if _, hasAssets := raw["assets"]; !hasAssets {
		return nil, errors.New("invalid inventory snapshot: missing 'assets' field")
	}
	var inv model.Inventory
	if err := json.Unmarshal(trimmed, &inv); err != nil {
		return nil, fmt.Errorf("decode inventory: %w", err)
	}
	return &inv, nil
}

// DiffInventory compares two inventory.json snapshots deterministically and flags
// regressions (such as pqc -> classical, hybrid -> classical-only, classical weakening,
// use changes, or newly introduced posture conflicts).
func DiffInventory(oldBytes, newBytes []byte) (*InventoryDiff, error) {
	oldInv, err := parseInventory(oldBytes)
	if err != nil {
		return nil, fmt.Errorf("old inventory: %w", err)
	}
	newInv, err := parseInventory(newBytes)
	if err != nil {
		return nil, fmt.Errorf("new inventory: %w", err)
	}

	oldMap := make(map[string]model.Asset, len(oldInv.Assets))
	for _, a := range oldInv.Assets {
		oldMap[a.ID] = a
	}
	newMap := make(map[string]model.Asset, len(newInv.Assets))
	for _, a := range newInv.Assets {
		newMap[a.ID] = a
	}

	res := &InventoryDiff{
		Kind:    "inventory",
		Added:   []InventoryAssetRef{},
		Removed: []InventoryAssetRef{},
		Changed: []InventoryAssetChange{},
		Summary: InventoryDiffSummary{
			OldAssets: len(oldMap),
			NewAssets: len(newMap),
		},
	}

	for id, na := range newMap {
		oa, existed := oldMap[id]
		if !existed {
			ref := assetRef(na)
			if isBadNewAsset(na) {
				ref.Regression = true
				ref.Reason = newAssetRegressionReason(na)
				res.Summary.Regressions++
			}
			res.Added = append(res.Added, ref)
			continue
		}
		changes, sev, reg, imp := compareAssets(oa, na)
		if len(changes) > 0 {
			sortFieldChanges(changes)
			res.Changed = append(res.Changed, InventoryAssetChange{
				ID:         id,
				System:     na.System,
				Kind:       string(na.Kind),
				Location:   na.Locator.Canonical,
				Regression: reg,
				Severity:   sev,
				Changes:    changes,
			})
			if reg {
				res.Summary.Regressions++
			} else if imp {
				res.Summary.Improvements++
			}
		}
	}

	for id, oa := range oldMap {
		if _, exists := newMap[id]; !exists {
			res.Removed = append(res.Removed, assetRef(oa))
		}
	}

	sort.Slice(res.Added, func(i, j int) bool { return res.Added[i].ID < res.Added[j].ID })
	sort.Slice(res.Removed, func(i, j int) bool { return res.Removed[i].ID < res.Removed[j].ID })
	sort.Slice(res.Changed, func(i, j int) bool { return res.Changed[i].ID < res.Changed[j].ID })

	res.Summary.Added = len(res.Added)
	res.Summary.Removed = len(res.Removed)
	res.Summary.Changed = len(res.Changed)
	res.Summary.HasRegression = res.Summary.Regressions > 0
	return res, nil
}

func assetRef(a model.Asset) InventoryAssetRef {
	conflict := ""
	if a.Conflict != nil {
		conflict = *a.Conflict
	}
	return InventoryAssetRef{
		ID:        a.ID,
		System:    a.System,
		Kind:      string(a.Kind),
		Use:       string(a.Use),
		Family:    a.Algorithm.Family,
		Name:      a.Algorithm.Name,
		Quantum:   string(a.Quantum),
		Classical: string(a.Classical),
		Posture:   string(a.Posture),
		State:     string(a.State),
		Conflict:  conflict,
		Location:  a.Locator.Canonical,
	}
}

func isBadNewAsset(a model.Asset) bool {
	if a.State == model.StateGone || a.State == model.StateSuppressed {
		return false
	}
	if a.Quantum == model.QuantumBroken || a.Quantum == model.QuantumWeakened {
		return true
	}
	if a.Classical == model.ClassicalWeak || a.Classical == model.ClassicalBroken {
		return true
	}
	if a.Conflict != nil && *a.Conflict != "" {
		return true
	}
	switch a.Posture {
	case model.PostureClassicalOnly, model.PostureOffExplicit, model.PostureOffVersion,
		model.PostureOffProtocol, model.PostureSizeIntolerant, model.PostureProtocolError:
		return true
	}
	return false
}

func newAssetRegressionReason(a model.Asset) string {
	if a.Conflict != nil && *a.Conflict != "" {
		return "new conflict: " + *a.Conflict
	}
	if a.Classical == model.ClassicalBroken || a.Classical == model.ClassicalWeak {
		return "new classically " + string(a.Classical) + " asset"
	}
	if a.Quantum == model.QuantumBroken || a.Quantum == model.QuantumWeakened {
		return "new quantum-" + string(a.Quantum) + " asset"
	}
	return "new posture " + string(a.Posture)
}

func compareAssets(o, n model.Asset) (changes []FieldChange, sev Severity, hasReg bool, hasImp bool) {
	sev = SeverityInfo
	add := func(fc FieldChange) {
		changes = append(changes, fc)
		if fc.Regression {
			hasReg = true
			sev = maxSeverity(sev, fc.Severity)
		}
	}

	// Quantum status
	if o.Quantum != n.Quantum {
		or, okO := quantumRank(o.Quantum)
		nr, okN := quantumRank(n.Quantum)
		reg := false
		fSev := SeverityInfo
		note := ""
		if okO && okN && nr < or {
			reg = true
			fSev = SeverityCritical
			note = fmt.Sprintf("quantum regression: %s -> %s", o.Quantum, n.Quantum)
		} else if okO && okN && nr > or {
			hasImp = true
			note = fmt.Sprintf("quantum improved: %s -> %s", o.Quantum, n.Quantum)
		}
		add(FieldChange{Field: "quantum", Old: string(o.Quantum), New: string(n.Quantum), Regression: reg, Severity: fSev, Note: note})
	}

	// Classical status
	if o.Classical != n.Classical {
		or, okO := classicalRank(o.Classical)
		nr, okN := classicalRank(n.Classical)
		reg := false
		fSev := SeverityInfo
		note := ""
		if okO && okN && nr < or {
			reg = true
			if n.Classical == model.ClassicalWarned {
				fSev = SeverityWarning
			} else {
				fSev = SeverityCritical
			}
			note = fmt.Sprintf("classical regression: %s -> %s", o.Classical, n.Classical)
		} else if okO && okN && nr > or {
			hasImp = true
			note = fmt.Sprintf("classical improved: %s -> %s", o.Classical, n.Classical)
		}
		add(FieldChange{Field: "classical", Old: string(o.Classical), New: string(n.Classical), Regression: reg, Severity: fSev, Note: note})
	}

	// Posture
	if o.Posture != n.Posture {
		or, okO := postureRank(o.Posture)
		nr, okN := postureRank(n.Posture)
		reg := false
		fSev := SeverityInfo
		note := ""
		if okO && okN && nr < or {
			reg = true
			fSev = SeverityCritical
			note = fmt.Sprintf("posture downgrade: %s -> %s", o.Posture, n.Posture)
		} else if okO && okN && nr > or {
			hasImp = true
			note = fmt.Sprintf("posture improved: %s -> %s", o.Posture, n.Posture)
		}
		add(FieldChange{Field: "posture", Old: string(o.Posture), New: string(n.Posture), Regression: reg, Severity: fSev, Note: note})
	}

	// Config posture
	if o.ConfigPosture != n.ConfigPosture {
		add(FieldChange{Field: "config_posture", Old: o.ConfigPosture, New: n.ConfigPosture, Severity: SeverityInfo})
	}

	// Diversity
	if o.Diversity != n.Diversity {
		reg := (o.Diversity == model.DiversityHybrid || o.Diversity == model.DiversityHashBased) &&
			(n.Diversity == model.DiversityClassical || n.Diversity == model.DiversityLatticeOnly)
		fSev := SeverityInfo
		note := ""
		if reg {
			fSev = SeverityWarning
			note = fmt.Sprintf("diversity narrowed: %s -> %s", o.Diversity, n.Diversity)
		}
		add(FieldChange{Field: "diversity", Old: string(o.Diversity), New: string(n.Diversity), Regression: reg, Severity: fSev, Note: note})
	}

	// Use
	if o.Use != n.Use {
		add(FieldChange{
			Field:      "use",
			Old:        string(o.Use),
			New:        string(n.Use),
			Regression: true,
			Severity:   SeverityWarning,
			Note:       "cryptographic use changed (verify Mosca clock and recipe)",
		})
	}

	// Conflict
	oc, nc := "", ""
	if o.Conflict != nil {
		oc = *o.Conflict
	}
	if n.Conflict != nil {
		nc = *n.Conflict
	}
	if oc != nc {
		reg := nc != "" && oc == ""
		fSev := SeverityInfo
		note := ""
		if reg {
			fSev = SeverityCritical
			note = "new posture conflict detected"
		} else if nc == "" && oc != "" {
			hasImp = true
			note = "posture conflict resolved"
		}
		add(FieldChange{Field: "conflict", Old: oc, New: nc, Regression: reg, Severity: fSev, Note: note})
	}

	// Algorithm details
	if o.Algorithm.Family != n.Algorithm.Family {
		add(FieldChange{Field: "algorithm.family", Old: o.Algorithm.Family, New: n.Algorithm.Family, Severity: SeverityInfo})
	}
	if o.Algorithm.Name != n.Algorithm.Name {
		add(FieldChange{Field: "algorithm.name", Old: o.Algorithm.Name, New: n.Algorithm.Name, Severity: SeverityInfo})
	}
	ob, nb := intPtrStr(o.Algorithm.Bits), intPtrStr(n.Algorithm.Bits)
	if ob != nb {
		reg := o.Algorithm.Bits != nil && n.Algorithm.Bits != nil && *n.Algorithm.Bits < *o.Algorithm.Bits
		fSev := SeverityInfo
		note := ""
		if reg {
			fSev = SeverityWarning
			note = "key size decreased"
		}
		add(FieldChange{Field: "algorithm.bits", Old: ob, New: nb, Regression: reg, Severity: fSev, Note: note})
	}
	ocv, ncv := strPtrStr(o.Algorithm.Curve), strPtrStr(n.Algorithm.Curve)
	if ocv != ncv {
		add(FieldChange{Field: "algorithm.curve", Old: ocv, New: ncv, Severity: SeverityInfo})
	}

	// Lifecycle state
	if o.State != n.State {
		reg := (o.State == model.StateProved || o.State == model.StateApplied) && n.State == model.StateOpen
		fSev := SeverityInfo
		note := ""
		if reg {
			fSev = SeverityWarning
			note = "asset reopened after being applied/proved"
		} else if n.State == model.StateProved || n.State == model.StateGone {
			hasImp = true
		}
		add(FieldChange{Field: "state", Old: string(o.State), New: string(n.State), Regression: reg, Severity: fSev, Note: note})
	}

	return changes, sev, hasReg, hasImp
}

func quantumRank(q model.QuantumStatus) (int, bool) {
	switch q {
	case model.QuantumBroken:
		return 0, true
	case model.QuantumWeakened:
		return 1, true
	case model.QuantumUnknown:
		return 2, true
	case model.QuantumOK:
		return 3, true
	case model.QuantumPQC:
		return 4, true
	default:
		return -1, false
	}
}

func classicalRank(c model.ClassicalStatus) (int, bool) {
	switch c {
	case model.ClassicalBroken:
		return 0, true
	case model.ClassicalWeak:
		return 1, true
	case model.ClassicalWarned:
		return 2, true
	case model.ClassicalOK:
		return 3, true
	default:
		return -1, false
	}
}

func postureRank(p model.Posture) (int, bool) {
	switch p {
	case model.PostureProtocolError, model.PostureSizeIntolerant:
		return 0, true
	case model.PostureClassicalOnly, model.PostureOffExplicit, model.PostureOffVersion, model.PostureOffProtocol:
		return 1, true
	case model.PostureMixed, model.PostureUnknown:
		return 2, true
	case model.PostureOnNotPreferred:
		return 3, true
	case model.PostureHybridSupported:
		return 4, true
	case model.PostureHybridPreferred, model.PostureOn:
		return 5, true
	case model.PostureHybridOnly, model.PostureCNSAHybridOnly, model.PostureCNSAPureOnly:
		return 6, true
	default:
		return -1, false
	}
}

func intPtrStr(p *int) string {
	if p == nil {
		return ""
	}
	return strconv.Itoa(*p)
}

func strPtrStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
