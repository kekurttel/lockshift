package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kekurttel/lockshift/internal/risk"
)

// escapePromLabel escapes a Prometheus label value per text exposition format 0.0.4:
// backslash -> \\, double-quote -> \", newline -> \n.
// Secrets, absolute host paths, and terminal/bidi control characters are sanitized first.
func escapePromLabel(s string) string {
	s = sanitizeSecretsAndPaths(s)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")

	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			if isTerminalControl(r) {
				fmt.Fprintf(&b, "<U+%04X>", r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

type promAssetKey struct {
	lane      string
	kind      string
	quantum   string
	classical string
}

// ExportPrometheus renders Lockshift metrics in Prometheus text exposition format (0.0.4).
// It emits only aggregate gauges with sanitized labels — zero private keys, zero host paths,
// and zero PII. It never calls time.Now().
func ExportPrometheus(in ReportInput) ([]byte, error) {
	if in.Inventory == nil {
		return nil, fmt.Errorf("nil inventory")
	}

	s := ComputeSummary(in)

	riskByAsset := make(map[string]risk.Item)
	if in.Risk != nil {
		for _, it := range in.Risk.Items {
			riskByAsset[it.AssetID] = it
		}
	}

	// 1. lockshift_assets_total{lane,kind,quantum,classical}
	assetCounts := make(map[promAssetKey]int)
	for _, a := range exportAssets(in.Inventory) {
		lane := "inventory"
		if it, ok := riskByAsset[a.ID]; ok && it.Lane != "" {
			lane = string(it.Lane)
		}
		k := promAssetKey{
			lane:      escapePromLabel(lane),
			kind:      escapePromLabel(string(a.Kind)),
			quantum:   escapePromLabel(string(a.Quantum)),
			classical: escapePromLabel(string(a.Classical)),
		}
		assetCounts[k]++
	}
	assetKeys := make([]promAssetKey, 0, len(assetCounts))
	for k := range assetCounts {
		assetKeys = append(assetKeys, k)
	}
	sort.Slice(assetKeys, func(i, j int) bool {
		if assetKeys[i].lane != assetKeys[j].lane {
			return assetKeys[i].lane < assetKeys[j].lane
		}
		if assetKeys[i].kind != assetKeys[j].kind {
			return assetKeys[i].kind < assetKeys[j].kind
		}
		if assetKeys[i].quantum != assetKeys[j].quantum {
			return assetKeys[i].quantum < assetKeys[j].quantum
		}
		return assetKeys[i].classical < assetKeys[j].classical
	})

	// 2. lockshift_operational_deadline_days{target} for public P-256 CA deadlines if present.
	deadlines := collectPublicP256Deadlines(in, s.AsOf)
	deadlineTargets := make([]string, 0, len(deadlines))
	for target := range deadlines {
		deadlineTargets = append(deadlineTargets, target)
	}
	sort.Strings(deadlineTargets)

	// 3. lockshift_exceptions_total{state}
	excCounts := map[string]int{
		"active":        0,
		"expiring-soon": 0,
		"expired":       0,
		"revoked":       0,
	}
	if in.Exceptions != nil {
		for _, exc := range in.Exceptions.Exceptions {
			st := string(effectiveExceptionState(exc, s.AsOf))
			if st == "" {
				st = "active"
			}
			excCounts[st]++
		}
	}
	excStates := make([]string, 0, len(excCounts))
	for st := range excCounts {
		excStates = append(excStates, st)
	}
	sort.Strings(excStates)

	var b strings.Builder

	b.WriteString("# HELP lockshift_assets_total Non-gone cryptographic assets grouped by risk lane, kind, quantum status, and classical status.\n")
	b.WriteString("# TYPE lockshift_assets_total gauge\n")
	for _, k := range assetKeys {
		fmt.Fprintf(&b, "lockshift_assets_total{lane=\"%s\",kind=\"%s\",quantum=\"%s\",classical=\"%s\"} %d\n",
			k.lane, k.kind, k.quantum, k.classical, assetCounts[k])
	}

	covVal := 0
	if s.CoverageComplete {
		covVal = 1
	}
	b.WriteString("# HELP lockshift_coverage_complete Whether scan coverage is complete (1) or incomplete (0).\n")
	b.WriteString("# TYPE lockshift_coverage_complete gauge\n")
	fmt.Fprintf(&b, "lockshift_coverage_complete %d\n", covVal)

	b.WriteString("# HELP lockshift_kb_age_days Age of the embedded knowledge base in days as of the report planning date.\n")
	b.WriteString("# TYPE lockshift_kb_age_days gauge\n")
	fmt.Fprintf(&b, "lockshift_kb_age_days %d\n", s.KBAgeDays)

	staleVal := 0
	if s.KBStale {
		staleVal = 1
	}
	b.WriteString("# HELP lockshift_kb_stale Whether the embedded knowledge base is older than 45 days (1) or fresh (0).\n")
	b.WriteString("# TYPE lockshift_kb_stale gauge\n")
	fmt.Fprintf(&b, "lockshift_kb_stale %d\n", staleVal)

	if len(deadlineTargets) > 0 {
		b.WriteString("# HELP lockshift_operational_deadline_days Days remaining until public P-256 CA operational deadlines (negative when past).\n")
		b.WriteString("# TYPE lockshift_operational_deadline_days gauge\n")
		for _, target := range deadlineTargets {
			fmt.Fprintf(&b, "lockshift_operational_deadline_days{target=\"%s\"} %d\n", target, deadlines[target])
		}
	}

	b.WriteString("# HELP lockshift_exceptions_total Formal exceptions grouped by effective state.\n")
	b.WriteString("# TYPE lockshift_exceptions_total gauge\n")
	for _, st := range excStates {
		fmt.Fprintf(&b, "lockshift_exceptions_total{state=\"%s\"} %d\n", escapePromLabel(st), excCounts[st])
	}

	return []byte(b.String()), nil
}

func collectPublicP256Deadlines(in ReportInput, asOf string) map[string]int {
	out := make(map[string]int)
	add := func(target string, days int) {
		key := escapePromLabel(target)
		if key == "" {
			return
		}
		if prev, exists := out[key]; !exists || days < prev {
			out[key] = days
		}
	}

	if in.Risk != nil {
		for _, dl := range in.Risk.Deadlines {
			if !strings.EqualFold(dl.Scope, "public-pki") {
				continue
			}
			add(deadlineTargetID(dl.ID, dl.Vendor, dl.Date), dl.DaysRemaining)
		}
		for _, it := range in.Risk.Items {
			if it.Operational != nil && strings.EqualFold(it.Operational.Scope, "public-pki") {
				add(deadlineTargetID(it.Operational.ID, it.Operational.Vendor, it.Operational.Date), it.Operational.DaysRemaining)
			}
		}
	}

	if in.Inventory != nil {
		asOfT, hasAsOf := parseISODate(asOf)
		for _, a := range exportAssets(in.Inventory) {
			dl := a.OperationalDeadline
			if dl == nil || !strings.EqualFold(dl.Scope, "public-pki") {
				continue
			}
			dlT, ok := parseISODate(dl.Date)
			if !hasAsOf || !ok {
				continue
			}
			days := int(dlT.Sub(asOfT).Hours() / 24)
			target := deadlineTargetID("", dl.Vendor, dl.Date)
			if _, exists := out[escapePromLabel(target)]; !exists {
				add(target, days)
			}
		}
	}

	return out
}

func deadlineTargetID(id, vendor, date string) string {
	if s := strings.TrimSpace(id); s != "" {
		return s
	}
	v := strings.ToLower(strings.TrimSpace(vendor))
	d := strings.TrimSpace(date)
	switch {
	case v != "" && d != "":
		return v + "-" + d
	case v != "":
		return v
	case d != "":
		return "public-pki-" + d
	default:
		return "public-pki"
	}
}
