package diff

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/probe"
	"github.com/kekurttel/lockshift/internal/scan/config"
)

// CheckDrift detects configuration-vs-live drift between an intended OpenSSL/nginx
// group list string (e.g. "X25519MLKEM768/X25519:secp384r1") and a live probe JSON output
// (single HostProbeResult, []HostProbeResult, or raw TLSVerdictSummary).
func CheckDrift(intendedConfigGroup string, liveProbeBytes []byte) (*DriftReport, error) {
	intended := strings.TrimSpace(intendedConfigGroup)
	if intended == "" {
		return nil, errors.New("intended config group must not be empty")
	}
	verdict := config.JudgeOpenSSLGroups(intended)
	tiered := strings.Contains(intended, "/")

	probes, err := parseDriftProbeInput(liveProbeBytes)
	if err != nil {
		return nil, err
	}

	flags := append([]string(nil), verdict.Flags...)
	sort.Strings(flags)

	out := &DriftReport{
		Kind:                "drift",
		IntendedConfigGroup: intended,
		IntendedPosture:     verdict.Posture,
		IntendedFamily:      verdict.Family,
		IntendedTiered:      tiered,
		IntendedFlags:       flags,
		Findings:            []DriftFinding{},
	}

	for _, r := range probes {
		f := evaluateHostDrift(verdict, tiered, r)
		out.Findings = append(out.Findings, f)
		out.Summary.HostsChecked++
		switch f.Status {
		case DriftInSync:
			out.Summary.InSync++
		case DriftFound:
			out.Summary.Drifted++
		case DriftDepends:
			out.Summary.Depends++
		case DriftUnknown:
			out.Summary.Unknown++
		}
	}

	sort.Slice(out.Findings, func(i, j int) bool { return out.Findings[i].HostKey < out.Findings[j].HostKey })
	out.Summary.HasDrift = out.Summary.Drifted > 0
	return out, nil
}

// ExtractConfigGroup extracts the intended TLS group list expression from a server
// configuration file (nginx, apache, haproxy, envoy, traefik, openssl.cnf, etc.) using
// Lockshift's existing config scanner. If no directive is found in a recognized config
// file, an error is returned.
func ExtractConfigGroup(filename string, src []byte) (string, error) {
	if len(src) > MaxSnapshotBytes {
		return "", fmt.Errorf("config file exceeds %d bytes cap", MaxSnapshotBytes)
	}
	if len(bytes.TrimSpace(src)) == 0 {
		return "", errors.New("empty config file")
	}
	cfgType := config.DetectConfigType(filename)
	if cfgType == "" {
		cfgType = config.DetectConfigContent(filename, src)
	}
	if cfgType == "" {
		return "", fmt.Errorf("unrecognized config format for %s", filename)
	}
	findings := config.Scan(cfgType, src, "")
	var fallback string
	for _, f := range findings {
		if f.Kind != "protocol-config" {
			continue
		}
		if strings.HasSuffix(f.RuleID, "-TLS12-ONLY") || strings.HasSuffix(f.RuleID, "-PROTOCOLS") {
			continue
		}
		val := extractDirectiveValue(f.Directive, f.Evidence)
		if val == "" {
			continue
		}
		if f.Directive == "ssl_ecdh_curve" || f.Directive == "ssl_conf_command" {
			return val, nil
		}
		if fallback == "" {
			fallback = val
		}
	}
	if fallback != "" {
		return fallback, nil
	}
	return "", fmt.Errorf("no TLS group directive found in %s (%s config)", filename, cfgType)
}

func extractDirectiveValue(directive, evidence string) string {
	ev := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(evidence), ";"))
	if ev == "" {
		return ""
	}
	if directive == "ssl_conf_command" || strings.EqualFold(directive, "SSLOpenSSLConfCmd") {
		fields := strings.Fields(ev)
		if len(fields) >= 3 && (strings.EqualFold(fields[1], "Groups") || strings.EqualFold(fields[1], "Curves")) {
			return strings.Trim(strings.Join(fields[2:], " "), `"'`)
		}
		return ""
	}
	if directive != "" && strings.HasPrefix(strings.ToLower(ev), strings.ToLower(directive)) {
		rest := strings.TrimSpace(ev[len(directive):])
		rest = strings.TrimLeft(rest, "= ")
		return strings.Trim(rest, `"'`)
	}
	return ""
}

func parseDriftProbeInput(data []byte) ([]probe.HostProbeResult, error) {
	if len(data) > MaxSnapshotBytes {
		return nil, fmt.Errorf("probe snapshot exceeds %d bytes cap", MaxSnapshotBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty live probe snapshot")
	}
	if trimmed[0] == '[' {
		return parseProbeResults(trimmed)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, fmt.Errorf("invalid live probe JSON: %w", err)
	}
	if _, hasHost := raw["host"]; hasHost {
		return parseProbeResults(trimmed)
	}
	if _, hasVerdict := raw["verdict"]; hasVerdict {
		var tlsSum probe.TLSVerdictSummary
		if err := json.Unmarshal(trimmed, &tlsSum); err != nil {
			return nil, fmt.Errorf("decode TLS verdict summary: %w", err)
		}
		if strings.TrimSpace(tlsSum.Verdict) == "" {
			return nil, errors.New("invalid TLS verdict summary: empty verdict")
		}
		return []probe.HostProbeResult{{
			Host: model.Host{Address: "target", Port: 443, Protocol: "tls"},
			TLS:  &tlsSum,
		}}, nil
	}
	return nil, errors.New("unrecognized live probe snapshot (expected HostProbeResult, array, or TLSVerdictSummary)")
}

func evaluateHostDrift(intended config.Verdict, tiered bool, r probe.HostProbeResult) DriftFinding {
	key, display, proto := hostKey(r)
	f := DriftFinding{
		HostKey:         key,
		Host:            display,
		Protocol:        proto,
		SNI:             r.Host.SNI,
		IntendedPosture: intended.Posture,
		IntendedFamily:  intended.Family,
		IntendedTiered:  tiered,
		Severity:        SeverityInfo,
	}

	if r.TLS == nil {
		if r.SSH != nil {
			f.LiveVerdict = r.SSH.Verdict
			f.Status = DriftUnknown
			f.Reason = "live probe is SSH, not TLS group data"
			return f
		}
		f.LiveVerdict = "missing"
		f.Status = DriftUnknown
		f.Reason = "live probe contains no TLS verdict"
		return f
	}

	lv := strings.TrimSpace(r.TLS.Verdict)
	if lv == "" {
		lv = "unknown"
	}
	f.LiveVerdict = lv
	if g := bestTLSGroup(r.TLS); g != 0 {
		f.LiveGroup = probe.GroupName(g)
	}
	if v := bestTLSVersion(r.TLS); v != 0 {
		f.LiveVersion = versionLabel(v)
	}

	// Config leaves selection to OpenSSL runtime default.
	if intended.Posture == "depends" {
		f.Status = DriftDepends
		f.Reason = fmt.Sprintf("config leaves group list to runtime default; live endpoint reports %s", lv)
		return f
	}

	if lv == "unknown" {
		f.Status = DriftUnknown
		f.Reason = "live probe verdict is unknown/inconclusive"
		return f
	}

	liveIsHybrid := isLiveHybridVerdict(lv)
	liveIsClassical := lv == "classical-only" || lv == "off-protocol"
	liveIsError := lv == "size-intolerant" || lv == "protocol-error"

	if intended.PQC || intended.Posture == "on" || intended.Posture == "on-not-preferred" {
		switch {
		case liveIsClassical || liveIsError:
			f.Status = DriftFound
			f.Conflict = "X-POSTURE-CONFLICT"
			f.Severity = SeverityCritical
			f.Reason = fmt.Sprintf("config expects hybrid %s (%s) but live probe reports %s", intended.Family, intended.Posture, lv)
		case lv == "hybrid-supported" && intended.Posture == "on" && tiered && !hasFlag(intended.Flags, "X-GROUPS-FLAT"):
			f.Status = DriftFound
			f.Conflict = "X-POSTURE-CONFLICT"
			f.Severity = SeverityWarning
			f.Reason = fmt.Sprintf("config specifies tiered hybrid preference (%s) but live probe fell back to classical on T2 (hybrid-supported)", intended.Family)
		case liveIsHybrid:
			if hasFamilyMismatch(intended.Family, f.LiveGroup) {
				f.Status = DriftFound
				f.Conflict = "X-POSTURE-CONFLICT"
				f.Severity = SeverityWarning
				f.Reason = fmt.Sprintf("config specifies %s but live probe negotiated %s", intended.Family, f.LiveGroup)
			} else {
				f.Status = DriftInSync
				f.Reason = fmt.Sprintf("config (%s) and live probe (%s) agree on hybrid key exchange", intended.Posture, lv)
			}
		default:
			f.Status = DriftUnknown
			f.Reason = fmt.Sprintf("cannot conclusively compare intended %s with live verdict %s", intended.Posture, lv)
		}
		return f
	}

	// Config intends classical-only / off-*
	if liveIsHybrid {
		f.Status = DriftFound
		f.Conflict = "X-POSTURE-CONFLICT"
		f.Severity = SeverityWarning
		f.Reason = fmt.Sprintf("config expects classical-only (%s) but live probe reports hybrid %s", intended.Posture, lv)
		return f
	}
	if liveIsClassical {
		f.Status = DriftInSync
		f.Reason = fmt.Sprintf("config (%s) and live probe (%s) agree on classical-only", intended.Posture, lv)
		return f
	}
	if liveIsError {
		f.Status = DriftFound
		f.Conflict = "X-POSTURE-CONFLICT"
		f.Severity = SeverityWarning
		f.Reason = fmt.Sprintf("config expects classical-only (%s) but live probe hit %s", intended.Posture, lv)
		return f
	}
	f.Status = DriftUnknown
	f.Reason = fmt.Sprintf("cannot compare intended %s with live verdict %s", intended.Posture, lv)
	return f
}

func isLiveHybridVerdict(v string) bool {
	switch v {
	case "hybrid-preferred", "hybrid-supported", "hybrid-only", "cnsa-hybrid-only", "cnsa-pure-only":
		return true
	}
	return false
}

func hasFamilyMismatch(intendedFam, liveGroup string) bool {
	if intendedFam == "" || liveGroup == "" {
		return false
	}
	i := strings.ToLower(intendedFam)
	l := strings.ToLower(liveGroup)
	// Exact or known aliases match.
	if i == l {
		return false
	}
	// Only flag mismatch when both are specific named PQ groups.
	pqNames := map[string]bool{
		"x25519mlkem768":     true,
		"secp256r1mlkem768":  true,
		"secp384r1mlkem1024": true,
		"mlkem512":           true,
		"mlkem768":           true,
		"mlkem1024":          true,
	}
	return pqNames[i] && pqNames[l]
}

func hasFlag(flags []string, target string) bool {
	for _, f := range flags {
		if f == target {
			return true
		}
	}
	return false
}
