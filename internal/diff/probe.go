package diff

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/kekurttel/lockshift/internal/probe"
)

func parseProbeResults(data []byte) ([]probe.HostProbeResult, error) {
	if len(data) > MaxSnapshotBytes {
		return nil, fmt.Errorf("probe snapshot exceeds %d bytes cap", MaxSnapshotBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty probe snapshot")
	}
	var results []probe.HostProbeResult
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &results); err != nil {
			return nil, fmt.Errorf("invalid probe JSON array: %w", err)
		}
		for i, r := range results {
			if strings.TrimSpace(r.Host.Address) == "" {
				return nil, fmt.Errorf("probe entry %d missing host.address", i)
			}
		}
		return results, nil
	}
	// Single HostProbeResult object.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, fmt.Errorf("invalid probe JSON: %w", err)
	}
	if _, hasHost := raw["host"]; !hasHost {
		return nil, errors.New("invalid probe snapshot: missing 'host' field")
	}
	var single probe.HostProbeResult
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, fmt.Errorf("decode probe result: %w", err)
	}
	if strings.TrimSpace(single.Host.Address) == "" {
		return nil, errors.New("invalid probe snapshot: empty host.address")
	}
	return []probe.HostProbeResult{single}, nil
}

func hostKey(r probe.HostProbeResult) (key, display, proto string) {
	proto = strings.ToLower(strings.TrimSpace(r.Host.Protocol))
	if proto == "" {
		if r.Host.Port == 22 {
			proto = "ssh"
		} else {
			proto = "tls"
		}
	}
	display = net.JoinHostPort(r.Host.Address, strconv.Itoa(r.Host.Port))
	key = strings.ToLower(display) + "|" + proto + "|" + strings.ToLower(strings.TrimSpace(r.Host.SNI))
	return key, display, proto
}

// DiffProbe compares two probe JSON outputs (each either a single HostProbeResult
// or a slice of HostProbeResult as emitted by `lockshift --json probe`).
func DiffProbe(oldBytes, newBytes []byte) (*ProbeDiff, error) {
	oldList, err := parseProbeResults(oldBytes)
	if err != nil {
		return nil, fmt.Errorf("old probe: %w", err)
	}
	newList, err := parseProbeResults(newBytes)
	if err != nil {
		return nil, fmt.Errorf("new probe: %w", err)
	}

	oldMap := make(map[string]probe.HostProbeResult, len(oldList))
	for _, r := range oldList {
		k, _, _ := hostKey(r)
		oldMap[k] = r
	}
	newMap := make(map[string]probe.HostProbeResult, len(newList))
	for _, r := range newList {
		k, _, _ := hostKey(r)
		newMap[k] = r
	}

	out := &ProbeDiff{
		Kind:  "probe",
		Hosts: []HostProbeChange{},
		Summary: ProbeDiffSummary{
			OldHosts: len(oldMap),
			NewHosts: len(newMap),
		},
	}

	for k, nr := range newMap {
		_, display, proto := hostKey(nr)
		or, existed := oldMap[k]
		if !existed {
			reg := isProbeRegressionState(nr)
			sev := SeverityInfo
			if reg {
				sev = SeverityCritical
				out.Summary.Regressions++
			}
			var changes []FieldChange
			if nr.TLS != nil {
				changes = append(changes, FieldChange{
					Field: "tls.verdict", Old: "", New: nr.TLS.Verdict, Regression: reg, Severity: sev,
				})
			} else if nr.SSH != nil {
				changes = append(changes, FieldChange{
					Field: "ssh.verdict", Old: "", New: nr.SSH.Verdict, Regression: reg, Severity: sev,
				})
			}
			out.Hosts = append(out.Hosts, HostProbeChange{
				HostKey:    k,
				Host:       display,
				Protocol:   proto,
				SNI:        nr.Host.SNI,
				Status:     "added",
				Regression: reg,
				Severity:   sev,
				Changes:    changes,
			})
			out.Summary.Added++
			continue
		}

		changes, sev, reg := compareHostProbes(or, nr)
		if len(changes) > 0 {
			sortFieldChanges(changes)
			out.Hosts = append(out.Hosts, HostProbeChange{
				HostKey:    k,
				Host:       display,
				Protocol:   proto,
				SNI:        nr.Host.SNI,
				Status:     "changed",
				Regression: reg,
				Severity:   sev,
				Changes:    changes,
			})
			out.Summary.Changed++
			if reg {
				out.Summary.Regressions++
			}
		}
	}

	for k, or := range oldMap {
		if _, exists := newMap[k]; !exists {
			_, display, proto := hostKey(or)
			out.Hosts = append(out.Hosts, HostProbeChange{
				HostKey:  k,
				Host:     display,
				Protocol: proto,
				SNI:      or.Host.SNI,
				Status:   "removed",
				Severity: SeverityInfo,
			})
			out.Summary.Removed++
		}
	}

	sort.Slice(out.Hosts, func(i, j int) bool { return out.Hosts[i].HostKey < out.Hosts[j].HostKey })
	out.Summary.HasRegression = out.Summary.Regressions > 0
	return out, nil
}

func isProbeRegressionState(r probe.HostProbeResult) bool {
	if r.TLS != nil {
		switch r.TLS.Verdict {
		case "classical-only", "off-protocol", "size-intolerant", "protocol-error":
			return true
		}
	}
	if r.SSH != nil {
		switch r.SSH.Verdict {
		case "classical-only", "weak", "protocol-error":
			return true
		}
	}
	return false
}

func compareHostProbes(o, n probe.HostProbeResult) (changes []FieldChange, sev Severity, hasReg bool) {
	sev = SeverityInfo
	add := func(fc FieldChange) {
		changes = append(changes, fc)
		if fc.Regression {
			hasReg = true
			sev = maxSeverity(sev, fc.Severity)
		}
	}

	// TLS comparisons
	if o.TLS != nil || n.TLS != nil {
		ot, nt := o.TLS, n.TLS
		if ot == nil {
			ot = &probe.TLSVerdictSummary{}
		}
		if nt == nil {
			nt = &probe.TLSVerdictSummary{}
		}
		if ot.Verdict != nt.Verdict {
			or, nr := verdictRank(ot.Verdict), verdictRank(nt.Verdict)
			reg := nr < or
			fSev := SeverityInfo
			note := ""
			if reg {
				fSev = SeverityCritical
				note = fmt.Sprintf("TLS posture downgrade: %s -> %s", ot.Verdict, nt.Verdict)
			} else if nr > or {
				note = fmt.Sprintf("TLS posture improved: %s -> %s", ot.Verdict, nt.Verdict)
			}
			add(FieldChange{Field: "tls.verdict", Old: ot.Verdict, New: nt.Verdict, Regression: reg, Severity: fSev, Note: note})
		}

		// Negotiated TLS group (T3 choice or T1 group)
		og, ng := bestTLSGroup(ot), bestTLSGroup(nt)
		if og != ng {
			reg := isPQGroup(og) && !isPQGroup(ng) && ng != 0
			fSev := SeverityInfo
			note := ""
			if reg {
				fSev = SeverityCritical
				note = "negotiated TLS group downgraded from hybrid/PQ to classical"
			}
			add(FieldChange{Field: "tls.group", Old: groupLabel(og), New: groupLabel(ng), Regression: reg, Severity: fSev, Note: note})
		}

		// Supported PQ groups
		opq, npq := formatGroupList(ot.SupportedPQ), formatGroupList(nt.SupportedPQ)
		if opq != npq {
			reg := len(nt.SupportedPQ) < len(ot.SupportedPQ)
			fSev := SeverityInfo
			note := ""
			if reg {
				fSev = SeverityWarning
				note = "supported PQ group removed"
			}
			add(FieldChange{Field: "tls.supported_pq", Old: opq, New: npq, Regression: reg, Severity: fSev, Note: note})
		}

		// T1 version (primary TLS 1.3 handshake version)
		ov, nv := bestTLSVersion(ot), bestTLSVersion(nt)
		if ov != nv {
			reg := nv != 0 && ov != 0 && nv < ov
			fSev := SeverityInfo
			note := ""
			if reg {
				fSev = SeverityCritical
				note = "TLS protocol version downgraded"
			}
			add(FieldChange{Field: "tls.version", Old: versionLabel(ov), New: versionLabel(nv), Regression: reg, Severity: fSev, Note: note})
		}

		// HRR behavior on T2 (classic-first ClientHello: HRR on hybrid vs SH on X25519)
		ot2, nt2 := ot.Probes["T2"], nt.Probes["T2"]
		if ot2.Kind != nt2.Kind || ot2.Group != nt2.Group {
			oldHRR := formatFlight(ot2)
			newHRR := formatFlight(nt2)
			if oldHRR != newHRR {
				reg := (ot2.Kind == "HRR" && isPQGroup(ot2.Group)) && !(nt2.Kind == "HRR" && isPQGroup(nt2.Group))
				fSev := SeverityInfo
				note := ""
				if reg {
					fSev = SeverityCritical
					note = "server stopped enforcing HRR to hybrid group on classical-first ClientHello"
				}
				add(FieldChange{Field: "tls.hrr.T2", Old: oldHRR, New: newHRR, Regression: reg, Severity: fSev, Note: note})
			}
		}

		// Legacy protocol & RSA key transport flags
		if ot.RSAKTAccepted != nt.RSAKTAccepted {
			reg := !ot.RSAKTAccepted && nt.RSAKTAccepted
			fSev := SeverityInfo
			note := ""
			if reg {
				fSev = SeverityCritical
				note = "static RSA key transport enabled (no forward secrecy)"
			}
			add(FieldChange{Field: "tls.rsa_kt_accepted", Old: strconv.FormatBool(ot.RSAKTAccepted), New: strconv.FormatBool(nt.RSAKTAccepted), Regression: reg, Severity: fSev, Note: note})
		}
		if ot.OldTLS10 != nt.OldTLS10 {
			reg := !ot.OldTLS10 && nt.OldTLS10
			fSev := SeverityInfo
			if reg {
				fSev = SeverityCritical
			}
			add(FieldChange{Field: "tls.old_tls10_accepted", Old: strconv.FormatBool(ot.OldTLS10), New: strconv.FormatBool(nt.OldTLS10), Regression: reg, Severity: fSev, Note: boolNote(reg, "TLS 1.0 re-enabled")})
		}
		if ot.OldTLS11 != nt.OldTLS11 {
			reg := !ot.OldTLS11 && nt.OldTLS11
			fSev := SeverityInfo
			if reg {
				fSev = SeverityCritical
			}
			add(FieldChange{Field: "tls.old_tls11_accepted", Old: strconv.FormatBool(ot.OldTLS11), New: strconv.FormatBool(nt.OldTLS11), Regression: reg, Severity: fSev, Note: boolNote(reg, "TLS 1.1 re-enabled")})
		}
		if ot.TLS12Accepted != nt.TLS12Accepted {
			add(FieldChange{Field: "tls.tls12_accepted", Old: strconv.FormatBool(ot.TLS12Accepted), New: strconv.FormatBool(nt.TLS12Accepted), Severity: SeverityInfo})
		}
		if ot.DHEPrimeBits != nt.DHEPrimeBits {
			reg := ot.DHEPrimeBits > 0 && nt.DHEPrimeBits > 0 && nt.DHEPrimeBits < ot.DHEPrimeBits
			fSev := SeverityInfo
			if reg {
				fSev = SeverityWarning
			}
			add(FieldChange{Field: "tls.dhe_prime_bits", Old: strconv.Itoa(ot.DHEPrimeBits), New: strconv.Itoa(nt.DHEPrimeBits), Regression: reg, Severity: fSev, Note: boolNote(reg, "DHE prime size decreased")})
		}
		if ot.Stable != nt.Stable && o.TLS != nil && n.TLS != nil {
			reg := ot.Stable && !nt.Stable
			fSev := SeverityInfo
			if reg {
				fSev = SeverityWarning
			}
			add(FieldChange{Field: "tls.stable", Old: strconv.FormatBool(ot.Stable), New: strconv.FormatBool(nt.Stable), Regression: reg, Severity: fSev, Note: boolNote(reg, "probe results became unstable")})
		}
	}

	// Certificate chain comparisons
	if o.CertChain != nil || n.CertChain != nil {
		oc, nc := o.CertChain, n.CertChain
		if oc == nil {
			oc = &probe.CertChainResult{}
		}
		if nc == nil {
			nc = &probe.CertChainResult{}
		}
		if oc.HasP256CA != nc.HasP256CA {
			reg := !oc.HasP256CA && nc.HasP256CA
			fSev := SeverityInfo
			if reg {
				fSev = SeverityWarning
			}
			add(FieldChange{Field: "cert.has_p256_ca", Old: strconv.FormatBool(oc.HasP256CA), New: strconv.FormatBool(nc.HasP256CA), Regression: reg, Severity: fSev, Note: boolNote(reg, "P-256 CA introduced in chain")})
		}
		if len(oc.Certs) > 0 && len(nc.Certs) > 0 {
			ol, nl := oc.Certs[0], nc.Certs[0]
			oldKey := certKeyLabel(ol)
			newKey := certKeyLabel(nl)
			if oldKey != newKey {
				reg := ol.KeyBits > 0 && nl.KeyBits > 0 && nl.KeyFamily == ol.KeyFamily && nl.KeyBits < ol.KeyBits
				fSev := SeverityInfo
				if reg {
					fSev = SeverityWarning
				}
				add(FieldChange{Field: "cert.leaf_key", Old: oldKey, New: newKey, Regression: reg, Severity: fSev, Note: boolNote(reg, "leaf certificate key size decreased")})
			}
			if ol.SigAlg != nl.SigAlg {
				add(FieldChange{Field: "cert.leaf_sig_alg", Old: ol.SigAlg, New: nl.SigAlg, Severity: SeverityInfo})
			}
			if ol.Issuer != nl.Issuer {
				add(FieldChange{Field: "cert.leaf_issuer", Old: ol.Issuer, New: nl.Issuer, Severity: SeverityWarning, Note: "certificate CA/issuer changed"})
			}
			if ol.SPKISHA256 != nl.SPKISHA256 {
				add(FieldChange{Field: "cert.leaf_spki_sha256", Old: ol.SPKISHA256, New: nl.SPKISHA256, Severity: SeverityInfo})
			}
		} else if len(oc.Certs) != len(nc.Certs) {
			add(FieldChange{Field: "cert.chain_len", Old: strconv.Itoa(len(oc.Certs)), New: strconv.Itoa(len(nc.Certs)), Severity: SeverityInfo})
		}
		if len(oc.Certs) > 1 && len(nc.Certs) > 1 {
			oCA := oc.Certs[len(oc.Certs)-1]
			nCA := nc.Certs[len(nc.Certs)-1]
			if oCA.SPKISHA256 != nCA.SPKISHA256 {
				add(FieldChange{
					Field:    "cert.ca_spki_sha256",
					Old:      oCA.SPKISHA256,
					New:      nCA.SPKISHA256,
					Severity: SeverityWarning,
					Note:     "chain CA certificate changed",
				})
			}
		}
	}

	// SSH comparisons
	if o.SSH != nil || n.SSH != nil {
		os, ns := o.SSH, n.SSH
		if os == nil {
			os = &probe.SSHProbeResult{}
		}
		if ns == nil {
			ns = &probe.SSHProbeResult{}
		}
		if os.Verdict != ns.Verdict {
			or, nr := verdictRank(os.Verdict), verdictRank(ns.Verdict)
			reg := nr < or
			fSev := SeverityInfo
			if reg {
				fSev = SeverityCritical
			}
			add(FieldChange{Field: "ssh.verdict", Old: os.Verdict, New: ns.Verdict, Regression: reg, Severity: fSev, Note: boolNote(reg, "SSH KEX posture downgraded")})
		}
		if os.KexInit.HasHybridPQKex != ns.KexInit.HasHybridPQKex {
			reg := os.KexInit.HasHybridPQKex && !ns.KexInit.HasHybridPQKex
			fSev := SeverityInfo
			if reg {
				fSev = SeverityCritical
			}
			add(FieldChange{Field: "ssh.has_hybrid_pq_kex", Old: strconv.FormatBool(os.KexInit.HasHybridPQKex), New: strconv.FormatBool(ns.KexInit.HasHybridPQKex), Regression: reg, Severity: fSev, Note: boolNote(reg, "hybrid PQ SSH KEX removed")})
		}
		if os.KexInit.HasWeakKex != ns.KexInit.HasWeakKex {
			reg := !os.KexInit.HasWeakKex && ns.KexInit.HasWeakKex
			fSev := SeverityInfo
			if reg {
				fSev = SeverityCritical
			}
			add(FieldChange{Field: "ssh.has_weak_kex", Old: strconv.FormatBool(os.KexInit.HasWeakKex), New: strconv.FormatBool(ns.KexInit.HasWeakKex), Regression: reg, Severity: fSev, Note: boolNote(reg, "weak SSH KEX enabled")})
		}
	}

	return changes, sev, hasReg
}

func verdictRank(v string) int {
	switch v {
	case "protocol-error", "size-intolerant":
		return 0
	case "classical-only", "off-protocol", "weak":
		return 1
	case "unknown", "mixed":
		return 2
	case "hybrid-supported":
		return 3
	case "hybrid-preferred":
		return 4
	case "hybrid-only", "cnsa-hybrid-only", "cnsa-pure-only":
		return 5
	default:
		return 2
	}
}

func bestTLSGroup(t *probe.TLSVerdictSummary) uint16 {
	if t == nil {
		return 0
	}
	if t.T3Choice != 0 {
		return t.T3Choice
	}
	if p, ok := t.Probes["T1"]; ok && p.Group != 0 {
		return p.Group
	}
	if p, ok := t.Probes["T2"]; ok && p.Group != 0 {
		return p.Group
	}
	return 0
}

func bestTLSVersion(t *probe.TLSVerdictSummary) uint16 {
	if t == nil {
		return 0
	}
	for _, id := range []string{"T1", "T3a", "T2", "T5"} {
		if p, ok := t.Probes[id]; ok && p.Version != 0 {
			return p.Version
		}
	}
	if t.TLS12Accepted {
		return probe.TLSVersion12
	}
	return 0
}

func isPQGroup(g uint16) bool {
	switch g {
	case probe.GroupX25519MLKEM768, probe.GroupSecP256MLKEM768, probe.GroupSecP384MLKEM1024,
		probe.GroupMLKEM512, probe.GroupMLKEM768, probe.GroupMLKEM1024:
		return true
	}
	return false
}

func groupLabel(g uint16) string {
	if g == 0 {
		return "none"
	}
	return probe.GroupName(g)
}

func formatGroupList(groups []uint16) string {
	if len(groups) == 0 {
		return "none"
	}
	cp := append([]uint16(nil), groups...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	names := make([]string, len(cp))
	for i, g := range cp {
		names[i] = probe.GroupName(g)
	}
	return strings.Join(names, ",")
}

func versionLabel(v uint16) string {
	switch v {
	case 0:
		return "none"
	case probe.TLSVersion10:
		return "TLSv1.0"
	case probe.TLSVersion11:
		return "TLSv1.1"
	case probe.TLSVersion12:
		return "TLSv1.2"
	case probe.TLSVersion13:
		return "TLSv1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func formatFlight(f probe.FlightResult) string {
	if f.Kind == "" {
		return "none"
	}
	if f.Group != 0 {
		return fmt.Sprintf("%s(%s)", f.Kind, probe.GroupName(f.Group))
	}
	return f.Kind
}

func certKeyLabel(c probe.CertInfo) string {
	if c.Curve != "" {
		return fmt.Sprintf("%s/%s", c.KeyFamily, c.Curve)
	}
	if c.KeyBits > 0 {
		return fmt.Sprintf("%s-%d", c.KeyFamily, c.KeyBits)
	}
	return c.KeyFamily
}

func boolNote(cond bool, msg string) string {
	if cond {
		return msg
	}
	return ""
}
