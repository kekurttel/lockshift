package iac

import (
	"path"
	"strings"
)

// Finding describes one IaC, K8s, CI, or shell finding per 06 §7.1.
type Finding struct {
	RuleID     string
	Kind       string
	Family     string
	Name       string
	Bits       int
	Curve      string
	Use        string
	Posture    string
	Confidence string
	PQC        bool
	Weak       bool
	Broken     bool
	Line       int
	Evidence   string
	Note       string
	Flags      []string
	Unresolved string // why the size or algorithm is not known ("variable")
}

// DetectType classifies IaC/K8s/CI/shell files by path.
func DetectType(relPath string) string {
	norm := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	base := path.Base(norm)
	ext := path.Ext(base)
	switch {
	case ext == ".tf" || ext == ".tfvars":
		return "terraform"
	case strings.Contains(norm, ".github/workflows/") && (ext == ".yml" || ext == ".yaml") || base == ".gitlab-ci.yml":
		return "ci"
	case ext == ".yaml" || ext == ".yml":
		return "k8s"
	case ext == ".sh" || ext == ".bash" || base == "makefile" || base == "gnumakefile" || ext == ".mk":
		return "shell"
	default:
		return ""
	}
}

// Scan runs IaC/K8s/CI/shell rules (06 §7.1).
func Scan(iacType string, src []byte) []Finding {
	fs, _ := ScanChecked(iacType, src)
	return fs
}

// ScanChecked is Scan that also says whether the file could be read to its end.
func ScanChecked(iacType string, src []byte) (fs []Finding, complete bool) {
	switch iacType {
	case "terraform":
		return scanTerraform(string(src)), true
	case "k8s":
		return scanYAML(string(src))
	case "ci":
		return append(scanCI(strings.Split(string(src), "\n")), scanShell(string(src))...), true
	case "shell":
		return scanShell(string(src)), true
	default:
		return nil, true
	}
}

func scanCI(lines []string) []Finding {
	var out []Finding
	for i, raw := range lines {
		line := stripShellComment(raw)
		if line == "" {
			continue
		}
		if strings.Contains(line, "sigstore/cosign-installer") || strings.Contains(line, "cosign sign") ||
			strings.Contains(line, "actions/attest") || strings.Contains(line, "slsa-framework/") {
			out = append(out, Finding{
				RuleID: "CI-SIGN", Kind: "signature", Family: "ECDSA", Name: "CI signing step",
				Use: "code-signing", Confidence: "high", Line: i + 1, Evidence: line,
			})
		}
		if strings.Contains(line, "gpg --detach-sign") || strings.Contains(line, "ghaction-import-gpg") {
			// The key decides the algorithm: RSA, EdDSA and ECDSA are all common in OpenPGP.
			out = append(out, Finding{
				RuleID: "CI-SIGN", Kind: "signature", Family: "unknown", Name: "CI signing step (OpenPGP)",
				Use: "code-signing", Confidence: "medium", Line: i + 1, Evidence: line, Unresolved: "key",
			})
		}
		if strings.Contains(line, "secrets.GPG_PRIVATE_KEY") || strings.Contains(line, "secrets.SIGNING_KEY") {
			out = append(out, Finding{RuleID: "CI-KEYS", Kind: "private-key", Family: "unknown", Name: "CI signing secret ref", Use: "code-signing", Confidence: "low", Line: i + 1, Evidence: line})
		}
	}
	return out
}
