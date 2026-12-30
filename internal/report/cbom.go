package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/kekurttel/lockshift/internal/model"
)

// CBOMVersion represents a supported CycloneDX specification version.
type CBOMVersion string

const (
	CBOMVersion16 CBOMVersion = "1.6"
	CBOMVersion17 CBOMVersion = "1.7"
)

// CBOMDisclaimer is included in metadata properties when extensions are enabled (AU-01, AU-02).
const CBOMDisclaimer = "Lockshift is a planning and technical tracking tool — NOT a formal audit, accreditation, certification, or legal advice. Regulatory profiles do not establish legal compliance."

// UnmappableCBOMFields lists every Lockshift field that has no native CycloneDX 1.6/1.7 field
// per spec 05 §7.2 (preserved via lockshift:* properties when Extensions=true, or documented as loss when Strict=true).
var UnmappableCBOMFields = []string{
	"classical: warned",
	"use",
	"use_reason",
	"role",
	"scope",
	"posture",
	"config_posture",
	"conflict",
	"diversity",
	"params: unresolved(<reason>)",
	"operational_deadline",
	"state",
	"suppression",
	"exception_id",
	"previous_ids",
	"suggested_match",
	"evidence_head",
	"coverage",
	"not_looked_at",
	"kb_date",
	"kb_stale",
	"disclaimer",
}

// CBOMOptions controls CycloneDX 1.6/1.7 CBOM export.
type CBOMOptions struct {
	Version      CBOMVersion // default 1.6
	Extensions   bool        // default true (--cbom-extensions); false when Strict=true
	Strict       bool        // strips lockshift:* properties and populates CompanionCoverage
	EvidenceHead string
	ToolVersion  string
	SerialNumber string
}

// CBOMResult holds the serialized CBOM JSON and optional companion coverage JSON (for --cbom-strict).
type CBOMResult struct {
	CBOMJSON          []byte
	CompanionCoverage []byte // non-nil when Strict=true
	UnmappableFields  []string
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxBOM struct {
	BOMFormat    string         `json:"bomFormat"`
	SpecVersion  string         `json:"specVersion"`
	SerialNumber string         `json:"serialNumber,omitempty"`
	Version      int            `json:"version"`
	Metadata     cdxMetadata    `json:"metadata"`
	Components   []cdxComponent `json:"components"`
}

type cdxMetadata struct {
	Timestamp  string        `json:"timestamp"`
	Tools      cdxTools      `json:"tools"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxTools struct {
	Components []cdxToolComponent `json:"components"`
}

type cdxToolComponent struct {
	Type    string `json:"type"`
	Author  string `json:"author,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type cdxComponent struct {
	Type             string          `json:"type"`
	BOMRef           string          `json:"bom-ref"`
	Name             string          `json:"name"`
	Version          string          `json:"version,omitempty"`
	CryptoProperties *cdxCryptoProps `json:"cryptoProperties,omitempty"`
	Evidence         *cdxEvidence    `json:"evidence,omitempty"`
	Properties       []cdxProperty   `json:"properties,omitempty"`
}

type cdxCryptoProps struct {
	AssetType                  string                    `json:"assetType"`
	AlgorithmProperties        *cdxAlgorithmProps        `json:"algorithmProperties,omitempty"`
	CertificateProperties      *cdxCertificateProps      `json:"certificateProperties,omitempty"`
	ProtocolProperties         *cdxProtocolProps         `json:"protocolProperties,omitempty"`
	RelatedCryptoMaterialProps *cdxRelatedCryptoMatProps `json:"relatedCryptoMaterialProperties,omitempty"`
	OID                        string                    `json:"oid,omitempty"`
}

type cdxAlgorithmProps struct {
	Primitive              string `json:"primitive,omitempty"`
	AlgorithmFamily        string `json:"algorithmFamily,omitempty"` // CycloneDX 1.7 only
	ParameterSetIdentifier string `json:"parameterSetIdentifier,omitempty"`
	Curve                  string `json:"curve,omitempty"`         // CycloneDX 1.6 only
	EllipticCurve          string `json:"ellipticCurve,omitempty"` // CycloneDX 1.7 only
	ClassicalSecurityLevel *int   `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumSecLevel    *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

type cdxCertificateProps struct {
	SubjectName    string `json:"subjectName,omitempty"`
	IssuerName     string `json:"issuerName,omitempty"`
	NotValidBefore string `json:"notValidBefore,omitempty"`
	NotValidAfter  string `json:"notValidAfter,omitempty"`
}

type cdxProtocolProps struct {
	Type    string `json:"type,omitempty"`
	Version string `json:"version,omitempty"`
}

// cdxRelatedCryptoMatProps deliberately omits the "value" field so private key
// material can NEVER be emitted into a CBOM export (spec 05 §7.1, AT-10).
type cdxRelatedCryptoMatProps struct {
	Type  string `json:"type,omitempty"`
	Size  *int   `json:"size,omitempty"`
	State string `json:"state,omitempty"`
}

type cdxEvidence struct {
	Identity    []cdxIdentity   `json:"identity,omitempty"`
	Occurrences []cdxOccurrence `json:"occurrences,omitempty"`
}

type cdxIdentity struct {
	Field      string  `json:"field"`
	Confidence float64 `json:"confidence"`
}

type cdxOccurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
}

type companionCoverage struct {
	SchemaVersion    string               `json:"schema_version"`
	WorkspaceID      string               `json:"workspace_id"`
	GeneratedAt      string               `json:"generated_at"`
	KBDate           string               `json:"kb_date"`
	KBStale          bool                 `json:"kb_stale"`
	EvidenceHead     string               `json:"evidence_head,omitempty"`
	Disclaimer       string               `json:"disclaimer"`
	Coverage         model.CoverageRecord `json:"coverage"`
	UnmappableFields []string             `json:"unmappable_fields"`
}

// ExportCBOM renders a CycloneDX 1.6 or 1.7 CBOM JSON document from inv.
// Extensions are enabled unless opts.Strict is true.
func ExportCBOM(inv *model.Inventory, opts CBOMOptions) (*CBOMResult, error) {
	if inv == nil {
		return nil, fmt.Errorf("nil inventory")
	}
	ver := opts.Version
	if ver == "" {
		ver = CBOMVersion16
	}
	if ver != CBOMVersion16 && ver != CBOMVersion17 {
		return nil, fmt.Errorf("unsupported CBOM version %q (must be 1.6 or 1.7)", ver)
	}
	useExt := !opts.Strict
	if opts.Strict {
		useExt = false
	}

	toolVer := opts.ToolVersion
	if toolVer == "" {
		toolVer = inv.ToolVersion
	}
	if toolVer == "" {
		toolVer = "dev"
	}

	bom := cdxBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  string(ver),
		SerialNumber: opts.SerialNumber,
		Version:      1,
		Metadata: cdxMetadata{
			Timestamp: inv.GeneratedAt,
			Tools: cdxTools{
				Components: []cdxToolComponent{{
					Type:    "application",
					Name:    "lockshift",
					Version: toolVer,
				}},
			},
		},
		Components: make([]cdxComponent, 0, len(inv.Assets)),
	}

	if useExt {
		notLookedAt, _ := json.Marshal(append([]string{}, inv.Coverage.NotLookedAt...)) // "[]", never "null"
		props := []cdxProperty{
			{Name: "lockshift:coverage_complete", Value: strconv.FormatBool(inv.Coverage.Complete)},
			{Name: "lockshift:files_parsed", Value: strconv.Itoa(inv.Coverage.FilesParsed)},
			{Name: "lockshift:hosts_probed", Value: strconv.Itoa(inv.Coverage.HostsProbed)},
			{Name: "lockshift:not_looked_at", Value: string(notLookedAt)},
			{Name: "lockshift:kb_checked", Value: inv.KBDate},
			{Name: "lockshift:kb_stale", Value: strconv.FormatBool(inv.KBStale)},
			{Name: "lockshift:disclaimer", Value: CBOMDisclaimer},
		}
		if opts.EvidenceHead != "" {
			props = append(props, cdxProperty{Name: "lockshift:evidence_head", Value: opts.EvidenceHead})
		}
		if inv.Coverage.IncompleteReason != nil && *inv.Coverage.IncompleteReason != "" {
			props = append(props, cdxProperty{Name: "lockshift:incomplete_reason", Value: *inv.Coverage.IncompleteReason})
		}
		bom.Metadata.Properties = props
	}

	refs := make(map[string]int)
	for _, a := range exportAssets(inv) {
		comp := mapAssetToCDX(a, ver, useExt)
		// CycloneDX requires unique bom-refs, but two call sites can share one asset ID.
		if refs[comp.BOMRef]++; refs[comp.BOMRef] > 1 {
			comp.BOMRef += "#" + strconv.Itoa(refs[comp.BOMRef])
		}
		bom.Components = append(bom.Components, comp)
	}

	cbomBytes, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		return nil, err
	}
	cbomBytes = append(cbomBytes, '\n')

	out := &CBOMResult{
		CBOMJSON:         cbomBytes,
		UnmappableFields: append([]string(nil), UnmappableCBOMFields...),
	}

	if opts.Strict {
		comp := companionCoverage{
			SchemaVersion:    model.SchemaVersion,
			WorkspaceID:      inv.WorkspaceID,
			GeneratedAt:      inv.GeneratedAt,
			KBDate:           inv.KBDate,
			KBStale:          inv.KBStale,
			EvidenceHead:     opts.EvidenceHead,
			Disclaimer:       CBOMDisclaimer,
			Coverage:         inv.Coverage,
			UnmappableFields: append([]string(nil), UnmappableCBOMFields...),
		}
		cb, cerr := json.MarshalIndent(comp, "", "  ")
		if cerr != nil {
			return nil, cerr
		}
		out.CompanionCoverage = append(cb, '\n')
	}

	return out, nil
}

// exportAssets returns the assets every export and report counts (all but `gone`), in one
// stable order, so CBOM, SARIF and CSV always list the same findings.
func exportAssets(inv *model.Inventory) []model.Asset {
	out := make([]model.Asset, 0, len(inv.Assets))
	for _, a := range inv.Assets {
		if a.State != model.StateGone {
			out = append(out, a)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		if out[i].Locator.File != out[j].Locator.File {
			return out[i].Locator.File < out[j].Locator.File
		}
		return out[i].Locator.Line < out[j].Locator.Line
	})
	return out
}

func mapAssetToCDX(a model.Asset, ver CBOMVersion, useExt bool) cdxComponent {
	name := a.Algorithm.Name
	if name == "" {
		name = a.Algorithm.Family
	}
	if a.Kind == model.KindLibrary && a.Locator.Package != "" {
		name = a.Locator.Package
	}
	if name == "" {
		name = "unknown" // required by the schema
	}

	comp := cdxComponent{
		BOMRef: "lockshift:" + a.ID,
		Name:   name,
	}

	if a.Kind == model.KindLibrary {
		comp.Type = "library"
		comp.Version = a.Locator.PackageVersion
	} else {
		comp.Type = "cryptographic-asset"
		cp := &cdxCryptoProps{}
		if a.Algorithm.OID != nil && *a.Algorithm.OID != "" {
			cp.OID = *a.Algorithm.OID
		}

		switch a.Kind {
		case model.KindCertificate:
			cp.AssetType = "certificate"
			cp.CertificateProperties = &cdxCertificateProps{}
		case model.KindProtocolConfig:
			cp.AssetType = "protocol"
			cp.ProtocolProperties = &cdxProtocolProps{Type: mapProtocol(a)}
		case model.KindPrivateKey:
			cp.AssetType = "related-crypto-material"
			// Never populate value field — metadata only (AT-10).
			cp.RelatedCryptoMaterialProps = &cdxRelatedCryptoMatProps{
				Type: "private-key",
				Size: a.Algorithm.Bits,
			}
		default:
			cp.AssetType = "algorithm"
			ap := &cdxAlgorithmProps{
				Primitive: mapPrimitive(a),
			}
			if ver == CBOMVersion17 {
				ap.AlgorithmFamily = mapFamily17(a)
			}
			if a.Algorithm.Params == "resolved" && a.Algorithm.Bits != nil {
				ap.ParameterSetIdentifier = strconv.Itoa(*a.Algorithm.Bits)
			}
			if a.Algorithm.Curve != nil && *a.Algorithm.Curve != "" {
				if ver == CBOMVersion16 {
					ap.Curve = *a.Algorithm.Curve
				} else {
					ap.EllipticCurve = *a.Algorithm.Curve
				}
			}
			qLvl := mapQuantumLevel(a)
			if qLvl != nil {
				ap.NISTQuantumSecLevel = qLvl
			}
			cp.AlgorithmProperties = ap
		}
		comp.CryptoProperties = cp
	}

	// Evidence occurrences + confidence proxy (spec 05 §7.1).
	var occs []cdxOccurrence
	for _, s := range a.Sources {
		locStr := a.Locator.Canonical
		line := a.Locator.Line
		if s.Locator != nil {
			if s.Locator.File != "" {
				locStr = s.Locator.File
			} else if s.Locator.Canonical != "" {
				locStr = s.Locator.Canonical
			}
			if s.Locator.Line > 0 {
				line = s.Locator.Line
			}
		} else if a.Locator.File != "" {
			locStr = a.Locator.File
		}
		occs = append(occs, cdxOccurrence{Location: locStr, Line: line})
	}
	if len(occs) > 0 {
		comp.Evidence = &cdxEvidence{
			Identity: []cdxIdentity{{
				Field:      "name",
				Confidence: mapConfidenceFloat(a.Confidence),
			}},
			Occurrences: occs,
		}
	}

	if useExt {
		var props []cdxProperty
		add := func(k, v string) {
			if v != "" {
				props = append(props, cdxProperty{Name: "lockshift:" + k, Value: v})
			}
		}
		add("algorithm_family", a.Algorithm.Family)
		add("classical", string(a.Classical))
		add("quantum", string(a.Quantum))
		add("use", string(a.Use))
		add("use_reason", a.UseReason)
		add("role", string(a.Role))
		add("scope", string(a.Scope))
		add("posture", string(a.Posture))
		add("config_posture", a.ConfigPosture)
		add("diversity", string(a.Diversity))
		add("params", a.Algorithm.Params)
		add("state", string(a.State))
		if a.Conflict != nil && *a.Conflict != "" {
			add("conflict", *a.Conflict)
		}
		if a.ExceptionID != nil && *a.ExceptionID != "" {
			add("exception_id", *a.ExceptionID)
		}
		if a.Suppression != nil {
			b, _ := json.Marshal(a.Suppression)
			add("suppression", string(b))
		}
		if a.OperationalDeadline != nil {
			b, _ := json.Marshal(a.OperationalDeadline)
			add("operational_deadline", string(b))
		}
		if len(a.PreviousIDs) > 0 {
			add("previous_ids", strings.Join(a.PreviousIDs, ","))
		}
		if len(a.Flags) > 0 {
			add("flags", strings.Join(a.Flags, ","))
		}
		comp.Properties = props
	}

	return comp
}

// mapProtocol names the protocol a configuration finding belongs to.
func mapProtocol(a model.Asset) string {
	if strings.EqualFold(a.Locator.Protocol, "ssh") {
		return "ssh"
	}
	rule := primaryRuleID(a)
	switch {
	case strings.HasPrefix(rule, "CFG-SSH"), strings.HasPrefix(rule, "NET-SSH"):
		return "ssh"
	case strings.HasPrefix(rule, "CFG-STRONGSWAN"):
		return "ike"
	case strings.HasPrefix(rule, "CFG-WG"):
		return "other"
	}
	return "tls"
}

func mapPrimitive(a model.Asset) string {
	switch a.Kind {
	case model.KindKeyExchange:
		if a.Quantum == model.QuantumPQC {
			return "kem"
		}
		return "key-agree"
	case model.KindPublicKeyEncryption:
		return "pke"
	case model.KindSignature, model.KindToken:
		return "signature"
	case model.KindHash:
		return "hash"
	case model.KindSymmetric:
		return symmetricPrimitive(normAlg(a))
	case model.KindMAC:
		return "mac"
	case model.KindKDF:
		return "kdf"
	case model.KindRandom:
		return "drbg"
	case model.KindPQC:
		return pqcPrimitive(normAlg(a))
	default:
		return "other"
	}
}

// normAlg joins family and name in upper case without separators, for matching parameter sets.
func normAlg(a model.Asset) string {
	return strings.ToUpper(strings.NewReplacer("-", "", "_", "", " ", "", "/", "").Replace(a.Algorithm.Family + " " + a.Algorithm.Name))
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func pqcPrimitive(alg string) string {
	switch {
	case containsAny(alg, "MLDSA", "SLHDSA", "LMS", "XMSS", "DILITHIUM", "SPHINCS", "FALCON", "FNDSA"):
		return "signature"
	case containsAny(alg, "MLKEM", "KYBER", "SNTRUP", "FRODO", "HQC", "MCELIECE"):
		return "kem"
	}
	return "unknown"
}

func symmetricPrimitive(alg string) string {
	switch {
	case containsAny(alg, "GCM", "CCM", "POLY1305", "SIV"):
		return "ae"
	case containsAny(alg, "CHACHA", "RC4", "SALSA"):
		return "stream-cipher"
	}
	return "block-cipher"
}

// mapFamily17 returns a name from the closed CycloneDX 1.7 algorithm family list, or "" when
// ours has no counterpart there. The full Lockshift family stays in lockshift:algorithm_family.
func mapFamily17(a model.Asset) string {
	switch f := a.Algorithm.Family; f {
	case "ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS", "ECDH", "ECDSA", "EdDSA", "DSA",
		"AES", "3DES", "DES", "RC4", "MD5", "SHA-1", "HMAC", "HKDF", "PBKDF2":
		return f
	case "DH":
		return "FFDH"
	case "SHA-256", "SHA-384", "SHA-512":
		return "SHA-2"
	case "SHA3-256", "SHA3-384", "SHA3-512":
		return "SHA-3"
	}
	return ""
}

var keyBitsRe = regexp.MustCompile(`(?:AES|SHA2|SHA3|SHAKE|SHA)(128|192|256|384|512)`)

// mapQuantumLevel returns the NIST security category (0-5) when the parameter set is known.
// An unknown one is left out: a guessed category would read as a measured fact.
func mapQuantumLevel(a model.Asset) *int {
	if a.Quantum == model.QuantumBroken {
		return new(0)
	}
	if a.Quantum != model.QuantumOK && a.Quantum != model.QuantumPQC {
		return nil
	}
	alg := normAlg(a)
	for _, m := range []struct {
		level int
		names []string
	}{
		{1, []string{"MLKEM512"}},
		{3, []string{"MLKEM768", "MLDSA65"}},
		{5, []string{"MLKEM1024", "MLDSA87"}},
		{2, []string{"MLDSA44"}},
	} {
		if containsAny(alg, m.names...) {
			return new(m.level)
		}
	}
	bits := 0
	if a.Algorithm.Bits != nil {
		bits = *a.Algorithm.Bits
	} else if m := keyBitsRe.FindStringSubmatch(alg); m != nil {
		bits, _ = strconv.Atoi(m[1])
	}
	byBits := map[int]int{128: 1, 192: 3, 256: 5}
	switch {
	case a.Kind == model.KindHash:
		byBits = map[int]int{256: 2, 384: 4, 512: 5}
	case a.Kind == model.KindSymmetric && strings.Contains(alg, "CHACHA20"):
		return new(5)
	case a.Kind == model.KindSymmetric && strings.Contains(alg, "AES"), strings.Contains(alg, "SLHDSA"):
	default:
		return nil
	}
	if level, ok := byBits[bits]; ok {
		return &level
	}
	return nil
}

func mapConfidenceFloat(c model.Confidence) float64 {
	switch c {
	case model.ConfidenceHigh:
		return 1.0
	case model.ConfidenceMedium:
		return 0.6
	case model.ConfidenceLow:
		return 0.3
	default:
		return 0.5
	}
}
