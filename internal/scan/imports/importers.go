package imports

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Finding describes one imported cryptographic asset or metadata record (06 §11).
// Secret values (CycloneDX `value`, K8s `data`/`stringData`/`binaryData`,
// `last-applied-configuration`, `managedFields`) are DROPPED UNREAD and NEVER appear here.
type Finding struct {
	RuleID           string // IMP-CDX | IMP-SPDX | IMP-SARIF | IMP-AWS-KMS | IMP-K8S | IMP-VAULT | IMP-KEYTOOL | IMP-MANUAL
	Tool             string
	Version          string
	Kind             string
	Family           string
	Name             string
	Bits             int
	Curve            string
	OID              string
	Role             string
	Use              string
	Location         string
	Line             int
	Confidence       string // at most "medium" for imports unless verified by scan/probe
	PQC              bool
	Weak             bool
	Broken           bool
	Note             string
	SecretDropsCount int
}

// Result holds parsed import findings plus transparency counters.
type Result struct {
	Findings     []Finding
	DroppedCount int // secret fields skipped unread
	IgnoredCount int // non-crypto records skipped
}

// ImportK8sSecrets parses `kubectl get secret -A -o json` with a token-level JSON decoder
// that UNESCAPES keys before matching and SKIPS `data`, `stringData`, `binaryData`,
// `kubectl.kubernetes.io/last-applied-configuration`, and `managedFields` values
// without allocating them into strings/maps (06 §11, AT-10, 14 §8).
func ImportK8sSecrets(r io.Reader) (Result, error) {
	var res Result
	dec := json.NewDecoder(r)
	if err := walkK8sJSON(dec, 0, &res); err != nil && err != io.EOF {
		return res, err
	}
	return res, nil
}

func walkK8sJSON(dec *json.Decoder, depth int, res *Result) error {
	if depth > 200 {
		return io.ErrUnexpectedEOF
	}
	t, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	if d == '{' {
		kind, name, ns, secType := "", "", "", ""
		var keyNames []string
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			// json.Decoder automatically unescapes JSON keys (handles \u0064ata!).
			key, _ := kt.(string)
			switch key {
			case "data", "stringData", "binaryData":
				// Read ONLY key names inside data/stringData/binaryData; DROP all values unread!
				if kn, dropped := skipSecretMapKeepKeys(dec, depth+1); dropped > 0 {
					res.DroppedCount += dropped
					keyNames = append(keyNames, kn...)
				}
			case "managedFields":
				res.DroppedCount++
				if err := skipJSON(dec, depth+1); err != nil {
					return err
				}
			case "annotations":
				if err := walkAnnotationsDropLastApplied(dec, depth+1, res); err != nil {
					return err
				}
			case "kind":
				if s, ok := readJSONString(dec); ok {
					kind = s
				}
			case "type":
				if s, ok := readJSONString(dec); ok {
					secType = s
				}
			case "metadata":
				if mn, mns, err := readK8sMeta(dec, depth+1, res); err == nil {
					name, ns = mn, mns
				}
			case "items":
				if err := walkK8sJSON(dec, depth+1, res); err != nil {
					return err
				}
			default:
				if err := skipJSON(dec, depth+1); err != nil {
					return err
				}
			}
		}
		_, _ = dec.Token()
		if kind == "Secret" || secType == "kubernetes.io/tls" || secType == "kubernetes.io/ssh-auth" {
			note := "secret keys: " + strings.Join(keyNames, ", ")
			if len(keyNames) == 0 {
				note = "secret values skipped unread"
			}
			res.Findings = append(res.Findings, Finding{
				RuleID:     "IMP-K8S",
				Tool:       "kubectl",
				Kind:       "private-key",
				Family:     "unknown",
				Name:       secType,
				Location:   ns + "/" + name,
				Confidence: "medium",
				Line:       1,
				Note:       note,
			})
		}
		return nil
	}
	if d == '[' {
		for dec.More() {
			if err := walkK8sJSON(dec, depth+1, res); err != nil {
				return err
			}
		}
		_, _ = dec.Token()
	}
	return nil
}

func skipSecretMapKeepKeys(dec *json.Decoder, depth int) ([]string, int) {
	t, err := dec.Token()
	if err != nil {
		return nil, 0
	}
	d, ok := t.(json.Delim)
	if !ok || d != '{' {
		return nil, 1
	}
	var keys []string
	dropped := 0
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			break
		}
		if k, ok := kt.(string); ok {
			keys = append(keys, k)
		}
		dropped++
		_ = skipJSON(dec, depth+1)
	}
	_, _ = dec.Token()
	return keys, dropped
}

func walkAnnotationsDropLastApplied(dec *json.Decoder, depth int, res *Result) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := t.(json.Delim)
	if !ok || d != '{' {
		return nil
	}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		if k, ok := kt.(string); ok && k == "kubectl.kubernetes.io/last-applied-configuration" {
			res.DroppedCount++
		}
		if err := skipJSON(dec, depth+1); err != nil {
			return err
		}
	}
	_, _ = dec.Token()
	return nil
}

func readK8sMeta(dec *json.Decoder, depth int, res *Result) (name, ns string, err error) {
	t, err := dec.Token()
	if err != nil {
		return "", "", err
	}
	d, ok := t.(json.Delim)
	if !ok || d != '{' {
		return "", "", nil
	}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return name, ns, err
		}
		key, _ := kt.(string)
		switch key {
		case "name":
			if s, ok := readJSONString(dec); ok {
				name = s
			}
		case "namespace":
			if s, ok := readJSONString(dec); ok {
				ns = s
			}
		case "managedFields":
			res.DroppedCount++
			_ = skipJSON(dec, depth+1)
		case "annotations":
			_ = walkAnnotationsDropLastApplied(dec, depth+1, res)
		default:
			_ = skipJSON(dec, depth+1)
		}
	}
	_, _ = dec.Token()
	return name, ns, nil
}

// sarifCWEs are the weaknesses that point at cryptography (06 §11).
var sarifCWERe = regexp.MustCompile(`(?i)cwe[-/_ ]?0*(?:327|326|328|780|916|295)(?:[^0-9]|$)`)

// sarifWordRe finds algorithm names in a rule id or message; whole words only, so that
// "conversation" and "universal" are not RSA.
var sarifWordRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:rsa|ecdsa|ecdh|dsa|dh|md5|sha-?1|rc4|3des|tls|cipher|crypto(?:graphy|graphic)?)(?:[^a-z]|$)`)

type sarifRule struct {
	ID         string `json:"id"`
	Properties struct {
		Tags []string        `json:"tags"`
		CWE  json.RawMessage `json:"cwe"`
	} `json:"properties"`
	Relationships []struct {
		Target struct {
			ID string `json:"id"`
		} `json:"target"`
	} `json:"relationships"`
}

// ImportSARIF imports SARIF 2.1.0 results about cryptography: by the CWE of the result or of its
// rule, or by an algorithm named in the rule id or message. Other results are counted as ignored.
func ImportSARIF(data []byte) (Result, error) {
	var res Result
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Name            string      `json:"name"`
					Version         string      `json:"version"`
					SemanticVersion string      `json:"semanticVersion"`
					Rules           []sarifRule `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex *int   `json:"ruleIndex"`
				Rule      struct {
					ID string `json:"id"`
				} `json:"rule"`
				Kind    string `json:"kind"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Taxa []struct {
					ID string `json:"id"`
				} `json:"taxa"`
				Suppressions []struct {
					Status string `json:"status"`
				} `json:"suppressions"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return res, err
	}
	for _, run := range doc.Runs {
		cweRules := map[string]bool{}
		for _, r := range run.Tool.Driver.Rules {
			text := strings.Join(r.Properties.Tags, " ") + " " + string(r.Properties.CWE)
			for _, rel := range r.Relationships {
				text += " " + rel.Target.ID
			}
			cweRules[r.ID] = sarifCWERe.MatchString(text)
		}
		version := run.Tool.Driver.Version
		if version == "" {
			version = run.Tool.Driver.SemanticVersion
		}
		for _, r := range run.Results {
			if r.RuleID == "" {
				r.RuleID = r.Rule.ID
			}
			if i := r.RuleIndex; r.RuleID == "" && i != nil && *i >= 0 && *i < len(run.Tool.Driver.Rules) {
				r.RuleID = run.Tool.Driver.Rules[*i].ID
			}
			text := r.RuleID + " " + r.Message.Text
			for _, t := range r.Taxa {
				text += " CWE-" + strings.TrimPrefix(strings.ToUpper(t.ID), "CWE-")
			}
			passed := r.Kind == "pass" || r.Kind == "notApplicable"
			if passed || !(cweRules[r.RuleID] || sarifCWERe.MatchString(text) || sarifWordRe.MatchString(text)) {
				res.IgnoredCount++
				continue
			}
			loc := ""
			line := 1
			if len(r.Locations) > 0 {
				loc = r.Locations[0].PhysicalLocation.ArtifactLocation.URI
				if u, err := url.PathUnescape(loc); err == nil {
					loc = u
				}
				if r.Locations[0].PhysicalLocation.Region.StartLine > 0 {
					line = r.Locations[0].PhysicalLocation.Region.StartLine
				}
			}
			fam := inferFamilyFromName(r.RuleID)
			if fam == "unknown" {
				fam = inferFamilyFromName(r.Message.Text)
			}
			bits := extractBits(r.RuleID + " " + r.Message.Text)
			if m := bitsWordRe.FindStringSubmatch(r.Message.Text); bits == 0 && m != nil && (fam == "RSA" || fam == "DSA" || fam == "DH") {
				bits, _ = strconv.Atoi(m[1])
			}
			f := Finding{
				RuleID:     "IMP-SARIF",
				Tool:       run.Tool.Driver.Name,
				Version:    version,
				Kind:       "library",
				Family:     fam,
				Bits:       bits,
				Name:       r.RuleID,
				Location:   loc,
				Line:       line,
				Broken:     isBrokenHashOrCipher(fam) || ((fam == "RSA" || fam == "DSA" || fam == "DH") && bits > 0 && bits < 2048),
				Confidence: "medium",
				Note:       r.Message.Text,
			}
			if len(r.Suppressions) > 0 {
				f.Note += " (suppressed in " + f.Tool + ")"
			}
			res.Findings = append(res.Findings, f)
		}
	}
	return res, nil
}

var bitsWordRe = regexp.MustCompile(`(\d{3,5})[- ]bits?`)

func isBrokenHashOrCipher(fam string) bool {
	return fam == "MD5" || fam == "SHA-1" || fam == "RC4" || fam == "DES"
}

// jsonDocs splits a file into its JSON documents: one document, several one after another
// (`for k in ...; do aws kms describe-key ...; done >> keys.json`), or an array of them.
func jsonDocs(data []byte) ([]jsonDoc, error) {
	var out []jsonDoc
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err == io.EOF {
			return out, nil
		} else if err != nil {
			return out, err
		}
		line := 1 + bytes.Count(data[:int(dec.InputOffset())-len(raw)], []byte("\n"))
		if len(raw) > 0 && raw[0] == '[' {
			var items []json.RawMessage
			if err := json.Unmarshal(raw, &items); err != nil {
				return out, err
			}
			for _, it := range items {
				out = append(out, jsonDoc{it, line})
			}
			continue
		}
		out = append(out, jsonDoc{raw, line})
	}
}

type jsonDoc struct {
	raw  json.RawMessage
	line int // 1-based line where the document starts
}

type kmsKey struct {
	KeyID         string `json:"KeyId"`
	KeyArn        string `json:"KeyArn"`
	KeySpec       string `json:"KeySpec"`
	MasterKeySpec string `json:"CustomerMasterKeySpec"` // name before 2021
	KeyUsage      string `json:"KeyUsage"`
	KeyState      string `json:"KeyState"`
}

// ImportAWSKMS parses `aws kms describe-key` or `list-keys` JSON, one document or many (06 §11).
func ImportAWSKMS(data []byte) (Result, error) {
	var res Result
	docs, err := jsonDocs(data)
	if err != nil {
		return res, err
	}
	rawLines := strings.Split(string(data), "\n")
	lineOf := func(id string, fallback int) int {
		if id != "" {
			for i, rl := range rawLines {
				if strings.Contains(rl, `"`+id+`"`) {
					return i + 1
				}
			}
		}
		return fallback
	}
	for _, d := range docs {
		var obj struct {
			KeyMetadata *kmsKey  `json:"KeyMetadata"`
			Keys        []kmsKey `json:"Keys"`
		}
		if err := json.Unmarshal(d.raw, &obj); err != nil {
			return res, err
		}
		if obj.KeyMetadata != nil {
			obj.Keys = append(obj.Keys, *obj.KeyMetadata)
		}
		for _, k := range obj.Keys {
			if k.KeySpec == "" {
				k.KeySpec = k.MasterKeySpec
			}
			f := Finding{
				RuleID: "IMP-AWS-KMS", Tool: "aws-kms", Kind: "private-key", Family: "unknown", Name: "kms-key-list-only",
				Use: "unknown", Location: maskAWSAccount(k.KeyID), Confidence: "low", Line: lineOf(k.KeyID, d.line),
				Note: "run aws kms describe-key --key-id <id> for KeySpec/KeyUsage",
			}
			if k.KeySpec != "" {
				f.Name, f.Role, f.Confidence, f.Note = k.KeySpec, "import", "medium", k.KeyState
				f.Family, f.Bits, f.Curve = inferFamilyFromName(k.KeySpec), extractBits(k.KeySpec), extractCurve(k.KeySpec)
				f.PQC = strings.HasPrefix(k.KeySpec, "ML_")
				if k.KeyUsage == "KEY_AGREEMENT" && f.Family == "ECDSA" {
					f.Family = "ECDH"
				}
				switch {
				case f.Family == "AES" || f.Family == "HMAC":
					f.Kind = "symmetric"
				case k.KeyUsage == "ENCRYPT_DECRYPT":
					f.Kind, f.Use = "public-key-encryption", "data-encryption"
				case k.KeyUsage == "SIGN_VERIFY":
					f.Kind = "signature"
				case k.KeyUsage == "KEY_AGREEMENT":
					f.Kind = "key-exchange"
				}
			}
			res.Findings = append(res.Findings, f)
		}
	}
	return res, nil
}

// ImportVaultTransit parses `vault read -format=json transit/keys/<name>` and the LIST of names,
// one document or many (06 §11). In a read, data.keys maps versions to times or public keys.
func ImportVaultTransit(data []byte) (Result, error) {
	var res Result
	docs, err := jsonDocs(data)
	if err != nil {
		return res, err
	}
	for _, d := range docs {
		var doc struct {
			Data struct {
				Name         string          `json:"name"`
				Type         string          `json:"type"`
				ParameterSet string          `json:"parameter_set"`
				Keys         json.RawMessage `json:"keys"`
			} `json:"data"`
		}
		if err := json.Unmarshal(d.raw, &doc); err != nil {
			return res, err
		}
		if doc.Data.Type == "" {
			var names []string
			if json.Unmarshal(doc.Data.Keys, &names) == nil {
				for _, n := range names {
					res.Findings = append(res.Findings, Finding{
						RuleID: "IMP-VAULT", Tool: "vault-transit", Kind: "private-key", Family: "unknown", Name: "vault-key-list-only",
						Location: n, Confidence: "low", Line: d.line, Note: "run vault read transit/keys/" + n + " for the key type",
					})
				}
			}
			continue
		}
		typ := strings.ToLower(doc.Data.Type)
		f := Finding{
			RuleID: "IMP-VAULT", Tool: "vault-transit", Kind: "private-key",
			Family: inferFamilyFromName(typ), Name: strings.TrimSpace(doc.Data.Type + " " + doc.Data.ParameterSet), Location: doc.Data.Name,
			Bits: extractBits(typ), Curve: extractCurve(typ), Confidence: "medium", Line: d.line,
			PQC: strings.Contains(typ, "ml-dsa") || strings.Contains(typ, "slh-dsa") || typ == "hybrid",
		}
		if f.Family == "AES" || f.Family == "HMAC" || strings.Contains(typ, "chacha20") {
			f.Kind = "symmetric"
		}
		res.Findings = append(res.Findings, f)
	}
	return res, nil
}

var keytoolSizeRe = regexp.MustCompile(`(\d{3,5})-bit`)

// ImportKeytool parses `keytool -list -v` text output (06 §11), for example
// "Subject Public Key Algorithm: 2048-bit RSA key" and "Signature algorithm name: SHA1withRSA".
func ImportKeytool(data []byte) Result {
	var res Result
	alias := ""
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "Alias name:") {
			alias = strings.TrimSpace(strings.TrimPrefix(line, "Alias name:"))
		} else if strings.HasPrefix(line, "Subject Public Key Algorithm:") {
			alg := strings.TrimSpace(strings.TrimPrefix(line, "Subject Public Key Algorithm:"))
			f := Finding{
				RuleID: "IMP-KEYTOOL", Tool: "keytool", Kind: "certificate",
				Family: inferFamilyFromName(alg), Name: alg, Curve: extractCurve(alg), Location: alias,
				Confidence: "medium", Line: i + 1,
			}
			if m := keytoolSizeRe.FindStringSubmatch(alg); m != nil && (f.Family == "RSA" || f.Family == "DSA") {
				f.Bits, _ = strconv.Atoi(m[1])
			}
			f.PQC = f.Family == "ML-DSA" || f.Family == "SLH-DSA" || f.Family == "ML-KEM"
			res.Findings = append(res.Findings, f)
		}
	}
	return res
}

// ImportCSV parses the Lockshift manual inventory CSV template (06 §11).
func ImportCSV(data []byte) (Result, error) {
	var res Result
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1 // short rows are counted as ignored below, not a reason to drop the file
	if first, _, _ := bytes.Cut(data, []byte("\n")); !bytes.Contains(first, []byte(",")) && bytes.Contains(first, []byte(";")) {
		r.Comma = ';' // spreadsheets in locales with a decimal comma
	}
	rows, err := r.ReadAll()
	if err != nil {
		return res, err
	}
	for i, row := range rows {
		if i == 0 {
			continue
		}
		if len(row) < 3 {
			res.IgnoredCount++
			continue
		}
		res.Findings = append(res.Findings, Finding{
			RuleID: "IMP-MANUAL", Tool: "csv", Kind: strings.TrimSpace(row[0]),
			Family: normalizeFamily(strings.TrimSpace(row[1])), Name: strings.TrimSpace(row[2]),
			Confidence: "medium", Line: i + 1,
		})
	}
	return res, nil
}

func readJSONString(dec *json.Decoder) (string, bool) {
	t, err := dec.Token()
	if err != nil {
		return "", false
	}
	s, ok := t.(string)
	return s, ok
}

func skipJSON(dec *json.Decoder, depth int) error {
	if depth > 200 {
		return io.ErrUnexpectedEOF
	}
	t, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	if d == '{' || d == '[' {
		for dec.More() {
			if d == '{' {
				if _, err := dec.Token(); err != nil {
					return err
				}
			}
			if err := skipJSON(dec, depth+1); err != nil {
				return err
			}
		}
		_, err = dec.Token()
	}
	return err
}

// familyWords maps whole words to a family, most specific first. Word borders matter:
// "universal" is not RSA and "ML-DSA" is not DSA.
var familyWords = []struct {
	re     *regexp.Regexp
	family string
}{
	{regexp.MustCompile(`x25519[-_]?mlkem[-_]?768`), "X25519MLKEM768"},
	{regexp.MustCompile(`secp256r1[-_]?mlkem[-_]?768`), "SecP256r1MLKEM768"},
	{regexp.MustCompile(`secp384r1[-_]?mlkem[-_]?1024`), "SecP384r1MLKEM1024"},
	{regexp.MustCompile(`ml[-_]?kem`), "ML-KEM"},
	{regexp.MustCompile(`slh[-_]?dsa|sphincs`), "SLH-DSA"},
	{regexp.MustCompile(`ml[-_]?dsa`), "ML-DSA"},
	{regexp.MustCompile(`(?:^|[^a-z]|with|\d)rsa(?:[^a-z]|$|ssa|es|encryption)`), "RSA"},
	{regexp.MustCompile(`ecdsa`), "ECDSA"},
	{regexp.MustCompile(`ecdh|ecmqv`), "ECDH"},
	{regexp.MustCompile(`ed(?:wards)?[-_]?(?:25519|448)|eddsa`), "EdDSA"},
	{regexp.MustCompile(`x25519|x448|curve25519`), "XDH"},
	{regexp.MustCompile(`(?:^|[^a-z]|with)dsa(?:[^a-z]|$)`), "DSA"},
	{regexp.MustCompile(`ffdh|diffie[-_ ]?hellman|(?:^|[^a-z])dhe?(?:[^a-z]|$)`), "DH"},
	{regexp.MustCompile(`(?:^|[^a-z])ecc?(?:[^a-z]|$)`), "ECDSA"},
	{regexp.MustCompile(`3des|desede|triple[-_ ]?des|(?:^|[^a-z])tdea`), "3DES"},
	{regexp.MustCompile(`(?:^|[^a-z_])des(?:[^a-z_]|$)`), "DES"},
	{regexp.MustCompile(`(?:^|[^a-z])(?:arc|rc)4`), "RC4"},
	{regexp.MustCompile(`(?:^|[^a-z])md5`), "MD5"},
	{regexp.MustCompile(`(?:^|[^a-z])sha[-_]?1(?:[^0-9]|$)`), "SHA-1"},
	{regexp.MustCompile(`(?:^|[^a-z])hmac`), "HMAC"},
	{regexp.MustCompile(`(?:^|[^a-z])aes|symmetric_default`), "AES"},
	{regexp.MustCompile(`(?:^|[^a-z])sha[-_]?(?:2[-_/]?)?256`), "SHA-256"},
	{regexp.MustCompile(`(?:^|[^a-z])(?:tls|ssl)`), "TLS"},
}

func matchFamily(s string) string {
	low := strings.ToLower(s)
	for _, w := range familyWords {
		if w.re.MatchString(low) {
			return w.family
		}
	}
	return ""
}

func normalizeFamily(s string) string {
	if f := matchFamily(s); f != "" {
		return f
	}
	return s
}

func inferFamilyFromName(s string) string {
	if f := matchFamily(s); f != "" {
		return f
	}
	return "unknown"
}

var bitsRe = regexp.MustCompile(`(?i)(?:rsa|dsa|dh)[-_]?(\d{3,5})`)

func extractBits(s string) int {
	if m := bitsRe.FindStringSubmatch(s); m != nil {
		if b, err := strconv.Atoi(m[1]); err == nil && b >= 256 && b <= 16384 {
			return b
		}
	}
	return 0
}

func extractCurve(s string) string {
	up := strings.ToUpper(s)
	switch {
	case strings.Contains(up, "P256K1"):
		return "secp256k1"
	case strings.Contains(up, "P256"), strings.Contains(up, "P-256"), strings.Contains(up, "PRIME256V1"), strings.Contains(up, "SECP256R1"):
		return "P-256"
	case strings.Contains(up, "P384"), strings.Contains(up, "P-384"), strings.Contains(up, "SECP384R1"):
		return "P-384"
	case strings.Contains(up, "P521"), strings.Contains(up, "P-521"), strings.Contains(up, "SECP521R1"):
		return "P-521"
	case strings.Contains(up, "ED25519"), strings.Contains(up, "EDWARDS25519"):
		return "Ed25519"
	case strings.Contains(up, "X25519"):
		return "X25519"
	}
	return ""
}

func maskAWSAccount(s string) string {
	if strings.HasPrefix(s, "arn:aws") { // also arn:aws-cn and arn:aws-us-gov
		parts := strings.Split(s, ":")
		if len(parts) >= 5 && len(parts[4]) == 12 {
			parts[4] = "************"
			return strings.Join(parts, ":")
		}
	}
	return s
}
