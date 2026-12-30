package imports

import (
	"encoding/json"
	"encoding/xml"
	"io"
	"strconv"
	"strings"
)

// maxImportDepth limits nesting of JSON and XML imports (06 §13).
const maxImportDepth = 200

// ImportCycloneDX parses CycloneDX 1.6/1.7 JSON or XML CBOMs. Elements named `value` (the content
// of relatedCryptoMaterialProperties may be a secret) are skipped by the decoder and never reach
// the tree the findings are made from (AT-10).
func ImportCycloneDX(r io.Reader, isXML bool) (Result, error) {
	var res Result
	var comps []cdxNode
	var err error
	if isXML {
		comps, err = cdxComponentsXML(r, &res)
	} else {
		comps, err = cdxComponentsJSON(json.NewDecoder(r), &res)
	}
	if err != nil {
		return res, err
	}
	byRef := map[string]cdxNode{}
	for _, c := range comps {
		if ref := c.str("bom-ref"); ref != "" {
			byRef[ref] = c
		}
	}
	for _, c := range comps {
		res.Findings = append(res.Findings, cdxFinding(c, byRef))
	}
	return res, nil
}

// cdxNode is one object of a BOM without its `value` members. Leaves are strings.
type cdxNode map[string][]any

func (n cdxNode) str(key string) string {
	for _, v := range n[key] {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func (n cdxNode) obj(key string) cdxNode {
	for _, v := range n[key] {
		if o, ok := v.(cdxNode); ok {
			return o
		}
	}
	return nil
}

// refs lists the strings under key, also when they are wrapped as {"ref": "..."}.
func (n cdxNode) refs(key string) []string {
	var out []string
	for _, v := range n[key] {
		switch t := v.(type) {
		case string:
			out = append(out, t)
		case cdxNode:
			out = append(out, t.str("ref"))
		}
	}
	return out
}

func cdxFinding(c cdxNode, byRef map[string]cdxNode) Finding {
	f := Finding{RuleID: "IMP-CDX", Tool: "cyclonedx", Kind: "library", Family: "unknown", Name: c.str("name"), Confidence: "medium", Line: 1}
	props := c.obj("cryptoProperties")
	if props == nil {
		props = cdxNode{}
	}
	f.OID = props.str("oid")
	if ev := c.obj("evidence"); ev != nil {
		if occ := ev.obj("occurrences"); occ != nil {
			if inner := occ.obj("occurrence"); inner != nil { // XML wraps the list
				occ = inner
			}
			f.Location = occ.str("location")
			if n, err := strconv.Atoi(occ.str("line")); err == nil && n > 0 {
				f.Line = n
			}
		}
	}

	switch props.str("assetType") {
	case "algorithm":
		cdxAlgorithm(&f, props.obj("algorithmProperties"))
	case "certificate":
		f.Kind, f.Role = "certificate", "issue"
		cert := props.obj("certificateProperties")
		// The key decides what has to be replaced; the signature algorithm is the second choice.
		cdxFromRefs(&f, append(cert.refs("subjectPublicKeyRef"), append(cdxRelated(cert, "publicKey"),
			append(cert.refs("signatureAlgorithmRef"), cdxRelated(cert, "algorithm")...)...)...), byRef)
	case "protocol":
		f.Kind, f.Role, f.Use = "protocol-config", "configure", "transport-kex"
		p := props.obj("protocolProperties")
		f.Family = strings.ToUpper(p.str("type"))
		if v := p.str("version"); v != "" && !strings.Contains(f.Name, v) {
			f.Name = strings.TrimSpace(f.Name + " " + v)
		}
		if f.Family == "" {
			f.Family = inferFamilyFromName(f.Name)
		}
	case "related-crypto-material":
		m := props.obj("relatedCryptoMaterialProperties")
		cdxFromRefs(&f, append(m.refs("algorithmRef"), cdxRelated(m, "algorithm")...), byRef)
		if f.Family == "unknown" {
			f.Family = inferFamilyFromName(f.Name)
		}
		switch m.str("type") {
		case "secret-key", "shared-secret", "password", "credential", "token", "initialization-vector", "nonce", "seed", "salt", "digest", "tag":
			f.Kind = "symmetric"
		default:
			f.Kind = "private-key"
			if m.str("type") == "public-key" {
				f.Note = "public key"
			}
		}
		if n, err := strconv.Atoi(m.str("size")); err == nil && f.Bits == 0 && f.Family == "RSA" {
			f.Bits = n
		}
	}
	if f.Family == "unknown" {
		f.Family = inferFamilyFromName(f.Name)
	}
	for _, o := range oidFamilies { // 1.6 has no algorithmFamily; some tools give only the OID
		if f.Family == "unknown" && strings.HasPrefix(f.OID+".", o.prefix) {
			f.Family = o.family
		}
	}
	if f.Bits == 0 && (f.Family == "RSA" || f.Family == "DSA" || f.Family == "DH") {
		f.Bits = extractBits(f.Name)
	}
	if f.Curve == "" {
		f.Curve = extractCurve(f.Name)
	} else if c := extractCurve(f.Curve); c != "" { // "nist/P-256", "secg/secp256r1"
		f.Curve = c
	}
	switch f.Family {
	case "ML-KEM", "ML-DSA", "SLH-DSA", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024":
		f.PQC = true
	default:
		f.Broken = isBrokenHashOrCipher(f.Family)
	}
	return f
}

var oidFamilies = []struct{ prefix, family string }{
	{"1.2.840.113549.1.1.", "RSA"},
	{"1.2.840.10045.4.", "ECDSA"},
	{"1.2.840.10040.4.", "DSA"},
	{"1.3.101.110.", "XDH"}, {"1.3.101.111.", "XDH"},
	{"1.3.101.112.", "EdDSA"}, {"1.3.101.113.", "EdDSA"},
	{"2.16.840.1.101.3.4.4.", "ML-KEM"},
	{"2.16.840.1.101.3.4.3.17.", "ML-DSA"}, {"2.16.840.1.101.3.4.3.18.", "ML-DSA"}, {"2.16.840.1.101.3.4.3.19.", "ML-DSA"},
}

func cdxAlgorithm(f *Finding, p cdxNode) {
	if fam := p.str("algorithmFamily"); fam != "" {
		f.Family = normalizeFamily(fam)
	}
	f.Curve = p.str("ellipticCurve")
	if f.Curve == "" {
		f.Curve = p.str("curve")
	}
	if f.Family == "unknown" {
		f.Family = inferFamilyFromName(f.Name)
	}
	set := p.str("parameterSetIdentifier")
	if n, err := strconv.Atoi(set); err == nil && (f.Family == "RSA" || f.Family == "DSA" || f.Family == "DH") {
		f.Bits = n
	} else if f.Curve == "" {
		f.Curve = extractCurve(set)
	}
	switch p.str("primitive") {
	case "kem":
		f.Kind, f.Role = "key-exchange", "agree"
		if f.Family == "ML-KEM" || strings.Contains(f.Family, "MLKEM") {
			f.Kind = "pqc"
		}
	case "key-agree":
		f.Kind, f.Role = "key-exchange", "agree"
		if f.Family == "ECDSA" { // a bare "EC" name
			f.Family = "ECDH"
		}
	case "pke", "key-wrap":
		f.Kind, f.Role, f.Use = "public-key-encryption", "encrypt", "data-encryption"
		if f.Family == "AES" {
			f.Kind = "symmetric"
		}
	case "signature":
		f.Kind, f.Role = "signature", "sign"
	case "hash", "xof":
		f.Kind = "hash"
	case "mac":
		f.Kind = "mac"
	case "kdf":
		f.Kind = "kdf"
	case "drbg":
		f.Kind = "random"
	case "block-cipher", "stream-cipher", "ae":
		f.Kind = "symmetric"
	default:
		switch f.Family {
		case "RSA", "ECDSA", "EdDSA", "DSA", "ML-DSA", "SLH-DSA":
			f.Kind = "signature"
		case "ECDH", "XDH", "DH":
			f.Kind = "key-exchange"
		}
	}
	// CycloneDX lists what the algorithm is used for; without "sign" it may only verify.
	fns := strings.Join(p.refs("cryptoFunctions"), " ")
	if inner := p.obj("cryptoFunctions"); inner != nil {
		fns = strings.Join(inner.refs("cryptoFunction"), " ")
	}
	if f.Kind == "signature" && strings.Contains(fns, "verify") && !strings.Contains(fns, "sign") {
		f.Role = "verify"
	}
}

// cdxRelated reads relatedCryptographicAssets (1.7) entries of one type.
func cdxRelated(n cdxNode, typ string) []string {
	var out []string
	for _, v := range n["relatedCryptographicAssets"] {
		if o, ok := v.(cdxNode); ok && strings.EqualFold(o.str("type"), typ) {
			out = append(out, o.str("ref"))
		}
	}
	return out
}

// cdxFromRefs takes family, size and curve from the first referenced component that has a family.
func cdxFromRefs(f *Finding, refs []string, byRef map[string]cdxNode) {
	for _, ref := range refs {
		for hop := 0; hop < 2; hop++ { // certificate -> public key -> algorithm
			c, ok := byRef[ref]
			if !ok {
				break
			}
			props := c.obj("cryptoProperties")
			var a Finding
			a.Name, a.Family = c.str("name"), "unknown"
			cdxAlgorithm(&a, props.obj("algorithmProperties"))
			if a.Family != "unknown" {
				f.Family, f.Curve, f.Bits = a.Family, a.Curve, a.Bits
				if f.Bits == 0 && f.Family == "RSA" {
					f.Bits = extractBits(a.Name)
				}
				return
			}
			m := props.obj("relatedCryptoMaterialProperties")
			next := append(m.refs("algorithmRef"), cdxRelated(m, "algorithm")...)
			if len(next) == 0 {
				break
			}
			ref = next[0]
		}
	}
}

// cdxComponentsJSON streams the document and keeps only cryptographic-asset components.
func cdxComponentsJSON(dec *json.Decoder, res *Result) ([]cdxNode, error) {
	dec.UseNumber()
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if t != json.Delim('{') {
		return nil, io.ErrUnexpectedEOF
	}
	var out []cdxNode
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return out, err
		}
		if k != "components" {
			if err := skipJSON(dec, 1); err != nil {
				return out, err
			}
			continue
		}
		if t, err = dec.Token(); err != nil {
			return out, err
		}
		if t != json.Delim('[') {
			continue
		}
		for dec.More() {
			v, err := cdxReadJSON(dec, 2, res)
			if err != nil {
				return out, err
			}
			if c, ok := v[0].(cdxNode); ok {
				out = cdxCollect(out, c, res)
			}
		}
		if _, err := dec.Token(); err != nil {
			return out, err
		}
	}
	_, err = dec.Token()
	return out, err
}

func cdxCollect(out []cdxNode, c cdxNode, res *Result) []cdxNode {
	if c.str("type") == "cryptographic-asset" {
		out = append(out, c)
	} else {
		res.IgnoredCount++
	}
	for _, v := range c["components"] {
		if sub, ok := v.(cdxNode); ok {
			if inner := sub["component"]; inner != nil { // XML wrapper
				for _, x := range inner {
					if s, ok := x.(cdxNode); ok {
						out = cdxCollect(out, s, res)
					}
				}
				continue
			}
			out = cdxCollect(out, sub, res)
		}
	}
	return out
}

// cdxReadJSON reads one JSON value; an array gives several entries, everything else one.
func cdxReadJSON(dec *json.Decoder, depth int, res *Result) ([]any, error) {
	if depth > maxImportDepth {
		return nil, io.ErrUnexpectedEOF
	}
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch v := t.(type) {
	case string:
		return []any{v}, nil
	case json.Number:
		return []any{v.String()}, nil
	case json.Delim:
		if v == '{' {
			n := cdxNode{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, _ := k.(string)
				if key == "value" { // the decoder has unescaped the key: "valu\u0065" ends here too
					res.DroppedCount++
					if err := skipJSON(dec, depth+1); err != nil {
						return nil, err
					}
					continue
				}
				vals, err := cdxReadJSON(dec, depth+1, res)
				if err != nil {
					return nil, err
				}
				n[key] = append(n[key], vals...)
			}
			_, err := dec.Token()
			return []any{n}, err
		}
		var out []any
		for dec.More() {
			vals, err := cdxReadJSON(dec, depth+1, res)
			if err != nil {
				return nil, err
			}
			out = append(out, vals...)
		}
		_, err := dec.Token()
		return out, err
	}
	return []any{""}, nil // true, false, null
}

// cdxComponentsXML does the same for XML. Custom entities are off (AT-13).
func cdxComponentsXML(r io.Reader, res *Result) ([]cdxNode, error) {
	dec := xml.NewDecoder(r)
	dec.Entity = map[string]string{}
	var out []cdxNode
	depth, sawRoot := 0, false
	inComponents := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if !sawRoot {
				return out, io.ErrUnexpectedEOF
			}
			return out, nil
		}
		if err != nil {
			return out, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			sawRoot = true
			depth++
			switch {
			case depth == 2 && t.Name.Local == "components":
				inComponents = true
			case inComponents && t.Name.Local == "component":
				v, err := cdxReadXML(dec, t, 3, res)
				if err != nil {
					return out, err
				}
				depth--
				if c, ok := v.(cdxNode); ok {
					out = cdxCollect(out, c, res)
				}
			case depth >= 2:
				if err := dec.Skip(); err != nil {
					return out, err
				}
				depth--
			}
		case xml.EndElement:
			depth--
			if depth == 1 {
				inComponents = false
			}
		}
	}
}

func cdxReadXML(dec *xml.Decoder, start xml.StartElement, depth int, res *Result) (any, error) {
	if depth > maxImportDepth {
		return nil, io.ErrUnexpectedEOF
	}
	n := cdxNode{}
	for _, a := range start.Attr {
		if a.Name.Local == "value" {
			res.DroppedCount++
			continue
		}
		n[a.Name.Local] = append(n[a.Name.Local], a.Value)
	}
	var text strings.Builder
	children := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.CharData:
			text.Write(t)
		case xml.StartElement:
			if t.Name.Local == "value" {
				res.DroppedCount++
				if err := dec.Skip(); err != nil {
					return nil, err
				}
				continue
			}
			children++
			v, err := cdxReadXML(dec, t, depth+1, res)
			if err != nil {
				return nil, err
			}
			n[t.Name.Local] = append(n[t.Name.Local], v)
		case xml.EndElement:
			if children == 0 && len(start.Attr) == 0 {
				return strings.TrimSpace(text.String()), nil
			}
			return n, nil
		}
	}
}
