package iac

import (
	"strconv"
	"strings"
)

// hclAttr is one "key = value" of a Terraform block; nested blocks give "block.key".
type hclAttr struct {
	value string
	line  int
}

type hclBlock struct {
	header []string // resource "aws_kms_key" "wrap" -> [resource aws_kms_key wrap]
	line   int
	attrs  map[string]hclAttr
}

// parseHCL reads the top-level blocks of a .tf file: comments (#, //, /* */), strings, heredocs
// and one-line blocks are handled, expressions are kept as text.
func parseHCL(src string) []hclBlock {
	var blocks []hclBlock
	var cur *hclBlock
	var nest []string
	var stmt strings.Builder
	line, stmtLine, paren := 1, 1, 0 // paren counts ( [ and map braces inside a value
	flush := func() {
		text := strings.TrimSpace(stmt.String())
		stmt.Reset()
		if text == "" || cur == nil {
			return
		}
		k, v, ok := strings.Cut(text, "=")
		if !ok {
			return
		}
		key := strings.Join(append(append([]string{}, nest...), strings.TrimSpace(k)), ".")
		if _, dup := cur.attrs[key]; !dup {
			cur.attrs[key] = hclAttr{strings.TrimSpace(v), stmtLine}
		}
	}
	put := func(s string) {
		if strings.TrimSpace(stmt.String()) == "" {
			stmtLine = line
		}
		stmt.WriteString(s)
	}
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '#' || strings.HasPrefix(src[i:], "//"):
			for i+1 < len(src) && src[i+1] != '\n' {
				i++
			}
		case strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return blocks
			}
			line += strings.Count(src[i:i+2+end], "\n")
			i += end + 3
		case c == '"':
			j := i + 1
			for ; j < len(src) && src[j] != '"' && src[j] != '\n'; j++ {
				if src[j] == '\\' {
					j++
				} else if strings.HasPrefix(src[j:], "${") { // quotes inside an interpolation
					for d := 0; j < len(src) && src[j] != '\n'; j++ {
						if src[j] == '{' {
							d++
						} else if src[j] == '}' {
							if d--; d == 0 {
								break
							}
						}
					}
				}
			}
			put(src[i:min(j+1, len(src))])
			i = j
			if j < len(src) && src[j] == '\n' {
				i--
			}
		case strings.HasPrefix(src[i:], "<<"):
			nl := strings.IndexByte(src[i:], '\n')
			if nl < 0 {
				return blocks
			}
			tag := strings.TrimSpace(strings.TrimLeft(src[i:i+nl], "<-~"))
			i += nl
			line++
			for i+1 < len(src) { // skip the text up to the closing tag
				e := strings.IndexByte(src[i+1:], '\n')
				if e < 0 {
					e = len(src) - i - 1
				}
				l := strings.TrimSpace(src[i+1 : i+1+e])
				i += e
				if l == tag {
					break
				}
				i++
				line++
			}
			put("<<heredoc")
		case c == '\n':
			if paren == 0 {
				flush()
			}
			line++
		case c == '(' || c == '[':
			paren++
			put(string(c))
		case c == ')' || c == ']':
			paren = max(0, paren-1)
			put(string(c))
		case c == '{':
			if paren > 0 || strings.Contains(stmt.String(), "=") { // a map value
				paren++
				put("{")
				continue
			}
			header := strings.Fields(strings.ReplaceAll(stmt.String(), `"`, " "))
			stmt.Reset()
			if cur == nil {
				cur = &hclBlock{header: header, line: stmtLine, attrs: map[string]hclAttr{}}
			} else {
				name := ""
				if len(header) > 0 {
					name = header[0]
				}
				nest = append(nest, name)
			}
		case c == '}':
			if paren > 0 {
				paren--
				put("}")
				continue
			}
			flush()
			if len(nest) > 0 {
				nest = nest[:len(nest)-1]
			} else if cur != nil {
				blocks = append(blocks, *cur)
				cur = nil
			}
		default:
			put(string(c))
		}
	}
	flush()
	if cur != nil {
		blocks = append(blocks, *cur)
	}
	return blocks
}

func scanTerraform(src string) []Finding {
	blocks := parseHCL(src)
	defaults := map[string]string{}
	for _, b := range blocks {
		if len(b.header) == 2 && b.header[0] == "variable" {
			if d, ok := b.attrs["default"]; ok {
				defaults["var."+b.header[1]] = d.value
			}
		}
	}
	var out []Finding
	for _, b := range blocks {
		if len(b.header) != 3 || b.header[0] != "resource" {
			continue
		}
		// get resolves literals and variables with a default in the same file. known is false for
		// every other expression, whose value nobody can read here.
		get := func(key string) (val string, line int, known bool) {
			a, ok := b.attrs[key]
			if !ok {
				return "", b.line, true
			}
			v := a.value
			if d, ok := defaults[strings.Trim(v, `"${} `)]; ok {
				v = d
			}
			lit := strings.Trim(v, `"`)
			_, numErr := strconv.Atoi(v)
			if (!strings.HasPrefix(v, `"`) && numErr != nil && v != "true" && v != "false") || strings.Contains(v, "${") {
				return "", a.line, v == "null"
			}
			return lit, a.line, true
		}
		key := func(rule, kind, attr, use string) {
			val, line, known := get(attr)
			if val == "" && known {
				return
			}
			f := Finding{RuleID: rule, Kind: kind, Name: val, Use: use, Confidence: "high", Line: line}
			if !known {
				f.Name, f.Family, f.Confidence, f.Unresolved = b.header[1]+"."+attr, "unknown", "low", "variable"
			} else {
				a := parseSpec(val)
				if a.family == "unknown" { // symmetric, HMAC, external
					return
				}
				f.Family, f.Bits, f.Curve, f.PQC = a.family, a.bits, a.curve, a.pqc
			}
			out = append(out, f)
		}
		switch b.header[1] {
		case "aws_lb_listener", "aws_alb_listener":
			proto, _, protoKnown := get("protocol")
			port, _, _ := get("port")
			if protoKnown && proto != "" && proto != "HTTPS" && proto != "TLS" || proto == "" && protoKnown && port == "80" {
				continue // no TLS on this listener
			}
			val, line, known := get("ssl_policy")
			f := elbPolicy(val, line)
			switch {
			case !known:
				f.Name, f.Posture, f.Confidence, f.Unresolved = "ssl_policy", "depends", "low", "variable"
				f.Note = "ssl_policy comes from a variable"
			case val == "":
				f.Name = "aws_lb_listener missing ssl_policy (defaults to ELBSecurityPolicy-2016-08)"
				f.Note = "missing ssl_policy defaults to ELBSecurityPolicy-2016-08 (classical only)"
				if !protoKnown {
					f.Confidence = "medium"
				}
			}
			out = append(out, f)
		case "aws_kms_key", "aws_kms_external_key":
			usage, _, _ := get("key_usage")
			use := ""
			if usage == "ENCRYPT_DECRYPT" {
				use = "data-encryption"
			}
			attr := "customer_master_key_spec"
			if _, ok := b.attrs["key_spec"]; ok {
				attr = "key_spec"
			}
			n := len(out)
			key("IAC-AWS-KMS", "private-key", attr, use)
			if len(out) > n && usage == "KEY_AGREEMENT" && out[n].Family == "ECDSA" {
				out[n].Family = "ECDH"
			}
		case "tls_private_key":
			val, line, known := get("algorithm")
			f := Finding{RuleID: "IAC-TF-TLS", Kind: "private-key", Name: "tls_private_key", Confidence: "high", Line: line,
				Note: "private key is also stored in Terraform state"}
			if !known || val == "" {
				f.Family, f.Confidence, f.Unresolved = "unknown", "low", "variable"
				out = append(out, f)
				continue
			}
			a := parseSpec(val)
			f.Family, f.Curve = a.family, a.curve
			switch a.family {
			case "RSA":
				bits, _, bitsKnown := get("rsa_bits")
				f.Bits, _ = strconv.Atoi(bits)
				if !bitsKnown {
					f.Unresolved = "variable"
				} else if bits == "" {
					f.Bits = 2048 // provider default
				}
				f.Broken = f.Bits > 0 && f.Bits < 2048
			case "ECDSA":
				curve, _, curveKnown := get("ecdsa_curve")
				f.Curve = curveOf(curve)
				if !curveKnown {
					f.Unresolved = "variable"
				} else if curve == "" {
					f.Curve = "P-224" // provider default
				}
			}
			out = append(out, f)
		case "aws_cloudfront_distribution":
			if val, line, _ := get("viewer_certificate.minimum_protocol_version"); val != "" {
				out = append(out, Finding{RuleID: "IAC-AWS-CF", Kind: "protocol-config", Family: "TLS", Name: val, Use: "transport-kex", Posture: "depends",
					Confidence: "medium", Line: line, Evidence: "minimum_protocol_version = " + val, Note: "the policy sets only the minimum; TLS 1.3 viewers can negotiate hybrid"})
			}
		case "google_kms_crypto_key":
			key("IAC-GCP", "private-key", "version_template.algorithm", "")
		case "azurerm_key_vault_key":
			n := len(out)
			key("IAC-AZURE", "private-key", "key_type", "")
			if len(out) > n {
				if size, _, _ := get("key_size"); size != "" {
					out[n].Bits, _ = strconv.Atoi(size)
				}
				if curve, _, _ := get("curve"); curve != "" && out[n].Family == "ECDSA" {
					out[n].Curve = curveOf(curve)
				}
			}
		case "aws_acm_certificate":
			key("IAC-AWS-CERT", "certificate", "key_algorithm", "transport-auth")
		case "aws_acmpca_certificate_authority":
			key("IAC-AWS-CERT", "certificate", "certificate_authority_configuration.key_algorithm", "transport-auth")
		}
	}
	return out
}

// elbPolicy judges a load balancer security policy by its name.
func elbPolicy(name string, line int) Finding {
	f := Finding{RuleID: "IAC-AWS-ELB-POLICY", Kind: "protocol-config", Family: "TLS", Name: name, Use: "transport-kex",
		Posture: "off-explicit", Confidence: "high", Line: line, Evidence: "ssl_policy = " + name}
	if name == "" {
		f.Evidence = ""
	}
	if strings.Contains(name, "CNSA2") {
		f.Family, f.Posture, f.PQC = "ML-KEM", "on", true
	} else if strings.Contains(name, "-PQ-") || strings.HasSuffix(name, "-PQ") {
		f.Family, f.Posture, f.PQC = "X25519MLKEM768", "on", true
	}
	return f
}
