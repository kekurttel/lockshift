package iac

import (
	"io"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/kekurttel/lockshift/internal/scan/config"
)

var helmExprRe = regexp.MustCompile(`\{\{[^{}]*\}\}`)

// yamlDocs decodes all documents of a file. Helm templates are not YAML until rendered: lines
// that are only a template action are blanked and other expressions become a plain word, so that
// line numbers stay right.
func yamlDocs(src string) ([]*yaml.Node, bool) {
	read := func(s string) (docs []*yaml.Node, ok bool) {
		dec := yaml.NewDecoder(strings.NewReader(s))
		for {
			var n yaml.Node
			err := dec.Decode(&n)
			if err == io.EOF {
				return docs, true
			}
			if err != nil {
				return docs, false
			}
			docs = append(docs, &n)
		}
	}
	docs, ok := read(src)
	if ok || !strings.Contains(src, "{{") {
		return docs, ok
	}
	lines := strings.Split(src, "\n")
	for i, l := range lines {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "{{") && strings.HasSuffix(t, "}}") {
			lines[i] = ""
		} else {
			lines[i] = helmExprRe.ReplaceAllString(l, "template-value")
		}
	}
	return read(strings.Join(lines, "\n"))
}

// at follows mapping keys and returns the value node, or nil.
func at(n *yaml.Node, keys ...string) *yaml.Node {
	if n != nil && n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
		n = n.Content[0]
	}
	for _, k := range keys {
		if n == nil || n.Kind != yaml.MappingNode {
			return nil
		}
		var next *yaml.Node
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == k {
				next = n.Content[i+1]
			}
		}
		n = next
	}
	return n
}

func text(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

func scanYAML(src string) ([]Finding, bool) {
	var out []Finding
	docs, ok := yamlDocs(src)
	for i := 0; i < len(docs) && i < 10_000; i++ {
		d := docs[i]
		if items := at(d, "items"); strings.HasSuffix(text(at(d, "kind")), "List") && items != nil && items.Kind == yaml.SequenceNode {
			docs = append(docs, items.Content...)
			continue
		}
		out = append(out, scanK8sObject(d)...)
		if res := at(d, "Resources"); res != nil && res.Kind == yaml.MappingNode {
			for j := 1; j < len(res.Content); j += 2 {
				out = append(out, scanCFNResource(res.Content[j])...)
			}
		}
	}
	for i, raw := range strings.Split(src, "\n") {
		if line := stripShellComment(raw); config.TurnsOffMLKEM(line) {
			out = append(out, Finding{RuleID: "GO-TLS-GODEBUG", Kind: "protocol-config", Family: "X25519MLKEM768", Name: "K8s GODEBUG disables ML-KEM", Use: "transport-kex", Posture: "off-explicit", Confidence: "high", Line: i + 1, Evidence: line})
		}
	}
	return out, ok
}

func scanK8sObject(d *yaml.Node) []Finding {
	var out []Finding
	kind := at(d, "kind")
	api := text(at(d, "apiVersion"))
	switch text(kind) {
	case "Secret":
		typ := at(d, "type")
		switch text(typ) {
		case "kubernetes.io/tls":
			out = append(out, Finding{RuleID: "K8S-SECRET", Kind: "private-key", Family: "TLS", Name: "K8s TLS/SSH Secret", Use: "transport-auth", Confidence: "high", Line: typ.Line, Note: "secret values are never read or hashed"})
		case "kubernetes.io/ssh-auth":
			out = append(out, Finding{RuleID: "K8S-SECRET", Kind: "private-key", Family: "unknown", Name: "K8s TLS/SSH Secret", Confidence: "high", Line: typ.Line, Note: "secret values are never read or hashed"})
		}
	case "Certificate":
		if !strings.HasPrefix(api, "cert-manager.io/") {
			break
		}
		f := Finding{RuleID: "K8S-CERTMGR", Kind: "certificate", Family: "RSA", Bits: 2048, Name: "cert-manager Certificate", Use: "transport-auth", Confidence: "high", Line: kind.Line}
		pk := at(d, "spec", "privateKey")
		alg, size := at(pk, "algorithm"), text(at(pk, "size"))
		if alg == nil {
			f.Name, f.Note = "cert-manager default RSA-2048", "missing spec.privateKey.algorithm defaults to RSA 2048"
		} else {
			a := parseSpec(alg.Value)
			f.Family, f.Bits, f.Curve, f.PQC, f.Line = a.family, 0, a.curve, a.pqc, alg.Line
		}
		switch f.Family {
		case "RSA":
			f.Bits = map[string]int{"": 2048, "2048": 2048, "3072": 3072, "4096": 4096, "8192": 8192}[size]
			if f.Bits == 0 {
				f.Unresolved = "template"
			}
		case "ECDSA":
			f.Curve = map[string]string{"": "P-256", "256": "P-256", "384": "P-384", "521": "P-521"}[size]
		case "unknown":
			f.Unresolved, f.Confidence = "template", "low"
		}
		out = append(out, f)
	case "ConfigMap":
		if n := at(d, "data", "ssl-ecdh-curve"); text(n) != "" {
			out = append(out, ingressGroups(n, "ssl-ecdh-curve"))
		}
		if n := at(d, "data", "ssl-protocols"); text(n) != "" && !strings.Contains(n.Value, "TLSv1.3") && n.Value != "template-value" {
			out = append(out, Finding{RuleID: "K8S-INGRESS", Kind: "protocol-config", Family: "TLS", Name: "ssl-protocols", Use: "transport-kex", Posture: "off-protocol", Confidence: "high", Line: n.Line, Evidence: "ssl-protocols: " + n.Value})
		}
	}
	ann := at(d, "metadata", "annotations")
	if n := at(ann, "alb.ingress.kubernetes.io/ssl-policy"); text(n) != "" {
		f := elbPolicy(n.Value, n.Line)
		f.Evidence = "alb.ingress.kubernetes.io/ssl-policy: " + n.Value
		if n.Value == "template-value" {
			f.Posture, f.Confidence, f.Unresolved = "depends", "low", "template"
		}
		out = append(out, f)
	}
	return out
}

// ingressGroups judges ssl-ecdh-curve of ingress-nginx, which goes to nginx's ssl_ecdh_curve.
func ingressGroups(n *yaml.Node, name string) Finding {
	v := config.JudgeOpenSSLGroups(n.Value)
	f := Finding{RuleID: "K8S-INGRESS", Kind: "protocol-config", Family: v.Family, Name: name, Use: "transport-kex", Posture: v.Posture, PQC: v.PQC,
		Confidence: v.Confidence, Flags: v.Flags, Line: n.Line, Evidence: name + ": " + n.Value, Note: v.Note}
	if n.Value == "template-value" {
		f.Family, f.Posture, f.Confidence, f.PQC, f.Unresolved = "TLS", "depends", "low", false, "template"
	}
	return f
}

// scanCFNResource covers the two CloudFormation resources of 06 §7.1.
func scanCFNResource(n *yaml.Node) []Finding {
	typ, props := at(n, "Type"), at(n, "Properties")
	switch text(typ) {
	case "AWS::ElasticLoadBalancingV2::Listener":
		proto := at(props, "Protocol")
		if p := text(proto); p != "HTTPS" && p != "TLS" {
			return nil
		}
		policy := at(props, "SslPolicy")
		if policy == nil {
			f := elbPolicy("", typ.Line)
			f.Name = "Listener missing SslPolicy (defaults to ELBSecurityPolicy-2016-08)"
			f.Note = "missing SslPolicy defaults to ELBSecurityPolicy-2016-08 (classical only)"
			return []Finding{f}
		}
		f := elbPolicy(policy.Value, policy.Line)
		if policy.Kind != yaml.ScalarNode || strings.HasPrefix(policy.Tag, "!") && !strings.HasPrefix(policy.Tag, "!!") { // !Ref
			f.Name, f.Family, f.PQC, f.Posture, f.Confidence, f.Unresolved = "SslPolicy", "TLS", false, "depends", "low", "variable"
		}
		return []Finding{f}
	case "AWS::KMS::Key":
		spec := at(props, "KeySpec")
		a := parseSpec(text(spec))
		if a.family == "unknown" {
			return nil
		}
		f := Finding{RuleID: "IAC-AWS-KMS", Kind: "private-key", Family: a.family, Name: spec.Value, Bits: a.bits, Curve: a.curve, PQC: a.pqc, Confidence: "high", Line: spec.Line}
		switch text(at(props, "KeyUsage")) {
		case "ENCRYPT_DECRYPT":
			f.Use = "data-encryption"
		case "KEY_AGREEMENT":
			if f.Family == "ECDSA" {
				f.Family = "ECDH"
			}
		}
		return []Finding{f}
	}
	return nil
}
