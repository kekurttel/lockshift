package iac

import (
	"fmt"
	"strings"
	"testing"
)

func got(fs []Finding) string {
	var out []string
	for _, f := range fs {
		s := fmt.Sprintf("%d %s %s", f.Line, f.RuleID, f.Family)
		if f.Bits > 0 {
			s += fmt.Sprintf(" %d", f.Bits)
		}
		if f.Curve != "" {
			s += " " + f.Curve
		}
		if f.Posture != "" {
			s += " " + f.Posture
		}
		if f.Unresolved != "" {
			s += " ?" + f.Unresolved
		}
		if f.PQC {
			s += " pqc"
		}
		if f.Broken {
			s += " broken"
		}
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

func TestInfrastructureRules(t *testing.T) {
	for _, tc := range []struct{ name, typ, src, want string }{
		{"genrsa size after -out", "shell", "openssl genrsa -out server.key 1024\nopenssl genrsa -aes256 -passout pass:x -out a.key 4096\nopenssl genrsa -out b.key\nopenssl genrsa -out c.key $BITS\n",
			"1 SH-KEYGEN RSA 1024 broken\n2 SH-KEYGEN RSA 4096\n3 SH-KEYGEN RSA 2048\n4 SH-KEYGEN RSA ?variable"},
		{"openssl other forms", "shell", "openssl req -x509 -newkey rsa:3072 -nodes -keyout k \\\n  -out c\nopenssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out k\nopenssl genpkey -algorithm ML-DSA-65 -out k\nopenssl ecparam -name prime256v1 -genkey -noout -out k\nopenssl ecparam -name prime256v1 -out params\nopenssl dhparam -out dh.pem 1024\nopenssl dhparam -in dh.pem -text\nopenssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -keyout k\n",
			"1 SH-KEYGEN RSA 3072\n3 SH-KEYGEN RSA 4096\n4 SH-KEYGEN ML-DSA pqc\n5 SH-KEYGEN ECDSA P-256\n7 SH-KEYGEN DH 1024 broken\n9 SH-KEYGEN ECDSA P-384"},
		{"ssh-keygen", "shell", "ssh-keygen -b 1024 -t rsa -f x\nssh-keygen -t rsa -N ''\nssh-keygen -t ecdsa -b 384\nssh-keygen -lf x.pub\nssh-keygen -R host\nssh-keygen -q -t ed25519\n",
			"1 SH-KEYGEN RSA 1024 broken\n2 SH-KEYGEN RSA 3072\n3 SH-KEYGEN ECDSA P-384\n6 SH-KEYGEN EdDSA Ed25519"},
		{"text and comments are not commands", "shell", "echo \"run: openssl genrsa 1024\"\necho openssl genrsa 1024\ntrue # openssl genrsa 1024\n", ""},
		{"commands inside others", "shell", "KEY=$(openssl genrsa 2048) && sudo ssh-keygen -t dsa\n", "1 SH-KEYGEN RSA 2048\n1 SH-KEYGEN DSA 1024 broken"},
		{"makefile", "shell", "key:\n\t@openssl genrsa 3072 > k\n", "2 SH-KEYGEN RSA 3072"},
		{"ci run step", "ci", "steps:\n  - uses: sigstore/cosign-installer@v3\n  - run: openssl genrsa -out k 1024\n  - run: gpg --detach-sign a.tgz\n",
			"2 CI-SIGN ECDSA\n4 CI-SIGN unknown ?key\n3 SH-KEYGEN RSA 1024 broken"},

		{"plain HTTP listener needs no policy", "terraform", "resource \"aws_lb_listener\" \"http\" {\n  port = 80\n  protocol = \"HTTP\"\n}\nresource \"aws_lb_listener\" \"tcp\" {\n  port = 5432\n  protocol = \"TCP\"\n}\n", ""},
		{"listener policies", "terraform", "resource \"aws_lb_listener\" \"a\" {\n  protocol = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-2021-06\" # not -PQ- yet\n}\nresource \"aws_lb_listener\" \"b\" {\n  protocol = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09\"\n}\nresource \"aws_lb_listener\" \"c\" {\n  protocol = \"HTTPS\"\n  ssl_policy = var.policy\n}\nresource \"aws_lb_listener\" \"d\" { protocol = \"HTTPS\" }\n",
			"3 IAC-AWS-ELB-POLICY TLS off-explicit\n7 IAC-AWS-ELB-POLICY X25519MLKEM768 on pqc\n11 IAC-AWS-ELB-POLICY TLS depends ?variable\n13 IAC-AWS-ELB-POLICY TLS off-explicit"},
		{"variable default is followed", "terraform", "variable \"policy\" {\n  default = \"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09\"\n}\nresource \"aws_lb_listener\" \"c\" {\n  protocol = \"HTTPS\"\n  ssl_policy = var.policy\n}\n", "6 IAC-AWS-ELB-POLICY X25519MLKEM768 on pqc"},
		{"commented block", "terraform", "/*\nresource \"aws_lb_listener\" \"a\" {\n  protocol = \"HTTPS\"\n}\n*/\n", ""},
		{"google post-quantum key is not DSA", "terraform", "resource \"google_kms_crypto_key\" \"k\" {\n  labels = { a = \"b\" }\n  version_template {\n    algorithm = \"PQ_SIGN_ML_DSA_65\"\n  }\n}\nresource \"google_kms_crypto_key\" \"s\" {\n  version_template { algorithm = \"GOOGLE_SYMMETRIC_ENCRYPTION\" }\n}\nresource \"google_kms_crypto_key\" \"r\" {\n  version_template { algorithm = \"RSA_SIGN_PSS_3072_SHA256\" }\n}\n",
			"4 IAC-GCP ML-DSA pqc\n11 IAC-GCP RSA 3072"},
		{"tls_private_key defaults", "terraform", "resource \"tls_private_key\" \"a\" {\n  algorithm = \"RSA\"\n}\nresource \"tls_private_key\" \"b\" {\n  algorithm = \"ECDSA\"\n  ecdsa_curve = \"P384\"\n}\n", "2 IAC-TF-TLS RSA 2048\n5 IAC-TF-TLS ECDSA P-384"},
		{"azure and acm", "terraform", "resource \"azurerm_key_vault_key\" \"a\" {\n  key_type = \"EC\"\n  curve = \"P-256\"\n}\nresource \"aws_acm_certificate\" \"c\" {\n  key_algorithm = \"EC_prime256v1\"\n}\n", "2 IAC-AZURE ECDSA P-256\n6 IAC-AWS-CERT ECDSA P-256"},

		{"redirect annotation says nothing about key exchange", "k8s", "kind: Ingress\nmetadata:\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-redirect: \"true\"\n", ""},
		{"ingress-nginx curves", "k8s", "kind: ConfigMap\ndata:\n  ssl-protocols: TLSv1.2\n  ssl-ecdh-curve: X25519MLKEM768:X25519\n", "4 K8S-INGRESS X25519MLKEM768 on-not-preferred pqc\n3 K8S-INGRESS TLS off-protocol"},
		{"certificates in one file", "k8s", "apiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  privateKey:\n    algorithm: Ed25519\n---\napiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  secretName: x\n---\napiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  privateKey: {algorithm: ECDSA, size: 384}\n",
			"5 K8S-CERTMGR EdDSA Ed25519\n8 K8S-CERTMGR RSA 2048\n15 K8S-CERTMGR ECDSA P-384"},
		{"other secrets in the same file", "k8s", "kind: Secret\ntype: Opaque\n---\nkind: Pod\n# kubernetes.io/tls\n", ""},
		{"helm template", "k8s", "{{- if .Values.tls }}\napiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: {{ .Release.Name }}-tls\nspec:\n  privateKey:\n    algorithm: {{ .Values.alg }}\n{{- end }}\n", "8 K8S-CERTMGR unknown ?template"},
		{"godebug", "k8s", "env:\n- name: GODEBUG\n  value: tlsmlkem=0\n- name: X\n  value: tlssecpmlkem=0 # tlsmlkem=0\n", "3 GO-TLS-GODEBUG X25519MLKEM768 off-explicit"},
		{"cloudformation", "k8s", "Resources:\n  L:\n    Type: AWS::ElasticLoadBalancingV2::Listener\n    Properties:\n      Protocol: HTTPS\n      SslPolicy: !Ref Policy\n  K:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_4096\n", "6 IAC-AWS-ELB-POLICY TLS depends ?variable\n10 IAC-AWS-KMS RSA 4096"},
	} {
		if g := got(Scan(tc.typ, []byte(tc.src))); g != tc.want {
			t.Errorf("%s:\n got  %q\n want %q", tc.name, g, tc.want)
		}
	}
}

func TestK8sSecretUse(t *testing.T) {
	tlsFs := Scan("k8s", []byte("apiVersion: v1\nkind: Secret\nmetadata:\n  name: web-tls\ntype: kubernetes.io/tls\n"))
	if len(tlsFs) != 1 || tlsFs[0].RuleID != "K8S-SECRET" || tlsFs[0].Use != "transport-auth" {
		t.Fatalf("expected K8S-SECRET tls use=transport-auth, got %+v", tlsFs)
	}
	sshFs := Scan("k8s", []byte("apiVersion: v1\nkind: Secret\nmetadata:\n  name: deploy-ssh\ntype: kubernetes.io/ssh-auth\n"))
	if len(sshFs) != 1 || sshFs[0].RuleID != "K8S-SECRET" || sshFs[0].Use != "" {
		t.Fatalf("expected K8S-SECRET ssh-auth use empty, got %+v", sshFs)
	}
}
