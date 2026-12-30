package config

import (
	"strconv"
	"strings"
	"testing"
)

// got lists findings as "line RULE family posture", the part a user acts on.
func got(fs []Finding) string {
	var out []string
	for _, f := range fs {
		s := strings.Join([]string{strconv.Itoa(f.Line), f.RuleID, f.Family, f.Posture}, " ")
		if len(f.Flags) > 0 {
			s += " " + strings.Join(f.Flags, ",")
		}
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

func TestServerConfigs(t *testing.T) {
	for _, tc := range []struct{ name, typ, base, src, want string }{
		// nginx
		{"nginx comment after the directive is not a group", "nginx", "", "server {\n listen 443 ssl;\n ssl_ecdh_curve X25519:prime256v1; # TODO X25519MLKEM768\n}", "3 CFG-NGINX-GROUPS-OFF X25519 off-explicit"},
		{"nginx directive over two lines", "nginx", "", "server { listen 443 ssl;\n ssl_protocols TLSv1.2\n   TLSv1.3;\n ssl_ecdh_curve \"X25519MLKEM768 / X25519\"; }", "4 CFG-NGINX-GROUPS-ON X25519MLKEM768 on"},
		{"nginx auto is the library default", "nginx", "", "server {\n listen 443 ssl;\n ssl_ecdh_curve auto;\n}", "3 X-BASE-CONFIG TLS depends"},
		{"nginx two servers, one without a list", "nginx", "", "http {\n server { listen 443 ssl; ssl_ecdh_curve X25519MLKEM768/X25519; }\n server { listen 8443 ssl; }\n}", "2 CFG-NGINX-GROUPS-ON X25519MLKEM768 on\n3 X-BASE-CONFIG TLS depends"},
		{"nginx list inherited from http", "nginx", "", "http {\n ssl_ecdh_curve X25519MLKEM768/X25519;\n server { listen 443 ssl; }\n}", "2 CFG-NGINX-GROUPS-ON X25519MLKEM768 on"},
		{"nginx hybrid with TLS 1.3 off", "nginx", "", "server {\n listen 443 ssl;\n ssl_protocols TLSv1.2;\n ssl_ecdh_curve X25519MLKEM768/X25519;\n}", "3 CFG-NGINX-MAX12 TLS off-protocol\n4 CFG-NGINX-GROUPS-OFF TLS off-protocol"},
		{"nginx common forward-secret cipher string", "nginx", "", "server {\n listen 443 ssl;\n ssl_ecdh_curve X25519MLKEM768/X25519;\n ssl_ciphers EECDH+AESGCM:EDH+AESGCM:!kRSA;\n}", "3 CFG-NGINX-GROUPS-ON X25519MLKEM768 on"},
		{"nginx mixed cipher string still allows RSA key transport", "nginx", "", "ssl_ecdh_curve X25519;\nssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:AES128-GCM-SHA256';\n", "1 CFG-NGINX-GROUPS-OFF X25519 off-explicit\n2 CFG-NGINX-RSAKT RSA off-explicit"},
		{"nginx old protocols beside 1.3", "nginx", "", "http {\n ssl_ecdh_curve X25519MLKEM768/X25519;\n ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; # Dropping SSLv3, ref: POODLE\n}", "2 CFG-NGINX-GROUPS-ON X25519MLKEM768 on\n3 CFG-NGINX-OLD-WEAK TLS n/a"},
		{"nginx image too old", "nginx", "3.0", "server {\n listen 443 ssl;\n ssl_ecdh_curve X25519MLKEM768:X25519;\n}", "3 CFG-NGINX-GROUPS-OFF X25519 off-version X-GROUPS-FATAL\n3 X-GROUPS-FATAL X25519 off-version"},
		{"nginx template variable", "nginx", "", "server {\n listen 443 ssl;\n ssl_ecdh_curve ${CURVES};\n}", "3 X-BASE-CONFIG TLS depends"},
		{"nginx lua block", "nginx", "", "server { listen 443 ssl; access_by_lua_block { if x then local t = {1;2} end } ssl_ecdh_curve X25519; }", "1 CFG-NGINX-GROUPS-OFF X25519 off-explicit"},
		{"nginx upstream groups", "nginx", "", "location / {\n proxy_ssl_conf_command Groups X25519MLKEM768:X25519;\n}", "2 CFG-NGINX-GROUPS-ON X25519MLKEM768 on-not-preferred X-GROUPS-FLAT\n2 X-GROUPS-FLAT X25519MLKEM768 on-not-preferred"},

		// lists
		{"other hybrid keeps its name", "openssl", "", "Groups = SecP384r1MLKEM1024/secp384r1\n", "1 CFG-OPENSSL-GROUPS-ON SecP384r1MLKEM1024 on"},
		{"flat inside the first tier", "openssl", "", "Groups = X25519MLKEM768:X25519/secp256r1\n", "1 CFG-OPENSSL-GROUPS-ON X25519MLKEM768 on-not-preferred X-GROUPS-FLAT"},
		{"flat only in a later tier is fine", "openssl", "", "Groups = X25519MLKEM768/X25519:secp256r1\n", "1 CFG-OPENSSL-GROUPS-ON X25519MLKEM768 on"},
		{"hybrid in the second tier", "openssl", "", "Groups = X25519/X25519MLKEM768\n", "1 CFG-OPENSSL-GROUPS-ON X25519MLKEM768 on-not-preferred"},
		{"two hybrids, no fallback, not flat", "openssl", "", "Groups = X25519MLKEM768:SecP256r1MLKEM768\n", "1 CFG-OPENSSL-GROUPS-ON X25519MLKEM768 on X-GROUPS-NOFALLBACK"},
		{"draft Kyber is not ML-KEM", "openssl", "", "Groups = X25519Kyber768Draft00:X25519\n", "1 CFG-OPENSSL-GROUPS-OFF X25519 off-explicit"},
		{"DEFAULT alone", "openssl", "3.6.2", "Groups = DEFAULT\n", "1 CFG-OPENSSL-GROUPS-DEFAULT TLS on"},
		{"hybrid taken out of DEFAULT", "openssl", "3.5.6", "Groups = DEFAULT:-X25519MLKEM768\n", "1 CFG-OPENSSL-GROUPS-OFF ECDH off-explicit"},
		{"openssl.cnf comment", "openssl", "", "Groups = X25519:P-256   # later X25519MLKEM768\n", "1 CFG-OPENSSL-GROUPS-OFF X25519 off-explicit"},

		// Apache
		{"apache usual protocol line", "apache", "", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n", ""},
		{"apache only 1.2", "apache", "", "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.2\nSSLOpenSSLConfCmd Groups X25519MLKEM768:X25519\n</VirtualHost>", "3 CFG-APACHE-MAX12 TLS off-protocol\n4 CFG-APACHE-GROUPS-OFF TLS off-protocol"},
		{"apache keyword case and groups", "apache", "", "sslopensslconfcmd curves X25519MLKEM768:X25519:P-256\n", "1 CFG-APACHE-GROUPS-ON X25519MLKEM768 on-not-preferred X-GROUPS-FLAT"},
		{"apache default", "apache", "", "<VirtualHost *:443>\nSSLEngine on\n</VirtualHost>", "2 CFG-APACHE-GROUPS-DEFAULT TLS depends"},

		// HAProxy
		{"haproxy per bind line", "haproxy", "", "frontend web\n bind :443 ssl crt /a.pem curves X25519MLKEM768:X25519 # x\n", "2 CFG-HAPROXY-GROUPS-ON X25519MLKEM768 on-not-preferred X-GROUPS-FLAT"},
		{"haproxy max version wins over curves", "haproxy", "", "global\n ssl-default-bind-curves X25519MLKEM768/X25519\n ssl-default-bind-options ssl-min-ver TLSv1.2 no-tlsv13\n", "2 CFG-HAPROXY-GROUPS-OFF TLS off-protocol\n3 CFG-HAPROXY-MAX12 TLS off-protocol"},
		{"haproxy comment", "haproxy", "", "global\n ssl-default-bind-curves X25519:P-256 # not yet X25519MLKEM768\n", "2 CFG-HAPROXY-GROUPS-OFF X25519 off-explicit"},

		// Go and BoringSSL servers
		{"caddy comment", "caddy", "", "example.com {\n tls {\n  curves x25519 # x25519mlkem768\n }\n}", "3 CFG-CADDY-GROUPS-OFF X25519 off-explicit"},
		{"caddy order does not matter", "caddy", "", "tls {\n curves x25519 x25519mlkem768\n}", "2 CFG-CADDY-GROUPS-ON X25519MLKEM768 on"},
		{"traefik long list", "traefik", "", "tls:\n  options:\n    default:\n      curvePreferences:\n        # order\n        - CurveP521\n        - CurveP384\n        - CurveP256\n        - X25519\n        - SecP256r1MLKEM768\n        - SecP384r1MLKEM1024\n        - X25519MLKEM768\n", "4 CFG-TRAEFIK-GROUPS-ON SecP256r1MLKEM768 on"},
		{"traefik toml", "traefik", "", "[tls.options.default]\n  curvePreferences = [\"CurveP256\",\n    \"X25519\"]\n", "2 CFG-TRAEFIK-GROUPS-OFF P-256 off-explicit"},
		{"envoy order matters", "envoy", "", "tls_params:\n  ecdh_curves: [X25519, X25519MLKEM768]\n", "2 CFG-ENVOY-GROUPS-ON X25519MLKEM768 on-not-preferred"},
		{"envoy comment", "envoy", "", "tls_params:\n  ecdh_curves:\n  - P-256 # X25519MLKEM768\n", "2 CFG-ENVOY-GROUPS-OFF P-256 off-explicit"},

		// SSH
		{"sshd append keeps the default", "sshd", "", "KexAlgorithms +diffie-hellman-group14-sha256\n", "1 CFG-SSHD-GROUPS-DEFAULT SSH depends"},
		{"sshd append of a broken one", "sshd", "", "KexAlgorithms +diffie-hellman-group1-sha1\n", "1 CFG-SSHD-GROUPS-DEFAULT SSH depends\n1 CFG-SSHD-KEX-SHA1-WEAK DH n/a"},
		{"sshd hybrid beside a broken one", "sshd", "", "KexAlgorithms=mlkem768x25519-sha256,diffie-hellman-group14-sha1\n", "1 CFG-SSHD-GROUPS-ON X25519MLKEM768 on\n1 CFG-SSHD-KEX-SHA1-WEAK DH n/a"},
		{"sshd remove something classical", "sshd", "", "KexAlgorithms -ecdh-sha2-*\n", ""},
		{"sshd remove all hybrids", "sshd", "", "KexAlgorithms -mlkem*,sntrup*\n", "1 CFG-SSHD-GROUPS-OFF X25519 off-explicit"},
		{"sshd remove one of the hybrids", "sshd", "", "KexAlgorithms -mlkem768x25519-sha256\n", "1 CFG-SSHD-GROUPS-DEFAULT SSH depends"},
		{"sshd sntrup is not ML-KEM", "sshd", "", "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n", "1 CFG-SSHD-GROUPS-ON sntrup761x25519 on"},
		{"sshd first value wins", "sshd", "", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nKexAlgorithms curve25519-sha256\n", "1 CFG-SSHD-GROUPS-ON X25519MLKEM768 on"},
		{"sshd client order decides", "sshd", "", "KexAlgorithms curve25519-sha256,mlkem768x25519-sha256\n", "1 CFG-SSHD-GROUPS-ON X25519MLKEM768 on"},
		{"ssh client order matters", "ssh", "", "Host *\n  KexAlgorithms \"curve25519-sha256,mlkem768x25519-sha256\"\n", "2 CFG-SSH-GROUPS-ON X25519MLKEM768 on-not-preferred"},
		{"sshd comment", "sshd", "", "KexAlgorithms curve25519-sha256 # mlkem768x25519-sha256\n", "1 CFG-SSHD-GROUPS-OFF X25519 off-explicit"},

		// mail
		{"postfix continuation and commas", "postfix", "", "tls_eecdh_auto_curves =\n    X25519MLKEM768,\n    X25519\n", "1 CFG-POSTFIX-GROUPS-ON X25519MLKEM768 on-not-preferred X-GROUPS-FLAT"},
		{"postfix 1.3 excluded", "postfix", "", "smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1.3\nsmtp_tls_protocols = >=TLSv1.2\n", "1 CFG-POSTFIX-MAX12 TLS off-protocol"},
		{"postfix grade", "postfix", "", "smtpd_tls_eecdh_grade = ultra\ntls_eecdh_auto_curves = X25519MLKEM768:X25519\n", "1 CFG-POSTFIX-GROUPS-OFF P-384 off-explicit"},
		{"dovecot keeps the family", "dovecot", "", "ssl_curve_list = X25519MLKEM768/X25519\n", "1 CFG-DOVECOT-GROUPS-ON X25519MLKEM768 on"},

		// databases
		{"postgres stock comment", "pg", "", "ssl = on\t\t\t# (change requires restart)\n#ssl_groups = 'X25519MLKEM768'\n", "1 CFG-PG-GROUPS-DEFAULT-OFF TLS off-explicit"},
		{"postgres without equals sign", "pg", "", "SSL yes\n", "1 CFG-PG-GROUPS-DEFAULT-OFF TLS off-explicit"},
		{"postgres off", "pg", "", "ssl = on\nssl = off\nssl_groups='X25519'\n", ""},
		{"postgres flat list", "pg", "", "ssl=on\nssl_groups = 'X25519MLKEM768:X25519'\n", "2 CFG-PG-GROUPS-ON X25519MLKEM768 on-not-preferred X-GROUPS-FLAT"},
		{"postgres old name with a hybrid depends on the version", "pg", "", "ssl=on\nssl_ecdh_curve = 'X25519MLKEM768:X25519'\n", "2 CFG-PG-GROUPS-DEFAULT X25519MLKEM768 depends"},
		{"postgres old name, classical", "pg", "", "ssl=on\nssl_ecdh_curve = 'prime256v1'\t# default\n", "2 CFG-PG-GROUPS-OFF P-256 off-explicit"},
		{"postgres last value wins", "pg", "", "ssl=on\nssl_groups = 'X25519'\nssl_groups = 'X25519MLKEM768/X25519'\n", "3 CFG-PG-GROUPS-ON X25519MLKEM768 on"},
		{"mysql dashes", "mysql", "", "[mysqld]\ntls-kex=X25519MLKEM768/X25519 # x\nadmin_tls_version = TLSv1.2\n", "2 CFG-MYSQL-GROUPS-ON X25519MLKEM768 on\n3 CFG-MYSQL-MAX12 TLS off-protocol"},

		// VPN, Java
		{"strongswan classical is not ML-KEM", "strongswan", "", "connections {\n gw {\n  proposals = aes256-sha256-modp2048\n }\n}", "3 CFG-STRONGSWAN-GROUPS-OFF DH off-explicit"},
		{"strongswan hybrid", "strongswan", "", "proposals = aes256-sha384-x25519-ke1_mlkem768\n", "1 CFG-STRONGSWAN-GROUPS-ON ML-KEM on"},
		{"strongswan ipsec.conf", "strongswan", "", "conn a\n  ike=aes256-sha1-modp1024!\n", "2 CFG-STRONGSWAN-GROUPS-OFF DH off-explicit\n2 CFG-STRONGSWAN-DH-WEAK DH n/a"},
		{"java continuation", "javasec", "", "jdk.tls.namedGroups=\"X25519MLKEM768, \\\n  x25519, secp256r1\"\n", "1 CFG-JAVASEC-GROUPS-ON X25519MLKEM768 on"},
		{"openvpn flat list", "openvpn", "", "tls-groups X25519MLKEM768:X25519\n", "1 CFG-OPENVPN-GROUPS-ON X25519MLKEM768 on-not-preferred X-GROUPS-FLAT"},

		// Dockerfile
		{"docker final stage only", "docker", "", "ARG REL=trixie\nFROM golang:1.27-bookworm AS build\nFROM debian:12 AS test\nFROM --platform=linux/amd64 debian:${REL}-slim\nCOPY --from=build /a /a\n", "2 DOCKER-BASE TLS depends\n4 DOCKER-BASE TLS on"},
		{"docker alpine series", "docker", "", "FROM nginx:1.27-alpine3.21\n", "1 DOCKER-BASE TLS off-version"},
		{"docker argument without default", "docker", "", "ARG BASE\nFROM ${BASE}\n", "2 DOCKER-BASE TLS depends"},
		{"docker node brings its own OpenSSL", "docker", "", "FROM node:24-bookworm\n", "1 DOCKER-BASE TLS depends"},
		{"docker only the NIST hybrids off", "docker", "", "FROM scratch\nENV GODEBUG=tlssecpmlkem=0\n", ""},
	} {
		if g := got(Scan(tc.typ, []byte(tc.src), tc.base)); g != tc.want {
			t.Errorf("%s:\n got  %q\n want %q", tc.name, g, tc.want)
		}
	}
}

func TestDetectConfigTypeLeavesOtherFilesAlone(t *testing.T) {
	for file, want := range map[string]string{
		"src/main/java/org/apache/shop/Pay.java": "",
		"internal/mysql/tls.go":                  "",
		"db/mysql/001_init.sql":                  "",
		"pkg/envoy_client.go":                    "",
		"cmd/haproxy_exporter.go":                "",
		"tools/dockerfile.go":                    "",
		"charts/traefik/README.md":               "",
		"dovecot/filter.py":                      "",
		"nginx/conf.d/tls.conf":                  "nginx",
		"sites-enabled/default":                  "nginx",
		"templates/nginx.conf.j2":                "nginx",
		"apache/ssl.conf":                        "apache",
		"docker/Dockerfile.prod":                 "docker",
		"traefik/dynamic/tls.yml":                "traefik",
		"mysql/conf.d/tls.cnf":                   "mysql",
		"home/.ssh/config":                       "ssh",
		"etc/ssh/sshd_config.d/10-kex.conf":      "sshd",
	} {
		if got := DetectConfigType(file); got != want {
			t.Errorf("DetectConfigType(%q) = %q, want %q", file, got, want)
		}
	}
	if got := DetectConfigContent("deploy/conf.d/site.conf", []byte("server {\n  listen 443 ssl;\n}\n")); got != "nginx" {
		t.Errorf("content of an nginx file not recognised: %q", got)
	}
	if got := DetectConfigContent("app.conf", []byte("listen 443\nname = x\n")); got != "" {
		t.Errorf("unrelated .conf taken for %q", got)
	}
}
