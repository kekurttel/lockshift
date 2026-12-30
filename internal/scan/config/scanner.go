package config

import (
	"path"
	"strings"
)

// Finding describes a server/service configuration rule finding (06 §7).
type Finding struct {
	RuleID     string
	Kind       string // "protocol-config" | "private-key" | "pqc" | "library"
	Family     string
	Name       string
	Posture    string // on | on-not-preferred | off-explicit | off-version | off-protocol | depends
	Confidence string // high | medium | low
	PQC        bool
	Weak       bool
	Broken     bool
	Line       int
	Evidence   string
	Note       string
	Directive  string
	Scope      string // server, section or stage the directive stands in; part of the asset id
	FromBase   bool   // posture was decided by the OpenSSL version of a base image
	Flags      []string
	OpenSSLVer string // optional detected base-image OpenSSL version for DOCKER-BASE
}

// DetectConfigType identifies server/service config files by name. A directory name counts only
// for files that look like configuration: org/apache/Foo.java and mysql/schema.sql belong to
// other scanners.
func DetectConfigType(relPath string) string {
	norm := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	base := path.Base(norm)
	ext := path.Ext(base)
	inDir := func(names ...string) bool {
		for _, seg := range strings.Split(path.Dir(norm), "/") {
			for _, n := range names {
				if strings.Contains(seg, n) {
					return true
				}
			}
		}
		return false
	}
	conf := false // extensions servers use for their own config files and templates of them
	switch ext {
	case ".conf", ".cfg", ".cnf", ".inc", ".ext", ".vhost", ".tmpl", ".tpl", ".template", ".j2":
		conf = true
	}
	structured := ext == ".yaml" || ext == ".yml" || ext == ".json" || ext == ".toml" || (conf && ext != ".conf" && ext != ".cfg")
	switch {
	case base == "dockerfile" || base == "containerfile" || ext == ".dockerfile" ||
		(strings.HasPrefix(base, "dockerfile.") && !isSourceExt(ext)) || strings.HasPrefix(base, "containerfile."):
		return "docker"
	case conf && (strings.Contains(base, "nginx") || inDir("nginx")), inDir("sites-available", "sites-enabled") && (ext == ".conf" || ext == "") && !inDir("apache", "httpd"):
		return "nginx"
	case base == "httpd.conf" || base == "apache2.conf" || base == ".htaccess",
		conf && (strings.Contains(base, "apache") || strings.Contains(base, "httpd") || inDir("apache", "httpd")), inDir("sites-available", "sites-enabled") && ext == "":
		return "apache"
	case conf && (strings.HasPrefix(base, "haproxy") || inDir("haproxy")):
		return "haproxy"
	case base == "caddyfile" || ext == ".caddyfile" || (strings.HasPrefix(base, "caddyfile.") && !isSourceExt(ext)):
		return "caddy"
	case structured && (strings.Contains(base, "traefik") || inDir("traefik")):
		return "traefik"
	case structured && (strings.Contains(base, "envoy") || inDir("envoy")):
		return "envoy"
	case (strings.HasPrefix(base, "sshd") && strings.Contains(base, "config") && !isSourceExt(ext)) || strings.Contains(norm, "sshd_config.d/"):
		return "sshd"
	case base == "ssh_config" || strings.Contains(norm, "ssh_config.d/") || strings.HasSuffix("/"+norm, "/.ssh/config"):
		return "ssh"
	case base == "main.cf" || base == "master.cf" || base == "main.cf.j2":
		return "postfix"
	case conf && (strings.HasPrefix(base, "dovecot") || inDir("dovecot")):
		return "dovecot"
	case strings.HasPrefix(base, "postgresql") && conf, base == "postgresql.conf.sample":
		return "pg"
	case base == "my.cnf" || base == "my.ini" || base == ".my.cnf" || (ext == ".cnf" && (strings.Contains(base, "mysql") || inDir("mysql", "mariadb"))):
		return "mysql"
	case (ext == ".cnf" && (strings.Contains(base, "openssl") || inDir("openssl"))) || strings.HasSuffix(base, "openssl.conf"):
		return "openssl"
	case base == "java.security":
		return "javasec"
	case base == "swanctl.conf" || base == "ipsec.conf" || (ext == ".conf" && inDir("swanctl", "ipsec.d")):
		return "strongswan"
	case ext == ".ovpn" || (ext == ".conf" && inDir("openvpn")):
		return "openvpn"
	case ext == ".conf" && (strings.HasPrefix(base, "wg") || inDir("wireguard")):
		return "wireguard"
	default:
		return ""
	}
}

func isSourceExt(ext string) bool {
	switch ext {
	case ".go", ".py", ".js", ".ts", ".java", ".kt", ".cs", ".c", ".h", ".cc", ".cpp", ".rs", ".php", ".rb", ".sh", ".md", ".txt":
		return true
	}
	return false
}

// DetectConfigContent recognises server config files whose name says nothing (conf.d/tls.conf,
// sites-enabled/shop, haproxy.j2) by directives that only one server has.
func DetectConfigContent(relPath string, src []byte) string {
	base := path.Base(strings.ToLower(relPath))
	switch path.Ext(base) {
	case ".conf", ".cfg", ".inc", ".j2", ".tmpl", ".tpl", ".template", ".vhost", "":
	default:
		return ""
	}
	if len(src) > 256<<10 {
		src = src[:256<<10]
	}
	for _, line := range strings.Split(string(src), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		last := f[len(f)-1]
		switch {
		case strings.HasSuffix(last, ";") && (f[0] == "ssl_ecdh_curve" || f[0] == "ssl_protocols" || f[0] == "ssl_certificate" || f[0] == "ssl_ciphers" || f[0] == "ssl_conf_command" || (f[0] == "listen" && last == "ssl;")):
			return "nginx"
		case strings.EqualFold(f[0], "SSLEngine"), strings.EqualFold(f[0], "SSLProtocol"), strings.EqualFold(f[0], "SSLOpenSSLConfCmd"), strings.EqualFold(f[0], "SSLCertificateFile"):
			return "apache"
		case strings.HasPrefix(f[0], "ssl-default-bind-"), f[0] == "bind" && strings.Contains(line, " ssl crt "):
			return "haproxy"
		}
	}
	return ""
}

// Scan dispatches to the config parser for cfgType. baseOpenSSL is the OpenSSL version of the
// image the server runs in, or "" when it is not known (X-BASE-CONFIG).
func Scan(cfgType string, src []byte, baseOpenSSL string) []Finding {
	text := string(src)
	switch cfgType {
	case "nginx":
		return scanNginx(text, baseOpenSSL)
	case "apache":
		return scanApache(text, baseOpenSSL)
	case "haproxy":
		return scanHAProxy(text, baseOpenSSL)
	case "caddy":
		return scanCaddy(text)
	case "traefik":
		return scanYAMLGroups(text, "CFG-TRAEFIK", []string{"curvePreferences"}, "maxVersion", judgeUnordered)
	case "envoy":
		return scanYAMLGroups(text, "CFG-ENVOY", []string{"ecdh_curves", "ecdhCurves"}, "tls_maximum_protocol_version", judgeOrderedGroups)
	case "sshd", "ssh":
		return scanSSHConfig(cfgType, text)
	case "postfix":
		return scanPostfix(text, baseOpenSSL)
	case "dovecot":
		return scanDovecot(text, baseOpenSSL)
	case "pg":
		return scanPostgres(text, baseOpenSSL)
	case "mysql":
		return scanMySQL(text, baseOpenSSL)
	case "openssl":
		return scanOpenSSLCnf(text, baseOpenSSL)
	case "javasec":
		return scanJavaSecurity(text)
	case "strongswan":
		return scanStrongSwan(text)
	case "openvpn":
		return scanOpenVPN(text, baseOpenSSL)
	case "wireguard":
		return scanWireGuard(text)
	case "docker":
		return scanDockerfile(text)
	default:
		return nil
	}
}

func trimLine(s string) string {
	if len(s) > 140 {
		return s[:140]
	}
	return s
}
