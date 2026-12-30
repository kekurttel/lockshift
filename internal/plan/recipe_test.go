package plan

import (
	"strings"
	"testing"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/risk"
)

// The rule IDs below are the ones the scanner and prober really emit, which are
// longer than the family names listed in the KB (CFG-HAPROXY-GROUPS-OFF, not CFG-HAPROXY).
func TestRecipeFitsTheAsset(t *testing.T) {
	kdb, err := kb.Default()
	if err != nil {
		t.Fatal(err)
	}
	private := &risk.DeadlineRef{Scope: "private-pki"}
	unknown := &risk.DeadlineRef{Scope: "unknown"}
	for _, tc := range []struct {
		name   string
		item   risk.Item
		recipe string
		title  string // substring, optional
	}{
		{"haproxy", risk.Item{RuleIDs: []string{"CFG-HAPROXY-GROUPS-OFF"}, Use: model.UseTransportKEX, LocatorFile: "haproxy.cfg"}, "haproxy-tls-hybrid", ""},
		{"apache", risk.Item{RuleIDs: []string{"CFG-APACHE-GROUPS-OFF"}, Use: model.UseTransportKEX}, "apache-tls-hybrid", ""},
		{"nginx", risk.Item{RuleIDs: []string{"CFG-NGINX-GROUPS-OFF"}, Use: model.UseTransportKEX, LocatorFile: "sites/tls.conf"}, "nginx-tls-hybrid", ""},
		{"nginx flat list", risk.Item{RuleIDs: []string{"X-GROUPS-FLAT"}, Use: model.UseTransportKEX, LocatorFile: "etc/nginx/nginx.conf"}, "nginx-tls-hybrid", ""},
		{"haproxy flat list", risk.Item{RuleIDs: []string{"CFG-HAPROXY-GROUPS-ON", "X-GROUPS-FLAT"}, Use: model.UseTransportKEX}, "haproxy-tls-hybrid", ""},
		{"postgres", risk.Item{RuleIDs: []string{"CFG-PG-GROUPS-OFF"}, Use: model.UseTransportKEX}, "postgres-tls-hybrid", ""},
		{"postfix", risk.Item{RuleIDs: []string{"CFG-POSTFIX-GROUPS-OFF"}, Use: model.UseTransportKEX}, "postfix-tls-hybrid", ""},
		{"dovecot", risk.Item{RuleIDs: []string{"CFG-DOVECOT-GROUPS-OFF"}, Use: model.UseTransportKEX}, "mail-starttls-dovecot", ""},
		{"mysql", risk.Item{RuleIDs: []string{"CFG-MYSQL-GROUPS-OFF"}, Use: model.UseTransportKEX}, "mysql-mariadb-tls-hybrid", ""},
		{"sshd", risk.Item{RuleIDs: []string{"CFG-SSHD-GROUPS-OFF"}, Use: model.UseTransportKEX}, "ssh-kex-hybrid", ""},
		{"sshd sha1", risk.Item{RuleIDs: []string{"CFG-SSHD-SIG-SHA1-WEAK"}, Use: model.UseTransportKEX}, "ssh-host-user-keys", "SHA-1"},
		{"strongswan", risk.Item{RuleIDs: []string{"CFG-STRONGSWAN-GROUPS-OFF"}, Use: model.UseTransportKEX}, "vpn-ipsec-strongswan", ""},
		{"private CA file", risk.Item{RuleIDs: []string{"CERT-P256-CA"}, Kind: model.KindCertificate, Use: model.UseTransportAuth, Role: model.RoleIssue, Operational: private}, "pki-internal-ca-pqc", ""},
		{"CA of unknown root", risk.Item{RuleIDs: []string{"CERT-P256-CA"}, Kind: model.KindCertificate, Use: model.UseTransportAuth, Role: model.RoleIssue, Operational: unknown}, "pki-exit-p256-ca", ""},
		{"TLS leaf", risk.Item{RuleIDs: []string{"CERT-KEY"}, Kind: model.KindCertificate, Use: model.UseTransportAuth, Role: model.RoleIssue}, "pki-internal-ca-pqc", ""},
		{"code signing cert", risk.Item{RuleIDs: []string{"CERT-KEY"}, Kind: model.KindCertificate, Use: model.UseCodeSigning, Role: model.RoleIssue}, "sig-firmware-hashbased", ""},
		{"private key file", risk.Item{RuleIDs: []string{"KEY-PEM-PKCS8"}, Kind: model.KindPrivateKey, Use: model.UseUnknown, LocatorFile: "certs/app.pem"}, "pki-acme-automation", "Private key files"},
		{"openvpn key", risk.Item{RuleIDs: []string{"KEY-PEM-PKCS8"}, Kind: model.KindPrivateKey, Use: model.UseUnknown, LocatorFile: "etc/openvpn/server.key"}, "vpn-openvpn-hybrid", ""},
		{"exposed key", risk.Item{RuleIDs: []string{"KEY-EXPOSED"}, Lane: risk.LaneBrokenToday, Kind: model.KindPrivateKey, Use: model.UseUnknown}, "pki-acme-automation", "exposed private key"},
		{"openssl genrsa", risk.Item{RuleIDs: []string{"SH-KEYGEN"}, Algorithm: model.Algorithm{Name: "openssl genrsa"}, Use: model.UseUnknown}, "pki-acme-automation", "Private key files"},
		{"ssh-keygen", risk.Item{RuleIDs: []string{"SH-KEYGEN"}, Algorithm: model.Algorithm{Name: "ssh-keygen -t rsa"}, Use: model.UseUnknown}, "ssh-host-user-keys", ""},
		{"nginx image", risk.Item{RuleIDs: []string{"DOCKER-BASE"}, Algorithm: model.Algorithm{Name: "docker.io/library/nginx:1.27-bookworm"}, Use: model.UseTransportKEX}, "nginx-tls-hybrid", ""},
		{"plain debian image", risk.Item{RuleIDs: []string{"DOCKER-BASE"}, Algorithm: model.Algorithm{Name: "debian:bookworm"}, Use: model.UseTransportKEX}, "openssl-conf-hybrid", ""},
		{"CI signing", risk.Item{RuleIDs: []string{"CI-SIGN"}, Use: model.UseCodeSigning}, "sig-packages-containers", ""},
		{"live SSH", risk.Item{RuleIDs: []string{"NET-SSH-KEX"}, Use: model.UseTransportKEX}, "ssh-kex-hybrid", ""},
		{"live SMTP", risk.Item{RuleIDs: []string{"NET-TLS-KEX"}, Use: model.UseTransportKEX, LocatorCanonical: "net:smtp://mx.example:25"}, "postfix-tls-hybrid", ""},
		{"live HTTPS", risk.Item{RuleIDs: []string{"NET-TLS-KEX"}, Use: model.UseTransportKEX, LocatorCanonical: "net:tls://10.0.0.5:443"}, "cloud-cdn-lb-other", "Live TLS endpoint"},
		{"python RSA call", risk.Item{RuleIDs: []string{"PY-RSA-GEN"}, Use: model.UseUnknown}, "python-tls-pqc", ""},
		{"go MD5", risk.Item{RuleIDs: []string{"GO-HASH-WEAK"}, Lane: risk.LaneBrokenToday, Use: model.UseNone}, "go-app-mlkem-hpke", "classically broken"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.item.System = "app"
			id, phase := selectRecipeAndPhase(tc.item, kdb, nil)
			if id != tc.recipe {
				t.Errorf("recipe = %q, want %q", id, tc.recipe)
			}
			rec, ok := kdb.Recipe(id)
			if !ok {
				t.Fatalf("recipe %q not in KB", id)
			}
			title := buildStepTitle(tc.item, rec, ok, phase)
			if !strings.Contains(title, tc.title) {
				t.Errorf("title = %q, want it to contain %q", title, tc.title)
			}
		})
	}
}

func TestSharedRuleFollowsItsFile(t *testing.T) {
	kdb, err := kb.Default()
	if err != nil {
		t.Fatal(err)
	}
	items := []risk.Item{
		{System: "app", RuleIDs: []string{"CFG-NGINX-GROUPS-ON"}, LocatorFile: "conf.d/tls.conf", Lane: risk.LaneInventory},
		{System: "app", RuleIDs: []string{"X-GROUPS-FLAT"}, LocatorFile: "conf.d/tls.conf"},
	}
	if id, _ := selectRecipeAndPhase(items[1], kdb, recipesByFile(items, kdb)); id != "nginx-tls-hybrid" {
		t.Fatalf("flat group list in an nginx file got recipe %q", id)
	}
}
