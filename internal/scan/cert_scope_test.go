package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kekurttel/lockshift/internal/kb"
)

// caPEM returns a P-256 CA certificate named cn, issued by issuer (itself when equal).
func caPEM(t *testing.T, cn, issuer string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign,
	}
	parent := *tmpl
	parent.Subject.CommonName = issuer
	der, err := x509.CreateCertificate(rand.Reader, tmpl, &parent, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestP256CAFileScopeIsNotGuessedPrivate(t *testing.T) {
	db, err := kb.Default()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	want := map[string]string{
		"public-intermediate.pem": "public-pki",  // issued by a root in the bundled list
		"other-intermediate.pem":  "unknown",     // issuer not known: nobody can tell from this file
		"own-root.pem":            "private-pki", // self-signed and not a public root
	}
	for name, body := range map[string][]byte{
		"public-intermediate.pem": caPEM(t, "Some Issuing CA", db.Roots[0].SubjectCN),
		"other-intermediate.pem":  caPEM(t, "Some Issuing CA", "Unlisted Root"),
		"own-root.pem":            caPEM(t, "Acme Internal CA", "Acme Internal CA"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	inv, err := New().Scan(context.Background(), Options{Root: dir, WorkspaceID: "w", RepoID: "r", System: "s", KB: db})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range inv.Assets {
		scope, ok := want[a.Locator.File]
		if !ok || a.OperationalDeadline == nil {
			continue
		}
		delete(want, a.Locator.File)
		if a.OperationalDeadline.Scope != scope {
			t.Errorf("%s: scope %q, want %q", a.Locator.File, a.OperationalDeadline.Scope, scope)
		}
		if a.OperationalDeadline.Date != "2027-03-15" {
			t.Errorf("%s: date %q is not in the knowledge base as the day chains stop working", a.Locator.File, a.OperationalDeadline.Date)
		}
	}
	if len(want) > 0 {
		t.Errorf("no P-256 CA finding for %v", want)
	}
}
