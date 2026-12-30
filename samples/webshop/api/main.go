// DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY
package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"net/http"

	"github.com/golang-jwt/jwt/v5"
)

// newTLSConfig caps TLS at 1.2 (W3) and triggers GO-TLS-MAX12.
func newTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	}
}

// issueSessionCookie signs an RS256 JWT stored in an HTTP cookie (W7).
// Advice only: ML-DSA-65 signature (3,309 B -> ~4.4 KB base64url) exceeds 4,096 B cookie limit.
func issueSessionCookie(w http.ResponseWriter, key *rsa.PrivateKey, userID string) error {
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub": userID,
	})
	signed, err := tok.SignedString(key)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    signed,
		HttpOnly: true,
		Secure:   true,
	})
	return nil
}

// mix is an unknown-use ECDH helper with no caller (W12).
// Lockshift must keep use=unknown rather than guessing from the function name.
func mix(peerPub *ecdh.PublicKey) ([]byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return priv.ECDH(peerPub)
}

func main() {
	srv := &http.Server{
		Addr:      "127.0.0.1:8445",
		TLSConfig: newTLSConfig(),
	}
	fmt.Println("webshop-api sample (deliberately vulnerable, never deploy):", srv.Addr)
}
