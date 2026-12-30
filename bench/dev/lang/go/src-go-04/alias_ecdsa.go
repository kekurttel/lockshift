package signing

import (
	ec "crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
)

func SignManifest(manifest []byte) ([]byte, *ec.PublicKey, error) {
	key, err := ec.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	digest := sha256.Sum256(manifest)
	sig, err := ec.SignASN1(rand.Reader, key, digest[:])
	return sig, &key.PublicKey, err
}
