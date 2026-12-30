package keys

import (
	"crypto/rand"
	"crypto/rsa"
)

func CreateSigningKey(sizeFromEnv int) (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, sizeFromEnv)
}
