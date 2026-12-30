package util

import (
	"crypto/ecdh"
	"crypto/rand"
)

func Mix(peerPub []byte) ([]byte, []byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(peerPub)
	if err != nil {
		return nil, nil, err
	}
	secret, err := priv.ECDH(pub)
	return priv.PublicKey().Bytes(), secret, err
}
