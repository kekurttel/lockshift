package sample

import "testing"

func TestLegacyDocs(t *testing.T) {
	disabled := []string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA", "RC4-SHA", "MD5"}
	note := "Previous version used rsa.GenerateKey(rand.Reader, 1024) for demos"
	_ = disabled
	_ = note
}
