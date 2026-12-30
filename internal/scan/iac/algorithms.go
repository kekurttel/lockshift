package iac

import (
	"regexp"
	"strconv"
	"strings"
)

// algo is what a cloud key spec such as RSA_2048, EC_SIGN_P256_SHA256 or PQ_SIGN_ML_DSA_65 names.
type algo struct {
	family string
	bits   int
	curve  string
	pqc    bool
}

var (
	specRSABits = regexp.MustCompile(`(?:^|[^0-9])(1024|2048|3072|4096|7680|8192|15360|16384)(?:[^0-9]|$)`)
	specWord    = regexp.MustCompile(`(?:^|[-_ ])EC(?:[-_ ]|$)|ECC|ECDSA|ECDH`)
)

// parseSpec reads an algorithm name. Post-quantum names go first: ML_DSA contains DSA.
func parseSpec(s string) algo {
	up := strings.ToUpper(strings.Trim(s, `"' `))
	flat := strings.NewReplacer("-", "", "_", "", " ", "").Replace(up)
	switch {
	case strings.Contains(flat, "X25519MLKEM768"), strings.Contains(flat, "XWING"):
		return algo{family: "X25519MLKEM768", pqc: true}
	case strings.Contains(flat, "MLKEM"):
		return algo{family: "ML-KEM", pqc: true}
	case strings.Contains(flat, "SLHDSA"):
		return algo{family: "SLH-DSA", pqc: true}
	case strings.Contains(flat, "MLDSA"):
		return algo{family: "ML-DSA", pqc: true}
	case strings.Contains(up, "RSA"):
		a := algo{family: "RSA"}
		if m := specRSABits.FindStringSubmatch(up); m != nil {
			a.bits, _ = strconv.Atoi(m[1])
		}
		return a
	case strings.Contains(flat, "ED25519"), strings.Contains(flat, "EDWARDS25519"):
		return algo{family: "EdDSA", curve: "Ed25519"}
	case strings.Contains(flat, "ED448"):
		return algo{family: "EdDSA", curve: "Ed448"}
	case strings.Contains(flat, "X25519"):
		return algo{family: "X25519", curve: "X25519"}
	case specWord.MatchString(up), curveOf(up) != "":
		return algo{family: "ECDSA", curve: curveOf(up)}
	case strings.Contains(up, "DSA"), up == "DSS":
		return algo{family: "DSA"}
	case up == "DH":
		return algo{family: "DH"}
	}
	return algo{family: "unknown"}
}

func curveOf(s string) string {
	flat := strings.NewReplacer("-", "", "_", "").Replace(strings.ToUpper(s))
	switch {
	case strings.Contains(flat, "P256K1"):
		return "secp256k1"
	case strings.Contains(flat, "P224"):
		return "P-224"
	case strings.Contains(flat, "P256"), strings.Contains(flat, "PRIME256V1"):
		return "P-256"
	case strings.Contains(flat, "P384"):
		return "P-384"
	case strings.Contains(flat, "P521"):
		return "P-521"
	}
	return ""
}
