package keys

import "strings"

// OIDInfo describes a known cryptographic OID.
type OIDInfo struct {
	Family string
	Name   string
	Curve  string
	Bits   int
	Kind   string // "key", "sig", "curve", "kdf", "cipher", "pqc"
	PQC    bool
	Weak   bool
	Broken bool
	Draft  bool
}

// KnownOIDs maps dotted OID strings to normalized metadata (06 §8.1).
var KnownOIDs = map[string]OIDInfo{
	// Classical asymmetric keys
	"1.2.840.113549.1.1.1": {Family: "RSA", Name: "rsaEncryption", Kind: "key"},
	"1.2.840.113549.1.1.10": {Family: "RSA", Name: "RSASSA-PSS", Kind: "sig"},
	"1.2.840.10040.4.1":    {Family: "DSA", Name: "dsaEncryption", Kind: "key", Weak: true},
	"1.2.840.10045.2.1":    {Family: "EC", Name: "id-ecPublicKey", Kind: "key"},
	"1.2.840.113549.1.3.1": {Family: "DH", Name: "dhKeyAgreement", Kind: "key"},
	"1.3.101.110":          {Family: "XDH", Name: "X25519", Curve: "X25519", Bits: 256, Kind: "key"},
	"1.3.101.111":          {Family: "XDH", Name: "X448", Curve: "X448", Bits: 448, Kind: "key"},
	"1.3.101.112":          {Family: "EdDSA", Name: "Ed25519", Curve: "Ed25519", Bits: 256, Kind: "key"},
	"1.3.101.113":          {Family: "EdDSA", Name: "Ed448", Curve: "Ed448", Bits: 448, Kind: "key"},

	// Elliptic curves
	"1.2.840.10045.3.1.7":    {Family: "EC", Name: "secp256r1", Curve: "P-256", Bits: 256, Kind: "curve"},
	"1.3.132.0.34":           {Family: "EC", Name: "secp384r1", Curve: "P-384", Bits: 384, Kind: "curve"},
	"1.3.132.0.35":           {Family: "EC", Name: "secp521r1", Curve: "P-521", Bits: 521, Kind: "curve"},
	"1.3.132.0.10":           {Family: "EC", Name: "secp256k1", Curve: "secp256k1", Bits: 256, Kind: "curve"},
	"1.3.36.3.3.2.8.1.1.7":   {Family: "EC", Name: "brainpoolP256r1", Curve: "brainpoolP256r1", Bits: 256, Kind: "curve"},
	"1.3.36.3.3.2.8.1.1.11":  {Family: "EC", Name: "brainpoolP384r1", Curve: "brainpoolP384r1", Bits: 384, Kind: "curve"},
	"1.2.840.10045.3.1.1":    {Family: "EC", Name: "secp192r1", Curve: "P-192", Bits: 192, Kind: "curve", Broken: true},
	"1.3.132.0.33":           {Family: "EC", Name: "secp224r1", Curve: "P-224", Bits: 224, Kind: "curve"},

	// Signature algorithms
	"1.2.840.113549.1.1.4":  {Family: "RSA", Name: "md5WithRSAEncryption", Kind: "sig", Broken: true},
	"1.2.840.113549.1.1.5":  {Family: "RSA", Name: "sha1WithRSAEncryption", Kind: "sig", Broken: true},
	"1.2.840.113549.1.1.11": {Family: "RSA", Name: "sha256WithRSAEncryption", Kind: "sig"},
	"1.2.840.113549.1.1.12": {Family: "RSA", Name: "sha384WithRSAEncryption", Kind: "sig"},
	"1.2.840.113549.1.1.13": {Family: "RSA", Name: "sha512WithRSAEncryption", Kind: "sig"},
	"1.2.840.10045.4.1":     {Family: "ECDSA", Name: "ecdsa-with-SHA1", Kind: "sig", Broken: true},
	"1.2.840.10045.4.3.2":   {Family: "ECDSA", Name: "ecdsa-with-SHA256", Kind: "sig"},
	"1.2.840.10045.4.3.3":   {Family: "ECDSA", Name: "ecdsa-with-SHA384", Kind: "sig"},
	"1.2.840.10045.4.3.4":   {Family: "ECDSA", Name: "ecdsa-with-SHA512", Kind: "sig"},
	"1.2.840.10040.4.3":     {Family: "DSA", Name: "dsa-with-sha1", Kind: "sig", Broken: true},
	"2.16.840.1.101.3.4.3.2": {Family: "DSA", Name: "dsa-with-sha256", Kind: "sig", Weak: true},

	// Post-Quantum OIDs (FIPS 203/204/205, RFC 9881, RFC 9909, SP 800-208)
	"2.16.840.1.101.3.4.3.17": {Family: "ML-DSA", Name: "ML-DSA-44", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.18": {Family: "ML-DSA", Name: "ML-DSA-65", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.19": {Family: "ML-DSA", Name: "ML-DSA-87", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.32": {Family: "ML-DSA", Name: "HashML-DSA-44-SHA512", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.33": {Family: "ML-DSA", Name: "HashML-DSA-65-SHA512", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.34": {Family: "ML-DSA", Name: "HashML-DSA-87-SHA512", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.4.1":  {Family: "ML-KEM", Name: "ML-KEM-512", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.4.2":  {Family: "ML-KEM", Name: "ML-KEM-768", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.4.3":  {Family: "ML-KEM", Name: "ML-KEM-1024", Kind: "pqc", PQC: true},
	"1.2.840.113549.1.9.16.3.17": {Family: "LMS", Name: "id-alg-hss-lms-hashsig", Kind: "pqc", PQC: true},

	// SLH-DSA (FIPS 205) 2.16.840.1.101.3.4.3.20-.31
	"2.16.840.1.101.3.4.3.20": {Family: "SLH-DSA", Name: "SLH-DSA-SHA2-128s", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.21": {Family: "SLH-DSA", Name: "SLH-DSA-SHA2-128f", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.22": {Family: "SLH-DSA", Name: "SLH-DSA-SHA2-192s", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.23": {Family: "SLH-DSA", Name: "SLH-DSA-SHA2-192f", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.24": {Family: "SLH-DSA", Name: "SLH-DSA-SHA2-256s", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.25": {Family: "SLH-DSA", Name: "SLH-DSA-SHA2-256f", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.26": {Family: "SLH-DSA", Name: "SLH-DSA-SHAKE-128s", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.27": {Family: "SLH-DSA", Name: "SLH-DSA-SHAKE-128f", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.28": {Family: "SLH-DSA", Name: "SLH-DSA-SHAKE-192s", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.29": {Family: "SLH-DSA", Name: "SLH-DSA-SHAKE-192f", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.30": {Family: "SLH-DSA", Name: "SLH-DSA-SHAKE-256s", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.31": {Family: "SLH-DSA", Name: "SLH-DSA-SHAKE-256f", Kind: "pqc", PQC: true},

	// HashSLH-DSA (RFC 9909) 2.16.840.1.101.3.4.3.35-.46
	"2.16.840.1.101.3.4.3.35": {Family: "SLH-DSA", Name: "HashSLH-DSA-SHA2-128s", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.36": {Family: "SLH-DSA", Name: "HashSLH-DSA-SHA2-128f", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.37": {Family: "SLH-DSA", Name: "HashSLH-DSA-SHA2-192s", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.38": {Family: "SLH-DSA", Name: "HashSLH-DSA-SHA2-192f", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.39": {Family: "SLH-DSA", Name: "HashSLH-DSA-SHA2-256s", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.40": {Family: "SLH-DSA", Name: "HashSLH-DSA-SHA2-256f", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.41": {Family: "SLH-DSA", Name: "HashSLH-DSA-SHAKE-128s", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.42": {Family: "SLH-DSA", Name: "HashSLH-DSA-SHAKE-128f", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.43": {Family: "SLH-DSA", Name: "HashSLH-DSA-SHAKE-192s", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.44": {Family: "SLH-DSA", Name: "HashSLH-DSA-SHAKE-192f", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.45": {Family: "SLH-DSA", Name: "HashSLH-DSA-SHAKE-256s", Kind: "pqc", PQC: true},
	"2.16.840.1.101.3.4.3.46": {Family: "SLH-DSA", Name: "HashSLH-DSA-SHAKE-256f", Kind: "pqc", PQC: true},

	// PBES1 weak OIDs
	"1.2.840.113549.1.5.1":  {Family: "DES", Name: "pbeWithMD2AndDES-CBC", Kind: "cipher", Broken: true},
	"1.2.840.113549.1.5.3":  {Family: "DES", Name: "pbeWithMD5AndDES-CBC", Kind: "cipher", Broken: true},
	"1.2.840.113549.1.5.10": {Family: "DES", Name: "pbeWithSHA1AndDES-CBC", Kind: "cipher", Broken: true},
	"1.2.840.113549.1.5.13": {Family: "PBKDF2", Name: "id-PBES2", Kind: "kdf"},
}

// NormalizeCurve canonicalizes curve aliases to standard names.
func NormalizeCurve(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "prime256v1", "secp256r1", "p-256", "p256", "nistp256":
		return "P-256"
	case "secp384r1", "p-384", "p384", "nistp384":
		return "P-384"
	case "secp521r1", "p-521", "p521", "nistp521":
		return "P-521"
	case "secp256k1", "k256":
		return "secp256k1"
	case "brainpoolp256r1":
		return "brainpoolP256r1"
	case "brainpoolp384r1":
		return "brainpoolP384r1"
	case "x25519", "curve25519":
		return "X25519"
	case "x448":
		return "X448"
	case "ed25519":
		return "Ed25519"
	case "ed448":
		return "Ed448"
	case "secp224r1", "p-224", "p224":
		return "P-224"
	case "secp192r1", "prime192v1", "p-192", "p192":
		return "P-192"
	default:
		return name
	}
}

// IsWarnedCurve reports whether a standalone curve triggers classical: warned (01 §5, §8.9, 06 §3).
func IsWarnedCurve(curve string) bool {
	switch NormalizeCurve(curve) {
	case "P-256", "secp256k1", "brainpoolP256r1", "X25519", "Ed25519":
		return true
	default:
		return false
	}
}

// IsBrokenCurve reports whether a curve is < 224 bits (classical: broken).
func IsBrokenCurve(curve string) bool {
	switch NormalizeCurve(curve) {
	case "P-192", "secp192k1", "secp160r1", "secp160k1", "sect163k1", "sect163r2":
		return true
	default:
		return false
	}
}
