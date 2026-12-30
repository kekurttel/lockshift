package lang

// Finding is the language-agnostic detection result produced by every code scanner
// before the orchestrator maps it to model.Asset with stable IDs and KB metadata.
type Finding struct {
	RuleID           string
	Lang             string
	Kind             string // key-exchange | public-key-encryption | signature | certificate | private-key | token | protocol-config | library | symmetric | hash | pqc
	Family           string // RSA | DH | DSA | ECDH | ECDSA | EdDSA | XDH | ML-KEM | ML-DSA | SLH-DSA | X25519MLKEM768 | MD5 | SHA-1 | 3DES | DES | RC4 | unknown
	Name             string // specific algorithm/API string
	Bits             int    // 0 if unknown/unresolved
	Curve            string // required for EC/ECDH/ECDSA/EdDSA/XDH unless ParamsUnresolved != ""
	Role             string // generate | agree | encrypt | decrypt | wrap | unwrap | sign | verify | load | issue | configure | none | unknown
	Use              string // canonical use slug (or empty for Defer to InferUse)
	UseReason        string
	Posture          string // on | on-not-preferred | off-explicit | off-version | off-protocol | depends | n/a
	Confidence       string // high | medium | low
	ParamsUnresolved string // env | parameter | config-key:<name> | call | unknown
	Weak             bool
	Broken           bool
	PQC              bool
	Draft            bool
	Line             int
	Col              int
	Symbol           string // enclosing function/method/type
	Evidence         string
	Flags            []string
	Note             string
	Conditional      bool
}

// NormaliseCurve canonicalizes elliptic curve identifiers across languages.
func NormaliseCurve(raw string) string {
	switch raw {
	case "prime256v1", "secp256r1", "SECP256R1", "P-256", "p256", "P256", "NISTP256", "nistp256", "ES256", "NID_X9_62_prime256v1":
		return "P-256"
	case "secp384r1", "SECP384R1", "P-384", "p384", "P384", "NISTP384", "nistp384", "ES384", "NID_secp384r1":
		return "P-384"
	case "secp521r1", "SECP521R1", "P-521", "p521", "P521", "NISTP521", "nistp521", "ES512", "NID_secp521r1":
		return "P-521"
	case "secp256k1", "SECP256K1", "k256", "ES256K", "NID_secp256k1":
		return "secp256k1"
	case "brainpoolP256r1", "brainpoolp256r1", "NID_brainpoolP256r1":
		return "brainpoolP256r1"
	case "brainpoolP384r1", "brainpoolp384r1", "NID_brainpoolP384r1":
		return "brainpoolP384r1"
	case "X25519", "x25519", "curve25519", "Curve25519", "NID_X25519":
		return "X25519"
	case "X448", "x448", "NID_X448":
		return "X448"
	case "Ed25519", "ed25519", "ED25519", "NID_ED25519":
		return "Ed25519"
	case "Ed448", "ed448", "ED448", "NID_ED448":
		return "Ed448"
	case "secp224r1", "SECP224R1", "P-224", "p224", "P224", "NID_secp224r1":
		return "P-224"
	case "secp192r1", "SECP192R1", "prime192v1", "P-192", "p192", "P192", "NID_X9_62_prime192v1":
		return "P-192"
	default:
		return ""
	}
}
