package deps

import (
	"path"
	"regexp"
	"strings"
)

// Finding describes one dependency library or Go module posture finding (06 §6).
type Finding struct {
	RuleID     string // DEP-<ECO>-<CLASS>
	Ecosystem  string
	Package    string
	Version    string
	Class      string // T (TLS/SSH) | C (crypto) | J (JOSE/JWT/SAML) | P (PQC) | W (weak/abandoned)
	Confidence string // high (lockfile) | medium (manifest range)
	PQC        bool
	Draft      bool
	Weak       bool
	Line       int
	Note       string
}

// GoModMeta captures the go/toolchain/godebug directives from go.mod for GO-TLS-GODEBUG.
type GoModMeta struct {
	GoVersion      string
	Toolchain      string
	GodebugDisable bool
	GodebugDetail  string
	Line           int // line of the go directive or of the godebug setting that decides
}

// KnownPackages maps ecosystem -> lowercase package name -> class (T, C, J, P, W).
var KnownPackages = map[string]map[string]string{
	"go": {
		"golang.org/x/crypto":           "T",
		"github.com/golang-jwt/jwt":     "J",
		"github.com/golang-jwt/jwt/v4":  "J",
		"github.com/golang-jwt/jwt/v5":  "J",
		"github.com/dgrijalva/jwt-go":   "W",
		"github.com/go-jose/go-jose/v3": "J",
		"github.com/go-jose/go-jose/v4": "J",
		"github.com/lestrrat-go/jwx/v2": "J",
		"github.com/lestrrat-go/jwx/v3": "J",
		"github.com/cloudflare/circl":   "P",
		"filippo.io/mlkem768":           "P",
		"filippo.io/age":                "C",
		"github.com/crewjam/saml":       "J",
	},
	"npm": {
		"jose":                "J",
		"jsonwebtoken":        "J",
		"express-jwt":         "J",
		"passport-jwt":        "J",
		"@nestjs/jwt":         "J",
		"node-forge":          "C",
		"node-rsa":            "C",
		"elliptic":            "C",
		"tweetnacl":           "C",
		"libsodium-wrappers":  "C",
		"openpgp":             "C",
		"ssh2":                "T",
		"@noble/post-quantum": "P",
		"mlkem":               "P",
		"crypto-js":           "W",
		"xml-crypto":          "J",
	},
	"pypi": {
		"cryptography":  "T",
		"pyopenssl":     "T",
		"paramiko":      "T",
		"pycryptodome":  "C",
		"pycryptodomex": "C",
		"rsa":           "C",
		"ecdsa":         "C",
		"pynacl":        "C",
		"pyjwt":         "J",
		"python-jose":   "W",
		"authlib":       "J",
		"joserfc":       "J",
		"signxml":       "J",
		"liboqs-python": "P",
	},
	"cargo": {
		"rustls":         "T",
		"aws-lc-rs":      "T",
		"ring":           "C",
		"openssl":        "T",
		"rsa":            "C",
		"ed25519-dalek":  "C",
		"x25519-dalek":   "C",
		"p256":           "C",
		"p384":           "C",
		"jsonwebtoken":   "J",
		"ml-kem":         "P",
		"ml-dsa":         "P",
		"slh-dsa":        "P",
		"pqcrypto-kyber": "P",
		"russh":          "T",
	},
	"cpp": {
		"openssl":   "T",
		"boringssl": "T",
		"wolfssl":   "T",
		"mbedtls":   "T",
		"libsodium": "C",
		"botan":     "C",
		"cryptopp":  "C",
		"liboqs":    "P",
	},
	"maven": {
		"org.bouncycastle:bcprov-jdk18on": "C",
		"org.bouncycastle:bcprov-jdk15on": "W",
		"io.jsonwebtoken:jjwt-api":        "J",
		"com.nimbusds:nimbus-jose-jwt":    "J",
		"com.auth0:java-jwt":              "J",
		"org.bitbucket.b_c:jose4j":        "J",
		"org.opensaml:opensaml-core":      "J",
	},
	"nuget": {
		"system.identitymodel.tokens.jwt": "J",
		"bouncycastle.cryptography":       "C",
		"portable.bouncycastle":           "W",
	},
	"composer": {
		"firebase/php-jwt":        "J",
		"lcobucci/jwt":            "J",
		"phpseclib/phpseclib":     "C",
		"web-token/jwt-framework": "J",
		"robrichards/xmlseclibs":  "J",
	},
	"bundler": {
		"jwt":       "J",
		"json-jwt":  "J",
		"rbnacl":    "C",
		"ed25519":   "C",
		"x25519":    "C",
		"ruby-saml": "J",
		"net-ssh":   "T",
	},
}

// DetectType identifies dependency lockfile/manifest formats (06 §6.1).
func DetectType(relPath string) string {
	norm := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	base := path.Base(norm)
	switch base {
	case "go.mod":
		return "gomod"
	case "modules.txt":
		if path.Base(path.Dir(norm)) == "vendor" {
			return "go-vendor"
		}
	case "package-lock.json", "npm-shrinkwrap.json":
		return "npm-lock"
	case "yarn.lock":
		return "yarn-lock"
	case "pnpm-lock.yaml":
		return "pnpm-lock"
	case "bun.lock":
		return "bun-lock"
	case "package.json":
		return "npm-manifest"
	case "requirements.txt", "requirements.in", "constraints.txt":
		return "pypi-req"
	case "pyproject.toml":
		return "pypi-pyproject"
	case "poetry.lock", "uv.lock", "pylock.toml":
		return "pypi-lock"
	case "pipfile.lock":
		return "pipfile-lock"
	case "cargo.lock":
		return "cargo-lock"
	case "cargo.toml":
		return "cargo-toml"
	case "pom.xml":
		return "maven"
	case "gradle.lockfile", "build.gradle", "build.gradle.kts", "libs.versions.toml":
		return "gradle"
	case "packages.lock.json":
		return "nuget-lock"
	case "directory.packages.props", "packages.config":
		return "nuget-csproj"
	case "composer.lock":
		return "composer-lock"
	case "composer.json":
		return "composer-manifest"
	case "gemfile.lock":
		return "bundler-lock"
	case "gemfile":
		return "bundler-manifest"
	case "conan.lock", "vcpkg.json":
		return "cpp"
	}
	ext := path.Ext(base)
	switch {
	case ext == ".csproj" || ext == ".fsproj" || ext == ".vbproj":
		return "nuget-csproj"
	case ext == ".gemspec":
		return "bundler-manifest"
	case (ext == ".txt" || ext == ".in") && (strings.Contains(base, "requirements") || path.Base(path.Dir(norm)) == "requirements"):
		return "pypi-req"
	}
	return ""
}

// Scan parses a dependency file and emits DEP-* findings (never runs package managers!).
// An error means that the file could not be read as its format, so its libraries are not known.
func Scan(depType string, src []byte) ([]Finding, GoModMeta, error) {
	var out []Finding
	var meta GoModMeta
	var err error
	switch depType {
	case "gomod":
		out, meta = parseGoMod(src)
	case "go-vendor":
		out = parseGoVendor(src)
	case "npm-lock":
		out, err = parseNPMLock(src)
	case "yarn-lock":
		out = parseYarnLock(src)
	case "pnpm-lock":
		out = parsePNPMLock(src)
	case "bun-lock":
		out = parseBunLock(src)
	case "npm-manifest":
		out, err = parseNPMManifest(src)
	case "pypi-req":
		out = parsePyReq(src)
	case "pypi-pyproject":
		out = parsePyProject(src)
	case "pypi-lock":
		out = parseTomlLock("pypi", src)
	case "pipfile-lock":
		out, err = parsePipfileLock(src)
	case "cargo-lock":
		out = parseTomlLock("cargo", src)
	case "cargo-toml":
		out = parseCargoToml(src)
	case "maven":
		out, err = parseMaven(src)
	case "gradle":
		out = parseGradle(src)
	case "nuget-csproj":
		out, err = parseNugetXML(src)
	case "nuget-lock":
		out, err = parseNugetLock(src)
	case "composer-lock":
		out, err = parseComposerLock(src)
	case "composer-manifest":
		out, err = parseComposerManifest(src)
	case "bundler-lock":
		out = parseGemfileLock(src)
	case "bundler-manifest":
		out = parseGemfile(src)
	case "cpp":
		out = parseCpp(src)
	}
	return uniqueSorted(out), meta, err
}

var pep503Re = regexp.MustCompile(`[-_.]+`)

func emitDep(eco, pkg, ver, conf string, line int, note string) (Finding, bool) {
	norm := strings.ToLower(strings.TrimSpace(pkg))
	if eco == "pypi" {
		norm = pep503Re.ReplaceAllString(norm, "-")
	}
	table := KnownPackages[eco]
	cls, ok := table[norm]
	if !ok {
		return Finding{}, false
	}
	f := Finding{
		RuleID:     "DEP-" + strings.ToUpper(eco) + "-" + cls,
		Ecosystem:  eco,
		Package:    pkg,
		Version:    ver,
		Class:      cls,
		Confidence: conf,
		Line:       line,
		PQC:        cls == "P",
		Weak:       cls == "W",
		Draft:      strings.Contains(norm, "kyber") || strings.Contains(norm, "dilithium"),
		Note:       note,
	}
	return f, true
}
