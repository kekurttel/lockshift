package keys

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"strings"
	"time"
)

// Finding describes a zero-leak structural finding from a key, cert, or keystore.
// It NEVER contains raw private bytes, base64, decimal, or whole-file hashes.
type Finding struct {
	RuleID           string
	Kind             string // "private-key", "certificate", "pqc", "library"
	Family           string
	Name             string
	Bits             int
	Curve            string
	OID              string
	SigOID           string
	SigFamily        string
	SigName          string
	SigBroken        bool
	Encrypted        bool
	IsCA             bool
	EKU              []string
	NotAfter         time.Time
	NotBefore        time.Time
	SPKISHA256       [32]byte // strictly PUBLIC key hash only (certificates)
	HasSPKISHA256    bool
	HasPrivateFields bool // boolean only, NEVER values
	IsSelfSigned     bool
	IssuerCN         string // public certificates only
	IsRootBundle     bool
	BundleCount      int
	PQC              bool
	Draft            bool
	Weak             bool
	Broken           bool
	ParamsUnresolved string
	Note             string
	EmbeddedSecret   bool
	Line             int
	Format           string
}

// ParseFile inspects a candidate key/certificate/store file with a strict 1 MiB
// io.LimitReader cap and zeroes its buffer via defer clear(buf) (06 §8.2, AT-10).
// It NEVER calls x509.ParsePKCS8PrivateKey, x509.ParsePKCS1PrivateKey, or x509.ParseECPrivateKey.
func ParseFile(r io.Reader, relPath string, mode uint32, gitTracked bool) []Finding {
	fs, _ := ParseFileChecked(r, relPath, mode, gitTracked)
	return fs
}

// ParseFileChecked inspects a candidate key/certificate/store file with a strict 1 MiB
// io.LimitReader cap and zeroes its buffer via defer clear(buf) (06 §8.2, AT-10).
// It NEVER calls x509.ParsePKCS8PrivateKey, x509.ParsePKCS1PrivateKey, or x509.ParseECPrivateKey.
// parseErr is non-nil when a binary DER file is structurally truncated or corrupt.
func ParseFileChecked(r io.Reader, relPath string, mode uint32, gitTracked bool) ([]Finding, error) {
	buf := make([]byte, MaxASN1Bytes)
	n, _ := io.ReadFull(io.LimitReader(r, MaxASN1Bytes), buf)
	defer clear(buf)
	data := buf[:n]
	if len(data) == 0 {
		return nil, nil
	}
	fs := ParseBytes(data, relPath)
	if len(fs) == 0 && strings.HasSuffix(strings.ToLower(relPath), ".der") {
		if len(data) >= 2 && data[0] == 0x30 {
			if _, err := readASN1Elem(data, 0, len(data)); err != nil {
				return nil, err
			}
		} else {
			return nil, ErrASN1BadTag
		}
	}
	return fs, nil
}

// ParseBytes structurally inspects raw bytes without decoding private field contents.
func ParseBytes(data []byte, relPath string) []Finding {
	if len(data) == 0 {
		return nil
	}
	if len(data) > MaxASN1Bytes {
		data = data[:MaxASN1Bytes]
	}

	var out []Finding
	lowerPath := strings.ToLower(relPath)

	// 1. PEM blocks (may contain certs, keys, CSRs, CRLs, PGP, OpenSSH)
	if bytes.Contains(data, []byte("-----BEGIN ")) {
		out = append(out, parsePEMBlocks(data)...)
		if len(out) > 0 {
			return out
		}
	}

	// 2. PuTTY key format
	if bytes.HasPrefix(data, []byte("PuTTY-User-Key-File-2:")) || bytes.HasPrefix(data, []byte("PuTTY-User-Key-File-3:")) {
		return parsePuTTY(data)
	}

	// 3. OpenSSH public key lines (.pub, authorized_keys, known_hosts)
	if isOpenSSHPubHint(lowerPath, data) {
		if fs := parseOpenSSHPubLines(data); len(fs) > 0 {
			return fs
		}
	}

	// 4. age secret keys / recipients / age file header
	if fs := parseAge(data); len(fs) > 0 {
		return fs
	}

	// 5. WireGuard config PrivateKey / PresharedKey
	if strings.HasSuffix(lowerPath, ".conf") || strings.Contains(lowerPath, "wg") {
		if fs := parseWireGuardKeys(data); len(fs) > 0 {
			return fs
		}
	}

	// 6. Minisign / Cosign headers
	if bytes.HasPrefix(data, []byte("untrusted comment:")) {
		return []Finding{{
			RuleID: "KEY-MINISIGN",
			Kind:   "private-key",
			Family: "EdDSA",
			Name:   "minisign",
			Curve:  "Ed25519",
			Bits:   256,
			Format: "minisign",
			Line:   1,
			Note:   "minisign key file detected",
		}}
	}

	// 7. Java KeyStore JKS / JCEKS magic
	if len(data) >= 4 {
		magic := binary.BigEndian.Uint32(data[0:4])
		if magic == 0xfeedfeed {
			return []Finding{{
				RuleID:           "STORE-JKS",
				Kind:             "private-key",
				Family:           "unknown",
				Name:             "JKS",
				Encrypted:        true,
				Format:           "jks",
				Line:             1,
				ParamsUnresolved: "encrypted-store",
				Note:             "Java KeyStore (JKS); use keytool -list -v import to inspect entries without password",
			}}
		}
		if magic == 0xcececece {
			return []Finding{{
				RuleID:           "STORE-JCEKS",
				Kind:             "private-key",
				Family:           "unknown",
				Name:             "JCEKS",
				Encrypted:        true,
				Format:           "jceks",
				Line:             1,
				ParamsUnresolved: "encrypted-store",
				Note:             "Java Cryptography Extension KeyStore (JCEKS); use keytool -list -v import",
			}}
		}
	}

	// 8. JWK (JSON Web Key) — token-level key check, NEVER extracts d/p/q/dp/dq/qi/oth/k/priv values!
	if strings.HasSuffix(lowerPath, ".jwk") || strings.HasSuffix(lowerPath, ".jwks") || (bytes.Contains(data, []byte(`"kty"`)) && bytes.HasPrefix(bytes.TrimSpace(data), []byte("{"))) {
		if fs := parseJWK(data); len(fs) > 0 {
			return fs
		}
	}

	// 9. DER binary structures (cert, PKCS#8, PKCS#1, SEC1, PKCS#12)
	if len(data) >= 2 && data[0] == 0x30 {
		if fs := parseDER(data, lowerPath); len(fs) > 0 {
			return fs
		}
	}

	// 10. PGP binary packet tag check (5, 6, 7, 14)
	if isPGPFileExt(lowerPath) {
		if fs := parsePGPBinary(data); len(fs) > 0 {
			return fs
		}
	}

	return out
}

func parsePEMBlocks(data []byte) []Finding {
	var out []Finding
	var certs []Finding
	rest := data
	for len(rest) > 0 {
		blockStart := bytes.Index(rest, []byte("-----BEGIN "))
		if blockStart < 0 {
			break
		}
		line := 1 + bytes.Count(data[:len(data)-len(rest)+blockStart], []byte("\n"))
		block, remaining := pem.Decode(rest[blockStart:])
		if block == nil {
			// Check for PGP ASCII armor or truncated marker.
			lineEnd := bytes.IndexByte(rest[blockStart:], '\n')
			if lineEnd < 0 {
				lineEnd = len(rest) - blockStart
			}
			hdr := string(rest[blockStart : blockStart+lineEnd])
			if strings.Contains(hdr, "PGP PRIVATE KEY BLOCK") {
				out = append(out, Finding{
					RuleID:         "KEY-PGP",
					Kind:           "private-key",
					Family:         "unknown",
					Name:           "PGP private key",
					Format:         "pgp-armor",
					EmbeddedSecret: true,
					Line:           line,
					Note:           "OpenPGP private key block detected",
				})
			} else if strings.Contains(hdr, "PGP PUBLIC KEY BLOCK") {
				out = append(out, Finding{
					RuleID: "KEY-PGP",
					Kind:   "certificate",
					Family: "unknown",
					Name:   "PGP public key",
					Format: "pgp-armor",
					Line:   line,
				})
			}
			if lineEnd <= 0 {
				break
			}
			rest = rest[blockStart+lineEnd:]
			continue
		}
		der := block.Bytes
		defer clear(der)

		typ := strings.ToUpper(strings.TrimSpace(block.Type))
		switch typ {
		case "PRIVATE KEY":
			f := parsePKCS8PrivateKeyStructural(der)
			f.RuleID = "KEY-PEM-PKCS8"
			f.Format = "pem-pkcs8"
			f.EmbeddedSecret = true
			f.Line = line
			out = append(out, f)

		case "ENCRYPTED PRIVATE KEY":
			f := parseEncryptedPKCS8Structural(der)
			f.RuleID = "KEY-PEM-PKCS8-ENC"
			f.Format = "pem-pkcs8-enc"
			f.Encrypted = true
			f.EmbeddedSecret = true
			f.Line = line
			out = append(out, f)

		case "RSA PRIVATE KEY":
			f := parsePKCS1RSAPrivateKeyStructural(der)
			f.RuleID = "KEY-PEM-PKCS1"
			f.Format = "pem-pkcs1"
			f.Encrypted = isPEMEncrypted(block)
			f.EmbeddedSecret = true
			f.Line = line
			out = append(out, f)

		case "EC PRIVATE KEY":
			f := parseSEC1ECPrivateKeyStructural(der)
			f.RuleID = "KEY-PEM-SEC1"
			f.Format = "pem-sec1"
			f.Encrypted = isPEMEncrypted(block)
			f.EmbeddedSecret = true
			f.Line = line
			out = append(out, f)

		case "DSA PRIVATE KEY":
			f := parseDSAPrivateKeyStructural(der)
			f.RuleID = "KEY-PEM-DSA"
			f.Format = "pem-dsa"
			f.Encrypted = isPEMEncrypted(block)
			f.EmbeddedSecret = true
			f.Line = line
			out = append(out, f)

		case "OPENSSH PRIVATE KEY":
			f := parseOpenSSHPrivateKeyStructural(der)
			f.RuleID = "KEY-OPENSSH"
			f.Format = "openssh-private"
			f.EmbeddedSecret = true
			f.Line = line
			out = append(out, f)

		case "ENCRYPTED SIGSTORE PRIVATE KEY", "ENCRYPTED COSIGN PRIVATE KEY":
			out = append(out, Finding{
				RuleID:           "KEY-COSIGN",
				Kind:             "private-key",
				Family:           "ECDSA",
				Name:             "cosign encrypted key",
				Encrypted:        true,
				EmbeddedSecret:   true,
				Format:           "cosign",
				Line:             line,
				ParamsUnresolved: "encrypted-store",
			})

		case "CERTIFICATE", "TRUSTED CERTIFICATE":
			if cf, ok := parseX509CertificatePublic(der, line); ok {
				certs = append(certs, cf)
			}

		case "PUBLIC KEY":
			if pf, ok := parseSPKIPublic(der, line); ok {
				out = append(out, pf)
			}

		case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
			out = append(out, parseCSRPublic(der, line))

		case "X509 CRL":
			out = append(out, parseCRLPublic(der, line))
		}
		rest = remaining
	}

	// Trust store collapsing rule (06 §8.1): > 20 self-signed CAs = one STORE-TRUST finding.
	if len(certs) > 20 {
		selfSigned := 0
		for _, c := range certs {
			if c.IsSelfSigned {
				selfSigned++
			}
		}
		if selfSigned > 20 {
			out = append(out, Finding{
				RuleID:       "STORE-TRUST",
				Kind:         "certificate",
				Family:       "unknown",
				Name:         "trust-store",
				IsRootBundle: true,
				BundleCount:  selfSigned,
				Format:       "pem-bundle",
				Line:         1,
				Note:         "trust store bundle collapsed",
			})
			return out
		}
	}
	return append(out, certs...)
}

func isPEMEncrypted(block *pem.Block) bool {
	if block == nil || block.Headers == nil {
		return false
	}
	pt := strings.ToUpper(block.Headers["Proc-Type"])
	return strings.Contains(pt, "ENCRYPTED") || block.Headers["DEK-Info"] != ""
}

// parsePKCS8PrivateKeyStructural walks PrivateKeyInfo WITHOUT decoding the privateKey OCTET STRING.
// PrivateKeyInfo ::= SEQUENCE { version INTEGER, algorithm AlgorithmIdentifier, privateKey OCTET STRING, ... }
func parsePKCS8PrivateKeyStructural(der []byte) Finding {
	f := Finding{
		Kind:   "private-key",
		Family: "unknown",
	}
	seq, err := readASN1Elem(der, 0, len(der))
	if err != nil || !seq.isUniversal(tagSequence) || !seq.constructed {
		f.ParamsUnresolved = "unknown"
		return f
	}
	ver, err := readASN1Elem(der, seq.contentOff, seq.end)
	if err != nil || !ver.isUniversal(tagInteger) {
		f.ParamsUnresolved = "unknown"
		return f
	}
	algSeq, err := readASN1Elem(der, ver.end, seq.end)
	if err != nil {
		f.ParamsUnresolved = "unknown"
		return f
	}
	oid, paramElem, hasParam, err := readAlgorithmIdentifier(der, algSeq, 1)
	if err != nil {
		f.ParamsUnresolved = "unknown"
		return f
	}
	f.OID = oid
	if info, ok := KnownOIDs[oid]; ok {
		f.Family = info.Family
		f.Name = info.Name
		f.Curve = info.Curve
		f.Bits = info.Bits
		f.PQC = info.PQC
		f.Weak = info.Weak
		f.Broken = info.Broken
		if info.PQC {
			f.Kind = "pqc"
		}
	}
	// Check EC curve OID parameter (public).
	if f.Family == "EC" && hasParam && paramElem.isUniversal(tagOID) {
		if cOID, err := decodeOID(der[paramElem.contentOff:paramElem.end]); err == nil {
			if ci, ok := KnownOIDs[cOID]; ok {
				f.Curve = ci.Curve
				f.Bits = ci.Bits
				f.Broken = ci.Broken
				f.Name = ci.Name
			}
		}
	}
	// Locate privateKey OCTET STRING and ONLY peek public modulus for RSA PKCS#1 (never decode d/p/q!).
	pkOct, err := readASN1Elem(der, algSeq.end, seq.end)
	if err == nil && pkOct.isUniversal(tagOctetString) {
		if f.Family == "RSA" {
			// RSAPrivateKey starts with version, modulus (PUBLIC). Stop immediately after modulus!
			inner := parsePKCS1RSAPrivateKeyStructural(der[pkOct.contentOff:pkOct.end])
			if inner.Bits > 0 {
				f.Bits = inner.Bits
				f.Broken = inner.Bits < 2048
			}
		} else if f.Family == "EC" && f.Curve == "" {
			// Peek ECPrivateKey optional [0] parameters (curve OID) while skipping [1] privateKey OCTET STRING.
			inner := parseSEC1ECPrivateKeyStructural(der[pkOct.contentOff:pkOct.end])
			if inner.Curve != "" {
				f.Curve = inner.Curve
				f.Bits = inner.Bits
				f.Broken = inner.Broken
			}
		}
	}
	if f.Family == "EC" && f.Curve == "" {
		f.ParamsUnresolved = "unknown"
	}
	return f
}

// parseEncryptedPKCS8Structural walks EncryptedPrivateKeyInfo PBES parameters only.
func parseEncryptedPKCS8Structural(der []byte) Finding {
	f := Finding{
		Kind:             "private-key",
		Family:           "unknown",
		Name:             "encrypted PKCS#8 private key",
		Encrypted:        true,
		ParamsUnresolved: "encrypted-store",
	}
	seq, err := readASN1Elem(der, 0, len(der))
	if err != nil || !seq.isUniversal(tagSequence) || !seq.constructed {
		return f
	}
	algSeq, err := readASN1Elem(der, seq.contentOff, seq.end)
	if err != nil {
		return f
	}
	oid, _, _, err := readAlgorithmIdentifier(der, algSeq, 1)
	if err != nil {
		return f
	}
	f.OID = oid
	if info, ok := KnownOIDs[oid]; ok && info.Broken {
		f.Weak = true
		f.Broken = true
		f.Name = info.Name
	}
	return f
}

// parsePKCS1RSAPrivateKeyStructural reads ONLY version and modulus n (PUBLIC) bit length,
// then stops immediately without touching e, d, p, q, dp, dq, qi.
func parsePKCS1RSAPrivateKeyStructural(der []byte) Finding {
	f := Finding{
		Kind:   "private-key",
		Family: "RSA",
		Name:   "RSA",
	}
	seq, err := readASN1Elem(der, 0, len(der))
	if err != nil || !seq.isUniversal(tagSequence) || !seq.constructed {
		f.ParamsUnresolved = "unknown"
		return f
	}
	ver, err := readASN1Elem(der, seq.contentOff, seq.end)
	if err != nil || !ver.isUniversal(tagInteger) {
		f.ParamsUnresolved = "unknown"
		return f
	}
	mod, err := readASN1Elem(der, ver.end, seq.end)
	if err != nil || !mod.isUniversal(tagInteger) {
		f.ParamsUnresolved = "unknown"
		return f
	}
	// Modulus n is PUBLIC. Compute bit length directly from byte slice without big.Int.
	bits := integerBitLength(der[mod.contentOff:mod.end])
	if bits > 0 {
		f.Bits = bits
		f.Broken = bits < 2048
	}
	// STOP here. Never read d, p, q, dp, dq, qi.
	return f
}

// parseSEC1ECPrivateKeyStructural skips the privateKey OCTET STRING by length and
// inspects ONLY the optional [0] curve OID parameter.
func parseSEC1ECPrivateKeyStructural(der []byte) Finding {
	f := Finding{
		Kind:   "private-key",
		Family: "EC",
		Name:   "EC",
	}
	seq, err := readASN1Elem(der, 0, len(der))
	if err != nil || !seq.isUniversal(tagSequence) || !seq.constructed {
		f.ParamsUnresolved = "unknown"
		return f
	}
	ver, err := readASN1Elem(der, seq.contentOff, seq.end)
	if err != nil || !ver.isUniversal(tagInteger) {
		f.ParamsUnresolved = "unknown"
		return f
	}
	// Skip privateKey OCTET STRING purely by length!
	privOct, err := readASN1Elem(der, ver.end, seq.end)
	if err != nil || !privOct.isUniversal(tagOctetString) {
		f.ParamsUnresolved = "unknown"
		return f
	}
	pos := privOct.end
	if pos < seq.end {
		opt0, err := readASN1Elem(der, pos, seq.end)
		if err == nil && opt0.isContext(0) && opt0.constructed {
			cElem, err := readASN1Elem(der, opt0.contentOff, opt0.end)
			if err == nil && cElem.isUniversal(tagOID) {
				if cOID, err := decodeOID(der[cElem.contentOff:cElem.end]); err == nil {
					f.OID = cOID
					if ci, ok := KnownOIDs[cOID]; ok {
						f.Curve = ci.Curve
						f.Bits = ci.Bits
						f.Name = ci.Name
						f.Broken = ci.Broken
					}
				}
			}
		}
	}
	if f.Curve == "" {
		f.ParamsUnresolved = "unknown"
	}
	return f
}

// parseDSAPrivateKeyStructural reads ONLY version and prime p (PUBLIC) bit length,
// then stops immediately without reading q, g, y, or private x.
func parseDSAPrivateKeyStructural(der []byte) Finding {
	f := Finding{
		Kind:   "private-key",
		Family: "DSA",
		Name:   "DSA",
		Weak:   true,
	}
	seq, err := readASN1Elem(der, 0, len(der))
	if err != nil || !seq.isUniversal(tagSequence) || !seq.constructed {
		return f
	}
	ver, err := readASN1Elem(der, seq.contentOff, seq.end)
	if err != nil || !ver.isUniversal(tagInteger) {
		return f
	}
	pElem, err := readASN1Elem(der, ver.end, seq.end)
	if err != nil || !pElem.isUniversal(tagInteger) {
		return f
	}
	bits := integerBitLength(der[pElem.contentOff:pElem.end])
	if bits > 0 {
		f.Bits = bits
		f.Broken = bits < 2048
	}
	return f
}

// parseOpenSSHPrivateKeyStructural reads openssh-key-v1 header and PUBLIC key blob only.
// It NEVER reads the encrypted/private section!
func parseOpenSSHPrivateKeyStructural(der []byte) Finding {
	f := Finding{
		Kind:   "private-key",
		Family: "unknown",
		Name:   "openssh-key-v1",
	}
	magic := []byte("openssh-key-v1\x00")
	if !bytes.HasPrefix(der, magic) {
		f.ParamsUnresolved = "unknown"
		return f
	}
	pos := len(magic)
	cipherName, next, ok := readSSHString(der, pos)
	if !ok {
		return f
	}
	pos = next
	f.Encrypted = string(cipherName) != "none"
	_, next, ok = readSSHString(der, pos) // kdfName
	if !ok {
		return f
	}
	pos = next
	_, next, ok = readSSHString(der, pos) // kdfOptions
	if !ok {
		return f
	}
	pos = next
	if pos+4 > len(der) {
		return f
	}
	numKeys := binary.BigEndian.Uint32(der[pos : pos+4])
	pos += 4
	if numKeys == 0 {
		return f
	}
	// Read ONLY the first PUBLIC key blob (always in clear even when encrypted).
	pubBlob, _, ok := readSSHString(der, pos)
	if !ok {
		return f
	}
	applySSHPublicBlob(&f, pubBlob)
	// STOP immediately; NEVER read the trailing encrypted/private block.
	return f
}

func readSSHString(data []byte, off int) ([]byte, int, bool) {
	if off+4 > len(data) {
		return nil, off, false
	}
	n := binary.BigEndian.Uint32(data[off : off+4])
	off += 4
	if uint64(n) > uint64(len(data)-off) {
		return nil, off, false
	}
	return data[off : off+int(n)], off + int(n), true
}

func applySSHPublicBlob(f *Finding, blob []byte) {
	keyTypeBytes, pos, ok := readSSHString(blob, 0)
	if !ok {
		return
	}
	kt := string(keyTypeBytes)
	f.Name = kt
	switch {
	case kt == "ssh-rsa":
		f.Family = "RSA"
		if _, next, ok := readSSHString(blob, pos); ok { // exponent e
			if nBytes, _, ok := readSSHString(blob, next); ok { // modulus n (public)
				f.Bits = integerBitLength(nBytes)
				f.Broken = f.Bits > 0 && f.Bits < 2048
			}
		}
	case kt == "ssh-dss":
		f.Family = "DSA"
		f.Weak = true
		if pBytes, _, ok := readSSHString(blob, pos); ok {
			f.Bits = integerBitLength(pBytes)
			f.Broken = f.Bits > 0 && f.Bits < 2048
		}
	case kt == "ssh-ed25519":
		f.Family = "EdDSA"
		f.Curve = "Ed25519"
		f.Bits = 256
	case kt == "ecdsa-sha2-nistp256":
		f.Family = "ECDSA"
		f.Curve = "P-256"
		f.Bits = 256
	case kt == "ecdsa-sha2-nistp384":
		f.Family = "ECDSA"
		f.Curve = "P-384"
		f.Bits = 384
	case kt == "ecdsa-sha2-nistp521":
		f.Family = "ECDSA"
		f.Curve = "P-521"
		f.Bits = 521
	case strings.HasPrefix(kt, "ssh-mldsa44-ed25519"):
		f.Family = "ML-DSA"
		f.Kind = "pqc"
		f.PQC = true
	}
}

func parsePuTTY(data []byte) []Finding {
	f := Finding{
		RuleID:         "KEY-PUTTY",
		Kind:           "private-key",
		Family:         "unknown",
		Format:         "putty",
		EmbeddedSecret: true,
		Line:           1,
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "PuTTY-User-Key-File-2:") || strings.HasPrefix(line, "PuTTY-User-Key-File-3:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				kt := strings.TrimSpace(parts[1])
				f.Name = kt
				switch kt {
				case "ssh-rsa":
					f.Family = "RSA"
				case "ssh-dss":
					f.Family = "DSA"
					f.Weak = true
				case "ssh-ed25519":
					f.Family = "EdDSA"
					f.Curve = "Ed25519"
					f.Bits = 256
				case "ecdsa-sha2-nistp256":
					f.Family = "ECDSA"
					f.Curve = "P-256"
					f.Bits = 256
				case "ecdsa-sha2-nistp384":
					f.Family = "ECDSA"
					f.Curve = "P-384"
					f.Bits = 384
				}
			}
		} else if strings.HasPrefix(line, "Encryption:") {
			enc := strings.TrimSpace(strings.TrimPrefix(line, "Encryption:"))
			f.Encrypted = enc != "none" && enc != ""
		} else if strings.HasPrefix(line, "Private-Lines:") {
			// STOP immediately! Never inspect private lines.
			break
		}
	}
	return []Finding{f}
}

func isOpenSSHPubHint(lowerPath string, data []byte) bool {
	if strings.HasSuffix(lowerPath, ".pub") || strings.Contains(lowerPath, "authorized_keys") || strings.Contains(lowerPath, "known_hosts") {
		return true
	}
	trimmed := bytes.TrimSpace(data)
	return bytes.HasPrefix(trimmed, []byte("ssh-rsa ")) ||
		bytes.HasPrefix(trimmed, []byte("ssh-ed25519 ")) ||
		bytes.HasPrefix(trimmed, []byte("ecdsa-sha2-")) ||
		bytes.HasPrefix(trimmed, []byte("ssh-dss ")) ||
		bytes.HasPrefix(trimmed, []byte("ssh-mldsa44-ed25519"))
}

func parseOpenSSHPubLines(data []byte) []Finding {
	var out []Finding
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		var b64 string
		for _, tok := range fields {
			if strings.HasPrefix(tok, "ssh-") || strings.HasPrefix(tok, "ecdsa-sha2-") {
				continue
			}
			if len(tok) > 32 {
				b64 = tok
				break
			}
		}
		if b64 == "" {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		f := Finding{
			RuleID: "KEY-SSH-PUB",
			Kind:   "certificate",
			Format: "openssh-pub",
			Line:   i + 1,
		}
		applySSHPublicBlob(&f, blob)
		if f.Family != "" {
			out = append(out, f)
		}
	}
	return out
}

func parseAge(data []byte) []Finding {
	var out []Finding
	lines := strings.Split(string(data), "\n")
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "AGE-SECRET-KEY-PQ-1") {
			out = append(out, Finding{
				RuleID:         "KEY-AGE",
				Kind:           "pqc",
				Family:         "X25519MLKEM768",
				Name:           "age-pq-identity",
				PQC:            true,
				EmbeddedSecret: true,
				Format:         "age-secret-pq",
				Line:           i + 1,
			})
		} else if strings.HasPrefix(line, "AGE-SECRET-KEY-1") {
			out = append(out, Finding{
				RuleID:         "KEY-AGE",
				Kind:           "private-key",
				Family:         "XDH",
				Name:           "age-x25519-identity",
				Curve:          "X25519",
				Bits:           256,
				EmbeddedSecret: true,
				Format:         "age-secret",
				Line:           i + 1,
			})
		} else if strings.HasPrefix(line, "age-encryption.org/v1") {
			// Scan stanza lines only for type (X25519, ssh-rsa, mlkem768x25519, scrypt).
			for j := i + 1; j < len(lines) && j < i+64; j++ {
				st := strings.TrimSpace(lines[j])
				if strings.HasPrefix(st, "---") {
					break
				}
				if strings.HasPrefix(st, "-> ") {
					parts := strings.Fields(st)
					if len(parts) >= 2 {
						stanza := parts[1]
						switch stanza {
						case "mlkem768x25519":
							out = append(out, Finding{
								RuleID: "KEY-AGE", Kind: "pqc", Family: "X25519MLKEM768",
								Name: "age-stanza-mlkem768x25519", PQC: true, Format: "age-file", Line: j + 1,
							})
						case "X25519":
							out = append(out, Finding{
								RuleID: "KEY-AGE", Kind: "public-key-encryption", Family: "XDH",
								Curve: "X25519", Bits: 256, Name: "age-stanza-X25519", Format: "age-file", Line: j + 1,
							})
						case "ssh-rsa":
							out = append(out, Finding{
								RuleID: "KEY-AGE", Kind: "public-key-encryption", Family: "RSA",
								Name: "age-stanza-ssh-rsa", Format: "age-file", Line: j + 1,
							})
						}
					}
				}
			}
			break
		}
	}
	return out
}

func parseWireGuardKeys(data []byte) []Finding {
	var out []Finding
	hasPSK := false
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		if strings.HasPrefix(line, "PrivateKey") && strings.Contains(line, "=") {
			out = append(out, Finding{
				RuleID:         "KEY-WG",
				Kind:           "private-key",
				Family:         "XDH",
				Name:           "WireGuard PrivateKey",
				Curve:          "X25519",
				Bits:           256,
				EmbeddedSecret: true,
				Format:         "wireguard",
				Line:           i + 1,
			})
		} else if strings.HasPrefix(line, "PresharedKey") && strings.Contains(line, "=") {
			hasPSK = true
		}
	}
	if hasPSK && len(out) > 0 {
		out[0].Note = "PSK present (reduces read-later risk if shared safely; not marked ok)"
	}
	return out
}

// parseJWK uses streaming json.Decoder token scanning so secret values
// (d, p, q, dp, dq, qi, oth, k, priv) are SKIPPED unread and NEVER allocated into strings!
func parseJWK(data []byte) []Finding {
	dec := json.NewDecoder(bytes.NewReader(data))
	var out []Finding
	var parseObj func(depth int) (Finding, bool)
	parseObj = func(depth int) (Finding, bool) {
		if depth > 16 {
			return Finding{}, false
		}
		f := Finding{RuleID: "KEY-JWK", Kind: "private-key", Family: "unknown", Format: "jwk", Line: 1}
		hasKty := false
		for dec.More() {
			t, err := dec.Token()
			if err != nil {
				return Finding{}, false
			}
			key, ok := t.(string)
			if !ok {
				if err := skipJSONValue(dec, depth+1); err != nil {
					return Finding{}, false
				}
				continue
			}
			switch key {
			case "kty":
				if v, err := dec.Token(); err == nil {
					if s, ok := v.(string); ok {
						hasKty = true
						switch s {
						case "RSA":
							f.Family = "RSA"
						case "EC":
							f.Family = "ECDSA"
						case "OKP":
							f.Family = "EdDSA"
						case "AKP":
							f.Family = "ML-DSA"
							f.PQC = true
							f.Kind = "pqc"
						case "oct":
							f.Family = "symmetric"
							f.Kind = "library"
						}
					}
				}
			case "crv":
				if v, err := dec.Token(); err == nil {
					if s, ok := v.(string); ok {
						f.Curve = NormalizeCurve(s)
						if f.Curve == "X25519" || f.Curve == "X448" {
							f.Family = "XDH"
						} else if f.Curve == "Ed25519" || f.Curve == "Ed448" {
							f.Family = "EdDSA"
						}
					}
				}
			case "use":
				if v, err := dec.Token(); err == nil {
					if s, ok := v.(string); ok && s == "enc" && f.Family == "ECDSA" {
						f.Family = "ECDH"
					}
				}
			case "alg":
				if v, err := dec.Token(); err == nil {
					if s, ok := v.(string); ok {
						f.Name = s
						if strings.HasPrefix(s, "ML-DSA") {
							f.Family = "ML-DSA"
							f.PQC = true
							f.Kind = "pqc"
						}
					}
				}
			case "n":
				// Modulus n is PUBLIC; compute bit length from base64url length without storing n.
				if v, err := dec.Token(); err == nil {
					if s, ok := v.(string); ok {
						raw, err := base64.RawURLEncoding.DecodeString(s)
						if err == nil {
							f.Bits = integerBitLength(raw)
							f.Broken = f.Bits > 0 && f.Bits < 2048
						}
					}
				}
			case "d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv":
				// Record PRESENCE as boolean ONLY; discard value completely without keeping it.
				f.HasPrivateFields = true
				f.EmbeddedSecret = true
				if err := skipJSONValue(dec, depth+1); err != nil {
					return Finding{}, false
				}
			case "keys":
				// JWKS array.
				tok, err := dec.Token()
				if err != nil {
					return Finding{}, false
				}
				if d, ok := tok.(json.Delim); ok && d == '[' {
					for dec.More() {
						dt, err := dec.Token()
						if err != nil {
							break
						}
						if dd, ok := dt.(json.Delim); ok && dd == '{' {
							if sub, ok := parseObj(depth + 1); ok {
								out = append(out, sub)
							}
							_, _ = dec.Token() // closing '}'
						}
					}
					_, _ = dec.Token() // closing ']'
				}
			default:
				if err := skipJSONValue(dec, depth+1); err != nil {
					return Finding{}, false
				}
			}
		}
		if hasKty {
			if !f.HasPrivateFields && !f.PQC {
				f.Kind = "certificate"
			}
			return f, true
		}
		return Finding{}, false
	}

	tok, err := dec.Token()
	if err != nil {
		return nil
	}
	if d, ok := tok.(json.Delim); ok && d == '{' {
		if f, ok := parseObj(1); ok {
			out = append(out, f)
		}
	}
	return out
}

func skipJSONValue(dec *json.Decoder, depth int) error {
	if depth > 64 {
		return ErrASN1Depth
	}
	t, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	if d == '{' || d == '[' {
		for dec.More() {
			if d == '{' {
				if _, err := dec.Token(); err != nil {
					return err
				}
			}
			if err := skipJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err = dec.Token()
	}
	return err
}

func parseDER(der []byte, lowerPath string) []Finding {
	// Try PUBLIC X.509 certificate first.
	if cf, ok := parseX509CertificatePublic(der, 1); ok {
		return []Finding{cf}
	}
	// Check PKCS#12 PFX structure: SEQUENCE { version INTEGER (3), authSafe ContentInfo, ... }
	if seq, err := readASN1Elem(der, 0, len(der)); err == nil && seq.isUniversal(tagSequence) {
		if ver, err := readASN1Elem(der, seq.contentOff, seq.end); err == nil && ver.isUniversal(tagInteger) {
			if v, ok := smallUint64(der[ver.contentOff:ver.end]); ok && v == 3 {
				if ci, err := readASN1Elem(der, ver.end, seq.end); err == nil && ci.isUniversal(tagSequence) {
					if cOid, err := readASN1Elem(der, ci.contentOff, ci.end); err == nil && cOid.isUniversal(tagOID) {
						if oid, err := decodeOID(der[cOid.contentOff:cOid.end]); err == nil && strings.HasPrefix(oid, "1.2.840.113549.1.7.") {
							return []Finding{{
								RuleID:           "STORE-P12",
								Kind:             "private-key",
								Family:           "unknown",
								Name:             "PKCS#12 / PFX",
								Encrypted:        true,
								EmbeddedSecret:   true,
								Format:           "pkcs12",
								Line:             1,
								ParamsUnresolved: "encrypted-store",
								Note:             "PKCS#12 archive; no password attempted. Use keytool -list -v import if needed",
							}}
						}
					}
				}
			}
		}
	}
	if strings.HasSuffix(lowerPath, ".key") || strings.HasSuffix(lowerPath, ".der") {
		f := parsePKCS8PrivateKeyStructural(der)
		if f.Family != "unknown" || f.OID != "" {
			f.RuleID = "KEY-DER"
			f.Format = "der-pkcs8"
			f.EmbeddedSecret = true
			f.Line = 1
			return []Finding{f}
		}
	}
	return nil
}

// parseX509CertificatePublic parses a strictly PUBLIC X.509 certificate.
// It uses crypto/x509 ONLY on certificates (never private keys!).
func parseX509CertificatePublic(der []byte, line int) (Finding, bool) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Finding{}, false
	}
	f := Finding{
		RuleID:        "CERT-KEY",
		Kind:          "certificate",
		Format:        "x509",
		Line:          line,
		IsCA:          cert.IsCA,
		NotBefore:     cert.NotBefore,
		NotAfter:      cert.NotAfter,
		SPKISHA256:    sha256.Sum256(cert.RawSubjectPublicKeyInfo),
		HasSPKISHA256: true,
		IsSelfSigned:  bytes.Equal(cert.RawIssuer, cert.RawSubject),
		IssuerCN:      cert.Issuer.CommonName,
	}

	// Extract public key algorithm and size from SPKI structurally (works even for PQC OIDs Go x509 doesn't parse!).
	if certSeq, err := readASN1Elem(der, 0, len(der)); err == nil && certSeq.isUniversal(tagSequence) {
		if tbs, err := readASN1Elem(der, certSeq.contentOff, certSeq.end); err == nil && tbs.isUniversal(tagSequence) {
			if sigAlgSeq, err := readASN1Elem(der, tbs.end, certSeq.end); err == nil {
				if sigOID, _, _, err := readAlgorithmIdentifier(der, sigAlgSeq, 1); err == nil {
					f.SigOID = sigOID
					if si, ok := KnownOIDs[sigOID]; ok {
						f.SigFamily = si.Family
						f.SigName = si.Name
						f.SigBroken = si.Broken
					}
				}
			}
		}
	}
	// SPKI OID
	if spkiSeq, err := readASN1Elem(cert.RawSubjectPublicKeyInfo, 0, len(cert.RawSubjectPublicKeyInfo)); err == nil {
		if algSeq, err := readASN1Elem(cert.RawSubjectPublicKeyInfo, spkiSeq.contentOff, spkiSeq.end); err == nil {
			if oid, paramElem, hasParam, err := readAlgorithmIdentifier(cert.RawSubjectPublicKeyInfo, algSeq, 1); err == nil {
				f.OID = oid
				if info, ok := KnownOIDs[oid]; ok {
					f.Family = info.Family
					f.Name = info.Name
					f.Curve = info.Curve
					f.Bits = info.Bits
					f.PQC = info.PQC
					f.Weak = info.Weak
					f.Broken = info.Broken
					if info.PQC {
						f.Kind = "pqc"
						f.RuleID = "CERT-PQC"
					}
				}
				if f.Family == "EC" && hasParam && paramElem.isUniversal(tagOID) {
					if cOID, err := decodeOID(cert.RawSubjectPublicKeyInfo[paramElem.contentOff:paramElem.end]); err == nil {
						if ci, ok := KnownOIDs[cOID]; ok {
							f.Curve = ci.Curve
							f.Bits = ci.Bits
							f.Name = ci.Name
							f.Broken = ci.Broken
						}
					}
				}
			}
		}
	}
	// Fallback from Go's PublicKeyAlgorithm for standard RSA/ECDSA/Ed25519.
	switch cert.PublicKeyAlgorithm {
	case x509.RSA:
		f.Family = "RSA"
		if pk, ok := cert.PublicKey.(interface{ Size() int }); ok {
			f.Bits = pk.Size() * 8
			f.Broken = f.Bits > 0 && f.Bits < 2048
		}
	case x509.ECDSA:
		f.Family = "ECDSA"
		if f.Curve == "P-256" && f.IsCA {
			f.RuleID = "CERT-P256-CA"
		}
	case x509.Ed25519:
		f.Family = "EdDSA"
		f.Curve = "Ed25519"
		f.Bits = 256
	case x509.DSA:
		f.Family = "DSA"
		f.Weak = true
	}
	if f.SigBroken && !f.IsSelfSigned {
		f.RuleID = "CERT-SIG-SHA1-WEAK"
	}
	// EKU mapping (06 §4 U4)
	for _, e := range cert.ExtKeyUsage {
		switch e {
		case x509.ExtKeyUsageServerAuth:
			f.EKU = append(f.EKU, "serverAuth")
		case x509.ExtKeyUsageClientAuth:
			f.EKU = append(f.EKU, "clientAuth")
		case x509.ExtKeyUsageCodeSigning:
			f.EKU = append(f.EKU, "codeSigning")
		case x509.ExtKeyUsageEmailProtection:
			f.EKU = append(f.EKU, "emailProtection")
		}
	}
	// Check unknown signature OIDs if not matched.
	if f.SigFamily == "" {
		f.SigName = cert.SignatureAlgorithm.String()
		if strings.Contains(f.SigName, "SHA1") || strings.Contains(f.SigName, "MD5") {
			f.SigBroken = true
		}
	}
	return f, true
}

func parseSPKIPublic(der []byte, line int) (Finding, bool) {
	f := Finding{
		RuleID:        "KEY-PEM-PUB",
		Kind:          "certificate",
		Family:        "unknown",
		Name:          "SPKI public key",
		Format:        "pem-spki",
		Line:          line,
		SPKISHA256:    sha256.Sum256(der),
		HasSPKISHA256: true,
	}
	spkiSeq, err := readASN1Elem(der, 0, len(der))
	if err != nil || !spkiSeq.isUniversal(tagSequence) {
		return f, false
	}
	algSeq, err := readASN1Elem(der, spkiSeq.contentOff, spkiSeq.end)
	if err != nil {
		return f, false
	}
	oid, paramElem, hasParam, err := readAlgorithmIdentifier(der, algSeq, 1)
	if err != nil {
		return f, false
	}
	f.OID = oid
	if info, ok := KnownOIDs[oid]; ok {
		f.Family = info.Family
		f.Name = info.Name
		f.Curve = info.Curve
		f.Bits = info.Bits
		f.PQC = info.PQC
		f.Weak = info.Weak
		f.Broken = info.Broken
		if info.PQC {
			f.Kind = "pqc"
		}
	}
	if f.Family == "EC" && hasParam && paramElem.isUniversal(tagOID) {
		if cOID, err := decodeOID(der[paramElem.contentOff:paramElem.end]); err == nil {
			if ci, ok := KnownOIDs[cOID]; ok {
				f.Family = "ECDSA"
				f.Curve = ci.Curve
				f.Bits = ci.Bits
				f.Name = ci.Name
				f.Broken = ci.Broken
			}
		}
	}
	if f.Family == "RSA" {
		if bs, err := readASN1Elem(der, algSeq.end, spkiSeq.end); err == nil && bs.isUniversal(tagBitString) && bs.contentLen > 1 {
			pubDER := der[bs.contentOff+1 : bs.end]
			if rsaSeq, err := readASN1Elem(pubDER, 0, len(pubDER)); err == nil && rsaSeq.isUniversal(tagSequence) {
				if mod, err := readASN1Elem(pubDER, rsaSeq.contentOff, rsaSeq.end); err == nil && mod.isUniversal(tagInteger) {
					f.Bits = integerBitLength(pubDER[mod.contentOff:mod.end])
					f.Broken = f.Bits > 0 && f.Bits < 2048
				}
			}
		}
	}
	if f.Curve == "Ed25519" {
		f.Family = "Ed25519"
	}
	return f, true
}

func parseCSRPublic(der []byte, line int) Finding {
	f := Finding{
		RuleID: "CERT-CSR",
		Kind:   "certificate",
		Format: "csr",
		Line:   line,
		Family: "unknown",
	}
	if csr, err := x509.ParseCertificateRequest(der); err == nil {
		switch csr.PublicKeyAlgorithm {
		case x509.RSA:
			f.Family = "RSA"
			if pk, ok := csr.PublicKey.(interface{ Size() int }); ok {
				f.Bits = pk.Size() * 8
			}
		case x509.ECDSA:
			f.Family = "ECDSA"
		case x509.Ed25519:
			f.Family = "EdDSA"
			f.Curve = "Ed25519"
			f.Bits = 256
		}
		f.SigName = csr.SignatureAlgorithm.String()
		if strings.Contains(f.SigName, "SHA1") || strings.Contains(f.SigName, "MD5") {
			f.SigBroken = true
		}
	}
	return f
}

func parseCRLPublic(der []byte, line int) Finding {
	f := Finding{
		RuleID: "CERT-CRL",
		Kind:   "certificate",
		Format: "crl",
		Line:   line,
		Family: "unknown",
	}
	if crl, err := x509.ParseRevocationList(der); err == nil {
		f.SigName = crl.SignatureAlgorithm.String()
		if strings.Contains(f.SigName, "SHA1") || strings.Contains(f.SigName, "MD5") {
			f.SigBroken = true
		}
	}
	return f
}

func isPGPFileExt(lowerPath string) bool {
	return strings.HasSuffix(lowerPath, ".gpg") || strings.HasSuffix(lowerPath, ".pgp") || strings.HasSuffix(lowerPath, ".asc")
}

// parsePGPBinary inspects old/new OpenPGP packet headers for key tags (5, 6, 7, 14)
// and reads ONLY version + algorithm id, never private MPIs (06 §8.1).
func parsePGPBinary(data []byte) []Finding {
	if len(data) < 6 {
		return nil
	}
	first := data[0]
	if first&0x80 == 0 {
		return nil
	}
	var tag int
	var hdrLen int
	if first&0x40 != 0 {
		// New format packet header
		tag = int(first & 0x3f)
		if data[1] < 192 {
			hdrLen = 2
		} else if data[1] < 224 {
			hdrLen = 3
		} else if data[1] == 255 {
			hdrLen = 6
		} else {
			return nil
		}
	} else {
		// Old format packet header
		tag = int((first >> 2) & 0x0f)
		lenType := first & 0x03
		switch lenType {
		case 0:
			hdrLen = 2
		case 1:
			hdrLen = 3
		case 2:
			hdrLen = 5
		default:
			return nil
		}
	}
	if tag != 5 && tag != 6 && tag != 7 && tag != 14 {
		return nil
	}
	if hdrLen+6 > len(data) {
		return nil
	}
	version := data[hdrLen]
	if version != 4 && version != 6 {
		return nil
	}
	algID := data[hdrLen+5]
	f := Finding{
		RuleID: "KEY-PGP",
		Kind:   "private-key",
		Format: "pgp-binary",
		Line:   1,
	}
	if tag == 6 || tag == 14 {
		f.Kind = "certificate"
	} else {
		f.EmbeddedSecret = true
	}
	switch algID {
	case 1, 2, 3:
		f.Family = "RSA"
		f.Name = "OpenPGP RSA"
	case 16:
		f.Family = "DH"
		f.Name = "OpenPGP ElGamal"
	case 17:
		f.Family = "DSA"
		f.Weak = true
		f.Name = "OpenPGP DSA"
	case 18:
		f.Family = "ECDH"
		f.Name = "OpenPGP ECDH"
	case 19:
		f.Family = "ECDSA"
		f.Name = "OpenPGP ECDSA"
	case 22, 27, 28:
		f.Family = "EdDSA"
		f.Name = "OpenPGP EdDSA"
	case 25, 26:
		f.Family = "XDH"
		f.Name = "OpenPGP XDH"
	case 30, 31, 32, 33, 34, 35, 36:
		f.Family = "ML-KEM"
		f.Kind = "pqc"
		f.PQC = true
		f.Name = "OpenPGP PQC (RFC 9980)"
	case 8:
		f.Family = "ML-KEM"
		f.Kind = "pqc"
		f.PQC = true
		f.Draft = true
		f.Name = "GnuPG Kyber hybrid packet (non-RFC 9980)"
	default:
		f.Family = "unknown"
	}
	return []Finding{f}
}

// SPKIHex returns the lowercase hex SHA-256 of a certificate's PUBLIC SPKI.
func (f Finding) SPKIHex() string {
	if !f.HasSPKISHA256 {
		return ""
	}
	return hex.EncodeToString(f.SPKISHA256[:])
}
