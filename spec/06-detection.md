# Detection catalogue

What Lockshift looks for, how it decides what it saw, and when it must say "I do
not know". Code and tests share the rule ids in this file. Types, `kind`, `use`
and `state` are those of 05. Checked 2026-12-26.

**Provenance of facts.** `✔` = checked today against upstream source, a
registry package or vendor documentation (list in §14). Facts without a mark
come from the library's public API as known to the author; the rule author
confirms the name in the library's docs when writing the rule and stores URL
and date in `internal/kb`. A rule without a KB source does not ship.

## 1. Method

### 1.1 Pipeline

```
walk → classify → prefilter → tokenize/parse → resolve imports → constants
     → match rules → link facts → infer use → merge → coverage record
```

1. **Walk**: root only, no symlink out, ignore rules (§12), limits (§13).
2. **Classify** by name, extension, shebang, first 512 bytes; assign `scope`:
   `prod | test | example | vendor | generated | docs`.
3. **Prefilter**: one Aho-Corasick pass over raw bytes with every anchor string
   of the rules for that file type (import names, algorithm strings, magic). No
   anchor = file is *looked at, nothing to parse*. The prefilter may only skip
   work, never decide a finding.
4. **Parse**: Go by `go/parser`; the other languages by a hand-written lexer per
   language (§1.2); configs by their own small readers.
5. **Link**: several facts about one object become one asset:
   `KeyPairGenerator.getInstance("RSA")` + `.initialize(2048)` = RSA-2048, one
   asset, two evidence lines.
6. **Merge**: same `kind` + `system` + `file` + `enclosing symbol` + `algorithm family` + `role` + `ordinal` = one asset (`05 §2.1`).

Nothing is executed: no `setup.py`, no Gradle, no `go list`, no `helm template`,
no `terraform init`, no package manager, no network.

### 1.2 Lexers and the resolver

A lexer yields tokens `{kind, text, line, col}` with kinds `ident, string,
number, punct, comment, newline`. A match **never** starts inside a comment or
string. A string is matched only as the *value of a known argument*.

| Language | Traps the lexer must handle (each has a fuzz seed) |
|---|---|
| Python | triple quotes, prefixes `r b f u` and combinations, f-string nesting (3.12+ allows the same quote inside), line joining in brackets, `\` continuation, docstrings |
| JS/TS | regex versus division, template literals with nested `${}`, JSX text, `#!`, optional chaining, type-only imports (`import type` binds nothing) |
| Java | text blocks `"""`, unicode escapes `\u0022`, annotations, `import static`, wildcards |
| Kotlin | nested block comments, `$x` / `${}` templates, raw strings, `import x as y` |
| C# | verbatim `@""`, interpolated `$""`, raw `"""`, `#if`, `using static`, `using A = B`, file-scoped and global usings |
| C/C++ | line splices, raw strings `R"x()x"`, `#if 0` blocks, string concatenation, macros (not expanded; `#define NAME literal` enters the constant table) |
| Rust | lifetimes versus chars, nested comments, raw strings `r#""#`, `use a::{b as c, d::*}`, re-export `pub use` inside the crate |
| PHP | inline HTML outside `<?php`, heredoc/nowdoc, `use X as Y`, group use, case-insensitive functions |
| Ruby | heredocs, `%w[] %q()`, regex literals, `#{}`, symbols, `=begin/=end`, `__END__` |

**Resolver.** Per file: alias table (import → canonical name), constant table,
binding table (variable → what it holds). Per package/directory: exported
constants, second pass only for files with a match that lacks an argument.

**Data flow, deliberately small:** single assignment to a local, field or
file/package constant; literal concatenation; `cond ? a : b` with both literals
(two values); default parameter value; enum/const members; option object built in
the same function. Not followed: calls into other functions, loops, reflection,
environment, config lookups. When the value is not known the asset keeps the
algorithm it can prove and `params: unresolved(<reason>)`: `env`, `parameter`,
`config-key:<name>`, `call`. An unresolved size is **never** assumed 2048.

**Shadowing:** a local definition named like an imported symbol (`def sign`,
`class RSA`) wins over the rule.

### 1.3 Rule record

```yaml
id: GO-RSA-GEN
lang: go
match: {call: "crypto/rsa.GenerateKey"}
args:  {bits: 1}            # zero-based; receiver is `recv`, keyword `k:name`
emit:  {kind: private-key, family: RSA, role: generate}
use:   unknown              # rules of §4 may refine
confidence: high
recipe: rsa-to-mlkem|rsa-to-mldsa   # chosen after `use` is known
sources: [{url, checked}]
tests: [bench/dev/go/rsa_gen_*.go]
```

Rule ids: `<AREA>-<TOPIC>-<ACT>`, upper case, stable forever; a retired id is
never reused. `<ACT>` sets the defaults, so the tables below only list
differences. `X / Y` in an id cell is short for two ids with the same prefix, `*` for
one id per ACT; the registry `internal/scan/rules.yaml` holds the expanded list:

| ACT | kind | role | default use |
|---|---|---|---|
| GEN | ECDH/DH/XDH `key-exchange`; ECDSA/EdDSA/DSA `signature`; RSA `private-key` | generate | unknown |
| KEX | key-exchange | agree | unknown |
| ENC / DEC | public-key-encryption | encrypt / decrypt | data-encryption |
| SIG / VER | signature | sign / verify | unknown |
| LOAD | private-key | load | unknown |
| CERT | certificate | issue | transport-auth unless EKU says else |
| TOK | token | sign or verify | token |
| TLS / SSH | protocol-config | configure | transport-kex |
| WEAK | hash / symmetric / signature | n/a | none |
| PQC | pqc | as called | as inferred |

`role` is needed because sign and verify migrate in a different order (verify
first, then sign) and because a verify-only site holds no key.

## 2. Confidence

| Level | Needs all of |
|---|---|
| high | import resolved to the exact library, algorithm proven by API or constant; or a parsed key, certificate, handshake |
| medium | one link missing: algorithm from a string whose consumer is known but the variable was followed; wildcard import; config directive with an include not found; library version proven, use not seen |
| low | name-based only: SQL column names, unresolved receiver (`x.sign(...)`), KEX guessed from an SSH banner, unknown dialect |

- `low` never enters the plan. It becomes a question in the "tell us" list.
- Confidence speaks of *algorithm and place*. Doubt about `use` is expressed by
  `use: unknown`, doubt about size by `params: unresolved`. Never mixed.
- Scope `test` or `example` does not lower confidence; it hides the asset from
  the plan (visible with `--scope all`).
- Two independent sources (code + probe) raise `medium` to `high`; both listed.
- A contradiction (config says hybrid, probe says classical) produces
  `X-POSTURE-CONFLICT`, not a silent winner. The probe describes the endpoint,
  the file describes the intent.

## 3. What is a finding

| Group | Shown as | Examples |
|---|---|---|
| Quantum, read-later | to plan | RSA/DH/ECDH/XDH key exchange and encryption, hybrid switched off |
| Quantum, forge-later | to plan | RSA/ECDSA/EdDSA/DSA signatures, certificates, tokens |
| Broken today (07 group 1) | own group | RSA < 2048, DH < 2048, **DSA < 2048** (`1024`), curves < 224 bit, MD5/SHA-1 **in signatures**, DES/3DES, RC4, SSLv3/TLS 1.0/1.1 |
| Under official warning | own mark, `classical: warned` (01 §5, §8.9) | every standalone 256-bit curve: P-256, secp256k1, brainpool-256, X25519, Ed25519; worded "agencies advise 384-bit as a precaution", never "broken" |
| Inventory only | hidden by default, in the CBOM | AES, ChaCha20, SHA-2/3, HMAC, HKDF, password hashes, random |
| Migrated | "done" list | ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, hybrids, sntrup761 |

The curve is therefore a **required** parameter: an EC finding without a proven
curve is `params: unresolved` and asks for it. For an active hybrid
`X25519MLKEM768`, keep it **out** of the `classical-warned` action lane, **but**
attach the secondary informational badge `hybrid-classical-component: warned (X25519)`
noting that if `ML-KEM-768` ever fell, the fallback hedge is `X25519` — point
operators with strict BSI/ANSSI caution to `SecP384r1MLKEM1024` (`01 §8.2`, `CR-07`).

**MD5 and SHA-1 are not a finding when** the digest is not security relevant:

| Not a finding | Evidence accepted |
|---|---|
| checksum, ETag, cache key, shard key, deduplication, file name | digest flows into a name matching `etag|cache|checksum|cksum|dedup|shard|bucket|fingerprint_file|content_?hash|asset|revision`, or the result is truncated |
| library declares it | Python `usedforsecurity=False`; Git object ids; Subresource names |
| protocol fixed by others | `Content-MD5`, S3 multipart ETag, WebSocket `Sec-WebSocket-Accept` (SHA-1 by RFC 6455), UUIDv3/v5, TOTP/HOTP and other HMAC-SHA-1, PBKDF2-HMAC-SHA1 (inventory), DNSSEC NSEC3 |
| self-signature of a root certificate, OCSP certID, SKI/AKI | position in the structure |

They **are** one when used as the hash of a signature or certificate, as an
`X-WEAK-*` in TLS/SSH algorithm lists, or on a value named `password`, `token`,
`signature` (then `medium`). Everything between: one collapsed line "N uses of
MD5/SHA-1, purpose not known", never N findings.

`ssh-rsa` as a **key type** is not SHA-1; `ssh-rsa` in a **signature algorithm
list** (`HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`) is.

## 4. Inferring `use`

Applied in order; the first that fires decides, and the reason is stored.

| # | Evidence | use |
|---|---|---|
| U1 | user annotation (§12) or answer in `workspace.yaml` | as said |
| U2 | API states it: TLS/SSH config, JWT/JOSE signing, code-signing tool | `transport-kex` / `transport-auth` / `token` / `code-signing` |
| U3 | JOSE `alg` in RSA-OAEP*, RSA1_5, ECDH-ES* | `data-encryption` (JWE), even inside a "JWT" library |
| U4 | certificate EKU: serverAuth, clientAuth → `transport-auth`; codeSigning → `code-signing`; emailProtection → `document-signing`; CA → `transport-auth` with note "issues for others" | |
| U5 | RSA encrypt whose plaintext is a value generated as a symmetric key in the same function, followed by AES/ChaCha use | `data-encryption` (key wrap) |
| U6 | ECDH/XDH result goes to HKDF then AEAD and the ephemeral public key is stored or returned with the ciphertext (ECIES pattern) | `data-encryption` |
| U7 | ECDH/XDH with both halves on a socket/stream object in the same type | `transport-kex` |
| U8 | sign/verify near the exact library types for PDF, CAdES, XAdES, PAdES, S/MIME | `document-signing` |
| U9 | sign/verify in a file whose imports include an update/firmware/package library of the KB list, or in a release workflow | `code-signing` |
| U10 | SAML/WS-Security signature | `token` |
| – | otherwise | **unknown** |

**Must stay unknown** (each has a corpus case):
- key generation alone, key loading alone, a key file with no referrer;
- a generic wrapper (`func Sign(data []byte)`) with no caller in the file;
- identifiers as only evidence (`paymentKey`, `/tls/` in a path): a name adds a
  *suggestion* to the question, never a verdict;
- RSA key used for both encrypt and sign: two assets, one per role;
- library code whose callers are other people (community path): `use` = unknown
  with text "your users decide", recipe = offer a PQ option;
- KMS key without `KeyUsage`;
- WebAuthn/passkey, blockchain address, licence-key check: recognised by name,
  reported as signature/unknown with a specific question.

Symmetric, hash, random assets carry no clock: `use` is empty.

## 5. Code rules

Notation: `f(a, bits@1)` = argument at zero-based position 1; `k:x` keyword;
`{x}` member of an option object; `|` alternatives. Methods need the receiver's
binding (constructor seen, declared type, or typed parameter); without it the
rule yields `low`.

### 5.1 Go (go/ast) ✔ names against the Go 1.27.5 tree

| id | match |
|---|---|
| GO-RSA-GEN | `crypto/rsa.GenerateKey(_, bits@1)`, `GenerateMultiPrimeKey(_, n@1, bits@2)` |
| GO-RSA-ENC / DEC | `rsa.EncryptOAEP(h@0,_,pub@2)`, `EncryptOAEPWithOptions`, `EncryptPKCS1v15` / `DecryptOAEP`, `DecryptPKCS1v15`, `DecryptPKCS1v15SessionKey`, `(*rsa.PrivateKey).Decrypt` |
| GO-RSA-SIG / VER | `rsa.SignPKCS1v15(_, key@1, hash@2)`, `SignPSS`, `(*rsa.PrivateKey).Sign` / `VerifyPKCS1v15(pub@0, hash@1)`, `VerifyPSS` |
| GO-ECDSA-GEN / SIG / VER | `ecdsa.GenerateKey(curve@0)` / `Sign`, `SignASN1`, method `Sign` / `Verify`, `VerifyASN1` |
| GO-ED25519-GEN / SIG / VER | `ed25519.GenerateKey`, `NewKeyFromSeed` / `Sign` / `Verify`, `VerifyWithOptions` |
| GO-ECDH-GEN / KEX | `ecdh.P256|P384|P521|X25519().GenerateKey` / `(*ecdh.PrivateKey).ECDH`; `x/crypto/curve25519.X25519|ScalarMult`; `elliptic.GenerateKey` + `ScalarMult` |
| GO-DSA-GEN / SIG / VER | `crypto/dsa.GenerateParameters(_,_,size@2)`, `GenerateKey`, `Sign`, `Verify` |
| GO-NACL-ENC | `x/crypto/nacl/box.Seal|Open|SealAnonymous|OpenAnonymous|Precompute` (X25519) |
| GO-HPKE-ENC | `crypto/hpke.DHKEM(curve@0)` classical; `MLKEM768X25519`, `MLKEM768P256`, `MLKEM1024P384`, `MLKEM768`, `MLKEM1024` → GO-MLKEM-PQC |
| GO-X509-CERT | `x509.CreateCertificate(_, tmpl@1, parent@2, pub@3, priv@4)`; `{SignatureAlgorithm}` |
| GO-KEY-LOAD | `x509.ParsePKCS1PrivateKey|ParseECPrivateKey|ParsePKCS8PrivateKey`, `tls.LoadX509KeyPair`, `tls.X509KeyPair`, `ssh.ParsePrivateKey*` |
| GO-JWT-TOK | `golang-jwt/jwt` (v3-v5): `NewWithClaims(method@0)`, `SigningMethodRS*|PS*|ES*|EdDSA`, `WithValidMethods`; `go-jose`: `jose.SigningKey{Algorithm}`, `ParseSigned(_, algs@1)`; `lestrrat-go/jwx`: `jwa.RS256` (v2 constant) or `jwa.RS256()` (v3) |
| GO-JWE-ENC | `jose.Recipient{Algorithm: RSA_OAEP*|RSA1_5|ECDH_ES*}`, `NewEncrypter(_, rcpt@1)` |
| GO-SAML-TOK | `crewjam/saml`, `russellhaering/goxmldsig`: `SetSignatureMethod`, `{SignatureMethod}` |
| GO-PGP-ENC / SIG | `x/crypto/openpgp`, `ProtonMail/go-crypto/openpgp`: `Encrypt`, `Sign*`, `NewEntity` with `packet.Config{RSABits, Algorithm}` |
| GO-AGE-ENC | `age.GenerateX25519Identity`, `ParseX25519Recipient`; `GenerateHybridIdentity`, `ParseHybridRecipient` → PQC ✔ |
| GO-TLS-GROUPS-OFF | `tls.Config{CurvePreferences}` non-empty without 4588/4587/4589/`MLKEM1024` |
| GO-TLS-GROUPS-ON | same, with one of them; order is ignored since Go sorts by its own preference ✔ |
| GO-TLS-MAX12 | `{MaxVersion: VersionTLS12}` or lower: hybrid impossible |
| GO-TLS-OLD-WEAK | `{MinVersion}` below TLS 1.2 |
| GO-TLS-RSAKT | `{CipherSuites}` containing `TLS_RSA_WITH_*`: RSA key transport, no forward secrecy |
| GO-TLS-GODEBUG | `tlsmlkem=0` or `tlssecpmlkem=0` in `//go:debug`, `go.mod` `godebug`, env in Docker/K8s/CI; **or** main module's `go` line < 1.24, because GODEBUG defaults follow that line, not the toolchain ✔ measured, §9.1 |
| GO-SSH-KEX | `ssh.Config{KeyExchanges}` without `mlkem768x25519-sha256`; without the field: default by x/crypto version |
| GO-MLKEM-PQC | `crypto/mlkem.*`, `filippo.io/mlkem768`, `cloudflare/circl/kem/{mlkem,hybrid,xwing}` |
| GO-MLDSA-PQC | `crypto/mldsa.*`, `x509.MLDSA44|65|87`, `tls.MLDSA44|65|87`, `circl/sign/{mldsa,slhdsa}` |
| GO-KMS-GEN | aws-sdk `kms.CreateKeyInput{KeySpec, KeyUsage}`; `cloud.google.com/go/kms` `CryptoKeyVersion_RSA_*|EC_*` |

`crypto.Signer` / `crypto.Decrypter` through an interface gives signature or
encryption with algorithm unknown, `medium`. `CGO`: files with `import "C"` are
also scanned with the C rules on the preamble.

### 5.2 Python

| id | match |
|---|---|
| PY-RSA-GEN | `cryptography…asymmetric.rsa.generate_private_key(k:key_size@1)`; `Crypto|Cryptodome.PublicKey.RSA.generate(bits@0)`; `rsa.newkeys(nbits@0)`; pyOpenSSL `PKey.generate_key(TYPE_RSA@0, bits@1)`; `M2Crypto.RSA.gen_key(bits@0)`; `paramiko.RSAKey.generate(bits@0)` |
| PY-RSA-ENC / DEC | `<RSAPublicKey>.encrypt(_, padding@1)`, `<RSAPrivateKey>.decrypt`; `Crypto.Cipher.PKCS1_OAEP.new`, `PKCS1_v1_5.new`; `rsa.encrypt`, `rsa.decrypt` |
| PY-RSA-SIG / VER | `<RSAPrivateKey>.sign(_, padding@1, hash@2)`, `.verify(_, _, padding@2, hash@3)`; `Crypto.Signature.pkcs1_15.new|pss.new`; `rsa.sign(_,_,hash@2)` |
| PY-ECDSA-GEN / SIG / VER | `ec.generate_private_key(curve@0)`; `.sign(_, ec.ECDSA(hash))`; `ecdsa.SigningKey.generate(k:curve)`; `Crypto.PublicKey.ECC.generate(k:curve)`, `Crypto.Signature.DSS.new` |
| PY-ECDH-KEX | `.exchange(ec.ECDH(), _)`; `X25519PrivateKey.generate`, `.exchange`; `X448*`; `Crypto.Protocol.DH.key_agreement` |
| PY-DH-GEN / KEX | `dh.generate_parameters(k:generator, k:key_size)`, `DHPrivateKey.exchange` |
| PY-ED25519-GEN / SIG / VER | `Ed25519PrivateKey`, `Ed448PrivateKey`; `nacl.signing.SigningKey`, `VerifyKey`; `Crypto.Signature.eddsa` |
| PY-DSA-GEN / SIG | `asymmetric.dsa.generate_private_key`; `Crypto.PublicKey.DSA.generate` |
| PY-NACL-ENC | `nacl.public.Box`, `SealedBox`, `PrivateKey.generate` |
| PY-HPKE-ENC | `cryptography` ≥ 47 `hpke.Suite(KEM…)`: classical or PQC by KEM member ✔ |
| PY-KEY-LOAD | `serialization.load_pem_private_key|load_der_private_key|load_ssh_private_key`, `pkcs12.load_key_and_certificates`; `RSA.import_key`; `paramiko.*Key.from_private_key_file` |
| PY-X509-CERT | `x509.CertificateBuilder().sign(key@0, hash@1)`; `CertificateSigningRequestBuilder` |
| PY-JWT-TOK | PyJWT `jwt.encode(_, _, k:algorithm@2)` (default HS256: no finding), `jwt.decode(…, k:algorithms@2)`; python-jose `jose.jwt.*`; `authlib` header `{'alg'}`; `joserfc` |
| PY-JWE-ENC | python-jose/authlib/jwcrypto `alg` in RSA-OAEP*, RSA1_5, ECDH-ES* |
| PY-SAML-TOK | `signxml.XMLSigner(k:signature_algorithm)`; python3-saml `signatureAlgorithm` setting; pysaml2 `signing_algorithm` |
| PY-TLS-GROUPS-OFF | `SSLContext.set_ecdh_curve(name@0)` (one curve only: hybrid gone); `set_groups(list@0)` (3.15+) ✔ without a PQ group |
| PY-TLS-GROUPS-ON | `set_groups` with a PQ group |
| PY-TLS-MAX12 / OLD-WEAK | `maximum_version = TLSv1_2`; `minimum_version` < 1.2, `PROTOCOL_TLSv1*`, `PROTOCOL_SSLv3` |
| PY-SSH-KEX | `paramiko.Transport`, `disabled_algorithms`, `_preferred_kex`; default by version |
| PY-MLKEM-PQC / PY-MLDSA-PQC | `cryptography…asymmetric.mlkem|mldsa` (module 47.0; with OpenSSL ≥ 3.5 from 48.0) ✔; `oqs.KeyEncapsulation(name@0)`, `oqs.Signature(name@0)` |
| PY-HASH-WEAK | `hashlib.md5|sha1|new('md5'@0)` → §3 purpose test |
| PY-3DES-WEAK | `TripleDES`, `Crypto.Cipher.DES3|DES|ARC4` |

`cryptography.fernet` is AES + HMAC: no finding. `rsa` and `jose` are also
common variable names: only an import binds them.

### 5.3 JavaScript / TypeScript

| id | match |
|---|---|
| JS-RSA-GEN | `crypto.generateKeyPair|generateKeyPairSync('rsa'|'rsa-pss'@0, {modulusLength}@1)`; `subtle.generateKey({name:'RSA-OAEP'|'RSASSA-PKCS1-v1_5'|'RSA-PSS', modulusLength}@0)`; `forge.pki.rsa.generateKeyPair({bits}|bits@0)`; `new NodeRSA({b}@0)`; jsrsasign `KEYUTIL.generateKeypair('RSA'@0, bits@1)` |
| JS-RSA-ENC / DEC | `crypto.publicEncrypt`, `privateDecrypt`; `subtle.encrypt|decrypt|wrapKey|unwrapKey` with `RSA-OAEP`; forge `publicKey.encrypt`; `NodeRSA#encrypt` |
| JS-SIG / JS-VER | `crypto.createSign(alg@0)`, `crypto.sign(alg@0,_,key@2)`; `createVerify`, `crypto.verify`; `privateEncrypt`/`publicDecrypt` (raw RSA signature); `subtle.sign|verify(alg@0)`. The hash string (`RSA-SHA256`) proves only the hash; the key decides RSA or EC |
| JS-EC-GEN | `generateKeyPair('ec', {namedCurve})`, `('ed25519'|'ed448'|'dsa')`; `new (require('elliptic').ec)(curve@0)`; `@noble/curves/*`, `@noble/secp256k1`, `@noble/ed25519` |
| JS-ECDH-KEX | `createECDH(curve@0)`, `crypto.diffieHellman`, `generateKeyPair('x25519'|'x448'|'dh')`; `subtle.deriveKey|deriveBits({name:'ECDH'|'X25519'}@0)`; elliptic `.derive`; `createDiffieHellman(primeLen@0)`, `getDiffieHellman(name@0)` |
| JS-NACL-ENC / SIG | `tweetnacl` `nacl.box*` / `nacl.sign*`; `libsodium-wrappers` `crypto_box*`, `crypto_kx*` / `crypto_sign*` |
| JS-JWT-TOK | `jsonwebtoken.sign(_,_,{algorithm}@2)` (default HS256: no finding), `.verify(_,_,{algorithms}@2)`; `jose` `new SignJWT().setProtectedHeader({alg})`, `generateKeyPair(alg@0)`, `importPKCS8(_, alg@1)`, `importSPKI`, `importX509`; `express-jwt`, `passport-jwt`, `@nestjs/jwt`, `fast-jwt`, `koa-jwt` options |
| JS-JWE-ENC | `jose` `EncryptJWT`, `CompactEncrypt`, `GeneralEncrypt` with `alg` |
| JS-SAML-TOK | `xml-crypto` `signatureAlgorithm`; `@node-saml/*`, `passport-saml`, `samlify` options |
| JS-PGP-ENC | `openpgp.generateKey({type, curve, rsaBits})`, `encrypt`, `sign` |
| JS-TLS-GROUPS-OFF | option `{ecdhCurve}` or `tls.DEFAULT_ECDH_CURVE =` set to a list without a PQ group; default is `auto` ✔ |
| JS-TLS-MAX12 / OLD-WEAK | `{maxVersion:'TLSv1.2'}`, `{secureProtocol:'TLSv1_2_method'}`, `--tls-max-v1.2` / `{minVersion:'TLSv1'}`, `--tls-min-v1.0` |
| JS-SSH-KEX | `ssh2` `{algorithms:{kex}}`; default by version |
| JS-MLKEM-PQC / JS-MLDSA-PQC | `generateKeyPair('ml-kem-*'|'ml-dsa-*'|'slh-dsa-*')`, `crypto.encapsulate`; `@noble/post-quantum`, `mlkem`; `jose` alg `ML-DSA-44|65|87` ✔ |
| JS-HASH-WEAK / JS-3DES-WEAK | `createHash('md5'|'sha1')`, `crypto-js` `MD5|SHA1|TripleDES|RC4`; `createCipheriv('des-ede3*'|'rc4')` |

`import x from 'node:crypto'`, `require('crypto')`, destructuring, dynamic
`import()` with a literal, and `globalThis.crypto.subtle` all resolve. A local
object called `crypto` does not.

### 5.4 Java / Kotlin

| id | match |
|---|---|
| JV-RSA-GEN | `KeyPairGenerator.getInstance("RSA"@0)` + `.initialize(bits@0)`; `RSAKeyGenParameterSpec(bits@0)`; Nimbus `new RSAKeyGenerator(bits@0)`; BC `RSAKeyPairGenerator` + `RSAKeyGenerationParameters(_,_,bits@2)`; Android `KeyGenParameterSpec` + `KEY_ALGORITHM_RSA` |
| JV-EC-GEN | `getInstance("EC"|"ECDSA"|"Ed25519"|"EdDSA"|"X25519"|"XDH"|"DSA"|"DH")` + `ECGenParameterSpec(name@0)`. `"EC"` alone fits ECDH and ECDSA: `use` unknown, kind from the later consumer |
| JV-RSA-ENC | `Cipher.getInstance("RSA…"@0)`; transformation string split at `/`; `WRAP_MODE` → U5; BC `RSAEngine`, `OAEPEncoding` |
| JV-SIG | `Signature.getInstance("<hash>with<alg>"@0)`; `initSign` → SIG, `initVerify` → VER; BC `ECDSASigner`, `Ed25519Signer`, `RSADigestSigner`, `JcaContentSignerBuilder(alg@0)` |
| JV-ECDH-KEX | `KeyAgreement.getInstance("ECDH"|"DH"|"X25519"|"XDH"@0)`; BC `ECDHBasicAgreement`, `X25519Agreement`, `IESEngine` (ENC) |
| JV-KEY-LOAD | `KeyFactory.getInstance`, `KeyStore.getInstance(type@0)`, BC `PEMParser` |
| JV-JWT-TOK | jjwt `SignatureAlgorithm.RS256` (≤0.11), `Jwts.SIG.RS256` (0.12+); auth0 `Algorithm.RSA256|ECDSA256`; Nimbus `JWSAlgorithm.*`; jose4j `AlgorithmIdentifiers.*`; Spring `NimbusJwtDecoder…jwsAlgorithm`, `SignatureAlgorithm` |
| JV-JWE-ENC | jjwt `Jwts.KEY.RSA_OAEP*|ECDH_ES*`; Nimbus `JWEAlgorithm.*`; jose4j `KeyManagementAlgorithmIdentifiers.*` |
| JV-SAML-TOK | OpenSAML `SignatureConstants.ALGO_ID_SIGNATURE_*`; `XMLSignatureFactory.newSignatureMethod(uri@0)`; XML algorithm URIs |
| JV-TINK-* | Tink key template names: `ECIES_*`, `DHKEM_*` (ENC), `ECDSA_*`, `ED25519*`, `RSA_SSA_*` (SIG), `ML_DSA*` (PQC) |
| JV-TLS-GROUPS-OFF / ON | `SSLParameters.setNamedGroups(arr@0)`; `System.setProperty("jdk.tls.namedGroups", v)`; `-Djdk.tls.namedGroups=` in scripts, Docker, K8s, `JAVA_TOOL_OPTIONS` ✔ |
| JV-TLS-MAX12 / OLD-WEAK | `setProtocols`, `setEnabledProtocols`, `SSLContext.getInstance("TLSv1"…)`, `https.protocols`, OkHttp `ConnectionSpec` |
| JV-MLKEM-PQC / JV-MLDSA-PQC | `KEM.getInstance("ML-KEM*")`, `KeyPairGenerator`/`Signature.getInstance("ML-DSA*")`; BC `org.bouncycastle.pqc.*`, `MLKEM*`, `MLDSA*`, `SLHDSA*` |
| JV-HASH-WEAK / JV-3DES-WEAK | `MessageDigest.getInstance("MD5"|"SHA-1")`; `Cipher.getInstance("DESede…"|"RC4"|"ARCFOUR"|"DES…")` |

JCA algorithm strings are case-insensitive and have aliases (`1.2.840.113549.1.1.1`).
Kotlin uses the same table through Java names plus `import … as`.
`SSLContext.getInstance("TLS")` is not a version pin.

### 5.5 C#

| id | match (namespace `System.Security.Cryptography` unless said) |
|---|---|
| CS-RSA-GEN | `RSA.Create(bits@0)`, `new RSACryptoServiceProvider(bits@0)`, `new RSACng(bits@0)` |
| CS-RSA-ENC / DEC | `.Encrypt(_, RSAEncryptionPadding@1 | bool)`, `.Decrypt`; `RSAOAEPKeyExchangeFormatter` |
| CS-RSA-SIG / VER | `.SignData|SignHash(_, hash@1, pad@2)`, `.VerifyData|VerifyHash` |
| CS-ECDSA-* | `ECDsa.Create(ECCurve.NamedCurves.x@0)`, `ECDsaCng`, `.SignData`, `.VerifyData` |
| CS-ECDH-KEX | `ECDiffieHellman.Create`, `DeriveKeyMaterial`, `DeriveKeyFromHash|Hmac`, `DeriveRawSecretAgreement` |
| CS-DSA-* | `DSA.Create`, `DSACryptoServiceProvider` |
| CS-X509-CERT | `new CertificateRequest(_, key@1, hash@2)`, `CreateSelfSigned`; `X509Certificate2` with a private-key flag → LOAD |
| CS-JWT-TOK / CS-JWE-ENC | `new SigningCredentials(_, alg@1)`, `SecurityAlgorithms.Rsa*|Ecdsa*`, `ValidAlgorithms` / `new EncryptingCredentials(_, alg@1, _)` |
| CS-SAML-TOK | `SignedXml.SignatureMethod`, `SignedInfo`; ITfoxtec, Sustainsys options |
| CS-CMS-SIG / ENC | `Pkcs.SignedCms.ComputeSignature`, `EnvelopedCms.Encrypt` |
| CS-TLS-MAX12 / OLD-WEAK | `SslProtocols.Tls12` alone, `SecurityProtocolType.*`, Kestrel `SslProtocols`. `None` = OS decides |
| CS-TLS-DEFAULT | `SslStream`/Kestrel: group choice is the OS's: OpenSSL on Linux, Schannel on Windows, where the hybrid group ships **off** and must be enabled by policy or `Enable-TlsEccCurve` ✔ |
| CS-MLKEM-PQC / CS-MLDSA-PQC | `MLKem.*`, `MLDsa.*`, `SlhDsa.*`, `CompositeMLDsa.*` (.NET 10) ✔; BouncyCastle C# `Pqc.*` |
| CS-HASH-WEAK / CS-3DES-WEAK | `MD5.Create|HashData`, `SHA1.*`; `TripleDES`, `DES`, `RC2` |

`HashAlgorithmName.SHA1` as argument of a sign call → `CS-SIG-SHA1-WEAK`.

### 5.6 C / C++

| id | match |
|---|---|
| C-RSA-GEN | `RSA_generate_key_ex(_, bits@1)`, `RSA_generate_key(bits@0)`, `EVP_RSA_gen(bits@0)`, `EVP_PKEY_CTX_set_rsa_keygen_bits(_, bits@1)`, `EVP_PKEY_Q_keygen(_,_,"RSA"@2, bits@3)`; `mbedtls_rsa_gen_key(_,_,_,bits@3)`; wolfSSL `wc_MakeRsaKey(_, bits@1)`; PSA `PSA_KEY_TYPE_RSA_KEY_PAIR` + `psa_set_key_bits(_, bits@1)`; Crypto++ `GenerateRandomWithKeySize(_, bits@1)`; Botan `RSA_PrivateKey(_, bits@1)` |
| C-PKEY-GEN | `EVP_PKEY_CTX_new_id(EVP_PKEY_x@0)`, `EVP_PKEY_CTX_new_from_name(_, "x"@1)`, `EVP_PKEY_keygen`; Windows `BCryptOpenAlgorithmProvider(_, BCRYPT_x_ALGORITHM@1)`, `NCryptCreatePersistedKey(_,_,alg@2)`; Apple `SecKeyCreateRandomKey` + `kSecAttrKeyTypeRSA|ECSECPrimeRandom` |
| C-RSA-ENC / DEC | `RSA_public_encrypt`, `RSA_private_decrypt`, `EVP_PKEY_encrypt|decrypt`, `EVP_SealInit`; `mbedtls_rsa_*_encrypt`; `wc_RsaPublicEncrypt*`; `gcry_pk_encrypt` |
| C-SIG / C-VER | `EVP_DigestSign*`, `EVP_DigestVerify*` (algorithm from key: link or unresolved), `RSA_sign(type@0)`, `ECDSA_sign`, `ECDSA_do_sign`, `ED25519_sign`; `mbedtls_pk_sign`, `mbedtls_ecdsa_*`; `wc_ecc_sign_hash`, `wc_RsaSSL_Sign`; `gcry_pk_sign`; libsodium `crypto_sign*` |
| C-EC-GEN | `EC_KEY_new_by_curve_name(NID@0)`, `EVP_EC_gen(name@0)`; `wc_ecc_make_key` |
| C-ECDH-KEX | `ECDH_compute_key`, `EVP_PKEY_derive`, `X25519`; `mbedtls_ecdh_*`; `wc_ecc_shared_secret`; libsodium `crypto_scalarmult*`, `crypto_kx*` |
| C-DH-GEN / KEX | `DH_generate_parameters_ex(_, bits@1)`, `DH_get_2048_256`, `DH_compute_key` |
| C-SODIUM-ENC | `crypto_box*`, `crypto_box_seal` |
| C-TLS-GROUPS-OFF / ON | `SSL_CTX_set1_groups_list|set1_curves_list(_, list@1)` and `SSL_` forms, `SSL_CTX_set1_groups(_, nids@1)`, `SSL_CTX_set_tmp_ecdh`; `mbedtls_ssl_conf_groups|curves`; `wolfSSL_CTX_UseSupportedCurve(_, grp@1)`; `gnutls_priority_set_direct(_, str@1)`; `CURLOPT_SSL_EC_CURVES` |
| C-TLS-MAX12 / OLD-WEAK | `SSL_CTX_set_max_proto_version(_, v@1)`, `TLSv1_2_method` / `set_min_proto_version`, `TLSv1_method`, `SSLv3_method` |
| C-TLS-RSAKT | cipher string with `kRSA`, `RSA+AES`, `AES128-SHA`, `AES256-GCM-SHA384`… and max version 1.2 or unset |
| C-SSH-KEX | libssh `ssh_options_set(_, SSH_OPTIONS_KEY_EXCHANGE@1, list@2)`; libssh2 `libssh2_session_method_pref` |
| C-MLKEM-PQC / C-MLDSA-PQC | `EVP_PKEY_encapsulate|decapsulate`, `EVP_PKEY_Q_keygen(…,"ML-KEM-768"|"X25519MLKEM768"|"ML-DSA-65"…)`; `OQS_KEM_new(name@0)`, `OQS_SIG_new(name@0)`; `wc_MlKem*`, `wc_dilithium_*`; AWS-LC/BoringSSL `EVP_PKEY_KEM`, `MLKEM768_*`, `MLDSA65_*` |
| C-HASH-WEAK / C-3DES-WEAK | `MD5(`, `SHA1(`, `EVP_md5`, `EVP_sha1`; `EVP_des_ede3_*`, `EVP_rc4` |

Needs the matching `#include` (or, for headers in the project's own wrapper, one
level of quoted include). A function *definition* with one of these names in the
scanned tree means the tree is the library itself: scope `vendor`, one library
asset (`C-VENDORED-LIB`), no per-call findings.

### 5.7 Rust

| id | match |
|---|---|
| RS-RSA-GEN | `rsa::RsaPrivateKey::new(_, bits@1)`; `openssl::rsa::Rsa::generate(bits@0)`; `aws_lc_rs::rsa::KeyPair::generate(size@0)` |
| RS-RSA-ENC / SIG | `RsaPublicKey::encrypt(_, Oaep|Pkcs1v15Encrypt@1)`; `rsa::pkcs1v15::SigningKey`, `rsa::pss::SigningKey`; `ring|aws_lc_rs::signature::RsaKeyPair`, `RSA_PKCS1_*`, `RSA_PSS_*` |
| RS-EC-GEN / SIG | `p256|p384|k256::ecdsa::SigningKey`, `ring::signature::EcdsaKeyPair`, `ECDSA_P256_*`; `openssl::ec::EcKey::generate`; `openssl::sign::Signer|Verifier` |
| RS-ED25519-SIG | `ed25519_dalek::SigningKey|VerifyingKey`, `ring::signature::Ed25519KeyPair` |
| RS-ECDH-KEX | `x25519_dalek::{EphemeralSecret,StaticSecret,ReusableSecret}`, `p256::ecdh::*`, `ring|aws_lc_rs::agreement::*`, `openssl::derive::Deriver` |
| RS-NACL-ENC | `crypto_box::*`, `sodiumoxide|dryoc` box; `hpke` crate by KEM type; `ecies` |
| RS-JWT-TOK | `jsonwebtoken::Algorithm::RS256…`, `Header::new(alg@0)`, `Validation::new(alg@0)`, `EncodingKey::from_rsa_pem|from_ec_pem|from_ed_pem`; `josekit`, `jwt-simple` key types |
| RS-TLS-GROUPS-OFF / ON | `rustls::crypto::CryptoProvider{kx_groups}`; feature set in Cargo: `default-features=false` drops `prefer-post-quantum`; `ring` provider has no ML-KEM; `openssl::ssl::SslContextBuilder::set_groups_list|set_curves_list(list@0)` |
| RS-SSH-KEX | `russh` `Preferred{kex}` |
| RS-MLKEM-PQC / RS-MLDSA-PQC | crates `ml-kem`, `ml-dsa`, `slh-dsa`, `pqcrypto-*`, `oqs`; `aws_lc_rs::kem::ML_KEM_*`, `rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768` |
| RS-HASH-WEAK / 3DES-WEAK | crates `md5`, `md-5`, `sha1`; `des::TdesEde3`, `rc4` |

### 5.8 PHP

| id | match |
|---|---|
| PHP-PKEY-GEN | `openssl_pkey_new(['private_key_type','private_key_bits','curve_name']@0)`; phpseclib `RSA::createKey(bits@0)`, `EC::createKey(curve@0)`, `DSA::createKey` |
| PHP-RSA-ENC / DEC | `openssl_public_encrypt`, `openssl_private_decrypt`, `openssl_seal`, `openssl_open`; phpseclib `->encrypt` |
| PHP-SIG / VER | `openssl_sign(_,_,key@2, alg@3)`, `openssl_verify(_,_,_, alg@3)`. **Missing argument 3 = SHA-1** → `PHP-SIG-SHA1-WEAK`; `openssl_private_encrypt` (raw signature) |
| PHP-ECDH-KEX | `openssl_pkey_derive`, `openssl_dh_compute_key`; `sodium_crypto_kx_*`, `sodium_crypto_scalarmult` |
| PHP-SODIUM-ENC / SIG | `sodium_crypto_box*` / `sodium_crypto_sign*`; `ParagonIE_Sodium_*` |
| PHP-JWT-TOK | firebase `JWT::encode(_,_,alg@2)`, `new Key(_, alg@1)`; lcobucci `Signer\Rsa\Sha256`, `Signer\Ecdsa\*`; web-token `RS256` classes |
| PHP-SAML-TOK | `XMLSecurityKey::RSA_*`; onelogin/simplesaml `signatureAlgorithm`, `signature.algorithm` |
| PHP-TLS-* | stream context `ssl` → `crypto_method`, `ciphers`, `ecdh_curve`; `CURLOPT_SSLVERSION`, `CURLOPT_SSL_EC_CURVES` |
| PHP-HASH-WEAK | `md5`, `sha1`, `hash('md5'@0)` → §3; the commonest false alarm in PHP |

### 5.9 Ruby

| id | match |
|---|---|
| RB-RSA-GEN | `OpenSSL::PKey::RSA.new|generate(bits@0)` (`new` with a String is LOAD), `OpenSSL::PKey.generate_key("RSA"@0)` |
| RB-RSA-ENC / DEC | `#public_encrypt`, `#private_decrypt`, `PKey#encrypt` |
| RB-SIG / VER | `#sign(digest@0)`, `#sign_pss`, `#dsa_sign_asn1` / `#verify*` |
| RB-EC-GEN / RB-ECDH-KEX | `OpenSSL::PKey::EC.generate(curve@0)` / `#dh_compute_key`, `#derive`; `OpenSSL::PKey::DH` |
| RB-NACL-ENC / SIG | `RbNaCl::Box`, `SimpleBox`, `SealedBox` / `RbNaCl::SigningKey`; `ed25519`, `x25519` gems |
| RB-JWT-TOK / JWE-ENC | `JWT.encode(_,_,alg@2)`, `JWT.decode(…, algorithm:|algorithms:)`; `json-jwt` `.sign(_, :RS256@1)` / `JWE.encrypt` |
| RB-SAML-TOK | ruby-saml `settings.security[:signature_method]`; `XMLSecurity::Document::RSA_*` |
| RB-TLS-GROUPS-OFF / ON | `SSLContext#ecdh_curves=`, `#groups=`; `min_version=`, `max_version=`, `ssl_version=` |
| RB-SSH-KEX | `Net::SSH.start(…, kex:)` |
| RB-MLKEM-PQC | `OpenSSL::PKey#encapsulate|decapsulate` (gem 4.1) ✔, `generate_key("ML-DSA-65")` |
| RB-HASH-WEAK | `Digest::MD5|SHA1`, `OpenSSL::Digest.new('SHA1')` → §3 |

### 5.10 Algorithm strings (shared table `ALG-*`)

Used only where a rule names the argument, header field or XML attribute.

| Family | Strings |
|---|---|
| JWS classical | `RS256/384/512 PS256/384/512 ES256/384/512 ES256K EdDSA Ed25519 Ed448` |
| JWS PQC | `ML-DSA-44 ML-DSA-65 ML-DSA-87`, key type `AKP` (RFC 9964, May 2026 ✔); composites from drafts: recognised, "draft" |
| JWS symmetric | `HS256/384/512`: no finding. `none`: `X-JWT-NONE`, broken today |
| JWE classical | `RSA1_5 RSA-OAEP RSA-OAEP-256/384/512 ECDH-ES ECDH-ES+A128KW/A192KW/A256KW` |
| JWE symmetric | `dir A*KW A*GCMKW PBES2-*`: no finding |
| XML-DSig | `…/xmldsig#rsa-sha1` (weak), `…/xmldsig-more#rsa-sha256`, `#ecdsa-sha256`, `…/xmlenc#rsa-oaep-mgf1p`, `#rsa-1_5` |
| COSE | `-7 -35 -36 -8 -257…-259 -37…-39`; ML-DSA `-48 -49 -50` |
| TLS groups | classical `X25519 x25519 P-256 prime256v1 secp256r1 secp384r1 P-384 secp521r1 X448 ffdhe*`; hybrid `X25519MLKEM768`(4588) `SecP256r1MLKEM768`(4587) `SecP384r1MLKEM1024`(4589) (RFC 10024 ✔), `curveSM2MLKEM768`; pure `MLKEM512/768/1024` (512-514); old drafts `X25519Kyber768Draft00`(25497), `p256_kyber768`: *not* counted as migrated |
| SSH KEX | see §9.3 |

Jose libraries differ in support, so a recipe checks the library: `jose` (npm)
6.3.1 contains ML-DSA; PyJWT 2.15.1 and golang-jwt 5.4.0 do not ✔.

## 6. Dependencies

Rule `DEP-<ECO>-<CLASS>`. A dependency proves a library is **present**, not
used: kind `library`, confidence `high` for the version from a lock file,
`medium` for a range from a manifest. It becomes a to-do only together with a
usage fact, or when it decides the TLS posture (class T).

| Class | Meaning | Asset |
|---|---|---|
| T | provides the TLS/SSH stack; version decides hybrid on/off | library + posture |
| C | general crypto library, classical API | library (inventory) |
| J | JOSE/JWT/SAML | library; needs PQ algorithm support later |
| P | PQC library | pqc (pre-standard ones flagged `P-DRAFT`: Kyber/Dilithium round 3 is not ML-KEM/ML-DSA) |
| W | abandoned or itself weak | library, classical `weak`, KB cites the advisory |

### 6.1 Formats

| Ecosystem | Lock (preferred) | Manifest | Trap |
|---|---|---|---|
| npm | `package-lock.json` v1/v2/v3, `npm-shrinkwrap.json` | `package.json` | v1 nests in `dependencies`, v2/v3 in `packages`; aliases `npm:x@y`; `dev`, `peer`, `optional` flags; workspaces |
| yarn | `yarn.lock` v1 and Berry (YAML) | | two different grammars |
| pnpm | `pnpm-lock.yaml` | `pnpm-workspace.yaml` catalogs | key syntax changed between lockfile versions |
| bun | `bun.lock` (JSONC) | | binary `bun.lockb`: skipped, recorded |
| Python | `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pylock.toml`, hashed `requirements.txt` | `pyproject.toml`, `requirements*.in`, `setup.cfg`, `environment.yml` | names normalised (PEP 503); markers; `-r` includes; `setup.py` read as Python source, never run |
| Go | `go.mod` (its `require` list is the full build list since 1.17), `vendor/modules.txt` | `go.work` | `go.sum` lists versions that are *not* built: never used as proof; `replace`; `toolchain` and `go` lines feed GO-TLS-GODEBUG |
| Cargo | `Cargo.lock` | `Cargo.toml` with features, workspace inheritance | features decide rustls posture |
| Maven | – | `pom.xml` | `${property}`, `dependencyManagement`, BOM import and parents outside the repo → version unknown, said so |
| Gradle | `gradle.lockfile` | `build.gradle(.kts)`, `libs.versions.toml` | scripts are programs: only literal coordinates and catalogs are read |
| NuGet | `packages.lock.json` | `*.csproj`, `Directory.Packages.props`, `packages.config` | central versions; `TargetFramework` gives the .NET version |
| Composer | `composer.lock` | `composer.json` (`ext-openssl`, `ext-sodium`) | |
| Bundler | `Gemfile.lock` | `Gemfile`, `*.gemspec` | |
| C/C++ | `conan.lock`, `vcpkg.json`, `.gitmodules` | `CMakeLists.txt` `find_package(OpenSSL x)`, `meson.build`, `configure.ac` | version is a minimum, not what is linked |
| OS | – | Dockerfile/Containerfile, `cloud-init`, Ansible | §6.3 |

Transitive facts name the path (`express-jwt → jsonwebtoken → jws`), so the user
sees whom to ask.

### 6.2 Version gates (KB table `posture`)

`off` = hybrid not available; `opt` = must be switched on; `on` = in the default
offer. TLS 1.3 is a precondition everywhere.

| Component | off | opt | on | Note |
|---|---|---|---|---|
| OpenSSL | < 3.5 | 3.0-3.4 with oqs-provider (experimental) | ≥ 3.5.0 | default list `?*X25519MLKEM768 / ?*X25519:?secp256r1 / …` ✔. 3.5.0-3.5.5 and 3.6.0-3.6.1: the keyword `DEFAULT` in a list loses the preference tiers, so a client with only an X25519 share stays classical (CVE-2026-2673) ✔ → `CFG-OSSL-DEFAULT-BUG` |
| Go toolchain + `go` line | < 1.24 (1.23 had a draft) | | ≥ 1.24 X25519MLKEM768; ≥ 1.26 also SecP256r1/SecP384r1; `MLKEM1024` opt-in from 1.27 ✔ | |
| Node.js | 20 (OpenSSL 3.0) | | 22 and 24 in current patch releases carry OpenSSL 3.5 ✔ (22.22, 22.24, 24.13 observed) | early 22.x differ: patch release needed, else `unknown`; distro builds link the system library |
| Python `ssl` | | | follows the linked OpenSSL | image or OS decides; `cryptography` wheels carry their own (46: 3.5, 47: 4.0) ✔ but `ssl` does not use it. Python 3.14.10 (OpenSSL 3.5.10) defaults to `hybrid-preferred` but lacks `set_groups`, and `set_ecdh_curve('X25519MLKEM768')` raises `ValueError` (`lab-measured`, 2026-12-26) |
| JDK | 21 and older for TLS (21.0.13 has ML-KEM the algorithm, not the TLS group ✔ local test) | | 27 (JEP 527) ✔ | 25: hybrid TLS announced for the October 2026 update, check the KB; 17/21 announced for 2027 ✔ |
| .NET | | Windows: group must be enabled ✔ | Linux with OpenSSL ≥ 3.5 | |
| rustls | `ring` provider | < 0.23.27 with `prefer-post-quantum` | ≥ 0.23.27 default features (aws-lc-rs) ✔ | |
| BoringSSL/AWS-LC, GnuTLS, wolfSSL, mbedTLS, NSS, LibreSSL | per KB row; none = `unknown`, never "off" | | | |
| x/crypto/ssh | | | `mlkem768x25519-sha256` first when built with Go ≥ 1.24 ✔ | |
| OpenSSH | < 9.0 (8.5-8.9: opt) | | ≥ 9.0 sntrup761, ≥ 9.9 has mlkem768, ≥ 10.0 prefers it ✔ | |

### 6.3 Images and OS packages

`DOCKER-BASE`: resolve `FROM` (build args with defaults, multi-stage: only the
final stage and stages it copies binaries from count). Map *distribution release
→ OpenSSL*, from the KB, checked ✔: Debian 12 → 3.0, 13 → 3.5; Ubuntu 22.04 and
24.04 → 3.0, 26.04 → 3.5; Alpine 3.22-3.24 → 3.5; RHEL family 10.1+ and 9.8+ →
3.5 (9.x also needs the crypto policy `DEFAULT:PQ`); SLES 16 → 3.5.

- `python:3.13-slim-bookworm` → Debian 12 → no hybrid, however new Python is.
- `latest`, a digest only, a private registry, `FROM ${X}` without default →
  version `unknown`, question "which release is behind this tag?".
- `distroless`/`scratch` with a Go binary → the toolchain decides, not the image.
- `apt|apk|dnf install openssl=…`, `libssl1.1`, a source build
  (`openssl-3.0.x.tar.gz`), `LD_LIBRARY_PATH` tricks: `DOCKER-PKG-OSSL`.
- OpenSSL 1.0.2/1.1.1/other end-of-life series: `DEP-OSSL-EOL-WEAK`.

`X-BASE-CONFIG`: joins config and image. `nginx` without `ssl_ecdh_curve` in an
image with OpenSSL 3.0 is *off by version*; the same file with 3.5 is on. With no
image known, the result is "depends on the OpenSSL your nginx uses; run
`nginx -V`", confidence `medium`, not a guess.

## 7. Configuration rules

Every server rule ends in one posture:

| Posture | Meaning |
|---|---|
| `on` | PQ group in the explicit list, or default of a proven version |
| `off-explicit` | someone wrote a list without a PQ group: usually one line to fix |
| `off-version` | list or default fine, library too old |
| `off-protocol` | TLS 1.3 disabled |
| `depends` | default used, version unknown |

Includes are followed inside the root with **visited-inode cycle detection,
max depth `8`, and total expanded-byte cap `4 MiB` per root config** (`AT-13`).
A missing include makes the file's results `medium`. Later directives override
earlier ones by each server's own scoping rule (nginx: `http` → `server`,
except one `listen` socket's `default_server` decides curves, and any
`ssl_conf_command` in `server` wipes **all** inherited `ssl_conf_command`
lines from `http`, `OP-31`).

| id prefix | Files | Groups | Protocol / suites | Keys and certs | Default |
|---|---|---|---|---|---|
| CFG-NGINX | `nginx.conf`, `conf.d/*`, `sites-*`, `stream {}`, templates | `ssl_ecdh_curve`, `proxy_ssl_conf_command Groups`, `grpc_ssl_*`, `uwsgi_ssl_*`, `ssl_conf_command Groups|Curves` | `ssl_protocols`, `proxy_ssl_protocols`, `ssl_ciphers`, `ssl_dhparam` | `ssl_certificate[_key]` | `auto` = library ✔ |
| CFG-APACHE | `httpd.conf`, `apache2.conf`, vhosts | `SSLOpenSSLConfCmd Groups|Curves|ECDHParameters` | `SSLProtocol`, `SSLProxyProtocol`, `SSLCipherSuite`, `SSLProxyCipherSuite` (default `<VirtualHost>` owns group choice) | `SSLCertificateFile` | library |
| CFG-HAPROXY | `haproxy.cfg`, `crt-list` | `ssl-default-bind-curves`, `ssl-default-server-curves`, `curves`, `ecdhe`, per-SNI `crt-list` ✔ | `ssl-min-ver`, `ssl-max-ver`, `no-tlsv13` (inheritance checked), `ciphers` | `crt`, `ca-file` | library |
| CFG-CADDY | `Caddyfile`, JSON | `tls { curves … }` (`x25519mlkem768` …) ✔ | `protocols`, `ciphers` | `tls cert key`, `key_type` | on in current versions ✔ |
| CFG-TRAEFIK | static/dynamic YAML/TOML, CRD `TLSOption`, labels | `curvePreferences` (replaces the whole default) ✔ | `minVersion`, `maxVersion`, `cipherSuites` | `certFile` | on, by the Go version ✔ |
| CFG-ENVOY | YAML/JSON, Istio `Gateway`, `meshConfig.tlsDefaults.ecdhCurves` | `tls_params.ecdh_curves` | `tls_maximum_protocol_version`, `cipher_suites`, `compliance_policies` | `tls_certificates` | current docs list X25519MLKEM768 first ✔; older versions by KB. Istio ≥ 1.32 on; 1.26+ opt; policy `fips-140-2/3` = classical ✔ |
| CFG-SSHD / CFG-SSH | `sshd_config`, `ssh_config`, `.d/` | `KexAlgorithms` with prefixes `+` (append), `-` (remove), `^` (prepend) applied to the version's default | `Ciphers`, `MACs`, `WarnWeakCrypto no` | `HostKey`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `CASignatureAlgorithms`; `Match` blocks | by version, §6.2 |
| CFG-POSTFIX | `main.cf`, `master.cf -o` | `tls_eecdh_auto_curves`, `smtpd_tls_eecdh_grade` (`strong`/`ultra` pin one classical curve), `tls_config_file` / `tls_config_name` | `smtpd_tls_protocols`, outbound `smtp_tls_*`, `…mandatory…` | `smtpd_tls_cert_file`, `smtpd_tls_chain_files` | ≥ 3.11 with OpenSSL ≥ 3.5: `?X25519MLKEM768:DEFAULT` ✔ (uses flat `:` + `DEFAULT`, so triggers `X-GROUPS-FLAT` and on OpenSSL 3.5.0–3.5.5 / 3.6.0–3.6.1 `CFG-OSSL-DEFAULT-BUG` / CVE-2026-2673) |
| CFG-DOVECOT | `dovecot.conf`, `conf.d` | `ssl_curve_list` | `ssl_min_protocol`, `ssl_cipher_list` | `ssl_cert`/`ssl_server_cert_file` (2.4) ✔ | empty = library ✔ |
| CFG-PG | `postgresql.conf`, Helm values | `ssl_groups` (18+), `ssl_ecdh_curve` (≤17) | `ssl_min_protocol_version` | `ssl_cert_file` | **off even on OpenSSL 3.5**: 18 sets `X25519:prime256v1`, ≤17 `prime256v1` ✔. The absence of the line is the finding (`CFG-PG-GROUPS-DEFAULT-OFF`) when `ssl = on` |
| CFG-MYSQL | `my.cnf` | `tls_kex`, `force_pqc`, `admin_…`, `replication_…`, `group_replication_…`, `mysqlx_…` (26.x) ✔ | `tls_version`, `tls_ciphersuites` | `ssl_cert`, `caching_sha2_password_public_key_path` (RSA) | 26.x with OpenSSL ≥ 3.5 on; MariaDB with ≥ 3.5 on ✔; older: probe |
| CFG-OPENSSL | `openssl.cnf`, `OPENSSL_CONF` | `[system_default_sect] Groups|Curves` | `MinProtocol`, `CipherString` | `default_bits`, `default_md` | affects dynamically linked OpenSSL programs that load it (does **not** reach chrooted daemons w/ stale copy, static Go/Rust binaries, JDK, or bundled-OpenSSL runtimes such as Node/Python `cryptography`/Envoy BoringSSL; `OP-31`) |
| CFG-CRYPTOPOL | `/etc/crypto-policies/config` | `DEFAULT:PQ`, `FIPS`, `LEGACY`, plus subpolicies (e.g. `:SHA1`; effective runtime state via `update-crypto-policies --show`) ✔ | | | |
| CFG-JAVASEC | `java.security`, JVM flags | `jdk.tls.namedGroups`, `jdk.tls.disabledAlgorithms` naming a PQ group | same property | `jdk.certpath.*` | JDK version |
| CFG-STRONGSWAN | `swanctl.conf`, `ipsec.conf` | `proposals`, `esp_proposals`: hybrid only if `keN_mlkem*` present (`x25519-ke1_mlkem768`) ✔; `modp1024` weak | `aes…` | `auth = pubkey`, `certs` | ≥ 6.0.2 default includes supported PQ methods ✔; RFC 8784 `ppk` = mitigated |
| CFG-OPENVPN | `*.ovpn`, `server.conf` | `tls-groups`, `ecdh-curve`, `dh` | `tls-version-min`, `data-ciphers` | `<cert>`, `<key>` blocks (key rules §8) | library ✔; `secret` static key: symmetric |
| CFG-WG | `wg*.conf`, NetworkManager, `wireguard` K8s | always X25519: `CFG-WG-KEX` | | `PrivateKey` = private key in file | `PresharedKey` present on every peer → note "PSK reduces the read-later risk if it was shared safely", never `ok` |

Three traps (consistent with §6.2 and lab measurements). **A flat list is not a preference:** in OpenSSL ≥ 3.5 groups joined
by `:` share one tier, so `X25519MLKEM768:X25519` lets every client that sends
only an X25519 share stay classical. Use `/` to create preference tiers —
`X25519MLKEM768 / X25519` or `?*X25519MLKEM768 / ?*X25519` (`?` = ignore if
unsupported, `*` = client-side hint to send a key_share for that group, ignored
by servers per `SSL_CTX_set1_groups_list(3)`, `CR-09`; note CVE-2026-2673
where `DEFAULT` flattens tiers on OpenSSL 3.5.0–3.5.5 and 3.6.0–3.6.1 →
`CFG-OSSL-DEFAULT-BUG`). Rule `X-GROUPS-FLAT`, posture `on-not-preferred`, for
all servers that pass the string to OpenSSL. A PQ name without `?` in an OpenSSL list on a library that lacks it
stops the server from starting (`X-GROUPS-FATAL` when image version is known);
`ssl_ecdh_curve X25519MLKEM768;` alone cuts off every older client
(`X-GROUPS-NOFALLBACK`, a question, not an error).

### 7.1 Cloud and orchestration

Package ownership (`13 §1`, `HANDOVER.md §7`): rules in this subsection (`IAC-*`,
`K8S-*`, `CI-*`, `SH-*`) live in **`internal/scan/iac/`**, while server/service
configuration rules (`CFG-*` in §7 above) live in **`internal/scan/config/`**.

| id | match |
|---|---|
| IAC-AWS-ELB-POLICY | `aws_lb_listener.ssl_policy`, `AWS::ElasticLoadBalancingV2::Listener.SslPolicy`, ALB ingress annotation `alb.ingress.kubernetes.io/ssl-policy`: `on` when the name contains `-PQ-` ✔. **Missing = `ELBSecurityPolicy-2016-08`** outside the console ✔ → `off-explicit` with that reason. `…CNSA2…` = pure ML-KEM-1024 |
| IAC-AWS-CF | `aws_cloudfront_distribution.viewer_certificate.minimum_protocol_version`: TLS 1.3 viewers can negotiate hybrid; the policy pins only the minimum ✔ → `medium` |
| IAC-AWS-KMS | `aws_kms_key.customer_master_key_spec` + `key_usage`; `AWS::KMS::Key.KeySpec`/`KeyUsage`: `RSA_*`, `ECC_*`, `SM2` classical; `ML_DSA_*`, `ML_KEM_*` PQC ✔; `SYMMETRIC_DEFAULT`, `HMAC_*` inventory |
| IAC-AWS-CERT | `aws_acm_certificate.key_algorithm`, `aws_acmpca_certificate_authority…key_algorithm|signing_algorithm`, `aws_key_pair`, `aws_signer_signing_profile` |
| IAC-GCP | `google_kms_crypto_key.version_template.algorithm` (`RSA_*`, `EC_*`, `PQ_*`), `google_compute_ssl_policy`, `google_privateca_*` |
| IAC-AZURE | `azurerm_key_vault_key.key_type|key_size|curve`, `azurerm_key_vault_certificate`, App Gateway `ssl_policy` |
| IAC-TF-TLS | `tls_private_key.algorithm|rsa_bits|ecdsa_curve`, `tls_self_signed_cert`; the private key also lands in Terraform **state**: note |
| K8S-SECRET | `kind: Secret`, `type: kubernetes.io/tls|ssh-auth`: key names; in repo files `tls.crt` is parsed as a certificate, `tls.key` by the key rules §8 |
| K8S-INGRESS | annotations `nginx.ingress.kubernetes.io/ssl-*`, ConfigMap keys `ssl-ecdh-curve`, `ssl-protocols`; Gateway API `tls.options` |
| K8S-CERTMGR | `Certificate.spec.privateKey.{algorithm,size,rotationPolicy}` (**missing = RSA 2048**), `usages`, `issuerRef`; `Issuer` with ACME `keyAlgorithm` |
| K8S-FLAGS | `--tls-cipher-suites`, `--tls-min-version`, `GODEBUG` env, `tls-curve-preferences`-like flags by component version |
| K8S-SA | `--service-account-signing-key-file` (RS256/ES256 tokens) |
| CI-SIGN | GitHub Actions/GitLab: `sigstore/cosign-installer`, `cosign sign|attest`, `actions/attest*`, `slsa-framework/*`, `gpg --import|--detach-sign`, `crazy-max/ghaction-import-gpg`, `goreleaser` `signs:`; code signing. Cosign keyless = ECDSA P-256 with a short-lived certificate: forge-later, note on the log's timestamp |
| CI-KEYS | keys only by *name* of the secret (`secrets.GPG_PRIVATE_KEY`): a question |
| SH-KEYGEN | in shell, Makefile, Dockerfile `RUN`, CI steps: `openssl genrsa [bits]` (missing = 2048), `openssl req -newkey rsa:N`, `genpkey -algorithm X`, `ecparam -name`, `dhparam N`, `ssh-keygen -t X -b N`, `gpg --quick-gen-key`, `keytool -genkeypair -keyalg -keysize`, `step certificate create --kty`, `cfssl` JSON `key.algo|size`, `certbot --key-type`, `age-keygen` (`-pq` = PQC ✔ v1.3) |
| SH-SIGN | `openssl dgst -sign`, `smime|cms`, `jarsigner -sigalg`, `signtool`, `codesign`, `rpmsign`, `minisign`, `signify`, `openssl s_client -groups` (test tool: not an asset) |

Terraform/HCL, Helm and Kustomize are read as text with literals only: `var.x`
with a `default` in the same module is followed; `{{ }}` templates are values
`unresolved(template)`; `values.yaml` supplies the literal when the path matches.

## 8. Keys and certificates

### 8.1 Recognition by content, then name

| id | magic or label | read | Algorithm from |
|---|---|---|---|
| KEY-PEM-PKCS8 | `BEGIN PRIVATE KEY` | outer AlgorithmIdentifier; RSA modulus length | OID |
| KEY-PEM-PKCS8-ENC | `BEGIN ENCRYPTED PRIVATE KEY` | PBES parameters only | unknown: a question; MD5/DES based PBES1 → weak |
| KEY-PEM-PKCS1 / SEC1 / DSA | `BEGIN RSA|EC|DSA PRIVATE KEY`; `Proc-Type: 4,ENCRYPTED` | modulus length / curve OID / prime length | label |
| KEY-DER | `30 82|30 81|30 xx` + structure of PKCS#8, PKCS#1, SEC1 | same | structure; extension alone proves nothing |
| KEY-OPENSSH | `BEGIN OPENSSH PRIVATE KEY`, `openssh-key-v1\0` | cipher, KDF, **public** blob (in clear even if encrypted) | blob type, incl. `ssh-mldsa44-ed25519` ✔ |
| KEY-PUTTY | `PuTTY-User-Key-File-2:|3:` | header, `Encryption:`, `Public-Lines` | header |
| KEY-PGP | `BEGIN PGP PRIVATE|PUBLIC KEY BLOCK`, packet tags 5, 6, 7, 14 | version, algorithm id, public MPI bit count | 1-3 RSA, 16 ElGamal, 17 DSA, 18 ECDH, 19 ECDSA, 22/25-28 Edwards/X; **30-36 PQC** (RFC 9980) ✔; 8 = GnuPG's own Kyber packet ✔ (hybrid, not RFC 9980: note on exchange with others) |
| KEY-AGE | `AGE-SECRET-KEY-1` / `-PQ-1`; recipients `age1…` / `age1pq1…`; file `age-encryption.org/v1` with stanza `X25519`, `ssh-rsa`, `mlkem768x25519`, `scrypt` ✔ | prefix, stanza type | prefix |
| KEY-SSH-PUB | `authorized_keys`, `known_hosts`, `*.pub`, `ssh-*` lines | all (public) | type + modulus length |
| KEY-JWK | JSON `kty` | `kty`, `crv`, `alg`, `use`, length of `n`; presence of `d`, `p`, `priv` as a boolean | members |
| KEY-WG, KEY-MINISIGN, KEY-COSIGN | WireGuard `PrivateKey =`; `untrusted comment:`; `BEGIN ENCRYPTED SIGSTORE|COSIGN PRIVATE KEY` | presence | format |
| STORE-JKS / JCEKS | `FEEDFEED` / `CECECECE` | entry kinds, aliases, certificates (in clear) | certificates |
| STORE-P12 | SEQUENCE, version 3, PKCS#7 content | MAC and PBE algorithms | usually unknown: certificates are encrypted too. No password is tried, not `""`, not `changeit`. Text offers `keytool -list -v` output as an import |
| STORE-NSS, STORE-BKS | `cert9.db`/`key4.db`, `.bks` | presence | unknown |
| CERT-X509 | `BEGIN CERTIFICATE|TRUSTED CERTIFICATE`, DER | everything (public) | SPKI OID **and** signature OID: two separate facts |
| CERT-CSR / CRL / CMS | `BEGIN CERTIFICATE REQUEST`, `X509 CRL`, `PKCS7|CMS` | public parts | OIDs |
| STORE-TRUST | > 20 self-signed CAs in one file, OS bundle, `cacerts` | counts by algorithm | one asset "trust store: n roots", never n findings |

PQ OIDs, prefix `2.16.840.1.101.3.4`: ML-DSA-44/65/87 `.3.17-.19`, SLH-DSA
`.3.20-.31`, **HashML-DSA (RFC 9881, lattice) `.3.32-.34`**, **HashSLH-DSA (RFC 9909, hash-based) `.3.35-.46`** (`CR-17`), ML-KEM-512/768/1024 `.4.1-.3` ✔;
composite ML-DSA by RFC 10082 (CMS) and RFC 10073 (X.509, from 01) via the KB. HSS/LMS
`1.2.840.113549.1.9.16.3.17`. An unknown OID is shown as a number, `unknown`.

Certificate rules: `CERT-KEY` (public key), `CERT-SIG-SHA1-WEAK`/`MD5` (not on
self-signed roots), `CERT-RSA-SMALL-WEAK`, `CERT-LONG` (valid beyond the
profile's date with a classical key), `CERT-EXPIRED` (note only), `CERT-PQC`, and `CERT-P256-CA`: a CA certificate in the
chain with a P-256 key. Browsers announced end dates for these in public chains
(01 §5; dates come from the KB, not from code); leaf keys and private PKIs are
outside that rule, so the finding says whether the chain ends in a public root
(bundled public root list in `internal/kb/roots/public-roots.json`) or not, and "unknown" when it cannot tell.

### 8.2 Reading rules (tests in 14 §8 enforce them)

1. Read at most 1 MiB of a key candidate using `io.LimitReader` (never `io.ReadAll`) into one fixed buffer owned by the parser (`AT-10`).
2. The parser walks the structure and *skips* private fields by length; it never
   decodes them into a big integer, string or struct. `x509.ParsePKCS8PrivateKey`
   is therefore **not** used on found keys. Parser error messages on key/import
   files are fail-closed and **never** quote raw input bytes (`AT-10`).
3. A public fingerprint is stored only if the file carries the public part in
   clear (PKCS#1 modulus, SEC1/PKCS#8 v2 public field, OpenSSH, PuTTY, PGP).
   Lockshift never derives a public key from a private one.
4. Output: path, type, bits or curve, encrypted yes/no, mode, owner, tracked by
   git yes/no (read purely in Go from `.git`, never spawning `git`; `AT-01`). Never: bytes, base64, hash of the file, a snippet, file size of
   short secrets (WireGuard, age, JWK symmetric `k`, **JWK `priv` 32-byte RFC 9964 AKP seed**; `CR-05`).
5. The buffer is zeroed via `defer clear(buf)` after use, with `GOTRACEBACK=none`
   around secret parsing and panic recovery on every worker goroutine stripping
   stack-frame arguments (`AT-10`). The Go runtime can have copied bytes, so the
   docs do not promise more than "not written anywhere".
6. An `evidence` snippet from any file passes a redactor: PEM bodies, OpenSSH/PGP
   private blocks, JWK **`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`, `priv`**
   members (`CR-05`, `AT-10`), `AGE-SECRET-KEY…`, `PrivateKey =`, `PresharedKey =`,
   PuTTY `Private-Lines:`, OpenVPN `<tls-auth>`/`<tls-crypt>`, Vault tokens (`hvs.`),
   AWS and GitHub token shapes, multi-line/concatenated base64/hex runs and any
   single run ≥ 40 characters → `[redacted]`.
7. No permission trick: unreadable = recorded as skipped, no sudo hint.
8. World-readable or git-tracked private key: `KEY-EXPOSED`, broken today.
9. OS stores (`/etc/ssl`, `/etc/ssh`, keychains) are outside the root; read only
   with `lockshift scan --os-stores`, keychains never (`AT-23`).
10. Config/state files containing embedded private keys (`wg*.conf`, `.ovpn`,
    `Secret` YAML, `terraform.tfstate`, `.env`) are flagged `has_embedded_secret: true`
    so `lockshift fix`/`apply`/`back` refuse patch/backup generation and never copy
    their contents or whole-file SHA-256 hashes (`AT-09`).

Key bytes inside source strings (test PEM in code) follow the same rules with
scope from the file; `BEGIN PRIVATE KEY` in documentation with `...` or an
undecodable body is not a key.

## 9. Network probes

Only hosts listed in `.lockshift/workspace.yaml` **and** confirmed by the *local* OS
user UID in the per-user confirmation store outside the repo
(`~/.config/lockshift/confirmations.json`, validated `$XDG_CONFIG_HOME`, `0600`,
`O_NOFOLLOW`, keyed by locally salted `workspace_key` + canonical `address` +
`port` + `protocol` + canonical `sni` + `os_user` + `os_uid`; `00 §3`, `01 §9.1`,
`05 §1.1`, `AT-03`). Any `confirmed: true` or `allow_private: true` in a cloned
`workspace.yaml` is ignored. Sequential per host, ≤ 16 connections, 5 s each,
60 s per host, no retry storm, no login.

**SSRF, DNS-rebinding & wire caps (`AT-05`, `AT-15`):**
- Resolve DNS **once**, call `addr.Unmap()` on every returned IP, reject **all**
  non-global-unicast and special-purpose ranges (`0.0.0.0/8`, `10.0.0.0/8`,
  `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`,
  `192.0.0.0/24`, `192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15`,
  `224.0.0.0/4`, `240.0.0.0/4`, `::/128`, `::1/128`, `64:ff9b::/96`,
  `64:ff9b:1::/48`, `2001:0000::/32`, `2002::/16`, `fc00::/7`, `fe80::/10`,
  `ff00::/8`, `255.255.255.255`) unless **`allow_private: true` is set in
  `confirmations.json`** (never in `workspace.yaml`). Reject the entire host if
  *any* returned IP is blocked. Pin the validated IP literal via a custom
  `DialContext` across R, G, STARTTLS, and SSH (passing `sni` only in TLS
  ClientHello `ServerName`) and assert `conn.RemoteAddr()` matches before
  sending bytes.
- Hard wire caps: TLS flight ≤ `256 KiB`; cert chain ≤ `16` certs / `512 KiB`;
  max SANs parsed = `1,000`; stapled OCSP ≤ `64 KiB`; STARTTLS response ≤
  `64 KiB` / `100` lines / `4 KiB` line; SSH `KEXINIT` ≤ `256 KiB` / `1,000`
  algorithms; reject length prefixes > remaining cap before allocating.
- **Never** fetch remote AIA, OCSP, or CRL URLs found inside peer certificates.
- Validate `host`/`sni` as strict RFC 1035 LDH/punycode and XML-escape `to=`
  when sending XMPP `<stream:stream>`.

### 9.1 TLS

Two instruments. **R** = raw ClientHello written by Lockshift, read until the first
server flight, then close: no secret is derived, valid ephemeral shares come from
`crypto/ecdh` and `crypto/mlkem`. **G** = full handshake with Go's `crypto/tls`.
R is needed because `crypto/tls` always sends a share for its first group and
follows its own order ✔.

| Probe | ClientHello | Answers |
|---|---|---|
| T1 (R) | groups `[4588]`, share 4588 | hybrid supported? |
| T2 (R) | groups `[4588, 29]`, share **only** 29 | HRR = server insists on hybrid; ServerHello 29 = supports, does not insist |
| T3a/b (R) | all known groups, **empty** key_share, PQ first / PQ last | HRR names the server's choice; same answer both times = server order, different = client order |
| T4 (R) | `[4587]`, `[4589]`, `[514]` each with share | further groups, CNSA readiness |
| T5 (R) | `[29, 23, 24]` with share 29 | classical fallback still open (normal for now; a fact, not a fault) |
| T6 (R) | as T5, padded (RFC 7685) to the size of T1 | separates "no hybrid" from "drops large ClientHello" |
| T7 (R) | TLS 1.2, ECDHE suites | 1.2 accepted, curve |
| T8 (R) | TLS 1.2, only `TLS_RSA_WITH_*` | `NET-TLS-RSAKT`: recorded traffic opens with one key; ranked above ECDHE |
| T9 (R) | TLS 1.2, only DHE suites | prime length from ServerKeyExchange; < 2048 weak |
| T10 (R) | TLS 1.1, 1.0 | `NET-TLS-OLD-WEAK` |
| T11 (G) | defaults, no verification, chain recorded | chain: key and signature algorithm per certificate, sizes, OCSP |
| T12 (G) | TLS 1.2 with ECDSA-only, then RSA-only suites | second certificate (dual RSA/ECDSA) |

Reading the answers:

| T1 | T2 | T5 | T6 | Verdict |
|---|---|---|---|---|
| SH 4588 | HRR 4588 | SH 29 | – | `hybrid-preferred` |
| SH 4588 | SH 29 | SH 29 | – | `hybrid-supported`: clients that send only an X25519 share stay classical |
| SH 4588 | HRR 4588 | alert | – | `hybrid-only`: old clients are cut off |
| alert `handshake_failure` / `illegal_parameter`, or SH 1.2 | SH 29 | ok | ok | `classical-only` |
| timeout / reset | any | ok | timeout / reset | `size-intolerant`: middlebox or old stack; says nothing about hybrid |
| timeout / reset | any | ok | ok | `unknown`, possible filter on the group id |
| alert | alert | alert | alert | `cnsa-hybrid-only` (if `T4` accepts `4589`) or `cnsa-pure-only` (if `T4` accepts `514`); note `lab/results/probe-instrument-r.txt` returned `T6: alert 40` and `VERDICT: unknown` before `T4` classification (`CR-02`) |
| HRR for a group not offered, malformed | | | | `protocol-error`, recorded, no verdict |

Measured on this machine on 2026-12-26 with a prototype of R (T1, T2, T3, T5, T6,
T8) against local servers; these become the first golden cases of 14 §4:

| Server | T1 | T2 | T3a = T3b | T5 | T8 | Verdict |
|---|---|---|---|---|---|---|
| Go 1.27.5, `go 1.27` | SH 4588 | HRR 4588 | 4588 | SH 29 | alert | preferred |
| Go 1.27.5, **`go 1.23` in go.mod** | alert 40 | SH 29 | 24 | SH 29 | alert | classical-only |
| Node 22.24 (OpenSSL 3.5.10), default | SH 4588 | HRR 4588 | 4588 | SH 29 | SH `009d` | preferred, but RSA key transport open |
| same, `ecdhCurve: 'X25519MLKEM768:X25519'` | SH 4588 | **SH 29** | 4588 | SH 29 | SH `009d` | supported, not preferred |
| same, `ecdhCurve: 'X25519MLKEM768'` | SH 4588 | HRR 4588 | 4588 | alert 40 | SH `009d` | only (TLS 1.3) |
| same, `ecdhCurve: 'X25519'` | alert 40 | SH 29 | 29 | SH 29 | SH `009d` | classical-only |
| OpenSSL 3.0.13 `s_server` | alert 40 | SH 29 | 29 | SH 29 | SH `009c` | classical-only |

T1 was `1,395` bytes, padded T6 `1,395`, T5 `215` in the archived Instrument R run
(`lab/results/probe-instrument-r.txt`; the earlier unarchived prototype run
above had `T1=1,379`, `T6=1,383`, `T5=199`, and `Node 22.24` with `T8: SH 009d`
versus archived `Node v24.24.0` with `T8: alert 40`; `CR-20`). The 24 (P-384) in
row two is Go 1.27.5 placing P-384 before the 256-bit curves (`tlsdemote256ecc`).

HRR is recognised by the fixed `random` value of RFC 8446 §4.1.3, not by the
missing share. Load balancers give different answers per connection: repeat
critical verdict-determining probes (**T1, T2, T5, T8, T11**) 3 times (`14 §7.4`,
`AT-21`); any disagreement = `mixed` / `unstable`, not "on". Probe banners
(`SSH-2.0-Lockshift`, `EHLO lockshift.invalid`) are identifiable and cannot rule out
selective server/middlebox behavior (`evidence` records note this). TLS 1.3 encrypts the
certificate, so R probes cannot see it. A server with TLS 1.2 only is
`off-protocol`. Not probed, listed as not covered: QUIC, DTLS, client-certificate
paths, internal hops behind the endpoint.

**STARTTLS** (`NET-STARTTLS-*`): SMTP `EHLO lockshift.invalid` → `STARTTLS` → 220;
IMAP `a STARTTLS`; POP3 `STLS`; LDAP extended request
`1.3.6.1.4.1.1466.20037`; PostgreSQL SSLRequest (length 8, code 80877103) →
`S`/`N`; MySQL greeting → SSLRequest; FTP `AUTH TLS`; XMPP `<starttls/>`. Plain
text left in the buffer after the go-ahead is discarded and noted. Refused = the
service runs in clear: its own finding `NET-CLEARTEXT`. PostgreSQL 17+ direct TLS
uses ALPN `postgresql`.

### 9.2 Certificates over the wire
Leaf, intermediates, whether the root is sent, total bytes. Assets are per
*unique certificate*, linked to all hosts using it.

### 9.3 SSH
Read identification (skip up to 50 pre-banner lines, 255 chars each), send
`SSH-2.0-Lockshift`, read `SSH_MSG_KEXINIT` (type 20), parse the ten name-lists,
close. This is before any key exchange. Host keys: `x/crypto/ssh` with a `HostKeyCallback` that records and returns an
error, capped at **max 8 distinct known algorithms** within the 16-connection
budget (`AT-15`); no user authentication is attempted.

| Class | KEX names |
|---|---|
| hybrid PQ | `mlkem768x25519-sha256` ✔ (`RFC 10042`), `sntrup761x25519-sha512` (`RFC 9941`) and `…@openssh.com` ✔, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` ✔ |
| classical | `curve25519-sha256[@libssh.org]`, `ecdh-sha2-nistp256/384/521`, `diffie-hellman-group14/16/18-sha256/512`, `…-group-exchange-sha256` |
| broken today | `diffie-hellman-group1-sha1`, `…group14-sha1`, `…group-exchange-sha1` |
| not algorithms | `ext-info-s`, `ext-info-c`, `kex-strict-s-v00@openssh.com`, `kex-strict-c-…`: ignored |

The **client's** first name the server also has wins (RFC 4253 §7.1), so
the verdict is computed for named clients (OpenSSH 8.9, 9.6, 10.x, PuTTY,
x/crypto) instead of "server prefers". Host key types: `ssh-mldsa44-ed25519` ✔ (OpenSSH `10.4` introduced experimental
`ssh-mldsa44-ed25519@openssh.com`; `10.6` un-suffixed `ssh-mldsa44-ed25519`,
default-accepted **last** in `HostKeyAlgorithms`/`PubkeyAcceptedAlgorithms`,
host keys not generated by default — `02 §5`, `lab/results/openssh-10.6p2.txt`,
`CR-10`). Pure `ssh-mldsa-44/65/87` names are **`draft / unverified`**. Everything
else classical, forge-later. Software version from the banner is `low`:
distributions backport.

## 10. SQL schema and data at rest

Read `CREATE/ALTER TABLE` in `.sql`, migrations (Rails, Django, Alembic, Flyway,
Liquibase, Prisma, Knex: literal column definitions only).

| id | Column name (whole word parts) | and type | Meaning |
|---|---|---|---|
| SQL-SIG | `signature`, `sig`, `signed_payload`, `jws` | binary/char with a length, text | size budget: ML-DSA-65 3309, ML-DSA-44 2420 bytes, ×4/3 in base64 |
| SQL-PUBKEY | `public_key`, `pubkey`, `host_key`, `credential_public_key` | same | 1952 / 1312, ML-KEM-768 1184 |
| SQL-WRAPPED | `encrypted_key`, `wrapped_key`, `enc_dek`, `session_key` | same | 256 = RSA-2048 size exactly: strong hint of RSA wrap |
| SQL-CERT, SQL-TOKEN | `certificate`, `cert_pem` / `jwt`, `access_token`, `id_token` | | chain size / header size |

Always `low` (a name), except `BINARY(256|384|512)` + wrap name → `medium`.
Purpose: size budgets in 09 and the question "how was this wrapped?". Traps:
`signature` of an e-mail footer or a scanned hand signature (`varchar` + words
`image`, `url`, `footer` nearby), `token` for CSRF or push, `key` as map key.
Rows are never read.

## 11. Imports

`source: import`, confidence at most `medium` unless the format carries a
location; `tool`, `version`, `date` kept. Imported text is untrusted (escaped,
limits, no entity expansion).

| id | Input | Mapping |
|---|---|---|
| IMP-CDX | CycloneDX 1.6 and 1.7 JSON/XML, `type: cryptographic-asset` | `assetType` algorithm / certificate / protocol / related-crypto-material. `primitive`: `pke, key-agree, kem, key-wrap (1.7), signature, …`. Family: 1.7 `algorithmFamily` + `ellipticCurve`; 1.6 only `name`, `oid`, `parameterSetIdentifier`, `curve` (deprecated in 1.7) ✔. References: 1.6 `signatureAlgorithmRef`, `algorithmRef`, `cryptoRefArray`; 1.7 `relatedCryptographicAssets` ✔. `evidence.occurrences[].location/line` → locator. `relatedCryptoMaterialProperties.value` (JSON **with unescaped key matching** and XML) may hold a **secret**: dropped unread, count reported (`AT-10`) |
| IMP-SPDX | SPDX 2.3 JSON/tag-value, 3.0 JSON-LD | packages → class table §6 only. SPDX has no agreed crypto asset today; the SPDX Cryptographic Algorithm List is a vocabulary ✔, used for names |
| IMP-SARIF | SARIF 2.1.0 | only results whose `ruleId`/CWE (327, 326, 328, 780, 916, 295) maps to a KB row; others counted as ignored |
| IMP-AWS-KMS | `aws kms list-keys` (`Keys[].KeyId/KeyArn`) + `describe-key` (`KeyMetadata.KeySpec, KeyUsage, KeyState, Origin, MultiRegion`) as JSON lines | `ENCRYPT_DECRYPT` + RSA → data-encryption; `SIGN_VERIFY`; `KEY_AGREEMENT`; `PendingDeletion` → note. A list without describe = keys of unknown type, question with the exact command. Account ids masked in reports |
| IMP-K8S | `kubectl get secret -A -o json` | `metadata.name/namespace`, `type`, **names** in `data`/`stringData`/`binaryData`. Use a **token-level JSON decoder that unescapes keys** before matching and skips `data`, `stringData`, `binaryData`, `kubectl.kubernetes.io/last-applied-configuration`, and `managedFields` values (including inside `List.items[]`) without allocating them into strings/maps (`AT-10`). Docs give a `jq` line that strips them before saving, and warn that the raw file is a secret. `--with-certs` decodes `tls.crt`/`ca.crt` only |
| IMP-VAULT | transit `LIST keys` (`data.keys[]`) + read (`data.type`, `supports_*`, `exportable`, `min_decryption_version`) | `rsa-*`, `ecdsa-*`, `ed25519` classical; `ml-dsa`, `slh-dsa`, `hybrid` PQC ✔; `aes*`, `chacha20*`, `hmac` inventory. For asymmetric keys `keys.<n>.public_key` is public |
| IMP-KEYTOOL | `keytool -list -v` text | alias, algorithm, size |
| IMP-MANUAL | CSV template | as said, `source: manual` |

Merging imports with scans: same file and line ±3 and family = same asset, both
sources listed; otherwise separate, marked "only in import".

## 12. False positives, suppression, scope

| Trap | Handling |
|---|---|
| Rule packs, scanners, crypto docs, this repository | algorithm names are strings, not arguments of known calls → nothing |
| Comments, docstrings, READMEs, changelogs | never matched; docs scope only looks for key files |
| `RSA` as a name (Royal Society, road safety), `des` (French, `des_moines`), `ed`, `dh` | anchors need an import |
| Local class `RSA`, function `sign()` for maths, `box()` in UI | shadowing, import required |
| Test keys, fixtures, `testdata/`, RFC vectors | scope `test`; still listed as files |
| Mocks (`jest.mock('crypto')`), type stubs (`*.pyi`, `*.d.ts`) | no finding |
| Dead code, feature flags, `#if` | reported with note `conditional`; `#if 0`, `if False` skipped |
| TLS test clients (`openssl s_client`, `curl --curves`) | not an asset |
| Negative lists (`!RSA`, `jdk.tls.disabledAlgorithms=… RC4`, `KexAlgorithms -x`, `if alg == "none" raise`) | parsed by the grammar of the list; a *disabled* algorithm is not in use |
| Verification of third parties (webhook, OAuth IdP JWKS) | verify role, note "the other side decides" + vendor candidate |
| One wrapper called 400 times | one asset; the callers are a count |
| Same library in lock and manifest | one asset |
| Generated client code (protobuf, OpenAPI) | scope generated |

Scope: `vendor` = `vendor/ node_modules/ third_party/ .venv/ Pods/`,
`linguist-vendored`; `generated` = `Code generated … DO NOT EDIT`, `@generated`,
`linguist-generated`; `minified` = `*.min.js` / `*.min.css` (restricted strictly to JS/CSS — never
Go/Python/Java/C/Rust/PHP/Ruby; `AT-12`), a line > 5,000 bytes, or mean line
> 500 → no code rules, one library asset if the banner names it; `test` =
language conventions. Vendored code gives library assets, not call findings.
Override: `scopes:` globs in `workspace.yaml` (`lockshift ci` emits a prominent
diff warning whenever `scopes:` or `profiles:` change, `AT-23`).

Prefilter-skipped files containing secondary obfuscation indicators
(`\u00xx` escapes in imports, `importlib`, `eval`, C `##` token-pasting in
crypto headers) are logged in `not_looked_at` rather than silent clean coverage (`AT-12`).

**Suppress and annotate** (comment syntax of the language, same line or the line
above; `file` form in the first 20 lines):

```
lockshift:ignore GO-RSA-SIG reason="verifies partner X, they decide" until=2027-06-30
lockshift:use=code-signing
lockshift:ignore-file PY-HASH-WEAK reason="cache keys"
```

`reason` is mandatory, a rule id is mandatory (no blanket ignore), `until` at most
`min(1 year, earliest active profile deadline)` for company workspaces (`11 §2`).
Suppressed assets stay in the inventory as `suppressed` — **distinct** from
formal exceptions (`excepted` in `.lockshift/exceptions.yaml`) — are counted in
every report, and expired ones reopen and fail `lockshift ci`. A
comment in a pull request that adds a suppression is shown by `lockshift ci` as its
own line, so it cannot slip by. Files: `.lockshiftignore` (gitignore syntax) and
`--exclude`; both appear under "not covered". `.gitignore`d files are skipped by
default **except** key and config names, which are the reason to look.

## 13. Limits and the coverage record

| Limit | Default | When hit |
|---|---|---|
| source file | 2 MiB | skipped `too-large` |
| lock file / import | 64 / 256 MiB, streamed | skipped / error |
| nesting (JSON, YAML, XML, HCL, TOML, SQL, ASN.1, brackets) | 200 / 64 / 64 / 64 / 64 / 64 / 32 / 1,000 (DTD/entity expansion disabled in **all** XML readers, `AT-13`) | file `parse-error` |
| YAML aliases | expansion ≤ 10 × size **and** hard absolute cap `64 MiB` (`AT-13`) | `parse-error` |
| archives (jar, zip, images) | **not opened** | `archive` |
| time per file / whole scan | 2 s / **`10m` default** (`--timeout`, `AT-13`) | `timeout` / incomplete |
| files | 1 million | incomplete |
| findings per file and rule | 200 | collapsed with the true count |

Encoding: UTF-8, UTF-16 with BOM; else Latin-1 with note. A panic in a parser is
caught per file: `internal-error`, the scan goes on and becomes *incomplete*.

```json
{"scan":"…","tool":"…","rules":"2026.12.1","kb":"2026-12-26","root":"…",
 "commit":"…","dirty":false,
 "areas":[{"area":"code/go","files":412,"parsed":411,"skipped":{"parse-error":1}},
          {"area":"code/swift","files":37,"parsed":0,"skipped":{"unsupported":37}},
          {"area":"network","hosts":3,"probed":1,"skipped":{"unconfirmed":2}}],
 "skipped":[{"path":"legacy/a.php","why":"parse-error","detail":"line 88"}],
 "unresolved":{"bits":4,"algorithm":2,"use":9},
 "not_looked_at":["running processes","databases' contents","HSMs",
                  "archives: 14","submodules not checked out: 1"],
 "complete":false}
```

`skipped.why` ∈ `unsupported, too-large, binary, minified, archive, symlink-out,
unreadable, excluded, ignored-by-git, parse-error, timeout, internal-error,
unconfirmed, unreachable`.

**Complete** = `files_parsed > 0 || hosts_probed > 0`, no `parse-error, timeout, internal-error, unreadable` in a
supported area, and no **owned in-scope** host unreachable/unconfirmed. Third-party
**vendor** endpoints are never probed, appear under `not_looked_at`, and do **not**
cause exit `3` (`AU-18`). Otherwise exit code `3` (`12`). `unsupported`, `excluded`,
`too-large`, `archive` do not make it incomplete, **except** `lockshift ci` flags newly
added/modified `too-large`, `minified`, `generated`, `vendor`, or `.lockshiftignore`
changes so findings cannot be hidden silently (`AT-12`). An empty-scope scan never
exits `0` (`AU-02`).
An asset may become `gone` only if its file or host was *parsed* or *probed* in
this scan, or the file is provably deleted; if not, `stale` (05).

## 14. Sources checked on 2026-12-26

- Go 1.27.5 tree on this machine: `api/*.txt`, `crypto/tls/defaults.go`,
  `handshake_client.go`, `doc/godebug.md`; https://go.dev/doc/go1.27
- OpenSSL: https://openssl-library.org/news/openssl-3.5-notes , `ssl/t1_lib.c`
  (branch openssl-3.5), `crypto/objects/objects.txt`, SSL_CTX_set1_groups_list(3),
  advisory CVE-2026-2673 (openssl-users)
- RFC 10024 (hybrid groups for TLS 1.3), RFC 9964 (ML-DSA in JOSE/COSE), RFC 9980
  (OpenPGP PQC; ids from draft 17 and GnuPG `openpgpdefs.h`), RFC 9941 (sntrup761
  for SSH), RFC 10042 (SSH ML-KEM hybrid KEX), RFC 9936 (CMS ML-KEM), RFC 10073
  (X.509 composite ML-DSA), RFC 10082 (CMS composite ML-DSA) — all verified
  finalized on `rfc-editor.org` (`spec/02-standards-algorithms.md`, 2026-12-26)
- OpenSSH: https://www.openssh.org/pq.html , release-10.4 notes, `kex-names.c`,
  `myproposal.h`; Red Hat blog on SSH PQC in RHEL 10
- JEP 527 and inside.java 2026-05-17; Oracle blog on PQC in LTS JDKs; local JDK
  21.0.13 provider list
- Python 3.15 "What's new"; pyca/cryptography CHANGELOG
- .NET blog "Post-quantum cryptography in .NET"; Microsoft Windows TLS PQC FAQ
- npm `jose` 6.3.1, PyPI `PyJWT` 2.15.1, `golang-jwt` 5.4.0, crates.io `rustls`
  0.23.26/27/44, `filippo.io/age` 1.3.1, `golang.org/x/crypto` 0.62.0 (sources read)
- nginx `ngx_http_ssl_module.c`, blog.nginx.org "PQC support in NGINX"; HAProxy
  blog and `configuration.txt`; Caddy `caddytls/values.go`; Traefik "TLS
  algorithms"; Envoy `common.proto`; CNCF blog on Istio (2026-12-18)
- Postfix `mail_params.h`; Dovecot `ssl-settings.c`; PostgreSQL hackers
  2026-12-14 (ssl_groups default); MySQL 26.10 manual; MariaDB docs; strongSwan
  proposals page; OpenVPN Access Server docs; Ruby issue 22068
- AWS: ELB security policies, KMS key spec reference, CloudFront protocols; Vault
  transit API
- CycloneDX JSON schemas 1.6/1.7 from `@cyclonedx/cyclonedx-library` 10.0.0

Not confirmed today, KB must fill before the rule ships: the exact Node 22 patch
release that moved to OpenSSL 3.5; the first Envoy release with the hybrid
default; MySQL 8.x/9.x defaults; whether JDK 25's October 2026 update turned the
hybrid group on; GnuTLS, wolfSSL, mbedTLS, NSS, LibreSSL gates; composite OIDs.
