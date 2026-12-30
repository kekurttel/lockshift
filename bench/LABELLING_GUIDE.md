# Lockshift Benchmark Labelling Guide (1-Page Reference)

This guide defines how corpus files are labelled independently of Lockshift's
scanner implementation, rules, or output (`spec/14-test-plan.md §6`). Labellers
work from **public library documentation** and this page only.

## 1. File placement & hygiene
- Labels live beside the case file as `<file>.labels.yaml` — **never** as
  comments inside the source, config, SQL, dependency, or import file.
- Every case has a unique `case_id` of the form `<area>-<lang|kind>-<nn>` (for
  example `src-py-01`, `cfg-nginx-02`, `dep-gomod-01`, `sql-01`, `imp-cdx-01`).
- Never commit private keys, certificates with real private material, or tokens.
  Key/cert cases are generated dynamically at test time by `bench/score/keygen.go`.

## 2. Schema
```yaml
file: app.py                 # relative path within the case directory
scope: prod                  # prod | test | example | vendor | generated | docs
posture: null                # optional config/IaC posture (e.g. off-explicit, off-version, on, depends, missing-directive)
labels:
  - id: py-01-1              # globally unique label id
    span: [12, 14]           # 1-based [start_line, end_line] where a human points
    family: RSA              # normalized family name (see §3)
    params: {bits: 2048}     # {bits: N} | {curve: P-256} | unresolved
    kind: public-key-encryption  # see §4
    role: encrypt            # see §5
    use: data-encryption     # see §6 (use `unknown` when context cannot tell)
    class: quantum           # quantum | weak | pqc | inventory
    must: true               # true = counted for recall; false = nice-to-have
    ambiguous: false         # optional; true = excluded from scoring, counted
negatives:
  - span: [5, 5]             # 1-based [start_line, end_line] of a hard negative
    why: md5 used as cache key
```

## 3. Family normalization
Use the canonical family when labelling; the scorer applies the same mapping to
scanner output before matching:
- `RSA` ← `rsa`, `RSA-OAEP`, `RSA-PSS`, `RS256`/`RS384`/`RS512`, `PS256`/`PS384`/`PS512`, `RSAES-OAEP`, `rsa-2048`
- `ECDSA` ← `ecdsa`, `ES256`/`ES384`/`ES512`, `secp256r1` (when signing)
- `P-256` ← `prime256v1`, `secp256r1`, `NIST P-256`, `EC_P256`, `ECC_NIST_P256` (group/curve)
- `P-384` ← `secp384r1`, `NIST P-384`, `EC_P384`
- `ECDH` ← `ecdh`, `ECDHE`, `X25519` (when key agreement), `curve25519`
- `X25519` ← `x25519`, `curve25519-sha256`
- `Ed25519` ← `ed25519`, `EdDSA`
- `DSA` ← `dsa`, `ssh-dss`
- `DH` ← `dh`, `DHE`, `diffie-hellman`
- `3DES` ← `triple-des`, `DESede`, `3des-cbc`, `des-ede3`
- `RC4` ← `arcfour`, `rc4`
- `MD5` ← `md5`, `hmac-md5` (only when used for security/auth; cache/ETag = negative!)
- `SHA-1` ← `sha1`, `sha-1`, `hmac-sha1` (only for signatures/security; non-crypto = negative!)
- `ML-KEM` ← `ML-KEM-512`/`768`/`1024`, `kyber`, `X25519MLKEM768`, `mlkem768x25519-sha256`
- `ML-DSA` ← `ML-DSA-44`/`65`/`87`, `dilithium`
- `SLH-DSA` ← `SLH-DSA-*`, `sphincs`
- `TLS` ← protocol version / cipher policy configuration entries (when no narrower family)

## 4. `kind`
`public-key-encryption` | `signature` | `key-agreement` | `key-generation` |
`key-pair` | `tls-config` | `ssh-config` | `jwt` | `jwe` | `certificate` |
`hash` | `cipher` | `dependency` | `schema-column` | `iac-policy` | `signing-ci`

## 5. `role`
`encrypt` | `decrypt` | `sign` | `verify` | `derive` | `generate` | `configure` |
`load` | `declare` | `store` | `import`

## 6. `use` (canonical slugs)
- `transport-kex` — TLS, SSH, IKE, VPN, or Noise key exchange protecting traffic in transit.
- `data-encryption` — encrypting/wrapping files, DB columns, backups, payloads, or envelopes at rest.
- `transport-auth` — TLS/SSH server or client identity certs, mTLS auth.
- `code-signing` — container images (`cosign`), releases, packages, firmware, binaries, GPG git tags.
- `document-signing` — PDF, contracts, invoices, SAML/XML-DSig, e-mail signatures.
- `token` — JWT, JWS, JWE, OAuth/OIDC/session tokens.
- `unknown` — **mandatory whenever a reader of that file alone cannot prove the use** (e.g. generic library helper `mix(a, b)`, exported API without caller). Guessing a use here counts as **False Certainty**!
- `none` — inventory-only entries (dependencies, metadata) where no runtime use applies.

## 7. `class`
- `quantum` — classically acceptable today, vulnerable to future quantum attacks (RSA ≥ 2048, ECDSA, ECDH, X25519, Ed25519, DH ≥ 2048).
- `weak` — classically weak or deprecated (RSA-1024, DSA, DH-1024, 3DES, RC4, TLS 1.0/1.1, RSA key transport, MD5/SHA-1 used in security/signatures).
- `pqc` — post-quantum or PQ-classical hybrid (ML-KEM, X25519MLKEM768, ML-DSA, SLH-DSA).
- `inventory` — recorded for completeness/BOM (dependency manifests, harmless crypto metadata), scored separately from `quantum`/`weak` findings.

## 8. Hard negatives (`negatives:`)
Record a negative span for any line likely to fool a naive scanner:
- MD5/SHA-1 used for cache keys, ETags, content deduplication, or display checksums.
- Local class/struct/function/module named `RSA`, `ECDSA`, `AES`, `DSA`, etc.
- Substring traps (`des` in `description`/`design`/`destination`, `rsa` in `universal`/`rehearsal`).
- Algorithm names inside comments, docstrings, log messages, UI strings, or docs.
- Disabled/excluded algorithm lists (e.g. `jdk.tls.disabledAlgorithms`, `-MD5`, deny-lists).
- Mocked crypto modules or unit-test fixtures with fake objects.
- Verify-only calls against static test data or non-cryptographic SQL columns (`email_templates.signature`, `avatar_checksum`).
