# Standards, algorithms, sizes and library support

State of knowledge: 2026-12-26. This chapter tracks finalized standards, active
IETF Internet-Drafts (never presented as RFCs), exact byte sizes (cross-checked
against local lab measurements), and library/version support gates used by
`internal/kb`.

**Confidence / provenance tags.** Canonical enum shared across `01`, `02`, `03`,
and `13`:
- `official` — primary standards body, RFC Editor, NIST, government agency, or
  exact upstream release-note document checked on 2026-12-26.
- `standard-derived` — byte size or wire layout derived directly from a primary
  standard/RFC formula or table (not separately measured in `lab/results/`).
- `lab-measured` — byte sizes or behaviour measured directly on this machine
  under `lab/results/` on 2026-12-26.
- `secondary` — reported by a third-party tracker, independent expert group,
  news site, or summary where the primary document could not be directly opened
  or verified.
- `reasoning` — Lockshift's own engineering inference, no external source.
- `unverified` — version gate, parameter detail, or release patch not yet
  confirmed against primary upstream documentation; Lockshift must treat such
  gates as `unknown` rather than guessing `on` or `off`.

All links in this document were checked on `2026-12-26`. See `01-threat-model.md`
for threat analysis, the 30 November 2026 lattice papers, and the December 2026
classical 256-bit ECC advisories. See `03-timelines-regulation.md` for
jurisdiction deadlines and regulatory profiles.

---

## 1. Core cryptographic standards (NIST)

| Standard | Algorithm(s) | Status (2026-12-26) | Publication / milestone date | Key guidance & Lockshift stance | Source URL | Checked | Confidence |
|---|---|---|---|---|---|---|---|
| **FIPS 203** | ML-KEM (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`) | Final FIPS | 2024-08-13 | Primary PQ KEM (derived from CRYSTALS-Kyber). Lockshift default: `ML-KEM-768` (in hybrid `X25519MLKEM768`); `ML-KEM-1024` for 10+ yr / CNSA-like profiles; **never offer ML-KEM-512 by default**. | https://csrc.nist.gov/pubs/fips/203/final | 2026-12-26 | `official` |
| **FIPS 204** | ML-DSA (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) | Final FIPS | 2024-08-13 | Primary PQ signature (derived from CRYSTALS-Dilithium). Lockshift recommends `ML-DSA-65` (general) or `ML-DSA-87` (CNSA-like / high assurance) for private PKI, tokens where library supports, and signing. | https://csrc.nist.gov/pubs/fips/204/final | 2026-12-26 | `official` |
| **FIPS 205** | SLH-DSA (12 parameter sets: SHA2/SHAKE × 128/192/256 × s/f) | Final FIPS | 2024-08-13 | Stateless hash-based signature (derived from SPHINCS+). No lattice assumption; provides diversity for long-lived roots and firmware where profiles allow (`us-cnsa-2` does not list it; see `03`). Very large signatures (7,856–49,856 B). | https://csrc.nist.gov/pubs/fips/205/final | 2026-12-26 | `official` |
| **FIPS 206** | FN-DSA (`FN-DSA-512`, `FN-DSA-1024`, derived from Falcon) | **Selected; not yet published** (no initial public draft or final FIPS) | Pending (as of 2026-12-26) | Reported by secondary summaries to face floating-point arithmetic specification complexity across platforms (`secondary`). Lockshift **must not recommend** before final FIPS (`01 §8.7`). | https://csrc.nist.gov/projects/post-quantum-cryptography | 2026-12-26 | `official` (status) / `secondary` (delay reason) |
| **HQC** (FIPS TBD) | HQC (`HQC-128`, `HQC-192`, `HQC-256`) | **Selected; draft FIPS in development** (not yet released for public comment) | Selected 2025-03-11 (NIST IR 8545) | Code-based KEM backup to ML-KEM for mathematical diversity. Lockshift **must not recommend** before final FIPS (`01 §8.7`). | https://csrc.nist.gov/pubs/ir/8545/final | 2026-12-26 | `official` |
| **SP 800-208** | Stateful hash-based signatures: LMS/HSS, XMSS/XMSS^MT | Final SP (no formal addendum/revision published yet) | 2020-10 | Approved for firmware / software roots of trust with **strict single-use state management**. Workshop/project planning for stateful HBS backups noted on NIST CSRC (`unverified` exact workshop date/URL here). Reusing an OTS state breaks security catastrophically. | https://csrc.nist.gov/pubs/sp/800/208/final | 2026-12-26 | `official` (standard) / `unverified` (revision timeline) |
| **SP 800-227** | Recommendations for Key-Encapsulation Mechanisms (KEMs) | Final SP | 2025-09-18 (approved 2025-09-03) | Defines KEM properties, hybrid combiners, and IND-CCA requirements. Explicitly warns that naive combiners such as `KDF(K1, K2)` do **not** preserve IND-CCA security (`01 §8.7`); use protocol-defined combiners (e.g. RFC 10024, RFC 10042) aligned with SP 800-56C principles. | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf | 2026-12-26 | `official` |
| **NIST IR 8547** | Transition to Post-Quantum Cryptography Standards | Final IR (**revision announced 2026-12-03, no new dates yet**) | 2026-10 | Deprecates RSA, ECDSA, EdDSA, DH, ECDH after 2030; disallows after 2035. Keeps AES-128/192/256 and SHA-2/3 (`01 §2`). Names `ML-KEM-768` default. See `03` for Dec 3, 2026 acceleration announcement. | https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf | 2026-12-26 | `official` |
| **FIPS 186-5** | Classical DSS: RSA, ECDSA, EdDSA (**DSA removed for generation**) | Final FIPS | 2023-02 | **DSA obsolescence (referenced from `01 §2`):** FIPS 186-5 removes classical DSA from approved signature *generation* algorithms. Creating new DSA signatures is **disallowed** under NIST SP 800-131A / CMVP transitions; DSA is retained strictly for **legacy verification** referencing FIPS 186-4. | https://csrc.nist.gov/pubs/fips/186-5/final | 2026-12-26 | `official` |

### 1.1 Non-NIST / withdrawn / cautioned schemes tracked for detection

| Scheme | Status (2026-12-26) | Lockshift stance | Source URL | Checked | Confidence |
|---|---|---|---|---|---|
| **Classic McEliece** | Active research / not NIST-selected. BSI advises against it in new developments (2026-10-01); ePrint 2026/1630 presents a classical quasi-polynomial distinguisher (not yet practical). | **Do not suggest** (`01 §6, §8.7`). | https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf?__blob=publicationFile&v=2 | 2026-12-26 | `official` |
| **HAWK** | NIST additional signatures candidate — **withdrawn 2026-07-29** after key-recovery attack. | **Do not suggest**; flag if seen (`01 §6, §8.7`). | https://4m4.it/posts/withdrawal-of-hawk/ | 2026-12-26 | `secondary` |
| **FrodoKEM** | Unstructured lattice KEM; not NIST-standardized (CIRG — an independent expert group, not a government/standards body — and ANSSI note positive theoretical distinction after 2026-11-30 lattice papers). | Offer **only** when a national profile lists it (`01 §8.6`). | https://cirg.org/statements/1/ | 2026-12-26 | `secondary` (independent expert group) |
| **KpqC winners** (`HAETAE`, `AIMer`, `SMAUG-T`, `NTRU+`) | Selected by South Korea NIS/NSR (Jan 2025); domestic Korean standards track, not NIST/IETF standards. | Offer **only** under Korean profiles (`01 §8.7`; see `03`). | https://kpqc.or.kr/ *(primary portal not directly verified for 2025 announcement)* | 2026-12-26 | `secondary` |
| **Pre-standard round-3 drafts** (Kyber, Dilithium, `X25519Kyber768Draft00` / group `25497`) | Obsolete pre-FIPS variants; wire-incompatible with FIPS 203/204. | Detect as `P-DRAFT`; **not** counted as migrated (`06 §5.10, §6`). | https://www.rfc-editor.org/info/rfc10024 | 2026-12-26 | `official` |

### 1.2 Classical symmetric, hash, and KDF baseline (`01 §2` cross-check)

- **AES-128 / 192 / 256**: Category 1 / 3 / 5. Not broken by Grover in practice; NIST PQC FAQ, RFC 9958, and IR 8547 keep AES-128+. Higher minimums (AES-256 in `us-cnsa-2`, `in-cert-in`, and an undated TÜBİTAK BİLGEM technical note flagged `secondary`/`unverified` in `03 §2`; AES-192/256 in `jp-cryptrec`) are *profile* requirements, never "AES-128 is unsafe".
- **SHA-256 / SHA3-256 / SHA-384 / SHA-512**: Collision category 2 (SHA-256) / 4–5 (SHA-384/512); SHA-256 preimage has 256-bit classical / ~128-bit Grover query cost (`01 §2`); not findings.
- **SHA-1**: Classical `broken` for signatures; NIST removes from validated modules after 2030 (IR 8547).
- **3DES (112-bit symmetric)**: Classical `weak`; NIST ends some 112-bit symmetric standards in 2030.
- **ChaCha20-Poly1305 (256-bit key)**: Secure (not NIST-approved); no finding.
- Source: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf, https://csrc.nist.gov/projects/post-quantum-cryptography/faqs, https://www.rfc-editor.org/info/rfc9958 (checked 2026-12-26, `official`).

### 1.3 Key 2026 cryptanalytic announcements affecting standards guidance

- **2026-11-30 lattice papers (Anthropic)**: Asymptotic quantum quasi-polynomial algorithm for certain structured (Ring/Module-LWE) problems; cost > 2^1000 quantum ops on deployed parameters. CIRG (2026-11-30, independent expert group / `secondary`), UK NCSC (2026-12-01, `official`), NIST (2026-12-03, `official`), ANSSI (2026-12-04, `official`), and CSA Singapore (2026-12-04, `official`) all affirmed confidence in FIPS 203/204 and unchanged parameter defaults, while calling for acceleration, hybrids, and crypto-agility.
  - NIST statement (2026-12-03): https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security (`official`, checked 2026-12-26). Announces a **more aggressive deprecation timeline** for quantum-vulnerable algorithms (no dates published as of 2026-12-26).
- **2026-12 classical ECC-256 precautionary advisories**: Distinct from quantum computing and the lattice papers. ONCD/NSA/CISA (2026-12-02, `official`), NCSC CTO (2026-12-03, `secondary`), BSI (2026-12-15/18, `official`), ANSSI (2026-12-18, `official`). Precautionary move to 384-bit curves / RSA-3072+ without claiming a practical break on P-256 or Curve25519; OS and browser root programs withdraw trust in P-256 CA keys between Dec 2026 and Mar 2027 (see `01 §5`, `03 §3`).

---

## 2. Verification audit of RFCs cited in `01` and `06`

All seven RFC numbers originally referenced in `spec/01-threat-model.md` and
`spec/06-detection.md` were independently verified against `rfc-editor.org` on
2026-12-26. **All seven are finalized, published RFCs** (none are Internet-Drafts
and no erroneous RFC numbers were found):

| RFC | Exact title | Authors | Published | Status | Cited in | URL | Checked | Confidence |
|---|---|---|---|---|---|---|---|---|
| **RFC 9941** | *Secure Shell (SSH) Key Exchange Method Using Hybrid Streamlined NTRU Prime sntrup761 and X25519 with SHA-512: sntrup761x25519-sha512* | M. Friedl, J. Mojzis, S. Josefsson | 2026-04 | Final RFC | `06 §9.3, §14` | https://www.rfc-editor.org/info/rfc9941 | 2026-12-26 | `official` |
| **RFC 9958** | *Post-Quantum Cryptography for Engineers* | A. Banerjee, T. Reddy.K, D. Schoinianakis, T. Hollebeek, M. Ounsworth | 2026-06 | Final RFC (Informational) | `01 §2, §3, §10` | https://www.rfc-editor.org/info/rfc9958 | 2026-12-26 | `official` |
| **RFC 9964** | *ML-DSA for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)* | M. Prorock, O. Steele | 2026-05 | Final RFC | `06 §5.10, §14` | https://www.rfc-editor.org/info/rfc9964 | 2026-12-26 | `official` |
| **RFC 9980** | *Post-Quantum Cryptography in OpenPGP* | S. Kousidis, J. Roth, F. Strenzke, A. Wussler | 2026-06 | Final RFC | `06 §8.1, §14` | https://www.rfc-editor.org/info/rfc9980 | 2026-12-26 | `official` |
| **RFC 10024** | *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3* | K. Kwiatkowski, P. Kampanakis, B. E. Westerbaan, D. Stebila | 2026-08 | Final RFC | `01 §5, §8.1–8.2, §10`; `06 §5.10, §14` | https://www.rfc-editor.org/info/rfc10024 | 2026-12-26 | `official` |
| **RFC 10073** | *Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure* | M. Ounsworth, J. Gray, M. Pala, J. Klaußner, S. Fluhrer | 2026-11 | Final RFC | `01 §8.5`; `06 §8.1` | https://www.rfc-editor.org/info/rfc10073 | 2026-12-26 | `official` |
| **RFC 10082** | *Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in the Cryptographic Message Syntax (CMS)* | M. Ounsworth, J. Gray, J. Klaußner, D. Van Geest | 2026-11 | Final RFC | `06 §8.1` | https://www.rfc-editor.org/info/rfc10082 | 2026-12-26 | `official` |

`RFC 10042` (SSH ML-KEM hybrid KEX, 2026-08) and `RFC 9936` (CMS ML-KEM, 2026-03)
were also finalized and subsequently added to `06 §9.3, §14`.

---

## 3. Protocol standards vs active Internet-Drafts

This section strictly separates **finalized RFCs** from **active Internet-Drafts**.
Lockshift must label draft identifiers clearly as `draft` in UI, reports, and CBOM
exports, and must never describe a draft as an RFC.

### 3.1 Finalized RFCs

| Protocol | RFC | Title / scope | Published | Key identifiers / wire details | Source URL | Checked | Confidence |
|---|---|---|---|---|---|---|---|
| **TLS 1.3** | **RFC 10024** | PQ/T Hybrid Key Agreement Mechanisms for TLS 1.3 | 2026-08 | `X25519MLKEM768` (4588, **Recommended**), `SecP256r1MLKEM768` (4587), `SecP384r1MLKEM1024` (4589). | https://www.rfc-editor.org/info/rfc10024 | 2026-12-26 | `official` |
| **X.509 / PKIX** | **RFC 9881** | Algorithm Identifiers for ML-DSA | 2025-10 | OIDs `2.16.840.1.101.3.4.3.17`–`.19` (pure ML-DSA-44/65/87); HashML-DSA `.32`–`.34`; seed-based PKCS#8 option. | https://www.rfc-editor.org/info/rfc9881 | 2026-12-26 | `official` |
| **X.509 / PKIX** | **RFC 9909** | Algorithm Identifiers for SLH-DSA | 2025-12 | OIDs `2.16.840.1.101.3.4.3.20`–`.31` (SLH-DSA); HashSLH-DSA `.35`–`.46`. | https://www.rfc-editor.org/info/rfc9909 | 2026-12-26 | `official` |
| **X.509 / PKIX** | **RFC 9935** | Algorithm Identifiers for ML-KEM | 2026-03 | OIDs `2.16.840.1.101.3.4.4.1`–`.3` (ML-KEM-512/768/1024). | https://www.rfc-editor.org/info/rfc9935 | 2026-12-26 | `official` |
| **X.509 / PKIX** | **RFC 10073** | Composite ML-DSA for X.509 PKI | 2026-11 | Pairs ML-DSA with RSA (`PKCS1-v1_5`, `PSS`), ECDSA, Ed25519, or Ed448. | https://www.rfc-editor.org/info/rfc10073 | 2026-12-26 | `official` |
| **CMS / S/MIME** | **RFC 9629** | Using KEM Algorithms in CMS | 2024-08 | General `KEMRecipientInfo` structure for CMS. | https://www.rfc-editor.org/info/rfc9629 | 2026-12-26 | `official` |
| **CMS / S/MIME** | **RFC 9690** | RSA-KEM in CMS (obsoletes RFC 5990) | 2025-02 | Updates RSA-KEM to use `KEMRecipientInfo` (RFC 9629). | https://www.rfc-editor.org/info/rfc9690 | 2026-12-26 | `official` |
| **CMS / S/MIME** | **RFC 9708** | HSS/LMS Hash-Based Signatures in CMS (obsoletes RFC 8708) | 2025-01 | OID `1.2.840.113549.1.9.16.3.17` for HSS/LMS. | https://www.rfc-editor.org/info/rfc9708 | 2026-12-26 | `official` |
| **CMS / S/MIME** | **RFC 9814** | SLH-DSA Signature Algorithm in CMS | 2025-07 | SLH-DSA signed-data syntax for CMS. | https://www.rfc-editor.org/info/rfc9814 | 2026-12-26 | `official` |
| **CMS / S/MIME** | **RFC 9882** | ML-DSA Signature Algorithm in CMS | 2025-10 | ML-DSA signed-data syntax for CMS / S/MIME. | https://www.rfc-editor.org/info/rfc9882 | 2026-12-26 | `official` |
| **CMS / S/MIME** | **RFC 9936** | ML-KEM in CMS | 2026-03 | Uses RFC 9629 `KEMRecipientInfo` with ML-KEM-512/768/1024. | https://www.rfc-editor.org/info/rfc9936 | 2026-12-26 | `official` |
| **CMS / S/MIME** | **RFC 10082** | Composite ML-DSA in CMS | 2026-11 | Companion to RFC 10073 for CMS / S/MIME `SignedData`. | https://www.rfc-editor.org/info/rfc10082 | 2026-12-26 | `official` |
| **JOSE / COSE** | **RFC 9964** | ML-DSA for JOSE and COSE | 2026-05 | JWS `alg`: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, key type `AKP` (**mandates 32-byte seed-only `priv`**); COSE `-48`, `-49`, `-50`. | https://www.rfc-editor.org/info/rfc9964 | 2026-12-26 | `official` |
| **SSH** | **RFC 9941** | Hybrid `sntrup761x25519-sha512` KEX | 2026-04 | `sntrup761x25519-sha512` (standard name for `@openssh.com` variant). | https://www.rfc-editor.org/info/rfc9941 | 2026-12-26 | `official` |
| **SSH** | **RFC 10042** | PQ/T Hybrid ML-KEM KEX for SSH | 2026-08 | `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` (authors: P. Kampanakis, D. Stebila, T. Hansen). | https://www.rfc-editor.org/info/rfc10042 | 2026-12-26 | `official` |
| **IKEv2** | **RFC 9242** | Intermediate Exchange (`IKE_INTERMEDIATE`) | 2022-05 | Allows application-layer IKEv2 fragmentation (RFC 7383) for large PQ payloads between `IKE_SA_INIT` and `IKE_AUTH`. | https://www.rfc-editor.org/info/rfc9242 | 2026-12-26 | `official` |
| **IKEv2** | **RFC 9370** | Multiple Key Exchanges in IKEv2 | 2023-05 | Framework for hybrid/chained key exchanges (`ADDKE1`..`ADDKE7`). | https://www.rfc-editor.org/info/rfc9370 | 2026-12-26 | `official` |
| **OpenPGP** | **RFC 9980** | Post-Quantum Cryptography in OpenPGP | 2026-06 | Extends RFC 9580 with composite ECC+ML-KEM encryption, composite ECC+ML-DSA signatures, and standalone SLH-DSA (algorithm IDs 30–36 per `06 §8.1`). Note: GnuPG proprietary **public-key algorithm ID 8** (`PUBKEY_ALGO_KYBER`, carried in packet tags 5/6/7/14 — **not** OpenPGP packet tag 8, which is Compressed Data) is non-standard and distinct from RFC 9980 IDs 30–36. | https://www.rfc-editor.org/info/rfc9980 | 2026-12-26 | `official` |
| **HPKE** | **RFC 9180** | Hybrid Public Key Encryption (base) | 2022-02 | Classical base HPKE (`DHKEM` with X25519/X448/P-256/P-384/P-521). **Does not include ML-KEM** (see drafts below). | https://www.rfc-editor.org/info/rfc9180 | 2026-12-26 | `official` |
| **Guidance** | **RFC 9958** | Post-Quantum Cryptography for Engineers | 2026-06 | Informational engineering guide; confirms AES-128 remains secure in practice and confidentiality migrates first. | https://www.rfc-editor.org/info/rfc9958 | 2026-12-26 | `official` |

### 3.2 Active Internet-Drafts (NOT finalized RFCs)

| Protocol | Draft identifier | Scope | Status (2026-12-26) | Source URL | Checked | Confidence |
|---|---|---|---|---|---|---|
| **TLS 1.3** | `draft-ietf-tls-mlkem` | Standalone (pure) ML-KEM key agreement (`MLKEM512/768/1024`, NamedGroups 512–514) | **Internet-Draft** (not RFC) | https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/ | 2026-12-26 | `official` |
| **TLS 1.3** | `draft-ietf-tls-mldsa` | ML-DSA authentication / certificates in TLS 1.3 | **Internet-Draft** (not RFC) | https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/ | 2026-12-26 | `official` |
| **JOSE / COSE** | `draft-ietf-jose-pq` (and composite JOSE/COSE drafts) | PQ/T composite signatures and KEMs for JOSE | **Internet-Draft** (not RFC) | https://datatracker.ietf.org/doc/draft-ietf-jose-pq/ | 2026-12-26 | `official` |
| **COSE** | `draft-ietf-cose-hpke` / `draft-ietf-cose-hpke-pq-pqt` | HPKE and PQ/T HPKE integration for COSE | **Internet-Draft** (not RFC) | https://datatracker.ietf.org/doc/draft-ietf-cose-hpke/ | 2026-12-26 | `official` |
| **SSH** | OpenSSH vendor extension `ssh-mldsa44-ed25519` | Hybrid PQ host/user signature in OpenSSH 10.4 (experimental `@openssh.com`) / 10.6 (un-suffixed) | **Implementation extension** (not an RFC) | https://www.openssh.com/txt/release-10.6 | 2026-12-26 | `official` |
| **IKEv2** | `draft-ietf-ipsecme-ikev2-mlkem` | ML-KEM parameter sets and integration for IKEv2 (uses RFC 9242 + RFC 9370) | **Internet-Draft / RFC Editor queue** (no RFC number assigned yet) | https://datatracker.ietf.org/doc/draft-ietf-ipsecme-ikev2-mlkem/ | 2026-12-26 | `secondary` |
| **HPKE** | `draft-ietf-hpke-pq` | Pure ML-KEM and hybrid PQ/T KEMs (`MLKEM768-X25519`, `MLKEM768-P256`, `MLKEM1024-P384`) for HPKE | **Internet-Draft** (not RFC) | https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/ | 2026-12-26 | `official` |
| **HPKE** | `draft-ietf-hpke-hpke` | Core HPKE update succeeding RFC 9180 | **Internet-Draft** (not RFC) | https://datatracker.ietf.org/doc/draft-ietf-hpke-hpke/ | 2026-12-26 | `official` |
| **HPKE / CFRG** | `draft-connolly-cfrg-xwing-kem` | X-Wing general-purpose hybrid KEM (`X25519` + `ML-KEM-768` + SHA3-256 combiner) | **Internet-Draft** (not RFC) | https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/ | 2026-12-26 | `official` |
| **DNSSEC** | `draft-kaizer-dnsop-ml-dsa-mtl-dnssec`, `draft-jabley-dnsop-pq-dnssec-transition`, `draft-sheth-pqc-dnssec-strategy`, `draft-ietf-dnsop-selective-rrsig`, `draft-ietf-dnsop-multi-alg-rules` | PQ DNSSEC algorithms (MTU ~1232 B challenge), Merkle Tree Ladders (MTL), transition rules | **Internet-Drafts** (no finalized PQ DNSSEC RFC exists) | https://datatracker.ietf.org/wg/dnsop/about/ | 2026-12-26 | `official` |

---

## 4. Complete parameter-set and byte-size table

### 4.1 Raw specification sizes (in bytes)

| Algorithm / parameter set | Standard / status | NIST cat. | Math family | Stateful? | Public key (B) | Private key (B) | Ciphertext / Sig (B) | Shared secret (B) | Source URL | Checked | Confidence |
|---|---|---|---|---|---:|---:|---:|---:|---|---|---|
| **ML-KEM-512** | FIPS 203 (Final) | 1 | Module-LWE | Stateless | 800 | 1,632 (or 64 seed) | 768 | 32 | https://csrc.nist.gov/pubs/fips/203/final | 2026-12-26 | `official` |
| **ML-KEM-768** | FIPS 203 (Final) | 3 | Module-LWE | Stateless | 1,184 | 2,400 (or 64 seed) | 1,088 | 32 | https://csrc.nist.gov/pubs/fips/203/final | 2026-12-26 | `official` |
| **ML-KEM-1024** | FIPS 203 (Final) | 5 | Module-LWE | Stateless | 1,568 | 3,168 (or 64 seed) | 1,568 | 32 | https://csrc.nist.gov/pubs/fips/203/final | 2026-12-26 | `official` |
| **ML-DSA-44** | FIPS 204 (Final) | 2 | Module-LWE/SIS | Stateless | 1,312 | 2,560 (or 32 seed) | 2,420 | — | https://csrc.nist.gov/pubs/fips/204/final | 2026-12-26 | `official` |
| **ML-DSA-65** | FIPS 204 (Final) | 3 | Module-LWE/SIS | Stateless | 1,952 | 4,032 (or 32 seed) | 3,309 | — | https://csrc.nist.gov/pubs/fips/204/final | 2026-12-26 | `official` |
| **ML-DSA-87** | FIPS 204 (Final) | 5 | Module-LWE/SIS | Stateless | 2,592 | 4,896 (or 32 seed) | 4,627 | — | https://csrc.nist.gov/pubs/fips/204/final | 2026-12-26 | `official` |
| **SLH-DSA-SHA2-128s** | FIPS 205 (Final) | 1 | Hash (SHA-2) | Stateless | 32 | 64 | 7,856 | — | https://csrc.nist.gov/pubs/fips/205/final | 2026-12-26 | `official` |
| **SLH-DSA-SHAKE-128s** | FIPS 205 (Final) | 1 | Hash (SHAKE) | Stateless | 32 | 64 | 7,856 | — | https://csrc.nist.gov/pubs/fips/205/final | 2026-12-26 | `official` |
| **SLH-DSA-SHA2-128f** | FIPS 205 (Final) | 1 | Hash (SHA-2) | Stateless | 32 | 64 | 17,088 | — | https://csrc.nist.gov/pubs/fips/205/final | 2026-12-26 | `official` |
| **SLH-DSA-SHAKE-128f** | FIPS 205 (Final) | 1 | Hash (SHAKE) | Stateless | 32 | 64 | 17,088 | — | https://csrc.nist.gov/pubs/fips/205/final | 2026-12-26 | `official` |
| **SLH-DSA-SHA2-192s** | FIPS 205 (Final) | 3 | Hash (SHA-2) | Stateless | 48 | 96 | 16,224 | — | https://csrc.nist.gov/pubs/fips/205/final | 2026-12-26 | `official` |
| **SLH-DSA-SHAKE-192s** | FIPS 205 (Final) | 3 | Hash (SHAKE) | Stateless | 48 | 96 | 16,224 | — | https://csrc.nist.gov/pubs/fips/205/final | 2026-12-26 | `official` |
| **SLH-DSA-SHA2-192f** | FIPS 205 (Final) | 3 | Hash (SHA-2) | Stateless | 48 | 96 | 35,664 | — | https://csrc.nist.gov/pubs/fips/205/final | 2026-12-26 | `official` |
| **SLH-DSA-SHAKE-192f** | FIPS 205 (Final) | 3 | Hash (SHAKE) | Stateless | 48 | 96 | 35,664 | — | https://csrc.nist.gov/pubs/fips/205/final | 2026-12-26 | `official` |
| **SLH-DSA-SHA2-256s** | FIPS 205 (Final) | 5 | Hash (SHA-2) | Stateless | 64 | 128 | 29,792 | — | https://csrc.nist.gov/pubs/fips/205/final | 2026-12-26 | `official` |
| **SLH-DSA-SHAKE-256s** | FIPS 205 (Final) | 5 | Hash (SHAKE) | Stateless | 64 | 128 | 29,792 | — | https://csrc.nist.gov/pubs/fips/205/final | 2026-12-26 | `official` |
| **SLH-DSA-SHA2-256f** | FIPS 205 (Final) | 5 | Hash (SHA-2) | Stateless | 64 | 128 | 49,856 | — | https://csrc.nist.gov/pubs/fips/205/final | 2026-12-26 | `official` |
| **SLH-DSA-SHAKE-256f** | FIPS 205 (Final) | 5 | Hash (SHAKE) | Stateless | 64 | 128 | 49,856 | — | https://csrc.nist.gov/pubs/fips/205/final | 2026-12-26 | `official` |
| **FN-DSA-512** *(target)* | FIPS 206 (**Not final**) | 1 | NTRU lattice | Stateless | 897 | 1,281 *(impl.)* | 666 (fixed target) | — | https://csrc.nist.gov/projects/post-quantum-cryptography | 2026-12-26 | `secondary` |
| **FN-DSA-1024** *(target)* | FIPS 206 (**Not final**) | 5 | NTRU lattice | Stateless | 1,793 | 2,305 *(impl.)* | 1,280 (fixed target) | — | https://csrc.nist.gov/projects/post-quantum-cryptography | 2026-12-26 | `secondary` |
| **HQC-128** *(submission)* | FIPS TBD (**Not final**) | 1 | Code (QCSD) | Stateless | 2,249 *(or 2,241)* | 2,289 *(or 2,305 / 32 seed)* | 4,497 *(or 4,433)* | 32 / 64 | https://csrc.nist.gov/pubs/ir/8545/final | 2026-12-26 | `secondary` |
| **HQC-192** *(submission)* | FIPS TBD (**Not final**) | 3 | Code (QCSD) | Stateless | 4,522 *(or 4,514)* | 4,562 *(or 4,586 / 32 seed)* | 9,042 *(or 8,978)* | 32 / 64 | https://csrc.nist.gov/pubs/ir/8545/final | 2026-12-26 | `secondary` |
| **HQC-256** *(submission)* | FIPS TBD (**Not final**) | 5 | Code (QCSD) | Stateless | 7,245 *(or 7,237)* | 7,285 *(or 7,317 / 32 seed)* | 14,485 *(or 14,421)* | 32 / 64 | https://csrc.nist.gov/pubs/ir/8545/final | 2026-12-26 | `secondary` |
| **LMS/HSS** (`LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W4`) | SP 800-208 / RFC 8554 (Final) | Param-dep. | Hash (Merkle) | **Stateful** | **56** (`4+4+16+32`) | Param-dep. | **2,508** LMS (**2,512** HSS 1-lvl) | — | https://www.rfc-editor.org/info/rfc8554 | 2026-12-26 | `standard-derived` |
| **XMSS/XMSS^MT** | SP 800-208 / RFC 8391 (Final) | Param-dep. | Hash (Merkle) | **Stateful** | ~64 (single tree) | Param-dep. | ~2,500–8,000+ (by h, d) | — | https://csrc.nist.gov/pubs/sp/800/208/final | 2026-12-26 | `standard-derived` (range) / `unverified` (per-OID table) |
| **RSA-2048** *(classical)* | FIPS 186-5 | 0 (Shor) | Integer factoring | Stateless | 256 (mod) | 1,217 (DER) | 256 | — | `lab/results/sizes-openssl-4.1.1.txt` | 2026-12-26 | `lab-measured` |
| **RSA-3072** *(classical)* | FIPS 186-5 | 0 (Shor) | Integer factoring | Stateless | 384 (mod) | 1,793 (DER) | 384 | — | `lab/results/sizes-openssl-4.1.1.txt` | 2026-12-26 | `lab-measured` |
| **P-256** *(classical, warned)* | FIPS 186-5 | 0 (Shor) | ECDLP | Stateless | 65 (uncomp., `standard-derived`) | 32 (`standard-derived`) | 71–72 DER (`lab-measured`); 64 raw (`standard-derived`) | 32 (`standard-derived`) | https://csrc.nist.gov/pubs/fips/186-5/final ; `lab/results/sizes-go-1.27.5.txt` | 2026-12-26 | `standard-derived` / `lab-measured` (DER sig) |
| **P-384** *(classical, stopgap)* | FIPS 186-5 | 0 (Shor) | ECDLP | Stateless | 97 (uncomp., `standard-derived`) | 48 (`standard-derived`) | 102–103 DER (`lab-measured`); 96 raw (`standard-derived`) | 48 (`standard-derived`) | https://csrc.nist.gov/pubs/fips/186-5/final ; `lab/results/sizes-go-1.27.5.txt` | 2026-12-26 | `standard-derived` / `lab-measured` (DER sig) |
| **X25519 / Ed25519** *(warned)* | RFC 7748 / 8032 | 0 (Shor) | ECDLP | Stateless | 32 (`lab-measured` X25519) | 32 (`standard-derived`) | 64 Ed25519 sig (`lab-measured`) | 32 X25519 (`standard-derived`) | https://www.rfc-editor.org/info/rfc7748 ; `lab/results/sizes-openssl-4.1.1.txt` | 2026-12-26 | `standard-derived` / `lab-measured` (pub/sig) |
| **X448** *(classical, stopgap)* | RFC 7748 | 0 (Shor) | ECDLP | Stateless | 56 (`lab-measured`) | 56 (`standard-derived`) | — | 56 (`standard-derived`) | https://www.rfc-editor.org/info/rfc7748 ; `lab/results/sizes-openssl-4.1.1.txt` | 2026-12-26 | `standard-derived` / `lab-measured` (pub) |

*Note on HQC byte sizes:* Submission vs Round-4/NIST IR 8545 (2025-03-11) revisions differ by 8 B on `pk`, 16/24/32 B on expanded `sk` (`2,289/4,562/7,285` vs `2,305/4,586/7,317`), and 64 B on `ct` depending on seed/salt packing; re-verify exact values against the final HQC FIPS once published.

*Note on LMS/HSS closed-form signature size (RFC 8554 §3 & §5.4, adopted by SP 800-208):*
`lms_sig_bytes = 4 (q) + 4 (otstype) + 4 (lmstype) + n*(p + 1) + m*h = 12 + n(p + 1) + m·h` (HSS adds `4` bytes for level count `L` on a 1-level tree). For `LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W4` (`n = m = 32`, `p = 67`, `h = 10`): `12 + 32×68 + 32×10 = 2,508 B` (`2,512 B` HSS 1-level). Always compute from the exact OID/parameter set rather than hard-coding one figure.

### 4.2 Hybrid TLS 1.3 key-share sizes and wire order (RFC 10024)

**Wire concatenation order is NOT identical across groups** — per SP 800-56Cr2,
`X25519MLKEM768` places the FIPS-approved component (`ML-KEM-768`) **first**,
whereas `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` place the classical ECDH
component **first**:

| Group (IANA name) | Codepoint | Recommendation | Client `key_share` wire order & total (B) | Server `key_share` wire order & total (B) | Source URL | Checked | Confidence |
|---|---:|---|---|---|---|---|---|
| `X25519MLKEM768` | `4588` | **Recommended** (default) | **`ML-KEM-768 \|\| X25519`**: `1184 \|\| 32` = **1,216** | **`ML-KEM-768 \|\| X25519`**: `1088 \|\| 32` = **1,120** | https://www.rfc-editor.org/info/rfc10024 | 2026-12-26 | `official` |
| `SecP256r1MLKEM768` | `4587` | Allowed | **`SecP256r1 \|\| ML-KEM-768`**: `65 \|\| 1184` = **1,249** | **`SecP256r1 \|\| ML-KEM-768`**: `65 \|\| 1088` = **1,153** | https://www.rfc-editor.org/info/rfc10024 | 2026-12-26 | `official` |
| `SecP384r1MLKEM1024` | `4589` | Allowed (long-lived / CNSA-like) | **`SecP384r1 \|\| ML-KEM-1024`**: `97 \|\| 1568` = **1,665** | **`SecP384r1 \|\| ML-KEM-1024`**: `97 \|\| 1568` = **1,665** | https://www.rfc-editor.org/info/rfc10024 | 2026-12-26 | `official` |

### 4.3 Lab-measured ASN.1 / DER / PEM / JWT sizes cross-check (`2026-12-26`)

Measured directly by `@lab` in `lab/results/sizes-go-1.27.5.txt` (Go 1.27.5 `linux/amd64`), `lab/results/jwt-sizes-go-1.27.5.txt` (Go 1.27.5 real-signed JWS + `Set-Cookie`/`Authorization` headers), and `lab/results/sizes-openssl-4.1.1.txt` (OpenSSL 4.1.1 `linux-x86_64`). All raw byte lengths match §4.1. Note the critical **PKCS#8 private-key encoding difference**: Go 1.27.5 marshals the RFC 9881 **32-byte seed** (`54 B` DER), whereas OpenSSL 4.1.1 emits the **expanded** key by default (`2,626` / `4,098` / `4,962 B` DER for ML-DSA; `1,730` / `2,498` / `3,266 B` DER for ML-KEM).

| Algorithm | SPKI DER (B) | PKCS#8 DER Go 1.27.5 (B) | PKCS#8 DER OpenSSL 4.1.1 (B) | Sig / CT (B) | Leaf DER Go / OSSL (B) | Leaf PEM Go / OSSL (B) | JWT `sizes-go` / `jwt-sizes-go` (B) | `Set-Cookie` `jwt-sizes-go` (B) | Checked | Confidence |
|---|---:|---:|---:|---:|---|---|---:|---:|---|---|
| **ML-KEM-512** | 822 | — | 1,730 | 768 (CT) | — | — | — | — | 2026-12-26 | `lab-measured` |
| **ML-KEM-768** | 1,206 | — | 2,498 | 1,088 (CT) | — | — | — | — | 2026-12-26 | `lab-measured` |
| **ML-KEM-1024** | 1,590 | — | 3,266 | 1,568 (CT) | — | — | — | — | 2026-12-26 | `lab-measured` |
| **ML-DSA-44** | 1,334 | 54 *(seed)* | 2,626 *(expanded)* | 2,420 | 4,037 / 4,024 | 5,523 / 5,506 | 3,519 / 3,519 | 3,579 | 2026-12-26 | `lab-measured` |
| **ML-DSA-65** | 1,974 | 54 *(seed)* | 4,098 *(expanded)* | 3,309 | 5,566 / 5,553 | 7,594 / 7,574 | 4,704 / 4,704 | **4,764** | 2026-12-26 | `lab-measured` |
| **ML-DSA-87** | 2,614 | 54 *(seed)* | 4,962 *(expanded)* | 4,627 | 7,524 / 7,511 | 10,243 / 10,227 | 6,462 / 6,462 | **6,522** | 2026-12-26 | `lab-measured` |
| **SLH-DSA-SHA2-128s** | 50 | — | 84 | 7,856 | — / 8,176 | — / 11,129 | — | — | 2026-12-26 | `lab-measured` |
| **SLH-DSA-SHA2-128f** | 50 | — | 84 | 17,088 | — / 17,408 | — / 23,629 | — | — | 2026-12-26 | `lab-measured` |
| **SLH-DSA-SHA2-192s** | 66 | — | 116 | 16,224 | — / 16,560 | — / 22,479 | — | — | 2026-12-26 | `lab-measured` |
| **SLH-DSA-SHA2-192f** | 66 | — | 116 | 35,664 | — / 36,000 | — / 48,804 | — | — | 2026-12-26 | `lab-measured` |
| **SLH-DSA-SHA2-256s** | 82 | — | 150 | 29,792 | — / 30,144 | — / 40,874 | — | — | 2026-12-26 | `lab-measured` |
| **SLH-DSA-SHA2-256f** | 82 | — | 150 | 49,856 | — / 50,208 | — / 68,044 | — | — | 2026-12-26 | `lab-measured` |
| **RSA-2048** | 294 | 1,219 | 1,217 | 256 | 837 / 824 | 1,188 / 1,172 | 628 / 636 | 696 | 2026-12-26 | `lab-measured` |
| **RSA-3072** | 422 | 1,793 | 1,793 | 384 | 1,093 / 1,080 | 1,537 / 1,517 | 798 / 806 | 866 | 2026-12-26 | `lab-measured` |
| **RSA-4096** | 550 | 2,374 | 2,374 | 512 | 1,349 / 1,336 | 1,883 / 1,866 | 969 / — | — | 2026-12-26 | `lab-measured` |
| **P-256** | 91 | 138 | 138 | 71–72 | 442 / 427 | 656 / 635 | 372 / 372 | 432 | 2026-12-26 | `lab-measured` |
| **P-384** | 120 | 185 | 185 | 102–103 | 502 / 490 | 737 / 721 | 414 / 414 | 474 | 2026-12-26 | `lab-measured` |
| **Ed25519** | 44 | 48 | 48 | 64 | 377 / 364 | 566 / 550 | 375 / 372 | 432 | 2026-12-26 | `lab-measured` |

*Why classical JWT lengths differ slightly between the two lab files:* `sizes-go-1.27.5.txt` (`RS256`, `Ed25519` header strings + synthetic claim JSON) and `jwt-sizes-go-1.27.5.txt` (`RS256(2048)`/`RS256(3072)`/`EdDSA` real-signed JWS) used slightly different header/claim string lengths (`+8 B` on RSA, `-3 B` on EdDSA). ML-DSA lengths are identical in both (`3,519 / 4,704 / 6,462 B`). *Cookie/header impact:* A sample `ML-DSA-65` JWT is `4,704 B` (`Set-Cookie` `4,764 B`), exceeding the ~4,096 B single-cookie limit in browsers (see `08-recipes.md`). *Lab certs:* minimal SANs, no SCTs/OCSP/AIA — production certificates are larger. Go 1.27.5 `crypto/tls` also successfully served ML-DSA-44/65/87 certificate chains and a mixed P-384 CA + ML-DSA-65 leaf chain (`leafDER=2313`, `caDER=441`, total `2754 B`) in `lab/results/go-1.27.5-tls.txt` (`lab-measured`, 2026-12-26).

---

## 5. Library and runtime support matrix

| Library / runtime | ML-KEM / Hybrid TLS | ML-DSA / SLH-DSA | Key version traps & caveats | Source URL | Checked | Confidence |
|---|---|---|---|---|---|---|
| **OpenSSL** | `>= 3.5.0` LTS (released 2025-04-08, default `X25519MLKEM768` preferred); `4.0.0` (2026-04-14), `4.1.1` lab-verified | `>= 3.5.0` (ML-DSA, SLH-DSA) | **CVE-2026-2673** (3.5.0–3.5.5, 3.6.0–3.6.1): `DEFAULT` keyword flattens security tuples and skips HRR (`06 §6.2`). Fixed in `3.5.6` / `3.6.2` / `4.0+`. Flat `:` vs tiered `/` syntax trap (`06 §7`). | https://openssl-library.org/news/openssl-3.5-notes/ ; https://nvd.nist.gov/vuln/detail/CVE-2026-2673 | 2026-12-26 | `official` |
| **Go** | `>= 1.24`: `X25519MLKEM768` on by default; `>= 1.26`: `SecP256r1/SecP384r1MLKEM*`; `>= 1.27`: `MLKEM1024` opt-in, `crypto/hpke` PQ KEMs (`draft-ietf-hpke-pq`) | `>= 1.27`: `crypto/mldsa`, `x509.MLDSA44/65/87`, `tls.MLDSA*` (lab-verified serving chains in `go-1.27.5-tls.txt`) | **Trap:** `go.mod` `go` line controls `GODEBUG` defaults — `go 1.23` compiles classical-only even with Go 1.27.5 toolchain (`06 §5.1, §9.1`). | https://go.dev/doc/go1.27 ; `lab/results/go-1.27.5-tls.txt` | 2026-12-26 | `official` / `lab-measured` |
| **BoringSSL / AWS-LC** | BoringSSL main branch (rolling, unversioned) supports `X25519MLKEM768`; AWS-LC FIPS 3.0+ includes ML-KEM (`CMVP` cert number/date not verified here — do not assert `"first"`) | AWS-LC / BoringSSL rolling support (`MLDSA*`); exact SLH-DSA release gate **`unverified`** | Confirm exact commit/release for pinned BoringSSL snapshots; verify active NIST CMVP certificate before claiming FIPS 140-3 validation scope. | https://github.com/aws/aws-lc/releases | 2026-12-26 | `secondary` / `unverified` |
| **rustls** | `>= 0.23.27` with default `aws-lc-rs` provider prefers `X25519MLKEM768`; `< 0.23.27` requires `prefer-post-quantum` feature | TLS PQ certs: via `aws-lc-rs`/custom provider; exact built-in gate **`unverified`** | `ring` provider has **no** ML-KEM. `default-features = false` drops PQ preference (`06 §5.7, §6.2`). | https://docs.rs/rustls/ | 2026-12-26 | `official` / `unverified` |
| **Node.js** | `22.20.0+` / `24.5.0+` reported to bundle OpenSSL 3.5+ (`X25519MLKEM768` default; `24.24.0` w/ OpenSSL `3.5.10` lab-verified in `probe-instrument-r.txt`) | `node:crypto` exposes ML-KEM `encapsulate`/`decapsulate` and ML-DSA `sign`/`verify` on OpenSSL 3.5+ builds | Node 20 bundles OpenSSL 3.0 (no hybrid). Distro-packaged Node links system OpenSSL — always check `process.versions.openssl`. Exact patch gate for 22.x backports by OS **`unverified`**. | `lab/results/probe-instrument-r.txt` ; https://nodejs.org/en/about/previous-releases | 2026-12-26 | `lab-measured` (`24.24.0`) / `secondary` (`22.20+`/`24.5+`) / `unverified` (distro backports) |
| **Python `cryptography`** | `ssl` module follows **system/image OpenSSL** (`set_groups` added in Python 3.15; `3.14.10` w/ OpenSSL `3.5.10` lab-verified in `probe-instrument-r.txt`); `cryptography` wheels bundle their own OpenSSL (`46`: 3.5, `47`: 4.0) | `cryptography >= 47.0.0` adds hazard/key interfaces for ML-KEM/ML-DSA; `>= 48.0.0` supports ML-KEM/ML-DSA with OpenSSL `>= 3.5.0` | `cryptography`'s bundled OpenSSL does **not** upgrade Python's `ssl` module (`06 §6.2`). `python:3.13-slim-bookworm` (Debian 12, OpenSSL 3.0) stays classical-only. | https://cryptography.io/en/latest/changelog/ ; `lab/results/probe-instrument-r.txt` | 2026-12-26 | `official` / `lab-measured` |
| **OpenJDK** | **JDK 27** (`JEP 527`): hybrid TLS 1.3 (`X25519MLKEM768`); **JDK 25**: backport reported, exact patch gate **`unverified`**; JDK 21/17 planned for 2027 | **JDK 24** (`JEP 496` ML-KEM, `JEP 497` ML-DSA); JDK 21.0.13 has ML-KEM algorithm only, not TLS group (`06 §6.2`) | Verify exact runtime via `jdk.tls.namedGroups` and JSSE provider listing — do not assume LTS minor updates include JEP 527. | https://openjdk.org/jeps/527 ; https://openjdk.org/jeps/496 ; https://openjdk.org/jeps/497 | 2026-12-26 | `official` (JEPs) / `unverified` (JDK 25 patch) |
| **.NET** | Linux: follows OpenSSL `>= 3.5`; Windows: Schannel hybrid ships **off** and must be enabled by policy / `Enable-TlsEccCurve` (`06 §5.5, §6.2`) | **.NET 10**: `MLKem`, `MLDsa`, `SlhDsa`, `CompositeMLDsa` in `System.Security.Cryptography` (Linux OpenSSL 3.5+, Windows 11 CNG; macOS not yet supported) | Always check `*.IsSupported` at runtime; classes do not derive from `AsymmetricAlgorithm`. | https://learn.microsoft.com/en-us/dotnet/standard/security/ | 2026-12-26 | `official` |
| **BouncyCastle** | Java `1.79+` (Oct 2024) / `1.8x`: algorithm & CMS/X.509 PQC; exact JSSE hybrid TLS default gate **`unverified`** | Java `1.79+` supports FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA); `1.8x` refines PKCS#8 interop | Check C# BouncyCastle version parity explicitly — **`unverified`** here. | https://www.bouncycastle.org/documentation/release-notes/ | 2026-12-26 | `secondary` (exact 1.79 tag URL not pinned) / `unverified` (C#, JSSE) |
| **wolfSSL** | `>= 5.7.4` (Dec 2024) adds ML-KEM; `5.9.x` updates in 2026; exact default-on TLS gate **`unverified`** | ML-DSA / SLH-DSA build-flag gated; exact minimum version gate **`unverified`** | Compile-time flags determine enabled PQ algorithms (`--enable-mlkem`, etc.). | https://www.wolfssl.com/docs/release-notes/ | 2026-12-26 | `secondary` / `unverified` |
| **GnuTLS** | `>= 3.8.8` / `3.8.9` (late 2024–Feb 2025) adds experimental/standard ML-KEM & ML-DSA; `3.8.13` (Apr 2026); exact default-on priority gate **`unverified`** | ML-DSA supported in 3.8.9+; exact SLH-DSA gate **`unverified`** | Check distro priority string (`/etc/crypto-policies/config`). | https://www.gnutls.org/news.html | 2026-12-26 | `secondary` / `unverified` |
| **OpenSSH** | `>= 9.0` (Apr 2022): `sntrup761x25519-sha512@openssh.com` default; `>= 9.9` (Sep 2024): adds `mlkem768x25519-sha256`; `>= 10.0` (Apr 2025): prefers `mlkem768x25519-sha256`; `>= 10.1`: `WarnWeakCrypto` | `10.4` (Jul 2026): experimental `ssh-mldsa44-ed25519@openssh.com`; **`10.6` (Oct 2026)**: un-suffixed `ssh-mldsa44-ed25519` (keys from 10.4 must be regenerated) | RFC 4253 §7.1: **client's** first mutually supported KEX wins. Verified locally on `10.6p2` (`lab/results/openssh-10.6p2.txt`). | https://www.openssh.org/pq.html ; https://www.openssh.com/txt/release-10.4 ; https://www.openssh.com/txt/release-10.6 | 2026-12-26 | `official` / `lab-measured` |
| **strongSwan** | `>= 6.0.0` (Dec 2024): RFC 9242/9370 + ML-KEM (`ke1_mlkem768`); `6.0.2+` default includes supported PQ methods (`06 §7`) | `>= 6.2.0` (Dec 2026): ML-DSA and composite keys/signatures | Hybrid only when `keN_mlkem*` appears in both `proposals` **and** `esp_proposals` (`CFG-STRONGSWAN`). | https://github.com/strongswan/strongswan/releases/tag/6.2.0 | 2026-12-26 | `official` |
| **`age`** | `>= 1.3` (`age1pq1...`, `AGE-SECRET-KEY-PQ-1`, `mlkem768x25519` stanza via `-pq`); **`1.4.0` (Dec 2026)**: `age-keygen` defaults to post-quantum hybrid keys and warns on legacy X25519 keys | N/A (encryption tool only) | Hybrid recipient keys are **not** readable by `age < 1.3`. Not tested locally (`age` binary not installed). | https://github.com/FiloSottile/age/releases/tag/v1.4.0 | 2026-12-26 | `secondary` (release page not directly opened; verify tag before marking `on`) |
| **JOSE libraries** *(spot-check)* | — | npm `jose` `6.3.1` supports ML-DSA; PyPI `PyJWT` `2.15.1` and Go `golang-jwt/jwt` `5.4.0` do **not** | Check library version before recommending `ML-DSA-44/65/87` in JWT recipes. | https://www.npmjs.com/package/jose ; https://pypi.org/project/PyJWT/ ; https://github.com/golang-jwt/jwt/releases | 2026-12-26 | `secondary` (exact per-version changelog not re-fetched here) |

---

## 6. Open points

- **FIPS 206 (FN-DSA)** and **HQC FIPS** publication dates: neither has an official initial public draft as of 2026-12-26.
- **NIST revised deprecation timeline**: announced 2026-12-03, no new dates released yet.
- **Unverified library gates**: exact patch versions for JDK 25 JEP 527 backport, BoringSSL/AWS-LC SLH-DSA & CMVP cert number, BouncyCastle C# parity, wolfSSL/GnuTLS default-on TLS switches, `age 1.4.0` direct release tag verification, and per-OID XMSS byte table entries must be verified before shipping hard `on`/`off` rules in `internal/kb`.
