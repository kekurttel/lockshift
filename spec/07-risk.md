# Risk and order

A single blended score hides reasoning and mixes incompatible threats. Lockshift therefore **never produces one magic score**. Every ranked item shows:
1. its **lane / classical status**,
2. its **operational deadline** (when applicable, e.g. public P-256 CA browser dates),
3. its **Mosca arithmetic in words** (two separate clocks: read-later and forge-later),
4. its **diversity / policy flags** (`lattice-only`, `mlkem-512-discouraged`, profile demands), and
5. its **knowledge-base freshness status** (warning banner if KB > 45 days old).

All date calculations use an **injected clock** (`--as-of`, defaulting to system UTC date); no engine function calls `time.Now()` (`14 §2`). In the worked examples below, the injected clock is **`2026-12-26`**.

## 1. Two clocks + operational deadline lane

### 1.1 Read-later clock (confidentiality)

Applies to `use: transport-kex` and `use: data-encryption` (TLS/SSH/IKEv2/OpenVPN key exchange, RSA-OAEP, ECIES, JWE, `age`, KMS key wrap).

```
slack_read = (Q_family - today) - M - S    (years, exact day delta / 365.25)
```

- `S`: years the data generated or transmitted today must remain confidential (from `DataClass.secret_for`).
- `M`: years required to migrate this system (editable estimate on `System` / `Step`).
- `Q_family`: planning year/date for a fault-tolerant quantum computer (a large error-corrected quantum computer) capable of breaking **that algorithm family** (`Q_ecc256`, `Q_rsa2048`, `Q_ecc384`, `Q_rsa3072`).
  - **No single "RSA-2048/P-256" technical threshold:** published resource estimates indicate 256-bit elliptic curves require a **smaller** fault-tolerant quantum computer than RSA-2048 (`01 §4`). **Shipped regulatory profiles** supply a single profile planning date across families (e.g. `baseline-nist`: `2030-12-31` deprecated / `2035-12-31` disallowed — explicitly labelled *profile planning date, not a predicted Q-day*). **Custom scenarios** may specify separate `Q_ecc256` and `Q_rsa2048` (`AU-16`).
- **Interpretation (plain English):** `slack_read` is the **years of safety margin left** against the active planning date. `slack_read < 0` means data encrypted today exceeds the planning window (band `now`). Turning on hybrid key exchange stops *future* harvesting; it **cannot** protect traffic or files already recorded.

### 1.2 Forge-later clock (authenticity & integrity)

Applies to `use: transport-auth`, `use: code-signing`, `use: document-signing`, and `use: token`.

```
slack_forge = (Q_family - today) - M - V    (years, exact day delta / 365.25)
```

- `V`: years a signature created today must remain trustworthy (minutes/hours for a JWT, months for a TLS leaf cert, 15–20 years for firmware roots, 30+ years for legal documents).
- **Timestamp nuance:** Signatures created *before* `Q_family` and anchored by a trusted timestamp (e.g., RFC 3161 with a PQ-safe TSA) may retain historical validity; that is recorded as an explanatory note, **never** an automatic pass.

### 1.3 Operational deadlines (separate from forge-later!)

December 2026 introduced fixed **non-quantum** browser distrust dates for **public** P-256 CA chains (`01 §5`, `03`):

| Date | Authority | Scope | Status (as of `2026-12-26`) | Provenance |
|---|---|---|---|---|
| `2026-12-10` | Apple Root Program | No new P-256 subordinate CAs | **in effect (since 2026-12-10)** | secondary (`01 [W5]`) |
| `2027-01-15` | Apple Root Program | P-256 CA keys may not sign new subscriber certs | upcoming (20 days) | secondary (`01 [W5]`) — confirm with Apple |
| `2027-02-23` | Microsoft Windows | Plan to withdraw trust in P-256 **root** certs | upcoming (59 days) | secondary (`01 [B1]`, BSI reporting Microsoft plan) |
| `2027-03-15` | Chrome & Edge | Reject any TLS chain with a P-256 **CA** key (leaf keys unaffected for now) | upcoming (79 days) | official (`01 [W1][W2][W4]`) |
| `2027-03-15` | Mozilla Firefox | P-256 **CA** distrust alignment (per `03 §3`) | upcoming (79 days) | official (`03 §3`, verify exact wording at `[W3]`) |
| `2027-03-15` | Apple Root Program | Block P-256 **CA** certs for every trust purpose | upcoming (79 days) | secondary (`01 [W5]`) — confirm with Apple |

Rules:
- These dates are **operational outages**, independent of any quantum computer. They appear in their own **`operational`** lane above normal Mosca bands and turn red strictly against the calendar date.
- **Public vs private PKI (`06 §8.1`):** Chrome/Edge/Apple rules apply only to chains terminating in a **public root** (matched against the bundled root list in `internal/kb/roots/`). Private PKIs still carry `classical: warned` and `quantum: broken`, with the note `"browser distrust dates do not cover private PKI"`.
- A chain whose root cannot be determined is marked `scope: unknown` and escalated with a question.

## 2. Crisp boundary: `broken` vs `weak` vs `warned` vs `ok`

Every finding maps unambiguously to exactly one classical classification (consistent with `01 §2`, `01 §8.9`, `05`, `06 §3`):

| Classification | Definition | Exact examples | Allowed wording |
|---|---|---|---|
| **`classical: broken`** | Practical classical break exists, security margin collapsed below modern minimum, or critical exposure today | RSA < 2048 (`1024`, `512`), DH < 2048, **DSA < 2048** (`1024`), ECC < 224-bit, MD5/SHA-1 **in signatures or certificates**, DES, RC4, SSLv3, TLS 1.0/1.1, JWT `alg: none`, world-readable/git-tracked private key (`KEY-EXPOSED`) | "Broken classically today; fix regardless of quantum" |
| **`classical: weak`** | Deprecated/legacy margin below 128-bit classical target or obsolete standard without immediate practical break | 3DES (112-bit symmetric), DSA ≥ 2048 (obsolete per FIPS 186-5), abandoned/weak libraries (`DEP-*-W`), SHA-1 in non-signature security contexts where flagged (`06 §3`) | "Classically weak / legacy; phase out" |
| **`classical: warned`** | Official agency precautionary advice exists (`01 §5`, BSI/ANSSI Dec 2026), **no public break demonstrated** | Standalone 256-bit elliptic curves: `P-256`, `secp256k1`, `brainpoolP256r1`, `X25519`, `Ed25519`. Active hybrid `X25519MLKEM768` stays **out** of the `classical-warned` action lane, **but** carries secondary informational badge `hybrid-classical-component: warned (X25519)` noting that if `ML-KEM-768` ever fell, the fallback hedge would be `X25519` (`CR-07`, `01 §8.2`) | "Agencies advise 384-bit as a precaution; no public break" — **never** "broken" or "unsafe" |
| **`classical: ok`** | No known classical break or precautionary warning | RSA ≥ 2048 (note RSA-3072+ for ANSSI interim advice), P-384, P-521, X448, Ed448, AES-128/192/256, ChaCha20, SHA-256/384/512, ML-KEM-768/1024, ML-DSA, SLH-DSA, LMS/XMSS | "No classical finding" |

**Symmetric & hashes rule (`01 §2`):** AES-128 and SHA-256 are **not** risk findings. If an active profile asks for more (e.g., CNSA 2.0 requiring AES-256 and SHA-384/512, Japan requiring AES-192/256, TÜBİTAK BİLGEM guidance citing 256-bit), it appears strictly as a **`profile`** item worded `"your profile <id> requests this"`, never `"AES-128 is unsafe"`. Password hashes (bcrypt, scrypt, Argon2, PBKDF2) are out of quantum scope.

## 3. Additional risk items & policy guardrails

### 3.1 P-384 / RSA-3072 stopgap
When a post-quantum algorithm or hybrid cannot yet be deployed (e.g., public TLS leaf/CA certificates not yet accepted by browsers, or legacy hardware), moving from 256-bit ECC to **P-384** or from RSA-2048 to **RSA-3072+** is offered as a **transitional stopgap** (`01 §8.3`, BSI/ANSSI Dec 2026):
- Clears the `classical: warned` precaution (note BSI caveats on 384-bit if undisclosed claims were confirmed, `01 [B1]`).
- Does **not** mark the asset `pqc` or `migrated`.
- Explicitly labelled: `"Stopgap only — does nothing against harvest-now-decrypt-later."`

### 3.2 `lattice-only` agility risk item
Following the 30 November 2026 structured-lattice papers (`01 §6`, `01 §8.6`), Lockshift tracks **`lattice-only`** as its own portfolio-level agility/diversity risk item — **not** merged into Mosca slack:
- Triggered by pure ML-KEM (`MLKEM768`, `MLKEM1024`) or pure ML-DSA (`ML-DSA-44/65/87`) deployments without a classical hybrid partner or hash-based alternative.
- For **long-lived roots** (firmware, offline CAs), recommends hash-based options (`LMS`/`XMSS` with strict state discipline, or `SLH-DSA` where the active profile allows it — noting CNSA 2.0 does not).
- For **key exchange**, notes that no NIST-approved non-lattice KEM exists yet (HQC not final, Classic McEliece discouraged by BSI); mitigation is hybrid `X25519MLKEM768` / `SecP384r1MLKEM1024` plus one-place configurability so the algorithm can be swapped later.

### 3.3 ML-KEM-512 ban
Per `01 §8.4`: Lockshift **never** recommends `ML-KEM-512` (NIST Category 1) as a default or migration target. Minimum is `ML-KEM-768` (or hybrid `X25519MLKEM768`); `ML-KEM-1024` (`SecP384r1MLKEM1024`) for 10+ year secrecy or CNSA-like profiles. Any deployed `ML-KEM-512` emits a `policy` item flagged `mlkem-512-discouraged`.

### 3.4 Knowledge-base 45-day freshness warning
Every KB entry carries a `checked` date (`13 §3`). If `(today - kb_checked_date) > 45 days`, **every** risk output, CLI summary, dashboard view, and report prints a page-one banner:

> **KB freshness warning:** Shipped knowledge-base data is N days old (last checked YYYY-MM-DD). NIST announced a revised deprecation timeline on 3 Dec 2026 without dates, and the Dec 2026 ECC-256 question remains open. Verify deadlines against official sources before committing budgets.

## 4. Ordering and deterministic tie-breakers

Assets are grouped into ordered **lanes** (never blended into one score):

| Order | Lane | Contents |
|---|---|---|
| 1 | **`broken-today`** | `classical: broken` (plus `KEY-EXPOSED`) — fix regardless of quantum |
| 2 | **`operational-deadline`** | Public-PKI P-256 CA chains with fixed browser distrust dates (`01 §5`); sorted by earliest date |
| 3 | **`classical-weak`** | `classical: weak` (3DES, DSA, weak libraries) |
| 4 | **`quantum-read-later`** | `transport-kex`, `data-encryption` — sorted by Mosca band & ascending `slack_read` |
| 5 | **`classical-warned`** | Standalone 256-bit ECC assets (`P-256`, `X25519`, `Ed25519`, etc.) when not already higher in lanes 2 or 4 — ranks **strictly above plain forge-later** per `01 §8.9` |
| 6 | **`quantum-forge-later`** | `transport-auth` (non-P-256-CA), `code-signing`, `document-signing`, `token` — sorted by Mosca band & ascending `slack_forge` |
| 7 | **`diversity-and-policy`** | `lattice-only` agility items, `mlkem-512-discouraged`, `X-POSTURE-CONFLICT` |
| 8 | **`profile-only`** | Profile-specific requirements above baseline (e.g. CNSA 2.0 AES-256/SHA-384) |
| 9 | **`tell-us`** | `use: unknown` or `confidence: low` items (conservative band marked `assumed` when applicable) |
| 10 | **`inventory`** | AES-128+, SHA-256+, HMAC, HKDF, password hashes, already-migrated `pqc` |

*(An asset may appear in a primary risk lane AND carry secondary cross-reference badges — e.g., a public P-256 CA cert appears in `operational-deadline` with its `2027-03-15` date AND shows its `classical: warned` and `quantum-forge-later` badges.)*

### 4.1 Mosca bands

| Band | Condition | Meaning |
|---|---|---|
| `now` | `slack < 0` | Today's data/signature outlives the planning date minus migration time |
| `next` | `0 <= slack < 3` | Must start within the current planning cycle |
| `later` | `3 <= slack < 8` | Plan into medium-term roadmap / next major release |
| `watch` | `slack >= 8` | Track; keep crypto-agile and monitor profile revisions |

### 4.2 Deterministic tie-breaking comparator

Inside any lane (or when two items share the same band and rounded slack), Lockshift applies this strict total-order comparator so output is byte-identical across runs:

1. **Operational deadline status**: overdue before upcoming; earlier ISO date first.
2. **Band**: `now` < `next` < `later` < `watch`.
3. **Exact slack**: ascending (`slack` truncated/rounded consistently to 2 decimals only for display; compare exact float/day delta internally).
4. **Exposure**: `internet` (0) < `partner` (1) < `internal` (2) < `offline` (3).
5. **System tier**: `critical` (0) < `important` (1) < `normal` (2).
6. **Migration effort / ease**: `config` (0, one-line change) < `dep-bump` (1) < `code` (2) < `schema/data` (3) < `pki/hardware` (4) < `vendor` (5).
7. **Algorithm family precedence (when `Q` matches)**: `256-bit ECC` (smaller quantum machine estimate per `01 §4`, plus Dec 2026 precaution) before `RSA-2048` / `DH-2048` before `P-384` / `RSA-3072+`.
8. **Blast radius**: higher count of dependent systems / hosts / call sites first.
9. **Canonical `asset.id`**: lexicographical ascending (guarantees strict determinism).

## 5. Worked Mosca examples (injected clock: `2026-12-26`)

Exact remaining years from `today = 2026-12-26`:
- Against **NIST IR 8547 deprecated** (`Q = 2030-12-31`): `1,466 days / 365.25 = 4.01 years`
- Against **NIST IR 8547 disallowed** (`Q = 2035-12-31`): `3,292 days / 365.25 = 9.01 years`

*(Note: 2030 and 2035 are **profile planning dates**, not Lockshift predictions of a Q-day.)*

### Example 1: Health records (TLS + database encryption at rest)
- **Asset:** Patient EHR TLS endpoint (`X25519`, `use: transport-kex`, `exposure: internet`, `tier: critical`) + DEK (**data-encryption key**, wrapped by a **KEK** / key-encryption key) (`RSA-2048-OAEP`, `use: data-encryption`).
- **Inputs:** `S = 30 years` (statutory health retention), `M = 2.0 years` (multi-system rollout).
- **Math:**
  - `Q = 2030-12-31` (`4.01 yr`): `slack = 4.01 - 2.0 - 30 = -27.99 years` → **`now`**
  - `Q = 2035-12-31` (`9.01 yr`): `slack = 9.01 - 2.0 - 30 = -22.99 years` → **`now`**
- **Reading:** Data sent or encrypted today **exceeds the `baseline-nist` planning window by 23–28 years** (data secrecy + migration time exceed the remaining planning horizon; this is **not** a missed legal deadline). Start hybrid `X25519MLKEM768` (or `SecP384r1MLKEM1024` for 10+ yr secrecy) immediately on TLS edge and re-wrap stored DEKs. Recorded traffic cannot be retroactively protected.

### Example 2: JWT / session token (web login cookie)
- **Asset:** Auth service `RS256` signing (`use: token`, `role: sign`, `exposure: internet`, `tier: important`).
- **Inputs:** `V = 24 hours = 1 / 365.25 = 0.003 years`, `M = 0.25 years` (3 months).
- **Math:**
  - `Q = 2030-12-31` (`4.01 yr`): `slack = 4.01 - 0.25 - 0.003 = +3.76 years` → **`later`**
  - `Q = 2035-12-31` (`9.01 yr`): `slack = 9.01 - 0.25 - 0.003 = +8.76 years` → **`watch`**
- **Reading:** Very low forge-later urgency — a token forged in 2031 does nothing to a 24-hour token issued today. **Size trap:** switching blindly to `ML-DSA-65` turns the signature from `256 B` to `3,309 B` (`4,412 B` base64url, total sample JWT `4,704 B` / `Set-Cookie` `4,764 B`, lab-measured **Go 1.27.5** in `lab/results/jwt-sizes-go-1.27.5.txt`; raw sig `3,309 B` also matches `sizes-openssl-4.1.1.txt`), exceeding the `4,096 B` browser cookie limit (`09`). Advice: keep short TTL / server-side opaque session IDs, do not break cookies now.

### Example 3: Firmware root key (IoT gateway, 20-year field life)
- **Asset:** Bootloader root verification key (`ECDSA P-256`, `use: code-signing`, `role: verify`, `exposure: offline`, `tier: critical`).
- **Inputs:** `V = 20 years` (device lifetime), `M = 3.0 years` (silicon/manufacturing + fleet update).
- **Math:**
  - `Q = 2030-12-31` (`4.01 yr`): `slack = 4.01 - 3.0 - 20 = -18.99 years` → **`now`**
  - `Q = 2035-12-31` (`9.01 yr`): `slack = 9.01 - 3.0 - 20 = -13.99 years` → **`now`**
- **Extra flags:** `classical: warned` (P-256 precaution); `diversity`: target **hash-based** (`LMS`/`XMSS` with strict state discipline, or `SLH-DSA` where profile allows) rather than lattice-only, because un-updatable roots benefit from conservative assumptions (`01 §8.5–8.6`).

### Example 4: Public website TLS (edge nginx — dual entry!)
- **Asset A (Key exchange):** `X25519` (`use: transport-kex`, `exposure: internet`, `tier: important`).
  - `S = 2 years` (session/order details), `M = 0.25 years` (nginx config + OpenSSL ≥ 3.5).
  - `Q = 2030-12-31` (`4.01 yr`): `slack = 4.01 - 0.25 - 2.0 = +1.76 years` → **`next`**
  - `Q = 2035-12-31` (`9.01 yr`): `slack = 9.01 - 0.25 - 2.0 = +6.76 years` → **`later`**
- **Asset B (Public P-256 CA chain):** `ECDSA P-256` intermediate (`use: transport-auth`, `scope: public-pki`).
  - **Operational lane:** Chrome/Edge/Firefox/Apple deadline **`2027-03-15`** (`79 days` from `2026-12-26`), Apple new subscriber cert ban `2027-01-15` (`20 days`; secondary source — confirm with Apple). **Outranks** the forge-later clock.
  - **Forge-later (leaf cert only):** `V = 90 days = 0.25 yr`, `M = 0.25 yr` → `slack (2030) = +3.51 yr` (`later`), `slack (2035) = +8.51 yr` (`watch`).
- **Reading:** Replace the P-256 CA chain **first** (operational outage risk on fixed calendar dates); enable hybrid `X25519MLKEM768` at the edge next (`next`).

### Example 5: Encrypted backup archive (long-term cold storage)
- **Asset:** Offsite backup envelope encryption (`RSA-2048-OAEP`, `use: data-encryption`, `exposure: offline`, `tier: important`).
- **Inputs:** `S = 10 years` (financial/compliance retention), `M = 1.5 years` (backup pipeline + re-encryption job).
- **Math:**
  - `Q = 2030-12-31` (`4.01 yr`): `slack = 4.01 - 1.5 - 10 = -7.49 years` → **`now`**
  - `Q = 2035-12-31` (`9.01 yr`): `slack = 9.01 - 1.5 - 10 = -2.49 years` → **`now`**
- **Reading:** Even under the 2035 planning date, backups encrypted today **exceed the planning window by 2.5 years**. Switch new backups to hybrid (`age -pq` / hybrid envelope) AND run a tracked re-wrap job for existing cold archives (recording counts before/after).

### Example 6: Site-to-site VPN (corporate link, WireGuard)
- **Asset:** WireGuard tunnel (`X25519`, `use: transport-kex`, `exposure: internet`, `tier: critical`, `CFG-WG-KEX`).
- **Inputs:** `S = 7 years` (internal business/PII traffic), `M = 1.0 year` (gateway replacement/upgrade).
- **Math:**
  - `Q = 2030-12-31` (`4.01 yr`): `slack = 4.01 - 1.0 - 7 = -3.99 years` → **`now`**
  - `Q = 2035-12-31` (`9.01 yr`): `slack = 9.01 - 1.0 - 7 = +1.01 years` → **`next`**
- **Reading:** WireGuard has no native ML-KEM handshake in standard protocol yet. Honest options: configure out-of-band `PresharedKey` (**PSK** — reduces read-later risk if exchanged safely; never marks asset `ok`), tunnel over IKEv2 hybrid (strongSwan 6.0.2+ `x25519-ke1_mlkem768`), or monitor upstream (`08`).

### Example 7: Legal / contract document signature (PAdES/CAdES)
- **Asset:** Contract signing service (`RSA-3072`, `use: document-signing`, `exposure: partner`, `tier: important`).
- **Inputs:** `V = 30 years` (statutory contract enforceability), `M = 1.5 years` (CA/TSA/HSM/workflow update — **TSA** = timestamp authority; **HSM** = hardware security module).
- **Math:**
  - `Q = 2030-12-31` (`4.01 yr`): `slack = 4.01 - 1.5 - 30 = -27.49 years` → **`now`**
  - `Q = 2035-12-31` (`9.01 yr`): `slack = 9.01 - 1.5 - 30 = -22.49 years` → **`now`**
- **Reading:** Signatures anchored at signing time with full **LTV** (long-term validation: certs + CRL/OCSP) and a pre-`Q` trusted RFC 3161 timestamp — and re-timestamped with a PQ-safe TSA before any underlying hash/signature algorithm weakens — can retain archival proof of signing time (`CR-15`). Plan the TSA/HSM roadmap now and record the timestamp strategy as an explicit note.

### Example 8: Internal API mTLS (service-to-service, private PKI)
- **Asset:** Internal microservice **mTLS** (mutual TLS, both sides present certificates; `ECDSA P-256` private CA + `X25519` KEX, `exposure: internal`, `tier: normal`).
- **Inputs (KEX):** `S = 3 years` (operational payloads), `M = 0.5 years` (service mesh / Go upgrade).
  - `Q = 2030-12-31` (`4.01 yr`): `slack_read = 4.01 - 0.5 - 3 = +0.51 years` → **`next`**
  - `Q = 2035-12-31` (`9.01 yr`): `slack_read = 9.01 - 0.5 - 3 = +5.51 years` → **`later`**
- **Inputs (mTLS private CA):** `V = 1 year`, `M = 0.5 years`, `scope: private-pki`.
  - **NOT** in the public browser operational lane (note explicitly printed: `"browser P-256 CA deadlines do not cover private PKI"`).
  - Carries `classical: warned` (places it above plain forge-later items per `01 §8.9`).
  - `Q = 2030-12-31`: `slack_forge = 4.01 - 0.5 - 1 = +2.51 years` → **`next`** (with P-384 / RSA-3072 stopgap or private ML-DSA-65 migration path).

### Example 9: Bonus — Unknown `use` / missing `S` (conservative fallback)
- **Asset:** Standalone helper `encryptBlob()` (`RSA-2048`, `use: unknown`, `S: missing`, `M: missing`, `tier: critical`).
- **Rule:** Never assume `S = 0` or `use = token`. Apply conservative defaults: `S_assumed = 10 years` (critical tier), `M_assumed = 1.0 year`, `clock = read-later` (harsher clock).
- **Math (`Q = 2030-12-31`):** `slack = 4.01 - 1.0 - 10 = -6.99 years` → **`now (assumed)`** + owner question `"What is encryptBlob() used for and how long must its output stay secret?"`.

### Example 10: Bonus — Summary comparison table (all 8 core scenarios, `today = 2026-12-26`)

| # | Scenario | Clock | S / V (yr) | M (yr) | Slack @2030 | Band @2030 | Slack @2035 | Band @2035 | Special lane/flag |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Health records | read-later | 30 | 2.0 | -27.99 | `now` | -22.99 | `now` | recorded data unrecoverable |
| 2 | JWT cookie (`RS256`) | forge-later | 0.003 | 0.25 | +3.76 | `later` | +8.76 | `watch` | cookie size budget trap |
| 3 | Firmware root (`P-256`) | forge-later | 20 | 3.0 | -18.99 | `now` | -13.99 | `now` | `warned`, hash-based target |
| 4a | Public web KEX (`X25519`) | read-later | 2 | 0.25 | +1.76 | `next` | +6.76 | `later` | hybrid edge |
| 4b | Public P-256 CA chain | operational | — | — | 79 days | **`2027-03-15`** | — | — | Chrome/Edge/Apple outage |
| 5 | Backup archive (`RSA-2048`) | read-later | 10 | 1.5 | -7.49 | `now` | -2.49 | `now` | re-wrap job needed |
| 6 | VPN (`WireGuard`) | read-later | 7 | 1.0 | -3.99 | `now` | +1.01 | `next` | PSK mitigation / wait |
| 7 | Legal doc sig (`RSA-3072`) | forge-later | 30 | 1.5 | -27.49 | `now` | -22.49 | `now` | RFC 3161 LTV note |
| 8a | Internal API KEX | read-later | 3 | 0.5 | +0.51 | `next` | +5.51 | `later` | internal exposure |
| 8b | Internal P-256 private CA | forge-later | 1 | 0.5 | +2.51 | `next` | +7.51 | `later` | `warned`; private PKI note |

## 6. Missing-input rules

Per `14 §3` (`risk monotone`: `unknown` never ranks lower than the best known value):

| Missing input | Conservative assumed default | Label shown | Follow-up |
|---|---|---|---|
| `use` | Evaluated on `read-later` (harsher clock) unless `role: verify` | `assumed (use unknown)` | Question in `tell-us` list |
| `S` (secret_for) | `critical`: 10 yr; `important`: 7 yr; `normal`: 5 yr (if tier unknown: 10 yr) | `assumed (S=N yr)` | Ask data owner to assign `DataClass` |
| `V` (signature_valid_for) | `code-signing`: 15 yr; `document-signing`: 20 yr; `transport-auth` (leaf): 2 yr; `transport-auth` (CA/root): **15 yr** (`CR-16`); `token`: 1 yr | `assumed (V=N yr)` | Confirm validity/lifetime |
| `M` (migration_years) | `1.0 yr` (if vendor/HSM/firmware: `2.0 yr`) | `assumed (M=N yr)` | Owner editable in `plan.yaml` |
| `exposure` | `internet` | `assumed (exposure=internet)` | Assign on `System` |
| `tier` | `important` | `assumed (tier=important)` | Assign on `System` |
| `params` (bits / curve) | Keep `params: unresolved(<reason>)`; never fabricate `RSA-1024` or `P-256`. Mark `unknown` and escalate above `watch` with flag `needs-params` (`AU-16`, `NV-15`) | `unresolved(<reason>)` | Owner verifies exact size/curve |
| `Q` (no profile set) | `baseline-nist` (`2030-12-31` deprecated / `2035-12-31` disallowed) | `profile: baseline-nist (default)` | Confirm profile with security lead |

**Onboarding bucket mapping (`04 §2`, `NV-10`):** When a user picks a range for `S` during guided onboarding, Lockshift maps to the **conservative upper bound**: `<2 yr → 2 yr`, `2–5 yr → 5 yr`, `5–10 yr → 10 yr`, `10+ yr → 15 yr` (or user-edited exact integer), `"I don't know" → 10 yr (assumed)` (`critical` tier `10 yr`, `important` `7 yr`, `normal` `5 yr` when system tier is set).

## 7. Conflicting-profile rules

Organizations often operate under multiple overlapping frameworks (e.g., `baseline-nist` + `us-cnsa-2` + `eu-roadmap` + internal policy):

1. **Strictest date wins per clock/scope:** For each asset, compute `slack` and deadline status under **every** active profile. Display the strictest binding/active date as the driving target, attributed explicitly (`driven by: us-cnsa-2`), and keep the other profiles' dates visible side-by-side.
2. **Symmetric / hash conflicts:** If Profile A allows `AES-128` (`baseline-nist`) and Profile B requires `AES-256` (`us-cnsa-2`), the asset stays **out** of `broken-today` and appears in `profile-only` tagged `driven by: us-cnsa-2 (AES-128 is not broken; profile asks for AES-256)`.
3. **Hybrid vs pure conflicts:** If Profile A recommends hybrid (`X25519MLKEM768`, `baseline-nist`/`de-bsi`/`fr-anssi`) and Profile B specifies pure PQ (`MLKEM1024`, `us-cnsa-2` end-state), Lockshift **never silently drops hybrid**. It displays both requirements, flags `profile-conflict: hybrid-vs-pure`, and requires the security lead to record the chosen transition mode (`cnsa-hybrid` `SecP384r1MLKEM1024` vs `cnsa-pure` `MLKEM1024`) in `workspace.yaml` (logged to `evidence.jsonl`).
4. **Advisory-only profiles (`tr-advisory`):** `tr-advisory` has `binding: false` and `null` planning years; it **must** pair with a planning profile supplying `Q` (default `baseline-nist`).
5. **Hard floor cannot be weakened by a profile:** No profile may suppress `classical: broken` findings, enable `ML-KEM-512` as default, or hide the KB 45-day freshness warning.
