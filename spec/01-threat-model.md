# Threat model

State of knowledge: 2026-12-26. This field moved several times in the last four
weeks; section 6 is the part most likely to be out of date first.

**How to read the marks.** `[A1]` points to the source list at the end, which
gives URL, canonical provenance tag (`official` / `standard-derived` /
`lab-measured` / `secondary` / `reasoning` / `unverified`), reading date
(`2026-12-26`), and where relevant publication status (`peer-reviewed` vs
`preprint`). `[primary]` in legacy citations maps to `official`; `[reasoning]`
= our own conclusion, no source; `UNVERIFIED` = the primary document could not
be read. Pages were read through a fetch tool that returns extracted text,
partly from stored copies a few days old; exact wording should be checked at the
source before it is quoted in a report.
**Disclosure:** this chapter was drafted with an Anthropic model and describes
Anthropic results. Statements about them therefore rest on third parties (CIRG,
NIST, UK NCSC, ANSSI, CSA Singapore), not on Anthropic's own description.

## 1. Short version

1. Shor's algorithm on a large fault-tolerant quantum computer breaks RSA,
   finite-field DH/DSA and all elliptic-curve schemes, at every deployed key
   size. No such machine exists today.
2. Grover's algorithm does not break AES-128 or SHA-256 in practice. They are
   not findings.
3. Recorded key exchanges can be opened later; signatures can only be forged
   later. Two clocks.
4. **RSA-2048 is not publicly known to be broken by anyone.**
5. **New in December 2026: 256-bit elliptic curves (P-256, Curve25519, ...) have
   a separate, non-quantum question mark.** Agencies say an undisclosed discovery
   affects "some" cryptography in use; none has named it. BSI and ANSSI now advise
   384-bit curves as a precaution, and OS and browser root programs will stop
   trusting P-256 CA keys on fixed dates between Dec 2026 and Mar 2027 (Apple's
   first cutoff took effect 2026-12-10; see §5). Nobody has published a practical attack.
6. The November 2026 lattice papers do not threaten ML-KEM or ML-DSA as
   standardised, according to every agency that commented. They are a reason for
   hybrids, larger parameters and the ability to swap, not for waiting.

## 2. What a quantum computer does, per algorithm

| Family | Quantum | Classical, 2026-12-26 | Lockshift verdict |
|---|---|---|---|
| RSA encryption, key transport, signatures (any size) | broken by Shor [N1][I1] | 2048+: no public break; 1024: largest factored is 896 bits [C1, secondary], attacks on 1024 getting cheaper [C2, secondary] | quantum `broken`; <2048 also classical `broken` |
| Finite-field DH, MQV | broken by Shor [N1][I1] | 2048+: ok | `broken` |
| DSA | broken by Shor (discrete log) [N1][I1] | obsolete, see 02 | `broken` + obsolete |
| ECDH, ECDSA on P-256, secp256k1, brainpool-256 | broken by Shor [N1] | **under official warning**, see 5 | `broken` + classical `warned` |
| X25519, Ed25519 (Curve25519) | broken by Shor: same discrete-log problem; "modern" curves give no quantum advantage [N1] | same warning class (256-bit) [B1][F1] | `broken` + `warned` |
| P-384, P-521, X448, Ed448 | broken by Shor | recommended stopgap [B1][F1]; BSI notes 384-bit could also fall under its 120-bit target if claims are confirmed [B1] | `broken`, classical ok |
| AES-128 | not broken; category 1 [N1] | ok | no finding |
| AES-192 / AES-256 | category 3 / 5 [N1] | ok | no finding |
| ChaCha20-Poly1305 (256-bit key) | as AES-256 [reasoning] | ok (not NIST-approved) | no finding |
| SHA-256, SHA3-256 | collision: category 2; preimage: 256-bit classical / ~128-bit Grover query cost (comparable in query count to category 5, not formally assigned to category 5 by NIST) [N1] | ok | no finding |
| SHA-384/512, SHA3-384/512 | category 4-5 [N1] | ok | no finding |
| SHA-1 | n/a | collision < 80 bits; NIST removes it from validated modules after 2030 [N1] | classical `broken` for signatures |
| HMAC, HKDF and other KDFs with a >= 128-bit secret | at most Grover on the secret [reasoning]; NIST counts KDFs among standards it does not expect to replace [N1] | ok | no finding |
| 112-bit symmetric (3DES) | `weak` | NIST: some 112-bit symmetric standards end in 2030 [N1] | classical `weak` |
| Password hashes (bcrypt, scrypt, Argon2, PBKDF2) | risk is guessable passwords, not the function; Grover would need the slow hash run in a quantum circuit, serially [reasoning] | choose by classical guidance | out of quantum scope |
| ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS | no practical attack known, see 6 | ok | `pqc` |

**Why AES-128 and SHA-256 are fine.** Grover gives at most a square-root speed-up,
needs its steps in series and parallelises badly. NIST's FAQ says current
applications can keep AES with 128, 192 or 256-bit keys and that doubling key
length is not needed now [N2]. RFC 9958: "AES-128 remains secure in practice" [I1].
IR 8547 puts AES-128 in category 1 and does not expect to move away from existing
symmetric standards of at least 128 bits [N1].
**But** some profiles require more: CNSA 2.0 (AES-256, SHA-384/512), Japan's PQC
list (AES-192/256), TÜBİTAK BİLGEM (256-bit). That is a *profile* finding and must
be worded as one: "your profile asks for this", never "AES-128 is unsafe".

## 3. Two clocks

**Harvest now, decrypt later (read-later).** Traffic or files protected with a
quantum-vulnerable key exchange can be copied today and opened when a machine
exists. Hybrid key exchange stops *new* exposure from the day it is on; it repairs
nothing already recorded. This is why confidentiality goes first [I1].

**Forge later.** A signature matters while someone still relies on it. An old TLS
handshake cannot be forged backwards, but a root key in a device that lives 15
years can be. Long-lived roots, firmware and embedded certificates are harder to
migrate [I1]; the NSA press release likewise puts firmware signatures and
hardware roots of trust near the front because they may not be updatable [U1].

**Correction to the usual reading, December 2026.** "Signatures can wait until the
machine exists" is no longer a safe rule for 256-bit ECC, for two reasons that do
not depend on a quantum computer:
- operational: chains with a P-256 CA key stop working in browsers on fixed dates
  (section 5), which is certain;
- cryptanalytic: agencies recommend moving off 256-bit curves now, as a
  precaution, which is not a proven break.

## 4. How big a machine? Estimates over time

All rows are **paper estimates** for machines that do not exist. Preprints unless
noted. Do not compare rows without the assumptions: qubit types differ, and slower
machines need fewer qubits.

### RSA-2048
| Date | Work | Physical qubits | Time | Assumptions | Src |
|---|---|---|---|---|---|
| 2019 / Quantum 2021 | Gidney, Ekerå (peer reviewed) | 20 million | 8 h | superconducting grid, surface code, gate error 1e-3, 1 µs cycle, 10 µs reaction | [Q1] |
| May 2025 | Gidney | < 1 million | < 1 week | same as 2019 | [Q2] |
| Feb 2026 (v2 May) | Webster et al., "Pinnacle" | < 100 000 | about 1 month [secondary, Q12] | qLDPC codes, needs non-local links; 1e-3, 1 µs, 10 µs | [Q3] |
| Mar 2026 | Cain et al. | 10 000+ atoms | 1 to 2 orders of magnitude longer than P-256's "few days"; about 97 days with about 102 000 atoms [secondary, Q12] | reconfigurable neutral atoms, ~1 ms cycle | [Q4] |
| Oct 2026 | Iceberg Quantum, Pinnacle 1.2 (**company claim**) | 72 000 / 48 000 | 3.7 / 0.98 days | error 1e-3 / 1e-4, 1 µs cycle; at 1 ms cycle: 2.1 million, 32 days | [Q5] |
| Oct 2026 | Pappalardo et al. (Alice & Bob) | about 23 000 cat qubits | 3.14 days | **no bit flips** (about 100-year bit-flip time), phase-flip 5e-4; relaxed to 1 h: about 45 000; 1.25 h needs about 611 000 | [Q6] |
| Nov 2026 | Li et al. | no physical figure | none | fewer than 1 billion Toffoli gates, up to 78.6 % below Gidney 2025; circuits found with LLM search | [Q7] |

### 256-bit elliptic curves
| Date | Work | Physical qubits | Time | Assumptions | Src |
|---|---|---|---|---|---|
| Mar 2026 (Google Quantum AI and others; a PRX Quantum version is listed) | "Securing Elliptic Curve Cryptocurrencies" | < 500 000 (1 200 to 1 450 logical) | about 18 to 23 min; 9 to 12 min after preparation | superconducting, 1e-3, planar; 70 to 90 million Toffolis; circuits withheld, zero-knowledge proof given | [Q8] |
| Mar 2026 | Cain et al. | 26 000 atoms | "a few days" (abstract) | neutral atoms | [Q4] |
| Oct 2026 | Pappalardo et al. | <= 30 000 cat qubits | about 1 h | as above | [Q6] |
| Dec 2026 | Zink, Vignoli (Pasqal) | about 63 300 | **about 52 years** baseline; 180 days with 101 900 after assumed improvements | neutral atoms with modelled atom transport, 11.7 ms per round | [Q9] |
| Dec 2026 | Khattar et al. (Google, KTH) | none given | about 21 s after key is seen, spread over 13 to 37 prepared machines | 1 457 logical qubits each | [Q10] |

Lessons for the tool:
- ECC-256 needs a **smaller** machine than RSA-2048. "RSA first" is wrong.
- The estimate fell about 20x from 2019 to 2025 and again about 10x in 2026, by
  better codes and circuits, not by hardware. The Pasqal row shows the opposite
  effect: realistic movement times can add years.
- Lockshift prints a range with date and assumptions, never one "Q-day".

### Hardware today
- Google Willow (Dec 2024): surface-code memory below threshold at distances 3, 5,
  7; one stored logical qubit, 105 physical [Q13, secondary].
- 6 100 neutral atoms held in one array (Nature, 2025) [Q14]: trapped atoms, not a
  computer of that size.
- Quantinuum Helios, 98 trapped ions (paper Sept 2026): two logical qubits in 20
  ions, about 4.6e-5 error per logical qubit per cycle. **Not** shown: non-Clifford
  gates or universal computing; decoding was offline [Q11].
- Larger logical counts in the press (48 to 96) come with error *detection* or
  discarded runs [Q13, secondary].
- Gap: published attacks need over a thousand logical qubits, running tens of
  millions (ECC) to billions (RSA) of non-Clifford gates without error. The
  demonstrations read for this chapter are orders of magnitude away [reasoning].

## 5. December 2026: the elliptic-curve question (classical)

This is separate from quantum computers and from the lattice papers.

**What is stated on the record**
- 2 Dec, ONCD/NSA/CISA joint statement: advances by AI companies "do not present
  an immediate and widespread threat to that cryptography" [U2].
- 2 Dec, NSA press release: accelerate PQC, prioritise CNSA 2.0 [U1]. Applies to
  National Security Systems.
- NSA advisory PP-26-4956 "Immediate Actions to Push Toward Post-Quantum":
  `UNVERIFIED`, the PDF could not be opened. Reported wording [U3][U4, secondary]:
  inventory curves "other than P-384 or P-521" and EdDSA; roots at least "RSA 3K or
  P-384"; hybrids per RFC 10024.
- 3 Dec, UK NCSC's CTO to The Record: the discovery is "new" and "valid", concerns
  algorithms in current use, is not the lattice work, and is no immediate threat; he
  named no algorithm and declined to say if it involves quantum computers [U5, secondary].
- 5 Dec, Anthropic and OpenAI: their researchers separately "found weaknesses in
  some of the cryptography that protects the internet", in the underlying
  mathematics; NIST's PQC standards not affected; algorithm not named, methods not
  published [U6][U7].
- Mozilla: understands there has been "a substantial advance in classical
  cryptanalysis" of at least one deployed public-key system; details were not
  disclosed to it [W3].
- 18 Dec, BSI: if claimed improvements are confirmed, 256- and 384-bit curves
  could fall below its 120-bit target; not yet scientifically validated; probably
  not practical at present; replace 256-bit curves by at least 384 bits as a
  precaution, by risk; this must not delay PQC [B1].
- 18 Dec, ANSSI: at least 384-bit curves, RSA at least 3072, as a transitional
  measure; hybrid PQC key exchange as soon as possible [F1].

**What is NOT stated by anyone on the record:** that P-256 is broken, that
Curve25519 is broken, the cost of any attack. The step from the advisories to
"256-bit ECC" is an inference by experts (e.g. Valsorda [U3, secondary]) and press reports.

**Public papers, do not confuse with the above.** ePrint 2026/3187 (Bochum and
others) claims a classical *subexponential* ECDLP algorithm; its authors place the
crossover with Pollard's rho far above deployed sizes such as P-256, P-521 and
Ed25519 [E1]. ePrint 2026/3145 finds a related algorithm slower than exhaustive
search at all practical sizes [E2]. A mid-December, mostly AI-written preprint
claims L[1/2]; its author says no human has checked and understood it [E3,
secondary]. None gives a practical attack.

**Fixed operational dates** (canonical single source: `03 §3` / `internal/kb/deadlines/browser-p256-ca.yaml`; as of `2026-12-26`)
| Date | Status | What | Src |
|---|---|---|---|
| 2026-12-10 | **in effect (since 2026-12-10)** | Apple: no new P-256 subordinate CAs | [W5, secondary] |
| 2027-01-15 | upcoming | Apple: P-256 CA keys may not sign new subscriber certificates | [W5, secondary] |
| 2027-02-23 | upcoming | Windows (OS root program): Microsoft plans to withdraw trust in P-256 **roots** | [B1] (BSI reporting Microsoft plan, `secondary`) |
| 2027-03-15 | upcoming | Chrome: reject any chain with a P-256 **CA** key; leaf keys not affected for now | [W1][W2] |
| 2027-03-15 | upcoming | Edge: the same | [W4] |
| 2027-03-15 | upcoming | Apple: block P-256 CA certificates for every trust purpose | [W5, secondary] |
| 2027-03-15 | upcoming | Mozilla Firefox: align with ecosystem on P-256 CA keys | [W3] |

Chrome counts about 25 % of unexpired trusted TLS certificates under P-256 CAs, and
warns that a 90-day certificate issued from 15 Dec 2026 can die before it expires
[W2]. Private PKIs are outside the Chrome rule [W1].

## 6. The lattice papers of 30 November 2026

**Is it claimed?** Yes. Anthropic published four papers and a Lean formalisation.
The repository could not be read (its robots rules), so the content is taken from
CIRG [L1], ANSSI [F2], NCSC [L2], NIST [N3], CSA Singapore [L3] and later papers.

**What is claimed**
- A *quantum*, quasi-polynomial-time algorithm for certain structured (module/ring)
  lattice problems, including some versions of Ring- and Module-LWE [L1].
- It is an asymptotic result: for fixed rank the cost grows as n^O(log n), and
  it is exponential in a polynomial of the rank [L4, secondary].
- The other papers strengthen the theory of *unstructured* lattices, which CIRG and
  ANSSI see as positive (the basis of FrodoKEM) [L1][F2].

**What is not claimed**
- No practical attack on ML-KEM or ML-DSA. The cost is above 2^1000 quantum
  operations, worse than attacks already known [F2][L1].
- No improvement of classical attacks on mainstream lattice schemes and no quantum
  improvement on unstructured lattices [L1].
- Nothing about RSA, ECC, AES or hashes.

**Since then.** ePrint 2026/3208 extends the method to more cyclotomic-type rings
[E4]. ePrint 2026/3212 tried to realise the algorithm and reports three
bottlenecks and an incomplete quantum route [E5]. No paper read for this chapter
brings the cost near practice. CIRG expects improvements and calls it the key open question
whether these would reach practical systems [L1].

**Official positions**
| Body | Date | Position |
|---|---|---|
| CIRG (independent expert group) | 30 Nov | Continue migrating; take the highest security level the application supports; hybrids with different mathematics; agility; standardise more diverse schemes [L1] |
| UK NCSC | 1 Dec | No threat to standardised ML-KEM and ML-DSA; advice unchanged; agility [L2] |
| NIST | 3 Dec | "remains confident in the security of our post-quantum cryptography standards"; speed up; will publish a **more aggressive** deprecation timeline for quantum-vulnerable algorithms (no date given) [N3] |
| ANSSI | 4 Dec | Theoretical; NIST choices kept; hybridise; agility; end of 2030 kept [F2] |
| CSA Singapore | 4 Dec | No practical threat; timelines unchanged [L3] |

NIST's statement did not change parameter advice: IR 8547 names **ML-KEM-768 as the
default**, others when that is impractical or more is needed [N1]. NIST did not
tell anyone to move to SLH-DSA or HQC.

**Other post-quantum setbacks in 2026: why diversity is not automatic**
- **Classic McEliece:** significant cryptanalytic progress; BSI advises against it
  in new developments, while saying no practical attack exists on its recommended
  parameters [B2]. ePrint 2026/1630 gives a classical quasi-polynomial
  distinguisher for all parameter sets considered in the NIST process, not yet
  practical [E6].
- **HAWK** (signature candidate, never a standard): withdrawn 29 July 2026 after a
  key-recovery attack; not transferable to ML-DSA or Falcon according to the
  analysis read [E7, secondary].
- **HQC:** selected, FIPS still in work, not approved [N1].
- **SLH-DSA:** hash-based, no lattice assumption, no comparable news found.

## 7. False or unproven claims the tool must not repeat

| Claim | Finding |
|---|---|
| "A frontier lab cracked RSA-2048" (X posts, late Nov 2026, amplified by Elon Musk) | No paper, no factored key, no lab. BSI told Reuters only that it was reviewing the matter [C3, secondary]. RSA-2048 not factored; record 896 bits, by classical means, 19 Sept 2026 [C1, secondary] |
| "Google DeepMind's agents broke RSA" | Cheaper attack work on *1024-bit* and on one signing interface; 2048+ unaffected [C2, secondary] |
| "Anthropic broke ML-KEM" | See 6 |
| "The NSA said P-256 is broken" | Not said, see 5 |
| "Quantum halves AES, so AES-128 is dead" | See 2 |

Wording rule. Allowed: "not publicly known to be broken", "agencies advise ...",
"estimate from (paper, date) under (assumptions)". Forbidden: "cracked", "unsafe
today" (for RSA-2048 or ECC-256), a single predicted year, countdowns.

## 8. What this means for Lockshift's advice

1. **Key exchange default: X25519MLKEM768** (TLS 1.3). It is the only group RFC 10024
   marks Recommended [I2]; Chrome, Edge, Mozilla and CERT-In advise it, BSI permits
   it. A hybrid holds while *one* part holds. If X25519 turned out weaker, traffic
   would rest on ML-KEM-768: still far better than X25519 alone.
2. **Offer SecP384r1MLKEM1024** for data secret for 10+ years, for a CNSA-like need, or
   where ANSSI/BSI caution on 256-bit curves applies. Cost: larger shares (1665
   bytes each way [I2]). Rehearse first.
3. **If no post-quantum group is possible:** prefer P-384 over X25519/P-256, as
   Mozilla and CERT-In do [W3][I3]. Mark as a stopgap: it does nothing against
   harvest-now-decrypt-later.
4. **Never offer ML-KEM-512 by default.** 768 minimum, 1024 on request or by profile.
5. **Signatures.** Public web: a classical chain without P-256 CA keys, P-384 or RSA
   3072+; public PQ certificates are not accepted by browsers yet. Private PKI:
   ML-DSA-65/87, composite (RFC 10073) where a profile wants hybrid. Firmware roots:
   LMS/XMSS with strict state handling, or SLH-DSA where the profile allows it (CNSA
   does not).
6. **Diversity.** `lattice-only` is tracked as its own risk item. For long-lived
   roots offer a hash-based signature. For KEMs there is no approved non-lattice
   choice today: HQC not final, Classic McEliece discouraged by BSI. FrodoKEM is a
   lattice scheme without ring structure, not NIST-approved; offer it only under
   profiles that list it.
7. **Not suggested:** Classic McEliece, HAWK, HQC and FN-DSA before their FIPS, any
   KpqC scheme outside a Korean profile, home-made combiners. SP 800-227 warns that
   simple KDF(K1,K2) does not preserve IND-CCA security [N4]; use protocol-defined
   combiners only.
8. **Agility is a requirement, not a slogan.** Each recipe leaves group and algorithm
   in one configurable place, and one swap back and forth is rehearsed.
9. **New asset state.** `classical: warned`: "official precautionary advice exists, no
   public break". Applies to 256-bit ECC. Ranks above plain forge-later items,
   below classically broken ones; every text links to BSI/ANSSI and gives the date.
10. **Freshness.** Knowledge-base entries carry `checked`. If the shipped data are
    older than 45 days, reports say so on page one: NIST has announced a revision and
    the ECC question is open.

## 9. Attackers against Lockshift itself

Assets: the user's machine and secrets, the truth of the report, private keys
seen while scanning, the location list of weak cryptography (itself sensitive).
This section is our design [reasoning]; none of it is implemented yet.

### 9.1 Malicious repository being scanned
| Attack | Defence |
|---|---|
| Gets code run: build scripts, `go generate`, package hooks, plugins | Never build, install, import or evaluate. Parse text only. No language tool runs inside the target |
| `git` runs commands set in the repo's own config (`core.fsmonitor`, hooks, filters, pager) | Read `.git` data directly or call git with config overrides that switch these off, only for `apply`; never on a tree the user has not confirmed |
| Symlink, `..`, hardlink, device, FIFO, case tricks | Open strictly below a pinned `os.Root` handle (`O_NOFOLLOW`, no symlinks out, regular files only, skip/warn Unix hardlinks with `nlink > 1`) |
| Huge file, deep nesting, YAML aliases, zip bomb, slow regex | Limits on size, depth, count, time; linear-time regex; archives not unpacked by default. Every limit hit is recorded as **not covered** |
| Hides findings (ignore rules, minified code, homoglyphs, fake suppressions) | In-repo ignores are counted and listed in the report; CI baseline changes shown as a diff |
| Escapes in names or code: terminal control bytes, HTML/JS in the dashboard, CSV formulas, Markdown links, CI workflow commands | Encode per output format (incl. `%`, `\r`, `\n`, `:`, `,` escaping for GitHub Actions and stripping C1/OSC-52/bidi controls); strict CSP (`base-uri 'none'; form-action 'self'`), no external assets |
| Text aimed at an AI agent or reviewer reading the output ("ignore the finding...") | Sanitize/escape newlines, pipes, HTML comments, and Markdown syntax; wrap repo/vendor text strictly in marked, quoted/fenced fields (`"untrusted": true` in JSON), never mixed with Lockshift's instructions |
| Steers the patch: wrong target, hidden extra change | Patch touches only files of the step, inside root, never `.git`, CI secrets or hooks; shown in full before a yes |
| Ships a `.lockshift/workspace.yaml` with hosts "confirmed" by someone else | Confirmation is bound to the local user; hosts from a cloned file need a new yes before the first probe |

### 9.2 Malicious or strange server being probed
- Endless or slow data, giant chains, odd ASN.1: caps on bytes, chain length, time;
  fuzzed parsers; one failure never stops the run.
- A confirmed name resolving to an internal/non-global address (rebinding, SSRF):
  resolve DNS **once**, unmap IPv4-mapped IPv6 (`addr.Unmap()`, blocking
  `::ffff:127.0.0.1`), and reject **every** returned IP if *any* address falls
  in non-global or special-purpose ranges (`0.0.0.0/8`, `10.0.0.0/8`,
  `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`,
  `192.0.0.0/24`, `192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15`,
  `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255`, `::/128`, `::1/128`,
  `64:ff9b::/96`, `64:ff9b:1::/48`, `2001::/32`, `2002::/16`, `fc00::/7`,
  `fe80::/10`, `ff00::/8`) unless `allow_private: true` is confirmed in the
  **local** per-user confirmation store (never `workspace.yaml`). Dial strictly
  the pinned IP literal across all connections (`DialContext`, passing `sni`
  only in TLS ClientHello) and assert `conn.RemoteAddr()` matches the pinned IP.
- Lies: a server may show Lockshift another configuration than real clients (note:
  Lockshift probe banners such as `SSH-2.0-Lockshift` and `EHLO lockshift.invalid` are
  identifiable and cannot rule out selective behaviour); load balancers and
  middleboxes differ by path. A probe proves only "this answer, from this
  network, at this time" and the evidence says exactly that. Repeat critical
  probes (T1, T2, T5, T8, T11) across multiple connections and report any
  disagreement as `mixed`/`unstable`.
- Lockshift sends no credentials, no client certificates and no user data.

### 9.3 Tampered or false evidence
| Attack | Defence | Remaining gap |
|---|---|---|
| Edit, delete or reorder lines | Hash chain, `evidence verify` | Tail deletion (see next row) |
| Rewrite the whole file | Head hash printed in reports; signed git tag; signed head | Useless if nobody kept an old head |
| Cut the newest lines | Compare with last published head and count | Undetected if never published |
| False clock, back-dating | Anchor in a commit pushed to a server or an RFC 3161 timestamp | Local time alone proves nothing; report says so |
| Insider records what did not happen | Machine-made facts and human claims are different types; approvals via protected branches | Collusion |
| Workspace key stolen | Key outside repo, 0600, two signatures (Ed25519 + ML-DSA-65), rotation event | Signs false entries from theft until rotation |
| Imported CBOM or vendor answer is wrong | Marked `import`/`manual`, never raises confidence | Trust in the vendor |

The evidence signature needs **both** parts valid, so the open question on
Curve25519 does not weaken it while ML-DSA-65 holds.

### 9.4 Others
- **Dashboard:** other web pages, DNS rebinding, other local users. Loopback only,
  random token, Host allowlist, Origin check, no patch application from the browser.
- **Lockshift's supply chain:** a false knowledge base would steer thousands of teams.
  Reproducible builds, signed releases, two reviewers for `kb/`, a source and date per
  row; no silent update.
- **Private keys met while scanning:** parsed in memory for type and size only, no
  hash, no log, no crash dump.
- **The report as a target list:** `.lockshift/` names weak spots. Warn before it goes
  into a public repo; redacted status page for communities.
- **Over-trust by the user:** "not covered" is always on page one.

Out of scope: an attacker who already controls the user's account; side channels in
the libraries; attacks on quantum hardware.

## 10. Sources (all read 2026-12-26)

| Id | Source | Kind |
|---|---|---|
| N1 | NIST IR 8547 final, Oct 2026, https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf | [primary] |
| N2 | NIST PQC FAQ, https://csrc.nist.gov/projects/post-quantum-cryptography/faqs | [primary] |
| N3 | NIST statement, 3 Dec 2026, https://nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security | [primary] |
| N4 | SP 800-227, https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf | [primary] |
| I1 | RFC 9958, https://www.rfc-editor.org/rfc/rfc9958.html | [primary] |
| I2 | RFC 10024, https://www.rfc-editor.org/rfc/rfc10024.html | [primary] |
| I3 | CERT-In CIAD-2026-0063, https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0063 | [primary] |
| U1 | NSA press release, 2 Dec 2026, https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/ | [primary] |
| U2 | ONCD/NSA/CISA statement, https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/ | [primary] |
| U3 | F. Valsorda, reading of the NSA advisory, https://words.filippo.io/nsa-advisory/ (advisory itself, not readable: https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) | [secondary] |
| U4 | https://pqc-security.org/articles/nsa-december-2026-post-quantum-advisory-elliptic-curves | [secondary] |
| U5 | The Record, https://therecord.media/uk-cryptography-cyber-encryption | [secondary] |
| U6 | https://www.anthropic.com/news/joint-statement-cryptography | [primary] |
| U7 | https://openai.com/index/joint-statement-recent-advances-cryptography/ | [primary] |
| B1 | BSI, 15/18 Dec 2026, https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html and TR-02102 page https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html | [primary] |
| B2 | BSI note on Classic McEliece, 1 Oct 2026, https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf?__blob=publicationFile&v=2 | [primary] |
| F1 | ANSSI, 18 Dec 2026, https://cyber.gouv.fr/actualites/courbes-elliptiques-et-transition-post-quantique/ | [primary] |
| F2 | ANSSI, 4 Dec 2026, https://cyber.gouv.fr/actualites/avis-de-lanssi-sur-les-publications-recentes-concernant-les-avancees-permises-par-lia-et-leur-impact-sur-la-cryptographie/ | [primary] |
| L1 | CIRG statement 1, 30 Nov 2026, https://cirg.org/statements/1/ | [primary] |
| L2 | UK NCSC, 1 Dec 2026, https://www.ncsc.gov.uk/news/ncsc-statement-on-recent-post-quantum-cryptography-research | [primary] |
| L3 | CSA Singapore AD-2026-020, https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-020/ | [primary] |
| L4 | S. Aaronson, https://scottaaronson.blog/?p=10405 (papers themselves, not readable: https://github.com/anthropics/formal-math/tree/main/lattices) | [secondary] |
| E1 | https://eprint.iacr.org/2026/3187 | [primary], preprint |
| E2 | https://eprint.iacr.org/2026/3145 | [primary], preprint |
| E3 | https://www.elith.ai/en/knowledge/elliptic-curve-cryptography-ecdlp-l-half-preprint-openai-codex | [secondary] |
| E4 | https://eprint.iacr.org/2026/3208 | [primary], preprint |
| E5 | https://eprint.iacr.org/2026/3212 | [primary], preprint |
| E6 | https://eprint.iacr.org/2026/1630 | [primary], preprint |
| E7 | https://4m4.it/posts/withdrawal-of-hawk/ | [secondary] |
| Q1 | https://arxiv.org/abs/1905.09749 | [primary] (20 million / 8 h also stated in Q2) |
| Q2 | https://arxiv.org/abs/2505.15917 | [primary], preprint |
| Q3 | https://arxiv.org/abs/2602.11457 | [primary], preprint |
| Q4 | https://arxiv.org/abs/2603.28627 | [primary], preprint |
| Q5 | https://www.iceberg-quantum.com/blog/releases/pinnacle-1-2/ | [primary], company (self-published, not peer-reviewed) |
| Q6 | https://eprint.iacr.org/2026/2665 | [primary], preprint |
| Q7 | https://arxiv.org/abs/2611.31158 | [primary], preprint |
| Q8 | https://arxiv.org/pdf/2603.28846 (journal: https://journals.aps.org/prxquantum/pdf/10.1103/j3xf-bw18, not opened) | [primary] |
| Q9 | https://arxiv.org/html/2612.07454 | [primary], preprint |
| Q10 | https://arxiv.org/pdf/2612.13694 | [primary], preprint |
| Q11 | https://arxiv.org/pdf/2609.03194 | [primary], preprint |
| Q12 | https://cipherstance.com/knowledge/quantum-threat/how-many-qubits-to-break-rsa/ | [secondary] |
| Q13 | https://cipherstance.com/knowledge/quantum-computing-basics/noise-and-error-correction/ and https://news.frontiermilestones.org/articles/state-quantum-2026/ | [secondary] |
| Q14 | https://www.nature.com/nature-index/article/10.1038/s41586-025-09641-4 (title and listing only) | [primary] |
| W1 | Chrome, 3 Dec 2026 (upd. 11 Dec), https://blog.google/security/keeping-https-connections-safe-in-chrome/ | [primary] |
| W2 | Chrome Root Program, https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o | [primary] |
| W3 | Mozilla, 3 Dec 2026, https://blog.mozilla.org/en/mozilla/post-quantum-transition/ | [primary] |
| W4 | Edge, 4 Dec 2026, https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/ | [primary] |
| W5 | Apple root program, reported in https://postquantum.com/security-pqc/apple-root-program-p256-ca-deadlines/ | [secondary] |
| C1 | https://en.wikipedia.org/wiki/RSA_numbers | [secondary] |
| C2 | https://www.securityweek.com/google-deepminds-ai-agents-make-1024-bit-rsa-keys-cheaper-to-attack/ | [secondary] |
| C3 | https://dev.to/strongthium/the-rsa-2048-rumor-one-press-quote-no-paper-and-what-to-fix-anyway-2epc and https://socradar.io/blog/rsa-2048-break-rumor-ai-cryptanalysis/ | [secondary] |

## 11. Open points
- NSA advisory PDF, CISA page and Anthropic's repository: not readable; quotes come
  from others.
- Which algorithm the undisclosed discovery concerns: unknown to the public.
- Independent review of the lattice papers and of ePrint 2026/3187: ongoing.
- NIST's revised timeline: announced 3 Dec 2026, none found by 26 Dec 2026.
