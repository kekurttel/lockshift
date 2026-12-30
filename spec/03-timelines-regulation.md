# Timelines, regulation and compliance profiles

State of knowledge: 2026-12-26. This chapter maps official post-quantum
cryptography (PQC) roadmaps, binding regulations, national agency advisories,
and browser/OS operational cutoffs into Lockshift's data-driven
`internal/kb/profiles/` configuration files.

> **Not legal advice.** This chapter is an engineering reference summarizing
> publicly available standards and regulatory documents as read on 2026-12-26.
> It does **not** constitute legal advice, regulatory interpretation, or
> compliance certification. Lockshift reports map technical findings against a
> user-selected profile; organizations must verify binding obligations with
> qualified legal counsel and their competent supervisory authorities.

**How to read the columns.**
- **Binding vs recommendation:** `binding` = legal mandate, regulation,
  executive directive, procurement rule, or browser/OS trust-store cutoff that
  applies to its stated scope. **Do NOT mark a profile `binding: true` unless
  the primary legal/directive text itself is opened and verified (`official`).**
  Otherwise tag `binding_status: unverified-secondary` and display a mandatory
  secondary-source warning.
- **Confidence:** canonical enum matching `01`, `02`, `13` (`official` /
  `standard-derived` / `lab-measured` / `secondary` / `reasoning` /
  `unverified`).
- **Turkey strict rule:** Wherever no official primary government or agency
  text was found on the agency's own domain, the entry states explicitly:
  **"no official text found (resmî metin bulunamadı)"**. Press articles and
  academic analyses are **never** promoted to binding rules.

---

## 1. Global jurisdiction timelines

### 1.1 United States (US)

| Date / milestone | Scope | Binding status | Hybrid stance | Summary | Source URL | Checked | Confidence |
|---|---|---|---|---|---|---|---|
| **2024-08-13** | Federal standards | Recommendation (basis for CMVP / federal adoption) | Allowed via SP 800-227 | Final FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) published. | https://csrc.nist.gov/pubs/fips/203/final | 2026-12-26 | `official` |
| **2026-10** | Federal systems / industry baseline | Recommendation (NIST IR 8547 final) | Allowed; `ML-KEM-768` default | Quantum-vulnerable RSA, ECDSA, EdDSA, DH, ECDH **deprecated after 2030**, **disallowed after 2035**. AES-128/192/256 and SHA-2/3 stay. | https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf | 2026-12-26 | `official` |
| **2026-12-02** | Public / National Security Systems | Advisory / directive framing | Hybrids advised | ONCD/NSA/CISA joint statement (no immediate widespread break from AI advances) + NSA press release advising immediate PQC transition / CNSA 2.0 priority (firmware roots near front). NSA CSA PDF `PP-26-4956` could not be opened directly (`unverified`, see `01 §5`). | https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/ ; https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/ | 2026-12-26 | `official` (`PP-26-4956`: `unverified`) |
| **2026-12-03** | Federal standards | Announcement (**no new dates yet**) | Unchanged | NIST reaffirms confidence in FIPS 203/204/205; announces it will publish a **more aggressive deprecation timeline** for quantum-vulnerable algorithms. | https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security | 2026-12-26 | `official` |
| **2027-01-01** | **CNSA 2.0** — National Security Systems (NSS) | `unverified-secondary` *(reported binding for NSS acquisitions)* | Pure PQ (`ML-KEM-1024`, `ML-DSA-87`, `AES-256`, `SHA-384/512`, `LMS/XMSS`); SLH-DSA not listed | New NSS acquisitions reported to require CNSA 2.0 support. **Verify directly against current NSA CNSA 2.0 PDF before relying on exact date.** | https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/ | 2026-12-26 | `secondary` |
| **2030-12-31** | **CNSA 2.0** (NSS) / **EO 14412 + OMB M-26-15** (FCEB HVAs) | `unverified-secondary` *(reported binding for NSS / FCEB)* | Federal civilian: hybrids allowed; NSS: pure PQ | Reported NSS phase-out and FCEB High-Value Asset transition to PQ **key establishment**. **Primary text of EO 14412 / M-26-15 not opened line-by-line; do not treat as verified statutory text.** | https://www.cisa.gov/quantum *(hub page; primary EO/OMB PDFs not directly read)* | 2026-12-26 | `secondary` |
| **2031-12-31** | **CNSA 2.0** (NSS) / **EO 14412 + OMB M-26-15** (FCEB HVAs) | `unverified-secondary` *(reported binding for NSS / FCEB)* | As above | Reported full CNSA 2.0 mandate across NSS; FCEB HVAs PQ **digital signatures**. **Verify primary PDFs.** | https://www.cisa.gov/quantum *(hub page; primary EO/OMB PDFs not directly read)* | 2026-12-26 | `secondary` |
| **2035** *(year-only)* | US federal long-term horizon (NSM-10 / IR 8547) | Recommendation / NIST disallowance | As above | Complete disallowance of legacy quantum-vulnerable public-key algorithms under NIST IR 8547 baseline. | https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf | 2026-12-26 | `official` |

*(Historical note: OMB M-23-02 established the initial federal cryptographic inventory mandate preceding M-26-15.)*

### 1.2 European Union (EU) & legislative relationship

| Date / milestone | Scope | Binding status | Hybrid stance | Summary | Source URL | Checked | Confidence |
|---|---|---|---|---|---|---|---|
| **2025-06-23** | EU Member States, public admin, critical infrastructure | **Recommendation** (non-binding EU-level roadmap) | Strongly encourages hybrid / crypto-agility | NIS Cooperation Group *Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography* (stemming from Apr 2024 EC Recommendation). Member States translate via national frameworks. | https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography | 2026-12-26 | `official` |
| **2026-12-31** *(end 2026)* | EU roadmap — Phase 1 | Recommendation | — | Member States formalize national roadmaps; organizations begin CBOM/inventory, dependency mapping, risk analysis, supplier dialogue, and pilots. | https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography | 2026-12-26 | `official` |
| **2030-12-31** *(end 2030)* | EU roadmap — High-risk use cases | Recommendation | Hybrid / PQ | High-risk use cases (damage after 10+ years of confidentiality/integrity breach: critical infrastructure, finance, government archives, telecoms) transitioned to PQC. | https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography | 2026-12-26 | `official` |
| **2035-12-31** *(end 2035)* | EU roadmap — Medium-risk use cases | Recommendation | Hybrid / PQ | Medium-risk use cases migrated; low-risk as far as feasible. | https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography | 2026-12-26 | `official` |
| **2024-10-17** *(transposition)* | **NIS2 Directive** — Directive (EU) 2022/2555, Art. 21(2)(h) | **Binding** (general crypto risk-management duty; does **not** name PQC algorithms or 2030/2035 dates directly) | Not prescribed | Requires essential/important entities to maintain policies and procedures on cryptography and encryption. `[reasoning]` National supervisors may expect quantum obsolescence in risk inventories. | https://eur-lex.europa.eu/eli/dir/2022/2555/oj | 2026-12-26 | `official` (directive/date) / `reasoning` (PQC bridge) |
| **2025-01-17** *(application)* | **DORA** — Regulation (EU) 2022/2554 | **Binding** (general ICT/crypto lifecycle & resilience; does **not** name PQC algorithms directly) | Not prescribed | Requires financial entities and critical ICT third-party providers to manage cryptographic key lifecycles and asset inventories. `[reasoning]` Aligns conceptually with the non-binding EU roadmap's 2030 high-risk focus; **does NOT create a statutory 2030 PQC deadline.** | https://eur-lex.europa.eu/eli/reg/2022/2554/oj | 2026-12-26 | `official` (reg/date) / `reasoning` (2030 bridge) |
| **2026 / 2027-12** *(phased)* | **Cyber Resilience Act (CRA)** — Regulation (EU) 2024/2847 | **Binding** (products with digital elements; does **not** mandate specific PQC algorithms) | Not prescribed | Vulnerability-reporting obligations phase in 2026; full application targets December 2027. `[reasoning]` Secure-update mandates reinforce architectural **crypto-agility** for future PQC updates. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj | 2026-12-26 | `official` (reg) / `secondary` (phased dates) / `reasoning` (PQC bridge) |

### 1.3 National agencies (Germany, France, UK, Canada, Australia, Singapore, South Korea, Japan, India)

| Jurisdiction & body | Date / milestone | Scope | Binding status | Hybrid stance | Summary | Source URL | Checked | Confidence |
|---|---|---|---|---|---|---|---|---|
| **Germany — BSI** | **2026-10-01** | Technical guidance | Recommendation | — | Note advising against **Classic McEliece** in new developments despite no practical attack on recommended parameters. | https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf?__blob=publicationFile&v=2 | 2026-12-26 | `official` |
| **Germany — BSI** | **2026-12-15 / 12-18** | General / critical systems | Recommendation (precautionary) | **Strongly preferred** (permits `X25519MLKEM768`) | Replace 256-bit ECC with >= 384-bit curves as a precaution by risk; notes 384-bit could also fall below 120-bit target if unvalidated claims are confirmed; must not delay PQC. | https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html | 2026-12-26 | `official` |
| **Germany — BSI** (`TR-02102-1`) | **2031-12-31** (KEX) / **2035** *(year-only)* (sigs) | Systems following TR-02102 | Recommendation (binding only when referenced in procurement/law) | **Required in transition** (pair classical + PQ) | End of recommended sole use of classical asymmetric key agreement after 2031; classical signatures phase out by 2035. | https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html | 2026-12-26 | `secondary` (exact TR-02102 PDF table dates to confirm) |
| **France — ANSSI** | **2026-12-04** | General / government | Recommendation | **Strongly preferred** | Theoretical lattice papers do not threaten NIST choices; keep hybridisation, agility, and end-2030 target. | https://cyber.gouv.fr/actualites/avis-de-lanssi-sur-les-publications-recentes-concernant-les-avancees-permises-par-lia-et-leur-impact-sur-la-cryptographie/ | 2026-12-26 | `official` |
| **France — ANSSI** | **2026-12-18** | General / government | Recommendation | **Strongly preferred** (ASAP) | At least 384-bit curves and RSA >= 3072 as transitional measure; deploy hybrid PQC key exchange as soon as possible. | https://cyber.gouv.fr/actualites/courbes-elliptiques-et-transition-post-quantique/ | 2026-12-26 | `official` |
| **UK — NCSC** | **2028 / 2031 / 2035** *(year-only)* | UK organisations / CNI | Recommendation | Hybrid supported; agility emphasized | 2028: discovery, risk assessment & migration plan; 2031: high-priority systems; 2035: all systems migrated. | https://www.ncsc.gov.uk/guidance/pqc-migration-timelines | 2026-12-26 | `official` |
| **UK — NCSC** | **2026-12-01** | General | Recommendation | Unchanged | Nov 30 lattice papers pose no threat to standardized ML-KEM / ML-DSA; advice unchanged. (2026-12-03 CTO comment to *The Record* is `secondary`; see `01 §5`.) | https://www.ncsc.gov.uk/news/ncsc-statement-on-recent-post-quantum-cryptography-research | 2026-12-26 | `official` |
| **Canada — CCCS** (`ITSM.40.001`) | **2026-04** (plans & annual reporting) / **End 2031** / **End 2035** | Government of Canada non-classified IT | `unverified-secondary` *(guidance roadmap; underlying Treasury Board directive not verified)* | Follows NIST / hybrid transitional guidance | Apr 2026: initial departmental PQC plans & annual progress reporting begin. End 2031: high-priority systems. End 2035: all remaining systems. | https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001 | 2026-12-26 | `official` (ITSM.40.001) / `unverified` (binding directive text) |
| **Australia — ASD** (`ISM`) | **End 2026** (plan) / **End 2028** (start critical) / **End 2030** (classical unapproved) | Australian gov / ISM-aligned orgs | `unverified-secondary` *(exact `ISM-2073`/`ISM-1917` binding scope not directly read)* | Prefers pure `ML-KEM-1024`, `ML-DSA-87` (with AES-256, SHA-384/512) | RSA, DH, ECDH, ECDSA **not approved beyond 2030**. Earliest general non-NSS civilian baseline among the Five Eyes sources reviewed here (alongside US FCEB `2030-12-31`). | https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism | 2026-12-26 | `official` (ISM hub) / `secondary` (control IDs/wording) |
| **Singapore — CSA / MAS** | **End 2031** (CII) / **2035** *(year-only)* (general); **2030-12-31** (MAS financial critical systems, `secondary`) | Critical Information Infrastructure / financial sector | Advisory (CSA Handbook / AD-2026-020); supervisory expectations (MAS) | Supports hybrid migration | `AD-2026-020` (2026-12-04): no practical threat from Nov 30 lattice papers; timelines unchanged. Quantum-Safe Migration Handbook & Quantum Readiness Index published. | https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-020/ | 2026-12-26 | `official` (CSA) / `secondary` (MAS 2030 date) |
| **South Korea — NIS / NSR / KpqC** | **2025-01** (KpqC winners) / **2025–2028** *(year-only)* (pilots) / **2031** *(year-only, secondary)* / **2035** *(year-only)* | Gov / critical infrastructure / domestic | National roadmap / domestic standard track | Domestic + international transition | Four KpqC winners: `HAETAE`, `AIMer` (sigs), `SMAUG-T`, `NTRU+` (KEMs). Lockshift offers KpqC schemes **only** inside `kr-kpqc` (`01 §8.7`). | https://kpqc.or.kr/ *(primary 2025 announcement PDF not opened directly)* | 2026-12-26 | `secondary` |
| **Japan — CRYPTREC / NISC (NCO)** | **FY2026** *(approx. through Mar 2027)* / **2035** *(year-only)* | Japanese e-government procurement | Technical list / policy target | Hybrid during transition; symmetric floor **AES-192/256** | NISC (National center of Incident readiness and Strategy for Cybersecurity; referred to in 2026 press summaries as NCO / National Cybersecurity Office). CRYPTREC reported to add `ML-KEM-768/1024` and evaluate `ML-DSA`/`SLH-DSA`. Profile raises symmetric floor to AES-192/256 (`01 §2`). | https://www.cryptrec.go.jp/en/ *(hub page; FY2026 roadmap & AES-192/256 primary PDF not opened directly)* | 2026-12-26 | `secondary` |
| **India — CERT-In** (`CIAD-2026-0063`) | **2026-12-04** | Indian organizations, web/API operators, CAs | **Critical advisory** (directive tone; check sectoral regulators for statutory force) | **Recommends hybrid** (`X25519MLKEM768`) + `ML-KEM-1024` | Inventory all crypto/certs; prioritize RSA/DH/ECC; adopt `ML-DSA-87` or LMS/XMSS for firmware; **AES-256**, **SHA-384/512** baseline; audit P-256 CA chains; TLS 1.3 baseline. | https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0063 | 2026-12-26 | `official` |

---

## 2. Turkey (Türkiye) — strict primary-source audit

Turkish agency domains (`tubitak.gov.tr`, `bilgem.tubitak.gov.tr`,
`kamusm.gov.tr`, `kamusm.bilgem.tubitak.gov.tr`, `bddk.org.tr`, `usom.gov.tr`,
`siberguvenlik.gov.tr`, `kvkk.gov.tr`, `resmigazete.gov.tr`, `ssb.gov.tr`,
`btk.gov.tr`, `tcmb.gov.tr`, `spk.gov.tr`) were searched directly on
**2026-12-26**.

**Headline finding:** As of 2026-12-26, **no binding Turkish statutory mandate
or legally enforceable PQC migration deadline** was found in primary official
government sources. Where no official primary text exists on an agency's own
domain, the table explicitly records `"no official text found (resmî metin bulunamadı)"`.

| Agency / body | Date | Scope | Binding status | Hybrid stance | Finding | Source URL | Checked | Confidence |
|---|---|---|---|---|---|---|---|---|
| **TÜBİTAK BİLGEM** *(UEKAE / Kuantum Teknolojileri Bölümü)* | Unit est. 2023; technical note **undated** | National guidance / R&D | **Recommendation (non-binding)** | **Recommends hybrid or PSK** alongside classical | Est. *Kuantum Teknolojileri Bölümü* (2023) under UEKAE; develops *Kuantum RSÜ* (QRNG) and runs PQC/QKD R&D and NATO SPS training. Search-indexed technical note recommends **256-bit symmetric keys** (`01 §2`) and hybrid/PSK asymmetric protection for data needing **15+ years** of secrecy (exact PDF URL/date not directly opened). **Binding migration deadline:** `no official text found (resmî metin bulunamadı)`. | https://bilgem.tubitak.gov.tr/ *(hub page; undated technical note PDF not pinned)* | 2026-12-26 | `secondary` (undated technical note) / `official` (absence of binding deadline) |
| **Kamu SM** *(Kamu Sertifikasyon Merkezi)* | — | Public e-signature, e-seal, timestamping | **No mandate found** | — | **`no official text found (resmî metin bulunamadı)`** on `kamusm.gov.tr` or `kamusm.bilgem.tubitak.gov.tr` specifying `ML-KEM`, `ML-DSA`, PQC transition timelines, or binding e-signature algorithm deadlines. | https://www.kamusm.gov.tr/ | 2026-12-26 | `official` (absence verified via domain search) |
| **BDDK** *(Bankacılık Düzenleme ve Denetleme Kurumu)* | — *(existing reg: 2020-03-15, RG 31069)* | Banking & financial IT systems | **No PQC mandate found** | — | **`no official text found (resmî metin bulunamadı)`** on `bddk.org.tr` naming PQC, quantum-resistant algorithms, or a PQC migration calendar. Existing *Bankaların Bilgi Sistemleri ve Elektronik Bankacılık Hizmetleri Hakkında Yönetmelik* (Resmî Gazete No. 31069, 2020-03-15) covers general cryptographic hygiene and key management without naming PQC standards. | https://www.bddk.org.tr/ | 2026-12-26 | `official` (absence verified via domain search) |
| **USOM / Siber Güvenlik Başkanlığı** | — | National cyber incident response & critical infrastructure | **No PQC mandate found** | — | **`no official text found (resmî metin bulunamadı)`** on `usom.gov.tr` or `siberguvenlik.gov.tr` for PQC advisories, `ML-KEM`/`ML-DSA` guidance, or mandatory migration deadlines. | https://www.usom.gov.tr/ | 2026-12-26 | `official` (absence verified via domain search) |
| **KVKK** *(Kişisel Verilerin Korunması Kurumu)* | — | Personal data protection (Law No. 6698) | **No PQC mandate found** | — | **`no official text found (resmî metin bulunamadı)`** on `kvkk.gov.tr` for PQC decisions, guidelines, or migration deadlines. | https://www.kvkk.gov.tr/ | 2026-12-26 | `official` (absence verified via domain search) |
| **Resmî Gazete** | — | Official Gazette of the Republic of Turkey | **No PQC law/regulation found** | — | **`no official text found (resmî metin bulunamadı)`** on `resmigazete.gov.tr` for any law, presidential decree, or regulation setting a PQC migration deadline or mandating FIPS 203/204/205. | https://www.resmigazete.gov.tr/ | 2026-12-26 | `official` (absence verified via domain search) |
| **BTK** *(Bilgi Teknolojileri ve İletişim Kurumu)* | — | Telecoms & Law No. 5070 e-signature regulator | **No PQC mandate found** | — | Informational conference/awareness items mention quantum cryptology, **but for any binding PQC mandate or migration deadline:** **`no official text found (resmî metin bulunamadı)`** on `btk.gov.tr`. | https://www.btk.gov.tr/ | 2026-12-26 | `official` (absence verified via domain search) |
| **TCMB** *(Türkiye Cumhuriyet Merkez Bankası)* | — | Central bank & payment systems | **No PQC mandate found** | — | **`no official text found (resmî metin bulunamadı)`** on `tcmb.gov.tr` for PQC communiqués, standards, or deadlines. | https://www.tcmb.gov.tr/ | 2026-12-26 | `official` (absence verified via domain search) |
| **SPK** *(Sermaye Piyasası Kurulu)* | — | Capital markets IT regulation | **No PQC mandate found** | — | **`no official text found (resmî metin bulunamadı)`** on `spk.gov.tr` for PQC communiqués, standards, or deadlines. | https://www.spk.gov.tr/ | 2026-12-26 | `official` (absence verified via domain search) |
| **SSB / Türkiye Kuantum Platformu** *(Savunma Sanayii Başkanlığı)* | 2025–2026 *(year-only)* | Defense & quantum ecosystem | **Policy/R&D strategy (non-binding)** | Discusses PQC + QKD complementarity | Strategic ecosystem materials discuss PQC and QKD as complementary priorities and international (e.g., NATO) exercises. **For any binding regulatory mandate or deadline:** **`no official text found (resmî metin bulunamadı)`**. | https://www.ssb.gov.tr/ *(hub page)* | 2026-12-26 | `secondary` (ecosystem commentary) / `official` (absence of binding mandate) |
| **Millî İstihbarat Akademisi (MİA)** | 2026 *(year-only; exact press date not pinned)* | Policy analysis (*"Yapay Zekâ Çağında Kriptografik Egemenlik ve Türkiye"*) | **Academic/policy proposal (NOT binding)** | Proposes inventory + phased migration | Secondary press summaries report a proposed 2027–2035 three-stage roadmap. **Primary PDF not read directly; for any official binding mandate or deadline:** **`no official text found (resmî metin bulunamadı)`**. Do NOT treat as binding law or regulatory deadline. | Unopened secondary press summaries (exact article URLs/dates require verification before quoting roadmap stages) | 2026-12-26 | `unverified` (NOT binding) |

---

## 3. Fixed operational browser / OS PKI deadlines (P-256 CA keys)

Separate from quantum migration timelines (`01 §5`, `07-risk.md`): these are
**certain, binding operational cutoffs** for publicly trusted TLS certificate
chains containing a **P-256 CA key** (or, for Windows, P-256 **root** keys).
Leaf keys and private PKIs are not covered by these deadlines. State as of
**2026-12-26**.

| Date | Status (2026-12-26) | Vendor / program | Action | Binding status | Source URL | Checked | Confidence |
|---|---|---|---|---|---|---|---|
| **2026-12-10** | **in effect (since 2026-12-10; 16 days elapsed)** | Apple Root Program | No new P-256 subordinate CAs | **Binding** (public trust store) | https://postquantum.com/security-pqc/apple-root-program-p256-ca-deadlines/ | 2026-12-26 | `secondary` |
| **2027-01-15** | upcoming (+20 d) | Apple Root Program | P-256 CA keys may not sign new subscriber certs | **Binding** (public trust store) | https://postquantum.com/security-pqc/apple-root-program-p256-ca-deadlines/ | 2026-12-26 | `secondary` |
| **2027-02-23** | upcoming (+59 d) | Microsoft Windows Trusted Root | Withdraw trust in P-256 **root** certs | **Binding** (Windows OS trust store) | https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html | 2026-12-26 | `secondary` (BSI reporting Microsoft plan) |
| **2027-03-15** | upcoming (+79 d) | Google Chrome | Reject any public TLS chain with a P-256 **CA** key | **Binding** (browser trust store) | https://blog.google/security/keeping-https-connections-safe-in-chrome/ ; https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o | 2026-12-26 | `official` |
| **2027-03-15** | upcoming (+79 d) | Microsoft Edge | Same as Chrome | **Binding** (browser trust store) | https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/ | 2026-12-26 | `official` |
| **2027-03-15** | upcoming (+79 d) | Apple Root Program | Block P-256 CA certs for all trust purposes | **Binding** (Apple trust store) | https://postquantum.com/security-pqc/apple-root-program-p256-ca-deadlines/ | 2026-12-26 | `secondary` |
| **2027-03-15** | upcoming (+79 d) | Mozilla Firefox | Align with ecosystem on P-256 CA keys | **Binding** (browser trust store) | https://blog.mozilla.org/en/mozilla/post-quantum-transition/ | 2026-12-26 | `official` |

---

## 4. Mapping to Lockshift's `internal/kb/profiles/` data files

Lockshift **never hard-codes deadlines, planning years, or symmetric floors in Go
source code**. Every row above is compiled into signed YAML profile files in
`internal/kb/profiles/<id>.yaml`, loaded at runtime by `internal/risk`,
`internal/plan`, and `internal/report`.

### 4.1 Profile YAML schema

```yaml
id: baseline-nist                  # canonical slug used identically across 03, 04, 05, 07, 11, 12, 13
name: "NIST IR 8547 (Baseline)"
jurisdiction: "US / Global"
binding: false                     # true ONLY when primary legal/directive text is verified `official`
binding_status: advisory           # verified-binding | unverified-secondary | advisory
requires_paired_planning_profile: false # true when planning_year_kex/sig are null (e.g. tr-advisory)
planning_year_kex: 2030            # integer or null; feeds Mosca inequality X+Y vs Z (see 07-risk.md)
planning_year_sig: 2035            # integer or null
planning_year_high_risk: 2030      # optional stricter tier (integer or null)
hybrid_stance: preferred           # required | preferred | allowed | pure-only | unspecified
default_tls_group: X25519MLKEM768
alt_long_lived_tls_group: SecP384r1MLKEM1024
pqc_sig_default: ML-DSA-65
symmetric_floor_bits: 128          # 128 = baseline (no finding on AES-128); 192/256 = profile finding ONLY
hash_floor_bits: 256               # 256 = baseline; 384 = profile finding ONLY (e.g. us-cnsa-2, in-cert-in)
allow_slh_dsa: true                # false in us-cnsa-2
allow_kpqc: false                  # true only in kr-kpqc
classical_stopgap: P-384           # or RSA-3072
related_laws: []                   # informational only (e.g. EU directives) — never claims legal compliance
freshness_warn_after_days: 45      # triggers page-one staleness warning (01 §8.10)
checked: "2026-12-26"
sources:
  - url: "https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf"
    confidence: official
    checked: "2026-12-26"
  - url: "https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security"
    confidence: official
    checked: "2026-12-26"
notes: "NIST announced on 2026-12-03 that a more aggressive deprecation timeline is coming (no dates yet)."
```

### 4.2 Shipped canonical profile catalogue

Whenever `binding_status` is `unverified-secondary`, reports and CLI output
MUST print: *"Dates sourced from secondary summaries — verify exact statutory
text before relying on this deadline."*

| Profile ID | Source basis | `binding` / `binding_status` | `kex / sig` years | `hybrid_stance` | Symmetric / hash floor | Notes |
|---|---|---|---|---|---|---|
| `baseline-nist` | NIST IR 8547 (Oct 2026) | `false` / `advisory` | `2030 / 2035` | `preferred` | `128 / 256` | Default profile; flags 45-day staleness warning pending Dec 3, 2026 revision. |
| `us-cnsa-2` | NSA CNSA 2.0 (NSS) | `false` / `unverified-secondary` | `2030 / 2031` | `pure-only` | `256 / 384` | `allow_slh_dsa: false`; `ML-KEM-1024`, `ML-DSA-87`, `LMS/XMSS`; reported 2027-01-01 new-acq gate (`secondary`). |
| `us-federal-omb` | US EO 14412 + OMB M-26-15 (FCEB HVAs) | `false` / `unverified-secondary` | `2030 / 2031` | `preferred` | `128 / 256` | Verify primary EO/OMB PDFs before treating dates as statutory. |
| `eu-roadmap` | EU PQC Roadmap (2025-06-23) | `false` / `advisory` | `2030 / 2035` | `preferred` | `128 / 256` | `related_laws: [NIS2 Art. 21(2)(h), DORA, CRA]` — **does NOT assess NIS2/DORA/CRA legal compliance.** |
| `de-bsi` | BSI TR-02102-1 + Dec 2026 note | `false` / `advisory` | `2031 / 2035` | `required` | `128 / 256` | Flags Classic McEliece & 256-bit ECC precaution. |
| `fr-anssi` | ANSSI Dec 2026 notes | `false` / `advisory` | `2030 / 2030` *(transitional review)* | `required` | `128 / 256` | Emphasizes P-384 / RSA-3072+ stopgap + ASAP hybrid KEX. |
| `uk-ncsc` | UK NCSC migration timeline | `false` / `advisory` | `2031 / 2035` | `preferred` | `128 / 256` | Adds `2028` discovery/plan milestone. |
| `ca-cccs` | CCCS ITSM.40.001 | `false` / `unverified-secondary` | `2031 / 2035` | `preferred` | `128 / 256` | Verify underlying Treasury Board directive before setting `binding: true`. |
| `au-asd` | ASD ISM | `false` / `unverified-secondary` | `2030 / 2030` | `pure-only` *(pref.)* | `256 / 384` | Verify exact `ISM-2073`/`ISM-1917` text before setting `binding: true`. |
| `sg-csa` | CSA Singapore | `false` / `advisory` | `2031 / 2035` | `preferred` | `128 / 256` | High-risk / CII `2031`; optional MAS financial `2030` note (`secondary`). |
| `kr-kpqc` | South Korea NIS/NSR/KpqC | `false` / `advisory` | `2031 / 2035` | `preferred` | `128 / 256` | `allow_kpqc: true` (`HAETAE`, `AIMer`, `SMAUG-T`, `NTRU+`). |
| `jp-cryptrec` | Japan CRYPTREC / NISC (NCO) | `false` / `advisory` | `2035 / 2035` | `preferred` | `192 / 256` | Symmetric floor raises *profile finding* only (never "AES-128 is unsafe"). |
| `in-cert-in` | CERT-In CIAD-2026-0063 | `false` / `advisory` | `2030 / 2035` *(TBD)* | `preferred` | `256 / 384` | Recommends `X25519MLKEM768`, `ML-KEM-1024`, `ML-DSA-87`, LMS/XMSS, P-256 CA audit. |
| `tr-advisory` | TÜBİTAK BİLGEM technical advice | `false` / `advisory` | `null / null` *(no official TR deadline)* | `preferred` | `256 / 256` | **`requires_paired_planning_profile: true`.** Must pair with another profile (e.g. `baseline-nist`) to supply planning year `Z`; prints `"no official binding Turkish deadline found (resmî metin bulunamadı)"`. |

Operational browser/OS P-256 CA dates (§3) are stored separately in
`internal/kb/deadlines/browser-p256-ca.yaml` and always apply to public web PKI
assets regardless of which regulatory profile the user picks.

**Freshness rule (`01 §8.10`):** If `today - profile.checked > 45 days`, every
report and dashboard view prints a page-one banner naming the profile, its last
check date, and the open items below.

---

## 5. Open points

- **NIST revised deprecation timeline** (announced 2026-12-03): update `baseline-nist.yaml` immediately upon publication.
- **Primary PDF verification needed before upgrading `unverified-secondary` → `verified-binding`:** NSA `PP-26-4956`, US `EO 14412` / `OMB M-26-15`, current NSA CNSA 2.0 PDF, Canada Treasury Board directive backing `ITSM.40.001`, Australia `ISM-2073`/`ISM-1917`, Germany `TR-02102-1` exact table dates, MAS Singapore 2030 circular, South Korea NIS/NSR primary KpqC announcement, Japan NISC/NCO FY2026 roadmap & CRYPTREC list PDF, Apple Root Program primary notice, Microsoft Feb 23, 2027 root program notice, and the MİA PDF (if published openly).
- **Turkey:** re-check `kamusm.gov.tr`, `bddk.org.tr`, `usom.gov.tr`, `siberguvenlik.gov.tr`, `kvkk.gov.tr`, `resmigazete.gov.tr`, `btk.gov.tr`, `tcmb.gov.tr`, and `spk.gov.tr` every 45 days; do not upgrade `tr-advisory` to `binding: true` without an official *Resmî Gazete* or agency regulation link.
