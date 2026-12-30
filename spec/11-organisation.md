# People, vendors, evidence, and reports

Lockshift turns technical cryptography findings into accountable organisational work without pretending to be an identity provider, legal adviser, or formal certification body. Real enforcement comes from the repository's review rules (`CODEOWNERS`, branch protection, signed tags, externally pinned keys) paired with Lockshift's append-only evidence log.

All templates in this chapter are provided in **both English and Turkish** (`00`, `12`). All template placeholder variables use strictly **ASCII uppercase names** (`<SYSTEM_NAME>`, `<N_EXCEPTIONS>`, etc.) across both languages to prevent Turkish `i/İ` case-folding bugs (`NV-21`).

## 1. Roles and permission matrix

Lockshift is not an identity system: role assignments are names in `.lockshift/workspace.yaml`. On `company` workspaces, self-approval and separation-of-duties overlaps are explicitly flagged in plans, CI output, and readiness reports (`AU-10`):
- `owner == approver` on a `critical` system (`self_approved: true`)
- `override_by == approved_by` or `approved_by == applied_by`
- On `critical` systems, overriding a `stop` rehearsal requires a **distinct second approver** (e.g., `approver` + `security-lead`, `AU-10`).

| Action | Solo (`developer`) | Community (`contributor`) | Community (`maintainer`) | Company (`owner`) | Company (`approver`) | Company (`security-lead`) | Company (`auditor`) |
|---|---|---|---|---|---|---|---|
| Run `scan`, `risk`, `plan`, `rehearse` | yes | yes | yes | yes | yes | yes | read-only (`risk`/`plan` view) |
| Confirm host locally (`~/.config/lockshift/confirmations.json`) | yes (self) | n/a (no prod probe) | yes (self, owned infra) | yes (self) | yes (self) | yes (self) | no |
| Answer `use: unknown` / edit `notes` | yes | PR proposal | yes | yes | yes | yes | no |
| Edit step `owner`, `due` | yes | no | yes | yes | yes | yes | no |
| Change active `profile` / `Q` / regions | yes | no | yes | no | no | yes (PR review + logged `profile-change`) | no |
| Generate patch (`lockshift fix`) | yes | yes (PR) | yes | yes | yes | yes | no |
| Approve rehearsal (`go` / `go with conditions`) | yes (self) | PR review | PR merge | no (flagged if same as owner on critical) | yes | yes | no |
| Override rehearsal `stop` (with written reason) | yes (self, logged) | no | yes (logged) | no | yes (**+2nd approver on critical**) | yes (**+2nd approver on critical**) | no |
| Apply patch (`lockshift apply`) / rollback (`lockshift back`) | yes (explicit yes) | no | yes | yes (after gate) | yes (after gate; flagged if same as approver) | no | no |
| Approve formal exception (`exceptions.yaml`) | yes (self, logged) | PR proposal | yes | no (flagged if self) | yes | yes | no |
| Record in-code suppression (`lockshift:ignore`) | yes | PR proposal (visible in CI) | yes (PR review) | yes (PR review) | yes | yes | no |
| Manage vendor candidates / record replies | yes | yes (PR) | yes | yes | yes | yes | no |
| Sign evidence head (Ed25519 + ML-DSA-65) | optional | optional | optional | no | yes | yes | no |
| Export reports / CBOM / SARIF / CSV | yes | yes (redacted STATUS) | yes | yes | yes | yes | yes |

### 1.1 Gates by workspace path

| Path | Required gate before `applied` | Approval mechanism |
|---|---|---|
| `solo` | Explicit yes on clean tree | Local operator |
| `community` | Patch + rehearsal + PR review | Maintainer merge |
| `company` | Patch (`fix`) → Rehearsal (`go` or `go with conditions`) → Approval → Apply → Reload → Proof (`prove`) | Protected branch + `approver` (or dual-approved `override` on `critical` systems) |

*Dashboard trust rule (`AT-08`):* Browser-created governance edits (`use` downgrade, approvals, exceptions) carry `actor_kind: "dashboard-unverified"` and **cannot** by themselves satisfy a `company` `lockshift apply` gate without protected-branch PR review or dual-signed CLI approval.

### 1.2 Recommended `CODEOWNERS` & branch protection

```text
# .github/CODEOWNERS (company workspace example)
/.lockshift/workspace.yaml    @org/security-leads
/.lockshift/exceptions.yaml   @org/crypto-approvers
/.lockshift/baseline.json     @org/crypto-approvers
/.lockshift/evidence.jsonl    @org/crypto-approvers
/.lockshiftignore             @org/crypto-approvers
```
Enable branch protection on `main`: require PR review from `CODEOWNERS`, require `lockshift ci --require-signed --key <pinned-pub>` status check to pass, disallow force-push, and anchor release evidence head hashes in signed git tags (`git tag -s lockshift-evidence-YYYYMMDD -m "head:<hash>"`).

## 2. Exceptions and suppressions lifecycle

Lockshift **strictly separates** formal exceptions (`.lockshift/exceptions.yaml`, asset state `excepted` — real risk deferred for business/vendor reasons) from inline in-code suppressions (`lockshift:ignore` comments, asset state `suppressed` — verified non-security or third-party-controlled call site, `06 §12`, `NV-18`):

| Attribute | Formal exception (`excepted`) | In-code suppression (`suppressed`) |
|---|---|---|
| Where stored | `.lockshift/exceptions.yaml` | Source comment (`lockshift:ignore` / `lockshift:ignore-file`) |
| Typical use | Temporary business/vendor/hardware deferral | Verified non-security or third-party-controlled call site |
| Required fields | `id`, `asset_id`, `system`, `owner`, `rule_id`, `reason`, `approved_by`, `approved_at`, `until`, `self_approved`, `approval_ref`, `state` (`compensating_control?`, `renewed_from?`, `revoked_at?`, `revoked_by?`) | `rule_id` (no blanket ignore!), `reason` (mandatory), `added_at` (`YYYY-MM-DD`, mandatory for `company`), `until` (mandatory for `company`; recommended for `solo`/`community`, otherwise flagged `no-expiry` in reports) |
| Hard expiry cap | **`min(approved_at + 1 year, earliest_active_profile_deadline)`** | **`min(added_at + 1 year, earliest_active_profile_deadline)`** (company; checked against `--as-of`) |
| Approver required | Yes (`approved_by` validated against `approver`/`security-lead` in `workspace.yaml`) | PR review; `lockshift ci` prints every newly added suppression on its own diff line |
| Counted in reports | Yes (own register table) | Yes (own count & table — never hidden) |
| On expiry | Asset automatically reopens to `open`/`planned`; `lockshift ci` exits `1` | Asset automatically reopens; `lockshift ci` exits `1` |
| On renewal | New `renewed_from` ID + written justification + fresh approver sign-off; capped at `min(1 yr, profile_date)` | Same; max 1 renewal without escalation to `exceptions.yaml` |

**`classical: broken` restriction (`AU-09`):**
- Inline `lockshift:ignore` is **FORBIDDEN** on `classical: broken` items (`KEY-EXPOSED`, `X-JWT-NONE`, `RSA < 2048`, `DSA < 2048`, `DH < 2048`, SHA-1 signatures) — require a formal `exceptions.yaml` entry instead.
- Formal exceptions on `classical: broken` are capped at **90 days, max 1 renewal** (escalating beyond 180 days requires named executive sign-off logged to `evidence.jsonl` and a page-one bold callout in every report).

**Lifecycle states:** `active` → `expiring-soon` (`≤ 30 days` remaining, warning in CLI/reports) → `expired` (reopens asset, fails `lockshift ci`) | `revoked` (closed early with evidence record).

```yaml
# .lockshift/exceptions.yaml example
schema_version: "1.0.0"
exceptions:
  - id: exc-2026-004
    asset_id: a1b2c3d4e5f6
    system: corp-vpn
    owner: net-team
    rule_id: CFG-WG-KEX
    reason: "Upstream WireGuard has no native ML-KEM handshake yet; PSK configured out-of-band"
    compensating_control: "256-bit pre-shared key rotated quarterly; IPsec hybrid migration evaluated in Q3"
    approved_by: "alice.chen"
    approved_at: "2026-12-26"
    until: "2027-12-26"          # capped at min(1 yr, profile date 2030-12-31)
    self_approved: false
    approval_ref: "pr#412"
    state: active
```

## 3. Vendor management

Discovery adds vendor candidates from three sources: dependencies (`06 §6`), third-party endpoints (never probed!), and manual entries.

**Vendor record fields:** `id`, `name`, `product`, `contact`, `systems[]`, `status` (`identified | contacted | answered | verified | overdue | refused | eol`), `asked_at`, `due`, `answered_at`, `answer_summary`, `evidence_file`, `cbom_ref?`, `conflict?` (`X-VENDOR-CONFLICT`).

- **Overdue rule:** Any vendor with `status: contacted` and `today > due` (default SLA: 30 days) transitions visually to `overdue` and surfaces on the plan and management one-pager.
- **Conflict rule (`X-VENDOR-CONFLICT`):** If a vendor's self-reported answer or CBOM claims hybrid/PQC support that disagrees with a permitted live probe (or public library version), both claims are stored and flagged — vendor answers are always `source: manual|import`, never silently raising confidence (`01 §9.3`).

### 3.1 Vendor Questionnaire (English)

```text
Subject: Post-Quantum Cryptography (PQC) Readiness Inquiry — <PRODUCT_NAME>

Hello <VENDOR_CONTACT>,

As part of our cryptography transition planning for <SYSTEM_NAME>, we are
collecting factual readiness information for <PRODUCT_NAME> (current version:
<VERSION>). Please reply by <DUE_DATE> with supporting documentation links
where available. Answers marked "not yet planned" or "unknown" are completely
acceptable and help us plan accurately.

1. Current cryptography:
   Which public-key algorithms, curves, and key sizes does the product use for
   (a) TLS/SSH/VPN key exchange, (b) certificates/signatures, (c) tokens
   (JWT/SAML), and (d) data at rest encryption / key wrapping?

2. Hybrid key exchange (TLS 1.3 / SSH / IKEv2):
   Do you support hybrid post-quantum key exchange today (specifically
   X25519MLKEM768 or SecP384r1MLKEM1024)? If yes, since which version and is it
   enabled by default or opt-in? If not, what is your target release date?

3. P-256 CA and root readiness (December 2026 – March 2027):
   If the product uses public TLS certificates or embeds trust stores, have you
   verified readiness for the OS/browser distrust dates affecting P-256 CA keys
   (Apple subordinate CAs Dec 2026 / subscriber signing Jan 2027 / full CA
   block Mar 2027; Windows P-256 roots Feb 2027; Chrome/Edge/Firefox CA keys
   Mar 2027)?

4. Signature roadmap (ML-DSA / SLH-DSA / LMS / XMSS):
   What is your roadmap and target date for post-quantum or composite
   (classical + post-quantum combined) signatures for code/firmware signing,
   API tokens, PKI, or document signing? Please note any expected size-limit
   impacts (headers, cookies, buffers).

5. Standards and validation status:
   Which cryptographic library/module versions do you ship (e.g. OpenSSL,
   BoringSSL/AWS-LC, Go, JDK, .NET, HSM firmware)? What is the current FIPS
   140-3 (or national) validation status for PQC algorithms?

6. CycloneDX CBOM availability:
   Can you provide a machine-readable Cryptography Bill of Materials (CBOM) in
   CycloneDX 1.6 or 1.7 format?

7. Crypto-agility and updates:
   How are cryptographic algorithms and group lists configured and updated
   (config file vs firmware vs SaaS control plane), and how quickly can an
   algorithm be swapped if a future flaw is discovered?

8. Data at rest and re-wrapping:
   If your product encrypts stored customer data or backups using classical
   public-key wrapping (e.g. RSA-OAEP), do you support hybrid re-wrapping
   without downtime or data loss?

9. End of support (EoS):
   What is the end-of-support date for version <VERSION>, and will PQC/hybrid
   support be backported or require a major upgrade/licence change?

10. Security contact:
    Who should we contact for cryptography advisories, CVEs, or follow-up
    questions?

Thank you,
<SENDER_NAME> / <COMPANY_NAME>
Note: Lockshift is a planning and technical tracking tool, not an audit, legal
opinion, or certification.
```

### 3.2 Tedarikçi Soru Formu (Türkçe)

```text
Konu: Kuantum Sonrası Kriptografi (PQC) Hazırlık Sorgusu — <PRODUCT_NAME>

Merhaba <VENDOR_CONTACT>,

<SYSTEM_NAME> kapsamındaki kriptografi geçiş planlamamız doğrultusunda,
<PRODUCT_NAME> (mevcut sürüm: <VERSION>) hakkında güncel ve doğrulanabilir
teknik bilgileri topluyoruz. Mümkünse destekleyici belge bağlantılarıyla
birlikte <DUE_DATE> tarihine kadar yanıt vermenizi rica ederiz. "Henüz
planlanmadı" veya "bilinmiyor" yanıtları tamamen kabul edilebilir olup doğru
planlama yapmamıza yardımcı olacaktır.

1. Mevcut kriptografi:
   Ürün (a) TLS/SSH/VPN anahtar değişimi, (b) sertifika/imza, (c) belirteç
   (JWT/SAML) ve (d) durağan (saklanan) veri şifreleme / anahtar sarma (key
   wrapping) için hangi açık anahtar algoritmalarını, eğrilerini ve anahtar
   boyutlarını kullanmaktadır?

2. Hibrit anahtar değişimi (TLS 1.3 / SSH / IKEv2):
   Bugün hibrit kuantum sonrası anahtar değişimini (özellikle X25519MLKEM768
   veya SecP384r1MLKEM1024) destekliyor musunuz? Evet ise hangi sürümden beri
   ve varsayılan olarak açık mı yoksa isteğe bağlı mı? Hayır ise hedef sürüm
   tarihiniz nedir?

3. P-256 sertifika otoritesi (CA) ve kök hazırlığı (Aralık 2026 – Mart 2027):
   Ürün herkese açık TLS sertifikaları kullanıyor veya kök sertifika deposu
   barındırıyorsa, işletim sistemi ve tarayıcıların P-256 sertifika otoritesi
   (CA) ve kök anahtarları için açıkladığı güven kaldırma takvimine (Apple alt
   CA Aralık 2026 / yeni sertifika imzalama Ocak 2027 / tam CA engelleme Mart
   2027; Windows P-256 kökleri Şubat 2027; Chrome/Edge/Firefox CA anahtarları
   Mart 2027) hazırlığınızı doğruladınız mı?

4. İmza yol haritası (ML-DSA / SLH-DSA / LMS / XMSS):
   Kod/ürün yazılımı imzalama, API belirteçleri, açık anahtar altyapısı (PKI)
   veya belge imzalama için kuantum sonrası ya da bileşik (klasik ve kuantum
   sonrası imzanın birlikte kullanıldığı / composite) imza yol haritanız ve
   hedef tarihiniz nedir? Varsa boyut sınırı etkilerini (başlık/header,
   çerez/cookie, arabellek/buffer) belirtiniz.

5. Standartlar ve doğrulama durumu:
   Hangi kriptografi kütüphanesi/modül sürümleri kullanılıyor (OpenSSL,
   BoringSSL/AWS-LC, Go, JDK, .NET, HSM ürün yazılımı vb.)? PQC algoritmaları
   için güncel FIPS 140-3 (veya ulusal) doğrulama durumu nedir?

6. CycloneDX CBOM paylaşımı:
   CycloneDX 1.6 veya 1.7 biçiminde makine tarafından okunabilir bir
   Kriptografi Malzeme Listesi (CBOM) sağlayabiliyor musunuz?

7. Kripto çevikliği ve güncelleme mekanizması:
   Algoritmalar ve grup listeleri nasıl yapılandırılır ve güncellenir
   (yapılandırma dosyası, ürün yazılımı, SaaS yönetim paneli)? İleride bir
   zafiyet bulunursa algoritma ne kadar sürede değiştirilebilir?

8. Durağan (saklanan) veri ve yeniden sarma (re-wrap):
   Ürün müşteri verilerini veya yedekleri klasik açık anahtarlı sarma
   (ör. RSA-OAEP) ile şifreliyorsa, kesintisiz veya veri kayıpsız hibrit
   yeniden sarma destekleniyor mu?

9. Destek sonu (EoS):
   <VERSION> sürümünün destek sonu tarihi nedir? PQC/hibrit desteği mevcut
   sürüme geri taşınacak mı (backport), yoksa üst sürüme geçiş veya ek lisans
   gerekecek mi?

10. Güvenlik iletişim noktası:
    Kriptografi duyuruları, CVE bildirimleri ve teknik takip soruları için
    iletişim bilgilerinizi paylaşır mısınız?

Teşekkürler,
<SENDER_NAME> / <COMPANY_NAME>
Not: Lockshift bir planlama ve teknik takip aracıdır; denetim, hukuki görüş veya
sertifikasyon değildir.
```

## 4. Evidence log (`.lockshift/evidence.jsonl`)

Append-only newline-delimited UTF-8 JSON (strict LF `\n`, **no** blank lines, **no** `\r\n`, **no** duplicate JSON keys; `AT-11`).

### 4.1 Record schema and unambiguous hashing (`CR-06`, `AT-11`)

- **Genesis record (`seq == 1`):** `prev_hash = "sha256:" + hex(SHA256("lockshift-evidence-v1\x00" + workspace_id))` — defeats silent prefix truncation (deleting the oldest entries breaks verification!).
- **Subsequent records (`seq == n > 1`):** `prev_hash = "sha256:" + hex(SHA256(exact_raw_bytes_of_line_{n-1}_without_LF))`.
- **Head hash:** `head_hash = "sha256:" + hex(SHA256(exact_raw_bytes_of_last_line_without_LF))` (no ambiguous self-referential `"hash"` field inside the line itself!).
- Every entry carries `workspace_id` (prevents cross-workspace log substitution) and wall-clock UTC `time` (never overridden by `--as-of`, `AT-22`). Forward-dated timestamps (`time > now + 5m`) emit a sanity warning alongside backwards-clock warnings (`AU-08`).

```json
{
  "schema_version": "1.0.0",
  "workspace_id": "5d3c2b1e-8c4a-4b9a-a2d1-0f8f7e6d5c4b",
  "seq": 42,
  "prev_hash": "sha256:8e9f...",
  "time": "2026-12-26T12:05:00Z",
  "actor": "alice.chen",
  "actor_kind": "human",
  "type": "rehearsal",
  "subject": "step-nginx-hybrid",
  "facts": {
    "rehearsal_id": "reh-20261226-edge-01",
    "verdict": "go with conditions",
    "artifact_sha256": "sha256:..."
  }
}
```

**Event types (canonical enum shared by `05`, `10 §7.5`, and `11`):**
- Discovery & planning: `scan`, `probe`, `profile-change`, `vendor-answer`, `schema-migrate`
- Rehearsal & approval: `rehearsal`, `override` (with `gate_bypassed: "rehearsal" | "rollback" | ...`; `OP-33`), `approval`
- Patch, apply & recovery (`10 §7.5`): `patch-created`, `applied`, `apply-failed`, `recovery-required`, `rollback-started`, `rolled-back`, `proof`
- Exceptions & suppressions: `exception`, `exception-revoked`, `suppression-added`
- Integrity & maintenance: `key-rotation`, `merge`

Failed applies, partial failures, overrides, interrupted recoveries, and rollbacks are **always** recorded — never erased (`10 §7.5`).

`actor_kind` distinguishes `"machine"` (`scan`, `probe`, `rehearsal`, `proof`, `apply-failed`, `recovery-required`), `"human"` (`approval`, `exception`, `exception-revoked`, `vendor-answer`, `override`, `rollback-started`), and `"dashboard-unverified"` (browser writes, `AT-08`). **Self-asserted caveat (`AU-08`):** `actor_kind` is cryptographically authenticated *only* when signed by distinct CI vs human keys (otherwise it is self-asserted inside the log).

### 4.2 Dual-signature envelope & pinned verification (`CR-06`, `AT-11`, `AU-08`, `AU-22`)

When signing is enabled, sign checkpoints with **two** keys — **both** must verify (`01 §9.3`, `14 §9`):
- Pure **`Ed25519`** (RFC 8032) — acceptable inside an AND-combined dual signature even though standalone Curve25519 is `classical: warned`, because `ML-DSA-65` protects the signature while the Curve25519 precaution remains open (`AU-22`). (Policy may optionally add `Ed448`/`ECDSA P-384` if advisories harden.)
- Pure **`ML-DSA-65`** (FIPS 204) with explicit domain-separation context string **`ctx = "lockshift-evidence-head-v1"`**.

Signed payload (canonical bytes, domain-separated from release-signing keys):
```text
"lockshift-evidence-head-v1\x00" + workspace_id + "\x00" + decimal(seq) + "\x00" + head_hash + "\x00" + time
```
Stored signature envelope (`signature` object on checkpoint or `.lockshift/evidence.sig.json`):
```json
{
  "domain": "lockshift-evidence-head-v1",
  "workspace_id": "5d3c2b1e-8c4a-4b9a-a2d1-0f8f7e6d5c4b",
  "seq": 42,
  "head_hash": "sha256:...",
  "time": "2026-12-26T12:05:00Z",
  "ed25519_key_id": "spki-sha256:...",
  "mldsa65_key_id": "spki-sha256:...",
  "ed25519_sig_b64": "...",
  "mldsa65_sig_b64": "..."
}
```
- Private keys live **outside** the repository (`~/.config/lockshift/keys/`, mode `0600`, passphrase-encrypted or OS-keyring recommended at rest).
- **External key pinning:** Verification public keys MUST be pinned **outside** the repository (CI secret/variable `--key <pinned-pub>` or signed git tag). Reading public keys solely from an unauthenticated in-repo `workspace.yaml` cannot detect a full rewrite (`CR-06`, `AU-08`).
- **`key-rotation`:** Must be **dual-signed by BOTH the old keypair AND the new keypair** (`AT-11`).

### 4.3 Anchoring, RFC 3161 TSA & parallel branch merge

- **Anchor in a signed git tag:**
  ```sh
  lockshift evidence verify --key /etc/lockshift/pinned-pub.json
  git tag -s "lockshift-evidence-$(date -u +%Y%m%d)" -m "lockshift head=$(lockshift evidence head)"
  ```
- **Optional RFC 3161 timestamping (`AU-08`):** Record TSA token references alongside anchored tags to defend against back-dating or forward-dating.
- **Parallel append fork (git merge, `AT-22`):** `lockshift evidence verify` reports forks explicitly rather than silently sorting lines. `lockshift evidence merge` validates **both** parent sub-chains independently, flags conflicting governance events (`approval`/`exception`/`override`) across branches, and requires a dual signature on the `merge` entry in signed workspaces.

### 4.4 Explicit limitations (printed by `lockshift evidence verify`)

Every run of `lockshift evidence verify` prints:
> *"This verifies integrity and order of recorded entries up to head `<HEAD_HASH>`; it does NOT prove unrecorded events did not occur or that the log was not truncated after `<HEAD_HASH>` — compare `<HEAD_HASH>` against your externally anchored report or signed git tag."*

| Threat | Unsigned chain | Dual-signed (externally pinned key) | Anchored head |
|---|---|---|---|
| Edit/delete/swap/duplicate interior line | Detected | Detected | Detected |
| Delete oldest prefix lines (before genesis) | Detected (genesis mismatch) | Detected | Detected |
| Truncate newest *n* lines | Not detected alone | Not detected alone | Detected |
| Rewrite whole file from scratch | Not detected alone | Detected (**only** if key externally pinned) | Detected |
| Unrecorded scan / omitted run | Not detected | Not detected | Not detected |
| Back-dated or forward-dated local clock | Warning | Warning | Mitigated w/ pushed commit / RFC 3161 TSA |

## 5. Report templates (English & Turkish)

All reports place **page-one disclaimers** (non-audit, non-certification, **not legal advice**, regulatory profiles do not establish legal compliance), **knowledge-base freshness banner** (if > 45 days old), **`not covered`** summary, and **evidence head hash** directly at the top (`AU-01`, `AU-17`). Untrusted repo/vendor strings interpolated into Markdown reports are newline-stripped, Markdown/HTML-escaped (`|`, `<`, `>`, `` ` ``, `[`, `]`, `\`, `<!-- -->`), and wrapped in quoted data fields (`AT-14`).

### 5.1 Management one-pager — English

```markdown
# Post-Quantum Transition Status — <WORKSPACE_NAME>

**Date:** <YYYY-MM-DD> | **Profiles:** <PROFILE_IDS_AND_BINDING_STATUS> | **Knowledge base checked:** <KB_DATE> | **Evidence head:** `<HEAD_HASH_SHORT>`
> **Disclaimer:** Lockshift is a planning and technical tracking tool — NOT a formal audit, accreditation, certification, or legal advice. Regulatory profiles do not establish legal compliance. High-value and regulated systems require review by a qualified cryptography specialist.
> [KB freshness banner here if > 45 days old]

## Where we stand
- **Systems mapped:** <N_SYSTEMS> (<N_PROD_ASSETS> production findings; <N_ASSUMED> items using conservative assumed inputs; <N_LATTICE_ONLY> `lattice-only` agility items; <N_NOT_COVERED> areas not covered).
- **Important context:** RSA-2048 is **not publicly known to be broken today**. This work is planned preparation to protect sensitive data before future risks materialise, and to address fixed OS/browser certificate dates.
- **Read-later urgency (confidentiality):** <N_READ_NOW> items exceed the planning window now, <N_READ_NEXT> next.
- **Forge-later urgency (signatures):** <N_FORGE_NOW> long-lived roots/documents need planning now.
- **Fixed calendar deadlines (December 2026 – March 2027):** <N_P256_PUB> public P-256 CA/root chains affected (Apple Dec 2026 / Jan 2027 / Mar 2027; Windows Feb 2027; Chrome/Edge/Firefox Mar 2027).

## Already completed & proved
- <N_PROVED> steps completed and re-verified (`proved`).
- <N_REHEARSED> steps rehearsed locally and ready for staged rollout.

## What is at risk
1. **Immediate (broken today / exposed):** <N_BROKEN> items (e.g., old TLS, SHA-1 signatures, exposed keys).
2. **Operational outage risk:** <SUMMARY_OF_P256_CA_OR_NONE>.
3. **Long-term data secrecy:** <N_READ_NOW> systems storing/transmitting data exceeding the <PROFILE_DATE> planning horizon.
4. **External dependencies:** <N_VENDORS_OVERDUE> overdue vendor replies.

## What is next (top 3 priorities)
1. <PRIORITY_1_PLAIN_LANGUAGE> — Owner: <OWNER> | Target: <DATE>
2. <PRIORITY_2_PLAIN_LANGUAGE> — Owner: <OWNER> | Target: <DATE>
3. <PRIORITY_3_PLAIN_LANGUAGE> — Owner: <OWNER> | Target: <DATE>

## What we need from leadership
- **Budget / resources:** <DECISION_1>
- **Vendor escalation:** <DECISION_2_OR_NONE>
- **Exceptions & suppressions:** <N_EXCEPTIONS> formal exceptions (<N_EXPIRING> expiring within 30 days); <N_SUPPRESSED> in-code suppressions.

---
*Coverage note: This summary covers only scanned repositories and locally confirmed endpoints. Not covered: <TOP_GAPS>.*
```

### 5.2 Yönetici Tek Sayfa Özeti — Türkçe

```markdown
# Kuantum Sonrası Geçiş Durumu — <WORKSPACE_NAME>

**Tarih:** <YYYY-MM-DD> | **Profiller:** <PROFILE_IDS_AND_BINDING_STATUS> | **Bilgi tabanı kontrol tarihi:** <KB_DATE> | **Kanıt zinciri özeti (son kayıt kodu):** `<HEAD_HASH_SHORT>`
> **Sorumluluk reddi:** Lockshift bir planlama ve teknik takip aracıdır; resmî bir güvenlik denetimi, akreditasyon, sertifikasyon veya hukuki görüş **değildir**. Düzenleyici profiller hukuki uyumu kanıtlamaz. Kritik ve düzenlemeye tabi sistemler nitelikli bir kriptografi uzmanı tarafından incelenmelidir.
> [Bilgi tabanı 45 günden eskiyse güncellik uyarı bandı burada gösterilir]

## Şu an neredeyiz?
- **Haritalanan sistemler:** <N_SYSTEMS> (<N_PROD_ASSETS> üretim bulgusu; <N_ASSUMED> tutucu varsayılan girdiyle hesaplanan öğe; <N_LATTICE_ONLY> yalnızca kafes tabanlı çeşitlilik öğesi; <N_NOT_COVERED> henüz incelenmeyen alan).
- **Önemli bağlam:** RSA-2048'in **bugün bilindiği kadarıyla kırıldığına dair kamuya açık bir kanıt yoktur**. Bu çalışma, hassas verileri gelecekteki risklere karşı önceden korumak ve işletim sistemi/tarayıcıların sabit sertifika takvimine uyum sağlamak için planlı bir hazırlıktır.
- **Şimdi kaydet, sonra çöz (gizlilik):** <N_READ_NOW> öğe planlama ufkunu aşıyor (hemen), <N_READ_NEXT> öğe sıradaki dönemde ele alınmalı.
- **Sonra taklit et (imza):** <N_FORGE_NOW> uzun ömürlü kök/belge şimdiden planlanmalı.
- **Sabit takvim tarihleri (Aralık 2026 – Mart 2027):** Etkilenen <N_P256_PUB> herkese açık P-256 sertifika otoritesi (CA) ve kök zinciri (Apple Aralık 2026 / Ocak 2027 / Mart 2027; Windows Şubat 2027; Chrome/Edge/Firefox Mart 2027).

## Tamamlanan ve doğrulananlar
- <N_PROVED> adım tamamlandı ve yeniden doğrulandı.
- <N_REHEARSED> adım yerel ortamda prova edildi ve kademeli geçişe hazır.

## Risk altında olanlar
1. **Acil (bugün kırık / açıkta):** <N_BROKEN> öğe (eski TLS, SHA-1 imza, açıkta özel anahtar vb.).
2. **Kesinti riski (sabit tarih):** <SUMMARY_OF_P256_CA_OR_NONE>.
3. **Uzun ömürlü veri gizliliği:** <PROFILE_DATE> planlama ufkunun ötesinde gizli kalması gereken verileri işleyen <N_READ_NOW> sistem.
4. **Dış bağımlılıklar:** Yanıtı geciken <N_VENDORS_OVERDUE> tedarikçi.

## Sırada ne var? (ilk 3 öncelik)
1. <PRIORITY_1_PLAIN_LANGUAGE> — Sorumlu: <OWNER> | Hedef: <DATE>
2. <PRIORITY_2_PLAIN_LANGUAGE> — Sorumlu: <OWNER> | Hedef: <DATE>
3. <PRIORITY_3_PLAIN_LANGUAGE> — Sorumlu: <OWNER> | Hedef: <DATE>

## Yönetimden beklenen kararlar
- **Bütçe / kaynak:** <DECISION_1>
- **Tedarikçi takibi:** <DECISION_2_OR_NONE>
- **İstisnalar ve kod içi bastırmalar:** <N_EXCEPTIONS> resmî istisna (<N_EXPIRING> tanesi 30 gün içinde doluyor); <N_SUPPRESSED> kod içi bastırma.

---
*Kapsam notu: Bu özet yalnızca taranan depoları ve yerel olarak onaylanan uç noktaları kapsar. Kapsanmayanlar: <TOP_GAPS>.*
```

### 5.3 Assessor Evidence Package — English (`--type assessor`; renamed from "Audit Report", `AU-01`)

```markdown
# Cryptography Transition Assessor Evidence Package — <WORKSPACE_NAME>

| Metadata | Value |
|---|---|
| Generated at | <RFC3339_UTC> (evaluation clock: `<AS_OF>`) |
| Tool / Rules / Knowledge base | Lockshift `<TOOL_VER>` / rules `<RULES_VER>` / KB `<KB_DATE>` (age: `<N>` days) |
| Active profile(s) | `<PROFILE_IDS_AND_BINDING_STATUS>` |
| Evidence head hash | `<FULL_HEAD_HASH>` |
| Evidence signature | `<UNSIGNED | VALID (Ed25519 + ML-DSA-65, pinned key) | INVALID>` |
| Coverage complete? | `<YES | NO — INCOMPLETE (exit 3)>` |

> **Page-one disclaimer:** For external reviewer use — **NOT an audit, accreditation, certification, or legal advice**. Regulatory profiles do not establish legal compliance. High-value and regulated systems require independent review by a qualified cryptography specialist.
> [KB freshness warning if > 45 days]

## 1. Scope and method
- Systems in scope, repository commits & uncommitted-change flags, locally confirmed hosts probed (timestamp & OS user/UID).
- Explicitly excluded: discovery scans, private key contents, live database rows, HSM internals, archives not unpacked.

## 2. Coverage and gaps ("not covered")
- Per-area counts (`parsed`, `skipped` by reason: `parse-error`, `too-large`, `unsupported`, `archive`, `hardlink`, `unconfirmed`, `unreachable`).
- Unresolved parameters (`bits`, `curve`, `algorithm`, `use`).
- Exact list of `not_looked_at` items.

## 3. Inventory summary
- Counts by `kind`, `use`, `quantum`, `classical` (incl. `warned` and `hybrid-classical-component`), `diversity` (`lattice-only`), and `state`.
- Posture conflicts (`X-POSTURE-CONFLICT`) and `mlkem-512-discouraged` flags.

## 4. Risk reasoning (two clocks + operational deadlines)
- Profile dates used (`Q` per family/profile, clearly marked planning dates, not Q-day predictions; `binding: true/false` status and secondary-source caveats).
- Full lane breakdown (`broken-today`, `operational-deadline`, `classical-weak`, `quantum-read-later`, `classical-warned`, `quantum-forge-later`, `diversity-and-policy`, `profile-only`, `tell-us`).
- Assumed values explicitly marked for missing inputs.

## 5. Profile and planning-date change history (`AU-10`)
- Table of all `profile-change` events: `seq`, `time`, `actor`, `old_profile`, `new_profile`, `reason`.

## 6. Migration plan and waves
- Table of steps (`id`, `title`, `recipe`, `wave`, `owner`, `due`, `state`, `rehearsal_verdict`, `proof_seq`).
- Separation-of-duties flags (`owner == approver`, `override_by == approved_by`, `approved_by == applied_by`) and `override` records.

## 7. Exceptions and in-code suppressions register
- Formal exceptions (`.lockshift/exceptions.yaml`): `id`, `asset_id`, `system`, `owner`, `rule_id`, `reason`, `compensating_control`, `approved_by`, `approved_at`, `until`, `self_approved`, `renewed_from`, `approval_ref`, `state`.
- In-code suppressions (`lockshift:ignore`): `file`, `line`, `rule_id`, `reason`, `added_at`, `until`, `state`.

## 8. Vendor status register
- `vendor`, `product`, `status`, `asked_at`, `due`, `evidence_file`, `conflict`.

## 9. Evidence index and integrity
- Entry counts by event type (incl. `apply-failed`, `recovery-required`, `rolled-back`), head hash, verification result, external key pin status, latest signed git tag anchor.
- Standard limitation statement: *"This verifies integrity and order of recorded entries up to head `<FULL_HEAD_HASH>`; it does NOT prove unrecorded events did not occur or that the log was not truncated after `<HEAD_HASH>` — compare with your externally anchored report or signed git tag."*
```

### 5.4 Değerlendirme Kanıt Paketi — Türkçe (`--type assessor --lang tr`; `AU-01`, `AU-17`, `NV-13`, `NV-21`)

```markdown
# Kriptografi Geçiş Değerlendirme Kanıt Paketi — <WORKSPACE_NAME>

| Üst Bilgi | Değer |
|---|---|
| Üretim zamanı | <RFC3339_UTC> (değerlendirme saati: `<AS_OF>`) |
| Araç / Kurallar / Bilgi tabanı | Lockshift `<TOOL_VER>` / kurallar `<RULES_VER>` / bilgi tabanı `<KB_DATE>` (yaş: `<N>` gün) |
| Aktif profil(ler) | `<PROFILE_IDS_AND_BINDING_STATUS>` |
| Kanıt zinciri özeti (head hash) | `<FULL_HEAD_HASH>` |
| Kanıt imzası | `<İMZASIZ | GEÇERLİ (Ed25519 + ML-DSA-65, sabitlenmiş anahtar) | GEÇERSİZ>` |
| Kapsam tam mı? | `<EVET | HAYIR — EKSİK (çıkış 3)>` |

> **Birinci sayfa sorumluluk reddi:** Dış incelemeci kullanımı içindir — resmî bir denetim, akreditasyon, sertifikasyon veya hukuki görüş **değildir**. Düzenleyici profiller hukuki uyumu kanıtlamaz. Kritik ve düzenlemeye tabi sistemler nitelikli kriptografi uzmanlarınca bağımsız olarak incelenmelidir.
> [Bilgi tabanı 45 günden eskiyse güncellik uyarı bandı]

## 1. Kapsam ve yöntem
- Kapsamdaki sistemler, depo commit kayıtları ve kaydedilmemiş yerel değişiklik (`dirty tree`) durumu, yerel olarak onaylanıp yoklanan uç noktalar (zaman damgası ve işletim sistemi kullanıcısı/UID).
- Kapsam dışı bırakılanlar: keşif taramaları, özel anahtar içerikleri, canlı veri tabanı satırları, HSM içleri, açılmayan arşivler.

## 2. Kapsam ve boşluklar ("kapsanmadı")
- Alan bazında ayrıştırılan (`parsed`) ve nedenine göre atlanan (`skipped`) sayıları: ayrıştırma hatası (`parse-error`), çok büyük (`too-large`), desteklenmeyen (`unsupported`), arşiv (`archive`), sabit bağlantı (`hardlink`), onaylanmamış (`unconfirmed`), erişilemeyen (`unreachable`).
- Çözülemeyen parametreler: bit uzunluğu (`bits`), eğri (`curve`), algoritma (`algorithm`), kullanım amacı (`use`).
- Bakılmayan alanlar (`not_looked_at`) tam listesi.

## 3. Envanter özeti
- Tür (`kind`), kullanım (`use`), kuantum durumu (`quantum`), klasik durum (`classical`, `warned` ve `hybrid-classical-component` dahil), çeşitlilik (`diversity`, `lattice-only` dahil) ve yaşam döngüsü durumu (`state`) dağılımı.
- Yapılandırma-yoklama çelişkileri (`X-POSTURE-CONFLICT`) ve `mlkem-512-discouraged` uyarıları.

## 4. Risk gerekçesi (iki saat + sabit operasyonel tarihler)
- Kullanılan profil tarihleri (Q-day tahmini değil, profil planlama tarihi olarak etiketli; `binding: true/false` ve ikincil kaynak uyarıları).
- Şerit dökümü: bugün kırık (`broken-today`), sabit takvim tarihi (`operational-deadline`), klasik zayıf (`classical-weak`), sonra çöz (`quantum-read-later`), tedbir uyarısı (`classical-warned`), sonra taklit et (`quantum-forge-later`), çeşitlilik ve politika (`diversity-and-policy`), yalnızca profil (`profile-only`), bize söyle (`tell-us`).
- Eksik girdiler için tutucu varsayılan değerler (`assumed`).

## 5. Profil ve planlama tarihi değişiklik geçmişi (`AU-10`)
- Tüm profil değişikliği (`profile-change`) kayıtları: `seq`, `time`, `actor`, `old_profile`, `new_profile`, `reason`.

## 6. Geçiş planı ve dalgalar
- Adım tablosu: `id`, başlık, tarif, dalga, sorumlu, hedef tarih, durum, prova kararı, kanıt sıra no.
- Görevler ayrılığı uyarıları (`owner == approver`, `override_by == approved_by`, `approved_by == applied_by`) ve prova geçersiz kılma (`override`) kayıtları.

## 7. İstisnalar ve kod içi bastırmalar sicili
- Resmî istisnalar (`.lockshift/exceptions.yaml`): `id`, `asset_id`, `system`, `owner`, `rule_id`, `reason`, `compensating_control`, `approved_by`, `approved_at`, `until`, `self_approved`, `renewed_from`, `approval_ref`, `state`.
- Kod içi bastırmalar (`lockshift:ignore`): `file`, `line`, `rule_id`, `reason`, `added_at`, `until`, `state`.

## 8. Tedarikçi durum sicili
- `vendor`, `product`, `status`, `asked_at`, `due`, `evidence_file`, `conflict`.

## 9. Kanıt dizini ve bütünlük
- Olay türüne göre sayılar (`apply-failed`, `recovery-required`, `rolled-back` dahil), kanıt zinciri özeti (head hash), doğrulama sonucu, dış anahtar sabitleme durumu, son imzalı git etiketi.
- Standart sınır beyanı: *"Bu sonuç `<FULL_HEAD_HASH>` özetine (head hash) kadar kayıtlı öğelerin bütünlüğünü ve sırasını doğrular; kaydedilmemiş olayların yaşanmadığını veya bu özetten sonra kayıt kesilmediğini **kanıtlamaz** — dış ortamda saklanan raporunuz veya imzalı git etiketinizle karşılaştırınız."*
```

## 6. Machine-readable & community exports

- **CBOM (CycloneDX 1.6 / 1.7):** Field-by-field mapping and explicit loss list in `05 §7` (`--cbom-extensions` is default for coverage honesty, `AU-02`).
- **SARIF 2.1.0:** Findings mapped for GitHub/GitLab code scanning; includes `partialFingerprints` from `asset.id`.
- **CSV (formula-injection hardened, `AT-20`):** Trim-check leading whitespace/control chars (`\n`, `\v`, `\f`, spaces) before checking trigger characters (`=`, `+`, `-`, `@`, `|`, fullwidth `＝`, `＋`, `－`, `＠`), **and** neutralize trigger characters immediately following `\n`, `\r`, or `;` (Turkish/European Excel delimiter!). Emit RFC 4180 quoting and document optional `sep=,` / XLSX caution for Turkish locale users.
- **Community `STATUS.md` & `badge.json`:** Redacted public status containing aggregate counts, coverage %, profile date, and KB date — **zero** contributor machine paths, external images, or weak-spot line numbers (`01 §9.4`, `14 §7.2`, `AT-17`).
