# Asset model

Everything Lockshift finds, imports, probes, or is told becomes an **asset** in a single canonical model shared by detection (`06`), risk (`07`), rehearsal (`09`), planning, patching (`10`), reporting (`11`), and the interface (`12`). This chapter reconciles all fields required by `01` and `06`, specifies schema versioning and JSON Schema (Draft 2020-12), defines ID stability and merge semantics, covers multi-repo workspaces, and provides the field-by-field CycloneDX 1.6/1.7 CBOM mapping.

## 1. Core entities

| Entity | File | Purpose |
|---|---|---|
| `Workspace` | `.lockshift/workspace.yaml` | Workspace metadata, path (`solo\|community\|company`), repos, systems, data classes, host inventory (no probe confirmation!), vendors, active profiles, people |
| `ConfirmationStore` | `$XDG_CONFIG_HOME/lockshift/confirmations.json` (fallback `~/.config/lockshift/confirmations.json`) | Per-user local host probe confirmation store **outside the repository** (`01 §9.1`, `06 §9`) |
| `System` | inside `workspace.yaml` | Logical service/boundary (`id`, `name`, `owner`, `tier`, `exposure`, `paths[]`, `hosts[]`, `data[]`, `depends_on[]`) |
| `DataClass` | inside `workspace.yaml` | Sensitivity & retention (`id`, `name`, `secret_for`, `signature_valid_for`, `examples`, `regulated_by[]`) |
| `Host` | inside `workspace.yaml` | Host inventory entry (`address`, `port`, `protocol`, `system`, `sni?`, `expect?`, `allow_private?`, `note?`). Does **not** carry an authoritative `confirmed` flag. |
| `Vendor` | inside `workspace.yaml` | Third-party dependency, hosted endpoint (never probed), or manual supplier (`id`, `name`, `product`, `contact`, `status`, `asked_at`, `due`, `answer`, `evidence`, `cbom_ref?`, `conflict?`) |
| `Asset` | `.lockshift/inventory.json` | Discovered, probed, imported, or manual cryptographic asset, sorted deterministically by `id` |
| `Step` | `.lockshift/plan.yaml` | Migration step linking assets, recipe, owner, due date, wave, dependencies, effort, gate, and state |
| `Exception` | `.lockshift/exceptions.yaml` | Formal, approver-signed exception with hard expiry cap (`11 §3`) |
| `Suppression` | inline source comment (`lockshift:ignore`) | In-code suppression with mandatory rule ID and reason; distinct from `Exception` (`06 §12`, `11 §3`) |
| `EvidenceEntry` | `.lockshift/evidence.jsonl` | Append-only hash-chained event record (`scan`, `probe`, `rehearsal`, `rehearsal-override`, `approval`, `override`, `patch-created`, `applied`, `apply-failed`, `recovery-required`, `rollback-started`, `rolled-back`, `proof`, `exception`, `exception-revoked`, `suppression-added`, `vendor-answer`, `profile-change`, `schema-migrate`, `key-rotation`, `merge`), optionally dual-signed (Ed25519 + ML-DSA-65); matches `10 §7.5` and `11 §4.1` |
| `RehearsalResult` | `.lockshift/rehearsals/<id>.json` | Loopback handshake lab, middlebox, and size budget verdict (`09`) |

### 1.1 Local user-bound host confirmation (outside git)

Per `00 §3`, `01 §9.1`, and `06 §9`, storing `confirmed: true` in a repository file allows a cloned `.lockshift/workspace.yaml` to trick Lockshift into probing an unintended third-party host. Therefore:

- `.lockshift/workspace.yaml` stores **host inventory only** (what endpoints belong to which system). Any legacy `confirmed: true` or `allow_private: true` key found in `workspace.yaml` is **ignored for authorization** and triggers a warning (`confirmations must be stored locally per user; run lockshift probe --confirm`).
- **Validated `$XDG_CONFIG_HOME`:** Lockshift reads `$XDG_CONFIG_HOME/lockshift/confirmations.json` (default `~/.config/lockshift/confirmations.json`) **only** after verifying that `$XDG_CONFIG_HOME` is an absolute path owned by the current OS UID, not group/world-writable (`(perm & 0o022) == 0`), and **not located inside any scanned repository or workspace root** (otherwise abort with exit `2`). CI scripts may pass `--ignore-xdg` to force `os.UserHomeDir()`.
- **File hardening (checked at every `probe` invocation, not only in `doctor`):** open `confirmations.json` with `O_NOFOLLOW`, verify regular file, `owner == os.Getuid()`, and `(perm & 0o077) == 0` (`0600`).
- **Locally salted `workspace_key`:** Because `workspace.id` in `.lockshift/workspace.yaml` is repo-controlled, Lockshift generates a random 256-bit local salt once in `~/.config/lockshift/local-salt` (`0600`, never inside any repo) and computes:
  ```
  workspace_key = sha256(local_salt + "\x00" + workspace.id + "\x00" + canonical_repo_root)
  ```
  A cloned repository copying an old `workspace.id` at the same path cannot inherit confirmations unless it also matches the recorded git remote (re-prompt on remote change).
- Each confirmation record is keyed by the **normalized 7-tuple**:
  ```
  (workspace_key, canonical_address, port, protocol, canonical_sni, os_user, os_uid)
  ```
  where `canonical_address` and `canonical_sni` are lowercased, stripped of trailing dots, punycode-normalized (RFC 3492/5891), and IP-normalized (`netip.Addr.Unmap()` + canonical compressed IPv6), and `os_uid` is the immutable numeric UID (`os.Getuid()`).
- Each confirmation stores: `confirmed_at` (RFC 3339), `os_user`, `os_uid`, `allow_private` (bool, default `false` — authoritative ONLY here, never from `workspace.yaml`), `resolved_ips` (IP strings observed at confirmation time; **public-IP drift** outside this list triggers a warning — and re-confirmation under `--strict`), `note`, and `revoked_at` (nullable).
- During `lockshift probe`, a host with no active matching entry for the current OS UID emits zero network packets, is marked `skipped.why = "unconfirmed"` in the coverage record (`06 §13`), and causes exit `3` when the host is owned and in scope. Third-party **vendor** endpoints are never probed, appear in `not_looked_at`, and do **not** cause exit `3`.

### 1.2 Canonical enumerations

All enumerations below match `01` and `06` verbatim.

**`kind`**:
`key-exchange` | `public-key-encryption` | `signature` | `certificate` | `private-key` | `token` | `protocol-config` | `library` | `symmetric` | `hash` | `mac` | `kdf` | `password-hash` | `random` | `pqc`

**`use`** (canonical slugs — never prose labels; drives the clock and recipe, never guessed silently):

| `use` slug | Human label | Clock | Why |
|---|---|---|---|
| `transport-kex` | Transport key exchange | read-later | Recorded traffic can be decrypted once key exchange falls |
| `data-encryption` | Data encryption / key wrap | read-later | Stored or transmitted ciphertext (RSA-OAEP, ECIES, JWE, age, KMS wrap) |
| `transport-auth` | Transport authentication | forge-later (+ operational P-256 CA date if public CA) | TLS certificates, SSH host keys; slow PKI migration |
| `code-signing` | Code / firmware signing | forge-later (long) | Devices outlive the algorithm; roots of trust may be un-updatable |
| `document-signing` | Document / legal signing | forge-later (long) | Must remain verifiable for decades (PAdES/CAdES/XAdES, S/MIME) |
| `token` | Token / session assertion | forge-later (short) | JWT, session, SAML; short validity, high size-budget pain |
| `unknown` | Unknown ("tell us") | conservative assumed band (`07`) | Becomes an owner question; never silently assumed safe |
| `none` | None (inventory only) | n/a | Symmetric, hash, MAC, KDF, password hash, random, weak-digest non-finding |

**`role`** (required for all asymmetric, signature, key, and config assets; matches `06 §1.3`):
`generate` | `agree` | `encrypt` | `decrypt` | `wrap` | `unwrap` | `sign` | `verify` | `load` | `issue` | `configure` | `none` | `unknown`

Why `role` is mandatory: sign and verify migrate in opposite order (verify first, then sign); a verify-only site holds no private key; an RSA key used for both encrypt and sign yields two distinct assets (one per role).

**`scope`** (matches `06 §1.1`, `06 §12`):
`prod` | `test` | `example` | `vendor` | `generated` | `minified` | `docs`

Scope never lowers `confidence`; `test`, `example`, `vendor`, `generated`, `minified`, and `docs` are hidden from the default plan and shown with `--scope all`.

**`quantum`**:
`broken` | `weakened` | `ok` | `pqc` | `unknown` | `n/a`

- `broken`: Shor-vulnerable asymmetric scheme (RSA, DH, DSA, ECDH, ECDSA, EdDSA, X25519, X448, P-256/P-384/P-521, etc.)
- `weakened`: Reduced margin under Grover (e.g., 112-bit symmetric such as 3DES)
- `ok`: ≥ 128-bit symmetric (AES-128/192/256, ChaCha20), ≥ 256-bit cryptographic hash (SHA-256/384/512, SHA3-256/384/512), HMAC/HKDF with ≥ 128-bit secret
- `pqc`: Standardised post-quantum or approved hybrid (ML-KEM-768/1024, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, ML-DSA-44/65/87, SLH-DSA, LMS/XMSS, `sntrup761x25519-sha512`). Note: pre-standard drafts (Kyber round 3, Dilithium round 3, `X25519Kyber768Draft00`) are **not** `pqc`; they are marked `unknown` with flag `draft`. ML-KEM-512 is `pqc` with policy flag `mlkem-512-discouraged` (`01 §8.4`, `07`).
- `unknown`: Unresolved algorithm or unrecognised OID
- `n/a`: Password hashes (out of quantum scope per `01 §2`) and non-cryptographic flags

**`classical`** (adds `warned` per `01 §5`, `01 §8.9`, `06 §3`):
`ok` | `warned` | `weak` | `broken` | `n/a`

- `broken`: Practical classical break or forbidden construction (RSA < 2048, DH < 2048, ECC < 224-bit, MD5/SHA-1 in signatures or certificates, DES, RC4, SSLv3, TLS 1.0/1.1, JWT `alg: none`, world-readable/git-tracked private key `KEY-EXPOSED`)
- `weak`: Reduced classical security margin or obsolete legacy scheme (3DES / 112-bit symmetric, DSA, abandoned crypto libraries `DEP-*-W`, SHA-1 in non-signature security contexts where flagged)
- `warned`: Official agency precautionary advice exists (Dec 2026 BSI/ANSSI), **no public break** — applies to all standalone 256-bit elliptic curves (`P-256`, `secp256k1`, `brainpoolP256r1`, `X25519`, `Ed25519`). **Never** applies to the `X25519` half of an active hybrid (`X25519MLKEM768`). Never worded as "broken" or "unsafe".
- `ok`: No known classical break or precautionary warning (RSA ≥ 2048, P-384/P-521, X448/Ed448, AES-128+, SHA-256+, ML-KEM-768/1024, ML-DSA, SLH-DSA, LMS/XMSS)
- `n/a`: Not applicable (unresolved algorithm, inventory metadata)

**`posture`** (unified across config rules `06 §7` and probe verdicts `06 §9.1`):
- Config postures: `on` | `on-not-preferred` | `off-explicit` | `off-version` | `off-protocol` | `depends`
- Probe verdicts: `hybrid-preferred` | `hybrid-supported` | `hybrid-only` | `cnsa-hybrid-only` | `cnsa-pure-only` | `classical-only` | `size-intolerant` | `mixed` | `protocol-error` | `unknown`
- Non-protocol assets: `n/a`

If a config asset and a probe asset for the same endpoint disagree (e.g. config says `on` / `hybrid-preferred`, probe says `classical-only`), Lockshift records **both** in `sources[]`, sets `conflict: "X-POSTURE-CONFLICT"`, and does not silently pick a winner (`06 §2`).

**`diversity`** (crypto-agility tracking per `01 §8.6`, `07`):
`lattice-only` | `hybrid` | `hash-based` | `classical` | `unknown` | `n/a`

Pure ML-KEM or ML-DSA deployments without a classical half or hash-based backup carry `diversity: "lattice-only"`, surfaced as a dedicated agility risk item in `07`.

**`source` (inside `sources[]`)**:
`code` | `deps` | `config` | `tls` | `starttls` | `ssh` | `cert` | `key` | `sql` | `iac` | `k8s` | `ci` | `shell` | `docker` | `import` | `manual`

**`algorithm` object** (with required `curve` on EC findings and explicit `unresolved`):
- `family`: canonical family (`RSA`, `DH`, `DSA`, `ECDH`, `ECDSA`, `EdDSA`, `XDH`, `ML-KEM`, `ML-DSA`, `SLH-DSA`, `LMS`, `XMSS`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `sntrup761x25519`, `AES`, `ChaCha20-Poly1305`, `3DES`, `DES`, `RC4`, `SHA-1`, `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256`, `MD5`, `HMAC`, `HKDF`, `Argon2`, `bcrypt`, `scrypt`, `PBKDF2`, `unknown`)
- `name`: specific algorithm/group/scheme string (e.g., `RSA-OAEP-256`, `ES256`, `X25519MLKEM768`, `TLS_RSA_WITH_AES_256_GCM_SHA384`)
- `bits`: integer modulus/key size when known (`null` if unresolved or non-applicable)
- `curve`: **required non-empty string** for all `ECDH`, `ECDSA`, `EdDSA`, `XDH` findings unless `params` is `unresolved(...)` (normalised names: `P-256`, `P-384`, `P-521`, `secp256k1`, `brainpoolP256r1`, `X25519`, `X448`, `Ed25519`, `Ed448`)
- `oid`: dotted OID string if known (e.g., `2.16.840.1.101.3.4.3.18`)
- `params`: `"resolved"` | `"unresolved(<reason>)"` where `<reason>` is one of `env`, `parameter`, `config-key:<name>`, `call`, `template`, `encrypted-store`, `missing-arg`, `unknown`. An unresolved size or curve is **never** assumed to be `2048` or `P-256`.
- `iana_id`: integer TLS/SSH codepoint when applicable (e.g., `4588` for `X25519MLKEM768`, `4589` for `SecP384r1MLKEM1024`, `514` for `MLKEM1024`).

**`state`** (aligned across `Asset` and `Step`):

| State | Applies to | Meaning |
|---|---|---|
| `open` | Asset | Active finding; no step assigned yet |
| `planned` | Asset | Linked to a `Step` in `plan.yaml` |
| `todo` | Step | Step created; not yet rehearsed |
| `rehearsed` | Asset, Step | Rehearsal artifact exists (`09`) |
| `patched` | Asset, Step | Patch files (`forward.patch`, `back.patch`) generated |
| `applied` | Asset, Step | Patch applied to target (code/config) — **not yet re-verified by scan/probe** |
| `proved` | Asset, Step | Subsequent scan/probe verified the target state and recorded `proof` in `evidence.jsonl` |
| `excepted` | Asset, Step | Formal exception in `.lockshift/exceptions.yaml` with approver and expiry (`11 §3`) |
| `suppressed` | Asset | In-code `lockshift:ignore` / `lockshift:ignore-file` comment with rule ID & reason (`06 §12`, `11 §3`); **distinct** from `excepted` |
| `blocked` | Step | Waiting on dependency, vendor, or `stop` rehearsal verdict |
| `gone` | Asset | No longer found in a scan that **provably covered** the same file/host (`06 §13`) |
| `stale` | Asset | Last location was **not** covered in the latest scan (skipped, unreadable, excluded, unconfirmed); never silently promoted to `gone` |

Asset state transitions:
```
open → planned → rehearsed → patched → applied → proved
  │       │          │          │         │         │
  ├───────┴──────────┴──────────┴─────────┴─────────┼→ excepted (via exceptions.yaml; reverts on expiry)
  ├─────────────────────────────────────────────────┼→ suppressed (via lockshift:ignore; reverts on expiry/removal)
  ├─────────────────────────────────────────────────┼→ gone (only when location was parsed/probed or deleted)
  └─────────────────────────────────────────────────┴→ stale (when location was not covered in latest scan)
```
When a `Step` moves to `rehearsed`, `patched`, `applied`, `proved`, or `excepted`, every non-suppressed `Asset` linked to that step mirrors the state (unless another blocking step also covers that asset, in which case the asset reflects the **least-progressed** active step state).

## 2. Asset ID formula, stability, and rename matching

### 2.1 Canonical ID formula

Matches `06 §1.1` (includes `role`!):

```
canonical_input = kind + "\x00" + system + "\x00" + canonical_locator + "\x00" + algorithm.family + "\x00" + role
full_hash       = sha256(utf8(canonical_input))   # lowercase hex, 64 chars
asset.id        = full_hash[0:12]                 # 12 lowercase hex chars
```

`canonical_locator` never contains line numbers:
- Code / IaC / SQL / Shell: `<repo_id>:<posix_rel_path>#<enclosing_symbol>#<ordinal>` (ordinal = 0-based count of identical `(file, enclosing_symbol, kind, algorithm.family, role)` occurrences in top-to-bottom source order).
- Dependency: `<repo_id>:<lock_or_manifest_path>#pkg:<eco>:<name>`
- Config directive: `<repo_id>:<posix_rel_path>#cfg:<scope_key>:<directive>`
- Live endpoint (TLS/STARTTLS/SSH): `net:<protocol>://<address>:<port>` (plus `#sni:<sni>` if non-default)
- Key / certificate file: `<repo_id>:<posix_rel_path>#key` or `#cert:<spki_sha256_prefix>` (never hash a private key!)
- Import / manual: `imp:<source_tool>:<ref>` or `man:<system>:<slug>`

**Collision rule (`14 §3` "ids distinct"):** If two distinct assets within the same workspace produce the same 12-hex prefix, extend both IDs deterministically to the shortest even length (16, 20, 24, …, up to 64) that separates them. Record `id_extended: true`.

### 2.2 Rename / move matching algorithm

When an asset from the previous `inventory.json` has no exact ID match in the current scan, and a newly appearing asset exists in the same workspace, Lockshift runs a deterministic four-tier matcher (1-to-1 maximum matching, greedy by tier then score):

| Tier | Match criteria | Action | Confidence |
|---|---|---|---|
| **1. Exact** | Identical `id` (same `kind`, `system`, `canonical_locator`, `family`, `role`) | Same asset; update `last_seen`, `line`, `evidence` | Automatic |
| **2. File move** | Old file disappeared & new file appeared in same repo; same `kind`, `family`, `role`, `enclosing_symbol`, `ordinal`; AND either (a) identical file content SHA-256 or (b) git rename metadata parsed purely in Go from `.git` (never spawning `git` during `scan`, per `01 §9.1`, `AT-01`) or (c) normalized evidence-token Jaccard similarity ≥ 0.85 | Adopt new `id`, append old `id` to `previous_ids[]`, preserve `first_seen` and non-governance metadata (`use_reason` suggestion only). **NEVER** auto-transfer `excepted`, `suppressed`, or `proved` states across heuristic renames — require fresh review/re-approval or `lockshift prove` (`AT-12`) | Automatic lineage link (review required for governance state) |
| **3. Symbol rename** | Same `repo_id`, same `posix_rel_path`, same `kind`, `family`, `role`, `bits`/`curve`; `enclosing_symbol` changed; AND line delta ≤ 5 or normalized AST subtree / token similarity ≥ 0.80 | Adopt new `id`, append old `id` to `previous_ids[]`, preserve `first_seen`; **do NOT auto-transfer `excepted`, `suppressed`, or `proved`** — emit review note in `lockshift scan` output (`AT-12`) | Automatic lineage link (review required for governance state) |
| **4. Ambiguous / split** | Multiple candidates tie within 0.05 similarity, or score < 0.80 | Do **not** merge silently. Keep old asset as `gone` (if covered) and new asset as `open`; attach `suggested_match: [<old_id>]` for human review | Manual confirmation |

Invariants:
- Moving lines up/down, adding comments, or reformatting never changes `id` (Tier 1).
- Two assets never silently collapse into one if their `role` or `family` differs.
- `previous_ids[]` keeps exceptions (`exceptions.yaml`) and historical `evidence.jsonl` references traceable across renames.

## 3. Merge conflict resolution

### 3.1 Within a single scan (multi-source linking)

Multiple observations of the same cryptographic fact merge into one `Asset` with all contributing observations preserved in `sources[]`:

1. **Same file + call link** (`06 §1.1` step 5): e.g. `KeyPairGenerator.getInstance("RSA")` + `.initialize(2048)` → one asset, `params: "resolved"`, `bits: 2048`, two `evidence` lines in `sources[]`.
2. **Lock file + manifest** (`06 §12`): same `(eco, package_name)` in `package-lock.json` and `package.json` → one asset; lock file version wins (`confidence: "high"`), manifest range retained in `sources[]`.
3. **Config + container base image** (`06 §6.3`, `X-BASE-CONFIG`): combined posture derived; both `config` and `docker` entries listed in `sources[]`.
4. **Code/config + live probe** (`06 §2`):
   - **Agreement**: `confidence` upgrades from `medium` to `high`; both entries in `sources[]`.
   - **Disagreement** (e.g., nginx config says `on` / `hybrid-preferred`, live TLS probe says `classical-only`): **no silent winner**. Both observations remain in `sources[]`, `conflict: "X-POSTURE-CONFLICT"` is set, the endpoint's effective `posture` records the probe verdict (what clients actually see) while `config_posture` records the file's intent, and the conflict is surfaced on the plan and report.
5. **Import + scan** (`06 §11`): same `(repo_id, posix_rel_path, line ± 3, algorithm.family, role)` → one asset, both sources listed. Imported records never raise `confidence` above `medium` unless paired with a scan/probe source, and never overwrite scan-derived `params`.
6. **Conflicting `use` inference**: `06 §4` priority table U1–U10 strictly governs; user answer/annotation (U1) always overrides automated inference; automated rules never overwrite an existing U1 answer.

### 3.2 Across git branches (concurrent team edits)

| File | Conflict strategy |
|---|---|
| `inventory.json` | Regenerable from scan; keys sorted deterministically by `id`. On merge conflict, re-run `lockshift scan` or keep union preserving earliest `first_seen` and latest `last_seen`. |
| `plan.yaml` | Hand-editable fields (`owner`, `due`, `notes`, `use` answers) vs Lockshift-owned fields (`assets`, `recipe`, `wave`, `band`, `slack`, `gate`). Lockshift uses YAML AST round-trip preservation so comments, key order, and user edits survive. |
| `exceptions.yaml` | Append-friendly list keyed by `id`; conflicting edits to the same exception fail `lockshift ci` until an approver resolves manually. |
| `evidence.jsonl` | Append-only hash chain; parallel appends create a **fork** detected by `lockshift evidence verify`. Never silently sort or discard lines — run `lockshift evidence merge` to append an explicit merge entry referencing both parent head hashes (`11 §5`, `14 §9`). |

## 4. Multi-repo workspace layout

Companies and polyrepo projects use one umbrella workspace pointing to multiple sibling or nested repositories:

```text
my-org-pqc/                     # umbrella repo (recommended: private!)
  .lockshift/
    workspace.yaml              # repos[], systems[], data_classes[], hosts[], vendors[], profile
    inventory.json              # unified assets across all repos (sorted by id)
    plan.yaml                   # cross-repo waves & dependencies
    exceptions.yaml
    evidence.jsonl              # single hash chain across the workspace
    rehearsals/*.json
    patches/<step>/<repo_id>/{forward.patch,back.patch,README.md}
    baseline.json
```

Example `repos[]` section in `.lockshift/workspace.yaml`:

```yaml
schema_version: "1.0.0"
workspace:
  id: "5d3c2b1e-8c4a-4b9a-a2d1-0f8f7e6d5c4b"
  name: "acme-payments"
  path: company                 # solo | community | company
  regions: [EU, TR]
  profiles: [baseline-nist, eu-roadmap]
repos:
  - id: edge-nginx
    path: ../edge-nginx         # resolved relative to workspace root, validated against symlinks out when scanning
    remote: "git@example.com:acme/edge-nginx.git"
    systems: [portal-edge]
  - id: payments-api
    path: ../payments-api
    remote: "git@example.com:acme/payments-api.git"
    systems: [portal-api, billing]
  - id: firmware
    path: ../gateway-fw
    systems: [iot-gateway]
```

Rules for multi-repo workspaces:
- Each repo has a unique lowercase slug `repo_id` matching `^[a-z0-9][a-z0-9_-]{0,63}$` (also enforced on `step.id`, `system.id`, `rehearsal.id`, `vendor.id`, and `exception.id` to block path traversal, `AT-04`). `repo_id` is included in `canonical_locator`, guaranteeing identical filenames (`src/crypto.go`) in different repos never collide.
- **Out-of-workspace `repos[].path` guard (`AT-02`):** Any `repos[].path` that escapes the umbrella workspace root (`..`), is an absolute path, or resolves through a symlink outside root is **unconfirmed by default** and refused until the local OS user explicitly confirms `(workspace_key, repo_id, canonical_resolved_path, os_uid)` in `~/.config/lockshift/confirmations.json`. Paths resolving to `/`, `/etc`, `/proc`, `/sys`, `$HOME`, `~/.ssh`, or `~/.config/lockshift` are refused unless the user passes an interactive `--allow-system-path` confirmation.
- **Control-directory confinement (`AT-04`):** Lockshift opens `.lockshift/` through its own `os.Root` handle and performs all reads/writes of `patches/`, `state/`, `backups/`, `rehearsals/`, `inventory.json`, `plan.yaml`, `exceptions.yaml`, and `evidence.jsonl` strictly via `os.Root` with `O_NOFOLLOW` and regular-file/real-directory checks. A symlinked `.lockshift` or subdirectory is refused with exit `2`.
- A single repo checked out in a CI job runs `lockshift scan --repo payments-api` (or `--system portal-api`), marking other repos' assets `stale` (never `gone`!).
- `lockshift ci` aggregates across all repos present; missing checkouts are explicitly listed under `not_looked_at` (`06 §13`).
- Local host confirmations in `~/.config/lockshift/confirmations.json` stay bound to `workspace_key` (salted with local secret) + canonical umbrella workspace path + OS UID.

## 5. Schema versioning and migration

Every persisted Lockshift file carries `schema_version` as SemVer (`MAJOR.MINOR.PATCH`), starting at `"1.0.0"`:

- **PATCH** (`1.0.x`): editorial clarifications, new KB algorithm alias strings; fully forward- and backward-compatible.
- **MINOR** (`1.x.0`): additive optional fields (e.g., new optional metadata); readers ignore unknown fields on load and **preserve** unknown user fields on YAML round-trip (`14 §3`).
- **MAJOR** (`x.0.0`): breaking field rename, removal, or ID formula change.

Migration policy:
- Lockshift reads `N` and `N-1` major versions seamlessly in memory and prints a notice: `schema 1.0.0 detected; run lockshift init --migrate to upgrade to 2.0.0`.
- Writing a migrated schema requires explicit `--migrate` (never silently rewrites on a read-only `scan`/`report`/`ci`), writes a timestamped backup `<file>.bak.<timestamp>` first, and appends a `schema-migrate` event to `evidence.jsonl`.
- Unknown future major versions fail loudly with exit code `2` and the message `file requires Lockshift schema >= X.0.0; upgrade Lockshift`.

## 6. JSON Schema (Draft 2020-12)

### 6.1 `inventory.json`

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://lockshift.invalid/schemas/inventory/1.0.0.json",
  "title": "Lockshift Inventory",
  "type": "object",
  "required": ["schema_version", "workspace_id", "generated_at", "tool_version", "kb_date", "assets", "coverage"],
  "additionalProperties": false,
  "properties": {
    "schema_version": { "type": "string", "pattern": "^[0-9]+\\.[0-9]+\\.[0-9]+$" },
    "workspace_id": { "type": "string", "minLength": 1 },
    "generated_at": { "type": "string", "format": "date-time" },
    "tool_version": { "type": "string" },
    "rules_version": { "type": "string" },
    "kb_date": { "type": "string", "format": "date" },
    "kb_stale": { "type": "boolean" },
    "assets": {
      "type": "array",
      "items": { "$ref": "#/$defs/asset" }
    },
    "coverage": { "$ref": "#/$defs/coverage" }
  },
  "$defs": {
    "asset": {
      "type": "object",
      "required": [
        "id", "system", "kind", "use", "role", "scope",
        "algorithm", "quantum", "classical", "posture", "diversity",
        "locator", "sources", "confidence", "first_seen", "last_seen", "state"
      ],
      "additionalProperties": false,
      "properties": {
        "id": { "type": "string", "pattern": "^[0-9a-f]{12,64}$" },
        "id_extended": { "type": "boolean" },
        "previous_ids": { "type": "array", "items": { "type": "string", "pattern": "^[0-9a-f]{12,64}$" } },
        "suggested_match": { "type": "array", "items": { "type": "string", "pattern": "^[0-9a-f]{12,64}$" } },
        "system": { "type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{0,63}$" },
        "repo_id": { "type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{0,63}$" },
        "kind": {
          "enum": [
            "key-exchange", "public-key-encryption", "signature", "certificate",
            "private-key", "token", "protocol-config", "library",
            "symmetric", "hash", "mac", "kdf", "password-hash", "random", "pqc"
          ]
        },
        "use": {
          "enum": [
            "transport-kex", "data-encryption", "transport-auth",
            "code-signing", "document-signing", "token", "unknown", "none"
          ]
        },
        "use_reason": { "type": "string" },
        "role": {
          "enum": [
            "generate", "agree", "encrypt", "decrypt", "wrap", "unwrap",
            "sign", "verify", "load", "issue", "configure", "none", "unknown"
          ]
        },
        "scope": {
          "enum": ["prod", "test", "example", "vendor", "generated", "minified", "docs"]
        },
        "algorithm": { "$ref": "#/$defs/algorithm" },
        "quantum": { "enum": ["broken", "weakened", "ok", "pqc", "unknown", "n/a"] },
        "classical": { "enum": ["ok", "warned", "weak", "broken", "n/a"] },
        "posture": {
          "enum": [
            "on", "on-not-preferred", "off-explicit", "off-version", "off-protocol", "depends",
            "hybrid-preferred", "hybrid-supported", "hybrid-only", "cnsa-hybrid-only", "cnsa-pure-only", "classical-only",
            "size-intolerant", "mixed", "protocol-error", "unknown", "n/a"
          ]
        },
        "config_posture": { "type": "string" },
        "diversity": { "enum": ["lattice-only", "hybrid", "hash-based", "classical", "unknown", "n/a"] },
        "flags": { "type": "array", "items": { "type": "string" } },
        "conflict": { "type": ["string", "null"] },
        "locator": { "$ref": "#/$defs/locator" },
        "sources": {
          "type": "array",
          "minItems": 1,
          "items": { "$ref": "#/$defs/sourceRecord" }
        },
        "confidence": { "enum": ["high", "medium", "low"] },
        "operational_deadline": { "$ref": "#/$defs/operationalDeadline" },
        "suppression": { "$ref": "#/$defs/suppression" },
        "exception_id": { "type": ["string", "null"] },
        "gone_proof": {
          "type": "object",
          "additionalProperties": false,
          "required": ["scan_id", "reason"],
          "properties": {
            "scan_id": { "type": "string", "minLength": 1 },
            "reason": { "enum": ["parsed-absent", "probed-absent", "file-deleted"] }
          }
        },
        "extensions": {
          "type": "object",
          "propertyNames": { "pattern": "^lockshift:[a-z0-9_.:-]+$" }
        },
        "first_seen": { "type": "string", "format": "date-time" },
        "last_seen": { "type": "string", "format": "date-time" },
        "state": {
          "enum": [
            "open", "planned", "rehearsed", "patched", "applied",
            "proved", "excepted", "suppressed", "gone", "stale"
          ]
        }
      },
      "allOf": [
        {
          "if": { "properties": { "state": { "const": "gone" } }, "required": ["state"] },
          "then": { "required": ["gone_proof"] }
        },
        {
          "if": {
            "properties": {
              "algorithm": {
                "properties": {
                  "family": { "enum": ["ECDH", "ECDSA", "EdDSA", "XDH"] },
                  "params": { "const": "resolved" }
                }
              }
            }
          },
          "then": {
            "properties": {
              "algorithm": {
                "required": ["curve"],
                "properties": { "curve": { "type": "string", "minLength": 1 } }
              }
            }
          }
        }
      ]
    },
    "algorithm": {
      "type": "object",
      "additionalProperties": false,
      "required": ["family", "name", "params"],
      "properties": {
        "family": { "type": "string", "minLength": 1 },
        "name": { "type": "string" },
        "bits": { "type": ["integer", "null"], "minimum": 1 },
        "curve": { "type": ["string", "null"] },
        "oid": { "type": ["string", "null"], "pattern": "^[0-9]+(\\.[0-9]+)+$" },
        "iana_id": { "type": ["integer", "null"], "minimum": 0 },
        "params": {
          "type": "string",
          "pattern": "^(resolved|unresolved\\([a-z0-9:_-]+\\))$"
        }
      }
    },
    "locator": {
      "type": "object",
      "additionalProperties": false,
      "required": ["canonical"],
      "properties": {
        "canonical": { "type": "string", "minLength": 1 },
        "file": { "type": "string" },
        "line": { "type": "integer", "minimum": 1 },
        "col": { "type": "integer", "minimum": 1 },
        "symbol": { "type": "string" },
        "ordinal": { "type": "integer", "minimum": 0 },
        "host": { "type": "string" },
        "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
        "protocol": { "type": "string" },
        "package": { "type": "string" },
        "package_version": { "type": "string" }
      }
    },
    "sourceRecord": {
      "type": "object",
      "additionalProperties": false,
      "required": ["source", "confidence", "evidence"],
      "properties": {
        "source": {
          "enum": [
            "code", "deps", "config", "tls", "starttls", "ssh",
            "cert", "key", "sql", "iac", "k8s", "ci", "shell", "docker", "import", "manual"
          ]
        },
        "rule_id": { "type": "string" },
        "locator": { "$ref": "#/$defs/locator" },
        "tool": { "type": "string" },
        "version": { "type": "string" },
        "date": { "type": "string" },
        "evidence": { "type": "string" },
        "confidence": { "enum": ["high", "medium", "low"] }
      }
    },
    "operationalDeadline": {
      "type": "object",
      "additionalProperties": false,
      "required": ["date", "kind", "scope", "source_url"],
      "properties": {
        "date": { "type": "string", "format": "date" },
        "kind": { "type": "string" },
        "scope": { "enum": ["public-pki", "private-pki", "unknown"] },
        "vendor": { "type": "string" },
        "status": { "enum": ["upcoming", "in-effect"] },
        "source_url": { "type": "string", "pattern": "^https://[^\\s]+$" }
      }
    },
    "suppression": {
      "type": "object",
      "additionalProperties": false,
      "required": ["rule_id", "reason", "kind", "added_at"],
      "properties": {
        "kind": { "enum": ["inline", "file"] },
        "rule_id": { "type": "string", "minLength": 1 },
        "reason": { "type": "string", "minLength": 1 },
        "added_at": { "type": "string", "format": "date" },
        "until": { "type": ["string", "null"], "format": "date" },
        "expired": { "type": "boolean" }
      }
    },
    "coverage": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "scan", "files_seen", "files_parsed", "hosts_configured", "hosts_probed",
        "assets_found", "areas", "skipped", "unresolved", "not_looked_at", "complete"
      ],
      "properties": {
        "scan": { "type": "string", "minLength": 1 },
        "commit": { "type": "string" },
        "dirty": { "type": "boolean" },
        "files_seen": { "type": "integer", "minimum": 0 },
        "files_parsed": { "type": "integer", "minimum": 0 },
        "hosts_configured": { "type": "integer", "minimum": 0 },
        "hosts_probed": { "type": "integer", "minimum": 0 },
        "assets_found": { "type": "integer", "minimum": 0 },
        "incomplete_reason": { "type": ["string", "null"] },
        "areas": {
          "type": "array",
          "items": {
            "type": "object",
            "additionalProperties": false,
            "required": ["area", "files", "parsed", "skipped"],
            "properties": {
              "area": { "type": "string", "minLength": 1 },
              "files": { "type": "integer", "minimum": 0 },
              "parsed": { "type": "integer", "minimum": 0 },
              "hosts": { "type": "integer", "minimum": 0 },
              "probed": { "type": "integer", "minimum": 0 },
              "skipped": { "type": "object", "additionalProperties": { "type": "integer", "minimum": 0 } }
            }
          }
        },
        "skipped": {
          "type": "array",
          "items": {
            "type": "object",
            "additionalProperties": false,
            "required": ["path", "why"],
            "properties": {
              "path": { "type": "string", "minLength": 1 },
              "why": {
                "enum": [
                  "unsupported", "too-large", "binary", "minified", "archive",
                  "symlink-out", "hardlink", "unreadable", "excluded", "ignored-by-git",
                  "parse-error", "timeout", "internal-error", "unconfirmed", "unreachable"
                ]
              },
              "detail": { "type": "string" }
            }
          }
        },
        "unresolved": {
          "type": "object",
          "additionalProperties": false,
          "properties": {
            "bits": { "type": "integer", "minimum": 0 },
            "curve": { "type": "integer", "minimum": 0 },
            "algorithm": { "type": "integer", "minimum": 0 },
            "use": { "type": "integer", "minimum": 0 }
          }
        },
        "not_looked_at": { "type": "array", "items": { "type": "string" } },
        "complete": { "type": "boolean" }
      },
      "allOf": [
        {
          "if": {
            "properties": {
              "files_parsed": { "const": 0 },
              "hosts_probed": { "const": 0 }
            }
          },
          "then": {
            "properties": {
              "complete": { "const": false },
              "incomplete_reason": { "const": "empty-scope" }
            }
          }
        }
      ]
    }
  }
}
```

### 6.2 `confirmations.json` (local per-user store)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://lockshift.invalid/schemas/confirmations/1.0.0.json",
  "title": "Lockshift Local Host Confirmations",
  "type": "object",
  "required": ["schema_version", "entries"],
  "properties": {
    "schema_version": { "const": "1.0.0" },
    "entries": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["workspace_key", "address", "port", "protocol", "sni", "os_user", "os_uid", "confirmed_at", "allow_private"],
        "properties": {
          "workspace_key": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
          "workspace_path": { "type": "string" },
          "remote_url": { "type": ["string", "null"] },
          "address": { "type": "string", "minLength": 1 },
          "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
          "protocol": { "enum": ["tls", "ssh", "smtp", "imap", "pop3", "ldap", "postgresql", "mysql", "ftp", "xmpp"] },
          "sni": { "type": "string" },
          "os_user": { "type": "string", "minLength": 1 },
          "os_uid": { "type": "integer", "minimum": 0 },
          "confirmed_at": { "type": "string", "format": "date-time" },
          "allow_private": { "type": "boolean" },
          "resolved_ips": { "type": "array", "items": { "type": "string" } },
          "note": { "type": "string" },
          "revoked_at": { "type": ["string", "null"], "format": "date-time" }
        }
      }
    }
  }
}
```

### 6.3 Governance file schemas (`workspace.yaml`, `plan.yaml`, `exceptions.yaml`, `evidence.jsonl`, `rehearsals/*.json`)

All governance files share strict slug validation (`^[a-z0-9][a-z0-9_-]{0,63}$`), `additionalProperties: false` on top-level/owned structs, `https://` URL patterns, and Draft 2020-12 validation (`AT-25`, `AU-18`):

- **`workspace.yaml`:** required `schema_version`, `workspace.{id,name,path,profiles[]}`; `profiles[]` entries validated against canonical IDs (`baseline-nist`, `us-cnsa-2`, `us-federal-omb`, `eu-roadmap`, `de-bsi`, `fr-anssi`, `uk-ncsc`, `ca-cccs`, `au-asd`, `sg-csa`, `kr-kpqc`, `jp-cryptrec`, `in-cert-in`, `tr-advisory`). `hosts[]` forbids authoritative `confirmed`/`allow_private`. `repos[].id` slug-validated; `repos[].path` subject to out-of-workspace confirmation (`AT-02`).
- **`plan.yaml`:** required `schema_version`, `steps[]` where each step requires `id` (slug), `title`, `recipe` (slug), `assets[]`, `wave`, `state`, `version` (monotonic integer for HTTP `409` / `428` locking). Optional user-editable `owner`, `due`, `notes`.
- **`exceptions.yaml`:** required `schema_version`, `exceptions[]` where each entry requires `id` (slug), `asset_id`, `system` (slug), `owner`, `rule_id`, `reason`, `approved_by`, `approved_at`, `until`, `self_approved` (bool), `approval_ref`, `state` (`active|expiring-soon|expired|revoked`). Optional `compensating_control`, `renewed_from`, `revoked_at`, `revoked_by`.
- **`evidence.jsonl` line:** required `schema_version`, `workspace_id`, `seq` (strict integer ≥ 1, no gaps), `prev_hash` (`sha256:[0-9a-f]{64}`), `time` (RFC 3339 wall-clock UTC, never overridden by `--as-of`), `actor`, `actor_kind` (`machine|human|dashboard-unverified`), `type` (canonical enum `11 §4.1`), `subject`, `facts` (object, no private keys). Optional `signature` envelope (`11 §4.2`) required on `key-rotation` (both old + new keypairs) and on signed workspaces. Duplicate JSON keys, invalid UTF-8, blank lines, and `\r\n` endings are rejected.
- **`rehearsals/*.json`:** see `09 §5` (`extra_rtt_iw10_computed`, `extra_rtt_iw10_basis`, `stage`, `verdict`, `rollback_verified`).

## 7. CycloneDX 1.6 and 1.7 CBOM mapping

Checked against CycloneDX 1.6 / 1.7 JSON Schemas (`06 §14`). Lockshift outputs **strict valid CycloneDX** validated against the vendored official 1.6 and 1.7 schemas (`14 §4`). Private key material (`relatedCryptoMaterialProperties.value`) is **never** emitted on export and is **dropped unread** on import (count reported).

### 7.1 Field-by-field mapping

| Lockshift field | CycloneDX 1.6 | CycloneDX 1.7 | Notes |
|---|---|---|---|
| `asset.id` | `components[].bom-ref` (`lockshift:<id>`) | `components[].bom-ref` (`lockshift:<id>`) | Stable cross-ref ID |
| `asset.kind` → type | `type: "cryptographic-asset"` + `cryptoProperties.assetType` | same | `algorithm` / `certificate` / `protocol` / `related-crypto-material` |
| `asset.kind` → `primitive` | `cryptoProperties.algorithmProperties.primitive` | same + `key-wrap` (new in 1.7) | `key-exchange`→`key-agree` or `kem`; `public-key-encryption`→`pke` (or `key-wrap` in 1.7); `signature`→`signature`; `hash`→`hash`; `symmetric`→`ae`/`block-cipher`; `mac`→`mac`; `kdf`→`kdf`; `random`→`drbg` |
| `asset.algorithm.name` | `name` | `name` | Algorithm/group/cert label |
| `asset.algorithm.family` | *not native* (derived from `name`/`oid`) | `cryptoProperties.algorithmProperties.algorithmFamily` | 1.7 adds explicit `algorithmFamily` |
| `asset.algorithm.curve` | `cryptoProperties.algorithmProperties.curve` (deprecated in 1.7) | `cryptoProperties.algorithmProperties.ellipticCurve` | Lockshift writes `curve` on 1.6, `ellipticCurve` on 1.7 |
| `asset.algorithm.bits` | `parameterSetIdentifier` (string) / `classicalSecurityLevel` | same | Only when `params: "resolved"` |
| `asset.algorithm.oid` | `cryptoProperties.oid` | `cryptoProperties.oid` | Dotted OID |
| `asset.quantum` | `nistQuantumSecurityLevel` (0 for `broken`, 1/3/5 for `ok`/`pqc`) | same | Lossy: `weakened` vs `unknown` collapse unless extended |
| `asset.sources[].locator` | `evidence.occurrences[].location` + `.line` | same | Multiple sources → multiple occurrences |
| `asset.sources[].confidence` | `evidence.identity[].confidence` (numeric proxy) | same | Approximate (high=1.0, med=0.6, low=0.3) |
| Cert subject / issuer / valid / sig alg | `certificateProperties.{subjectName,issuerName,notValidBefore,notValidAfter,signatureAlgorithmRef,subjectPublicKeyRef}` | `certificateProperties.*` + `relatedCryptographicAssets` | 1.6 uses `*Ref`; 1.7 uses `relatedCryptographicAssets` |
| Protocol TLS/SSH version & groups | `protocolProperties.{type,version,cipherSuites,ikev2TransformTypes}` | same + `relatedCryptographicAssets` | Negotiated or configured group list |
| Key metadata (path, type, size) | `relatedCryptoMaterialProperties.{type,size,state}` | same | **`value` NEVER populated; dropped unread on import** |
| Library dependency | `type: "library"`, `purl`, `version` | same | Mapped to dependency class `06 §6` |
| Tool & KB provenance | `metadata.tools`, `metadata.timestamp` | same | Includes Lockshift version & KB checked date |

### 7.2 Unmappable fields (explicit loss list)

Per `00 §3` (Hard rule #7: *say what is unknown — never let an empty/clean CBOM read as "safe"*) and `14 §3` (CBOM round-trip property), the following Lockshift fields have **no native CycloneDX 1.6/1.7 field**. **By default (`--cbom-extensions`), Lockshift emits all of them under standard CycloneDX `properties[]` using the `lockshift:` namespace prefix**, so coverage honesty, unresolved params, warnings, disclaimers, and round-trip fidelity survive inside the single exported file (`AU-02`). Opting into **`--cbom-strict`** strips `lockshift:*` properties and emits a mandatory companion `<out>.coverage.json` plus a loud stderr warning:

| Lockshift field | Why unmappable natively in CDX 1.6/1.7 | Extension property key (optional) |
|---|---|---|
| `classical: warned` | CDX has no concept of "agency precautionary warning, no public break" | `lockshift:classical` |
| `use` slugs & `use_reason` | CDX records primitive, not business usage (`transport-kex` vs `data-encryption`, `token` vs `code-signing`, `unknown`) | `lockshift:use`, `lockshift:use_reason` |
| `role` | CDX does not separate `sign` vs `verify` or `wrap` vs `unwrap` sites | `lockshift:role` |
| `scope` | CDX has no `prod/test/example/vendor/generated/minified/docs` scope | `lockshift:scope` |
| `posture` & `config_posture` | CDX has no `hybrid-preferred` vs `hybrid-supported` vs `size-intolerant` vs `off-version` | `lockshift:posture`, `lockshift:config_posture` |
| `conflict` (`X-POSTURE-CONFLICT`) | CDX does not represent config-vs-probe disagreement | `lockshift:conflict` |
| `diversity` (`lattice-only`) | CDX does not classify portfolio diversity risk | `lockshift:diversity` |
| `params: unresolved(<reason>)` | CDX omits unknown parameters rather than preserving the reason (`env`, `template`, etc.) | `lockshift:params` |
| `operational_deadline` | Browser P-256 CA distrust dates are operational, not algorithm properties | `lockshift:operational_deadline` |
| `state` (`rehearsed`/`applied`/`proved`/`excepted`/`suppressed`/`stale`) | CDX is an inventory format, not a migration workflow tracker | `lockshift:state` |
| `suppression` & `exception_id` | No native distinction between `exceptions.yaml` and in-code `lockshift:ignore` | `lockshift:suppression`, `lockshift:exception_id` |
| `previous_ids[]`, `suggested_match[]` | Rename/move lineage tracking is Lockshift-specific | `lockshift:previous_ids` |
| Two-clock inputs (`S`, `V`, `M`, `Q`, Mosca slack, band) | Risk model lives in `07`, outside CBOM scope | `lockshift:risk_band` |
| `evidence.jsonl` head hash & chain | Audit log integrity is separate from CBOM | `metadata.properties[lockshift:evidence_head]` |
| `coverage` / `not_looked_at` | CDX has no structured incomplete-scan / skipped-area contract | `metadata.properties[lockshift:coverage_complete]`, `lockshift:not_looked_at` |
| `kb_date`, `kb_stale`, disclaimer | Freshness & non-certification disclosures | `metadata.properties[lockshift:kb_checked]`, `lockshift:kb_stale`, `lockshift:disclaimer` |

## 8. Workspace files (plain text, reviewable, git-friendly)

```text
.lockshift/
  workspace.yaml     people, systems, data classes, host inventory, vendors, profiles, repos
  inventory.json     assets sorted deterministically by id + coverage record
  plan.yaml          steps; people edit owner, due, notes; Lockshift keeps owned fields
  exceptions.yaml    formal approver-signed exceptions with expiry caps
  evidence.jsonl     append-only hash chain (optional Ed25519 + ML-DSA-65 head signature)
  rehearsals/*.json  loopback lab, middlebox, and size-budget records
  patches/<step>/{forward.patch,back.patch,README.md}
  baseline.json      CI regression baseline

# Outside the repository (per local OS user, mode 0600):
~/.config/lockshift/confirmations.json    user-bound host probe confirmations
~/.config/lockshift/keys/                 optional workspace evidence signing private keys
```

Hand edits to YAML survive round-trips: Lockshift parses with a comment-preserving YAML AST and rewrites only fields it owns.
