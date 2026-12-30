# Patch generation, apply, rollout, and rollback

Lockshift produces **patches, never silent edits** (`00-overview.md`). Every change
leaves the algorithm in one configurable place ("swap again"), starts hybrid-first,
pairs every forward change with a matching way back, warns loudly before any
irreversible step, and recovers cleanly if interrupted mid-flight.

**Standard execution order (identical across `04`, `08`, `09`, `10`, `12`):**
`lockshift fix <step-id>` (drafts `.patch` files; edits nothing) →
`lockshift rehearse <step-id>` (tests forward change locally, non-mutating) →
`lockshift back <step-id> --rehearse` (proves rollback restores pre-change verdict) →
`lockshift apply <step-id>` (applies patch on a clean git tree) →
*operator reloads service* (Lockshift never deploys or restarts live daemons) →
`lockshift prove <step-id> --expect post` (verifies live/scanned result and records
proof).

Related chapters: [01-threat-model.md](01-threat-model.md) (§9.1 malicious repo
defenses), [05-asset-model.md](05-asset-model.md) (step & asset states),
[08-recipes.md](08-recipes.md) (recipe-specific syntax),
[09-rehearsal.md](09-rehearsal.md) (handshake & budget rehearsals),
[11-organisation.md](11-organisation.md) (roles, gates, exceptions, evidence),
[12-interface.md](12-interface.md) (canonical CLI verbs, flags, exit codes).

---

## 1. Patch bundle and generation method

For each step `<step-id>` in `.lockshift/plan.yaml`, `lockshift fix <step-id> [--stage observe|allow|prefer|disable]`
writes a reviewable bundle under `.lockshift/patches/<step-id>/` (matching
`05-asset-model.md`):

```text
.lockshift/patches/<step-id>/
  forward.patch    # unified diff: pre-change -> planned change
  back.patch       # unified diff: planned change -> exact pre-change state
  README.md        # human summary, manifest table, SHA-256s, external rollback actions, warnings
```

**Scope boundary for live host configs (`/etc/...`, `~/.gitconfig`).**
`lockshift apply` operates strictly on files **inside a git/IaC repository root**
(e.g., Ansible, Helm, Terraform, Docker configs, checked-in nginx/sshd/app
source). When a recipe in `08-recipes.md` targets a live host path outside the
repo (such as `/etc/ssl/openssl.cnf`, `/etc/nginx/conf.d/...`,
`/etc/postgresql/...`, or `~/.gitconfig`), `lockshift fix` places the unified diff
for manual review inside `README.md` tagged `manual-host-apply` and `lockshift apply`
refuses to write outside the repo root.

### 1.1 Determinism guarantees

Running `lockshift fix <step-id>` twice against the same repository tree, recipe
version, and knowledge-base version MUST produce **byte-identical**
`forward.patch` and `back.patch`:

- Files ordered lexicographically by normalized POSIX path relative to repo root.
- Unified diff format (`-u3`) with `diff --git a/<path> b/<path>` headers.
- Parsed strictly by Lockshift's **single internal patch parser** during security
  validation and `lockshift apply` (never shelling out to external `patch` or
  `git apply` for scope/safety decisions, eliminating parser-differential attacks).
- No wall-clock timestamps, random IDs, temp paths, or hostnames inside
  `forward.patch` or `back.patch`.
- Existing line endings (LF or CRLF) are preserved inside hunks; mixed CRLF/LF
  files are flagged in `README.md`.
- Canonical SHA-256 digests of `forward.patch`, `back.patch`, and each clean
  non-secret target file's pre- and post-image are recorded in `README.md` and
  logged as `patch-created` in `.lockshift/evidence.jsonl`. (**Never** record a
  whole-file SHA-256 for any file flagged as holding embedded secrets; see
  §1.2 rule 8.)

### 1.2 Strict scope, path, and embedded-secret defenses (`01 §9.1`)

> **How Lockshift keeps your repo safe (plain English):**
> - Every patch is locked inside your repository folder — symlinks, `..` paths,
>   hardlinks, and hidden extra files are rejected.
> - Lockshift validates every identifier (`step.id`, `repo.id`, etc.) so a crafted
>   YAML file cannot redirect outputs into `.git/` or your home folder.
> - Files containing embedded private keys or secrets are **never** copied into
>   patches, backups, or SHA-256 digests.
> - Every algorithm change lives in one named place so switching again later is
>   a single edit.

Mandatory checks before generating, reading, or applying any patch:

1. **Control-slug validation.** Every identifier read from `.lockshift/` YAML/JSON
   (`step.id`, `repo.id`, `system.id`, `rehearsal.id`, `vendor.id`,
   `exception.id`) MUST match `^[a-z0-9][a-z0-9_-]{0,63}$`. Any mismatch fails
   immediately with exit `2`.
2. **Confined `.lockshift/` control handle.** Open `.lockshift/` via its own `os.Root`
   handle and perform **all** reads/writes of `patches/`, `state/`, `backups/`,
   `rehearsals/`, `inventory.json`, `plan.yaml`, `exceptions.yaml`, and
   `evidence.jsonl` strictly through `os.Root` with `O_NOFOLLOW` and
   regular-file/real-directory checks. Refuse to run if `.lockshift/` or any
   control subdirectory is a symlink.
3. **Engine-derived step scope.** At `apply` time, re-derive the allowed
   `step.files[]` list from the embedded recipe + scanned inventory rather than
   trusting `.lockshift/plan.yaml` blindly. Hidden extra files cause immediate
   rejection. Warn loudly if `.lockshift/evidence.jsonl` is unsigned (an unsigned
   repo could rewrite `plan.yaml`, `README.md`, `forward.patch`, and
   `evidence.jsonl` together).
4. **Root-confined target open & hardlink guard.** Open target files through a
   single pinned `os.Root` directory handle (`openat` semantics) with
   `O_NOFOLLOW`. Reject:
   - absolute paths (`/etc/...`), parent traversal (`..`),
   - symlinks pointing outside root or symlinks as patch targets,
   - non-regular files (devices, FIFOs, sockets),
   - **hardlinks (`nlink > 1`)** on Unix (skip/reject with reason `hardlink` so
     an unpacked tarball cannot link to `~/.ssh/id_rsa` or `/etc/shadow`),
   - case-collision duplicates, trailing dots/spaces, NTFS alternate data
     streams (`:`), and Windows 8.3 short aliases (`~`).
5. **Hard denylist (never patched, never overridden, matched case-insensitively):**
   - `.git/**`, `.githooks/**`, `.gitmodules`, `.gitattributes`,
   - ALL CI/CD configs & actions: `.github/workflows/**`, `.github/actions/**`,
     `.gitlab-ci.yml`, `.circleci/config.yml`, `azure-pipelines.yml`,
     `Jenkinsfile`, `.buildkite/**`,
   - governance & editor hook files: `CODEOWNERS`, `.pre-commit-config.yaml`,
     `.husky/**`, `.vscode/**`,
   - build-time code-execution files: `Makefile`, `setup.py`, `build.rs`,
     `build.gradle`, `package.json` `scripts` edits,
   - credential/secret filenames: `.env`, `.env.*`, `*.secret`, `secrets.*`,
     `credentials.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`,
   - ALL Lockshift control files: `.lockshift/**` (mutated only by dedicated commands,
     never by a patch — especially `.lockshift/evidence.jsonl`, `workspace.yaml`,
     `plan.yaml`, `exceptions.yaml`, `baseline.json`),
   - binary executables, compiled artifacts, archives.
   *(Adding a CI guard workflow for `lockshift ci` is documented as a separate
   manual snippet, never silently modified by a crypto config patch.)*
6. **Header & mode-bit enforcement.** Reject `GIT binary patch`, `rename from`/
   `rename to`, `copy from`/`copy to`, symlink mode `120000`, setuid/setgid
   bits (`04000`/`02000`), world-writable bits, loosening restricted key/config
   modes (e.g., `0600 → 0644`), and any unapproved `0644 → 0755` executable-bit
   change.
7. **Symmetry check.** During `lockshift fix`, apply `forward.patch` in memory to
   the target bytes, then apply `back.patch` to the result, and assert
   **byte-for-byte equality** with the original bytes. Generation fails if the
   round-trip does not match.
8. **Embedded-secret refusal (`00 §3`, `06 §8.2`).** Before emitting any patch
   hunk, writing any backup copy, or computing any whole-file SHA-256 digest,
   scan target content for embedded secret material:
   - `BEGIN .* PRIVATE KEY` (and OpenSSH/PGP private blocks),
   - OpenVPN `<key>`, `<tls-auth>`, `<tls-crypt>`,
   - WireGuard `PrivateKey =`, `PresharedKey =`,
   - `AGE-SECRET-KEY-`,
   - JWK private members (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`, `priv` —
     RFC 9964 AKP 32-byte seed),
   - Kubernetes `Secret` `data` / `stringData` values.
   If found, **refuse patch generation, backup creation, and file hashing**, and
   emit manual remediation instructions instead.
9. **Single-place configurability ("swap again").** Every patch places the
   algorithm/group list in one named variable, constant, or config directive
   with a comment referencing the canonical recipe ID.

### 1.3 Patch bundle `README.md` contents (injection-safe)

`README.md` includes: step ID, recipe ID, rollout stage (1–4), target file list
with pre/post SHA-256 (omitted if embedded-secret refused), patch SHA-256
digests, `lockshift rehearse` verdict and rehearsal file link,
`external_rollback_actions[]` (§4.3), **explicit irreversible warnings** (§6),
exact `lockshift apply` / `lockshift back` commands, and required reload/syntax-test
notes.

**Markdown / prompt-injection defense (`01 §9.1`).** Untrusted repository text
(filenames, branch names, cert subjects, `lockshift:ignore` reasons, vendor
replies) MUST have newlines collapsed to spaces, escape `|`, `<`, `>`, `` ` ``,
`[`, `]`, `\`, neutralize HTML comments/raw HTML, and sit inside clearly
delimited quoted/fenced data fields marked untrusted — never interpolated raw
into headings or instructions.

---

## 2. Clean working tree, safe git, `--dry-run`, and conventions

### 2.1 Clean working tree requirement

Before `lockshift apply <step-id>` or `lockshift back <step-id>` modifies any file:

- All tracked files must have zero staged or unstaged changes.
- No untracked file may collide with any path listed in the patch. (Unrelated
  untracked files print a warning.)
- No git operation may be in progress (`MERGE_HEAD`, `REBASE_HEAD`,
  `CHERRY_PICK_HEAD`, `BISECT_LOG`).
- Non-git folders: `lockshift apply` refuses with exit `2` (apply manually with
  `patch -p1` after backing up target files, or initialize git first).

**Exit code:** A dirty working tree fails precondition checking with **exit `2`**
(aligned with `12-interface.md`).

### 2.2 Safe git inspection (`01 §9.1`)

> **How Lockshift avoids hostile git configs (plain English):**
> A cloned repo can hide shell commands inside `.git/config` or `.gitattributes`
> (like `fsmonitor`, hooks, or custom filters). Lockshift **never** runs `git`
> during passive scans, and checks `.git/config` and `.gitattributes` against a
> strict allowlist before running `git status` during `apply` or `back`.

1. **Zero `git` subprocesses during `scan`, `risk`, `plan`, or `report`.** Read
   `HEAD`, index, pack/loose objects, rename diffs, and `.gitignore` purely in
   Go.
2. **Pre-flight allowlist before spawning `git` in `apply`/`back`.** Parse
   `.git/config` directly and reject if present: `filter.*`, `diff.*`,
   `core.worktree`, `core.fsmonitor`, `core.hooksPath`, `core.sshCommand`,
   `core.gitProxy`, `core.askPass`, `core.alternateRefsCommand`, `gpg.program`,
   `credential.helper`, `alias.*`, `include.*`, `includeIf.*`, unexpected
   `extensions.*` (outside `objectformat`), symlinks, or external `gitdir:`
   redirections. Scan `.gitattributes` and `.git/info/attributes` and reject
   any `filter=` or `diff=` driver entries.
3. **Minimal clean environment & explicit overrides.** Clear inherited `GIT_*`
   variables (`GIT_CONFIG_PARAMETERS`, `GIT_DIR`, `GIT_WORK_TREE`,
   `GIT_EXTERNAL_DIFF`, `GIT_SSH`, `GIT_SSH_COMMAND`, `GIT_ASKPASS`,
   `GIT_INDEX_FILE`), pass `HOME=/nonexistent`, `GIT_CONFIG_NOSYSTEM=1`,
   `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ATTR_NOSYSTEM=1`,
   `GIT_TERMINAL_PROMPT=0`, `GIT_PAGER=cat`, explicit `os.Root`-validated
   `--git-dir` and `--work-tree`, and an empty read-only `core.hooksPath`
   directory (or `NUL` on Windows):

```text
env -i PATH="$SAFE_PATH" HOME=/nonexistent \
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
  GIT_ATTR_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 GIT_PAGER=cat \
  git --no-optional-locks \
    --git-dir="<validated-git-dir>" \
    --work-tree="<validated-work-tree>" \
    -c core.fsmonitor=false \
    -c core.hooksPath="<empty-ro-dir-or-NUL>" \
    -c core.pager=cat \
    -c core.autocrlf=false \
    -c diff.external= \
    -c protocol.allow=never \
    status --porcelain=v2 --branch
```

### 2.3 `--dry-run` and terminal diff preview sanitizer

`lockshift apply <step-id> --dry-run` makes **zero** writes to the working tree,
`.lockshift/state/`, or `.lockshift/evidence.jsonl`. It runs every check: clean tree,
slug/root/symlink/hardlink guards, denylist, embedded-secret check, patch
SHA-256 verification, hunk applicability, gate check, and irreversible warnings.

**Terminal spoofing guard (`01 §9.1`).** Before printing any patch diff preview
or untrusted filename in `apply`/`back`, sanitize all C0 controls (`0x00–0x1F`
except safe `\n`/`\t`), `DEL` (`0x7F`), 8-bit C1 controls (`U+0080–U+009F`),
DCS/OSC/APC/PM/SOS escape sequences (including `OSC 0`/`2`/`8`/`52`), and bidi
overrides/isolates (`U+202A–U+202E`, `U+2066–U+2069`, `U+200E`, `U+200F`,
`U+061C`) — rendering them visibly as `<U+XXXX>` so nothing can hide or rewrite
lines right before the user confirms.

### 2.4 Approval gates before apply (`11-organisation.md`)

| Path | Required gate before `lockshift apply` | Dashboard allowed to apply? |
|---|---|---|
| `solo` | Explicit interactive `yes` after sanitized diff preview (rehearsal strongly recommended; warns if missing) | **Never** |
| `community` | Pull request review (CI runs `lockshift ci` + rehearsal verification) | **Never** |
| `company` | Rehearsal record (`go` or `go with conditions`, forward + rollback) **AND** recorded `approval` by `approver` (owner ≠ approver flagged on critical systems; browser-created approvals are `dashboard-unverified` and do not satisfy this gate alone), OR logged `override` with second review on critical systems + written reason | **Never** |

### 2.5 Branch and commit conventions

Lockshift does **not** automatically create commits or push branches. Recommended
conventions printed in `README.md`:

- **Forward branch:** `lockshift/<step-id>-stage-<n>-<short-slug>` (e.g.,
  `lockshift/s-014-stage-2-nginx-tls-hybrid`).
- **Rollback branch:** `lockshift/back-<step-id>-<short-slug>` (or `git revert`
  once merged).
- **Commit message format** (Conventional Commits with traceability trailers):

```text
security(tls): enable X25519MLKEM768 hybrid kex (stage 2: allow)

Lockshift-Step: s-014
Lockshift-Recipe: nginx-tls-hybrid
Lockshift-Stage: 2-allow-hybrid
Lockshift-Rehearsal: reh-20261226-s014 (go with conditions)
Lockshift-Patch-SHA256: <hex>
Lockshift-Back-Patch: .lockshift/patches/s-014/back.patch
```

- Rollback commit: `revert(tls): roll back s-014 to pre-change config` with
  `Lockshift-Rollback-Reason:` and `Lockshift-Evidence-Seq:`.

---

## 3. Four-stage rollout model

Changing live cryptography in one jump risks locking out clients or breaking
middleboxes. Transport and key-exchange recipes follow four explicit stages.
Each stage is a separate reversible change (`--stage observe|allow|prefer|disable`)
with **measurable exit criteria**.

```text
[Stage 1: Observe] -> [Stage 2: Allow hybrid] -> [Stage 3: Prefer hybrid] -> [Stage 4: Disable classical]
  no crypto change      hybrid + classical open    server prefers hybrid      classical removed
                                                   (tiered / HRR aware)       (only if telemetry & profile allow)
```

**Stacks whose default is already `hybrid-preferred`.** On Go 1.24+, OpenSSL
3.5+ `DEFAULT`, Node 22/24, Caddy, and Traefik, the runtime default already
behaves like Stage 3 (sending HRR when needed; e.g., Go ignores
`CurvePreferences` order). On those stacks, Stage 2 and Stage 3 may be collapsed
into one canary rollout explicitly documenting HRR impact and rollback.

**Canary rings (recommended progression inside Stages 2–4):**
`1%` (soak ≥ 24 h) → `10%` (soak ≥ 48 h) → `50%` (soak ≥ 48 h) → `100%` (soak
≥ 7–30 d depending on stage).

### 3.1 Stage definitions and measurable exit criteria

| Stage | What changes | What stays untouched | Measurable exit criteria (ALL required to advance) | Rollback action |
|---|---|---|---|---|
| **1. Observe** | Add **both** TLS-layer / error-log / Prometheus handshake-failure counters (`ssl_handshake_errors`, TCP resets, timeouts) **and** HTTP access-log negotiated-group snippets (`09-rehearsal.md §6`). *(HTTP access logs alone are blind to pre-HTTP TLS drops and middlebox blackholes!)* | **Zero cryptographic change.** Handshakes, certs, and key exchange remain identical. | 1. Syntax test passes and service reloads cleanly.<br>2. Non-null telemetry emitted for ≥ 99% of sampled handshakes where the stack exposes group names (note `09 §6.3`: stock Apache `mod_ssl` requires passive pcap/edge metrics).<br>3. Observed ≥ 1 full business cycle (min **7 days**; **30 days** if monthly batch/partner jobs exist) covering every known client class.<br>4. Baseline recorded: `% hybrid-capable`, `% TLS 1.3`, `% TLS 1.2`, `% TLS 1.2 RSA-only`, `% pre-HTTP handshake failures/resets`.<br>5. Logging overhead stays within error/latency budget (≤ +1% errors, p95 ≤ +5 ms). | Apply `back.patch`, reload. |
| **2. Allow hybrid** | Enable `X25519MLKEM768` (or `SecP384r1MLKEM1024` for 10+ year / CNSA-like profiles) **alongside** classical groups. Classical fallback stays open. | Legacy TLS 1.2 / classical TLS 1.3 clients continue connecting. Certs unchanged (unless separate PKI step). | 1. Forward + rollback rehearsals pass (`go` / `go with conditions`).<br>2. Config syntax verified before reload; `lockshift prove --expect post` confirms hybrid accepted for `modern-hybrid` AND classical for `modern-classical`.<br>3. Canary rings complete (`1% → 10% → 50% → 100%`, min **7–14 days** at 100%).<br>4. Handshake failure rate stays within **per-client-class / per-ASN / per-partner** error budget (not merely a global `+0.1%`, which hides a 100% outage of a `0.05%` B2B partner!). Zero confirmed middlebox blackhole drops.<br>5. Latency p95 and heap/memory stay within `rehearse --speed` budget.<br>6. Telemetry shows `> 0%` real hybrid handshakes where modern clients exist (if 0%, investigate proxy/CDN stripping before advancing). | Apply `back.patch`, reload, run `lockshift prove <step-id> --expect pre`. |
| **3. Prefer hybrid** | Configure **tiered server preference** so clients offering both hybrid and classical (even sending only a classical share!) upgrade to hybrid via HelloRetryRequest (HRR). **Trap:** Flat `:` (`X25519MLKEM768:X25519`) in OpenSSL 3.5+/4.1.1 does **not** force hybrid over a client's X25519 share (`lab/results/openssl-4.1.1-hrr-wire.txt`); use verified tiered `/` syntax per `08-recipes.md`. | Classical fallback stays open in a lower preference tier for classical-only clients. | 1. Rehearsal (`--stage prefer`) verifies `hrr` upgrades to hybrid (flat `:` is **`stop`** at Stage 3!), `modern-hybrid` passes without HRR, and `modern-classical` / `tls12-ecdhe` still pass.<br>2. Canary rings complete (min **14–30 days** at 100%, covering roaming/mobile and partner APIs).<br>3. Telemetry shows ≥ **95%** (or profile target) of *hybrid-capable* clients complete hybrid negotiation (including HRR paths).<br>4. HRR round-trip overhead meets latency SLO; per-partner / per-client-class abort rate delta within error budget.<br>5. Zero unresolved customer tickets tied to ClientHello fragmentation or middlebox drops. | Apply `back.patch` (returns to Stage 2), reload, verify HRR no longer forced. |
| **4. Disable classical** *(optional; normally deferred for public web)* | Remove classical-only groups (and/or TLS 1.2) so **only** approved hybrid/PQ groups remain. **Triggers `IRR-DISABLE-CLASSICAL` warning (§6).** | Symmetric ciphers ≥ 128-bit and SHA-256+ remain untouched unless profile mandates higher (`01 §2`). | 1. **Profile justification:** Selected profile requires disabling classical OR security lead records written justification.<br>2. **Telemetry proof:** Full cycle (min **30 days**), with allowlisted internal healthchecks/scanners excluded from the denominator: unapproved classical-only traffic is **0.00%** — OR every remaining client is identified, migrated, or covered by an approver-signed exception.<br>3. **Typed irreversible confirmation** + approver sign-off (§6).<br>4. Rehearsal confirms expected refusal for `modern-classical` / `tls12-ecdhe` AND clean pass for `modern-hybrid` / `hrr`.<br>5. Heightened alerts (48 h) + 7 d steady state with zero unexpected outages. | **Fast emergency rollback:** apply `back.patch`, reload immediately, log rollback incident in evidence. |

> **Honest note on Stage 4.** For public-facing internet services in 2026,
> Stage 4 is normally deferred. Staying at Stage 3 protects capable clients
> against read-later collection while avoiding unnecessary outages.

### 3.2 Adapting the four stages to non-TLS domains

| Domain | Stage 1 (Observe) | Stage 2 (Allow) | Stage 3 (Prefer) | Stage 4 (Disable classical) |
|---|---|---|---|---|
| **SSH** | Log client KEX algorithms | Add `mlkem768x25519-sha256` alongside classical (keep P-256/P-384/P-521 until audited!) | Prepend hybrid KEX (`^mlkem768x25519-sha256` — note `^` prepends, `+` appends) | Remove classical KEX after client audit |
| **Data at rest / DEKs** | Inventory key sizes, wrap formats, schema limits | Deploy **dual-read** + additive widened DB columns (§5) | Switch writers to **write-new** + run re-wrap job | Retire old wrap format only after 100% verified + retention expires |
| **Tokens (JWT/cookies)** | Measure header/cookie sizes & proxy response buffers | Publish new verification key in JWKS (**dual-verify**) | Sign new tokens with new alg (or shorten TTL / server session) | Remove old key after max TTL + clock skew |
| **PKI / signatures** | Inventory roots, pinning, P-256 CA chains | Stage parallel target chain (P-384/RSA-3072 public; ML-DSA private) | Cut new subscribers/leaf certs to target chain | Retire old CA only after trust-store & pin audit |

---

## 4. Rollback rehearsal protocol (`lockshift back`)

"There is a `back.patch`" is not proof that rollback works. A config can fail
to reload, leave stray overrides, or subtly change negotiated groups after
rollback.

### 4.1 Pre-change rollback rehearsal (mandatory gate for `company`)

`lockshift rehearse` and `lockshift back --rehearse` are **non-mutating** on your
checked-out working tree (Lockshift stages configs in a loopback temp directory; if
you want to test `lockshift apply` + `lockshift back` against a real repo tree
yourself, use `git worktree add /tmp/lockshift-wt HEAD` and remove it with
`git worktree remove /tmp/lockshift-wt`).

1. **Pre-change baseline (automatic in `lockshift rehearse`):** Runs the client
   matrix (`09-rehearsal.md`: `modern-hybrid`, `modern-classical`, `hrr`,
   `tls12-ecdhe`, `tls12-rsa`, `cnsa-hybrid`, `cnsa-pure`, etc.) against today's
   config and records agreed group, TLS version, cert type, bytes, alert codes,
   and pre-change target SHA-256s.
2. **Forward rehearsal (`lockshift rehearse <step-id> --stage <n>`):** Applies
   `forward.patch` in memory/temp loopback copy, validates syntax (Apache 2.4.66
   and HAProxy 3.2.9 refuse to start on unknown group names; PostgreSQL 18
   refuses reload silently while `SHOW ssl_groups` lies — see
   `lab/results/postgres-18.7.txt`), and verifies `go` / `go with conditions`.
3. **Rollback rehearsal (`lockshift back <step-id> --rehearse`):** Applies
   `back.patch` over the forward copy, asserts **byte-identical** restoration of
   all target files, and re-runs the exact same client matrix.
4. **Exact equivalence check:** Assert every client's pass/fail status, agreed
   TLS version/group, certificate chain type, and alert codes match the
   pre-change baseline (`restored_match: true`).
5. **Record proof:** Save `.lockshift/rehearsals/<step-id>-back.json` and append a
   `rehearsal` event (`phase: rollback`, `restored_match: true`) to
   `.lockshift/evidence.jsonl`.

### 4.2 Operational rollback triggers & steps

Trigger `lockshift back <step-id>` immediately when any occurs after a rollout:
- Per-partner / per-client-class handshake error rate exceeds budget.
- Client timeout / middlebox drop cluster appears (large `ClientHello`).
- Config syntax test or graceful reload fails.
- Browser/OS trust rejection appears on any certificate chain.
- Latency/CPU/heap exceeds SLO budget.

Procedure:
1. Run `lockshift back <step-id>` (preview first or use interactive prompt;
   verifies clean tree + target file states).
2. Execute any listed `external_rollback_actions[]` (§4.3).
3. Run the daemon's native syntax test (`nginx -t`, `apachectl configtest`,
   `haproxy -c`, `sshd -t`, `postfix check`), then reload/restart.
4. Run `lockshift prove <step-id> --expect pre` to verify the live confirmed
   endpoint matches the pre-change baseline. **Status cannot read
   `fully-restored` until `prove --expect pre` passes.**
5. Log rollback reason and outcome in `.lockshift/evidence.jsonl` (§7.5).

### 4.3 Non-repo operational rollback (`external_rollback_actions[]`)

`lockshift back <step-id>` reverts **repository files** only. For any recipe that
also alters out-of-band runtime, cloud, or database state, patch `README.md` and
`lockshift back` output MUST display an `external_rollback_actions[]` checklist:

| External state | What `back.patch` CANNOT undo automatically | Required rollback check |
|---|---|---|
| PostgreSQL `ALTER SYSTEM` | Writes `postgresql.auto.conf`, shadowing `postgresql.conf` | `ALTER SYSTEM RESET ssl_groups; SELECT pg_reload_conf();` + check server logs + live probe |
| Windows Schannel / GPO | Local `Enable-TlsEccCurve` registry state & AD GPO override | `Disable-TlsEccCurve -Name X25519_MLKEM768` (or GPO rollback) + service restart/reboot |
| `ssh-keygen` host/user keys | Newly generated key files, `authorized_keys`, `known_hosts` | Restore prior `HostKey` paths, retire new key if unused, verify `known_hosts` |
| `cert-manager` Certificates | Reverting YAML (`size: 384`) does **not** re-issue existing Secrets | Manually trigger re-issuance if reverting key type; verify live served cert |
| Redis runtime `CONFIG SET` | In-memory setting / Sentinel failover state | Re-apply prior `CONFIG SET` or reload clean config |
| Terraform / KMS aliases | Live cloud resource/alias state | Run `terraform apply` on reverted plan (never destroy active old KMS key!) |
| Active Phase C re-wrap workers | Background worker still writing new-format DEKs | **Stop and drain** workers *before* rolling back writer config |

---

## 5. Data-format and storage migration compatibility

Stored ciphertexts, signatures, keys, and tokens outlive a single deploy. Never
flip readers and writers at the same time. Use **Expand → Dual-Read/Write-New →
Backfill/Re-wrap → Contract**:

### 5.1 Dual-read / write-new rule

1. **Envelope versioning.** Every stored record carries an explicit format tag
   (`v`, `alg`, `kid`), never inferred purely from byte length.
2. **Phase A — Expand & dual-read.** Upgrade **all** readers/verifiers first to
   accept both legacy and new hybrid/PQ formats. Writers still emit legacy.
3. **Phase B — Write-new.** Only after 100% of active readers (batch jobs, DR
   replicas, rollback builds) support the new format, enable writing it.
4. **Phase C — Backfill / re-wrap.** Migrate historical records via idempotent,
   resumable background jobs (§5.3).
5. **Phase D — Contract (delayed).** Remove legacy read code and old keys only
   after zero legacy rows remain, backups/retention expire, and rollback safety
   is no longer needed.

| Current state | Safe to roll back writer? | Safe to roll back reader? |
|---|---|---|
| Phase A (dual-read, write-old) | Yes | Yes |
| Phase B (dual-read, write-new) | Yes (readers understand old + new) | **NO** — breaks reads of newly written rows! |
| Phase C (re-wrap in progress) | Yes (drain workers first; keep old KEK active) | **NO** — new wrapped DEKs exist |
| Phase D (contracted, old deleted) | **NO — irreversible** (§6) | **NO — irreversible** |

### 5.2 Database schema changes: widen before write

Post-quantum keys, signatures, certificates, and wrapped keys are much larger
than classical equivalents (full table in `02-standards-algorithms.md`).
Minimal lab-measured leaf DER certificate sizes from canonical
`lab/results/sizes-openssl-4.1.1.txt` (one name, no SCTs/OCSP; real certs are
larger):
- `P-256 = 427 B`, `RSA-2048 = 824 B`, `ML-DSA-44 = 4,024 B`,
  `ML-DSA-65 = 5,553 B`, `ML-DSA-87 = 7,511 B`
*(Note: `HANDOVER.md §5.1` measured slightly different Subject/SAN lengths:
+18–22 B larger.)*

Rules for schema migrations (`09-rehearsal.md §2`):
- **Additive nullable columns first.** Prefer `wrapped_dek_v2`, `sig_v2`, and
  nullable `wrap_alg` (no fabricated `DEFAULT 'rsa-oaep-256'` falsely
  stamping unknown legacy rows!) over mutating existing columns in place.
- **Pair every `up` migration with `down` SQL**, documenting Phase B/C rollback
  limits.
- **Never shrink or drop columns** inside a forward crypto patch; removal is a
  separate Phase D step marked `IRREVERSIBLE` (§6).
- **Check indexes & constraints.** Unique/B-tree indexes on raw signatures or
  certs can exceed DB page/key limits; index public-key/object SHA-256
  fingerprints instead (never hash private keys!).

### 5.3 Re-wrap jobs for data at rest (envelope encryption)

- **Re-wrap the DEK, not the payload** whenever envelope encryption is used
  (AES-128 is not a quantum finding per `01 §2`).
- **Idempotency & resumability:** Checkpoint by `(table/bucket, key_id)`.
- **Verify before swap:** Decapsulate/unwrap the new envelope in memory and
  confirm it recovers the identical payload/test-MAC before committing. Keep old
  KEK decryptable during the rollback window.
- **Rate limits & dry run:** Support `--batch-size`, `--rate-limit`, and
  `--dry-run`.
- **Honest limit:** Re-wrapping protects future access only; already-copied
  ciphertexts remain exposed (`01 §3`).

### 5.4 Tokens, cookies, HTTP headers, and caches

- **Overlap window:** Publish the new signing public key (e.g., JWKS) for at
  least `max(token TTL) + clock skew` before signing new tokens with it, and
  keep verifying old keys until old tokens expire.
- **Size budgets (`09-rehearsal.md §2`):** Check the 4,096 B per-cookie limit,
  total `Cookie:` header sum, **request** header buffers
  (`large_client_header_buffers`, `LimitRequestFieldSize`,
  `--max-http-header-size`, `tune.bufsize`), **and response** header buffers
  (`proxy_buffer_size`, `fastcgi_buffer_size`, `grpc_buffer_size`, Envoy
  `max_response_headers_kb` — avoiding `502 Bad Gateway` on `Set-Cookie`).
  Offer opaque server-side sessions or short TTLs where signatures exceed limits.
- **Caches & queues:** Namespace cached objects by format version.

---

## 6. Irreversible-step warnings

Some actions cannot be undone by `back.patch`. Whenever a step triggers any
condition below, Lockshift MUST:
1. Mark the step `irreversible: true` (with `irreversible_reason` code).
2. Print a high-contrast `IRREVERSIBLE` warning in `README.md`, `lockshift plan`,
   `lockshift apply --dry-run`, `lockshift apply`, and the dashboard.
3. Require **typed confirmation** interactively (typing the exact step ID +
   consequence token — **never bare `y`, and `--yes` NEVER satisfies or
   bypasses `irreversible: true` confirmation!**). Non-interactive/CI runs
   refuse unless `--confirm-irreversible <token>` AND (for `company`) approver
   sign-off are present.
4. Record warning acceptance verbatim in `.lockshift/evidence.jsonl`.

| Code | Irreversible action | What cannot be undone | Required warning & safeguard |
|---|---|---|---|
| `IRR-RECORDED-TRAFFIC` | Enabling hybrid TLS or re-wrapping previously encrypted data | Past recorded traffic or copied ciphertexts cannot be retroactively protected. | Printed on every `read-later` step. |
| `IRR-KEY-DESTRUCTION` | Deleting old private keys, KEKs, or HSM slots | Permanently loses ability to decrypt old archives or verify old signatures. | Require verified zero-dependent-records check + grace period. |
| `IRR-PUBLIC-CA-REVOKE` | Revoking a public/trusted CA, intermediate, or leaf cert | Revocation cannot be undone; CRL/OCSP clients and pins fail immediately. | Require live replacement-chain verification first. |
| `IRR-STATEFUL-SIG-STATE` | Restoring snapshots, cloning, or losing state on **LMS / XMSS** (SP 800-208) firmware signing keys | **Reusing a one-time signature index breaks key security catastrophically** (never restore an old VM/disk/HSM snapshot of a stateful signing key!). | Loud warning; state lives strictly in hardware/monotone counters outside patches. |
| `IRR-DISABLE-CLASSICAL` | Stage 4: removing classical fallback (or TLS 1.2) | Immediately cuts off legacy clients/partners/middleboxes; outages cannot be erased even after rollback. | Require Stage 4 telemetry proof + approver sign-off + tested emergency `back.patch`. |
| `IRR-SCHEMA-CONTRACT` | Dropping old DB columns / removing legacy readers (Phase D) | Destroys rollback compatibility for older code and unmigrated replicas. | Separate step; verify zero legacy rows + confirmed backup retention. |
| `IRR-PUBLIC-LEAK` | Committing unredacted `.lockshift/` weak-spot inventory to a public repo | Indexed/scraped locations cannot be un-published even if deleted later. | Pre-write warning in `community` mode; recommend redacted `STATUS.md`. |

---

## 7. Recovery protocol for half-applied and interrupted changes

> **How crash recovery works (plain English):**
> Before changing a single file, Lockshift takes a lock and writes a crash-proof
> log (*write-ahead journal*) of what it is about to do. If the process is
> killed or disk fills up halfway, `lockshift back <step-id> --recover` is safe to
> re-run as many times as needed (*idempotent*) — it skips files already restored,
> fixes half-swapped files, and refuses to overwrite files you edited manually.

### 7.1 Lockfile, write-ahead journal, and atomic swap

Runtime state lives under `.lockshift/state/` (git-ignored; accessed strictly via
`.lockshift/` `os.Root` handle per §1.2):

```text
.lockshift/state/
  apply.lock          # OS advisory lock (flock/LockFileEx) + metadata JSON
  needs-recovery      # persistent sentinel created on dirty-partial; blocks new applies
  journal.jsonl       # fsynced write-ahead log for the active operation
  backups/<step-id>/  # pre-change byte snapshots (non-secret targets only)
```

Before modifying the first target file, `lockshift apply` (or `lockshift back`):
1. Acquires OS advisory lock (`flock(2)` / `LockFileEx`, auto-released on
   process death) on `.lockshift/state/apply.lock` and writes metadata
   `(pid, proc_start_time, boot_id, hostname, nonce, command, step_id, started_at)`
   — preventing Linux PID-reuse and container PID-collision deadlocks.
2. Refuses to start if `.lockshift/state/needs-recovery` exists (must run
   `lockshift back <step-id> --recover` first).
3. Pre-checks in memory before touching disk: every target's `pre-hash`,
   `os.Root` handle, hardlink (`nlink == 1`), denylist, embedded-secret scan,
   **bind-mount / `EBUSY` check**, free inodes, and **free space ≥ `3×` total
   patched bytes + 1 MiB buffer**.
4. Appends and `fsync`s `journal.jsonl` at each transition: `intent` →
   `backup-written` → `file-staged` → `file-swapped` → `evidence-appended` →
   `completed` | `auto-rolling-back` | `rolled-back` | `dirty-partial`.
5. **Atomic per-file swap** through the pinned `os.Root` directory handle:
   - Write temp file named `.lockshift-tmp-<random>.tmp` (warn against daemon
     configs using bare `include *;` globs!).
   - Preserve mode bits, `uid:gid` ownership (`fchown` when permitted), POSIX
     ACLs, xattrs, and SELinux context (`restorecon` / xattr copy) so daemons
     like PostgreSQL/nginx never lose read access after a root-run swap.
   - `fsync` temp file, `renameat` over target, `fsync` parent directory.
   *(Note: multi-file swaps still have a tiny inter-file window; reload daemons
   only after `completed`.)*

### 7.2 Partial patch failure (automatic rollback)

If swapping file `k` fails after files `1..k-1` were already swapped:
1. Stop immediately; do not attempt files `k+1..n`.
2. Reverse-restore files `k-1..1` from verified backups/pre-images; assert
   each SHA-256 matches `pre-hash`.
3. If **all** files return to exact `pre-hash`:
   - Mark journal `rolled-back`, log `apply-failed` (`auto_rolled_back: true`)
     in `.lockshift/evidence.jsonl`, exit **`1`**.
4. If **any** file fails to restore:
   - Mark journal `dirty-partial`, write the persistent
     `.lockshift/state/needs-recovery` sentinel (blocking every future
     `lockshift apply` until recovered!), keep `journal.jsonl` and backups intact,
     log `recovery-required` in `.lockshift/evidence.jsonl`.
   - Print loud banner: **`NEEDS-RECOVERY: working tree is partially modified — do NOT retry blindly; run lockshift back <step-id> --recover`**.
   - Exit **`3`** (partial error; see §8).

### 7.3 Idempotent rollback and forward resume (`--recover` / `--resume`)

- **`lockshift back <step-id> --recover`** (safe to re-run repeatedly):
  1. Verifies lock ownership using `(flock, boot_id, proc_start_time, hostname)`.
  2. Classifies every target file in `journal.jsonl`:
     - **`pre-state`:** already restored → **skip**.
     - **`post-state`:** cleanly at forward target → **restore** to `pre-state`.
     - **`unknown-diverged`:** matches neither hash (manual edit or mid-write
       damage) → **refuse to overwrite**; print sanitized diff vs both states
       and exit `3` until resolved manually (no silent `--force` clobber).
  3. Once all files match `pre-state`, verify clean tree (§2.2), remove
     `needs-recovery`, mark journal `rolled-back`, revert step state in
     `plan.yaml`, log `rolled-back` in `.lockshift/evidence.jsonl`, exit **`0`**.
- **`lockshift back <step-id> --resume`** (forward-completion recovery):
  - When a crash occurred **after** all target files reached `post-state` (e.g.,
    between `file-swapped` and `evidence-appended`), `--resume` completes the
    missing `evidence.jsonl` / `plan.yaml` update cleanly without forcing an
    unnecessary rollback, removes `needs-recovery`, and exits **`0`**.

### 7.4 Interrupted config reload (service-side)

Run native syntax checks **before** reloading (`nginx -t`,
`apachectl configtest`, `haproxy -c`, `sshd -t`, `postfix check`). If the check
fails, leave the running process untouched, run `lockshift back <step-id>`, and
record the failure in evidence.

### 7.5 Evidence logging of failed and rolled-back attempts

`.lockshift/evidence.jsonl` is **append-only** (`11-organisation.md`). Failed
applies, partial failures, overrides, and rollbacks MUST be recorded — never
erased:

| Canonical event type (`11 §4.1`) | When recorded | Key `facts` fields (NO private keys or secret hashes) |
|---|---|---|
| `apply-failed` | Patch failed before completing; cleanly auto-rolled back | `step_id`, `patch_sha256`, `stage`, `failed_file`, `error_code`, `auto_rolled_back: true` |
| `recovery-required` | Partial failure left `dirty-partial` / `unknown-diverged` | `step_id`, `journal_id`, `file_states{path: pre\|post\|unknown-diverged}`, `error_code` |
| `rollback-started` | Operator initiated `lockshift back` or recovery | `step_id`, `reason`, `mode` (`normal` \| `recover` \| `resume` \| `emergency`), `trigger` |
| `rolled-back` | All target files restored to `pre-state` | `step_id`, `restored_match: true`, `tree_clean: true`, `rehearsal_back_id?` |
| `override` | Approver bypassed gate (`gate_bypassed`: `rehearsal` \| `rollback-rehearsal` \| `stop-verdict`) | `step_id`, `gate_bypassed`, `approver`, `second_approver?`, `reason` |

---

## 8. Canonical CLI quick reference (matches `12-interface.md`)

Exit codes across Lockshift: **`0`** ok · **`1`** finding or gate failure ·
**`2`** usage error or dirty-tree precondition · **`3`** incomplete scan or
partial error *(never retry blindly when `NEEDS-RECOVERY` sentinel is printed)*.

| Command | Purpose | Exit codes |
|---|---|---|
| `lockshift fix <step-id> [--stage observe\|allow\|prefer\|disable]` | Generate deterministic `forward.patch`, `back.patch`, `README.md` | `0` ok, `1` blocked/symmetry fail, `2` usage, `3` incomplete inputs |
| `lockshift rehearse <step-id> [--stage …] [--speed] [--config <path>]` | Non-mutating loopback handshake + budget rehearsal (captures pre baseline) | `0` go/conditions, `1` stop verdict, `2` usage, `3` incomplete matrix |
| `lockshift apply <step-id> [--dry-run] [--yes] [--confirm-irreversible <token>]` | Dry-run or apply patch inside repo root with lockfile, journal, atomic swaps | `0` applied/ready, `1` gate/conflict/auto-rolled-back, `2` usage/dirty tree, `3` `dirty-partial` (`NEEDS-RECOVERY`) |
| `lockshift back <step-id> [--rehearse] [--recover] [--resume] [--yes]` | Roll back, rehearse rollback, idempotently recover, or resume post-swap | `0` restored/matched, `1` blocked/mismatch, `2` usage/dirty tree, `3` partial/`unknown-diverged` |
| `lockshift prove <step-id> [--expect pre\|post]` | Verify live/scanned state against expected baseline or post-change target | `0` proved, `1` mismatch, `2` usage, `3` incomplete check |
| `lockshift doctor` | Report `needs-recovery` sentinels, locks, pending journals, tool versions | `0` healthy, `1` issues found, `2` usage |

---

## 9. Test obligations (`14-test-plan.md`)

- **Determinism & symmetry:** repeated `lockshift fix` byte-identical;
  `apply(forward.patch)` + `apply(back.patch)` restores exact bytes, LF/CRLF,
  mode bits, and metadata.
- **Hostile repo / scope / secret tests:** `..` traversal, symlink outside root,
  `.lockshift/` symlinked subdirs, slug traversal (`step.id: "../..."`), hardlink
  (`nlink > 1`), `filter.<name>.clean` / `.gitattributes` / `core.fsmonitor`
  injection, embedded-secret configs (`wg0.conf`, `.ovpn`, K8s `Secret`, JWK
  `priv`), binary/mode-`120000` smuggling, ANSI/C1/OSC-52/bidi diff spoofing —
  all rejected with zero side effects.
- **Rollback rehearsal:** deliberately broken config triggers `stop` /
  `restored_match: false`; valid rollback restores exact pre-change verdict.
- **Crash recovery:** simulated failure after file `k` of `n` auto-rolls back;
  unrecoverable crash writes `needs-recovery` sentinel, blocks new `apply`, and
  recovers idempotently via `lockshift back <step-id> --recover` (or completes via
  `--resume`); `unknown-diverged` files are never silently clobbered.
- **Evidence integrity:** failed, rolled-back, overridden, and recovered
  attempts append properly to `evidence.jsonl` and pass `lockshift evidence verify`.
- **Irreversible confirmation:** `--yes` alone never bypasses typed
  confirmation or `--confirm-irreversible <token>`.
- **CLI doc-sync lint:** CI verifies every command/flag shown in `04`, `08`,
  `09`, and `10` matches `12-interface.md` verbatim.
