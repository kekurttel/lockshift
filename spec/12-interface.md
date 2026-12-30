# Interface (CLI and local dashboard)

This chapter is the **single source of truth** for Lockshift's CLI grammar, flags, exit codes, and loopback dashboard (`lockshift serve`). All examples in `04`, `08`, `09`, and `10` MUST conform verbatim to this contract. Both interfaces support **English (`en`) and Turkish (`tr`)**, honour `NO_COLOR`, apply a centralized terminal/HTML sanitizer, and never expose private key material.

## 1. Exit codes (canonical across CLI and CI; aligned with #36)

| Code | Meaning | Notes |
|---|---|---|
| `0` | Success / no findings over the gate | Returned only when coverage is **complete** (`files_parsed > 0 \|\| hosts_probed > 0`) |
| `1` | Findings over the gate / CI policy failure / rehearsal `stop` / verification failure | Includes expired exceptions, `evidence verify` tamper/fork, failed `apply` cleanly auto-rolled back (`apply-failed`), failed `back` |
| `2` | Usage, configuration, schema, or dirty-tree precondition error | Unknown flag, unsupported future schema, invalid slug, dirty working tree on `apply`, invalid `$XDG_CONFIG_HOME` |
| `3` | Incomplete scan/probe or partial error | `parse-error`, `timeout`, `internal-error`, `unreadable`, owned in-scope `unconfirmed`/`unreachable`, empty scope, or `dirty-partial` / `unknown-diverged` recovery state (always accompanied by loud stderr message requiring `lockshift back --recover`). **An incomplete scan never exits `0`.** |

*(Third-party vendor endpoints appear in `not_looked_at` and never trigger exit `3`; `AU-18`.)*

## 2. Global flags

| Flag | Default | Description |
|---|---|---|
| `--lang <en\|tr>` | `$LANG` (`en`) | Output language; Turkish casing (`i → İ`) applies only to UI prose, never IDs/algorithms (`14 §4`) |
| `--workspace <dir>` | auto-detect `.lockshift/` | Explicit workspace root |
| `--system <id[,id...]>` | all | Filter by one or more system IDs |
| `--scope <prod\|all\|test\|...>` | `prod` | Scope filter (`06 §2`, `06 §12`); `prod` hides test/example/vendor from plan |
| `--profile <id[,id...]>` | from `workspace.yaml` | Canonical profile ID(s): `baseline-nist`, `us-cnsa-2`, `us-federal-omb`, `eu-roadmap`, `de-bsi`, `fr-anssi`, `uk-ncsc`, `ca-cccs`, `au-asd`, `sg-csa`, `kr-kpqc`, `jp-cryptrec`, `in-cert-in`, `tr-advisory` |
| `--as-of <YYYY-MM-DD>` | UTC today | Injected evaluation clock for `risk`, `plan`, `report`, and `ci` expiry checks. **Never** overrides wall-clock `time` recorded in `evidence.jsonl` (`AT-22`) |
| `--ignore-xdg` | `false` | Ignore `$XDG_CONFIG_HOME` and use `os.UserHomeDir()` (`AT-03`) |
| `--json` | `false` | Emit deterministic JSON to stdout |
| `--no-color` | auto (TTY) | Disable ANSI colours (also respects `NO_COLOR`) |
| `--quiet` / `--verbose` | normal | Suppress progress / include rule-level detail |

## 3. Verb cheat sheet (quick mental model; `NV-18`)

| Verb | Touches network? | Edits repo files? | Plain-English purpose |
|---|---|---|---|
| `scan` | No | No (writes `.lockshift/inventory.json`) | Find cryptography in code, configs, deps, keys |
| `probe` | **Yes** (confirmed hosts only) | No | Inspect a live TLS/SSH server |
| `fix` | No | No (writes `.lockshift/patches/<step>/`) | **Draft** `forward.patch` + `back.patch` (does NOT edit your code!) |
| `rehearse` | No (loopback only) | No | Test the drafted change + rollback locally |
| `apply` | No | **Yes** (after clean-tree & yes) | Apply the drafted patch safely |
| `prove` | Optional (confirmed host) | No (writes evidence) | Re-verify after applying & reloading |
| `back` | No | **Yes** (restores pre-state) | Roll back or recover a half-applied change |

## 4. Canonical CLI verbs, flags, examples, and errors

### 4.1 `lockshift` (guided default)
No arguments inside a repo: runs `scan`, asks **at most three questions** (identical shared definition with Dashboard §5.1, `NV-10`):
- **Q1 (Who is this for?):** `solo` | `community` | `company`
- **Q2 (Longest time data must stay secret?):** `<2 yr` (`2 yr`) | `2–5 yr` (`5 yr`) | `5–10 yr` (`10 yr`) | `10+ yr` (`15 yr`) | `I don't know` (`10 yr assumed`, conservative; or `critical: 10 / important: 7 / normal: 5` when system tier is set)
- **Q3 (Which profile applies?):** `baseline-nist` (default, NIST IR 8547) | `eu-roadmap` (EU PQC Roadmap, non-binding) | `uk-ncsc` | `us-cnsa-2` | `tr-advisory` (**non-binding advisory only — no official deadline**) | `I don't know` (`baseline-nist`, marked `assumed`)

### 4.2 `lockshift version`
Prints version, commit SHA, rules version, KB checked date (+ >45 d staleness flag), Go version, and static build flag.

### 4.3 `lockshift init`
Flags: `--path <solo|community|company>`, `--profile <id>`, `--name <str>`, `--migrate` (explicitly upgrade N-1 schema with backup). Generates `workspace.id` UUIDv4 in `.lockshift/workspace.yaml`.

### 4.4 `lockshift doctor`
Checks host capabilities without network calls: Go/OpenSSL version (**prefers behavioral `T2` HRR probing** for CVE-2026-2673 and `node -p process.versions.openssl` over raw package version thresholds to respect distro backports, `OP-30`), `~/.config/lockshift/` permissions, stale locks/pending journals, KB age (45-day check), git hook-safety, and optional **witnesses** (a second independent checker such as OpenSSL ≥ 3.5, `NV-16`).

### 4.5 `lockshift scan [path...]`
Flags: `--system <id>`, `--scope <prod|all|...>`, `--exclude <glob>` (repeatable), `--timeout <dur>` (default `10m`), `--os-stores` (opt-in read of `/etc/ssl`, `/etc/ssh`; keychains never — **no valueless `--system` alias**, `AT-23`, `OP-33`), `--repo <id>`, `--no-cache`.

```text
$ lockshift scan --exclude "legacy/vendor/**" --timeout 2m
Scanning . (rules 2026.12.1, kb 2026-12-26)...
  code/go      412 parsed  (0 skipped)
  code/python   88 parsed  (1 skipped: parse-error)
  config        14 parsed  (0 skipped)
  keys           3 parsed  (0 skipped; private bytes never read)
Not covered: 14 archives not unpacked, 1 excluded glob (legacy/vendor/**)
Incomplete: 1 parse-error in legacy/a.py (line 88) — exit 3
```

### 4.6 `lockshift probe [--host <addr:port>] [--starttls <proto>] [--list-unconfirmed]`
Flags: `--host <addr:port>`, `--starttls <proto>`, `--confirm` (save local per-user confirmation to `~/.config/lockshift/confirmations.json`), `--list-confirmed`, `--list-unconfirmed`, `--revoke <addr:port>`, `--allow-private` (explicit opt-in required in `confirmations.json` for internal/staging IPs like `10.x.x.x` or `localhost`, `NV-16`), `--timeout <dur>` (default `60s`/host), `--with-certs`, `--sni <name>`, `--protocol <tls|ssh|...>`.
- Enforces validated `$XDG_CONFIG_HOME`, `O_NOFOLLOW`, `0600`, numeric `os_uid`, canonical address+SNI, `.Unmap()` full special-IP blocklist, and resolve-once pinned IP dialing (`AT-03`, `AT-05`).
- Error: `error: host api.example.com:443 is not confirmed by local user "alice" (uid 1000) for this workspace (0 packets sent). Run: lockshift probe --host api.example.com:443 --confirm`

### 4.7 `lockshift import <file>`
Flags: `--format <cdx|spdx|sarif|aws-kms|k8s|vault|keytool|csv>`, `--with-certs` (`k8s`: decode `tls.crt`/`ca.crt` public certs only; `data`/`stringData`/`binaryData`/`last-applied-configuration`/`managedFields` skipped unread, `AT-10`).

### 4.8 `lockshift map`
Flags: `--not-covered`, `--filter <expr>` (e.g. `classical=broken`), `--group-by <field>` (e.g. `system,owner`), `--format <table|tree|dot|json>`, `--system <id>`, `--scope <...>`, `--conflicts`.

### 4.9 `lockshift risk`
Flags: `--lane <name>`, `--band <now|next|later|watch>`, `--profile <id>`, `--explain-order`. Never prints a blended magic score. Shows KB freshness banner if > 45 days old.

### 4.10 `lockshift plan`
Flags: `--wave <n>`, `--owner <name>`, `--format <table|yaml|md|md-issues>`, `--refresh`.

### 4.11 `lockshift fix <step-id>`
Flags: `--stage <observe|allow|prefer|disable>`, `--output <dir>` (default `.lockshift/patches/<step>/`; `O_NOFOLLOW` checked, `AT-04`), `--dry-run`, `--issue-draft`. Generates `forward.patch`, `back.patch`, and `README.md`. **Always run `fix` → `rehearse` → `apply` → reload → `prove`** (`NV-05`, #36).

### 4.12 `lockshift rehearse <step-id>`
Flags: `--stage <observe|allow|prefer|disable>`, `--speed`, `--config <path>` (optional override for dry-run target), `--clients <all|core|cnsa-hybrid|cnsa-pure|...>`, `--split-hello`, `--no-middlebox`, `--mss <bytes>` (default `1460`), `--timeout <dur>`, `--with-certs`. *(NO `--recipe`, `--phase`, `--repo`, or `--schema` flags — #36.)*

```text
$ lockshift rehearse step-nginx-hybrid --stage allow --speed
Verdict: go with conditions
  modern-hybrid      TLSv1.3  X25519MLKEM768 (4588)  ok         HRR=no   CH=1395B  RTT=1 (measured)
  hrr-x25519-only    TLSv1.3  X25519 (29)            ok         HRR=no   CH=215B   RTT=1 (measured)
    condition: flat ':' list lets X25519-only clients stay classical; use tiered '/' before --stage prefer.
  cnsa-hybrid        TLSv1.3  SecP384r1MLKEM1024     fail       alert 40 (not in active profile)
  cnsa-pure          TLSv1.3  MLKEM1024 (514)        fail       alert 40 (not in active profile)
  mlkem512-neg       TLSv1.3  —                      policy-pass (rejected)
  iw10 extra RTT     0 (computed, not measured — IW10=14600B)
  rollback verified: yes (back.patch restores classical-only baseline)
```

### 4.13 `lockshift apply <step-id>` / `lockshift back <step-id>`
- `lockshift apply <step-id>`: `--dry-run`, `--yes` (**never** bypasses `--confirm-irreversible` for `irreversible: true` steps, `AT-26`), `--confirm-irreversible <token>`, `--override-reason <text>`. Clean git working tree mandatory (NO `--no-git`, `--strict-clean`).
  - Exit codes: `0` applied; `1` failed & cleanly auto-rolled back (`apply-failed`) or gate blocked; `2` usage/dirty-tree precondition (`error: working tree is dirty — commit or stash before lockshift apply (exit 2)`); `3` `dirty-partial` (`recovery-required` — loud stderr prompt to run `lockshift back <step-id> --recover`).
- `lockshift back <step-id>`: `--rehearse` (verify restored baseline verdict), `--recover` (idempotent crash/journal recovery), `--resume` (forward-complete post-swap crash, `OP-18`), `--yes` (NO `--force`).
- Diff previews pass through the centralized terminal sanitizer (`AT-19`): C0, `DEL`, C1 (`U+0080–U+009F`), DCS/OSC-52/APC, and bidi controls are rendered visibly as `<U+XXXX>`.

### 4.14 `lockshift prove <step-id>`
Flags: `--expect <pre|post>` (default `post`). Re-scans/re-probes affected targets, appends `proof` to `evidence.jsonl`. Exits `1` if target state is not met or `3` if coverage is incomplete.

### 4.15 `lockshift report`
Flags: `--type <management|assessor|status|cbom|sarif|csv>`, `--lang <en|tr>`, `--redacted`, `--out <path>` (creates parent dirs, `O_NOFOLLOW` + atomic rename, `AT-04`), `--format <md|html|json>`, `--cbom-version <1.6|1.7>`, `--cbom-extensions` (**default** — preserves coverage/unknowns/disclaimers per `AU-02`) / `--cbom-strict` (emits companion `<out>.coverage.json`).
- `--type assessor` produces the **Assessor Evidence Package** / **Değerlendirme Kanıt Paketi** (renamed from "Audit Report", `AU-01`) with page-one disclaimer.

### 4.16 `lockshift vendor`
Subcommands: `list`, `draft <vendor-id> [--lang en|tr]`, `record <vendor-id> --summary <text> --evidence <file>`, `add`, `overdue`.

### 4.17 `lockshift evidence` *(Solo: optional — you can ignore this section, `NV-16`)*
Subcommands: `log [--type <t>] [--limit <n>]`, `head`, `verify [--key <pinned-pub>] [--anchor <hash>]`, `merge`, `sign --key <priv-path>`, `keygen --out <dir>`.
- Prints mandatory integrity/order limitation notice (`11 §4.4`, `AU-08`). Exits `1` on tamper/fork/downgrade/invalid dual-sig.

### 4.18 `lockshift ci`
Flags: `--write-baseline`, `--baseline <path>` (default `.lockshift/baseline.json`), `--format <text|json|sarif|github>`, `--fail-on <list>` (comma-separated; default `broken,now,expired,new`), `--require-signed`, `--key <pinned-pub>`, `--min-evidence-head <hash>`.
- Exits `1` on policy/baseline failure; exits **`3`** on incomplete scan/empty scope (`NV-06`).
- `--format github` escapes `%`→`%25`, `\r`→`%0D`, `\n`→`%0A` on messages and `:`→`%3A`, `,`→`%2C` on property values (`AT-14`).
- Flags changes to `scopes:`, `profiles:`, `.lockshiftignore`, `too-large`, `minified`, `generated`, `vendor`, and new `lockshift:ignore` comments (`AT-12`, `AT-23`).

### 4.19 `lockshift explain <id>`
Explains any asset ID, rule ID, algorithm, or RFC/agency advisory with KB source URL, checked date, and provenance tag (`official | standard-derived | lab-measured | secondary | reasoning | unverified`).

### 4.20 `lockshift serve`
Flags: `--port <n>` (default `0`), `--open`, `--token-file <path>` (created `O_CREATE|O_EXCL|O_NOFOLLOW`, mode `0600`; `AT-07`), `--lang <en|tr>`.
- **Single-use launch nonce (`AT-07`):** server exchanges the initial nonce once (invalidating it immediately with `303 See Other` to `/`) for a per-instance session secret held in JS memory (`X-Lockshift-Session` header) or a port-prefixed cookie (`lockshift_<port>_sid`; RFC 6265 cross-port caveat documented!). `--open` avoids passing raw bearer tokens in process `argv` by using a short-lived `0600` local HTML redirect file in a `0700` temp dir.

## 5. Local dashboard (`lockshift serve`)

### 5.1 Wireframes (onboarding + 7 views + Settings)

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ LOCKSHIFT  [workspace: acme]   [EN|TR] [Light|Dark]   [KB: 2026-12-26 ✓]   [?] │
│ Journey: [1 Map ●]──[2 Risk ●]──[3 Plan ○]──[4 Rehearse]──[5 Prove]──[6 Rpt]│
├──────────┬───────────────────────────────────────────────────────────────────┤
│ Overview │  <Active view content>                                            │
│ Map      │                                                                   │
│ Plan     │                                                                   │
│ Vendors  │                                                                   │
│ Evidence │                                                                   │
│ Knowledge│                                                                   │
│ Settings │  (profile, regions, language, theme — NV-16)                      │
└──────────┴───────────────────────────────────────────────────────────────────┘
```

**Onboarding (max 3 questions — exact parity with CLI §4.1, `NV-10`):**
```text
┌─ Welcome to Lockshift (3 quick questions) ─────────────────────────────────────┐
│ 1. Who is this for?       ( ) Solo dev   ( ) Open source   ( ) Company      │
│ 2. Longest secret data?   ( ) <2 yr  ( ) 2-5 yr  ( ) 5-10 yr  ( ) 10+ yr    │
│                           ( ) I don't know (conservative assumed default)   │
│ 3. Which profile applies? ( ) baseline-nist (default)  ( ) eu-roadmap       │
│                           ( ) uk-ncsc  ( ) us-cnsa-2                        │
│                           ( ) tr-advisory (non-binding advisory only)       │
│                           ( ) I don't know (baseline-nist, assumed)         │
│                           [Save & show my top 3 steps]                      │
└─────────────────────────────────────────────────────────────────────────────┘
```

- **Overview:** Journey bar, KB freshness & coverage banners, two clocks + fixed dates card, next 3 steps with exact CLI commands, `not covered` summary.
- **Map:** Graph + filterable table using clear unabbreviated labels (`transport-kex`, `off-explicit`, `classical: warned`) — graph built strictly via DOM APIs (`createElementNS` + `textContent`, never `innerHTML`; `AT-17`).
- **Plan:** Waves on a time axis with OS/browser and profile dates.
- **Step detail:** Mosca math in words, read-only patch tab, rehearsal verdict (`IW10 extra RTT: 0 (computed, not measured)`), way back, proof, note that patches cannot be applied from browser.
- **Vendors / Evidence / Knowledge / Settings:** Full questionnaire EN/TR drawer, evidence stream (head hash, dual-sig status, fork banner), searchable KB glossary with provenance badges, and workspace preferences.

### 5.2 Empty, loading, and error states

| State | Required UI presentation |
|---|---|
| **Empty (0 findings)** | Never says "You are safe!" Shows: *"0 findings in scanned files. Coverage: X parsed, Y not looked at."* + link to gaps & host confirmation guide |
| **Filtered empty** | *"No assets match current filter."* + `[Clear filters]` button |
| **Loading (> 150 ms)** | Skeleton rows + `aria-busy="true"` + progress count |
| **Incomplete scan** | Persistent warning banner listing `parse-error` / `timeout` / `unconfirmed` counts |
| **Stale KB (> 45 d)** | Persistent top banner with age in days and NIST/ECC warning |
| **409 Conflict / 428 Precondition Required** | Inline alert showing conflicting fields + `[Reload latest]` and `[Re-apply my edit]` |
| **401 Token expired** | Neutral prompt to re-open the URL printed by `lockshift serve` |
| **Read/parse error** | Error boundary with sanitised error code and copyable CLI command |

### 5.3 Optimistic locking (HTTP `409` / `428`) & cross-process lock (`AT-08`)

Every mutable endpoint (`PATCH /api/steps/:id`, `POST /api/exceptions`, `PATCH /api/vendors/:id`, `PATCH /api/assets/:id/use`) requires a monotonic revision `version` via **`If-Match: "<version>"`** or JSON **`"expected_version"`**:
- **Missing both → HTTP `428 Precondition Required`** (never silently overwrites!).
- **Stale version → HTTP `409 Conflict`** with `{ error, message, your_version, current_version, changed_fields, current }`.
- Server and CLI share a cross-process advisory lockfile (`.lockshift/state/workspace.lock` via `flock`/`LockFileEx`) plus atomic temp-rename for all writes.

### 5.4 Accessibility (WCAG 2.2 AA) & keyboard navigation

- Contrast ≥ `4.5:1` body / ≥ `3:1` UI; icon + text + colour (never colour alone); reflow at `320 px` and `200%` zoom; `prefers-reduced-motion`; semantic landmarks, `aria-live="polite"` / `"assertive"`, table captions & `<th scope>`; dynamic `lang="en|tr"`.
- Keyboard: `Tab`/`Shift+Tab` (`≥ 2px` `:focus-visible`), skip-to-content, `j`/`k` row selection, `Enter` open, `Esc` close & restore focus, `/` search, `?` shortcuts, focus trap in modals.

### 5.5 Security boundaries (`14 §10`, `AT-07`, `AT-08`, `AT-17`, `AT-18`)

- **Network & limits:** Binds strictly to `127.0.0.1` / `::1`. `http.MaxBytesReader` `1 MiB` on write APIs, `ReadHeaderTimeout: 5s`, `ReadTimeout: 15s`, `WriteTimeout: 30s`, `IdleTimeout: 60s`, max `128` concurrent connections. Rejects `OPTIONS` with `405` (no CORS headers). Zero external assets.
- **Auth & CSRF:** Single-use launch nonce → `X-Lockshift-Session` (or port-prefixed `lockshift_<port>_sid` cookie), constant-time compare, `401` on all routes incl. static files without auth. Strict `Host` allowlist (`403`), **exact `Origin` match (scheme + host + exact port)** and `Sec-Fetch-Site: same-origin` (`403`), custom `X-Lockshift-Request: 1` header on mutating APIs, `415` on simple-form content types.
- **CSP & headers:** `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; object-src 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`. Standalone HTML reports embed an equivalent `<meta http-equiv="Content-Security-Policy">` and escape `<`, `>`, `&`, `\u2028`, `\u2029` inside embedded JSON.
- **URI allowlist:** Only `https://` links rendered clickable (`javascript:`, `data:`, `file://`, and `http://` rejected/plaintext).
- **Routes that MUST NOT exist:** apply patch, write `confirmed: true`, probe unconfirmed host, read arbitrary file by path (`14 §10`).
