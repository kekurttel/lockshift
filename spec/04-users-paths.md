# Users and guided paths

One engine, three guided paths. Every user runs the same detection, risk,
rehearsal, patching, and evidence pipeline; the paths differ in defaults,
wording, approval gates, and what is hidden until needed.

Every factual date or estimate quoted in this chapter follows
[01-threat-model.md](01-threat-model.md) and
[03-timelines-regulation.md](03-timelines-regulation.md) (state of knowledge:
2026-12-26). No text in any path may use countdowns, predict a single "Q-day",
call RSA-2048 or 256-bit elliptic curves "cracked", or claim certification.

**CLI name and packaging note.** Lockshift ships as a single Go binary. Examples
below use the working command name `lockshift` (`00-overview.md`,
`12-interface.md`); wrapper/package names for brew, npm, or PyPI distribution
are still undecided (`HANDOVER.md §1`).

**Hard-rule reminders shared by all three paths:**
- Private keys are never printed, copied, hashed, or logged; only path, type,
  size, and permissions appear in outputs.
- Host probing is local-only and strictly opt-in. Reading `confirmed: true` from
  a cloned `.lockshift/workspace.yaml` never authorizes a probe; confirmation is
  bound to the local OS user in `~/.config/lockshift/confirmations.json` (keyed by
  workspace + normalized host + port + protocol + SNI + local OS UID; see
  `01 §9.1`, `05 §1.1`).
- Lockshift writes `.patch` files; it never edits code directly without explicit
  confirmation on a clean git tree. The dashboard (`lockshift serve`) never
  applies patches and never probes unconfirmed hosts.
- Canonical exit codes (`12-interface.md`): `0` ok, `1` finding or gate failure,
  `2` usage error or dirty-tree precondition, `3` incomplete scan or partial
  error (an incomplete scan never exits `0`).
- Canonical `use` values: `transport-kex`, `data-encryption`, `transport-auth`,
  `code-signing`, `document-signing`, `token`, `unknown`, `none`.
- **Suppressions vs exceptions (`11 §2`):**
  - Inline suppression (`lockshift:ignore` in code) = false positive or
    non-security code. Forbidden on `classical: broken`.
  - Formal exception (`.lockshift/exceptions.yaml`) = real risk deferred with an
    approver and expiry date (mandatory for `company`; recommended for `solo`
    and `community`). Both are always counted and displayed separately.
- **Standard command order (identical across all paths):**
  `fix` (drafts `.patch` files, does not touch code) → `rehearse` (tests
  planned change + rollback locally, non-mutating) → `apply` (edits files on a
  clean tree) → *reload service* (operator action; Lockshift never reloads live
  services) → `prove` (re-scans / re-probes and appends evidence).

### Quick verb cheat sheet

| Verb | Touches live network? | Edits your code? | What it does in plain English |
|---|---|---|---|
| `lockshift scan` | No | No | Reads repo files locally and builds your inventory |
| `lockshift probe` | Yes (confirmed only) | No | Inspects a live TLS/SSH server you own and confirmed |
| `lockshift fix <step-id>` | No | No | Writes `forward.patch` + `back.patch` under `.lockshift/patches/` |
| `lockshift rehearse <step-id>` | No (loopback only) | No | Tests the planned change and its rollback locally |
| `lockshift apply <step-id>` | No | Yes (clean tree) | Applies the reviewed patch with a crash-safe journal |
| `lockshift back <step-id>` | No | Yes (reverts) | Rolls back an applied step or recovers an interrupted run |
| `lockshift prove <step-id>` | Optional (confirmed) | No | Re-checks the result and records proof in `evidence.jsonl` |

---

## 1. Path comparison at a glance

| Aspect | Solo developer (`solo`) | Open-source community (`community`) | Company (`company`) |
|---|---|---|---|
| Entry point | `lockshift` in one repo | `lockshift` in a public repo | Workspace spanning repos, hosts, and vendors |
| Default visibility | Local only (private) | Redacted public `STATUS.md` + private detail kept local | Internal workspace, role-scoped reports |
| Onboarding questions | Max 3, plain defaults | Max 3, library/protocol oriented | Max 3, profile & data-class oriented |
| First useful result | < 60 s: 3 concrete next actions | < 60 s: public status draft + issue list | First hour: inventory grouped by system & owner |
| Decision gate (`11`) | Explicit `yes` on patch diff | Pull request review | `rehearsed` → `approved` → `applied` → `proved` |
| Plan shape | Short checklist | Milestones + `good-first-issue` drafts | Waves with dates, owners, exceptions, vendors |
| Proof artifact | Green `lockshift ci` check + local evidence | Badge JSON (with status export) + redacted summary | Signed hash-chained `evidence.jsonl`, CBOM, Assessor Evidence Package |
| Hidden by default | Vendors, RBAC, waves, Assessor Evidence Package, `evidence` *(optional)* | Vendors, RBAC, internal wave Gantt | Nothing hidden; advanced panels collapsible |
| Public-repo warning | Shown if `.lockshift/` would be committed publicly | Mandatory before generating public `STATUS.md` | Shown if any export target looks public |

---

## 2. The three onboarding questions (maximum)

Running `lockshift` with no arguments in a repository scans locally first (never
probing the network), then asks **at most three questions**. CLI and dashboard
(`lockshift serve`) render the **exact same canonical question schema** so options
never drift. Pressing `Enter` selects the safe fallback (`?` / I don't know).
Change answers anytime by editing `.lockshift/workspace.yaml` or re-running
`lockshift init`.

| # | Question | Canonical options (CLI & dashboard) |
|---|---|---|
| 1 | **Who are you?** | `[1] Solo developer (solo)` · `[2] Open-source community (community)` · `[3] Company / team (company)` · `[?] I don't know` *(default on Enter)* |
| 2 | **How long must your data stay secret?** *(if traffic or files saved today were opened later)* | `[1] <1 year` (`S = 1`) · `[2] 1–5 years` (`S = 5`) · `[3] 5–10 years` (`S = 10`) · `[4] 10+ years` (`S = 15`) · `[5] Custom` *(company only)* · `[?] I don't know` *(default on Enter)* |
| 3 | **Which rules or guidance profile apply?** | `[1] General best practice — baseline-nist (default NIST IR 8547, Q=2030/2035)` · `[2] US CNSA 2.0 (us-cnsa-2)` · `[3] US federal OMB (us-federal-omb)` · `[4] EU PQC roadmap — non-binding (eu-roadmap)` · `[5] Germany BSI (de-bsi)` · `[6] France ANSSI (fr-anssi)` · `[7] UK NCSC (uk-ncsc)` · `[8] Canada CCCS (ca-cccs)` · `[9] Australia ASD (au-asd)` · `[10] Singapore CSA (sg-csa)` · `[11] South Korea KpqC (kr-kpqc)` · `[12] Japan CRYPTREC (jp-cryptrec)` · `[13] India CERT-In (in-cert-in)` · `[14] Turkey — advisory only, no official binding deadline found (tr-advisory; pairs with a planning profile)` · `[?] I don't know` *(default on Enter)* |

*(The interactive CLI shows the short top 6 choices plus `[m] More profiles…` so
the prompt stays uncluttered; every choice maps to the exact canonical profile
IDs in `03-timelines-regulation.md §4`.)*

**Range-to-number rule (conservative upper edge).** Bucket answers map to the
upper bound of the selected range so Lockshift never underestimates secrecy
exposure: `<1 yr → 1 yr`, `1–5 yr → 5 yr`, `5–10 yr → 10 yr`, `10+ yr → 15 yr`.
Users can set any exact integer via `data[].secret_for` in
`.lockshift/workspace.yaml`.

**Hard limit:** Never ask a fourth question during initial `lockshift` onboarding.
Per-system `S`, signature trust window `V`, migration duration `M`, vendors,
host confirmations, and roles are collected lazily when needed.

**Non-git folders and monorepos:**
- **Non-git folder:** `lockshift`, `scan`, `map`, `risk`, `plan`, `fix`, and
  `rehearse` all work normally without `.git`. Only `lockshift apply` requires a
  clean git working tree; in a non-git folder, back up target files manually and
  apply `.lockshift/patches/<step-id>/forward.patch` with `patch -p1` (or initialize
  git first).
- **Monorepo:** `lockshift` scans the full repository root in one pass, grouping
  findings under discovered sub-projects/services (`apps/*`, `services/*`). Use
  `lockshift scan --system <id>` or `--exclude <glob>` to focus on one service.
  Common build/vendor paths (`node_modules/`, `dist/`, `build/`, `*.min.js`) are
  recorded as excluded and listed clearly under `not covered` so they do not
  surprise first-time users.

### 2.1 Behavior when the user answers "I don't know"

Lockshift **never** silently assumes the best case (short secrecy, far-off deadline,
or "probably safe"). When the user selects **"I don't know"** — during onboarding
or later on an individual asset's `use`, `S`, `V`, or `M` — the engine applies the
conservative fallback aligned with `07-risk.md §6`, marks every affected output
visibly with **`assumed`**, and generates a concrete follow-up task.

| Unknown input | Silent best case (FORBIDDEN) | Exact Lockshift behavior | Follow-up prompt generated |
|---|---|---|---|
| Q1: **Who are you?** | Skipping gates or assuming no review is needed | Defaults to `solo` locally (no public artifacts generated, no network probes, no patch auto-apply). Prints: `assumed: solo (safest local defaults; switch anytime with lockshift init --path community\|company)`. | "Will other maintainers or an approval team review changes? Run `lockshift init --path community` or `company`." |
| Q2: **Data secrecy (`S`)** | Assuming `S = 0` or `S = 1` year | Matches `07-risk.md §6`: assigns **`S = 10 yr (assumed)`** for `critical` (or unknown-tier) systems, **`7 yr (assumed)`** for `important`, and **`5 yr (assumed)`** for `normal`. Recomputes Mosca slack conservatively and badges uncertain items **`assumed`**. | "Confirm real secrecy lifetime for `<data-class>` (currently assumed). Edit `data[].secret_for` in `.lockshift/workspace.yaml`." |
| Q3: **Which rules apply (`profile`)** | Picking no deadline or a distant 2035-only target | Loads **`baseline-nist`** (NIST IR 8547 deprecation after 2030, disallowance after 2035) plus operational browser/OS P-256 CA dates (`03 §3`: Dec 2026 – Mar 2027). Prints: `assumed profile: baseline-nist (no sector mandate selected; verify whether another profile applies)`. Never marks AES-128, SHA-256, or password hashes unsafe. | "Do you sell to governments, healthcare, finance, or regulated sectors? Update `profile` in `.lockshift/workspace.yaml`." |
| `tr-advisory` selected alone | Treating Turkey advisory notes as a binding legal deadline | Explicitly notes **`no official text found (resmî metin bulunamadı)`** (`binding: false`, `kex/sig: null`) and pairs automatically with **`baseline-nist`** (or prompts for a planning profile) to supply numeric `Q`. | "Turkey has no official binding PQC deadline found as of 2026-12-26; planning years come from paired profile `<id>`." |
| Asset **`use`** | Guessing `token` (low urgency) or ignoring the finding | Sets `use: unknown`, keeps the asset visible under **"Needs classification (assumed read-later)"** when key-exchange/encryption-capable, and ranks it conservatively until classified. | "`<asset-id>` at `<locator>`: tell us what this protects (`transport-kex`, `data-encryption`, `transport-auth`, `code-signing`, `document-signing`, `token`, `none`)." |
| Signature trust **`V`** | Assuming `V = 0` | Matches `07-risk.md §6`: `code-signing: 15 yr`, `document-signing: 20 yr`, `transport-auth (CA/root): 15 yr`, `transport-auth (leaf): 2 yr`, `token: 1 yr` — all tagged **`assumed`**. | "Set real trust duration `V` in `.lockshift/workspace.yaml`." |
| Migration time (**`M`**) | Assuming `M = 0` (instant change) | Assigns conservative estimate by complexity: `0.5 y` (config-only), `1.0 y` (code/library), `2.0 y` (vendor/PKI/firmware), tagged **`assumed`**. | "Adjust `M` (migration time) in `plan.yaml` once your team estimates effort." |
| Scan area skipped / limit hit | Reporting "0 findings — safe" | Lists path/rule under **`not covered`** on page one, sets `complete: false`, and exits **`3`**. *(Note: third-party vendor/SaaS endpoints that Lockshift must never probe are listed under `not covered` and do **not** cause exit `3`.)* | Shows the exact reason and command to widen `--exclude` / `--timeout` or confirm an owned host. |

Every report, CLI table, and dashboard card carrying an assumed input displays
the badge `assumed` beside the band (e.g., `now (assumed: S=10y)`), never hiding
the assumption inside a footnote.

---

## 3. Path A: Solo developer (`path: solo`)

**Who this is.** One engineer maintaining a personal SaaS app, side project,
API server, or small product. Has limited time, no security team, wants clear
priorities and safe reversible diffs.

### 3.1 Timeline

- **First 60 seconds:** Run `lockshift` in the repo root. Local scan finishes in
  seconds with zero network calls and zero executed build scripts. User answers
  at most 3 short questions. Terminal prints a calm 2-line summary (no fear),
  coverage gaps (`not covered`), and **the 3 most useful next steps** with
  copy-pasteable commands.
- **First day:** Classify any `use: unknown` findings in the top 3; optionally
  confirm and probe your own staging/production hostname (`lockshift probe`);
  generate the patch (`lockshift fix`), rehearse forward and rollback locally
  (`lockshift rehearse` / `lockshift back --rehearse`), inspect the diff, apply on a
  clean branch (`lockshift apply`), reload the service yourself, and run
  `lockshift prove` to record proof.
- **First month:** Add `lockshift ci` (with `.lockshift/baseline.json`) so no new
  quantum-vulnerable or `classical: warned` dependency/config slips in. Revisit
  `assumed` items and check rule-database freshness (warned if > 45 days old).

### 3.2 Concrete definition of done (solo)

A solo developer is **done for the current cycle** when ALL of the following hold:
1. Scan completed with zero unexpected `not covered` gaps inside the owned repo
   (intentional exclusions recorded explicitly).
2. All `classical: broken` items (e.g., RSA-1024, SHA-1 signatures, 3DES) are
   fixed or explicitly excepted with an expiry date.
3. Public TLS endpoint (if owned and confirmed) has no exposure to the
   Dec 2026 – Mar 2027 browser/OS P-256 CA deadlines (`03 §3`: Apple sub-CA
   in effect since 2026-12-10, Apple signing 2027-01-15, Windows **root**
   withdrawal 2027-02-23 [*secondary/BSI*], Chrome/Edge/Apple/Firefox **CA**
   keys 2027-03-15) and runs hybrid key exchange (`X25519MLKEM768` preferred,
   classical fallback open) — OR has an honest documented outcome ("front with a
   hybrid edge" / "wait and monitor" / "ask vendor").
4. At least one forward + rollback rehearsal passed (`go` or
   `go with conditions`) and the applied step has a `proved` entry in
   `.lockshift/evidence.jsonl`.
5. `lockshift ci` runs on pull requests and exits `0` (no new regressions beyond
   `baseline.json`).
6. Residual risks (`lattice-only` dependence — relying on one math family for
   the new lock — plus unmigrated third-party SaaS/CDN and the recorded-traffic
   note) are acknowledged, never claimed as "100% quantum-safe".

### 3.3 Screen-by-screen / command-by-command flow

**Step 1 — CLI guided start (`lockshift`)**
```text
$ cd ~/projects/my-api
$ lockshift
Lockshift — scanning /home/user/projects/my-api (local only, no code executed)
Found: 14 assets
  - 3 steal-now, read-later (traffic/encryption)
  - 4 forge-later (signatures/certs)
  - 2 precautionary upgrade advised (classical:warned — not broken)
  - 1 broken today (classical:broken — fix regardless of quantum)
  - 4 inventory-only (out of quantum scope / >=128-bit symmetric or >=256-bit hash)
Not covered:
  - 1 third-party vendor endpoint (api.stripe.com) — never probed (does not fail scan)
  - 1 skipped file (public/app.min.js — minified/size cap; exclude via --exclude)

Question 1/3: Who is using this repo? [Enter = I don't know]
  [1] Solo developer  [2] Open-source community  [3] Company  [?] I don't know
> 1

Question 2/3: If traffic or files from today were saved, how many years must they stay private? [Enter = I don't know]
  [1] <1 year  [2] 1–5 years  [3] 5–10 years  [4] 10+ years  [?] I don't know
> 2
  (Mapped conservatively to S = 5 years.)

Question 3/3: Which rules or guidance profile apply? [Enter = I don't know]
  [1] General best practice (baseline-nist, default NIST IR 8547)
  [2] US CNSA 2.0 (us-cnsa-2)
  [3] EU PQC roadmap, non-binding (eu-roadmap)
  [4] UK NCSC (uk-ncsc)
  [5] Turkey — advisory only, no official binding deadline found (tr-advisory)
  [m] More profiles…  [?] I don't know
> 1

Note: RSA-2048 is not publicly known to be broken today.
      AES-128, SHA-256, and password hashes (bcrypt, Argon2, scrypt) are not findings under this profile.
      Rule database (knowledge base) checked: 2026-12-26 (fresh).
      Change answers anytime in .lockshift/workspace.yaml or by re-running `lockshift init`.

Your 3 next steps:
  1. [broken today] Replace SHA-1 signature check in auth/legacy.go
     -> lockshift fix s-001 && lockshift rehearse s-001
  2. [steal-now, read-later | next] Enable X25519MLKEM768 hybrid TLS in deploy/nginx.conf
     -> lockshift fix s-002 && lockshift rehearse s-002
  3. [precautionary / browser compatibility] Check your live cert chain for a P-256 CA
     (found api.example.com in deploy/nginx.conf; CA = the authority that signed your HTTPS cert, not your own key)
     -> lockshift probe --host api.example.com:443
     (prompts interactively; confirmation stored in ~/.config/lockshift/confirmations.json)

Incomplete scan: 1 owned file skipped (exit 3). Inspect with: lockshift map --not-covered
```

**Step 2 — Probe own host (explicit local confirmation)**
```text
$ lockshift probe --host api.example.com:443
Resolved api.example.com -> 203.0.113.10 (public IP).
Confirm you own or are authorized to probe api.example.com:443? [type host to confirm]: api.example.com
Saved local confirmation for os_uid=1000 workspace=<hash> in ~/.config/lockshift/confirmations.json.
Probing (no credentials, no client cert, repeated consistency checks)...
Agreed TLS 1.3 group: X25519 (hybrid X25519MLKEM768 not offered)
Leaf cert: P-256; Issuer CA: P-256 -> WARNING: Chrome/Edge/Apple/Firefox CA cutoff 2027-03-15
```

**Step 3 — Draft patch, rehearse forward + rollback, apply, reload, prove**
```text
$ lockshift fix s-002 --stage allow
Wrote .lockshift/patches/s-002/{forward.patch,back.patch,README.md} (does not edit your code)
Review: cat .lockshift/patches/s-002/forward.patch

$ lockshift rehearse s-002 --stage allow
Verdict: go with conditions (non-mutating loopback test)
  - modern-hybrid: PASS (X25519MLKEM768)
  - modern-classical: PASS (X25519 fallback — older browsers keep working)
  - hrr: PASS (server upgrades hybrid-capable clients cleanly via HelloRetryRequest)
  - tls12-ecdhe: PASS (older TLS 1.2 clients keep working)
  - condition: add nginx traffic log snippet to count real clients (see .lockshift/rehearsals/s-002.json)
  (Extra round trips for large certificate chains exceeding the ~14 KB first packet burst are computed, not measured.)

$ lockshift back s-002 --rehearse    # proves back.patch restores exact pre-change handshake
$ lockshift apply s-002 --dry-run    # verifies clean git tree + scope + hunks, changes nothing
$ lockshift apply s-002              # requires explicit yes; clean git tree only
# Operator step (Lockshift never reloads services):
$ sudo nginx -t && sudo nginx -s reload
$ lockshift prove s-002 --expect post
$ lockshift ci --write-baseline      # saves .lockshift/baseline.json for CI regression checks
```

**Step 4 — Optional local dashboard (`lockshift serve`)**
- Shows **Overview** (journey bar, two clocks, top 3 steps, `not covered` banner),
  **Map** (compact table; graph collapsed by default for small repos), **Step**
  (plain-English reason, rehearsal verdict, read-only patch preview, copyable
  `lockshift apply` / `lockshift back` commands), and **Knowledge** (source & check
  date for every claim).
- Hides **Vendors**, **RBAC**, and **Assessor Evidence Package** unless enabled
  via the sidebar **Settings** panel (`12-interface.md §4.1`).
- Cannot apply patches or probe unconfirmed hosts from the browser.

### 3.4 Stall & drop-off points (solo) and mitigations

| Stall / drop-off point | Symptom | Concrete mitigation |
|---|---|---|
| Scary wall of findings | User sees 40+ red lines and closes terminal | Default screen caps output at **top 3 next steps** grouped honestly. Full table sits behind `lockshift map`. |
| "I don't run nginx — I'm on a PaaS/CDN" | Stuck because no TLS config file exists | Show honest outcome **"front with a hybrid edge"** or **"ask vendor"** with checklist instead of a failing recipe. |
| Missing OpenSSL 3.5+ locally | Rehearsal cannot test ML-DSA chain | Run Go 1.27 loopback matrix immediately; mark ML-DSA chain check `not covered (OpenSSL >= 3.5 not installed)`. Never fake a pass. |
| `lockshift` exits `3` on `dist/` / `*.min.js` | User thinks CI is broken on first run | Show exact skipped file and `--exclude 'public/*.min.js'`; default-exclude `node_modules/` and `dist/` while listing them under `not covered`. |
| Patch fails on dirty tree (`exit 2`) | User abandons patching and edits blindly | Print conflicting file, suggest `git stash` or a clean branch, keep `forward.patch` + `back.patch` readable for manual `git apply`. |
| Fear of breaking old mobile/browser clients | Never turns on hybrid TLS | Default recipe is Stage 2 (**Allow hybrid**, classical fallback stays open) + `rehearse` checks classical clients + optional traffic counter snippet. |
| Accidental commit of `.lockshift/` to a public repo | Exposes file/line locations of weak crypto | Print one-line warning if remote looks public or visibility is unknown, explaining `.lockshift/` lists weak spots and offering `.gitignore` guidance. |

---

## 4. Path B: Open-source community (`path: community`)

**Who this is.** Maintainers and contributors of a public library, CLI tool,
server, or protocol package. Decisions happen in public pull requests; no single
employee controls users' deployments; leaking exploit-ready details of an
unpatched weakness must be avoided.

### 4.1 Timeline

- **First 60 seconds:** Run `lockshift` and choose `community`. Lockshift enforces
  **public-safe redaction defaults**: no raw private-key metadata leaks, no
  unconfirmed hosts probed, no internal hostnames written to public artifacts.
  Outputs a redacted `STATUS.md` draft and suggested milestone/issue drafts.
- **First day:** Maintainers keep active `classical: broken` issues in private
  security advisories (never public issue drafts). Open milestone issues grouped
  by agility/dependency/docs; enable `lockshift ci` with `.lockshift/baseline.json`
  so PRs flag only new regressions.
- **First month:** Contributors pick up `good-first-issue` tasks (removing
  hard-coded curves, exposing one config knob for "swap again" agility).
  Maintainers review PRs, publish redacted status + badge JSON, and refresh on
  each release.

### 4.2 Concrete definition of done (community)

1. Public `STATUS.md` accurately lists supported PQC/hybrid algorithms and
   minimum dependency versions, `not covered` areas, operator configuration
   steps, and the rule-database check date — with zero secrets or exploit-aiding
   private details.
2. `lockshift ci` guards PRs against regressions beyond `.lockshift/baseline.json`.
3. Library APIs leave algorithm/group selection configurable in one place
   ("swap again" rule) rather than hard-coding a single classical or lattice
   parameter.
4. At least one maintainer-reviewed PR merged a generated recipe patch (with
   rollback notes in the PR body) and passed `lockshift prove` in CI.
5. Badge JSON (emitted alongside `--type status --redacted`) derives from
   verifiable redacted evidence — never saying "quantum-proof" or "certified".

### 4.3 Screen-by-screen / command-by-command flow

**Step 1 — Guided start (`lockshift`)**
```text
$ lockshift --path community
WARNING: Community mode assumes artifacts in STATUS.md may be public.
         Do NOT commit raw .lockshift/inventory.json if it reveals unpatched
         exploitable weaknesses (e.g. RSA-1024 or SHA-1 signing in production).
         Redacted public summary will be written to docs/PQC-STATUS.md (preview first).

Question 2/3: How long do typical users of this project need confidentiality? [Enter = I don't know]
  [1] <1 year  [2] 1–5 years  [3] 5–10 years  [4] 10+ years  [?] I don't know
> ?
assumed: S = 10 years (critical/unknown tier, per 07-risk.md §6; marked "assumed" in reports).
Follow-up: Document your target user profile or update data[].secret_for in .lockshift/workspace.yaml.

Question 3/3: Which baseline profile should the public status target? [Enter = I don't know]
  [1] General best practice (baseline-nist)  [2] US CNSA 2.0 (us-cnsa-2)  [3] EU PQC roadmap (eu-roadmap)  [m] More…  [?] I don't know
> 1

Public-safe next steps (3 tracks):
  1. [milestone: agility] Expose TLS group config instead of hard-coded CurvePreferences (good-first-issue)
     -> lockshift fix s-003 && lockshift plan --format md-issues
  2. [milestone: docs] Publish PQC compatibility table + dependency floor (OpenSSL/Go version gates)
     -> lockshift report --type status --redacted --out docs/PQC-STATUS.md
  3. [private-review!] 1 classical:broken item held out of public drafts — review locally
     -> lockshift map --filter classical=broken
```

**Step 2 — Issue & milestone generation (human-edited before filing)**
- `lockshift plan --format md-issues` writes local Markdown drafts tagged with
  suggested labels (`pqc`, `crypto-agility`, `good-first-issue`,
  `blocked-upstream`).
- Upstream dependency blockers are generated as **"wait and monitor"** tracking
  issues rather than premature breaking PRs.
- Lockshift never calls the GitHub/GitLab API and never files issues automatically.

**Step 3 — Pull request review as approval gate**
- Contributor runs `lockshift fix <step-id>` → `lockshift rehearse <step-id>` →
  commits `forward.patch` changes on `lockshift/<step-id>-<slug>` with rollback
  notes in the PR body.
- Maintainer review + green `lockshift ci` serves as the `community` approval gate.
- Maintainer refreshes `lockshift report --type status --redacted --out docs/PQC-STATUS.md`
  (which also writes the companion redacted badge JSON file).

**Step 4 — Dashboard (`lockshift serve`)**
- Emphasizes **Public Status preview** (redacted Markdown side-by-side with
  local private view), **Milestones / good-first-issues**, **Upstream
  blockers**, and **Knowledge** (RFC vs draft clearly labeled).
- Hides corporate **RBAC** and **Assessor Evidence Package** templates (can be
  toggled in **Settings**).

### 4.4 Stall & drop-off points (community) and mitigations

| Stall / drop-off point | Symptom | Concrete mitigation |
|---|---|---|
| Fear of exposing vulnerabilities publicly | Maintainer refuses to commit `.lockshift/` | Redaction-by-default: `STATUS.md` shows category counts and supported algorithms only; `classical: broken` line items stay held out locally. |
| PR noise on unrelated contributions | Contributors annoyed by failing CI checks | Baseline mode (`.lockshift/baseline.json`) flags **only new regressions**; existing findings stay tracked in milestones. |
| Upstream library lacks PQC yet | Maintainer thinks custom crypto is expected | Explicit **"wait and monitor"** / **"ask vendor"** outcome; forbids home-made combiners (`01 §8.7`). |
| Minimum runtime bump breaks old users | Older Go/OpenSSL/Node users fail to build | Rehearsal & matrix document exact version gates (`02`, `06 §6.2`), keeping classical fallback configurable. |
| Maintainer burnout | Migration stalls after week 1 | Split into small `good-first-issue` steps with single-place configurability. |
| RFC vs Internet-Draft confusion | Ships draft-only format expecting finality | Every protocol row labeled `RFC` vs `draft` (`02-standards-algorithms.md`). |

---

## 5. Path C: Company (`path: company`)

**Who this is.** Engineering, security, platform, and compliance teams managing
multiple repositories, live TLS/SSH endpoints, databases, internal PKI, tokens,
long-lived archives, and third-party vendors. Needs clear ownership, approval
gates, reproducible evidence, and calm executive/assessor reporting.

### 5.1 Timeline

- **First 60 seconds:** Initialize a multi-repo workspace (`lockshift init --path company`
  or `lockshift`), answer the 3 questions (selecting path, longest secrecy band,
  and profile(s) — noting `eu-roadmap` is non-binding and `tr-advisory` has no
  official binding deadline found and pairs with a planning profile). First
  local scan produces an **inventory grouped by system, repo, and missing owner**,
  plus a page-one **`not covered` list**.
- **First day:** Assign named roles in `.lockshift/workspace.yaml` (`owner`,
  `approver`, `security lead`, `auditor` — note Lockshift is not an identity
  system; real enforcement lives in `CODEOWNERS` and branch protection per
  `11-organisation.md`). Define `data[]` classes with real `S` and `V`. Confirm
  owned hosts locally (per-user confirmation store). Run `lockshift risk` to
  separate `classical: broken`, operational P-256 CA deadlines (`03 §3`),
  `classical: warned`, read-later, and forge-later waves. Generate the
  **one-page executive brief** (EN/TR) and first **vendor questionnaires**
  (`lockshift vendor draft <id>`).
- **First month:** Execute Wave 0 (`classical: broken`, P-256 CA chain plan
  before Dec 2026 – Mar 2027 browser/OS cutoffs, **Stage 1 Observe** counters
  per `10-patch-apply-rollback.md`). Complete first **Stage 2 Allow hybrid**
  `fix → rehearse (forward + rollback) → approve → apply → reload → prove`
  cycle on a pilot system. Record dual-signed hash-chained evidence (`Ed25519 +
  ML-DSA-65`, both verified). Track overdue vendor answers, time-bounded
  exceptions, and export CycloneDX CBOM + **Assessor Evidence Package**.

### 5.2 Concrete definition of done (company)

1. Every in-scope system has a named `owner`, `tier`, `data[]` class, and
   exposure; critical systems separate `owner` from `approver`.
2. `not covered` areas (SaaS vendors, closed appliances, HSMs, air-gapped
   firmware) are explicitly listed with owner + next action.
3. All `classical: broken` items are remediated or covered by unexpired,
   capped, approver-signed exceptions (`11 §2`).
4. All public TLS chains exposed to the **Dec 2026 – Mar 2027** OS/browser
   P-256 CA cutoffs (`03 §3`: Apple sub-CA in effect since 2026-12-10, Apple
   signing 2027-01-15, Windows **root** withdrawal 2027-02-23 [*secondary/BSI*],
   Chrome/Edge/Apple/Firefox **CA** keys 2027-03-15) are migrated or scheduled
   before the cutoff with verified rehearsals.
5. Every applied step passed `fixed` → `rehearsed` (forward + rollback) →
   `approved` → `applied` → `proved` (any override carries approver identity,
   second review on critical systems, and written reason in `evidence.jsonl`).
6. `lockshift evidence verify` exits `0`, workspace head hash is anchored
   externally (signed git tag or timestamp per `01 §9.3`), and optional dual
   signature verifies both Ed25519 and ML-DSA-65.
7. Vendor questionnaires have tracked responses or overdue status on `plan.yaml`.
8. Executive one-pager, **Assessor Evidence Package** (`--type assessor`), and
   CycloneDX CBOM (default extensions preserving `coverage` & `not_looked_at`)
   are exported with rule-database freshness date and page-one
   non-certification / not-legal-advice disclaimer.
9. `lattice-only` dependence is tracked as its own risk item with at least one
   rehearsed algorithm swap ("swap again" proof).

### 5.3 Screen-by-screen / command-by-command flow

**Step 1 — Workspace init & inventory scan**
```text
$ lockshift init --path company --name acme-corp
Question 2/3: Longest secrecy window for the data in scope? [Enter = I don't know]
  [1] <1 year  [2] 1–5 years  [3] 5–10 years  [4] 10+ years  [5] custom  [?] I don't know
> 4
Question 3/3: Primary regulatory or agency profile(s)? (comma-separated) [Enter = I don't know]
  [1] baseline-nist  [2] us-cnsa-2  [3] us-federal-omb  [4] eu-roadmap (non-binding)
  [5] uk-ncsc  [6] tr-advisory (advisory only, pairs with planning profile)  [m] More…  [?] I don't know
> 1,4

Created .lockshift/workspace.yaml (roles, systems, data classes, hosts, vendors).
Add repos/paths in workspace.yaml, then run: lockshift scan && lockshift risk
```

**Step 2 — Risk, plan, vendors, and executive brief**
```text
$ lockshift scan                         # multi-repo local scan, exits 3 if any limit/skip hit
$ lockshift map --group-by system        # inspect unassigned systems and missing owners
$ lockshift probe --list-unconfirmed     # shows hosts needing per-user local confirmation
$ lockshift risk                         # two clocks + classical:broken + P-256 CA dates + warned
$ lockshift plan --format yaml           # assigns Wave 0 / 1 / 2 with dependencies & deadlines
$ lockshift vendor draft acme-cdn --lang en
$ lockshift report --type management --lang en --out reports/exec-en.md
$ lockshift report --type management --lang tr --out reports/exec-tr.md
```
*(`--out` creates parent directories automatically — no manual `mkdir -p` needed.)*

**Step 3 — Gated execution loop (per step)**
```text
$ lockshift fix s-014 --stage allow      # generates deterministic forward.patch + back.patch + README.md
$ lockshift rehearse s-014 --stage allow --speed
$ lockshift back s-014 --rehearse        # verifies exact pre-change handshake restoration
# Approver inspects rehearsal & diff (CLI/PR approval; browser entries are dashboard-unverified):
$ lockshift apply s-014 --dry-run        # verifies clean git tree, gate, scope, hashes
$ lockshift apply s-014                  # applies with lockfile, journal & atomic swaps (spec/10)
# Operator reloads service after native syntax check, then:
$ lockshift prove s-014 --expect post    # rescans & re-probes, appends proof record
$ lockshift evidence verify              # validates hash chain + Ed25519+ML-DSA-65 signature
$ lockshift report --type assessor --lang en --out reports/assessor-pack.md
$ lockshift report --type cbom --out reports/cbom.cdx.json
```

**Step 4 — Dashboard (`lockshift serve`) screen flow**
1. **Overview:** Journey progress bar, separate Read-Later and Forge-Later clock
   summaries, operational browser/OS P-256 CA callout, `not covered` banner,
   rule-database freshness indicator (amber banner if > 45 days), top 3 actions.
2. **Map:** Filterable table + system dependency graph.
3. **Plan:** Waves on a time axis overlaid with profile deadlines and overdue
   vendors; optimistic locking (HTTP `409` / `428`) on edits (`12-interface.md`).
4. **Step:** Reasoning in words, Mosca math, rehearsal verdict, patch diff
   viewer, rollback preview, proof status, approval/exception notes.
5. **Vendors:** Questionnaire status, sent/due dates, reply files
   (`import`/`manual` confidence badge).
6. **Evidence:** Read-only hash-chain viewer, head hash, signature status,
   filter by event type.
7. **Knowledge:** Plain-language explanations linked to source URL, reading date,
   and provenance (`official` / `standard-derived` / `lab-measured` /
   `secondary` / `reasoning` / `unverified`).
8. **Settings:** Language (EN/TR), theme, optional panel visibility toggles.

### 5.4 Stall & drop-off points (company) and mitigations

| Stall / drop-off point | Symptom | Concrete mitigation |
|---|---|---|
| "200 repos, unknown owners" | Program freezes in inventory | Start with **Wave 0 = top 3 internet-facing critical systems**; tag unassigned repos explicitly instead of blocking risk output. |
| Executive panic ("fix everything Friday") | Rushes Stage 4 and causes outage | Share the **non-technical one-pager** (§7): RSA-2048 not known broken, two clocks, hybrid-first staged rollout, no countdowns. |
| Owner = Approver on critical systems | Weak governance / reviewer finding | Flag `same-person` conflict loudly (`11-organisation.md`); enforce `CODEOWNERS` + branch protection. |
| Unknown real client population | Ops blocks Stage 2/3 | Run **Stage 1 Observe** telemetry counters first (`09-rehearsal.md §6`, `10-patch-apply-rollback.md §3`). |
| Vendor black box / slow replies | Critical path stalls on SaaS/HSM | Send ready-made TR/EN questionnaire (`11 §3`), show overdue vendors on `plan.yaml`, keep replies tagged `manual`/`low` confidence. |
| Exception sprawl | Waivers silently become permanent | Hard cap: max 1 year or profile date if earlier (`90 d` max 1 renewal for `classical: broken`; inline `lockshift:ignore` forbidden on `broken`). |
| Fake green score | Leadership reads empty list as "certified safe" | No single blended score; every report puts **`not covered`**, **rule-database check date**, and the **non-certification + not-legal-advice disclaimer** on page one. |
| Cloned repo tries to trigger host probes | Security team distrusts tool | Confirmation is local per-OS-UID (`~/.config/lockshift/confirmations.json`), never honored from git-tracked files alone; `$XDG_CONFIG_HOME` inside repo is rejected. |

---

## 6. Path transitions

Moving paths preserves `inventory.json`, `plan.yaml`, `evidence.jsonl`, and
`rehearsals/` without re-scanning from scratch:

- **`solo` → `community`:** `lockshift init --path community` enables public-safe
  redaction, prints the public-repo warning, creates `docs/PQC-STATUS.md` draft,
  and switches approval gate guidance to PR review.
- **`solo` / `community` → `company`:** `lockshift init --path company` adds
  `roles`, multi-system grouping, `vendors[]`, wave timelines, mandatory
  rollback rehearsal gate, and executive / Assessor Evidence Package templates.
  Existing `solo` steps remain marked `applied (pre-company gate)` rather than
  forging approvals.

---

## 7. Standalone one-page executive brief (non-technical)

Designed to be printed or emailed as **one page** to a concerned, non-technical
executive. Both English and Turkish versions carry identical meaning, zero
unexplained cryptography jargon, honest framing, concrete budget decisions, and
the mandatory non-certification / not-legal-advice disclaimer.

**Dynamic staleness banner rule.** When generated more than 45 days after the
shipped rule database check date (for `2026-12-26`, after **`2027-02-09`**),
insert immediately below the title:
- EN: `⚠ Rule database is older than 45 days (checked <KB_DATE>). Review updated agency advisories before making budget or cutoff decisions.`
- TR: `⚠ Bilgi tabanı 45 günden eski (son kontrol: <KB_DATE>). Bütçe veya takvim kararlarından önce güncel kurum duyurularını kontrol edin.`

### 7.1 English — Executive one-page brief

> **Post-Quantum Security Readiness: A Calm, One-Page Brief**
> *Prepared with Lockshift · Rule database (knowledge base) checked: `<KB_DATE>` (current snapshot: 2026-12-26)*
> *`<STALENESS_BANNER_IF_OVER_45_DAYS>`*
>
> **Important notice:** *Lockshift is a planning and engineering tool — **not** an
> audit, certification, accreditation, or legal advice. Passing checks in Lockshift
> does not mean a system is "100% quantum-proof" or compliant with any law.
> High-value and regulated systems require review by an independent cryptography
> specialist.*
>
> **Should we panic today?**
> **No.** Standard internet encryption (such as RSA-2048) is **not publicly known
> to be broken by anyone today**, and no quantum computer exists today that can
> break it. Everyday protections such as AES-128, SHA-256, and standard password
> hashes (`bcrypt`, `Argon2`, `scrypt`) are also not flagged as needing
> replacement today. You do not need an emergency freeze or an overnight rewrite.
> You need an orderly, funded plan — because updating encryption across real
> systems takes years, not days.
>
> **Why act now? Two different clocks.**
> Think of digital locks as protecting two different things:
> 1. **Keeping secrets private (more urgent):** Someone could copy encrypted
>    messages or backups *today* and wait years to unlock them once stronger
>    machines exist. If customer records, health files, or trade secrets must
>    stay confidential for 5–15 years, protecting *new* traffic with updated
>    locks matters first. Note: updating locks protects future traffic only — it
>    cannot protect copies that were already taken.
> 2. **Proving identity and approving software (usually longer horizon, with one
>    near-term exception):** Digital signatures only become forgeable once a
>    capable machine exists. However, long-lived devices (embedded software and
>    hardware roots of trust) are very hard to update later, so they need early
>    planning.
>    *Near-term practical deadline:* Major browser and operating-system makers
>    announced fixed dates from **December 2026 through March 2027** to stop
>    trusting certain older-style website certificate authorities (**P-256 CA**
>    keys — the authority that signs your website's certificate, with Windows
>    withdrawing corresponding root certificates in February 2027 and Apple,
>    Chrome, Edge, and Firefox cutting off P-256 CA keys by 15 March 2027;
>    Apple's first restriction on new subordinate CAs took effect on
>    10 December 2026). This is a concrete compatibility change — not a proven
>    break — and affects public websites using those certificate chains.
>
> **What about recent headlines?**
> - In December 2026, government cyber agencies in Europe, the United States,
>   the United Kingdom, and elsewhere advised moving some widely used curves to
>   stronger sizes *as a precaution*, while stating no practical attack has been
>   published.
> - Late-November 2026 research papers on new math methods do **not** threaten
>   the new standardized post-quantum tools according to the US, UK, French, and
>   other agencies that commented. They are a good reason to use **combined
>   locks** (old and new together, called *hybrid*) and to stay ready to swap
>   algorithms again if future research requires it.
>
> **What we will do first (gradual and reversible)**
> 1. **Map** where our systems, apps, backups, and vendors use old locks — and
>    honestly list what we have not checked yet.
> 2. **Prioritize** by how long each type of data must stay secret and by fixed
>    external dates (such as the Dec 2026 – Mar 2027 certificate rules and any
>    applicable government timelines).
> 3. **Measure and rehearse** before touching production, so we know old
>    customer devices will not be locked out.
> 4. **Upgrade in safe stages** (observe → allow old + new → prefer new → retire
>    old only when data proves it is safe), keeping a tested way back for every
>    change.
> 5. **Keep proof** of what was changed, when, and by whom.
>
> **Decisions and budget needed from leadership this quarter**
> - **Owner & time:** Name one accountable program lead and protect modest
>   engineering time for inventory and one pilot system (no full rewrite yet).
> - **Data lifetimes:** Confirm how many years our key records and backups must
>   stay confidential so we spend effort where it actually matters.
> - **Vendor check:** Approve sending a short readiness questionnaire to cloud,
>   payment, telecom, and software suppliers.
> - **Testing & expert review:** Budget for upgrading unsupported software
>   versions/equipment and, for high-value or regulated systems, an independent
>   cryptography specialist review.

---

### 7.2 Turkish — Yönetici için tek sayfalık özet (teknik olmayan dil)

> **Kuantum Sonrası Güvenliğe Hazırlık: Sakin ve Tek Sayfalık Yönetici Özeti**
> *Lockshift ile hazırlandı · Bilgi tabanı kontrol tarihi: `<KB_DATE>` (güncel kesit: 2026-12-26)*
> *`<STALENESS_BANNER_IF_OVER_45_DAYS>`*
>
> **Önemli uyarı:** *Lockshift bir planlama ve mühendislik aracıdır — bir denetim,
> sertifika, akreditasyon **ya da hukuki görüş değildir**. Lockshift kontrollerinin
> geçilmesi bir sistemin "%100 kuantuma dayanıklı" ya da herhangi bir mevzuata
> tam uyumlu olduğu anlamına gelmez. Yüksek değerli ve düzenlemeye tabi
> sistemler için bağımsız bir kriptografi uzmanının incelemesi gerekir.*
>
> **Bugün panik yapmalı mıyız?**
> **Hayır.** İnternette yaygın kullanılan standart şifrelemenin (örneğin RSA-2048)
> **bugün herhangi biri tarafından kırıldığı bilinmiyor** ve onu kırabilecek bir
> kuantum bilgisayar bugün mevcut değil. AES-128, SHA-256 ve standart parola
> özetleri (`bcrypt`, `Argon2`, `scrypt`) de bugün değiştirilmesi gereken
> bulgular arasında değildir. Acil bir sistem durdurmaya ya da bir gecede her
> şeyi baştan yazmaya ihtiyacımız yok. Düzenli ve bütçeli bir geçiş planına
> ihtiyacımız var — çünkü gerçek sistemlerde kilit değiştirmek günler değil,
> yıllar sürer.
>
> **Neden şimdiden harekete geçiyoruz? İki ayrı saat.**
> Dijital kilitleri iki farklı amaç için düşünelim:
> 1. **Sırları gizli tutmak (daha acil):** Birileri bugünkü şifreli trafiği veya
>    yedekleri *şimdi kaydedip*, ileride çok daha güçlü makineler çıktığında
>    açmayı bekleyebilir. Müşteri kayıtları, sağlık verileri ya da ticari sırlar
>    5–15 yıl gizli kalmalıysa, *yeni* trafiği güncel kilitlerle korumaya öncelik
>    vermek gerekir. Not: Kilitleri yenilemek yalnızca bundan sonraki trafiği
>    korur; daha önce kopyalanmış verileri geriye dönük koruyamaz.
> 2. **Kimlik doğrulama ve yazılım imzalama (genelde daha uzun vade, bir yakın
>    istisnayla):** Dijital imzalar ancak yeterli bir makine ortaya çıktığında
>    taklit edilebilir. Ancak uzun ömürlü cihazların (gömülü yazılımlar ve
>    donanım güven kökleri) sonradan güncellenmesi çok zor olduğundan erken
>    planlama isterler.
>    *Yakın tarihli pratik zorunluluk:* Büyük tarayıcı ve işletim sistemi
>    üreticileri, belirli eski tip web sitesi sertifika otoritelerine (**P-256
>    sertifika otoritesi [CA]** anahtarları — sitenizin sertifikasını imzalayan
>    kurum) güvenmeyi **Aralık 2026 – Mart 2027** döneminde durduracaklarını
>    açıkladı (Apple'ın yeni alt otoritelere kısıtlaması 10 Aralık 2026'da
>    yürürlüğe girdi; Windows ilgili kök sertifikaları Şubat 2027'de geri
>    çekmeyi planlıyor; Apple, Chrome, Edge ve Firefox P-256 CA anahtarlarını
>    15 Mart 2027'ye kadar kapatıyor). Bu kanıtlanmış bir kırılma değil, kesin
>    bir uyumluluk tarihidir ve bu zincirleri kullanan herkese açık web
>    sitelerini etkiler.
>
> **Son haberler ne anlama geliyor?**
> - Aralık 2026'da Avrupa, Amerika Birleşik Devletleri, Birleşik Krallık ve diğer
>   ülkelerdeki resmî siber güvenlik kurumları, yaygın bazı eğrilerde *tedbir
>   amaçlı* daha büyük boyutlara geçilmesini önerdi; pratik bir saldırının
>   yayımlanmadığını da açıkça belirtti.
> - Kasım 2026 sonundaki yeni akademik çalışmalar ise görüş bildiren ABD,
>   Birleşik Krallık, Fransa ve diğer siber güvenlik kurumlarına göre yeni
>   standart kuantum sonrası algoritmaları pratikte tehdit etmiyor. Bu
>   gelişmeler beklemek için değil; **birleşik kilit** (eski ve yeniyi birlikte
>   kullanma — *hibrit*) ve ileride gerekirse yeniden değiştirebilme yeteneğini
>   koruma gerekçesidir.
>
> **İlk olarak ne yapacağız? (kademeli ve geri alınabilir)**
> 1. **Haritala:** Sistemlerimizin, uygulamalarımızın, yedeklerimizin ve
>    tedarikçilerimizin nerede eski kilit kullandığını çıkaracağız; bakamadığımız
>    yerleri de açıkça yazacağız.
> 2. **Önceliklendir:** Her verinin kaç yıl gizli kalması gerektiğine ve kesin dış
>    tarihlere (Aralık 2026 – Mart 2027 sertifika kuralları ve varsa ilgili
>    resmî takvimler) göre sıralayacağız.
> 3. **Ölç ve prova et:** Gerçek sisteme dokunmadan önce test ederek eski müşteri
>    cihazlarının dışarıda kalmayacağından emin olacağız.
> 4. **Güvenli kademelerle geç:** Gözlemle → eski + yeniyi birlikte aç → yeniyi
>    tercih et → yalnızca veriler güvenli olduğunu kanıtlarsa eskiyi kapat. Her
>    adımın denenmiş bir geri dönüş yolu olacak.
> 5. **Kanıt tut:** Neyin, ne zaman ve kimin onayıyla değiştiğini kayıt altına
>    alacağız.
>
> **Bu çeyrekte yönetimden beklenen kararlar ve bütçe**
> - **Sorumlu ve zaman:** Bir program sorumlusu atamak ve envanter ile tek bir
>   pilot sistem için sınırlı mühendislik zamanı ayırmak (henüz topyekûn yenileme
>   yok).
> - **Veri gizlilik süreleri:** Kritik kayıt ve yedeklerin kaç yıl gizli kalması
>   gerektiğini netleştirmek; böylece emeği doğru yere harcayalım.
> - **Tedarikçi sorgusu:** Bulut, ödeme, telekom ve yazılım tedarikçilerine kısa
>   bir hazırlık soru formu göndermeye onay vermek.
> - **Test ve uzman incelemesi:** Güncellenmeyen yazılım/donanım sürümlerinin
>   yenilenmesi ve yüksek değerli ya da düzenlemeye tabi sistemler için bağımsız
>   kriptografi uzmanı incelemesi bütçesi ayırmak.

---

## 8. Provenance and cross-references

- Threat claims, December 2026 advisories, and wording rules:
  [01-threat-model.md](01-threat-model.md) (read 2026-12-26).
- Canonical profile IDs, Turkey primary-source audit, and browser/OS P-256 CA
  deadlines: [03-timelines-regulation.md](03-timelines-regulation.md).
- Asset schema, `use` slugs, `classical: warned`, workspace layout:
  [05-asset-model.md](05-asset-model.md).
- Two clocks, Mosca inequality, missing-input bands: [07-risk.md](07-risk.md).
- Rehearsal matrix, traffic counters, `go / go with conditions / stop`:
  [09-rehearsal.md](09-rehearsal.md).
- Patch generation, four-stage rollout, rollback rehearsal, recovery:
  [10-patch-apply-rollback.md](10-patch-apply-rollback.md).
- Roles, gates, exceptions, vendor questionnaires, reports, evidence log:
  [11-organisation.md](11-organisation.md).
- Canonical CLI verbs, flags, exit codes, dashboard read/write rules, security
  boundaries: [12-interface.md](12-interface.md).
