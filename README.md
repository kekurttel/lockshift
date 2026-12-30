# Lockshift

**End-to-end post-quantum cryptography (PQC) migration built for AI coding agents and engineering teams.**

`map` -> `rank (2 clocks)` -> `plan` -> `fix` -> `rehearse` -> `apply` -> `prove` -> `report` — with symmetric rollback patches, zero telemetry, and a machine-readable JSON contract.

> **v0.6.0 · Source-Available License (`PolyForm Shield 1.0.0`).** Renamed in `v0.6.0` from working name `relock` to **`lockshift`** (see [ADR-0003](docs/decisions/0003-rename-relock-to-lockshift.md)). On `2026-12-28`, `lockshift` returned `404` on npm, PyPI, and the Go module proxy. No package has been published to any registry. Licensed under the **source-available** [PolyForm Shield License 1.0.0](LICENSE) (not OSI open source — see [License](#license)).

> **Honesty & Safety Notice**
> - **No fear, no countdowns.** **RSA-2048 is not publicly known to be broken today.** Planning dates come from explicit, versioned, source-linked official standards and profiles embedded in `internal/kb/` (checked `2026-12-26`; reports warn when KB data is older than 45 days). There is no single "Q-day" year and no countdown timer.
> - **Not a certification, not legal advice.** Lockshift is a technical migration and tracking tool — **not** an audit, accreditation, certification, or legal advice. High-value and regulated systems require independent review by a qualified cryptography specialist.

<p align="center">
  <img src="docs/media/pipeline-journey.gif" alt="Lockshift v0.6.0 animated 8-step migration loop: map, rank, plan, fix, rehearse, apply, prove, report with symmetric rollback" width="100%" />
</p>

## Overview Videos

<p align="center">
  <a href="docs/videos/lockshift-youtube.mp4">
    <img src="docs/videos/lockshift-youtube-thumbnail.jpg" alt="Watch the Lockshift overview video (16:9, 2m32s)" width="78%" />
  </a>
</p>

- **Full overview (16:9, 2:32):** [`docs/videos/lockshift-youtube.mp4`](docs/videos/lockshift-youtube.mp4)
- **Short vertical cut (9:16, 0:57):** [`docs/videos/lockshift-reels.mp4`](docs/videos/lockshift-reels.mp4)
- Credits & media licensing notes: [`docs/videos/README.md`](docs/videos/README.md)

## Speed in Plain English — "If It's This Fast, Why Not Switch?"

No benchmarks jargon needed. Everything below was measured on a normal laptop (`i5-12450HX`, Linux):

<p align="center">
  <img src="docs/media/speed-in-plain-english.svg" alt="Speed in plain English: 0.66s for 100,000 lines, 0.19s for a 2 MB file, +0.5 ms hybrid TLS handshake, 20 MiB single static binary, ML-KEM-768 3.7x faster encaps than X25519" width="100%" />
</p>

| Everyday Question | Measured Answer |
|---|---|
| How long to scan **100,000 lines of code** across 10 languages? | **`0.66 seconds`** (faster than blinking twice; target was `< 5 s`) |
| How long for one huge **2 MB source file**? | **`0.19 seconds`** (target was `< 2 s`) |
| How big is the entire tool? | **`20.05 MiB`** — one single static file, zero Docker, zero cloud, zero account |
| How fast is filtering **10,000 findings** in the dashboard? | **`~3 ms`** (`< 0.3 s` cold open) |
| Does hybrid post-quantum TLS slow down a website? | **Less than `1 ms` per handshake** (`RSA-2048`: `2.94 ms` -> `3.36 ms`, `P-384`: `2.66 ms` -> `3.18 ms`, `P-256`: `1.08 ms` -> `1.59 ms` in Go `1.27.5` loopback tests) |
| How fast is `ML-KEM-768` itself vs `X25519`? | **`26,890` vs `7,188` encaps/s (`3.7x` faster)** and **`16,069` vs `13,533` decaps/s** (`OpenSSL 4.1.1`) |
| How many private keys leaked or unconfirmed servers probed? | **`0` leaked** (`canary_hits: 0`) · **`0` unconfirmed packets** |

**The honest catch:** CPU speed is not what blocks post-quantum migration. What blocks teams is **finding where RSA/ECC hides**, **silent config traps** (like OpenSSL `:` vs `/`), **oversized `ML-DSA` cookies**, and **making sure old clients do not break**. That is what Lockshift handles — safely, locally, and with a rollback patch for every change.

---

## Use With AI Coding Agents (Primary Workflow)

Lockshift is designed first for coding agents (**OpenCode**, **Claude Code**, **Codex**, and any harness supporting the Agent Skills format and JSON CLIs). Every core command supports `--json`, strict exit codes, and a single self-describing contract.

### 1. Install the Agent Skill (`npx skills add`)

```bash
# Global install (~/.agents/skills/lockshift — portable across harnesses)
npx skills add kekurttel/lockshift --skill lockshift -g -a opencode -y
npx skills add kekurttel/lockshift --skill lockshift -g -a claude-code -y
npx skills add kekurttel/lockshift --skill lockshift -g -a codex -y

# Project-local install (writes .agents/skills/lockshift + skills-lock.json)
npx skills add kekurttel/lockshift --skill lockshift -p -a opencode -y --copy

# Offline install from a local clone (no network)
npx skills add ./skills/lockshift -a opencode -y
```

*Private repository note:* `npx skills add` uses your existing Git credentials. On a machine signed in with `gh auth login`, HTTPS works directly (`gh auth setup-git` if Git does not have credentials wired yet). Check installed skills with `npx skills ls -g -a opencode`.

Skill files shipped in [`skills/lockshift/`](skills/lockshift/SKILL.md):
- [`SKILL.md`](skills/lockshift/SKILL.md) — workflow, JSON shapes, exit codes, and **Autonomous vs Supervised Mode** rules.
- [`references/agent-recipes.md`](skills/lockshift/references/agent-recipes.md) — copy-paste JSON workflows for agents.
- [`references/recipes-quickref.md`](skills/lockshift/references/recipes-quickref.md) — 10 automated patch recipes vs guidance-only items and real lab traps.
- [`references/honesty-and-safety.md`](skills/lockshift/references/honesty-and-safety.md) — threat framing, `classical: warned`, regulatory boundaries, and prompt-injection rules.

### 2. Inspect the Machine-Readable Contract

```bash
lockshift --json agent --workspace <dir>
```

`lockshift-agent-v1` returns all **26 commands**, flags, exit codes, enums, JSON output shapes, and hard safety rules — so agents do not have to guess flags or scrape prose.

<p align="center">
  <img src="docs/media/agent-workflow.gif" alt="Animated AI agent workflow installing lockshift skill via npx, checking lockshift-agent-v1 contract, choosing autonomous mode, scanning, ranking, rehearsing, applying, and proving" width="100%" />
</p>

### 3. Autonomous vs Supervised Mode

Before editing any file, the `lockshift` skill instructs the agent to ask the user **once**:
- **Supervised (default):** asks confirmation before every `apply --yes` and `back --yes`.
- **Autonomous (opt-in):** user grants upfront permission to run reversible steps (`fix -> rehearse -> back --rehearse -> apply --dry-run -> apply --yes -> prove`) without asking at each step.

Hard invariants remain enforced in **both** modes:
- Clean git working tree and symmetric `back.patch` required on every apply.
- `rehearse` must pass (agents never bypass a `stop` verdict).
- Private keys are never printed, copied, logged, or hashed (`canary_hits: 0`).
- Unconfirmed hosts are never probed (strict SSRF guard, local confirmation outside git at `~/.config/lockshift/confirmations.json`).
- Irreversible steps still require an explicit `--confirm-irreversible <token>` (`--yes` never replaces it).

### 4. Typical Agent Loop (JSON)

```bash
lockshift --workspace <dir> --json doctor
lockshift --workspace <dir> init --path solo --profile baseline-nist --json
lockshift --workspace <dir> scan --json
lockshift --workspace <dir> --json risk
lockshift --workspace <dir> --json plan
lockshift --workspace <dir> --json fix <step-id> --stage allow
lockshift --workspace <dir> --json rehearse <step-id> --stage allow
lockshift --workspace <dir> --json back <step-id> --rehearse
lockshift --workspace <dir> --json apply <step-id> --dry-run
# Supervised: pause for confirmation. Autonomous: only after upfront opt-in.
lockshift --workspace <dir> --json apply <step-id> --yes
lockshift --workspace <dir> --json prove <step-id> --expect post
```

Exit codes: `0` ok · `1` findings or gate blocked · `2` usage / config / dirty tree · `3` incomplete scan or unconfirmed/failed probe. With `--json`, errors stay on `stderr` and `stdout` stays pure JSON.

### 5. Native MCP Server, Diff/Drift, Telemetry, Offline PCAP & Exports

All zero-dependency inside the same single static binary:

```bash
# Built-in stdio MCP server (12 read/plan/rehearse/draft-fix/verify tools;
# NEVER exposes apply --yes, back --yes, or --confirm-irreversible)
lockshift mcp --workspace <dir>

# Compare two inventory or probe JSON snapshots (exit 1 on regression with flag)
lockshift diff old.json new.json --format md --fail-on-regression

# Detect config-vs-live drift (e.g. tiered / in nginx.conf vs classical live probe)
lockshift drift --config nginx.conf --probe probe.json --fail-on-drift

# Aggregate hybrid vs classical TLS share from NGINX logs (PII-free: drops IPs/UAs/paths)
lockshift nginx-stats access.log --format md

# Offline libpcap TLS/SSH handshake analyzer (no decryption, no live capture)
lockshift pcap capture.pcap --format md

# Offline Nmap XML importer (adds open TLS/SSH endpoints strictly as unconfirmed hosts)
lockshift import nmap scan.xml

# New compliance & agent guardrail exports
lockshift report --type openvex --out lockshift.openvex.json     # OpenVEX v0.2.0
lockshift report --type prom --out lockshift.prom                # Prometheus gauges
lockshift report --type agent-rules --out AGENTS.pqc.md          # AGENTS.md / CLAUDE.md rules (EN/TR)
```

For CI pipelines, a composite GitHub Action is included at [`action.yml`](action.yml) (runs `lockshift ci`, writes SARIF, and appends optional diff/drift summaries to `$GITHUB_STEP_SUMMARY`).

---

## How It Works (Real Lab Measurements)

### Trap 1: OpenSSL `:` Flat List vs `/` Tiered Preference

In OpenSSL `3.5+` and `4.x`, groups joined by `:` share the **same priority tier**. A client that offers both `X25519MLKEM768` (`4588`) and `X25519` (`29`) while sending only an `X25519` key share silently negotiates **classical `X25519`** with no `HelloRetryRequest`. Tiered `/` syntax forces HRR to negotiate `X25519MLKEM768`.

<p align="center">
  <img src="docs/media/openssl-hrr-trap.gif" alt="Animated TLS handshake diagram comparing OpenSSL flat colon list silent downgrade to X25519 vs tiered slash list enforcing HRR to X25519MLKEM768" width="100%" />
</p>

*(Verified on host `OpenSSL 4.1.1`, Podman `OpenSSL 3.5.10` / `nginx 1.26.3`, `Node v24.24.0`, and `PostgreSQL 18.7` — raw logs in [`lab/results/openssl-4.1.1-hrr-wire.txt`](lab/results/openssl-4.1.1-hrr-wire.txt) and [`lab/results/SUMMARY.md`](lab/results/SUMMARY.md).)*

### Trap 2: Two Separate Clocks & Measured JWT Cookie Budgets

Confidentiality (`read-later`) and authenticity (`forge-later`) are tracked separately alongside fixed public-CA browser/OS P-256 cutoff dates — never collapsed into one blended score. Real `ML-DSA` JWT cookies also collide with the `4,096 B` browser cookie ceiling, which `lockshift rehearse` catches before deployment.

<p align="center">
  <img src="docs/media/two-clocks-jwt-sizes.svg" alt="Two separate clocks diagram and real-signed Go 1.27.5 ML-DSA JWT Set-Cookie byte budgets against the 4096 B browser cookie limit" width="100%" />
</p>

---

## Dashboard (Dark Mode & Light Mode)

For humans reviewing an agent's work, `lockshift serve --port 0` starts a hardened, loopback-only (`127.0.0.1`) dashboard with zero external assets, strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'`), single-use auth-code exchange, and built-in English/Turkish UI switching. The dashboard is strictly read-only for code and never applies patches.

| Dark Mode | Light Mode |
|---|---|
| ![Lockshift Dashboard Dark Mode](docs/screenshots/dashboard-dark.png) | ![Lockshift Dashboard Light Mode](docs/screenshots/dashboard-light.png) |

*(Captured via headless Chromium at `1280×800` 2× DPR against `lockshift v0.6.0` with `0` console errors and `0` external requests. Includes 7 views: Overview, Map, Plan, Step, Vendors, Evidence, and Knowledge.)*

---

## Install (Pre-built Binaries or Build From Source)

No compiler required: grab a static pre-built binary from GitHub Releases (produced by [`.github/workflows/release.yml`](.github/workflows/release.yml) as draft releases on `v*` tags) **or** build reproducibly from source.

### Option A: Pre-built Static Binaries

Archives include `lockshift`, `LICENSE`, `NOTICE`, and `README.md`, with checksums in `SHA256SUMS.txt`:

| OS / Arch | Archive |
|---|---|
| Linux `x86_64` | `lockshift_<version>_linux_amd64.tar.gz` |
| Linux `arm64` | `lockshift_<version>_linux_arm64.tar.gz` |
| macOS `x86_64` | `lockshift_<version>_darwin_amd64.tar.gz` |
| macOS `arm64` | `lockshift_<version>_darwin_arm64.tar.gz` |

*Platform note:* `windows/amd64` is not yet supported because file-safety and locking guards use Unix-only syscalls (`O_NOFOLLOW`, `Stat_t`, `Flock`).

```bash
# After downloading the matching archive and SHA256SUMS.txt from Releases:
sha256sum -c --ignore-missing SHA256SUMS.txt
tar -xzf lockshift_0.6.0_linux_amd64.tar.gz
install -m 0755 lockshift_0.6.0_linux_amd64/lockshift ~/.local/bin/lockshift
lockshift version && lockshift doctor
```

### Option B: Build From Source (Reproducible Static Binary)

Lockshift builds as a single static Go `1.27.5` binary (`CGO_ENABLED=0`, zero runtime dependencies).

```bash
# Build reproducible static binary twice and verify identical SHA-256
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /tmp/lockshift-a ./cmd/lockshift
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /tmp/lockshift-b ./cmd/lockshift
sha256sum /tmp/lockshift-a /tmp/lockshift-b

# Verify static linkage and size (< 30 MB budget)
ldd /tmp/lockshift-a           # expected: "not a dynamic executable"
ls -lh /tmp/lockshift-a        # v0.6.0 measured: 21,027,331 bytes (20.05 MiB)

# Install locally
install -m 0755 /tmp/lockshift-a ~/.local/bin/lockshift
lockshift version && lockshift doctor
```

Verified `v0.6.0` reproducibility check (`./scripts/clean-install-test.sh`, exit `0`):
- Build A & B SHA-256: `e2ab5a9897f6d64bb9af6c467ba605b754da8d55e02605e6f3db74d2e3faa1fb` (identical)
- Size: `21,027,331` bytes (`20.05 MiB`, budget `< 30,000,000` bytes)
- `ldd`: `not a dynamic executable`
- Verified offline inside a Go-less, git-less rootless Podman container (`docker.io/library/debian:trixie-slim`, `--rm`, `--network=none`): checksum verification & corrupted-byte rejection, `version`, `doctor`, `lockshift --non-interactive`, HTML reports, `lockshift serve` loopback auth (`401` -> `303`), read-only `HOME`, non-git directories, and Unicode paths with spaces.

---

## CLI Quickstart (Humans)

```bash
# Guided onboarding in any repository (scans locally + max 3 questions)
lockshift --non-interactive --lang en          # --lang tr for Turkish output/reports

# Full lifecycle
lockshift init --path company --profile baseline-nist
lockshift scan
lockshift probe --host 127.0.0.1:443 --confirm --allow-private
lockshift probe --host 127.0.0.1:443
lockshift risk
lockshift plan
lockshift fix <step-id> --stage allow
lockshift rehearse <step-id> --stage allow
lockshift back <step-id> --rehearse
lockshift apply <step-id> --dry-run
lockshift apply <step-id> --yes
lockshift prove <step-id> --expect post
lockshift back <step-id> --yes                 # byte-identical rollback

# Reports, CBOM, SARIF & dual-signed evidence (Ed25519 + ML-DSA-65)
lockshift report --type management --format html --lang en --out mgmt-en.html
lockshift report --type assessor --format html --lang en --out assessor-en.html
lockshift report --type status --format md --redacted --out STATUS.md
lockshift report --type cbom --format json --out cbom.json
lockshift report --type sarif --format json --out results.sarif
lockshift report --type csv --out inventory.csv
lockshift evidence keygen --out ~/.config/lockshift/keys
lockshift evidence sign --key ~/.config/lockshift/keys/key.json
lockshift evidence verify --pubkey ~/.config/lockshift/keys/pub.json

# Hardened loopback dashboard
lockshift serve --port 0 --lang en
```

### Three Guided Paths

| | Solo Developer (`solo`) | Open-Source Community (`community`) | Company (`company`) |
|---|---|---|---|
| Start | `lockshift` in a repo | `lockshift` in a repo, public answers | Multi-system workspace |
| First view | Next 3 actionable steps | Redacted `STATUS.md` + badge JSON + issues | Inventory by system, owner, and vendor |
| Decisions | Alone | Maintainers via pull request | Roles (`owner`, `approver`, `security-lead`, `auditor`) |
| Plan | Ordered checklist | Milestones & compatibility notes | Waves with deadlines, exceptions, vendor tracking |
| Gates & Proof | `lockshift ci` check | Redacted status + hash-chained evidence | Rehearsal gate, SoD flags, Assessor Evidence Package |

---

## What Lockshift Finds (Detection)

Detection is static-first (zero scanned code execution) plus opt-in active probing of locally confirmed hosts.

| Category | Scope Covered | Honest Limits |
|---|---|---|
| **Source code (10 languages)** | Go (`go/ast` + stdlib), Python, JavaScript/TypeScript, Java, Kotlin, C#, C/C++, Rust, PHP, Ruby | Hand-written non-backtracking lexers for 9 languages; `use` inference (`U1`-`U10`) leaves unknown callers as `unknown`. |
| **Server & service configs** | `Dockerfile`/`Containerfile`, `nginx`, `Apache`, `HAProxy`, `Caddy`, `Traefik`, `Envoy`, `sshd_config`, `ssh_config`, `Postfix`, `Dovecot`, `PostgreSQL`, `MySQL`, `openssl.cnf`, `java.security`, `strongSwan`, `OpenVPN`, `WireGuard` | Heuristic line/block parsers; complex templated configs and runtime overrides (`ALTER SYSTEM`) may be missed. |
| **IaC, K8s, CI & shell** | Terraform (`.tf`/`.tfvars`), Kubernetes/cert-manager YAML, GitHub Actions/GitLab CI, shell scripts & `Makefile` | Detects missing `ssl_policy` on `aws_lb_listener`, `aws_kms_key`, `cosign`/`gpg`, `openssl genrsa`, `ssh-keygen`, `age-keygen`. |
| **Dependencies** | `go.mod`, npm, PyPI, Cargo, Maven (`pom.xml`), NuGet (`.csproj`), Composer, Bundler | Package classification (`T`/`C`/`J`/`P`/`W`) + Go `godebug`/version gate. |
| **SQL DDL** | `.sql` column definitions (e.g. `BINARY(256)` wrapped keys / signatures) | Flags narrow columns; does not inspect live databases. |
| **Keys & certificates** | PEM (`PRIVATE KEY`, `ENCRYPTED PRIVATE KEY`, `RSA`/`EC`/`DSA`/`OPENSSH`, `PUBLIC KEY`), X.509/CRL, OpenSSH public keys, JWK (`RSA`/`EC`/`OKP`/`AKP`) | Zero-leak structural parsing only; private key material is never emitted or hashed. Truncated DER reports `parse-error` (`incomplete`). |
| **Active probes (opt-in)** | Raw TLS ClientHello (`Instrument R`: T1-T10, HRR sentinel, 3x stability), chain capture (`T11`/`T12`), 8 STARTTLS protocols (`smtp`, `imap`, `pop3`, `ldap`, `postgresql`, `mysql`, `ftp`, `xmpp`), SSH KEXINIT & host keys | Requires local user confirmation outside git; SSRF-hardened; zero SSH user auth. |
| **External imports** | CycloneDX 1.6/1.7 (JSON/XML), SPDX, SARIF 2.1.0, AWS KMS JSON, Kubernetes Secret YAML, Vault, `keytool`, CSV | Secret fields (`value`, `data`, `stringData`, `binaryData`, `last-applied-configuration`, `managedFields`) are dropped unread. |

---

## What Lockshift Actually Transforms (Patch & Rollback)

Lockshift **does not** auto-migrate arbitrary application code in all 10 languages. Automated deterministic patch + rollback bundles (`forward.patch`, `back.patch`, `README.md`) exist **only** for the 10 recipes below; every other recipe produces a **guidance-only `README.md`** bundle.

| Recipe ID | Automated Patch | What It Changes | Honest Limit / External Action |
|---|---|---|---|
| `nginx-tls-hybrid` | **Yes** | Tiered `ssl_ecdh_curve` (`/` syntax), Stage `observe` non-PII `log_format tls_pqc`, Stage `disable` hybrid-only; drops overriding `ssl_conf_command Groups`. | Run `nginx -t && nginx -s reload`. |
| `openssl-conf-hybrid` | **Yes** | Tiered hybrid `Groups` in `openssl.cnf`. | Restart daemons reading `OPENSSL_CONF`. |
| `go-tls-hybrid` | **Yes** | `go.mod` version gate / `godebug` and `crypto/tls` hybrid configuration. | Rebuild, test, and restart Go service. |
| `ssh-kex-hybrid` | **Yes** | Prepends `mlkem768x25519-sha256` in `sshd_config` (`^` syntax, keeping P-256). | Run `sshd -t && systemctl reload sshd`. |
| `postgres-tls-hybrid` | **Yes** | Sets PostgreSQL 18+ `ssl_groups` to tiered hybrid list. | `ALTER SYSTEM` shadows `postgresql.conf`; `lockshift prove` currently checks `ssl_ecdh_curve` on `.conf` files. |
| `haproxy-tls-hybrid` | **Yes** | Tiered hybrid `ssl-default-bind-curves` / server curves. | Validate with `haproxy -c -f` and reload. |
| `apache-tls-hybrid` | **Yes** | Tiered hybrid `SSLOpenSSLConfCmd Groups` in `mod_ssl`. | Stock `mod_ssl` does not log negotiated TLS 1.3 group. |
| `node-tls-pqc` | **Yes** | Tiered hybrid `ecdhCurve` in Node.js TLS options. | Verify `process.versions.openssl` and restart. |
| `cloud-aws-alb-cloudfront` | **Yes** | Sets Terraform `aws_lb_listener` `ssl_policy` to PQ hybrid policy. | Live listener changes only on `terraform apply`. |
| `sql-column-widen` | **Yes** | Additive widening to `VARBINARY(4096)` for PQ envelopes/signatures. | Keep widened columns while PQ rows or readers exist. |
| All other KB recipes (`ssh-host-user-keys`, `jwt-jws-jwe-migration`, `java-kotlin-tls-pqc`, `mail-smime-pqc`, `vpn-wireguard-psk`, `sig-documents-ltv`, `pki-hsm-readiness`, etc.) | **Guidance-only** | Documents honest outcome (`wait and monitor`, `front with a hybrid edge`, or `ask vendor`). | **No automated code edit** — requires vendor upgrade, manual refactor, or future standards maturity. |

---

## Benchmarks (Honest Measured Results — `v0.5.0`)

All figures below come verbatim from `bench/results/v0.5.0-held-out.json`, `bench/results/v0.5.0-dev.json`, and `bench/results/v0.5.0-perf.json`, generated on `2026-12-26` from `v0.5.0` (commit `8d796a3`, scorer SHA `1df4a20cfe2a40fc`). Percentages in this section are checked by Gate G8 (`go run ./bench/check-numbers`).

**Corpus provenance (`bench/PROVENANCE.md`):** 148 original synthetic cases written and labelled independently of rule authors (`bench-labeller`), split deterministically 70% `dev` (103 cases) / 30% `held-out` (45 cases, 90 SHA-256-locked files stored outside git at `bench/held-out.sha256`, manifest `64fef75e976d480b`). **Run #1 of 3** held-out runs has been used (`bench/HELD_OUT_RUNS.md`). **No rules were tuned after running held-out.**

### Held-Out Set (`v0.5.0-held-out.json`, Run #1 of 3 — NEVER tuned on)

> On our own held-out set (`n = 30` code cases, `27` labelled places across 10 languages, written by us and labelled independently of the rules), `v0.5.0` found **58.3%** of the places (`recall`, `16` TP / `11` FN) and **71.7%** of its findings were right (`precision`, `16` TP / `5` FP, macro F1 **64.3%**). **Weakest language: `python` (0.0%, `0/2` found, `1` FP).** False certainty was **20.4%**, honest unknown **66.7%**, hard-negative rate **0.0%** on code (and **33.3%** on SQL), `use` accuracy **39.8%**, and `params` accuracy **97.2%**. Secret canary hits: **`0`**.

*(Macro numbers are unweighted means across the 10 languages; per-stratum rows carry exact 95% Wilson confidence intervals.)*

| Stratum | Cases | TP / FP / FN | Precision (95% Wilson CI) | Recall (95% Wilson CI) | F1 | HN-Rate (num/den) | False Certainty |
|---|---:|---:|---:|---:|---:|---:|---:|
| **`code-macro` (10 langs)** | 30 | 16 / 5 / 11 | 71.7% | 58.3% | 64.3% | 0.0% | 20.4% |
| `cpp` | 3 | 1 / 1 / 2 | 50.0% (9.5–90.5%) | 33.3% (6.1–79.2%) | 40.0% | 0.0% (0/1) | 0.0% |
| `csharp` | 3 | 1 / 0 / 2 | 100.0% (20.7–100.0%) | 33.3% (6.1–79.2%) | 50.0% | 0.0% (0/2) | 0.0% |
| `go` | 3 | 4 / 0 / 0 | 100.0% (51.0–100.0%) | 100.0% (51.0–100.0%) | 100.0% | 0.0% (0/0) | 0.0% |
| `java` | 3 | 2 / 1 / 1 | 66.7% (20.8–93.9%) | 66.7% (20.8–93.9%) | 66.7% | 0.0% (0/0) | 50.0% |
| `js` | 3 | 1 / 1 / 1 | 50.0% (9.5–90.5%) | 50.0% (9.5–90.5%) | 50.0% | 0.0% (0/1) | 100.0% |
| `kotlin` | 3 | 3 / 0 / 0 | 100.0% (43.9–100.0%) | 100.0% (43.9–100.0%) | 100.0% | 0.0% (0/0) | 33.3% |
| `php` | 3 | 1 / 0 / 0 | 100.0% (20.7–100.0%) | 100.0% (20.7–100.0%) | 100.0% | 0.0% (0/3) | 0.0% |
| **`python` (weakest)** | 3 | 0 / 1 / 2 | 0.0% (0.0–79.3%) | 0.0% (0.0–65.8%) | 0.0% | 0.0% (0/2) | 0.0% |
| `ruby` | 3 | 2 / 0 / 2 | 100.0% (34.2–100.0%) | 50.0% (15.0–85.0%) | 66.7% | 0.0% (0/0) | 0.0% |
| `rust` | 3 | 1 / 1 / 1 | 50.0% (9.5–90.5%) | 50.0% (9.5–90.5%) | 50.0% | 0.0% (0/1) | 0.0% |
| `config` (infra) | 8 | 2 / 2 / 6 | 50.0% (15.0–85.0%) | 25.0% (7.1–59.1%) | 33.3% | 0.0% (0/2) | 0.0% |
| `deps` (infra) | 3 | 0 / 0 / 0 | — (inv 0/7/7) | — (inv 0/7/7) | 0.0% | 0.0% (0/1) | — |
| `import` (infra) | 2 | 0 / 3 / 3 | 0.0% (0.0–56.1%) | 0.0% (0.0–56.1%) | 0.0% | 0.0% (0/0) | 0.0% |
| `sql` (infra) | 2 | 1 / 0 / 1 | 100.0% (20.7–100.0%) | 50.0% (9.5–90.5%) | 66.7% | **33.3%** (1/3) | 0.0% |

Held-out `config` posture accuracy was **33.3%** (`2/6`). Sample sizes are small (`n = 3` cases per language), producing wide Wilson intervals — treat these as baseline measurements, not final 1.0 performance.

### Dev Set (`v0.5.0-dev.json` — *tuned on this set, expect less*)

| Stratum | Cases | TP / FP / FN | Precision (95% Wilson CI) | Recall (95% Wilson CI) | F1 | HN-Rate (num/den) | False Certainty |
|---|---:|---:|---:|---:|---:|---:|---:|
| **`code-macro` (10 langs)** | 70 | 45 / 4 / 11 | 92.6% | 80.2% | 85.9% | 0.0% | 5.8% |
| `cpp` | 7 | 3 / 0 / 2 | 100.0% (43.9–100.0%) | 60.0% (23.1–88.2%) | 75.0% | 0.0% (0/3) | 0.0% |
| `csharp` | 7 | 4 / 0 / 1 | 100.0% (51.0–100.0%) | 80.0% (37.6–96.4%) | 88.9% | 0.0% (0/2) | 0.0% |
| `go` | 7 | 6 / 1 / 1 | 85.7% (48.7–97.4%) | 85.7% (48.7–97.4%) | 85.7% | 0.0% (0/6) | 0.0% |
| `java` | 7 | 3 / 0 / 1 | 100.0% (43.9–100.0%) | 75.0% (30.1–95.4%) | 85.7% | 0.0% (0/4) | 33.3% |
| **`js` (tied weakest)** | 7 | 4 / 1 / 2 | 80.0% (37.6–96.4%) | 66.7% (30.0–90.3%) | 72.7% | 0.0% (0/3) | 25.0% |
| `kotlin` | 7 | 4 / 0 / 0 | 100.0% (51.0–100.0%) | 100.0% (51.0–100.0%) | 100.0% | 0.0% (0/4) | 0.0% |
| **`php` (tied weakest)** | 7 | 4 / 1 / 2 | 80.0% (37.6–96.4%) | 66.7% (30.0–90.3%) | 72.7% | 0.0% (0/2) | 0.0% |
| `python` | 7 | 7 / 0 / 1 | 100.0% (64.6–100.0%) | 87.5% (52.9–97.8%) | 93.3% | 0.0% (0/3) | 0.0% |
| `ruby` | 7 | 4 / 1 / 1 | 80.0% (37.6–96.4%) | 80.0% (37.6–96.4%) | 80.0% | 0.0% (0/4) | 0.0% |
| `rust` | 7 | 6 / 0 / 0 | 100.0% (61.0–100.0%) | 100.0% (61.0–100.0%) | 100.0% | 0.0% (0/3) | 0.0% |
| `config` (infra) | 19 | 16 / 3 / 4 | 84.2% (62.4–94.5%) | 80.0% (58.4–91.9%) | 82.1% | 0.0% (0/3) | 0.0% |
| `deps` (infra) | 7 | 1 / 0 / 0 | 100.0% (20.7–100.0%) | 100.0% (20.7–100.0%) | 100.0% | 0.0% (0/0) | 0.0% |
| `import` (infra) | 3 | 2 / 0 / 1 | 100.0% (34.2–100.0%) | 66.7% (20.8–93.9%) | 80.0% | 0.0% (0/1) | 0.0% |
| `sql` (infra) | 4 | 1 / 0 / 0 | 100.0% (20.7–100.0%) | 100.0% (20.7–100.0%) | 100.0% | 0.0% (0/1) | 0.0% |
| `keys` (dynamic) | 6 | 2 / 2 / 2 | 50.0% (15.0–85.0%) | 50.0% (15.0–85.0%) | 50.0% | 0.0% (0/1) | 50.0% |

Dev `keys` coverage honesty was **100.0%** (`1/1` corrupt DER flagged incomplete). Dev `config` posture accuracy was **56.2%** (`9/16`). Secret canary hits: **`0`**. Dev `use` accuracy **64.9%**, `params` accuracy **76.5%**, honest unknown **50.8%**.

### Explicit False Positives & Misses Observed (`v0.5.0-dev.json`)

The dev run recorded `11` unmatched findings across code (`4`), config (`3`), SQL (`2`), and keys (`2`):
- **Code FPs (4):** `go` (`lang/go/src-go-06/helper_ecdh.go:9` `XDH` vs label `X25519`), `js` (`lang/js/src-js-02/tlsServer.js:6` `ECDH`), `php` (`lang/php/src-php-02/sign_doc.php:3` `unknown`), `ruby` (`lang/ruby/src-rb-06/tls_opts.rb:6` `P-256`).
- **Config FPs (3):** `config/k8s/cfg-k8s-02/secret-tls.yaml:6` (`TLS`), `config/nginx/cfg-nginx-04/nginx-rsakt.conf:4` (`TLS`), `config/ssh/cfg-sshd-01/sshd_config:4` (`SHA-1`).
- **SQL FPs (2):** `sql/sql-02/device_keys.sql:3` (`unknown`), `sql/sql-03/client_certs.sql:4` (`unknown`).
- **Keys FPs (2):** `keys/key-jwk-ec/signing.jwk:1` (`ECDSA` vs `P-256` label), `keys/key-p256-ca/ca.crt:1` (`ECDSA` vs `P-256` label).
- **Notable misses (dev FN summary):** `11` code FNs (`cpp` 2, `csharp` 1, `go` 1, `java` 1, `js` 2, `php` 2, `python` 1, `ruby` 1), `4` config FNs, `1` import FN, `2` keys FNs. Held-out aggregates show larger recall gaps on `python`, `config`, `import`, and `deps`/`sql` inventory matching.

### Performance (`bench/results/v0.5.0-perf.json`, median of 5 runs)

| Metric | Measured Result | Runs (ms) | Budget (`spec/14 §11`) |
|---|---:|---|---:|
| 100,000-line multi-language repo (100 files, 10 langs) | **`658.3 ms` (`0.658 s`)** | `625.21, 626.2, 658.3, 680.63, 676.34` | `< 5 s` |
| Single 2 MiB file (`large.py`, `2,097,152` bytes) | **`187.53 ms` (`0.188 s`)** | `225.52, 240.25, 187.53, 183.87, 184.6` | `< 2 s` |
| Static binary size (`CGO_ENABLED=0 -trimpath -buildvcs=false`) | **`20,061,117` bytes (`19.13 MiB`)** | — | `< 30 MB` |

Hardware: `12th Gen Intel(R) Core(TM) i5-12450HX` (12 logical cores), `23.24 GiB` RAM, `Linux 7.3.9-1-cachyos (x86_64)`, `go version go1.27.5 linux/amd64`.

### What Is Not Covered

- Smaller corpus than the `1.0` target (`148` synthetic cases vs `720` static + `20` real repos).
- **No inter-annotator agreement (Cohen's kappa)** yet (single independent labeller in Stage 1).
- **No real-world repository sampling** benchmarked yet.
- **No live third-party scanner head-to-head benchmark** executed (requires owner approval).
- **Out of scope by design:** QKD, hardware RNGs, blockchain consensus, production key management, automated deployment, and live database inspection.
- **Static limits:** dynamically constructed algorithm strings, macro-generated code, compiled binaries without source/SBOM, runtime-overridden configs (e.g. PostgreSQL `ALTER SYSTEM`), and broken syntax in lexer-parsed languages (non-Go).

---

## Before / After Proof Showcase (`v0.6.0`)

Three deliberately vulnerable sample systems (`DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY`) are verified end-to-end by `./samples/run.sh all` (exit `0`, ~20 s, Lockshift `v0.6.0`, Go `1.27.5`, `OpenSSL 4.1.1 1 Dec 2026`). Ephemeral keys/certs live strictly in `/tmp/lockshift-samples-*` and are deleted on exit.

| Sample | Path | Assets | Verified Proof Highlights | Details |
|---|---|---:|---|---|
| **`webshop`** | `solo` | 16 | OpenSSL 4.1.1 loopback TLS 1.3: `classical-only` (`X25519`, `29`) -> `hybrid-preferred` (`X25519MLKEM768`, `4588`) -> rollback `classical-only`; legacy `-groups X25519` succeeds on tiered `/` and fails (`SSL alert number 40`) on hybrid-only; `CERT-P256-CA` `392 B` DER (`private-pki`); `rehearse` W7 cookie budget `stop` (`4764 B > 4096 B`); 4 patch/rollback cycles clean; W14 exit `3` -> complete; W13 canary 0 leaks | [webshop-before-after.md](samples/results/webshop-before-after.md) |
| **`openlib`** | `community` | 9 | Rust `x25519_dalek` & `ed25519_dalek` public API stays `use=unknown`; 3 CI signing assets classified `code-signing`; redacted `STATUS` leaks 0 local paths; `lockshift ci` exits `1` on added RSA call | [openlib-before-after.md](samples/results/openlib-before-after.md) |
| **`company`** | `company` | 17 | 6 vendor states (`vendor-overdue` & `vendor-conflict` flagged); expired reopened `exc-portal-001` & `self_approved` flagged; unconfirmed host exited `3` with **0 TCP connections**; company rehearsal gate blocked `apply`; `cloud-aws-alb-cloudfront` patch/rehearse/apply/prove/back clean; management == assessor totals (`17` assets) | [company-before-after.md](samples/results/company-before-after.md) |

Raw transcripts & measured wire bytes: [samples/results/SUMMARY.md](samples/results/SUMMARY.md) and [samples/results/openssl-handshake-before-after.txt](samples/results/openssl-handshake-before-after.txt).

*(Note: `lockshift prove` now supports both `ssl_groups` for PostgreSQL/OpenSSL `.conf` files and `ssl_ecdh_curve` for nginx, catching flat `:` traps cleanly.)*

---

## Related Tools (Documentation-Only Comparison)

> **None of the third-party tools below was downloaded, installed, or executed** (per repository policy). Descriptions are drawn strictly from public GitHub descriptions recorded in [`research/github-pqc-tools-a.txt`](research/github-pqc-tools-a.txt) and [`research/github-pqc-tools-b.txt`](research/github-pqc-tools-b.txt) on `2026-12-26`. This table is informational and makes no claim of exclusivity or superiority.

| Tool | License | Primary Focus (from public docs) | Source Ref |
|---|---|---|---|
| `cbomkit/cbomkit` | Apache-2.0 | Toolset for Cryptography Bill of Materials (CBOM) | `research/github-pqc-tools-b.txt` |
| `cbomkit/sonar-cryptography` | Apache-2.0 | SonarQube plugin detecting crypto in source code and generating CBOM | `research/github-pqc-tools-b.txt` |
| `cbomkit/cbomkit-theia` | Apache-2.0 | Detecting crypto assets in container images and directories; CBOM output | `research/github-pqc-tools-b.txt` |
| `XiantingWu/PQCensus` | Apache-2.0 | Evidence-grounded crypto inventory and PQC migration planning for repos | `research/github-pqc-tools-a.txt` |
| `Nextron-Labs/KEMtrail` | Apache-2.0 | Rust scanner for network services and classical crypto dependencies | `research/github-pqc-tools-a.txt` |
| `PelagionRobotics/pelagion-quantum-handshake` | MIT | Hybrid TLS (`X25519MLKEM768`) verification, pytest client testing, endpoint probes | `research/github-pqc-tools-a.txt` |
| `csnp/cryptoscan` / `cryptodeps` | Apache-2.0 | Codebase & dependency crypto discovery (QRAMM Toolkit) | `research/github-pqc-tools-b.txt` |
| `oleg-vdv/proofbyte` | MIT | CBOM and tamper-evident compliance evidence logs | `research/github-pqc-tools-a.txt` |
| **Lockshift (`v0.6.0`)** | PolyForm Shield 1.0.0 | Agent-first JSON contract + `npx skills add` + stdio MCP server + static scan + opt-in probes + dual-clock risk + wave plan + loopback rehearsal + patch/rollback (10 recipes) + diff/drift/NGINX log stats + offline PCAP/Nmap import + hash-chained dual-signed evidence + OpenVEX/Prom/EN/TR reports & dashboard | This repo |

---

## License

Lockshift is **source-available** (not OSI-approved open source) under the **[PolyForm Shield License 1.0.0](LICENSE)** (`Required Notice` in [NOTICE](NOTICE)).

- **Allowed:** You may use, run, build from source, and modify Lockshift for your own code, repositories, and internal systems (including commercial organizations).
- **Not allowed:** You may not copy, fork, distribute, or offer a competing product or service based on Lockshift.
- *Disclaimer:* This summary is informational, not legal advice; read the full [LICENSE](LICENSE) text and consult legal counsel before commercial reliance.

---

## Documentation & Decisions

- Current status & environment: [STATUS.md](STATUS.md)
- Architecture & conventions: [docs/decisions/0001-initial-architecture.md](docs/decisions/0001-initial-architecture.md)
- Stage 5 release record: [docs/decisions/0002-stage5-release.md](docs/decisions/0002-stage5-release.md)
- Rename decision (`relock` -> `lockshift`): [docs/decisions/0003-rename-relock-to-lockshift.md](docs/decisions/0003-rename-relock-to-lockshift.md)
- Full specifications (`00`-`14`) and review closure (`140 / 140`): [spec/00-overview.md](spec/00-overview.md), [spec/REVIEW.md](spec/REVIEW.md)
- Lab verification logs (`OpenSSL 3.5.10`/`4.1.1`, `nginx`, `PostgreSQL 18`, `OpenSSH`, `Go 1.27.5`): [lab/results/SUMMARY.md](lab/results/SUMMARY.md)
- Media generator script: [scripts/generate-readme-media.py](scripts/generate-readme-media.py)
- Benchmark governance & runs: [bench/PROVENANCE.md](bench/PROVENANCE.md), [bench/HELD_OUT_RUNS.md](bench/HELD_OUT_RUNS.md)
