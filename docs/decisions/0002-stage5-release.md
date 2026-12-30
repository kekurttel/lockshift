# ADR-0002: Stage 5 Pre-Release Verification, Reproducibility, and Honest Scope

- **Status**: Accepted
- **Date**: 2026-12-26
- **Version**: `v0.5.0` (private repository `kekurttel/relock`, pre-release; no package published)
- **Supersedes / Builds on**: [ADR-0001](0001-initial-architecture.md)

## Context

With Phases A–B (specifications and 140/140 review closure) and Phase C Stages 1–4 (scanner, prober, risk/plan/rehearse, patch/rollback/evidence/reports, loopback EN/TR dashboard, and guided CLI) complete, Stage 5 closes the pre-release verification loop: reproducible static binary delivery, offline clean-install verification, end-to-end sample proofs, the first milestone held-out benchmark run, and an honest public-facing `README.md`.

## Decisions

### 1. Reproducible Static Binary & Offline Clean-Install Gate
- Canonical build command: `CGO_ENABLED=0 go build -trimpath -buildvcs=false -o <out> ./cmd/relock` (Go `1.27.5`, embedded KB via `//go:embed`).
- `scripts/clean-install-test.sh` enforces:
  1. Two independent builds produce the **exact same SHA-256** (`fe8c519394d6ef2159a3e9fa569fbce6957c5c740cacb1ff6a6d0e5d99778603` on `v0.5.0`).
  2. Static linkage (`ldd` reports `not a dynamic executable`) and binary size under the `30 MB` budget (`20,061,117` bytes / `19.13 MiB`).
  3. Fresh offline, Go-less, git-less rootless Podman verification (`docker.io/library/debian:trixie-slim`, `--rm`, `--network=none`): valid checksum check, corrupted-byte rejection, `version`, `doctor` (including rejection when cwd is `/`, protecting against workspace-contained config dirs), guided `relock --non-interactive` in a non-git repo, EN/TR HTML management reports, `relock serve` loopback auth (`401` → `303` one-time exchange with `HttpOnly; SameSite=Strict`), read-only `HOME`, directory path containing spaces and Turkish characters (`test proje ğüşıöç`), and clean uninstall leaving `.relock/` intact.

### 2. Milestone Held-Out Evaluation — Run #1 of 3
- Per `spec/14-test-plan.md §6.3`, the single `dev`-only bugfix pass was completed **before** touching the held-out set.
- Held-out manifest `bench/held-out.sha256` (`64fef75e976d480b...`) was verified intact and scored **once** as **Run #1 of 3** (`bench/results/v0.5.0-held-out.json`, recorded in `bench/HELD_OUT_RUNS.md`).
- Measured headline: `code-macro` (`30` cases, `16` TP / `5` FP / `11` FN) **P 71.7% / R 58.3% / F1 64.3%**, weakest language `python` (`0.0%`, `0/2`), `false_certainty` `20.4%`, `config` F1 `33.3%`, `sql` HN-Rate `33.3%`, `canary_hits: 0`.
- **Decision**: Publish all held-out numbers verbatim (including weak categories and wide Wilson intervals on `n = 3` per language) and **do not tune any rule against held-out failures**. Only aggregates are referenced in `README.md`; explicit false positives/misses are documented from `v0.5.0-dev.json`.
- Remaining budget on this held-out set: **2 of 3 runs left** before the set is burnt and replaced.

### 3. Honest Two-Table Scope & Non-Exclusivity Framing
- `README.md` strictly separates **"What Relock Finds (Detection)"** from **"What Relock Actually Transforms (Patch & Rollback)"**:
  - Detection spans 10 languages, server configs, IaC/K8s/CI/shell, deps, SQL DDL, keys/certs, opt-in TLS/STARTTLS/SSH probes, and secret-dropping external imports.
  - Automated symmetric patch/rollback bundles (`forward.patch` + `back.patch`) exist for **10 concrete recipes** (`nginx-tls-hybrid`, `openssl-conf-hybrid`, `go-tls-hybrid`, `ssh-kex-hybrid`, `postgres-tls-hybrid`, `haproxy-tls-hybrid`, `apache-tls-hybrid`, `node-tls-pqc`, `cloud-aws-alb-cloudfront`, `sql-column-widen`); all other recipes produce guidance-only `README.md` bundles.
- No "first" or "only" claims; RSA-2048 is explicitly stated as not publicly known to be broken today; mandatory non-certification and not-legal-advice notice appears prominently in `README.md` and reports.
- Third-party tool comparison remains **documentation-only** (zero external scanners downloaded or executed).

### 4. End-to-End Sample Proofs & Gate G8
- `./samples/run.sh all` verifies `webshop` (`solo`), `openlib` (`community`), and `company` (`company`) with real OpenSSL `4.1.1` loopback handshakes (`classical-only` `X25519` → `hybrid-preferred` `X25519MLKEM768` → rollback `classical-only`), W7 cookie budget `stop`, unconfirmed-host zero-TCP-connection gate, and redacted `STATUS.md`.
- Known minor CLI issue recorded transparently in `samples/results/SUMMARY.md`: `relock prove` checks `ssl_ecdh_curve` instead of `ssl_groups` for `.conf` files such as `db/postgresql.conf` (`fix`/`apply`/`back` themselves handle `ssl_groups` correctly).
- Gate G8 (`bench/check-numbers`) automatically verifies every percentage in `README.md`'s Benchmark section against `bench/results/v0.5.0-*.json`.

### 5. Pre-Release Visibility & Naming
- Repository remains strictly **private**; **no packages published**.
- `relock` stays as the working name pending owner selection among free npm/PyPI candidates (`lockshift`, `rekeyed`, `relocksmith`).

## Consequences
- Every figure in `README.md` is machine-checked against `bench/results/` via Gate G8.
- Clean-install and reproducibility checks can be re-run cleanly on any workstation with Go and rootless Podman via `./scripts/clean-install-test.sh`.
- Future post-`v0.5.0` accuracy work must use `bench/dev/` (and fresh corpus expansion toward the `1.0` target of `720` static files + `20` real repos + second blind labeller) while conserving the remaining 2 held-out runs for future milestones.
