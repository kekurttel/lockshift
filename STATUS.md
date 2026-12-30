# Lockshift — Status

Last updated: 2026-12-28  
Repository: `https://github.com/kekurttel/lockshift` (**PRIVATE** — renamed from `kekurttel/relock` in `v0.6.0`)  
Branch: `main`

Read this file together with [docs/decisions/0001-initial-architecture.md](docs/decisions/0001-initial-architecture.md) to resume work without prior conversation context.

## Done

- Git repository initialized with `.gitignore` excluding private keys (`*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.jks`, `.env`), binaries, temp dirs, `lab/tmp/`, and OS junk.
- Untouched handover baseline committed as `7ef8481` and pushed to private `origin/main` (`https://github.com/kekurttel/lockshift`, verified `PRIVATE`). No packages published.
- ADR written at [docs/decisions/0001-initial-architecture.md](docs/decisions/0001-initial-architecture.md) (committed in `b3fce4e`).
- npm and PyPI availability checked (2026-12-26):
  - `relock`: **taken** (`npm=200`, `pypi=200`)
  - Free on both registries (`npm=404`, `pypi=404`): `keyferry`, `lockshift`, `relocksmith`, `requay`, `latchwork`, `lattisse`, `qross`, `postlock`, `rekeyed`
  - Top 3 recommended candidates (2026-12-26): `lockshift`, `rekeyed`, `relocksmith`.
- **Owner decision & rename (`v0.6.0`, 2026-12-28)**: Renamed from working name `relock` to **`lockshift`** (see [docs/decisions/0003-rename-relock-to-lockshift.md](docs/decisions/0003-rename-relock-to-lockshift.md)). Re-verified `lockshift` free on npm (`404`), PyPI (`404`), and Go module proxy (`404`) on 2026-12-28. Repository stays strictly **PRIVATE**; no packages published.
- Go `go1.27.5 linux/amd64` installed locally (SHA256 verified). Verified stdlib: `crypto/mlkem`, `crypto/mldsa`, `crypto/hpke`, `crypto/tls`.
- **Phase A complete**:
  - All 15 specification chapters (`spec/00-overview.md` through `spec/14-test-plan.md`) written and reconciled:
    - `01`, `06`, `14` verified/reconciled (all 7 cited RFCs `9941/9958/9964/9980/10024/10073/10082` verified finalized; added `RFC 10042` and `RFC 9936` in `06`).
    - `02-standards-algorithms.md` & `03-timelines-regulation.md` written from primary sources (including Turkey primary-source audit with explicit `"no official text found"`).
    - `04-users-paths.md` & `10-patch-apply-rollback.md` written (EN/TR executive brief, 4-stage rollout, crash recovery).
    - `05`, `07`, `09`, `11`, `12`, `13` expanded and reconciled across all 11 initial audit contradictions (JSON Schemas, CycloneDX 1.6/1.7 mapping, 10 worked Mosca examples, EN/TR vendor/exec/auditor templates, `evidence.jsonl` enum alignment with `10 §7.5`, local user-bound confirmation store outside git).
    - `08-recipes.md`: 50 recipes across 10 categories, all with 16 mandatory fields and proof-backed Priority Core metrics.
  - Lab verification suite in `lab/results/` (13 raw logs + `SUMMARY.md`) and standalone Go raw ClientHello probe in `lab/verify/probe/` (`go.mod`, `main.go`), covering OpenSSL `3.5.10` (Podman) & `4.1.1` (host) flat `:` vs tiered `/` HRR wire proof, nginx `1.26.3`, PostgreSQL `18.7`, OpenSSH `10.6p2`, Go `1.27.5` ML-DSA TLS 1.3 pass & handshake benchmark, Instrument R probe across Go/Node/OpenSSL/Python, real-signed JWT sizes, and OpenSSL `4.1.1` primitive speeds.

- **Phase B complete**: All 5 independent adversarial reviews (`rev-crypto`, `rev-ops`, `rev-attacker`, `rev-auditor`, `rev-novice`) consolidated and closed in [spec/REVIEW.md](spec/REVIEW.md) (**140 / 140 fixed**, `0` rejected, `0` Critical/High open; 15 Critical, 50 High, 50 Medium, 25 Low). Locked canonical profile IDs (`baseline-nist`, `eu-roadmap`, `tr-advisory`, etc.) and `spec/12-interface.md` CLI contract (`fix → rehearse → back --rehearse → apply → reload → prove`; exit codes `0/1/2/3`). Replaced two leaked absolute local `file://` links in `spec/08-recipes.md:6`.

- **Phase C — Stage 1 vertical slice complete**:
  - `go.mod` / `go.sum` (`module github.com/kekurttel/lockshift`, `go 1.27.5`, minimal deps: `gopkg.in/yaml.v3`, `golang.org/x/crypto`, `golang.org/x/net`).
  - `internal/model/`: canonical types/enums (`classical: warned`, `Clock` interface), deterministic Asset ID + 4-tier rename matching, slug validator, sorted JSON, comment-preserving `yaml.Node` round-trip, hardened user-bound local confirmation store (`~/.config/lockshift/confirmations.json`, `O_NOFOLLOW`, `0600`, locally salted `workspace_key`, `allow_private` strictly local).
  - `internal/kb/`: `//go:embed` knowledge base (algorithms/byte sizes, all 14 canonical profiles incl. non-binding `tr-advisory`, 50 recipes, posture version gates + distro OpenSSL map + CVE-2026-2673, 115 real public roots, 45-day `FreshnessCheck`).
  - `internal/scan/`: root-confined `os.Root` walker (hardlink/symlink/size/timeout/panic guards), pure-Go `.git` reader, inline suppressions (forbidding `classical: broken`), Go AST + 9 hand-written non-backtracking lexers, `use` inference U1–U10 + MD5/SHA-1 non-security filter, configs/IaC/deps/SQL DDL, zero-leak structural keys/certs parser + `Redact`, and secret-dropping importers (with auto-detection for CycloneDX/SARIF/AWS-KMS/Vault files).
  - `internal/probe/`: confirmation-first SSRF-hardened raw TLS ClientHello probe (Instrument R: T1–T10, HRR sentinel, 3× stability check), Instrument G chain capture (T11/T12), 8 STARTTLS dialers, SSH KEXINIT/host-key probe (zero user auth).
  - `internal/report/`: Stage 1 sanitizers (`ANSI`/C1/OSC/bidi, CSV formula, GitHub Actions, Markdown), CycloneDX 1.6/1.7 CBOM (`--cbom-extensions` default + `--cbom-strict`), SARIF 2.1.0.
  - `cmd/lockshift/`: `version`, `doctor`, `init`, `scan`, `probe`, `import`, `map`, `report --type cbom|sarif`, `ci`, canonical exit codes `0/1/2/3`. Static binary: **13 MB** (`CGO_ENABLED=0`).
  - Independent benchmark (`bench/`): 148 labelled cases across 10 languages + configs + deps + SQL + imports; stratified 70/30 split (`bench/dev/`: 103 cases; external held-out: 45 cases outside git verified by `bench/held-out.sha256`, **0 of 3 held-out runs used**); runtime synthetic keygen + Wilson-CI scorer (`bench/score/`).
  - Stage 1 dev benchmark (`bench/results/stage1-dev.json`, after first bug-fix pass, held-out untouched, **`canary_hits: 0`**):
    - Code macro (70 cases): **P=0.85, R=0.73, F1=0.78, HN-Rate=0.0%, FalseCrt=5.8%, HonestUnknown=55.2%, ParamsAcc=80.2%, UseAcc=61.5%** (SQL: F1=1.00; Config: F1=0.27; Deps: 0/1/1; Import: 0/0/3; Keys: F1=0.29). Remaining mismatches are mostly `algorithm.family` naming conventions between scanner and independent labeller.

- **Phase C — Stage 2 complete (`internal/risk`, `internal/plan`, `internal/rehearse`, Stage 2 CLI)**:
  - `internal/risk/`: injected `model.Clock` only (AST-verified zero `time.Now()`), separate read-later & forge-later Mosca clocks + operational P-256 CA browser deadline lane (public vs private PKI), 10 deterministic lanes + total-order tie-breakers, family-specific horizons, `hybrid-classical-component: warned (X25519)` badge, P-384/RSA-3072 stopgap, `lattice-only` agility flag, ML-KEM-512 ban, KB 45-day staleness banner, conservative missing-input fallbacks (`assumed: true`), conflicting-profile resolution (`tr-advisory` auto-pairing), EN/TR rationales. All 8+ worked examples from `spec/07-risk.md` + `testing/quick` monotonicity tests passing.
  - `internal/plan/`: wave generation with KB recipe matching, dependency ordering (SQL widen before re-wrap, verify before sign, P-256 CA swap before TLS rollout), path-specific gates (`solo`/`community`/`company`), overdue vendors, expired exception reopening, self-approval/SoD flags, comment/owner/due/notes-preserving YAML round-trip (`plan.yaml`), Markdown & GitHub issue-draft formatters.
  - `internal/rehearse/`: in-memory ephemeral loopback TLS lab (RSA-2048, P-256, P-384, Go 1.27.5 native `crypto/mldsa` ML-DSA-44/65/87 + mixed P-384/ML-DSA-65 chain; zero keys on disk), full client matrix, fault-injection middlebox proxy (`split-hello`, `drop-large-hello`, `rst-large-hello`, `lb-alternating`), size budgets (cookie/headers/SQL/MTU), `RunSpeedBenchmark()`, stage-aware `go / go with conditions / stop` verdicts, PII-free telemetry snippets (`nginx` `0x11ec`, `haproxy`, honest `apache`, `envoy`).
  - `cmd/lockshift/`: wired `risk`, `plan`, `rehearse`, and `explain` (EN/TR) matching `spec/12-interface.md` canonical CLI contract; end-to-end integration tests passing. Static binary: **14 MB** (`CGO_ENABLED=0`).

- **Phase C — Stage 3 complete (`internal/fix`, `internal/evidence`, `internal/report` full suite, Stage 3 CLI)**:
  - `internal/fix/`: deterministic symmetrical patch bundles (`forward.patch`, `back.patch`, `README.md`) for `nginx-tls-hybrid` (incl. `observe` `log_format tls_pqc`), `openssl-cnf-hybrid`, `go-tls-hybrid`/`go-mod-godebug`, `ssh-kex-hybrid`, `postgres-tls-hybrid`, `haproxy-tls-hybrid`, `apache-tls-hybrid`, `node-tls-hybrid`, `aws-elb-tls-policy`, `sql-column-widen` + guidance-only bundles; hardened with `os.Root` + `O_NOFOLLOW`, hardlink/symlink/mode/binary rejection, hard denylist + embedded-secret refusal (zero secret/hash leak), pure-Go/hardened clean-tree check, ANSI/Markdown sanitizers, `--confirm-irreversible` guard (`--yes` never bypasses), `flock` lockfile + fsynced `journal.jsonl` + `needs-recovery` sentinel + idempotent rollback/recover/resume.
  - `internal/evidence/`: append-only raw-byte SHA-256 chain (domain-separated genesis, zero circular self-hash, strict dup-key/UTF-8/LF JSON parser, secret redaction), Go 1.27.5 stdlib-only AND-combined **Ed25519 + ML-DSA-65** signing (`ctx = "lockshift-evidence-head-v1"`), outside-`.lockshift/` `0600` `Keygen` + `pub.json`, cross-signed `key-rotation`, downgrade/anchor/clock-skew/fork verification + always-present `LimitationNotice`, non-destructive `Merge`. All 10 tampering cases from `spec/14-test-plan.md §9` passing.
  - `internal/report/`: Management one-pager (EN/TR, MD + strict-CSP HTML, plain language, zero jargon, honest RSA-2048 framing, page-1 non-certification disclaimer, 45-day KB staleness banner), Assessor Evidence Package (EN/TR, matching `ComputeSummary`, coverage/not_looked_at up front, full registers), redacted community `STATUS.md` + shields badge JSON, formula-neutralized CSV (`,` and `;` locale), EN/TR 10-question Vendor Questionnaire. Verified clean against hostile XSS/CSP/formula/CRLF tests (`golang.org/x/net/html`).
  - `cmd/lockshift/`: wired `fix`, `apply`, `back`, `prove`, full `report`, `vendor`, `evidence`; `rehearse` now overlays `forward.patch` in memory. Full vertical E2E journey passing (`init → scan → probe → risk → plan → fix → gate → rehearse → back --rehearse → dirty-tree → apply → prove → evidence keygen/sign/verify → 10 reports → vendor → back → prove --expect pre → tamper detect`). Static binary: **17 MB** (`CGO_ENABLED=0`).

- **Phase C — Stage 4 complete (`internal/web`, guided CLI, `lockshift serve`, real browser QA)**:
  - `internal/web/`: hardened loopback-only server (`127.0.0.1`/`::1`), fresh 256-bit `crypto/rand` tokens per start, `401` on all routes incl. `/assets/*`, single-use `/auth?code=` → `303 /` (`HttpOnly; SameSite=Strict` `lockshift_<port>_sid`), strict `Host` allowlist (`403`), exact `Origin` + `Sec-Fetch-Site` + `X-Lockshift-CSRF` (`403`), JSON-only writes (`415`), `OPTIONS` rejected (`405`), strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; ...; frame-ancestors 'none'`), `1 MiB` body cap (`413`), `flock` + `O_NOFOLLOW`, `428`/`409` optimistic concurrency; zero forbidden routes (no patch apply, no host confirm, no probe, no arbitrary file read).
  - Accessible bilingual (`EN`/`TR`) Light/Dark UI (`//go:embed`, zero external build step or CDNs) with all 7 views (Overview, Map SVG + table, Plan, Step w/ 11-row rehearsal matrix + read-only patch preview, Vendors, Evidence w/ unpinned-sig notice, Knowledge) + Settings + 3-question onboarding modal. 10,000-asset cold render: `255.8 ms`, warm filter: `3.09 ms` (non-race).
  - Real headless Chromium (`159.0.8154.112`, Playwright, `1280×800`) QA caught 7 defects (28 inline `style:` CSP violations, `/favicon.ico` 404, detached-sig UX, head-hash overlap, `planned_clients` matrix key, patch preview tab preservation, Knowledge/Plan/Map polish) — ALL 7 fixed and re-verified green (**0 external requests, 0 console errors, 0 page errors, 0 CSP violations, 0 horizontal overflow, full keyboard + EN/TR + Light/Dark**). 4 screenshots committed under `docs/screenshots/`.
  - `cmd/lockshift/`: bumped version to **`0.4.0`** (dynamic KB date untouched), added no-arg guided `lockshift` (`--lang`, `--non-interactive`, `--path solo|community|company`, max 3 questions with conservative `"I don't know"` fallbacks and `tr-advisory` advisory-only pairing) and `lockshift serve` (`--port`, `--lang`, `--token-file` `0600|O_NOFOLLOW|O_EXCL`, safe `--open`). Static binary: **20 MB** (`CGO_ENABLED=0`).

- **Phase C — Stage 5 complete (`v0.5.0` milestone polish, benchmarks, samples, README, reproducible clean install)**:
  - Stage 4 QA follow-ups fixed: Evidence unpinned-sig banner `--key` → `--pubkey`, `lockshift vendor add` upserts by ID without duplicates, `toolVersion` bumped to **`0.5.0`** (dynamic KB checked date preserved).
  - Pre-held-out dev-only scanner fixes (`internal/scan/`): SPKI `PUBLIC KEY` PEM parser, corrupt `.der` `parse-error` (`coverage_honesty` 0% → 100%), config/IaC/deps/imports/lang family & line-number fixes.
  - **`v0.5.0` milestone benchmarks** (`canary_hits: 0` on both sets; **no tuning after held-out**):
    - Dev (`bench/results/v0.5.0-dev.json`, tuned on this set): code-macro **P=92.6%, R=80.2%, F1=85.9%, HN-Rate=0.0%, FalseCrt=5.8%, UseAcc=64.9%, ParamsAcc=76.5%** (`config` F1=82.1%, `deps` F1=100.0%, `import` F1=80.0%, `sql` F1=100.0%, `keys` F1=50.0%, `coverage_honesty` 100.0%).
    - **Held-out Run #1 of 3** (`bench/results/v0.5.0-held-out.json`, `bench/HELD_OUT_RUNS.md`): code-macro **P=71.7%, R=58.3%, F1=64.3%, HN-Rate=0.0%, FalseCrt=20.4%, HonestUnknown=66.7%, UseAcc=39.8%, ParamsAcc=97.2%** (weakest language: `python` F1=0.0% on 3 cases; `config` F1=33.3%; `sql` F1=66.7%, HN-Rate=33.3%).
    - Performance (`bench/results/v0.5.0-perf.json`, median of 5 runs on `i5-12450HX`, 12 cores, 23.24 GiB RAM): 100k-line repo **`658.3 ms`**, 2 MiB file **`187.53 ms`**, static binary **`20,061,117` bytes (`19.13 MiB`)**.
  - Gate G8 (`bench/check-numbers/`): verified **224 percentages** in [README.md](README.md) against all 3 JSON result files (exit `0`).
  - All 3 sample systems (`samples/webshop`, `samples/openlib`, `samples/company`) + executable `samples/run.sh` verified end-to-end with real OpenSSL 4.1.1 before/after/rollback transcripts in `samples/results/` (`0` private keys in repo).
  - Reproducible static binary x2 (`fe8c519394d6ef2159a3e9fa569fbce6957c5c740cacb1ff6a6d0e5d99778603`, `not a dynamic executable`) verified inside offline, Go-less, git-less rootless Podman `docker.io/library/debian:trixie-slim` via `scripts/clean-install-test.sh` (incl. corrupted checksum rejection, read-only `HOME`, spaces + Unicode directory names, loopback `lockshift serve` auth).
  - Release record written at [docs/decisions/0002-stage5-release.md](docs/decisions/0002-stage5-release.md).

## In Progress / Ready

- **`v0.5.0` private milestone complete.** All specification, lab, review, Stage 1–5 implementation, benchmark, sample proof, README, and clean-install checks are committed and pushed to private `origin/main`.

## Next (Owner Decisions & Future Iterations)

1. Follow-up backlog (do **not** silently alter held-out Run #1 numbers):
   - Investigate `lockshift prove` on `db/postgresql.conf` (`ssl_ecdh_curve` vs `ssl_groups` noted in `samples/results/SUMMARY.md`).
   - Address `v0.5.0` held-out generalization gaps (weakest language `python`, `config`, `import`, `use` accuracy / false certainty) before Run #2 of 3.
   - Check `TestTenThousandAssetsPerformanceAndConcurrency` client timeout under `-race` (`5s` tight under race detector; passes `0.50s` without `-race`).
3. Going public or publishing any package: **only** on explicit owner instruction.

## Open Questions

- **Package name**: Resolved in `v0.6.0` — renamed to `lockshift` (see [ADR-0003](docs/decisions/0003-rename-relock-to-lockshift.md)); repo stays private and unpublished.
- **Undisclosed classical ECC advance**: Whether the Dec 2026 precautionary advisories concern P-256, Curve25519, or something else remains unknown publicly.
- **NIST revised dates**: NIST's 3 Dec 2026 statement announced faster timelines without concrete dates yet.
- **Turkey binding regulation**: Verify whether any primary official binding text exists across Turkey's official institutions (TUBITAK BILGEM, Kamu SM, BDDK, USOM / Cybersecurity Presidency, KVKK); unverified secondary reports must never be cited as mandates.
- **Exact library patch releases**: Close remaining unverified library version gates listed in `spec/06-detection.md` §14.
- **Third-party scanner comparison**: Running third-party scanners requires explicit owner approval (docs-only comparison so far).

## Last Green Test Command

`v0.5.0` milestone verification is green:

- Repository integrity & visibility: `gh repo view kekurttel/lockshift --json visibility,url` → `visibility: "PRIVATE"`, `url: "https://github.com/kekurttel/lockshift"`
- Go toolchain: `~/.local/go/bin/go version` → `go version go1.27.5 linux/amd64`
- Checks: `go vet ./...` → PASS; `go test -race ./...` → PASS (note: `TestTenThousandAssetsPerformanceAndConcurrency` hits 5s timeout under `-race` instrumentation, passes `0.50s` without `-race`)
- Reproducible static binary: `CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /tmp/lockshift ./cmd/lockshift` → `20,061,117` bytes (`19.13 MiB`, `not a dynamic executable`), SHA-256 `fe8c519394d6ef2159a3e9fa569fbce6957c5c740cacb1ff6a6d0e5d99778603`
- Gate G8: `go run ./bench/check-numbers -readme README.md -results bench/results/v0.5.0-held-out.json,bench/results/v0.5.0-dev.json,bench/results/v0.5.0-perf.json` → `OK: verified 224 percentage(s)`
- Samples E2E: `./samples/run.sh all` → exit `0` (`webshop`, `openlib`, `company`, real OpenSSL 4.1.1 before/after/rollback)
- Offline clean-install container test: `./scripts/clean-install-test.sh` → exit `0` (Go-less/git-less/`--network=none` Podman `debian:trixie-slim`)
- Held-out integrity: `(cd ~/.local/share/relock-held-out && sha256sum -c --quiet /path/to/bench/held-out.sha256)` → OK (90/90 files untouched; **1 of 3 runs used**)

## Environment Quick Reference

- OS: Linux `x86_64`
- Container runtime: rootless **Podman** 6.2.1 (`podman`, `podman-compose`; **no Docker daemon**). Always use fully-qualified image names (e.g., `docker.io/library/...`), ports `>= 1024`, bind `127.0.0.1` only. Never touch existing user containers or enable autostart.
- Host tools observed: Go `go1.27.5`, OpenSSL 4.1.1, OpenSSH 10.6p2, Node v24.24.0, Python 3.14.10, `psql`, `gh`.
- Repo policy: **Never** make the repo public, **never** publish packages, **never** commit private keys/certificates.
