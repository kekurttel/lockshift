# Benchmark Corpus Provenance

This document records how Lockshift's benchmark corpus was created, labelled,
and split in accordance with `spec/14-test-plan.md §6.2`.

## Stage 1 Baseline (2026-12-26)
- **Author & Labeller**: `bench-labeller` (independent agent session).
- **Isolation guarantee**: `bench-labeller` did **not** read `spec/06-detection.md`,
  `internal/scan/`, or any Lockshift scanner output while writing or labelling
  these cases. All cases and labels were written strictly from
  `bench/LABELLING_GUIDE.md`, `spec/14-test-plan.md §6`, and public library
  documentation (Go stdlib, pyca/cryptography, Node crypto / jose, JCA / Bouncy
  Castle, Kotlin/Java, .NET `System.Security.Cryptography`, OpenSSL, RustCrypto /
  `ring`, PHP OpenSSL / sodium / `phpseclib`, Ruby OpenSSL / `jwt`, nginx,
  Apache, HAProxy, Caddy, Traefik, Envoy, OpenSSH, Postfix, PostgreSQL, MySQL,
  Terraform AWS provider, Kubernetes / cert-manager, GitHub Actions / cosign,
  CycloneDX 1.6, SARIF 2.1.0, AWS KMS, HashiCorp Vault).
- **Source format**: All cases are original synthetic examples written for
  benchmarking. No third-party proprietary code was copied, and zero real
  private keys or certificates are stored in the repository.
- **Dynamic key/cert fixtures**: Synthetic key and certificate fixtures are
  generated ephemerally at test runtime by `bench/score/keygen.go`.

## Split Methodology (`spec/14-test-plan.md §6.3`)
- **Rule**: Deterministic stratified split — 70 % `dev` / 30 % `held-out` per
  category (`go`, `python`, `js`, `java`, `kotlin`, `csharp`, `cpp`, `rust`,
  `php`, `ruby`, `config`, `deps`, `sql`, `import`).
- **Hash**: `sha256(case_id + ":" + salt)` sorted ascending within each stratum;
  the first `round(0.30 * N)` (minimum 1 per stratum with `N >= 3`) go to
  held-out, the rest to `bench/dev/`.
- **Salt**: `relock-stage1-split-2026-12-26-v1` (fixed before any scanner rule
  was run against the corpus).
- **Held-out location**: Stored outside the git repository at
  `~/.local/share/relock-held-out/` so rule authors cannot accidentally peek
  while working in the repo. Integrity is locked by `bench/held-out.sha256`
  (SHA-256 over every file in the held-out tree).

## Stage 1 Coverage & Known Limitations
- **Stage 1 counts** (148 total static cases = 103 `dev` / 45 `held-out`, 90 hashed held-out files in `bench/held-out.sha256`):
  - Source (10 languages × 10 cases = 100): 7 dev + 3 held-out per language (`go`, `python`, `js`, `java`, `kotlin`, `csharp`, `cpp`, `rust`, `php`, `ruby`).
  - Configs, IaC, CI & shell (27 cases): 19 dev + 8 held-out (nginx, Apache, HAProxy, Caddy, Traefik, Envoy, sshd, Postfix, PostgreSQL, MySQL, openssl.cnf flat/tiered, Dockerfile, Terraform ELB/KMS, K8s cert-manager/Secret, GitHub Actions cosign/gpg, shell keygen, docs negative).
  - Dependencies (10 cases): 7 dev + 3 held-out (`go.mod`, `package-lock.json`, `requirements.txt`, `pyproject.toml`, `Cargo.lock`, `pom.xml`, `.csproj`, `composer.lock`, `Gemfile.lock`).
  - SQL DDL (6 cases): 4 dev + 2 held-out (`BINARY(256)` wrapped key, public key, cert/JWT, email footer negative, cache ETag negative, mixed).
  - Imports (5 cases): 3 dev + 2 held-out (CycloneDX 1.6 with synthetic `value` canary, SARIF 2.1.0, AWS KMS, Vault transit, benign BOM negative).
  - Totals: **dev** = 101 positive labels, 39 hard negatives; **held-out** = 47 positive labels, 16 hard negatives.
  - Dynamic key/cert cases are generated ephemerally at runtime by `bench/score/keygen.go` (never committed).
- It is **smaller** than the full 1.0 release target corpus in
  `spec/14-test-plan.md §6.1` (720 static files + 20 pinned real repos).
- **Inter-annotator agreement (Cohen's kappa)**: Not yet measured (single
  independent labeller in Stage 1). A second blind labeller review is scheduled
  before the beta milestone; disputed labels will be marked `ambiguous`.
- **Real repository sampling**: Not yet performed in Stage 1.
