# Sample Systems End-to-End Summary

> **DELIBERATELY VULNERABLE SAMPLES — NEVER DEPLOY**
>
> All results below were measured on `2026-12-28` by running `./samples/run.sh all` (exit `0`, ~20 s) with Lockshift `v0.6.0`, Go `1.27.5`, and `OpenSSL 4.1.1 1 Dec 2026`. All certificates, keys, and canary values were generated ephemerally under `/tmp/lockshift-samples-*` and deleted on exit. Zero private keys exist in the repository.

## Overview

| Sample | Path | Assets | Key End-to-End Verifications | Result Doc |
|---|---|---:|---|---|
| `webshop` | `solo` | `16` | W14 incomplete exit `3` → complete; W13 canary 0 leaks; W11 0 negatives; W12 `mix()` `use=unknown`; live OpenSSL 4.1.1 `classical-only` (`X25519`, `29`) → `hybrid-preferred` (`X25519MLKEM768`, `4588`) → rollback `classical-only`; 4 forward/back patch cycles (`git diff` clean); W7 rehearsal cookie budget `stop` (`4764 B > 4096 B`); `evidence verify` | [webshop-before-after.md](webshop-before-after.md) |
| `openlib` | `community` | `9` | `2` Rust API assets (`x25519_dalek`, `ed25519_dalek`) kept `use=unknown`; `3` `CI-SIGN` assets classified `use=code-signing`; redacted `STATUS` report leaks 0 local paths; `lockshift ci` exits `1` on added RSA call | [openlib-before-after.md](openlib-before-after.md) |
| `company` | `company` | `17` | 6 vendor statuses (`vendor-overdue` & `vendor-conflict` flagged); `exc-portal-001` expired/reopened & `self_approved` flagged; unconfirmed host exited `3` with **0 TCP connections**; company gate blocked `apply` without rehearsal; `cloud-aws-alb-cloudfront` patch/rehearse/apply/prove/back clean; management == assessor summary (`17` assets); `evidence verify` | [company-before-after.md](company-before-after.md) |

## Live Handshake Transcript

- Raw OpenSSL 4.1.1 + `lockshift probe` + `lockshift rehearse` output: [openssl-handshake-before-after.txt](openssl-handshake-before-after.txt)
- Key measured values:
  - Negotiated group: `X25519` (`29`) → `X25519MLKEM768` (`4588`) → rollback `X25519` (`29`)
  - Classical-only client fallback (`-groups X25519`): succeeds on tiered `X25519MLKEM768/X25519:prime256v1`, fails with `SSL alert number 40` on Stage-4 hybrid-only `X25519MLKEM768`
  - Ephemeral cert DER bytes: `ECDSA P-256` = `392 B` (`CERT-P256-CA`, `private-pki`), `RSA-2048` = `800 B`

## Known CLI Details Observed During E2E Run

1. `lockshift prove` on `db/postgresql.conf` (`default-postgres-tls-hybrid`) checks `ssl_ecdh_curve` instead of `ssl_groups` for `.conf` files. The patch itself (`fix` / `apply` / `back`) inserts and removes `ssl_groups = 'X25519MLKEM768/X25519:secp384r1:prime256v1'` cleanly and passes `git diff --exit-code` on rollback.
2. `samples/webshop/expected.yaml` item W14 tests incomplete-coverage exit `3` using a broken Go file (parsed by `go/parser`), since the PHP scanner is lexer-based.
