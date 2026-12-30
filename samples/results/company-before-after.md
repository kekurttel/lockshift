# Company Sample — Before / After Verification

> **DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY**
>
> Measured on `2026-12-28` with Lockshift `v0.6.0` against `samples/company/` (company governance path, `spec/14-test-plan.md §7.3`).

## 1. Multi-System Inventory & Governance Checks

- Files parsed: `8` | Assets found: `17` | Complete: `true`
- Systems: `portal` (Java/Spring + Terraform `aws_lb_listener` missing `ssl_policy`), `billing` (C# JWT/SAML + AWS KMS JSON export), `iot-gateway` (C firmware signing, 20-year lifetime + MQTT TLS), `reports` (PHP `openssl_sign` missing 4th arg → `PHP-SIG-SHA1-WEAK` + Ruby `ecdh_curves = 'prime256v1'`).
- **Vendors (6 statuses in `.lockshift/workspace.yaml`):** `vendor-pq-ready`, `vendor-dated`, `vendor-refusing`, `vendor-overdue` (`overdue=true` flagged), `vendor-conflict` (CBOM vs probe conflict flagged), `vendor-eol`.
- **Exceptions & separation of duties:** `exc-portal-001` (`portal`, `owner == approved_by == alice`, `until: 2026-11-01`) flagged with `status=expired`, `reopened=true`, `self_approved=true`, and recorded in `approval_flags`.
- **Report parity:** `lockshift report --type management --format json` and `--type assessor --format json` produced identical totals (`assets=17`).

## 2. Safety & Patch-Gate Verification

| Check | Expected | Measured Result |
|---|---|---|
| Unconfirmed host (`127.0.0.1:<ephemeral>`) | Exit `3`, **0 packets / 0 connections** | PASS — exited `3`, loopback TCP listener recorded `0` connections |
| `lockshift apply default-cloud-aws-alb-cloudfront` without rehearsal | Blocked by company gate (non-zero exit) | PASS — blocked |
| `rehearse` → `apply` → `prove --expect post` | Patch adds `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`, post-check passes | PASS |
| `lockshift back default-cloud-aws-alb-cloudfront` | Byte-identical rollback | PASS — `git diff --exit-code` clean |
| `lockshift evidence verify` | Chain intact | PASS |

Note: `company` tests Terraform/governance controls and the unconfirmed-host zero-packet safety gate; the live OpenSSL 4.1.1 TLS 1.3 handshake before/after/rollback proof is recorded in [openssl-handshake-before-after.txt](openssl-handshake-before-after.txt).
