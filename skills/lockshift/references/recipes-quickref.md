# Recipes Quick Reference & Common Traps

## Automated Patch Recipes (10)

`lockshift fix <step-id>` emits deterministic `forward.patch`, `back.patch`, and `README.md` only for these 10 recipes. All other recipes emit **guidance-only `README.md`** bundles with an honest outcome (`wait and monitor`, `front with a hybrid edge`, or `ask vendor`).

| Recipe ID | What It Patches | Critical Post-Apply Step / Caveat |
|---|---|---|
| `nginx-tls-hybrid` | Tiered `ssl_ecdh_curve`, Stage `observe` `log_format tls_pqc`, Stage `disable` hybrid-only; drops overriding `ssl_conf_command Groups` | Run `nginx -t && nginx -s reload`. Access logs on OpenSSL 3.5/nginx 1.26.3 record `0x11ec` for `X25519MLKEM768` — grep `(X25519MLKEM768\|0x11ec)`. |
| `openssl-conf-hybrid` | Tiered hybrid `Groups` in `openssl.cnf` | Restart services that load `OPENSSL_CONF`. |
| `go-tls-hybrid` | `go.mod` `go` line / `godebug` and `crypto/tls` hybrid config | Rebuild, test, and restart service. Go 1.27.5 with `go 1.23` in `go.mod` stays classical-only. |
| `ssh-kex-hybrid` | Prepends `mlkem768x25519-sha256` with `^` in `sshd_config` (keeps P-256) | Run `sshd -t && systemctl reload sshd`. Remember `+` appends, `^` prepends. |
| `postgres-tls-hybrid` | Sets PostgreSQL 18+ `ssl_groups` to tiered hybrid list | `ALTER SYSTEM` (`postgresql.auto.conf`) shadows `postgresql.conf`; `SHOW ssl_groups;` can lie on a failed reload (check `pg_file_settings` + live probe). Note: `lockshift prove` currently checks `ssl_ecdh_curve` on `.conf` files. |
| `haproxy-tls-hybrid` | Tiered hybrid `ssl-default-bind-curves` / server curves | Run `haproxy -c -f` and reload. Append `%[ssl_fc_curve]` rather than replacing `log-format`. |
| `apache-tls-hybrid` | Tiered hybrid `SSLOpenSSLConfCmd Groups` in `mod_ssl` | Stock `mod_ssl` does not expose negotiated TLS 1.3 group as a log variable. |
| `node-tls-pqc` | Tiered hybrid `ecdhCurve` in Node.js TLS options | Verify `process.versions.openssl` >= 3.5 and restart. |
| `cloud-aws-alb-cloudfront` | Sets Terraform `aws_lb_listener` `ssl_policy` to a `-PQ-` policy | Live listener does not change until `terraform apply` runs. |
| `sql-column-widen` | Additive widening to `VARBINARY(4096)` | Widen before writing PQ envelopes/signatures; do not drop while PQ rows or readers exist. |

## High-Impact Traps

### 1. OpenSSL Flat `:` vs Tiered `/` Preference Lists
- **Trap:** `X25519MLKEM768:X25519` puts both groups in the **same** priority tier in OpenSSL 3.5+. A client that offers both groups but sends only an X25519 key share negotiates **classical `X25519` with no HRR**.
- **Fix:** Use strict tiered syntax without silent `?` on servers:
  `X25519MLKEM768/X25519:secp384r1:secp256r1`
- **Second trap:** `?` passes `nginx -t` even on a typo (`?X25519MLKEM76:X25519`) and silently falls back to `X25519`. Avoid `?` and avoid `*` (forces double key shares past 1,400-1,460 B MSS) in server configs.

### 2. JWT / Cookie Size Budgets (Measured with Go 1.27.5)
- `ML-DSA-44` JWT: `3,519 B` (`Set-Cookie` ~`3,579 B` — tight warning under 4,096 B).
- `ML-DSA-65` JWT: `4,704 B` (`Set-Cookie` ~`4,764 B` — **exceeds 4,096 B cookie limit**).
- `ML-DSA-87` JWT: `6,462 B` (`Set-Cookie` ~`6,522 B` — **exceeds 4,096 B cookie limit**).
- Alternatives: short-TTL opaque server-side sessions, HMAC-SHA256 (`HS256`, symmetric — out of quantum scope), or verify/proxy buffer resizing before changing token signing.

### 3. Data at Rest & Irreversible Steps
- Enabling hybrid key exchange protects **new** traffic only. Previously recorded traffic cannot be retroactively protected.
- Re-wrapping RSA-OAEP DEKs requires dual-read / write-new migration (widen DB column first, backfill, verify counts, never mutate `aws_kms_key` key spec in place).
- Public web browsers do not yet accept ML-DSA TLS certificates for public websites; use P-384 or RSA-3072+ chains to exit P-256 CA chains before browser/OS root-program cutoff dates.

### 4. Four-Stage Rollout
1. **Observe** — add non-PII group telemetry counters, no crypto change.
2. **Allow hybrid** — hybrid supported, classical fallback open.
3. **Prefer hybrid** — strict tiered `/` preference enforcing HRR over classical.
4. **Disable classical** — only when telemetry and profile permit (irreversible for legacy clients).
