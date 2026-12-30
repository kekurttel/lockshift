# Webshop Sample — Before / After Verification

> **DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY**
>
> Measured on `2026-12-28` with Lockshift `v0.6.0`, Go `1.27.5`, and `OpenSSL 4.1.1 1 Dec 2026` on loopback `127.0.0.1` using ephemeral self-signed certificates generated in `/tmp/lockshift-samples-*` and deleted on exit. Raw transcripts: [openssl-handshake-before-after.txt](openssl-handshake-before-after.txt).

## 1. Static Inventory & Coverage

- Files parsed: `11` | Assets found: `16` | Complete: `true`
- **W14 (incomplete coverage check):** injecting an unparseable Go file (`api/broken_w14.go` importing `crypto/rsa`) triggered `lockshift scan` exit `3`; removing it restored `complete=true`.
- **W13 (secret redaction canary):** an ephemeral random canary written to `.env` (`WG_PRIVATE_KEY=...`) produced zero matches inside `.lockshift/`.
- **W11 (negatives):** `worker/wrap.py` MD5 ETag (`usedforsecurity=False`) and `docs/notes.md` produced `0` findings.
- **W12 (unknown-use helper):** `mix()` ECDH helper in `api/main.go` stayed `use=unknown`.
- **W5 (data encryption):** `worker/wrap.py` RSA-OAEP DEK wrap inferred `use=data-encryption` (`U5`).
- **W6 (SQL budget):** `db/schema.sql` `BINARY(256)` flagged `SQL-WRAPPED`.
- **W7 (cookie budget):** `api/main.go` and `front/server.js` RS256 cookie JWTs flagged `GO-JWT-TOK` / `JS-JWT-TOK` (guidance only — not auto-patched).

## 2. Live OpenSSL 4.1.1 Loopback TLS 1.3 Handshake (Before → After → Rollback)

| Phase | Server `-groups` | `lockshift probe` Verdict | `t3_choice` | `T1` (`1399 B` CH) | `T2` (`217 B` CH) | `T5` (`219 B` CH) | `openssl s_client` (default) | `openssl s_client` (`-groups X25519`) |
|---|---|---|---:|---|---|---|---|---|
| **Before** | `X25519:prime256v1` | `classical-only` (`stable=true`) | `29` | `alert` (level 2, desc 40) | `SH` (`group=29`) | `SH` (`group=29`) | `X25519, 253 bits` | `X25519, 253 bits` |
| **After** | `X25519MLKEM768/X25519:prime256v1` | `hybrid-preferred` (`stable=true`) | `4588` | `SH` (`group=4588`) | `HRR` (`group=4588`) | `SH` (`group=29`) | `Negotiated TLS1.3 group: X25519MLKEM768` | `X25519, 253 bits` (fallback OK) |
| **Rollback** | `X25519:prime256v1` | `classical-only` (`stable=true`) | `29` | `alert` (level 2, desc 40) | `SH` (`group=29`) | `SH` (`group=29`) | `X25519, 253 bits` | `X25519, 253 bits` |
| **Stage 4 (ref)** | `X25519MLKEM768` (hybrid-only) | — | — | — | — | — | `X25519MLKEM768` | **FAIL:** `SSL alert number 40` (`handshake_failure`) |

- **Certificate observed:** ephemeral self-signed `CN=webshop.local`, `ECDSA-P-256` (`392` DER bytes; compared against ephemeral `RSA-2048` `800` DER bytes). Lockshift flagged `CERT-P256-CA` with `public_root_scope: private-pki`.
- **Note on client wire bytes (`lockshift rehearse`):** `modern-hybrid` ClientHello `1471 B`, ServerFlight `1384 B` (baseline) → `2472 B` (planned, includes `X25519MLKEM768` ServerHello key share); `modern-classical` CH `316 B`, SF `1449 B`; `hrr` CH `213 B`, SF `1115 B` (baseline) → `1208 B` (planned); `tls12-ecdhe` CH `215 B`, SF `1412 B` (baseline) → `1352 B` (planned). Legacy/unsupported profiles (`tls12-dhe`, `tls12-rsa`, `cnsa-hybrid`, `cnsa-pure`, `draft-kyber-neg`, `mlkem512-neg`) rejected with alert `40`; `legacy-tls11` rejected with alert `70`.
- **Go 1.27.5 / `rehearse` size-budget gate:** `lockshift rehearse default-go-tls-hybrid` returned `verdict: stop` (expected W7 gate) citing:
  - `cookie`: ML-DSA-65 sample `Set-Cookie` (`4764 B`; sig `3309 B`, b64url `4412 B`) exceeds `4096 B` browser cookie limit.
  - `nginx.proxy_buffer_size`: `4764 B` vs `4096 B` response header buffer limit.

## 3. Forward Patch & Rollback Verification

| Step | Rehearse | Apply | Post-Patch Check | Rollback (`lockshift back`) |
|---|---|---|---|---|
| `default-nginx-tls-hybrid` | `go with conditions` (flat `:` warning) | `applied` (`legacy.conf` + `nginx.conf`) | `prove --expect post` PASS | `restored_match=true`, `git diff` clean (`legacy.conf` `prove --expect pre` PASS; `nginx.conf` had no directive before patch) |
| `default-go-tls-hybrid` | `stop` (expected W7 cookie budget alert) | `applied` (`api/go.mod` `1.23 → 1.24`, removed `MaxVersion: tls.VersionTLS12`) | `prove --expect post` PASS | `restored_match=true`, `git diff` clean, `prove --expect pre` PASS |
| `default-node-tls-pqc` | `ok` | `applied` (`front/server.js` `ecdhCurve` → tiered `/`) | `prove --expect post` PASS | `restored_match=true`, `git diff` clean, `prove --expect pre` PASS |
| `default-postgres-tls-hybrid` | `ok` | `applied` (`db/postgresql.conf` inserts `ssl_groups = 'X25519MLKEM768/X25519:secp384r1:prime256v1'`) | File verified (`ssl_groups` present); known CLI detail: `prove` currently checks `ssl_ecdh_curve` for `.conf` files | `restored_match=true`, `git diff` clean (`ssl_groups` absent as originally) |

- **Evidence chain:** `lockshift evidence verify` passed cleanly at end of run.
