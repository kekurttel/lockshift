# Relock Lab Verification & Measurements Summary

**Date:** 2026-12-26 (UTC)  
**Host:** `Linux 7.3.9-1-cachyos #1 SMP PREEMPT_DYNAMIC Wed, 16 Dec 2026 13:00:43 +0000 x86_64 GNU/Linux`  
**CPU:** `12th Gen Intel(R) Core(TM) i5-12450HX` (8 cores / 12 threads, max 4400 MHz, scaling ~29–34% during tests)  
**Host Tools:**
- OpenSSL `4.1.1 1 Dec 2026`
- OpenSSH `10.6p2` (linked against OpenSSL `4.1.1`)
- Go `go1.27.5 linux/amd64`
- Node.js `v24.24.0` (bundled OpenSSL `3.5.10`)
- Python `3.14.10` (bundled OpenSSL `3.5.10 1 Dec 2026`)
- PostgreSQL `18.7` (`postgres` / `psql`)
- Rootless Podman `6.2.1` (`docker.io/library/debian:trixie-slim` with **OpenSSL `3.5.10 1 Dec 2026`** and **nginx `1.26.3`**)

> All lab private keys and certificates were generated ephemerally in `/tmp/relock-lab-*` (or inside `--rm` Podman containers) and removed on exit. Zero private keys or certificates were written to the repository.

---

## Raw Result Files (`lab/results/`)

| File | Contents |
|---|---|
| [openssl-4.1.1-groups.txt](openssl-4.1.1-groups.txt) | Host OpenSSL 4.1.1 group syntax matrix (`s_server` + `OPENSSL_CONF` `system_default`) |
| [openssl-4.1.1-hrr-wire.txt](openssl-4.1.1-hrr-wire.txt) | Host OpenSSL 4.1.1 wire-level `-msg` HRR magic proof (`flat` vs `tiered` vs `?` vs `?*` vs `DEFAULT` vs classical-first) |
| [nginx-1.26.3-openssl-3.5.10.txt](nginx-1.26.3-openssl-3.5.10.txt) | Podman `debian:trixie-slim` OpenSSL 3.5.10 `s_server` + nginx 1.26.3 full matrix (none/before/flat/tiered/`?*`/auto/strict/bad/bad-`?`/rollback) + `$ssl_curve` access logs |
| [openssh-10.6p2.txt](openssh-10.6p2.txt) | Host OpenSSH 10.6p2 loopback KEX matrix, `ssh-mldsa44-ed25519` host & user keys, SSH cert sizes, git SSH-signed commit sizes, bad KEX rejection, rollback |
| [postgres-18.7.txt](postgres-18.7.txt) | Host PostgreSQL 18.7 loopback `ssl_groups` (default-off trap, flat vs tiered HRR, bad group reload rejection keeping old config, `ALTER SYSTEM RESET` rollback) |
| [sizes-openssl-4.1.1.txt](sizes-openssl-4.1.1.txt) | OpenSSL 4.1.1 key/SPKI/PKCS#8/ciphertext/signature/leaf-cert sizes (ML-KEM-512/768/1024, X25519/X448, RSA-2048/3072/4096, P-256/P-384, Ed25519, ML-DSA-44/65/87, SLH-DSA-SHA2-128s..256f) |
| [sizes-go-1.27.5.txt](sizes-go-1.27.5.txt) | Go 1.27.5 `lab/go-tests/sizes/main.go` output (includes RFC 9881 54-byte seed-only ML-DSA PKCS#8) |
| [jwt-sizes-go-1.27.5.txt](jwt-sizes-go-1.27.5.txt) | Real-signed JWT/JWS token, `Set-Cookie`, and `Authorization` header sizes vs 4 KB cookie / 8 KB proxy header limits |
| [go-1.27.5-tls.txt](go-1.27.5-tls.txt) | Go 1.27.5 `crypto/tls` matrix + **HANDOVER §6.8**: ML-DSA-44/65/87 & mixed P-384 CA + ML-DSA-65 leaf cert chain TLS 1.3 verification + `go 1.23` compile check |
| [go-1.27.5-tls-bench.txt](go-1.27.5-tls-bench.txt) | Go 1.27.5 TCP loopback TLS 1.3 full handshake benchmark (ns/op, B/op, allocs/op) |
| [tls-handshake-sizes-openssl-4.1.1.txt](tls-handshake-sizes-openssl-4.1.1.txt) | OpenSSL 4.1.1 TLS 1.3 wire handshake bytes (Leaf+CA chain) across 8 cert algorithms × 3 groups |
| [openssl-4.1.1-speed.txt](openssl-4.1.1-speed.txt) | OpenSSL 4.1.1 `openssl speed -seconds 2` throughput/latency for X25519, ML-KEM-512/768/1024, RSA-2048/3072, ECDSA P-256/P-384, Ed25519, ML-DSA-44/65/87 |
| [probe-instrument-r.txt](probe-instrument-r.txt) | Standalone Go raw ClientHello probe ([lab/verify/probe/main.go](../verify/probe/main.go)) verified against Go 1.27.5 (`go 1.27`/`go 1.23`/strict), Node v24.24.0 (OpenSSL 3.5.10), OpenSSL 4.1.1 `s_server`, Python 3.14.10 (OpenSSL 3.5.10) |

---

## Key Verified Findings

### 1. OpenSSL Flat `:` vs Tiered `/` Group Syntax Trap (OpenSSL 3.5.10 & 4.1.1)

When client **T2** offers `X25519MLKEM768` + `X25519` but sends **only** an `X25519` key share:

| Server config | OpenSSL 3.5.10 | OpenSSL 4.1.1 | nginx 1.26.3 (OSSL 3.5.10) | Node v24.24.0 (OSSL 3.5.10) | PG 18.7 (OSSL 4.1.1) |
|---|---|---|---|---|---|
| Unset / `auto` / `DEFAULT` | HRR → `X25519MLKEM768` | HRR → `X25519MLKEM768` | HRR → `X25519MLKEM768` | HRR → `X25519MLKEM768` | **OFF** (`X25519:prime256v1`); hybrid-only client refused (`no suitable key share`) |
| Flat `X25519MLKEM768:X25519` | **NO HRR → `X25519`** | **NO HRR → `X25519`** | **NO HRR → `X25519`** | **NO HRR → `X25519`** | **NO HRR → `X25519`** |
| Tiered `X25519MLKEM768/X25519` | HRR → `X25519MLKEM768` | HRR → `X25519MLKEM768` | HRR → `X25519MLKEM768` | HRR → `X25519MLKEM768` | HRR → `X25519MLKEM768` |
| Tiered `?X25519MLKEM768 / ?X25519` | HRR → `X25519MLKEM768` | HRR → `X25519MLKEM768` | (tested `?*`) | — | — |
| Tiered `?*X25519MLKEM768 / ?*X25519` | HRR → `X25519MLKEM768` | HRR → `X25519MLKEM768` | HRR → `X25519MLKEM768` | — | HRR → `X25519MLKEM768` |
| `X25519MLKEM768:DEFAULT` | HRR → `X25519MLKEM768` | HRR → `X25519MLKEM768` | — | — | — |
| `?X25519MLKEM768/DEFAULT` | HRR → `X25519MLKEM768` | HRR → `X25519MLKEM768` | — | — | — |
| Bad group `X25519MLKEM76:X25519` | Server/config fails | Server/config fails | `nginx -t` fails (`emerg`) | — | Reload refused, old config stays |
| Bad group `?X25519MLKEM76:X25519` | Silently drops bad group | Silently drops bad group | **`nginx -t` OK**, falls back to `X25519`! | — | — |

**Wire proof nuance (OpenSSL 4.1.1 `DEFAULT`):** On Instrument R, OpenSSL 4.1.1 `s_server` with default groups returned `T3a = HRR 4588` (`X25519MLKEM768`) and `T3b = HRR 4587` (`SecP256r1MLKEM768`) — meaning its built-in Tier 1 groups both hybrids together (client-order within Tier 1) and enforces HRR ahead of Tier 2 classical groups.

### 2. Go 1.27.5 `crypto/tls` & HANDOVER §6 Item 8

- **ML-DSA certificate chains in Go 1.27.5 TLS 1.3:** **WORKS natively** out of the box (no OpenSSL required). Verified with `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, and mixed `P-384 CA + ML-DSA-65 leaf`, all negotiating `X25519MLKEM768` with `cliErr=<nil> srvErr=<nil>`.
- **`go 1.23` in `go.mod` trap (compiled with Go 1.27.5):** Instrument R confirmed `classical-only` (`T1: alert 40`, `T2: SH 29`, `T3a/T3b: HRR 24 [secp384r1]`, `T4: none`).
- **PKCS#8 private key encoding difference:** Go 1.27.5 emits 54-byte RFC 9881 seed-only PKCS#8 for ML-DSA-44/65/87; OpenSSL 4.1.1 emits 2,626 / 4,098 / 4,962-byte expanded-key PKCS#8.

### 3. OpenSSH 10.6p2 (Loopback)

- Default `KexAlgorithms` starts with `mlkem768x25519-sha256,sntrup761x25519-sha512,...`; `WarnWeakCrypto true` is default.
- Classical-only server triggers client warning: `WARNING: connection is not using a post-quantum key exchange algorithm. / "store now, decrypt later"`.
- Strict PQ-only `KexAlgorithms` refuses classical `curve25519-sha256` and `ecdh-sha2-nistp256` clients (`no matching key exchange method found`).
- `ssh-mldsa44-ed25519` works natively for **both** host keys and user keys (`HostKeyAlgorithms` and `PubkeyAcceptedAlgorithms` include `ssh-mldsa44-ed25519` and `-cert` by default, at end of preference list).
- Measured line sizes (with default 12-byte `user@host` key comment vs Ed25519):
  - Public key line: `ssh-ed25519` **94 B** vs `ssh-mldsa44-ed25519` **1,862 B**
  - SSH certificate line: `ed25519-cert` **639 B** vs `mldsa44-ed25519-cert` **7,367 B**
  - Git SSH-signed empty commit object: `ed25519` **471 B** vs `mldsa44-ed25519` **5,665 B**
- Bad KEX name fails `sshd -t`; rollback to default restores classical client connectivity immediately.

### 4. Real-Signed JWT / JWS Sizes (Go 1.27.5 `crypto/mldsa`)

| Algorithm | Raw Sig (B) | B64url Sig (B) | JWT (B) | `Set-Cookie` (B) | `Authorization` (B) | 4 KB Cookie / 8 KB Header |
|---|---:|---:|---:|---:|---:|---|
| RS256 (2048) | 256 | 342 | 636 | 696 | 658 | OK / OK |
| RS256 (3072) | 384 | 512 | 806 | 866 | 828 | OK / OK |
| ES256 | 64 | 86 | 372 | 432 | 394 | OK / OK |
| ES384 | 96 | 128 | 414 | 474 | 436 | OK / OK |
| EdDSA | 64 | 86 | 372 | 432 | 394 | OK / OK |
| ML-DSA-44 | 2,420 | 3,227 | 3,519 | 3,579 | 3,541 | OK (tight) / OK |
| ML-DSA-65 | 3,309 | 4,412 | 4,704 | 4,764 | 4,726 | **OVER 4 KB** / OK |
| ML-DSA-87 | 4,627 | 6,170 | 6,462 | 6,522 | 6,484 | **OVER 4 KB** / OK |

### 5. Measured Speed Deltas (`i5-12450HX`, Linux `7.3.9-1-cachyos`, `2026-12-26`)

**OpenSSL 4.1.1 (`openssl speed -seconds 2`):**

| Algorithm | Keygen (ms) | Encaps/Sign (ms) | Decaps/Verify (ms) | Ops/s (encaps/sign vs decaps/verify) |
|---|---:|---:|---:|---|
| X25519 | 0.065 | 0.139 | 0.074 | 7,187.9 / 13,533.0 |
| ML-KEM-512 | 0.043 | 0.027 | 0.045 | 37,724.7 / 22,074.9 |
| ML-KEM-768 | 0.076 | 0.037 | 0.062 | 26,889.9 / 16,069.3 |
| ML-KEM-1024 | 0.114 | 0.051 | 0.084 | 19,443.2 / 11,841.9 |
| RSA-2048 | 168.462 (sig) | 1.343 (sign) | 0.039 (verify) | 744.7 / 25,668.0 |
| RSA-3072 | 403.333 (sig) | 6.115 (sign) | 0.109 (verify) | 163.5 / 9,183.0 |
| ECDSA P-256 | — | ~0.046 | ~0.163 | 21,538.2 / 6,144.7 |
| ECDSA P-384 | — | ~0.430 | ~0.941 | 2,325.6 / 1,062.3 |
| Ed25519 | — | ~0.068 | ~0.216 | 14,675.9 / 4,619.1 |
| ML-DSA-44 | 0.120 | 0.313 | 0.090 | 3,196.5 / 11,058.3 |
| ML-DSA-65 | 0.246 | 0.485 | 0.149 | 2,059.8 / 6,705.5 |
| ML-DSA-87 | 0.308 | 0.631 | 0.261 | 1,585.4 / 3,831.7 |

**Go 1.27.5 full TLS 1.3 loopback handshake (no session tickets):**

| Cert / Group | Latency (ms/op) | Delta vs same-cert `X25519` | Heap (`B/op`) | Allocs/op |
|---|---:|---:|---:|---:|
| RSA-2048 / `X25519` | 2.94 | baseline | 74,148 | 789 |
| RSA-2048 / `X25519MLKEM768` | 3.36 | +0.43 ms (+14.6%) | 119,500 | 806 |
| P-256 / `X25519` | 1.08 | baseline | 74,781 | 835 |
| P-256 / `X25519MLKEM768` | 1.59 | +0.52 ms (+47.9%) | 121,160 | 854 |
| P-384 / `X25519` | 2.66 | baseline | 76,169 | 846 |
| P-384 / `X25519MLKEM768` | 3.18 | +0.52 ms (+19.3%) | 121,960 | 863 |
| P-384 / `SecP384r1MLKEM1024` | 5.94 | +3.28 ms (+123.0%) | 144,892 | 894 |
| P-384 / `MLKEM1024` | 2.95 | +0.28 ms (+10.5%) | 126,497 | 836 |
| ML-DSA-44 / `X25519MLKEM768` | 2.64 | — | 164,731 | 789 |
| ML-DSA-65 / `X25519MLKEM768` | 3.37 | — | 183,466 | 789 |
| ML-DSA-87 / `X25519MLKEM768` | 3.97 | — | 219,739 | 790 |

### 6. TLS 1.3 Wire Handshake Sizes (OpenSSL 4.1.1, Leaf+CA Chain)

| CertAlg | `X25519` Total (B) | `X25519MLKEM768` Total (B) | `SecP384r1MLKEM1024` Total (B) |
|---|---:|---:|---:|
| RSA-2048 (Chain 1,547 B) | 1,732 | 3,998 | 4,992 |
| RSA-3072 (Chain 2,059 B) | 2,116 | 4,382 | 5,376 |
| P-256 (Chain 745 B) | 1,148 | 3,413 | 4,408 |
| P-384 (Chain 867 B) | 1,241 | 3,508 | 4,502 |
| Ed25519 (Chain 622 B) | 1,078 | 3,344 | 4,338 |
| ML-DSA-44 (Chain 7,950 B) | 7,097 | 9,363 | 10,357 |
| ML-DSA-65 (Chain 11,008 B) | 9,515 | 11,781 | 12,775 |
| ML-DSA-87 (Chain 14,924 B) | 12,791 | 15,057 | 16,051 |

### 7. Python 3.14.10 API Trap

`ssl.SSLContext` in Python 3.14.10 (linked to OpenSSL 3.5.10) **still has NO `set_groups()` method**, and `set_ecdh_curve('X25519MLKEM768')` raises `ValueError: unknown elliptic curve name 'X25519MLKEM768'`. Default TLS 1.3 still negotiates `X25519MLKEM768` (Instrument R verdict: `hybrid-preferred`) via OpenSSL 3.5.10 defaults; explicit override requires `OPENSSL_CONF`.
