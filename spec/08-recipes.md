# Migration recipes

State of knowledge: 2026-12-26. This is the operational heart of Lockshift: concrete,
rehearsable, reversible recipes from "this rule fired" to "here is the proof".

All recipes follow the hard rules of [00-overview.md](00-overview.md#L43-L68) and [01-threat-model.md](01-threat-model.md#L256-L290):

- **Hybrid first.** Classical and post-quantum together so a flaw in either alone does not expose the data.
- **Default key exchange:** `X25519MLKEM768` (TLS 1.3 IANA code point `4588`, RFC 10024).
- **Long-lived / CNSA-like key exchange:** `SecP384r1MLKEM1024` (code point `4589`, RFC 10024).
- **Never offer `ML-KEM-512` by default.** Minimum 768; 1024 on request or by profile.
- **No home-made cryptography or combiners.** SP 800-227 warns that naive `KDF(K1, K2)` does not preserve tamper-resistant encryption security (IND-CCA); use protocol-defined combiners only.
- **Canonical CLI workflow (see `spec/12-interface.md`):** **`fix`** (writes `.patch` files; does not edit your code) → **`rehearse <step-id>`** (tests locally on loopback; does not modify your repo) → **`apply <step-id>`** (applies patch on clean tree) → **reload/restart service** → **`prove <step-id>`** (verifies post-change state). For ad-hoc live probes, use `lockshift probe --host <addr:port> [--starttls <proto>]`.
- **Lab evidence paths:** Paths starting with `lab/` (e.g., `lab/results/...`, `lab/ubuntu-26.04/...`) live in this repository's reproducible verification suite (`lab/results/SUMMARY.md`).

## Quick glossary for developers

| Term | Plain-English meaning |
|---|---|
| `DER` / `PEM` | Binary (`DER`) vs text Base64-wrapped (`PEM`, `-----BEGIN ...-----`) key/certificate file formats |
| `SPKI` / `PKCS#8` | Standard public-key (`SPKI`) and private-key (`PKCS#8`) wrapper formats |
| Seed-only vs expanded ML-DSA key | Tiny **54 B** seed that regenerates the full key (Go 1.27.5 / RFC 9881) vs full **2.6–5.0 KB** expanded key (OpenSSL 4.1.1 default). Expansion is **one-way** — test cross-tool key loading! |
| `HRR` (`HelloRetryRequest`) | Server asks a TLS 1.3 client to resend `ClientHello` with a stronger/hybrid key share (+1 network round trip) |
| `T1`, `T2`, `T2_star`, `T3a/b`, `T6`, `T11` | Lockshift's TLS probe tests (`spec/06-detection.md §9.1`): `T1` = hybrid-only, `T2`/`T2_star` = offers hybrid+classical but sends **only** classical share (tests HRR upgrade!), `T3a/b` = empty share (checks server vs client preference), `T6` = padded classical (detects large-ClientHello drops), `T11` = cert chain check |
| `IW10` | TCP's initial burst (~14.6 KB over 1,460 B MSS packets). Chains larger than `IW10` wait for an extra round trip (**computed, not measured**) |
| `JWS` / `JWE` / `AKP` | Signed JWT (`JWS`), encrypted JWT (`JWE`), and new RFC 9964 JWK key type for ML-DSA (`AKP`, requires 32-byte seed `priv`) |
| `IND-CCA` | Tamper-resistant encryption (chosen-ciphertext security) |
| `SSH2_MSG_KEXINIT` / `TOFU` | SSH's opening algorithm-negotiation message / Trust On First Use (`known_hosts` pinning) |
| `AEAD tag` | Short 16-byte authentication tag proving encrypted data was not altered |
- **Private keys stay unseen.** Recipes never print, copy, transmit, or hash private key contents.
- **Swap again.** Keep group/algorithm names in one configurable place so future rotation is one change.
- **No fear, no false certainty.** RSA-2048 is not publicly known to be broken. AES-128 and SHA-256 are not findings unless a profile asks for more.
- **Honest outcomes.** When a target does not cleanly support hybrid/PQC today, the recipe explicitly states one of three outcomes:
  - **`wait and monitor`** — upstream standard/library/vendor support is incomplete; keep tracking and prepare agility.
  - **`front with a hybrid edge`** — terminate TLS 1.3 hybrid at a capable proxy/CDN/LB in front of the classical target.
  - **`ask vendor`** — managed service, appliance, HSM, or closed-source product; send the vendor questionnaire from `spec/11-organisation.md`.

## Mandatory 16-field contract

Every recipe in this chapter contains all 16 numbered fields:

| # | Field | Contract |
|---|---|---|
| 1 | Recipe ID | Canonical slug referenced by `06-detection.md` rules and `internal/kb` |
| 2 | Prerequisites & exact minimum versions | Runtime/library/OS gates; unverified gates marked explicitly |
| 3 | Current state (before) | Typical vulnerable or non-preferred posture |
| 4 | Target state (after) | Hybrid first; honest outcome if unsupported |
| 5 | Detecting rule IDs | Exact IDs from `06-detection.md` |
| 6 | Step-by-step migration procedure | Ordered, minimal operational steps (staged per `10-patch-apply-rollback.md`) |
| 7 | Concrete example patch | Unified diff format (`--- a/...` / `+++ b/...`) |
| 8 | Size delta | Bytes; tagged `lab-measured` or `standard-derived` — never invented |
| 9 | Measured speed delta | Real run with CPU/OS/date, or explicitly `not yet measured in lab — run lockshift rehearse --speed` |
| 10 | Known breakages & observable symptoms | Exact error strings, alerts, startup failures, middlebox symptoms |
| 11 | Rehearsal command | `lockshift rehearse ...` + independent `openssl s_client` / CLI probe |
| 12 | Verification command | `lockshift prove ...` + independent check |
| 13 | Rollback procedure | Exact `back.patch` / steps |
| 14 | Non-reversible part | Honest statement (recorded traffic, key destruction, revoked certs, etc.) |
| 15 | When NOT to apply | Concrete stop conditions |
| 16 | Sources | URL, checked date (`2026-12-26`), confidence tag: `official` / `secondary` / `lab-measured` / `unverified` |

## The OpenSSL flat `:` vs tiered `/` trap (wire-level proof)

In OpenSSL 3.5+ (and 4.x), groups separated by a colon (`:`) share **one equal-preference tier**. A server configured with `X25519MLKEM768:X25519` accepts a client's classical `X25519` key share **without** issuing a `HelloRetryRequest` (HRR), even when the client also lists `X25519MLKEM768` in `supported_groups`. A slash (`/`) creates a **strict preference boundary**: tier 1 beats tier 2, forcing an HRR to upgrade capable clients to `X25519MLKEM768`.

- `?` marks a group optional (prevents fatal startup if an older OpenSSL lacks the name — **also hides typos silently!**).
- `*` is a **client-side** hint to send a `key_share` for that group (ignored by servers; per OpenSSL `SSL_CTX_set1_groups_list(3)`). Do **not** put `*` in server-only configs, and avoid `*` on both tiers in global `openssl.cnf` (it doubles outbound `ClientHello` shares past 1,400–1,460 B MSS!).
- `DEFAULT` bug (`CVE-2026-2673`): in OpenSSL **3.5.0–3.5.5** and **3.6.0–3.6.1**, interpolating `DEFAULT` in a group list flattens preference tiers. Fixed in **3.5.6**, **3.6.2**, and **4.x**.

> **Rule of thumb for server configs:** On known OpenSSL ≥ 3.5.6 servers, write **strict** tiered syntax **without `?` or `*`**: `X25519MLKEM768/X25519:secp384r1:secp256r1` so typos and accidental OpenSSL 3.0 regressions fail `nginx -t` / `haproxy -c` / `apachectl configtest` loudly. Reserve `?` strictly for mixed-version fleet templates paired with mandatory post-reload `T1`/`T2` CI probing.

**Lab-measured wire proof (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26T11:57:09Z, OpenSSL 4.1.1, Linux 7.3.9 x86_64):**
Client `T2_star` offers `supported_groups = [X25519, X25519MLKEM768]` with a `key_share` **only** for `X25519` (via `-groups '*X25519:X25519MLKEM768'`).

| Server `-groups` | `ClientHello` msgs | HRR magic | Negotiated group | Read / Written bytes | Raw `-msg` detail |
|---|---|---|---|---|---|
| `X25519MLKEM768:X25519` (flat) | 1 | 0 | `X25519` (classical!) | 854 / 407 | `CH=322 B`, `SH=122 B` |
| `X25519MLKEM768/X25519` (tiered) | 2 | 1 | `X25519MLKEM768` (hybrid!) | 2,025 / 1,918 | `CH1=322 B`, `HRR=88 B`, `CH2=1,506 B`, `SH=1,210 B` |
| `?X25519MLKEM768 / ?X25519` | 2 | 1 | `X25519MLKEM768` | 2,026 / 1,918 | HRR enforced |
| `?*X25519MLKEM768 / ?*X25519` | 2 | 1 | `X25519MLKEM768` | 2,025 / 1,918 | HRR enforced |
| `DEFAULT` (OpenSSL 3.5.10 & 4.1.1) | 2 | 1 | `X25519MLKEM768` | 2,026 / 1,918 | `T3a=4588`, `T3b=4587` (Tier 1 holds both hybrids!) |
| `X25519MLKEM768:DEFAULT` (3.5.10 & 4.1.1) | 2 | 1 | `X25519MLKEM768` | 2,026 / 1,918 | CVE-2026-2673 fixed in 3.5.6+/4.x |
| `X25519MLKEM76:X25519` (typo, no `?`) | n/a | n/a | Server fails to start | n/a | `Call to SSL_CONF_cmd(-groups, ...) failed` |
| `?X25519MLKEM76:X25519` (typo, with `?`) | 1 | 0 | `X25519` (silent fallback!) | 831 / 1,663 | Server starts; hybrid silently absent |

**Cross-stack confirmation (`lab/results/SUMMARY.md`, 2026-12-26):** Identical flat `:` vs tiered `/` behavior was independently measured on **OpenSSL 3.5.10** (Podman `debian:trixie-slim`), **OpenSSL 4.1.1**, **nginx 1.26.3** (OSSL 3.5.10), **Node v24.24.0** (OSSL 3.5.10), and **PostgreSQL 18.7** (OSSL 4.1.1). Only PG 18.7 defaulted **OFF** (`X25519:prime256v1`).

> **Warning on `?`:** `?` prevents startup failure on old OpenSSL, which **also** hides typos silently — on nginx 1.26.3, `?X25519MLKEM76:X25519` **passes `nginx -t`** and silently falls back to `X25519`. Always probe after deploying.

## Lab-measured size reference (`lab/results/sizes-openssl-4.1.1.txt`, 2026-12-26)

| Algorithm | SPKI DER (B) | PKCS#8 DER (B) | Ciphertext / Raw Sig (B) | Leaf Cert DER (B) | Leaf Cert PEM (B) |
|---|---|---|---|---|---|
| `ML-KEM-512` *(never default)* | 822 | 1,730 | 768 | n/a | n/a |
| `ML-KEM-768` *(default)* | 1,206 | 2,498 | 1,088 | n/a | n/a |
| `ML-KEM-1024` *(long-lived/CNSA)* | 1,590 | 3,266 | 1,568 | n/a | n/a |
| `X25519` | 44 | 48 | 32 (raw pub) | n/a | n/a |
| `X448` | 68 | 72 | 56 (raw pub) | n/a | n/a |
| `RSA-2048` | 294 | 1,217 | 256 | 824 | 1,172 |
| `RSA-3072` | 422 | 1,793 | 384 | 1,080 | 1,517 |
| `RSA-4096` | 550 | 2,374 | 512 | 1,336 | 1,866 |
| `P-256` | 91 | 138 | 71 | 427 | 635 |
| `P-384` | 120 | 185 | 102 | 490 | 721 |
| `Ed25519` | 44 | 48 | 64 | 364 | 550 |
| `ML-DSA-44` | 1,334 | 2,626 | 2,420 | 4,024 | 5,506 |
| `ML-DSA-65` | 1,974 | 4,098 | 3,309 | 5,553 | 7,574 |
| `ML-DSA-87` | 2,614 | 4,962 | 4,627 | 7,511 | 10,227 |
| `SLH-DSA-SHA2-128s` | 50 | 84 | 7,856 | 8,176 | 11,129 |
| `SLH-DSA-SHA2-128f` | 50 | 84 | 17,088 | 17,408 | 23,629 |
| `SLH-DSA-SHA2-192s` | 66 | 116 | 16,224 | 16,560 | 22,479 |
| `SLH-DSA-SHA2-192f` | 66 | 116 | 35,664 | 36,000 | 48,804 |
| `SLH-DSA-SHA2-256s` | 82 | 150 | 29,792 | 30,144 | 40,874 |
| `SLH-DSA-SHA2-256f` | 82 | 150 | 49,856 | 50,208 | 68,044 |

*Note:* Lab leaf certificates have minimal Subject/SAN fields and no SCTs, OCSP URLs, or certificate policy extensions; production certificates are larger. **PKCS#8 ML-DSA encoding note (`lab-measured`):** Go 1.27.5 (`sizes-go-1.27.5.txt`) emits **54 B** RFC 9881 seed-only PKCS#8 keys for ML-DSA-44/65/87, whereas OpenSSL 4.1.1 emits expanded keys (**2,626 / 4,098 / 4,962 B**).

## Lab-measured speed & TLS 1.3 handshake reference (`2026-12-26`)

Host: `12th Gen Intel(R) Core(TM) i5-12450HX`, `Linux 7.3.9-1-cachyos x86_64`, OpenSSL `4.1.1` / Go `1.27.5`.

**OpenSSL 4.1.1 primitives (`lab/results/openssl-4.1.1-speed.txt`, `-seconds 2`):**

| Algorithm | Keygen (ms) | Encaps/Sign (ms) | Decaps/Verify (ms) | Ops/s (encaps/sign vs decaps/verify) |
|---|---:|---:|---:|---|
| `X25519` | 0.065 | 0.139 | 0.074 | 7,187.9 / 13,533.0 |
| `ML-KEM-512` *(never default)* | 0.043 | 0.027 | 0.045 | 37,724.7 / 22,074.9 |
| `ML-KEM-768` *(default)* | 0.076 | 0.037 | 0.062 | 26,889.9 / 16,069.3 |
| `ML-KEM-1024` | 0.114 | 0.051 | 0.084 | 19,443.2 / 11,841.9 |
| `RSA-2048` | 168.462 (sig) | 1.343 | 0.039 | 744.7 / 25,668.0 |
| `RSA-3072` | 403.333 (sig) | 6.115 | 0.109 | 163.5 / 9,183.0 |
| `ECDSA P-256` | — | ~0.046 | ~0.163 | 21,538.2 / 6,144.7 |
| `ECDSA P-384` | — | ~0.430 | ~0.941 | 2,325.6 / 1,062.3 |
| `Ed25519` | — | ~0.068 | ~0.216 | 14,675.9 / 4,619.1 |
| `ML-DSA-44` | 0.120 | 0.313 | 0.090 | 3,196.5 / 11,058.3 |
| `ML-DSA-65` | 0.246 | 0.485 | 0.149 | 2,059.8 / 6,705.5 |
| `ML-DSA-87` | 0.308 | 0.631 | 0.261 | 1,585.4 / 3,831.7 |

**Go 1.27.5 TLS 1.3 loopback handshake (`lab/results/go-1.27.5-tls-bench.txt`, no session tickets):**

| Cert / Group | Latency (ms/op) | Delta vs same-cert `X25519` | Heap (`B/op`) | Allocs/op |
|---|---:|---:|---:|---:|
| `RSA-2048` / `X25519` | 2.94 | baseline | 74,148 | 789 |
| `RSA-2048` / `X25519MLKEM768` | 3.36 | **+0.43 ms (+14.6%)** | 119,500 | 806 |
| `P-256` / `X25519` | 1.08 | baseline | 74,781 | 835 |
| `P-256` / `X25519MLKEM768` | 1.59 | **+0.52 ms (+47.9%)** | 121,160 | 854 |
| `P-384` / `X25519` | 2.66 | baseline | 76,169 | 846 |
| `P-384` / `X25519MLKEM768` | 3.18 | **+0.52 ms (+19.3%)** | 121,960 | 863 |
| `P-384` / `SecP384r1MLKEM1024` | 5.94 | **+3.28 ms (+123.0%)** | 144,892 | 894 |
| `P-384` / `MLKEM1024` | 2.95 | **+0.28 ms (+10.5%)** | 126,497 | 836 |
| `ML-DSA-44` / `X25519MLKEM768` | 2.64 | — | 164,731 | 789 |
| `ML-DSA-65` / `X25519MLKEM768` | 3.37 | — | 183,466 | 789 |
| `ML-DSA-87` / `X25519MLKEM768` | 3.97 | — | 219,739 | 790 |

**OpenSSL 4.1.1 TLS 1.3 wire handshake totals, Leaf+CA chain (`lab/results/tls-handshake-sizes-openssl-4.1.1.txt`):**

| Cert alg (Chain B) | `X25519` (B) | `X25519MLKEM768` (B) | `SecP384r1MLKEM1024` (B) |
|---|---:|---:|---:|
| `RSA-2048` (1,547) | 1,732 | 3,998 | 4,992 |
| `RSA-3072` (2,059) | 2,116 | 4,382 | 5,376 |
| `P-256` (745) | 1,148 | 3,413 | 4,408 |
| `P-384` (867) | 1,241 | 3,508 | 4,502 |
| `Ed25519` (622) | 1,078 | 3,344 | 4,338 |
| `ML-DSA-44` (7,950) | 7,097 | 9,363 | 10,357 |
| `ML-DSA-65` (11,008) | 9,515 | 11,781 | 12,775 |
| `ML-DSA-87` (14,924) | 12,791 | 15,057 | 16,051 |

## Quick index

| Section | Recipe IDs |
|---|---|
| 1. Priority core | `openssl-conf-hybrid`, `nginx-tls-hybrid`, `go-tls-hybrid`, `go-app-mlkem-hpke`, `ssh-kex-hybrid`, `ssh-host-user-keys`, `ssh-git-commit-signing`, `jwt-jws-jwe-migration` |
| 2. Edges & load balancers | `apache-tls-hybrid`, `haproxy-tls-hybrid`, `caddy-tls-hybrid`, `traefik-tls-hybrid`, `envoy-tls-hybrid`, `cloud-aws-alb-cloudfront`, `cloud-cdn-lb-other` |
| 3. Languages & runtimes | `node-tls-pqc`, `python-tls-pqc`, `java-kotlin-tls-pqc`, `dotnet-tls-pqc`, `rust-tls-pqc`, `c-cpp-tls-pqc`, `php-tls-pqc`, `ruby-tls-pqc` |
| 4. Databases & queues | `postgres-tls-hybrid`, `mysql-mariadb-tls-hybrid`, `redis-tls-hybrid`, `kafka-tls-hybrid`, `rabbitmq-tls-hybrid` |
| 5. Mail | `postfix-tls-hybrid`, `mail-starttls-dovecot`, `mail-smime-pqc`, `mail-openpgp-pqc` |
| 6. VPN | `vpn-wireguard-psk`, `vpn-ipsec-strongswan`, `vpn-openvpn-hybrid` |
| 7. Data at rest | `data-envelope-rewrap`, `data-kms-pqc`, `data-age-pq`, `data-backups-pqc` |
| 8. Signatures | `sig-packages-containers`, `sig-firmware-hashbased`, `sig-documents-ltv` |
| 9. PKI | `pki-internal-ca-pqc`, `pki-exit-p256-ca`, `pki-acme-automation`, `pki-cert-pinning`, `pki-hsm-readiness` |
| 10. Cloud-native | `k8s-certmanager-ingress-secrets`, `terraform-iac-pqc`, `mesh-istio-envoy` |

---

## 1. Priority core

### 1.1 `openssl-conf-hybrid` — System-wide `openssl.cnf` / `OPENSSL_CONF`

1. **Recipe ID:** `openssl-conf-hybrid`
2. **Prerequisites & exact minimum versions:** OpenSSL **3.5.6+** (or **3.6.2+**, or **4.x**); upstream 3.5.0–3.5.5 and 3.6.0–3.6.1 suffer `CVE-2026-2673` when `DEFAULT` is used in group lists (**distro backport note:** Ubuntu/Debian/RHEL may backport the fix without bumping upstream version strings — prefer behavioral `T2` HRR probing over raw version checks!). OpenSSL 3.0–3.4 lacks built-in `X25519MLKEM768` (do **not** use `oqs-provider` as a production default).
3. **Current state (before):** Default `[system_default_sect]` omits `Groups` (or pins classical `X25519:prime256v1`), or uses a flat colon list `Groups = X25519MLKEM768:X25519` that lets clients offering both groups stay classical if they only sent an X25519 key share.
4. **Target state (after):** TLS 1.3 minimum where possible (`MinProtocol = TLSv1.2` for transition, `TLSv1.3` for strict), and **strict** tiered `Groups` using `/` to force hybrid preference via HRR: `X25519MLKEM768/X25519:secp384r1:secp256r1` (no `?` so typos fail loudly; no `*` in global config so outbound clients do **not** send double key shares past 1,400–1,460 B MSS!). Reserve `?` only for mixed-version fleet templates gated by mandatory `T1`/`T2` probes. For long-lived/CNSA profiles: `SecP384r1MLKEM1024/secp384r1`.
5. **Detecting rule IDs:** `CFG-OPENSSL`, `CFG-OSSL-DEFAULT-BUG`, `CFG-CRYPTOPOL`, `X-GROUPS-FLAT`, `X-GROUPS-FATAL`, `X-GROUPS-NOFALLBACK`, `DEP-OSSL-EOL-WEAK`.
6. **Step-by-step migration procedure:**
   1. Verify linked version: `openssl version -a` (confirm ≥ 3.5.6, ≥ 3.6.2, or 4.x).
   2. Check whether `OPENSSL_CONF` or distro crypto-policies (`/etc/crypto-policies/config`, e.g., RHEL 9.8+/10.x `DEFAULT:PQ`) override `openssl.cnf`.
   3. Rehearse a copy using `OPENSSL_CONF=/tmp/test.cnf` before editing `/etc/ssl/openssl.cnf`.
   4. Stage 1 (observe) → Stage 2 (allow hybrid) → Stage 3 (prefer hybrid with `/` tier boundary). Avoid `DEFAULT` on 3.5.0–3.5.5 and 3.6.0–3.6.1.
   5. Restart/reload every daemon that reads `openssl.cnf` at startup (e.g., nginx, Redis, Postfix, Python/Ruby apps).
7. **Concrete example patch:**
   ```diff
   --- a/etc/ssl/openssl.cnf
   +++ b/etc/ssl/openssl.cnf
   @@ -1,6 +1,11 @@
    openssl_conf = openssl_init
   
    [openssl_init]
    ssl_conf = ssl_sect
   
    [ssl_sect]
    system_default = system_default_sect
   
    [system_default_sect]
   -MinProtocol = TLSv1.2
   -Groups = X25519MLKEM768:X25519:secp256r1
   +MinProtocol = TLSv1.2
   +# Tiered '/': tier 1 (hybrid) strictly preferred over tier 2 (classical fallback).
   +# No '?' so typos fail loudly; no '*' so global clients avoid double key-share MTU bloat.
   +Groups = X25519MLKEM768/X25519:secp384r1:secp256r1
   ```
8. **Size delta (`lab-measured`, `lab/results/openssl-4.1.1-hrr-wire.txt` & `probe-instrument-r.txt`, 2026-12-26):**
   - Standard single-share `ClientHello` (`T1`, `X25519MLKEM768`): **1,379–1,395 B** (Instrument R measured `T1=1,395 B`, classical `T5=215 B` → fits inside a single 1,460 B TCP MSS packet!).
   - Post-HRR retry `ClientHello` (`CH2`, `T2_star`): `CH1` **322 B** (X25519 only) → `HRR` **88 B** → `CH2` **1,506 B** (splits across 2 TCP segments!).
   - `ServerHello`: X25519 **122 B** vs `X25519MLKEM768` **1,210 B** (+**1,088 B**, exact ML-KEM-768 ciphertext).
   - Full TLS 1.3 handshake bytes (read / written from client view): classical `854 / 407 B`, hybrid no-HRR `1,931 / 1,591 B`, hybrid via HRR `2,025 / 1,918 B`.
   - `SecP384r1MLKEM1024` share sizes (`standard-derived`, RFC 10024): **1,665 B** client share (`1,568 B` ML-KEM-1024 ek + `97 B` P-384 uncompressed point) / **1,665 B** server share (`1,568 B` ct + `97 B` P-384 point).
9. **Measured speed delta (`lab-measured`, `lab/results/openssl-4.1.1-speed.txt`, 2026-12-26T11:57:30Z, 12th Gen Intel i5-12450HX, Linux 7.3.9 x86_64, OpenSSL 4.1.1):**
   - `X25519`: keygen `0.065 ms` (15,389/s), encaps `0.139 ms` (7,187.9/s), decaps `0.074 ms` (13,533.0/s).
   - `ML-KEM-768`: keygen `0.076 ms` (13,185/s), encaps `0.037 ms` (26,889.9/s), decaps `0.062 ms` (16,069.3/s).
   - `ML-KEM-1024`: keygen `0.114 ms`, encaps `0.051 ms` (19,443.2/s), decaps `0.084 ms` (11,841.9/s).
   - Full `Leaf+CA` TLS 1.3 handshake wire total (`P-384` cert): `1,241 B` (`X25519`) → `3,508 B` (`X25519MLKEM768`) → `4,502 B` (`SecP384r1MLKEM1024`).
10. **Known breakages & observable symptoms:**
    - **Flat colon trap:** `X25519MLKEM768:X25519` gives `Peer Temp Key: X25519, 253 bits` and `HRR_magic=0` for T2 clients (`lab-measured`).
    - **Typo without `?`:** server fails to start with `Call to SSL_CONF_cmd(-groups, ...) failed` (`lab-measured`).
    - **Typo with `?`:** silently drops the bad group and falls back to classical X25519 (`lab-measured`).
    - **Global blast radius:** affects every dynamically linked OpenSSL program on the host (including Redis, curl, Python, Ruby, PHP). Verify no embedded/legacy client breaks on `ClientHello` > 1,400 B (MTU/middlebox drops).
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:openssl-conf-hybrid> --stage prefer
    # Generate ephemeral test cert/key in a temp dir (auto-cleaned on exit):
    TMP=$(mktemp -d) && trap 'kill ${SRV_PID:-} 2>/dev/null; rm -rf "$TMP"' EXIT
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
      -keyout "$TMP/key.pem" -out "$TMP/cert.pem" -subj /CN=localhost -days 1
    OPENSSL_CONF="$TMP/test-openssl.cnf" openssl s_server -accept 127.0.0.1:18443 \
      -cert "$TMP/cert.pem" -key "$TMP/key.pem" -www >/dev/null 2>&1 &
    SRV_PID=$!; sleep 1
    openssl s_client -connect 127.0.0.1:18443 -tls1_3 -groups '*X25519:X25519MLKEM768' -msg </dev/null 2>&1 | grep -E 'Negotiated|Peer Temp|ClientHello|ServerHello'
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:openssl-conf-hybrid> --expect post
    lockshift probe --host 127.0.0.1:18443
    openssl s_client -connect 127.0.0.1:18443 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    # Expect: Negotiated TLS1.3 group: X25519MLKEM768 (after HRR)
    ```
13. **Rollback procedure:**
    Apply `back.patch` restoring the original `Groups` line (or remove the line to revert to compiled-in defaults), then restart/reload affected daemons. Re-run `T1`/`T2` probe to confirm pre-change posture.
14. **Non-reversible part:** Any traffic recorded before the change remains protected only by its original classical key exchange.
15. **When NOT to apply:** Host runs OpenSSL < 3.5.0 (will fail without `?`, or silently do nothing with `?`); or when an app is strictly FIPS-140-2 validated and cannot load non-validated modules; or when global edits would alter services managed separately by OS crypto-policies (`CFG-CRYPTOPOL`).
16. **Sources:**
    - https://openssl-library.org/news/openssl-3.5-notes/ (checked 2026-12-26, `official`)
    - https://docs.openssl.org/3.5/man3/SSL_CTX_set1_groups_list/ (checked 2026-12-26, `official`)
    - https://github.com/openssl/openssl/security/advisories/ (CVE-2026-2673, checked 2026-12-26, `secondary`)
    - `lab/results/openssl-4.1.1-hrr-wire.txt`, `lab/results/openssl-4.1.1-groups.txt`, `lab/results/openssl-4.1.1-speed.txt` (checked 2026-12-26, `lab-measured`)

---

### 1.2 `nginx-tls-hybrid` — nginx TLS termination & upstream proxy

1. **Recipe ID:** `nginx-tls-hybrid`
2. **Prerequisites & exact minimum versions:** nginx built against OpenSSL **3.5.6+** (or 3.6.2+ / 4.x); e.g. Ubuntu 26.04 LTS (`nginx 1.28.3`, OpenSSL 3.5.5 — confirm distro backport for `CVE-2026-2673` via `T2` probe if using `DEFAULT`), Debian 13 (OpenSSL 3.5), Alpine 3.22–3.24 (OpenSSL 3.5), RHEL 10.1+/9.8+ (OpenSSL 3.5). Check via `nginx -V`.
3. **Current state (before):** `ssl_ecdh_curve` unset on OpenSSL < 3.5 (classical), or pinned to `prime256v1`/`secp384r1`/`X25519`, or set to a flat colon list `X25519MLKEM768:X25519:prime256v1` (T2 clients stay classical), or `ssl_protocols` omits `TLSv1.3`. Upstream `proxy_ssl_*` left classical.
4. **Target state (after):** `TLSv1.3` enabled alongside `TLSv1.2` (transition), **one** directive (`ssl_ecdh_curve` with strict tiered `/` syntax — matches our lab proof; do **not** mix `ssl_ecdh_curve auto;` + `ssl_conf_command Groups` in the same block!), hybrid default `X25519MLKEM768/X25519:secp384r1:secp256r1` (no `?`/`*` on known OpenSSL ≥ 3.5.6), plus buffered non-PII group logging (`tls_pqc`, shared with `spec/09-rehearsal.md §6.1`).
5. **Detecting rule IDs:** `CFG-NGINX`, `X-BASE-CONFIG`, `X-GROUPS-FLAT`, `X-GROUPS-FATAL`, `X-GROUPS-NOFALLBACK`.
6. **Step-by-step migration procedure:**
   1. Run `nginx -V 2>&1 | grep -i openssl` to confirm linked OpenSSL version (remember: container base image decides, e.g., `bookworm` = 3.0 = classical only).
   2. Define `log_format tls_pqc` inside `http {}` (in `/etc/nginx/nginx.conf`, **not** inside `conf.d/*.conf`!) and enable `access_log ... tls_pqc buffer=32k flush=5s;` (repeat `access_log` inside any `server {}` / `location {}` that defines its own `access_log`, or nginx silently disables inheritance!). Do **not** log `$remote_addr` PII. Configure `logrotate`.
   3. Ensure `ssl_protocols TLSv1.2 TLSv1.3;` and `ssl_ecdh_curve` are on the **`default_server`** of each `listen` IP:port socket (nginx reads groups from the default server during `ClientHello` parsing).
   4. Apply strict tiered `ssl_ecdh_curve` (Stage 2/3; note if you use `ssl_conf_command` instead, defining *any* `ssl_conf_command` in a `server {}` block wipes *all* `ssl_conf_command` lines inherited from `http {}`!). For TLS 1.3 backends supporting hybrid, add `proxy_ssl_protocols TLSv1.2 TLSv1.3;` and `proxy_ssl_conf_command Groups X25519MLKEM768/X25519:secp384r1;`.
   5. Validate syntax with `nginx -t` and reload gracefully with `nginx -s reload`.
7. **Concrete example patch** *(separate `nginx.conf` `http {}` log format vs `conf.d/tls.conf` `server {}` — never nest `http {}` inside `conf.d/`!)*:
   ```diff
   --- a/etc/nginx/nginx.conf
   +++ b/etc/nginx/nginx.conf
   @@ -15,3 +15,5 @@
    http {
   +    log_format tls_pqc '$time_iso8601 tls=$ssl_protocol curve=$ssl_curve offered=$ssl_curves cipher=$ssl_cipher status=$status';
   +    access_log /var/log/nginx/tls-groups.log tls_pqc buffer=32k flush=5s;
        include /etc/nginx/conf.d/*.conf;
    }
   --- a/etc/nginx/conf.d/tls.conf
   +++ b/etc/nginx/conf.d/tls.conf
   @@ -1,6 +1,6 @@
    server {
   -    listen 443 ssl;
   +    listen 443 ssl default_server;
        server_name app.example.com;
   -    ssl_protocols TLSv1.2;
   -    ssl_ecdh_curve X25519:prime256v1;
   +    ssl_protocols TLSv1.2 TLSv1.3;
   +    # Strict tiered '/' (lab-proven on nginx 1.26.3 + OpenSSL 3.5.10); no '?' so typos fail nginx -t
   +    ssl_ecdh_curve X25519MLKEM768/X25519:secp384r1:secp256r1;
    }
   ```
8. **Size delta (`lab-measured`):**
   - Negotiated `X25519MLKEM768` handshake adds **+1,184 B** to `ClientHello` and **+1,088 B** to `ServerHello` vs `X25519` (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
   - Access log line grows by ~60–120 B if `$ssl_curves` is logged.
9. **Measured speed delta:** Underlying OpenSSL 4.1.1 primitives (`ML-KEM-768` encaps `0.037 ms` / decaps `0.062 ms` vs `X25519` `0.139 ms` / `0.074 ms`, i5-12450HX, 2026-12-26). Full `nginx` req/s delta: *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms (`lab-measured`, `lab/results/nginx-1.26.3-openssl-3.5.10.txt`, 2026-12-26):**
    - On **nginx 1.26.3 + OpenSSL 3.5.10**: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;` (flat colon) yields **`HRR_magic=0` / `X25519`** on `T2_star`; tiered `X25519MLKEM768/X25519:prime256v1:secp384r1;` and `?*X25519MLKEM768/?*X25519:?prime256v1:?secp384r1;` both enforce **`HRR_magic=1` → `X25519MLKEM768`** (logged as `0x11ec` in `$ssl_curve`)!
    - `ssl_ecdh_curve X25519MLKEM768;` (without fallback) cuts off all classical TLS 1.3 and TLS 1.2 clients (TLS alert 40 `handshake_failure`).
    - Typo `X25519MLKEM76:X25519` fails `nginx -t` with `[emerg] SSL_CTX_set1_curves_list("X25519MLKEM76:X25519") failed`; **with `?`** (`?X25519MLKEM76:X25519`) **`nginx -t` succeeds** and silently falls back to `X25519`!
    - Setting `ssl_ecdh_curve` only in a non-default `server {}` block on the same `listen` socket is silently overridden by the default server for group negotiation during ClientHello parsing.
    - On OpenSSL 3.5.0–3.5.5, `ssl_ecdh_curve auto;` / `DEFAULT` is exposed to `CVE-2026-2673` if combined with custom entries.
    - Container images based on Debian 12 (`bookworm`) or Ubuntu 22.04/24.04 ship OpenSSL 3.0 — hybrid will not work regardless of nginx version.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:nginx-tls-hybrid> --stage prefer --config /etc/nginx/nginx.conf
    sudo nginx -t -c /etc/nginx/nginx.conf
    openssl s_client -connect 127.0.0.1:443 -servername app.example.com -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:nginx-tls-hybrid> --expect post
    lockshift probe --host app.example.com:443
    # nginx may log the hex IANA codepoint '0x11ec' instead of 'X25519MLKEM768':
    grep -E 'curve=(X25519MLKEM768|0x11ec)' /var/log/nginx/tls-groups.log | tail -n 5
    ```
13. **Rollback procedure:**
    Apply `back.patch` (restores previous `ssl_protocols` / `ssl_ecdh_curve`, removes `ssl_conf_command Groups`), run `nginx -t && nginx -s reload`. Re-probe with `T1`/`T2` to verify fallback posture.
14. **Non-reversible part:** Recorded pre-change TLS traffic remains classical-only.
15. **When NOT to apply:** nginx is dynamically linked to OpenSSL < 3.5.0 (`nginx -V`), or an external WAF/middlebox in front of nginx drops `ClientHello` > 1,400 B (run probe `T6` first). For OpenSSL 3.0 nginx you cannot upgrade yet, **front with a hybrid edge** (e.g., Caddy/HAProxy/CDN built with OpenSSL 3.5+ or Go 1.24+).
16. **Sources:**
    - https://nginx.org/en/docs/http/ngx_http_ssl_module.html (checked 2026-12-26, `official`)
    - https://blog.nginx.org/blog/pqc-support-in-nginx (checked 2026-12-26, `official`)
    - `lab/ubuntu-26.04/ng.acc`, `lab/results/openssl-4.1.1-hrr-wire.txt` (checked 2026-12-26, `lab-measured`)

---

### 1.3 `go-tls-hybrid` — Go `crypto/tls` (and the `go.mod` `go` line trap!)

1. **Recipe ID:** `go-tls-hybrid`
2. **Prerequisites & exact minimum versions:** Go toolchain **≥ 1.24** for `X25519MLKEM768` (default on), **≥ 1.26** for `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, **≥ 1.27** for opt-in pure `MLKEM1024` and `tlsdemote256ecc` behavior. **Critical:** the main module's `go.mod` `go` line **MUST be ≥ 1.24** (otherwise `tlsmlkem=0` compat default applies!).
3. **Current state (before):**
   - Built with Go < 1.24, OR built with Go 1.27.5 while `go.mod` declares `go 1.23` (probe-measured classical-only!).
   - Or `tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}` omits hybrid IDs.
   - Or `MaxVersion: tls.VersionTLS12` or `GODEBUG=tlsmlkem=0`.
4. **Target state (after):**
   - `go.mod` declares `go 1.24` or newer (`go 1.27` recommended).
   - No `tlsmlkem=0` / `tlssecpmlkem=0` in `//go:debug`, `go.mod` `godebug`, Dockerfiles, K8s manifests, or CI env.
   - `CurvePreferences` either left `nil` (preferred — Go manages order and upgrades automatically) or explicitly includes `tls.X25519MLKEM768` (plus `tls.SecP384r1MLKEM1024` for 10+ year/CNSA profiles). `MaxVersion` unset or `tls.VersionTLS13`.
5. **Detecting rule IDs:** `GO-TLS-GROUPS-OFF`, `GO-TLS-GROUPS-ON`, `GO-TLS-MAX12`, `GO-TLS-OLD-WEAK`, `GO-TLS-RSAKT`, `GO-TLS-GODEBUG`.
6. **Step-by-step migration procedure:**
   1. Inspect `go version`, `go.mod` (`go` and `godebug` directives), and all `//go:debug` comments and runtime `GODEBUG` env vars.
   2. Bump `go` line in `go.mod` to at least `1.24` when only `X25519MLKEM768` is needed (matches pinned CI runners and avoids unrelated `GODEBUG` flips!). Use `go 1.26`/`1.27` when `SecP384r1MLKEM1024` or `crypto/hpke` is needed — and upgrade CI/Docker `FROM golang:...` **first**!
   3. Remove `CurvePreferences` overrides unless policy requires CNSA-style restriction; if kept, add `tls.X25519MLKEM768` (note: Go ignores caller slice order and sorts by its own internal preference!).
   4. Remove any `MaxVersion: tls.VersionTLS12` cap and any `TLS_RSA_WITH_*` cipher suite entries.
   5. Rebuild the static binary and re-run `lockshift rehearse` and `T1`/`T2` probes.
7. **Concrete example patch:**
   ```diff
   --- a/go.mod
   +++ b/go.mod
   @@ -1,3 +1,3 @@
    module example.com/api
   
   -go 1.23
   +go 1.24
    # Upgrade CI/Dockerfile FROM golang:1.24+ (or 1.27+ if using SecP384r1MLKEM1024 / crypto/hpke) first!
   --- a/internal/server/tls.go
   +++ b/internal/server/tls.go
   @@ -6,8 +6,6 @@ func newTLSConfig() *tls.Config {
        return &tls.Config{
            MinVersion: tls.VersionTLS12,
   -        MaxVersion: tls.VersionTLS12,
   -        CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
        }
    }
   ```
8. **Size delta (`lab-measured` / `standard-derived`):**
   - `X25519MLKEM768` adds **+1,184 B** to `ClientHello` and **+1,088 B** to `ServerHello` vs `X25519` (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26; RFC 10024).
   - Pure `go.mod` bump produces 0 B config/source bloat; static binary grows only slightly when unused packages are not pulled in (*exact Go binary delta not yet measured in lab*).
9. **Measured speed delta (`lab-measured`, `lab/results/go-1.27.5-tls-bench.txt`, 2026-12-26, Go 1.27.5, i5-12450HX, TCP loopback, no session tickets):**
   - `RSA-2048` cert: `2.94 ms` (`X25519`) → `3.36 ms` (`X25519MLKEM768`), **+0.43 ms (+14.6%)**.
   - `P-256` cert: `1.08 ms` → `1.59 ms`, **+0.52 ms (+47.9%)**.
   - `P-384` cert: `2.66 ms` → `3.18 ms`, **+0.52 ms (+19.3%)**; `SecP384r1MLKEM1024`: `5.94 ms` (**+3.28 ms, +123.0%**).
   - `ML-DSA-44/65/87` + `X25519MLKEM768`: `2.64 / 3.37 / 3.97 ms` (heap `164.7 / 183.5 / 219.7 KB/op`).
10. **Known breakages & observable symptoms:**
    - **`go 1.23` trap (`lab-measured`, `lab/results/probe-instrument-r.txt` & `spec/06-detection.md §9.1`):** Go 1.27.5 with `go 1.23` in `go.mod` responds `alert 40` to T1 (`X25519MLKEM768` only), `SH 29` to T2, and `HRR 24` (`secp384r1`) to T3a/T3b — 100% classical-only even on the newest compiler!
    - **Order ignored:** Go `crypto/tls` sorts `CurvePreferences` internally; putting `tls.X25519` first does not demote `tls.X25519MLKEM768` on Go 1.27+.
    - **Middlebox drops:** older appliances/DPI boxes may reset/timeout on 1,379–1,506 B `ClientHello`. Workaround: set `GODEBUG=tlsmlkem=0` temporarily per-host while escalating vendor fix.
    - **ML-DSA TLS certificates in Go 1.27 (`lab-measured`, `lab/results/go-1.27.5-tls.txt`, `HANDOVER.md §6.8` resolved):** Go 1.27.5 `crypto/tls` **natively serves & verifies** `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, and mixed `P-384 CA + ML-DSA-65 leaf` chains over TLS 1.3 with `X25519MLKEM768` (`cliErr=<nil> srvErr=<nil>`).
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:go-tls-hybrid> --stage prefer
    go test ./internal/server -run TestTLS
    openssl s_client -connect 127.0.0.1:8443 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:go-tls-hybrid> --expect post
    lockshift probe --host 127.0.0.1:8443
    # Verify build settings AND check systemd/K8s env separately (go version -m misses runtime GODEBUG!):
    go version -m ./bin/api | grep -E 'go1\.|godebug|tlsmlkem|tlssecpmlkem'
    ```
13. **Rollback procedure:**
    Instant env-only rollback without rebuild: set **`GODEBUG=tlsmlkem=0,tlssecpmlkem=0`** (both flags are needed on Go 1.26+ because `SecP*MLKEM*` is gated separately!) and restart. Permanent rollback: apply `back.patch` and rebuild.
14. **Non-reversible part:** Previously captured TLS traffic remains classical-only.
15. **When NOT to apply:** Target must compile with Go < 1.24 (upgrade toolchain or **front with a hybrid edge**), or a specific remote peer deterministically drops oversized ClientHellos (scope `tlsmlkem=0` only to that client if unavoidable and open an exception).
16. **Sources:**
    - https://go.dev/doc/go1.24#cryptotls (checked 2026-12-26, `official`)
    - https://go.dev/doc/go1.27 (checked 2026-12-26, `official`)
    - `spec/06-detection.md §9.1` Go 1.27.5 probe matrix (checked 2026-12-26, `lab-measured`)

---

### 1.4 `go-app-mlkem-hpke` — Go application-level `crypto/mlkem` & `crypto/hpke`

1. **Recipe ID:** `go-app-mlkem-hpke`
2. **Prerequisites & exact minimum versions:** Go **≥ 1.24** for `crypto/mlkem`; Go **≥ 1.27** for stdlib `crypto/hpke` hybrid KEMs (`MLKEM768X25519`, `MLKEM768P256`, `MLKEM1024P384`, `MLKEM768`, `MLKEM1024`). **Standards note (`CR-03`):** base `HPKE` is finalized `RFC 9180`, whereas the **hybrid PQ KEMs (`MLKEM768X25519` / X-Wing, etc.) come from `draft-ietf-hpke-pq` (Internet-Draft, NOT finalized RFC 9180)** — version every stored envelope in case wire formats evolve!
3. **Current state (before):** Application encrypts payloads/DEKs with `rsa.EncryptOAEP`, `ecdh.X25519` + hand-rolled HKDF/AEAD (ECIES), `x/crypto/nacl/box`, or classical `hpke.DHKEM(...)`.
4. **Target state (after):** Standard `crypto/hpke` with hybrid KEM `hpke.MLKEM768X25519()` (default) or `hpke.MLKEM1024P384()` (long-lived/CNSA), wrapped in a versioned envelope struct (`Version`, `Alg`, `Kid`, `Enc`, `CT`) keeping legacy `RSA-OAEP` readers active during dual-read! Never invent a custom `KDF(K1, K2)` combiner (SP 800-227).
5. **Detecting rule IDs:** `GO-RSA-ENC`, `GO-RSA-DEC`, `GO-ECDH-GEN`, `GO-ECDH-KEX`, `GO-NACL-ENC`, `GO-HPKE-ENC`, `GO-MLKEM-PQC`.
6. **Step-by-step migration procedure:**
   1. Audit every call site to distinguish key-wrap / data-encryption (`data-encryption`) from ephemeral transport (`transport-kex`).
   2. Add a format/version byte or envelope field (`alg: "hpke-mlkem768x25519"`) so readers support **dual-read** (v1 classical + v2 hybrid).
   3. Deploy readers first (dual-read), verify round-trip tests with both formats.
   4. Switch writers to `hpke.MLKEM768X25519()` (or `hpke.MLKEM1024P384()` for 10+ year secrets).
   5. Re-wrap stored legacy ciphertexts/DEKs on a background job if long-term secrecy is required (see `data-envelope-rewrap`).
7. **Concrete example patch** *(illustrative self-contained versioned envelope — keeps legacy `WrapDEK` callable during transition!)*:
   ```diff
   --- a/internal/crypto/envelope.go
   +++ b/internal/crypto/envelope.go
   @@ -1,10 +1,27 @@
   +import "crypto/hpke"
   +
   +type Envelope struct {
   +    Version uint8  `json:"v"`
   +    Alg     string `json:"alg"` // "mlkem768x25519-hkdf-sha256-aes256gcm"
   +    Kid     string `json:"kid"`
   +    Enc     []byte `json:"enc"`
   +    CT      []byte `json:"ct"`
   +}
   +
   +// Hybrid KEM MLKEM768-X25519 (X-Wing) per draft-ietf-hpke-pq (Internet-Draft, not RFC 9180)
   +func WrapDEKv2(pub hpke.PublicKey, kid string, dek []byte, info []byte) (Envelope, error) {
   +    enc, sender, err := hpke.NewSender(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
   +    if err != nil {
   +        return Envelope{}, err
   +    }
   +    ct, err := sender.Seal(nil, dek)
   +    if err != nil {
   +        return Envelope{}, err
   +    }
   +    return Envelope{Version: 2, Alg: "mlkem768x25519-hkdf-sha256-aes256gcm", Kid: kid, Enc: enc, CT: ct}, nil
   +}
   +
   +func UnwrapDEKv2(priv hpke.PrivateKey, env Envelope, info []byte) ([]byte, error) {
   +    recip, err := hpke.NewRecipient(env.Enc, priv, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
   +    if err != nil {
   +        return nil, err
   +    }
   +    return recip.Open(nil, env.CT)
   +}
   ```
   *(Verified via `go doc crypto/hpke.NewSender`, `Sender.Seal`, `NewRecipient`, `Recipient.Open`, and `MLKEM768X25519` on Go `1.27.5`.)*
8. **Size delta (`lab-measured` component sizes, `lab/results/sizes-openssl-4.1.1.txt` & `standard-derived`):**
   - `RSA-2048 OAEP` wrapped DEK: **256 B**.
   - `ML-KEM-768` ciphertext (**1,088 B**) + `X25519` ephemeral pub (**32 B**) = **1,120 B** `enc` (+**864 B** vs RSA-2048; AEAD tag adds 16 B).
   - `ML-KEM-768` SPKI DER public key: **1,206 B** (+**912 B** vs RSA-2048 **294 B**).
   - `ML-KEM-1024` ciphertext (**1,568 B**) + `P-384` uncompressed pub (**97 B**) = **1,665 B** `enc`.
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - SQL columns sized `VARBINARY(256)` or `BINARY(256)` truncate **1,120 B** `enc` + ciphertext (`SQL-WRAPPED`). Widen schema **before** enabling writes.
    - Old readers lacking v2 envelope parsing reject new blobs with unknown-version/decrypt errors.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:go-app-mlkem-hpke> --stage prefer
    go test ./internal/crypto -run TestEnvelopeDualRead
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:go-app-mlkem-hpke> --expect post
    # Expect GO-HPKE-ENC / GO-MLKEM-PQC active and no new v1 writes
    ```
13. **Rollback procedure:**
    Switch writer flag back to v1 while keeping dual-read enabled so any v2 ciphertexts written during rollout remain readable. Never remove v2 decryption code until all v2 blobs are re-wrapped back to v1.
14. **Non-reversible part:** Data previously encrypted under RSA/X25519 and harvested/backed up before re-encryption remains exposed to future quantum decryption.
15. **When NOT to apply:** External consumers cannot upgrade to parse HPKE v2 envelopes yet, or storage columns/packets have hard < 1,200 B limits that cannot be widened.
16. **Sources:**
    - https://go.dev/doc/go1.27 (checked 2026-12-26, `official`)
    - https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/ (checked 2026-12-26, `official` — **Internet-Draft**, not yet a finalized RFC)
    - https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf (checked 2026-12-26, `official`)
    - `lab/results/sizes-openssl-4.1.1.txt` (checked 2026-12-26, `lab-measured`)

---

### 1.5 `ssh-kex-hybrid` — OpenSSH & `sshd_config` / `ssh_config` key exchange

1. **Recipe ID:** `ssh-kex-hybrid`
2. **Prerequisites & exact minimum versions:** OpenSSH **≥ 9.0** for `sntrup761x25519-sha512@openssh.com` (the unqualified RFC 9941 name `sntrup761x25519-sha512` arrived later — **always check `ssh -Q kex`!**), **≥ 9.9** for `mlkem768x25519-sha256`, **≥ 10.0** to prefer `mlkem768x25519-sha256` by default. (Go `golang.org/x/crypto/ssh` built with Go ≥ 1.24 also offers `mlkem768x25519-sha256` first.)
3. **Current state (before):** OpenSSH < 9.0, OR explicit `KexAlgorithms` in `sshd_config`/`ssh_config` omits `mlkem768x25519-sha256` and `sntrup761x25519-sha512*` (or contains legacy SHA-1 DH groups).
4. **Target state (after):** On OpenSSH ≥ 10.0, **remove obsolete explicit `KexAlgorithms` pins** so upstream defaults apply (or use **`^`** to prepend — **`+` appends!**). If an explicit transitional list is required, keep `ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521` until telemetry confirms zero callers! Remember: in SSH (RFC 4253 §7.1), the **client's** first mutually supported algorithm wins!
5. **Detecting rule IDs:** `CFG-SSHD`, `CFG-SSH`, `GO-SSH-KEX`, `PY-SSH-KEX`, `JS-SSH-KEX`, `C-SSH-KEX`, `RS-SSH-KEX`, `RB-SSH-KEX`.
6. **Step-by-step migration procedure:**
   1. Check `ssh -V`, `ssh -Q kex`, and `sudo sshd -T | grep -iE '^(kexalgorithms|warnweakcrypto)'`.
   2. On OpenSSH ≥ 10.0, prefer removing explicit `KexAlgorithms` pins so defaults apply cleanly, **or** prepend with **`^`** (`KexAlgorithms ^mlkem768x25519-sha256` — **`+` appends to the end, `^` prepends to the head!**). Never list an algorithm missing from `ssh -Q kex` (OpenSSH has no `?` optional prefix!).
   3. Test syntax with `sudo sshd -t -f /etc/ssh/sshd_config` before reloading `sshd` (never lock out your active session — keep an open root shell!).
   4. Upgrade **clients** as well, because clients drive KEX selection order.
7. **Concrete example patch** *(for OpenSSH ≥ 10.0 where `ssh -Q kex` confirms `mlkem768x25519-sha256` — preserves P-256/P-384/P-521 clients!)*:
   ```diff
   --- a/etc/ssh/sshd_config
   +++ b/etc/ssh/sshd_config
   @@ -1,3 +1,3 @@
   -KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256
   +# Prepend ('^', not '+') hybrid KEX; keep all distro classical defaults during transition
   +KexAlgorithms ^mlkem768x25519-sha256
    ```
8. **Size delta (`standard-derived`, RFC 9941 / OpenSSH `mlkem768x25519-sha256`):**
   - `curve25519-sha256` KEX ephemeral messages: 32 B each way.
   - `mlkem768x25519-sha256`: client sends 1,184 + 32 = **1,216 B** (+1,184 B); server replies 1,088 + 32 = **1,120 B** (+1,088 B).
   - `sntrup761x25519-sha512`: client sends 1,158 + 32 = **1,190 B**; server replies 1,039 + 32 = **1,071 B**.
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.* (OpenSSH 10.6p2 negotiation verified functionally in `lab/results/openssh-10.6p2.txt`.)
10. **Known breakages & observable symptoms (`lab-measured`, `lab/results/openssh-10.6p2.txt`, 2026-12-26):**
    - Strict PQ-only `KexAlgorithms` refuses classical clients with: `Unable to negotiate with <host> port <p>: no matching key exchange method found. Their offer: mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,ext-info-s,kex-strict-s-v00@openssh.com`.
    - OpenSSH 10.x emits a warning banner (`WarnWeakCrypto true`) when negotiating classical-only KEX (`store now, decrypt later`).
    - Typo in `KexAlgorithms` fails `sshd -t`.
    - Misbehaving firewalls/proxies dropping large SSH KEX packets stall right after `SSH2_MSG_KEXINIT`.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:ssh-kex-hybrid> --stage prefer --config /etc/ssh/sshd_config
    sudo sshd -t -f /etc/ssh/sshd_config && sudo sshd -T | grep -i '^kexalgorithms'
    ssh -vv -oKexAlgorithms=mlkem768x25519-sha256 -oBatchMode=yes "$(whoami)@127.0.0.1" true 2>&1 | grep 'kex: algorithm'
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:ssh-kex-hybrid> --expect post
    lockshift probe --host 127.0.0.1:22
    # Expect: mlkem768x25519-sha256 offered and agreed with OpenSSH 10.x client
    ```
13. **Rollback procedure:**
    Apply `back.patch`, verify `sshd -t`, and reload `sshd` (`systemctl reload sshd`). Confirm classical client connects (`ssh -oKexAlgorithms=curve25519-sha256 ...`).
14. **Non-reversible part:** Past SSH sessions recorded on the wire cannot be retroactively protected.
15. **When NOT to apply:** Never remove classical fallbacks (`curve25519-sha256`) until telemetry proves zero legacy clients (old CI runners, PuTTY, `libssh2`, routers/BMCs) remain. If a target runs OpenSSH < 9.0 and cannot be upgraded, **wait and monitor** / terminate through an upgraded OpenSSH 10.x bastion (**front with a hybrid edge**).
16. **Sources:**
    - https://www.openssh.org/pq.html (checked 2026-12-26, `official`)
    - https://www.rfc-editor.org/rfc/rfc9941.html (checked 2026-12-26, `official` — finalized `2026-04`; see also `RFC 10042`, finalized `2026-08`, for SSH ML-KEM hybrid KEX)
    - `lab/results/openssh-10.6p2.txt`, `lab/logs/sshd-10.2.log` (checked 2026-12-26, `lab-measured`)

---

### 1.6 `ssh-host-user-keys` — OpenSSH host keys & user keys (`ssh-mldsa44-ed25519`)

1. **Recipe ID:** `ssh-host-user-keys`
2. **Prerequisites & exact minimum versions:** OpenSSH **≥ 10.4** (tested on **10.6p2**) for experimental `ssh-mldsa44-ed25519` and `ssh-mldsa44-ed25519-cert`. **Note:** still experimental/off-by-default as a host key on many distros; **most older clients and Git hosting platforms do NOT accept it yet.**
3. **Current state (before):** Ed25519 / RSA / ECDSA host keys and user keys only (quantum `forge-later`; 256-bit curves also `classical: warned`).
4. **Target state (after):** Dual-stack transitional posture — **keep** classical `ssh-ed25519` (or `ecdsa-sha2-nistp384` / `rsa-sha2-512` where 256-bit caution applies) alongside opt-in `ssh-mldsa44-ed25519` for internal OpenSSH 10.4+ peers. For public/vendor SSH ecosystems: **wait and monitor** until GitHub/GitLab/distro OpenSSH standardize non-experimental PQ host/user keys.
5. **Detecting rule IDs:** `CFG-SSHD`, `KEY-OPENSSH`, `KEY-SSH-PUB`, `KEY-PUTTY`, `SH-KEYGEN`.
6. **Step-by-step migration procedure:**
   1. First complete `ssh-kex-hybrid` (confidentiality/read-later goes first!).
   2. On internal fleets running OpenSSH ≥ 10.4 on **both** ends, generate a secondary host key: `ssh-keygen -t mldsa44-ed25519 -f /etc/ssh/ssh_host_mldsa44_ed25519_key -N ''`.
   3. **Append** `HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key` **alongside ALL previously active `HostKey` paths** reported by `sudo sshd -T | grep '^hostkey '` (adding *any* explicit `HostKey` disables implicit RSA/ECDSA/Ed25519 defaults!).
   4. Distribute updated `known_hosts` entries (or OpenSSH host certificates) carefully — note 1,862 B pubkey line / 7,367 B cert line!
   5. For user keys, generate a separate `id_mldsa44_ed25519` key only for OpenSSH 10.4+ internal hosts; keep existing keys for external hosts that reject it.
7. **Concrete example patch:**
   ```diff
   --- a/etc/ssh/sshd_config
   +++ b/etc/ssh/sshd_config
   @@ -1,2 +1,6 @@
   +# Keep ALL previously active defaults explicitly (RSA/ECDSA/Ed25519):
   +HostKey /etc/ssh/ssh_host_rsa_key
   +HostKey /etc/ssh/ssh_host_ecdsa_key
    HostKey /etc/ssh/ssh_host_ed25519_key
   +# Additive experimental PQ hybrid host key (OpenSSH >= 10.4)
   +HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key
   ```
8. **Size delta (`lab-measured`, `lab/results/openssh-10.6p2.txt`, 2026-12-26, OpenSSH 10.6p2):**
   - `authorized_keys` / `known_hosts` public key line: `ssh-ed25519` **94 B** → `ssh-mldsa44-ed25519` **1,862 B** (+**1,768 B**, **19.8×**).
   - SSH certificate line: `ssh-ed25519-cert` **639 B** → `ssh-mldsa44-ed25519-cert` **7,367 B** (+**6,728 B**, **11.5×**).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms (`lab-measured`, `lab/results/openssh-10.6p2.txt`):**
    - A client insisting on `-oHostKeyAlgorithms=ssh-mldsa44-ed25519` against an Ed25519-only server fails with: `Unable to negotiate ... no matching host key type found. Their offer: ssh-ed25519`.
    - Line-length limits in web forms, PAM/LDAP SSH key attributes, or automation tools may truncate 1,862 B public keys or 7,367 B certificates.
    - OpenSSH 10.6p2 lists `ssh-mldsa44-ed25519` **last** in default `HostKeyAlgorithms`, so dual-stack servers still negotiate `ssh-ed25519` unless the client opts in.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:ssh-host-user-keys> --stage prefer --config /etc/ssh/sshd_config
    # Add -oStrictHostKeyChecking=accept-new only for loopback test (or update known_hosts first!)
    ssh -vv -oHostKeyAlgorithms=ssh-mldsa44-ed25519 -oStrictHostKeyChecking=accept-new "$(whoami)@127.0.0.1" true 2>&1 | grep 'host key algorithm'
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:ssh-host-user-keys> --expect post
    lockshift probe --host 127.0.0.1:22
    sudo sshd -T | grep -i '^hostkey '
    ```
13. **Rollback procedure:**
    Apply `back.patch` removing the `ssh_host_mldsa44_ed25519_key` line, reload `sshd`, securely remove the generated `/etc/ssh/ssh_host_mldsa44_ed25519_key*` host key files if no longer needed, and remove experimental user keys from `authorized_keys`.
14. **Non-reversible part:** Host key removal breaks clients that pinned only the removed host key in `known_hosts` (TOFU mismatch warning). Old key material deleted from disk cannot be recovered.
15. **When NOT to apply:** Mixed client populations, GitHub/GitLab/cloud APIs that reject `ssh-mldsa44-ed25519`, or environments requiring FIPS-140-3 validated modules (experimental hybrid key type is not yet standardized in an RFC). Honest outcome for external fleets: **wait and monitor**.
16. **Sources:**
    - https://www.openssh.org/txt/release-10.4 (checked 2026-12-26, `official`)
    - `lab/results/openssh-10.6p2.txt`, `lab/logs/sshd-10.6-mldsa-hostkey.log` (checked 2026-12-26, `lab-measured`)

---

### 1.7 `ssh-git-commit-signing` — Git commit signing with SSH (`ssh-mldsa44-ed25519`)

1. **Recipe ID:** `ssh-git-commit-signing`
2. **Prerequisites & exact minimum versions:** OpenSSH **≥ 10.4** (`ssh-keygen -Y sign` / `verify`) and Git configured with `gpg.format = ssh` (`git ≥ 2.34`). **Note:** remote platforms (GitHub, GitLab) must support `ssh-mldsa44-ed25519` in user allowed-signers before they will show "Verified".
3. **Current state (before):** Git commits signed with `ssh-ed25519` or RSA/ECDSA GPG keys (or unsigned).
4. **Target state (after):** Internal repos verified via local `allowed_signers` with OpenSSH ≥ 10.4: hybrid `ssh-mldsa44-ed25519`. External hosted repos: **wait and monitor** (keep classical signing for forge badge verification; anchor release tags separately if long-lived).
5. **Detecting rule IDs:** `KEY-OPENSSH`, `KEY-SSH-PUB`, `CI-SIGN`, `SH-KEYGEN`.
6. **Step-by-step migration procedure:**
   1. Generate a signing key: `ssh-keygen -t mldsa44-ed25519 -f ~/.ssh/git_sign_mldsa44 -C "dev@example.com"`.
   2. Add the public line (1,862 B) to the repo's `allowed_signers` file (keep the old Ed25519 line too so historic commits keep verifying!).
   3. Update Git config to sign new commits with the new key.
   4. Test `git commit --allow-empty -S -m "test"` and `git verify-commit HEAD`.
7. **Concrete example patch** *(manual / outside repo root — `lockshift apply` does **not** edit `~/.gitconfig`!)*:
   ```diff
   --- a/.gitconfig
   +++ b/.gitconfig
   @@ -1,4 +1,6 @@
    [gpg]
   -    format = openpgp
   +    format = ssh
    [user]
   -    signingkey = ~/.ssh/id_ed25519.pub
   +    signingkey = ~/.ssh/git_sign_mldsa44.pub
   +[gpg "ssh"]
   +    allowedSignersFile = ~/.ssh/allowed_signers
   ```
8. **Size delta (`lab-measured`, `lab/results/openssh-10.6p2.txt`, 2026-12-26, OpenSSH 10.6p2):**
   - Empty git commit raw object: `ssh-ed25519` **471 B** → `ssh-mldsa44-ed25519` **5,665 B** (+**5,194 B**, **12.0×**).
   - Repo size impact: ~5.2 KB per signed commit (uncompressed; ~52 MB per 10,000 commits before packfile overhead).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - Hosts/CI runners running OpenSSH < 10.4 fail `git verify-commit` with unknown key type errors.
    - GitHub/GitLab reject uploading `ssh-mldsa44-ed25519` signing keys until platform support lands.
    - Commit-header size limits in custom Git hooks or mirror tooling may truncate headers > 4 KB.
11. **Rehearsal command** *(use a disposable temp repo so rehearsal never mutates your working repo!)*:
    ```bash
    lockshift rehearse <step-id:ssh-git-commit-signing> --stage prefer
    TMP=$(mktemp -d) && trap 'rm -rf "$TMP"' EXIT
    git -C "$TMP" init -q && git -C "$TMP" -c gpg.format=ssh -c user.signingkey="$HOME/.ssh/git_sign_mldsa44.pub" \
      commit --allow-empty -S -m "lockshift-rehearse" && git -C "$TMP" verify-commit HEAD
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:ssh-git-commit-signing> --expect post
    git cat-file -p HEAD | grep -c 'BEGIN SSH SIGNATURE'
    ```
13. **Rollback procedure:**
    Apply `back.patch` to `~/.gitconfig` reverting both `user.signingkey` and `gpg.format` (if previously `openpgp`). **Leave** the `ssh-mldsa44-ed25519` line in `allowed_signers` so commits created during the trial still verify.
14. **Non-reversible part:** Commits already pushed with `ssh-mldsa44-ed25519` signatures keep those headers permanently in Git history (rewriting history invalidates commit hashes).
15. **When NOT to apply:** Public repos relying on GitHub/GitLab signature verification badges, or CI environments running OpenSSH < 10.4. Honest outcome for public hosted repos: **wait and monitor**.
16. **Sources:**
    - https://www.openssh.org/txt/release-10.4 (checked 2026-12-26, `official`)
    - `lab/results/openssh-10.6p2.txt` (checked 2026-12-26, `lab-measured`)

---

### 1.8 `jwt-jws-jwe-migration` — JWT / JWS / JWE (cookie & header limits, short TTL, server-side sessions)

1. **Recipe ID:** `jwt-jws-jwe-migration`
2. **Prerequisites & exact minimum versions:**
   - **JWS `ML-DSA-44/65/87` (`AKP` key type, RFC 9964):** verify exact library support! Checked 2026-12-26: npm `jose` **6.3.1+** supports `ML-DSA-*`; `PyJWT` **2.15.1** and `golang-jwt` **5.4.0** do **not** yet.
   - **Symmetric/session alternative:** works in **every** language/version today (no PQC library needed!).
3. **Current state (before):** Asymmetric JWTs (`RS256/384/512`, `PS*`, `ES256`, `EdDSA`) carried in `Authorization: Bearer` headers or cookies; or JWE (`RSA-OAEP*`, `ECDH-ES*`) wrapping sensitive payloads.
4. **Target state (after):** Choose the right option for the trust model (ranked by operational simplicity):
   - **Option A (preferred for first-party web/API auth):** **Opaque server-side sessions** (`256-bit` random ID in `HttpOnly; Secure; SameSite` cookie, Redis/DB store) — completely removes asymmetric crypto from tokens and keeps cookies < 100 B!
   - **Option B (symmetric HMAC where single issuer = verifier):** `HS256` / `HS384` (no quantum finding; Grover does not break 256-bit HMAC keys).
   - **Option C (short TTL for third-party / federated tokens):** keep TTL ≤ 5–15 minutes to bound forge-later exposure while waiting for IdP support.
   - **Option D (cross-service asymmetric JWS required):** migrate verifiers first (dual-verify), then sign with `ML-DSA-44` or `ML-DSA-65` (`AKP`, RFC 9964) **only after** sizing budgets pass!
   - **JWE:** replace `RSA-OAEP*` / `ECDH-ES*` with hybrid/PQ KEM once JOSE drafts finalize, or wrap payload using HPKE / envelope encryption (`go-app-mlkem-hpke`). For third-party IdPs/OAuth: **ask vendor** / **wait and monitor**.
5. **Detecting rule IDs:** `GO-JWT-TOK`, `GO-JWE-ENC`, `PY-JWT-TOK`, `PY-JWE-ENC`, `JS-JWT-TOK`, `JS-JWE-ENC`, `JV-JWT-TOK`, `JV-JWE-ENC`, `CS-JWT-TOK`, `CS-JWE-ENC`, `RS-JWT-TOK`, `PHP-JWT-TOK`, `RB-JWT-TOK`, `KEY-JWK`, `X-JWT-NONE`, `SQL-TOKEN`.
6. **Step-by-step migration procedure:**
   1. Classify every JWT site: `first-party session` → Option A; `same-service` → Option B; `federated/IdP` → Option C + vendor question; `required cross-org signature` → Option D.
   2. Audit header/cookie/column budgets **before** enabling ML-DSA JWS: browser cookie **4,096 B** (includes name, `=`, attributes `; Path=/; HttpOnly; Secure; SameSite=...`, and total `Cookie:` sum across domain!), nginx `large_client_header_buffers` (default `4 8k`) **AND** response-header buffers `proxy_buffer_size` / `fastcgi_buffer_size` / `grpc_buffer_size` (default **4–8 KB** — overflow returns **`502 Bad Gateway: upstream sent too big header`**!), Apache `LimitRequestFieldSize` (`8,190 B`), Envoy `max_response_headers_kb`, Node `--max-http-header-size` (`16 KB`), HAProxy `tune.bufsize` (`16,384 B`), AWS ALB header limits.
   3. **RFC 9964 seed-only `priv` trap (`CR-05`):** RFC 9964 **mandates 32-byte seed format** for `priv` in `AKP` JWKs/COSE keys (expanded 2,560–4,896 B keys are forbidden!). OpenSSL 4.1.1 emits **expanded** PKCS#8 keys by default — a **one-way** expansion from which the 32-byte seed cannot be recovered! Generate signing keys with seed output (e.g., Go 1.27.5 RFC 9881 `54 B` seed PKCS#8 or explicit OpenSSL seed option).
   4. For Option D: deploy `JWKS` with new `kid` + `kty: "AKP"` and update **all verifiers** (dual-accept both `kid`s) **first**; only then switch the signer in a separate change (and tune TTL separately so refresh flows are not coupled!); retain old `kid` until max TTL expires.
   5. Never accept `alg: "none"` (`X-JWT-NONE`). Always pin `algorithms` allowlist on verify.
7. **Concrete example patch (Option D, Node `jose` 6.3.1+ — illustrative excerpt showing verifier dual-accept + signer):**
   ```diff
   --- a/src/auth/token.ts
   +++ b/src/auth/token.ts
   @@ -1,6 +1,14 @@
   -import { SignJWT, jwtVerify } from 'jose';
   +import { SignJWT, jwtVerify, generateKeyPair } from 'jose';
   +
   +// Step 1 (keygen once, store seed-only AKP JWK outside repo):
   +// const { publicKey, privateKey } = await generateKeyPair('ML-DSA-65', { extractable: true });
   +
   +// Step 2 (deploy ALL verifiers accepting BOTH old & new kids FIRST):
   +export const ALLOWED_ALGS = ['RS256', 'ML-DSA-65'] as const;
   +export const verifyAccessToken = (jwt: string, jwks: Parameters<typeof jwtVerify>[1]) =>
   +  jwtVerify(jwt, jwks, { algorithms: [...ALLOWED_ALGS] });
   
    export async function signAccessToken(payload: Record<string, unknown>, key: CryptoKey) {
      return new SignJWT(payload)
   -    .setProtectedHeader({ alg: 'RS256', kid: '2026-rsa' })
   +    .setProtectedHeader({ alg: 'ML-DSA-65', kid: '2026-mldsa65' })
        .setIssuedAt()
        .setExpirationTime('1h')
        .sign(key);
    }
   ```
   *(Do **not** change signer and TTL in the same rollout step. For Option A, replace JWT minting with opaque random token `crypto.randomBytes(32).toString('base64url')` backed by Redis/Postgres.)*
8. **Size delta (`lab-measured`, real-signed JWT/JWS via Go 1.27.5 `crypto/mldsa`, `lab/results/jwt-sizes-go-1.27.5.txt`, 2026-12-26):**
   | Alg | Raw Sig (B) | B64url Sig (B) | JWT (B) | `Set-Cookie` (B) | `Authorization` (B) | 4 KB Cookie / 8 KB Header |
   |---|---:|---:|---:|---:|---:|---|
   | `ES256` / `EdDSA` | 64 | 86 | 372 | 432 | 394 | OK / OK |
   | `ES384` | 96 | 128 | 414 | 474 | 436 | OK / OK |
   | `RS256` (2048) | 256 | 342 | 636 | 696 | 658 | OK / OK |
   | `RS256` (3072) | 384 | 512 | 806 | 866 | 828 | OK / OK |
   | `ML-DSA-44` | 2,420 | 3,227 | **3,519** | **3,579** | 3,541 | **WARN (verify real claims + attrs)** / OK |
   | `ML-DSA-65` | 3,309 | 4,412 | **4,704** | **4,764** | 4,726 | **OVER 4 KB!** / OK (check `proxy_buffer_size`!) |
   | `ML-DSA-87` | 4,627 | 6,170 | **6,462** | **6,522** | 6,484 | **OVER 4 KB!** / OK (check `proxy_buffer_size`!) |
   - Option A (opaque 256-bit random session ID): **43 B** cookie value.
   - *Cross-chapter note (`CR-22`):* `sizes-go-1.27.5.txt` (cited in `02 §4.3`) used slightly different classical JWT header/claim strings (`RS256(2048)=628 B`, `Ed25519=375 B`); ML-DSA totals match identically (`3,519 / 4,704 / 6,462 B`).
9. **Measured speed delta (`lab-measured` primitive basis, `lab/results/openssl-4.1.1-speed.txt`, i5-12450HX, 2026-12-26):**
   - `ML-DSA-65` sign/verify: `0.485 / 0.149 ms` (`2,059.8 / 6,705.5 ops/s`) vs `RSA-2048`: `1.343 / 0.039 ms` (`744.7 / 25,668.0 ops/s`) vs `ECDSA P-256`: `~0.046 / ~0.163 ms`. (Notice `ML-DSA-65` verifies *faster* than `P-256` and signs *faster* than `RSA-2048`!)
10. **Known breakages & observable symptoms:**
    - Browsers silently **drop** `Set-Cookie` > 4,096 B (user appears logged out in a loop).
    - Reverse proxies return `400 Bad Request` / `431 Request Header Fields Too Large` (`Request Header Or Cookie Too Large` in nginx; `LimitRequestFieldSize` in Apache).
    - `VARCHAR(1024)` / `VARCHAR(2048)` DB columns truncate stored tokens (`SQL-TOKEN`).
    - Library mismatch: `PyJWT 2.15.1` and `golang-jwt 5.4.0` raise `InvalidAlgorithmError` / unsupported method.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:jwt-jws-jwe-migration> --stage prefer --config ./nginx.conf
    # Check cookie & header budgets against target alg (ML-DSA-44 / ML-DSA-65 / opaque)
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:jwt-jws-jwe-migration> --expect post
    # Inspect issued token header & total byte length (never log full production tokens!)
    ```
13. **Rollback procedure:**
    Switch signer back to previous `kid` / `RS256` (or `ES384` if migrating off P-256) while keeping verifier dual-accepting both `kid`s until all in-flight tokens expire.
14. **Non-reversible part:** Any JWE payload encrypted with classical RSA-OAEP/ECDH-ES and captured previously remains decryptable later. Tokens already minted stay valid until expiry (keep TTL short).
15. **When NOT to apply:** Never put `ML-DSA-65` or `ML-DSA-87` inside a single browser cookie (split-cookie hacks add complexity; use server-side sessions instead). If an external OAuth/OIDC provider signs the tokens, **ask vendor** / **wait and monitor** (do not fork verification!).
16. **Sources:**
    - https://www.rfc-editor.org/rfc/rfc9964.html (checked 2026-12-26, `official` — finalized `2026-05`)
    - `spec/06-detection.md §5.10` (`jose` 6.3.1, `PyJWT` 2.15.1, `golang-jwt` 5.4.0 checked 2026-12-26, `official`)
    - `lab/results/sizes-openssl-4.1.1.txt` (checked 2026-12-26, `lab-measured` signature byte lengths)

---

## 2. Edges & load balancers

### 2.1 `apache-tls-hybrid` — Apache httpd (`mod_ssl`)

1. **Recipe ID:** `apache-tls-hybrid`
2. **Prerequisites & exact minimum versions:** Apache httpd **2.4.60+** (tested 2.4.66 on Ubuntu 26.04) built against OpenSSL **3.5.6+** (or 3.6.2+ / 4.x). Check `httpd -V` / `ldd` on `mod_ssl.so`.
3. **Current state (before):** `SSLOpenSSLConfCmd Groups` unset on OpenSSL < 3.5, or pinned to classical curves, or set to flat colon list `X25519MLKEM768:X25519`.
4. **Target state (after):** TLS 1.2 + 1.3 enabled, **strict** tiered `SSLOpenSSLConfCmd Groups X25519MLKEM768/X25519:secp384r1:secp256r1` (no `?`/`*` on known OpenSSL ≥ 3.5.6). **Telemetry note (`OP-07`):** stock Apache `mod_ssl` cannot log the negotiated TLS 1.3 key-exchange group — rely on `lockshift probe` / edge metrics / passive pcap rather than nonexistent `SSL_SHARED_GROUP` variables!
5. **Detecting rule IDs:** `CFG-APACHE`, `X-GROUPS-FLAT`, `X-GROUPS-FATAL`, `X-GROUPS-NOFALLBACK`.
6. **Step-by-step migration procedure:**
   1. Verify linked OpenSSL version of `mod_ssl.so`.
   2. Ensure `SSLProtocol -all +TLSv1.2 +TLSv1.3` and add strict tiered `SSLOpenSSLConfCmd Groups` on the **first/default `<VirtualHost>`** for each IP:port (which governs `ClientHello` group negotiation for SNI multi-vhost setups!).
   3. Note that stock `mod_ssl` does **not** expose negotiated-group log variables (align with `spec/09-rehearsal.md §6.3`); verify via active probes (`T1`/`T2`) or front-edge telemetry.
   4. Run `apachectl configtest` before `apachectl graceful`.
7. **Concrete example patch:**
   ```diff
   --- a/etc/apache2/conf-available/tls.conf
   +++ b/etc/apache2/conf-available/tls.conf
   @@ -1,4 +1,4 @@
    SSLProtocol -all +TLSv1.2 +TLSv1.3
   -SSLOpenSSLConfCmd Curves X25519:prime256v1
   +# Strict tiered '/' forces hybrid preference via HRR on OpenSSL >= 3.5.6; no '?' so typos fail configtest
   +SSLOpenSSLConfCmd Groups X25519MLKEM768/X25519:secp384r1:secp256r1
   ```
8. **Size delta (`lab-measured`):** `X25519MLKEM768` adds +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms (`lab-measured`, `lab/ubuntu-26.04/ap.err`, 2026-12-26):**
    - Unknown group name without `?` prevents Apache from starting: `AH02407: "SSLOpenSSLConfCmd Groups X25519MLKEM76" failed` → `AH02312: Fatal error initialising mod_ssl, exiting.`
    - Flat `:` list leaves T2 clients on classical `X25519`.
    - `LimitRequestFieldSize` default **8,190 B** can reject large ML-DSA-87 JWT headers.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:apache-tls-hybrid> --stage prefer --config /etc/apache2/conf-available/tls.conf
    sudo apachectl -d /etc/apache2 -t
    openssl s_client -connect 127.0.0.1:18444 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:apache-tls-hybrid> --expect post
    lockshift probe --host app.example.com:443
    ```
13. **Rollback procedure:** Apply `back.patch`, run `apachectl configtest && apachectl graceful`.
14. **Non-reversible part:** Recorded pre-change TLS traffic remains classical-only.
15. **When NOT to apply:** `mod_ssl` links OpenSSL < 3.5.0 (upgrade OS/package or **front with a hybrid edge**).
16. **Sources:**
    - https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslopensslconfcmd (checked 2026-12-26, `official`)
    - `lab/ubuntu-26.04/ap.err` (checked 2026-12-26, `lab-measured`)

---

### 2.2 `haproxy-tls-hybrid` — HAProxy

1. **Recipe ID:** `haproxy-tls-hybrid`
2. **Prerequisites & exact minimum versions:** HAProxy **3.2+** (tested 3.2.9 on Ubuntu 26.04) built against OpenSSL **3.5.6+** (or 3.6.2+ / 4.x). Check `haproxy -vv`.
3. **Current state (before):** `ssl-default-bind-curves` unset on OpenSSL < 3.5, or flat colon list `X25519MLKEM768:X25519:secp256r1`, or `no-tlsv13`.
4. **Target state (after):** `ssl-min-ver TLSv1.2`, **strict** tiered `ssl-default-bind-curves X25519MLKEM768/X25519:prime256v1:secp384r1` (no `?`/`*` on known OpenSSL ≥ 3.5.6, and matching `ssl-default-server-curves` for TLS 1.3 backends), plus appending `%[ssl_fc_curve]` to existing frontend `log-format`.
5. **Detecting rule IDs:** `CFG-HAPROXY`, `X-GROUPS-FLAT`, `X-GROUPS-FATAL`, `X-GROUPS-NOFALLBACK`.
6. **Step-by-step migration procedure:**
   1. Run `haproxy -vv | grep -i openssl` to verify OpenSSL ≥ 3.5.6 (or 4.x), and audit every per-`bind ... curves` line (which overrides `ssl-default-bind-curves`!).
   2. **Append** `tls=%[ssl_fc_protocol] curve=%[ssl_fc_curve] resumed=%[ssl_fc_is_resumed]` to your existing frontend `log-format` (Stage 1; do **not** replace your HTTP log line, and do **not** use nonexistent `ssl_fc_supported_groups_bin`!).
   3. Update `global` `ssl-default-bind-curves` using `/` tier separator (Stage 2/3).
   4. Check config with `haproxy -c -f /etc/haproxy/haproxy.cfg` and reload seamlessly.
7. **Concrete example patch:**
   ```diff
   --- a/etc/haproxy/haproxy.cfg
   +++ b/etc/haproxy/haproxy.cfg
   @@ -1,5 +1,6 @@
    global
        ssl-default-bind-options ssl-min-ver TLSv1.2
   -    ssl-default-bind-curves X25519:prime256v1
   +    # Strict tiered '/' forces hybrid preference via HRR on OpenSSL >= 3.5.6; no '?' or '*'
   +    ssl-default-bind-curves X25519MLKEM768/X25519:prime256v1:secp384r1
   +    ssl-default-server-curves X25519MLKEM768/X25519:prime256v1:secp384r1
   ```
8. **Size delta (`lab-measured`):** `X25519MLKEM768` adds +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms (`lab-measured`, `lab/ubuntu-26.04/ha.log`, 2026-12-26):**
    - Unknown curve name without `?` prevents HAProxy startup: `[ALERT] Proxy 'f': unable to set SSL curves list to 'X25519MLKEM76' for bind ...`.
    - Flat `:` list fails to upgrade T2 clients via HRR.
    - `tune.bufsize` default **16,384 B** handles ML-DSA-87 JWT headers, though smaller custom `tune.bufsize` values may return 400.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:haproxy-tls-hybrid> --stage prefer --config /etc/haproxy/haproxy.cfg
    haproxy -c -f /etc/haproxy/haproxy.cfg
    openssl s_client -connect 127.0.0.1:18445 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:haproxy-tls-hybrid> --expect post
    lockshift probe --host lb.example.com:443
    ```
13. **Rollback procedure:** Apply `back.patch`, verify `haproxy -c -f /etc/haproxy/haproxy.cfg`, reload HAProxy.
14. **Non-reversible part:** Recorded pre-change TLS traffic remains classical-only.
15. **When NOT to apply:** HAProxy links OpenSSL < 3.5.0 (upgrade or **front with a hybrid edge**).
16. **Sources:**
    - https://docs.haproxy.org/3.2/configuration.html (checked 2026-12-26, `official`)
    - `lab/ubuntu-26.04/ha.log` (checked 2026-12-26, `lab-measured`)

---

### 2.3 `caddy-tls-hybrid` — Caddy

1. **Recipe ID:** `caddy-tls-hybrid`
2. **Prerequisites & exact minimum versions:** Caddy **2.10+** (compiled with Go ≥ 1.24; Caddy **2.11+** recommended for Go 1.26+ `SecP384r1MLKEM1024`). Verify with `caddy version` and `go version -m $(command -v caddy) | head -n 5`.
3. **Current state (before):** Built with Go < 1.24 (or explicit `curves` list omitting `x25519mlkem768`), or `protocols` capped at `tls1.2`.
4. **Target state (after):** Leave `curves` unset (Caddy/Go defaults enable `x25519mlkem768` automatically and manage preference order), or explicitly list `x25519mlkem768 x25519 secp384r1 secp256r1` if policy requires pinning.
5. **Detecting rule IDs:** `CFG-CADDY`, `GO-TLS-GROUPS-OFF`, `GO-TLS-MAX12`.
6. **Step-by-step migration procedure:**
   1. Inspect `caddy version` and `go version -m $(command -v caddy)` to verify Go toolchain ≥ 1.24 and no `tlsmlkem=0` godebug.
   2. Remove restrictive `curves` / `protocols` directives from `Caddyfile` (or prepend `x25519mlkem768`).
   3. Validate with `caddy validate --config /etc/caddy/Caddyfile` and reload with `caddy reload`.
7. **Concrete example patch:**
   ```diff
   --- a/etc/caddy/Caddyfile
   +++ b/etc/caddy/Caddyfile
   @@ -1,6 +1,6 @@
    example.com {
        tls {
   -        curves x25519 secp256r1
   +        curves x25519mlkem768 x25519 secp384r1 secp256r1
        }
        reverse_proxy localhost:8080
    }
   ```
8. **Size delta (`lab-measured` wire basis):** `X25519MLKEM768` adds +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.* (Note: Caddy 2.11.9 binary exists in prior lab context but no run log kept.)
10. **Known breakages & observable symptoms:**
    - Explicitly omitting classical curves (`curves x25519mlkem768` alone) cuts off all TLS 1.2 and classical TLS 1.3 clients (`alert 40`).
    - Setting `GODEBUG=tlsmlkem=0` in the systemd unit disables hybrid silently.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:caddy-tls-hybrid> --stage prefer --config /etc/caddy/Caddyfile
    caddy validate --config /etc/caddy/Caddyfile
    openssl s_client -connect 127.0.0.1:443 -servername example.com -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:caddy-tls-hybrid> --expect post
    lockshift probe --host example.com:443
    ```
13. **Rollback procedure:** Apply `back.patch` and run `caddy reload`, or set `GODEBUG=tlsmlkem=0` and restart Caddy.
14. **Non-reversible part:** Recorded pre-change TLS traffic remains classical-only.
15. **When NOT to apply:** Caddy binary was compiled with Go < 1.24 (upgrade Caddy first).
16. **Sources:**
    - https://caddyserver.com/docs/caddyfile/directives/tls (checked 2026-12-26, `official`)
    - `spec/06-detection.md §7` (checked 2026-12-26, `official`)

---

### 2.4 `traefik-tls-hybrid` — Traefik

1. **Recipe ID:** `traefik-tls-hybrid`
2. **Prerequisites & exact minimum versions:** Traefik **3.4+** compiled with Go **≥ 1.24** (Go ≥ 1.26 for `SecP384r1MLKEM1024`). Check `go version -m $(command -v traefik)`.
3. **Current state (before):** Dynamic YAML / `TLSOption` CRD sets `curvePreferences` with classical curves only (**trap: setting `curvePreferences` replaces the ENTIRE Go default list!**), or `maxVersion: VersionTLS12`.
4. **Target state (after):** Omit `curvePreferences` (uses Go defaults with `X25519MLKEM768` preferred), or explicitly list `X25519MLKEM768` (plus `SecP384r1MLKEM1024` / classical fallbacks) with `minVersion: VersionTLS12` (or `VersionTLS13` strict).
5. **Detecting rule IDs:** `CFG-TRAEFIK`, `GO-TLS-GROUPS-OFF`, `GO-TLS-MAX12`.
6. **Step-by-step migration procedure:**
   1. Search all dynamic YAML/TOML configs and Kubernetes `TLSOption` CRDs for `curvePreferences` and `maxVersion`.
   2. Verify Traefik binary Go version ≥ 1.24 and no `GODEBUG=tlsmlkem=0` env in Deployment.
   3. Remove `curvePreferences` (preferred) or add `X25519MLKEM768` (keep classical fallback for Stage 2/3).
   4. Apply config reload (Traefik hot-reloads dynamic TLS options).
7. **Concrete example patch:**
   ```diff
   --- a/traefik/dynamic/tls.yml
   +++ b/traefik/dynamic/tls.yml
   @@ -1,8 +1,9 @@
    tls:
      options:
        default:
          minVersion: VersionTLS12
   +      # Explicit curvePreferences REPLACES Go defaults — keep fallbacks!
          curvePreferences:
   +        - X25519MLKEM768
            - X25519
   -        - CurveP256
   +        - CurveP384
   +        - CurveP256
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - **Replaces-all trap:** adding only `- X25519MLKEM768` removes classical curves and breaks TLS 1.2 / legacy TLS 1.3 clients (`alert 40`).
    - Setting `curvePreferences: [X25519, CurveP256]` (common pre-2025 hardening guide!) silently turns off hybrid even on Go 1.27!
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:traefik-tls-hybrid> --stage prefer --config ./traefik/dynamic/tls.yml
    openssl s_client -connect 127.0.0.1:443 -servername app.example.com -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:traefik-tls-hybrid> --expect post
    lockshift probe --host app.example.com:443
    ```
13. **Rollback procedure:** Apply `back.patch` (hot-reloaded) or set `GODEBUG=tlsmlkem=0` on the Traefik pod/service and restart.
14. **Non-reversible part:** Recorded pre-change TLS traffic remains classical-only.
15. **When NOT to apply:** Running Traefik binary built with Go < 1.24.
16. **Sources:**
    - https://doc.traefik.io/traefik/https/tls/#tls-options (checked 2026-12-26, `official`)
    - `spec/06-detection.md §7` (checked 2026-12-26, `official`)

---

### 2.5 `envoy-tls-hybrid` — Envoy proxy

1. **Recipe ID:** `envoy-tls-hybrid`
2. **Prerequisites & exact minimum versions:** Modern Envoy with BoringSSL supporting `X25519MLKEM768` (exact first Envoy release enabling it by default: *unverified — check KB & run probe on your exact version*). Note: `compliance_policies: [FIPS_140_2]` / `FIPS_140_3` forces classical-only.
3. **Current state (before):** `common_tls_context.tls_params.ecdh_curves` pins classical curves, `tls_maximum_protocol_version` caps at `TLSv1_2`, or a FIPS compliance policy disables PQ groups.
4. **Target state (after):** `tls_params.ecdh_curves: ["X25519MLKEM768", "X25519", "P-384", "P-256"]` (or default on current Envoy), `tls_minimum_protocol_version: TLSv1_2`, `tls_maximum_protocol_version: TLSv1_3`.
5. **Detecting rule IDs:** `CFG-ENVOY`.
6. **Step-by-step migration procedure:**
   1. Check `envoy --version` and whether FIPS BoringSSL build is in use.
   2. Probe current listener with `T1`/`T2` before editing.
   3. Update `common_tls_context.tls_params` (Stage 2/3) — configure **both** `DownstreamTlsContext` and `UpstreamTlsContext` if backend TLS is used. Do **not** log `%DOWNSTREAM_TLS_SESSION_ID%` (that is a session ID, not a group, and violates non-PII logging per `spec/09-rehearsal.md §6`!).
   4. Validate static configs with `envoy --mode validate -c envoy.yaml` (note: `--mode validate` fails on dynamic xDS/SDS discovery configs unless stubbed) and hot-restart / roll out via xDS.
7. **Concrete example patch:**
   ```diff
   --- a/envoy/envoy.yaml
   +++ b/envoy/envoy.yaml
   @@ -10,5 +10,9 @@
                  tls_params:
                    tls_minimum_protocol_version: TLSv1_2
                    tls_maximum_protocol_version: TLSv1_3
                    ecdh_curves:
   +                  - X25519MLKEM768
                      - X25519
   +                  - P-384
                      - P-256
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - `compliance_policies: FIPS_140_2` silently forces classical curves.
    - Older Envoy builds reject `X25519MLKEM768` at config validation (`invalid ecdh_curves`).
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:envoy-tls-hybrid> --stage prefer --config ./envoy/envoy.yaml
    envoy --mode validate -c ./envoy/envoy.yaml
    openssl s_client -connect 127.0.0.1:8443 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:envoy-tls-hybrid> --expect post
    lockshift probe --host envoy.example.com:443
    ```
13. **Rollback procedure:** Apply `back.patch` and push previous xDS snapshot / reload Envoy.
14. **Non-reversible part:** Recorded pre-change TLS traffic remains classical-only.
15. **When NOT to apply:** Envoy build lacks `X25519MLKEM768` (upgrade Envoy or **front with a hybrid edge**) or requires FIPS-140-2 mode (**ask vendor** for FIPS PQ build).
16. **Sources:**
    - https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto (checked 2026-12-26, `official`)
    - `spec/06-detection.md §7` (checked 2026-12-26, `official`)

---

### 2.6 `cloud-aws-alb-cloudfront` — AWS ALB/NLB & CloudFront

1. **Recipe ID:** `cloud-aws-alb-cloudfront`
2. **Prerequisites & exact minimum versions:**
   - **ALB/NLB:** managed TLS policy `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (hybrid + TLS 1.2 fallback), `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09` (TLS 1.3 strict), or `ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09`. *(Note: `*CNSA2*` policies use pure `ML-KEM-1024` — verify clients!)*
   - **CloudFront:** viewer TLS policy supporting TLS 1.3 (`TLSv1.2_2021` or newer).
3. **Current state (before):** **IaC trap!** Omitting `ssl_policy` in Terraform/CloudFormation/ALB Ingress defaults to **`ELBSecurityPolicy-2016-08`** (classical-only, **no** TLS 1.3!) even though the AWS Console defaults to a `-PQ-` policy.
4. **Target state (after):** Explicit `ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"` on every HTTPS listener, and connection logs enabled (`tls_protocol`, `tls_cipher`, `tls_keyexchange`).
5. **Detecting rule IDs:** `IAC-AWS-ELB-POLICY`, `IAC-AWS-CF`.
6. **Step-by-step migration procedure:**
   1. Enable ALB connection logs to S3 to inspect `tls_protocol` and `tls_keyexchange` (Stage 1).
   2. Explicitly pin `ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"` in Terraform / CloudFormation / K8s Ingress annotation (Stage 2/3).
   3. Plan & apply one listener at a time (staging → prod).
   4. For CloudFront: verify `minimum_protocol_version` allows TLS 1.3, and probe live endpoint (`T1`/`T2`).
   5. Note: ALB-to-target backend TLS must be hardened separately (or use VPC-internal hybrid target config).
7. **Concrete example patch:**
   ```diff
   --- a/infra/alb.tf
   +++ b/infra/alb.tf
   @@ -1,6 +1,7 @@
    resource "aws_lb_listener" "https" {
      load_balancer_arn = aws_lb.main.arn
      port              = 443
      protocol          = "HTTPS"
   +  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
      certificate_arn   = aws_acm_certificate.main.arn
    }
   ```
8. **Size delta (`standard-derived` / `lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello for `X25519MLKEM768` (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.* (Managed AWS edge hardware handles offload.)
10. **Known breakages & observable symptoms:**
    - Switching to `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09` drops all TLS 1.2 clients (`handshake_failure`). Use `-TLS13-1-2-Res-PQ-2025-09` unless telemetry proves 0% TLS 1.2 traffic.
    - CloudFront `minimum_protocol_version` alone does not prove negotiated hybrid group — probe live!
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:cloud-aws-alb-cloudfront> --stage prefer
    terraform plan -target=aws_lb_listener.https
    openssl s_client -connect staging.example.com:443 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:cloud-aws-alb-cloudfront> --expect post
    lockshift probe --host app.example.com:443
    # Also check ALB connection log field tls_keyexchange for X25519MLKEM768
    ```
13. **Rollback procedure:** Apply `back.patch` (restoring previous `ssl_policy`, e.g., `ELBSecurityPolicy-TLS13-1-2-2021-06`) via `terraform apply`. Zero downtime on ALB listener update.
14. **Non-reversible part:** Recorded pre-change TLS traffic remains classical-only.
15. **When NOT to apply:** Never deploy `*CNSA2*` pure ML-KEM-1024 policy to general public browsers; only for closed CNSA-compliant clients.
16. **Sources:**
    - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html (checked 2026-12-26, `official`)
    - https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html (checked 2026-12-26, `official`)

---

### 2.7 `cloud-cdn-lb-other` — Cloudflare, GCP Cloud LB, Azure Front Door / App Gateway

1. **Recipe ID:** `cloud-cdn-lb-other`
2. **Prerequisites & exact minimum versions:**
   - **Cloudflare:** TLS 1.3 enabled (hybrid `X25519MLKEM768` on by default client-to-edge; automatic origin probing edge-to-origin).
   - **GCP Cloud Load Balancing:** external Application/Proxy LB with TLS 1.3 enabled (check exact `google_compute_ssl_policy` mode/profile per region).
   - **Azure Front Door (Standard/Premium):** hybrid PQ TLS policy supported.
   - **Azure Application Gateway (Standard_v2 / WAF_v2):** **no native `X25519MLKEM768` support as of 2026-12-26** — honest outcome: **`front with a hybrid edge`** (place Azure Front Door or Cloudflare in front) + **`ask vendor`**.
3. **Current state (before):** TLS 1.3 disabled, or classical-only origin/LB without verification, or direct internet exposure on Azure Application Gateway.
4. **Target state (after):** Client-to-edge negotiates `X25519MLKEM768` (verified by live probe); edge-to-origin uses hybrid where origin supports OpenSSL 3.5+ / Go 1.24+.
5. **Detecting rule IDs:** `IAC-GCP`, `IAC-AZURE`, `NET-TLS-*`.
6. **Step-by-step migration procedure:**
   1. Probe existing public endpoints (`T1`, `T2`, `T5`, `T6`).
   2. On **Cloudflare**: verify TLS 1.3 = ON and review PQ telemetry in SSL/TLS Analytics / Logpush.
   3. On **GCP**: ensure `min_tls_version` allows TLS 1.3 and check Google Cloud docs for your LB tier's PQC rollout; verify live.
   4. On **Azure App Gateway**: deploy **Azure Front Door** (or Cloudflare) in front to terminate hybrid TLS (**front with a hybrid edge**), restrict App Gateway inbound NSG to the front edge only, and file vendor request for native App Gateway support.
7. **Concrete example patch (Azure Front Door fronting note / GCP policy minimum TLS 1.2+1.3):**
   ```diff
   --- a/infra/gcp-lb.tf
   +++ b/infra/gcp-lb.tf
   @@ -1,4 +1,4 @@
    resource "google_compute_ssl_policy" "modern" {
      name            = "modern-tls-policy"
   -  profile         = "COMPATIBLE"
   -  min_tls_version = "TLS_1_0"
   +  profile         = "MODERN"
   +  min_tls_version = "TLS_1_2"
    }
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — managed edge offload; run `lockshift rehearse --speed` against staging endpoint.*
10. **Known breakages & observable symptoms:**
    - Restrictive origin firewalls blocking CDN edge ranges or oversized origin `ClientHello`s (Cloudflare automatic key exchange handles fallback, but log origin errors).
    - Azure App Gateway remains classical on `T1` (`alert 40` / `SH X25519`) even with custom cipher policies.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:cloud-cdn-lb-other> --stage prefer
    lockshift probe --host staging.example.com:443
    openssl s_client -connect staging.example.com:443 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:cloud-cdn-lb-other> --expect post
    lockshift probe --host app.example.com:443
    ```
13. **Rollback procedure:** Revert TLS policy in Terraform / dashboard (for Azure Front Door fronting, DNS failover back to origin only as emergency break-glass).
14. **Non-reversible part:** Recorded pre-change TLS traffic remains classical-only.
15. **When NOT to apply:** Never assume a cloud LB supports hybrid solely from marketing announcements — always confirm with a live `T1`/`T2` probe.
16. **Sources:**
    - https://developers.cloudflare.com/ssl/post-quantum-cryptography/ (checked 2026-12-26, `official`)
    - https://cloud.google.com/load-balancing/docs/ssl-policies-concepts (checked 2026-12-26, `official`)
    - https://learn.microsoft.com/en-us/azure/frontdoor/end-to-end-tls (checked 2026-12-26, `secondary` — verify exact Azure App Gateway PQC ETA with vendor)

---

## 3. Languages & runtimes

### 3.1 `node-tls-pqc` — Node.js

1. **Recipe ID:** `node-tls-pqc`
2. **Prerequisites & exact minimum versions:** Node.js **24.x** (e.g., 24.13+, **24.24.0 lab-verified** with OpenSSL **3.5.10**) or patched **22.x** (*exact first Node 22 patch moving to OpenSSL 3.5 is `unverified` — confirm runtime via `node -p process.versions.openssl`!*). **Node 20.x ships OpenSSL 3.0 — NO hybrid!**
3. **Current state (before):** Running Node 20.x (or early 22.x), OR setting `ecdhCurve: 'X25519:P-256'`, OR setting flat `ecdhCurve: 'X25519MLKEM768:X25519'` (measured: T2 stays classical!), OR `--tls-max-v1.2`.
4. **Target state (after):** Node 22 (OpenSSL ≥ 3.5.6) or Node 24 LTS; leave `ecdhCurve` unset (`tls.DEFAULT_ECDH_CURVE = 'auto'`), or use **strict** tiered `/` syntax `X25519MLKEM768/X25519:secp384r1:secp256r1` (no `?`/`*` on known OpenSSL ≥ 3.5.6). Note: Node `node:crypto` also supports `generateKeyPair('ml-kem-*' | 'ml-dsa-*')` and `crypto.encapsulate`.
5. **Detecting rule IDs:** `JS-TLS-GROUPS-OFF`, `JS-TLS-MAX12`, `JS-TLS-OLD-WEAK`, `JS-RSA-*`, `JS-ECDH-KEX`, `JS-MLKEM-PQC`, `JS-MLDSA-PQC`.
6. **Step-by-step migration procedure:**
   1. Check `node -p process.versions.openssl` in production container image.
   2. Upgrade Node 20 → Node 24 LTS (or patched Node 22 with OpenSSL ≥ 3.5.6).
   3. Remove `ecdhCurve` overrides and `--tls-max-v1.2` flags; if an override is required, use `/` tier separator.
   4. Remember `--max-http-header-size` default is **16 KB** (handles ML-DSA-65/87 headers, but watch downstream proxies/cookies!).
7. **Concrete example patch:**
   ```diff
   --- a/src/server.ts
   +++ b/src/server.ts
   @@ -3,5 +3,5 @@
    const server = https.createServer({
      key,
      cert,
   -  ecdhCurve: 'X25519MLKEM768:X25519',
   +  // Leave unset to inherit OpenSSL 3.5+ tiered default, or use strict '/' (no '?'/'*'):
   +  ecdhCurve: 'X25519MLKEM768/X25519:secp384r1:secp256r1',
    }, app);
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.* (Node v24.24.0 negotiation verified in `lab/results/probe-instrument-r.txt`.)
10. **Known breakages & observable symptoms (`lab-measured`, `lab/results/probe-instrument-r.txt` & `spec/06-detection.md §9.1`):**
    - Node v24.24.0 (OpenSSL 3.5.10) default negotiates `X25519MLKEM768` preferred (`hybrid-preferred` on Instrument R); flat `ecdhCurve: 'X25519MLKEM768:X25519'` returns `SH 29` (`supported, not preferred`); tiered `/` enforces HRR; strict `X25519MLKEM768` cuts off classical clients (`alert 40`).
    - Earlier Node 22.24 default had RSA key transport `009d` open on TLS 1.2 unless ciphers disable it (`spec/06-detection.md §9.1`).
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:node-tls-pqc> --stage prefer
    node -p 'process.versions.openssl'
    openssl s_client -connect 127.0.0.1:8443 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:node-tls-pqc> --expect post
    lockshift probe --host 127.0.0.1:8443
    ```
13. **Rollback procedure:** Apply `back.patch` (or pass `--tls-cipher-list` / restore previous `ecdhCurve`) and restart Node process.
14. **Non-reversible part:** Recorded pre-change TLS traffic remains classical-only.
15. **When NOT to apply:** Distro-packaged Node linked against system OpenSSL 3.0 — upgrade base image (Debian 13 / Ubuntu 26.04 / Alpine 3.22+) or **front with a hybrid edge**.
16. **Sources:**
    - https://nodejs.org/api/tls.html (checked 2026-12-26, `official`)
    - `spec/06-detection.md §6.2 & §9.1` (checked 2026-12-26, `lab-measured` / `official`)

---

### 3.2 `python-tls-pqc` — Python (`ssl` & `cryptography`)

1. **Recipe ID:** `python-tls-pqc`
2. **Prerequisites & exact minimum versions:** Python's `ssl` module follows the **system-linked OpenSSL** (must be **≥ 3.5.6**, 3.6.2+, or 4.x) — note `python:3.13-slim-bookworm` ships OpenSSL **3.0** = classical only! Python **3.15+** adds `SSLContext.set_groups()`. Separately, `cryptography` wheels carry their own OpenSSL (46: 3.5, 47+: 4.0) with `asymmetric.mlkem`/`mldsa` and `hpke.Suite`, **but stdlib `ssl` does NOT use the wheel's OpenSSL**.
3. **Current state (before):** Base image uses OpenSSL 3.0, OR code calls `ctx.set_ecdh_curve("prime256v1")` (pins one curve — kills hybrid!), OR `ctx.maximum_version = ssl.TLSVersion.TLSv1_2`.
4. **Target state (after):** Move container/OS base image to OpenSSL ≥ 3.5.6 (Debian 13 `trixie`, Ubuntu 26.04, Alpine 3.22+), remove `set_ecdh_curve()`, and on Python 3.15+ optionally configure strict tiered `ctx.set_groups("X25519MLKEM768/X25519:secp384r1:secp256r1")` (no `?`/`*` on servers).
5. **Detecting rule IDs:** `PY-TLS-GROUPS-OFF`, `PY-TLS-GROUPS-ON`, `PY-TLS-MAX12`, `PY-TLS-OLD-WEAK`, `DOCKER-BASE`, `X-BASE-CONFIG`, `PY-HPKE-ENC`, `PY-MLKEM-PQC`, `PY-MLDSA-PQC`.
6. **Step-by-step migration procedure:**
   1. Run `python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'` inside the exact production container image.
   2. Upgrade base image from `bookworm` / Ubuntu 24.04 → `trixie` / Ubuntu 26.04 / Alpine 3.22+.
   3. Remove any single-curve `set_ecdh_curve()` calls and `TLSv1_2` max-version caps.
   4. For app-layer encryption, upgrade `cryptography` ≥ 47 and adopt `hpke.Suite` hybrid KEM with dual-read envelope.
7. **Concrete example patch:**
   ```diff
   --- a/Dockerfile
   +++ b/Dockerfile
   @@ -1,2 +1,2 @@
   -FROM python:3.13-slim-bookworm
   +FROM python:3.13-slim-trixie
   +# Isolate OpenSSL 3.0 -> 3.5 upgrade first; bump Python 3.13 -> 3.14 in a separate change!
   --- a/app/tls.py
   +++ b/app/tls.py
   @@ -1,4 +1,4 @@
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
   -ctx.set_ecdh_curve("prime256v1")
   -ctx.maximum_version = ssl.TLSVersion.TLSv1_2
   +# Inherit OpenSSL 3.5+ tiered default (or ctx.set_groups on Python 3.15+)
   +ctx.minimum_version = ssl.TLSVersion.TLSv1_2
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms (`lab-measured`, `lab/results/probe-instrument-r.txt`, 2026-12-26):**
    - **Python 3.14.10 API trap:** even linked to OpenSSL 3.5.10, `ssl.SSLContext` still has **NO `set_groups()` method**, and `ctx.set_ecdh_curve('X25519MLKEM768')` raises `ValueError: unknown elliptic curve name 'X25519MLKEM768'`! Default TLS 1.3 still negotiates `hybrid-preferred` via OpenSSL 3.5.10 defaults; explicit override requires `OPENSSL_CONF` until Python 3.15+.
    - `ctx.set_ecdh_curve()` accepts only ONE classical curve name, silently disabling `X25519MLKEM768` even on OpenSSL 3.5+.
    - Installing `cryptography>=47` does **nothing** for `urllib`, `requests`, `httpx`, `aiohttp`, or `uvicorn` TLS handshakes!
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:python-tls-pqc> --stage prefer
    python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:python-tls-pqc> --expect post
    lockshift probe --host api.example.com:443
    ```
13. **Rollback procedure:** Apply `back.patch` (revert `FROM` tag / `tls.py`) and redeploy image.
14. **Non-reversible part:** Recorded pre-change TLS traffic remains classical-only.
15. **When NOT to apply:** Stuck on Debian 12 / Ubuntu 22.04/24.04 with no base-image upgrade possible — **front with a hybrid edge**.
16. **Sources:**
    - https://docs.python.org/3/library/ssl.html (checked 2026-12-26, `official`)
    - https://cryptography.io/en/latest/changelog/ (checked 2026-12-26, `official`)

---

### 3.3 `java-kotlin-tls-pqc` — Java / Kotlin (JDK)

1. **Recipe ID:** `java-kotlin-tls-pqc`
2. **Prerequisites & exact minimum versions:**
   - **JDK 27 (JEP 527):** hybrid TLS (`X25519MLKEM768`, etc.) **on by default**.
   - **JDK 25:** October 2026 update announced hybrid TLS (*`unverified` — confirm exact patch release in your JVM via live `T1`/`T2` probe!*).
   - **JDK 17 / 21:** `21.0.13` has ML-KEM as a JCA *algorithm* (`KEM.getInstance("ML-KEM")`) **but NOT as a TLS 1.3 group** (`lab-verified` in `06 §6.2`). Oracle announced LTS TLS hybrid backport for 2027.
3. **Current state (before):** Running JDK 8/11/17/21 (classical TLS only), OR overriding `-Djdk.tls.namedGroups=x25519,secp256r1`, OR adding PQ groups to `jdk.tls.disabledAlgorithms`.
4. **Target state (after):** Upgrade runtime to JDK 27 (or verified JDK 25 patch with JEP 527 backport), remove restrictive `jdk.tls.namedGroups` overrides, and ensure `TLSv1.3` is enabled. For JDK 17/21 workloads that cannot upgrade today: **front with a hybrid edge** and **wait and monitor** the 2027 backport.
5. **Detecting rule IDs:** `JV-TLS-GROUPS-OFF`, `JV-TLS-GROUPS-ON`, `JV-TLS-MAX12`, `JV-TLS-OLD-WEAK`, `CFG-JAVASEC`, `JV-MLKEM-PQC`, `JV-MLDSA-PQC`.
6. **Step-by-step migration procedure:**
   1. Check `java -version` and dump effective `-Djdk.tls.namedGroups` / `java.security` properties.
   2. Upgrade JDK in staging to JDK 27 (or verified JDK 25 update).
   3. Remove any explicit `-Djdk.tls.namedGroups` list omitting `X25519MLKEM768`, or prepend `X25519MLKEM768`.
   4. Test both server (`SSLServerSocket`/Netty/Tomcat) and client (`HttpClient`/OkHttp) handshakes via `T1`/`T2`.
7. **Concrete example patch:**
   ```diff
   --- a/deploy/jvm.env
   +++ b/deploy/jvm.env
   @@ -1,2 +1,2 @@
   -JAVA_TOOL_OPTIONS="-Djdk.tls.namedGroups=x25519,secp256r1"
   +JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:-} -Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp384r1,secp256r1"
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - `jdk.tls.namedGroups` containing an unknown group name on JDK 21/17 ignores it or fails depending on provider; Netty native `netty-tcnative` (BoringSSL/OpenSSL) follows the *native* library, not the JDK's `namedGroups`!
    - Custom `SSLSocketFactory` / OkHttp `ConnectionSpec` pinning TLS 1.2 disables hybrid.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:java-kotlin-tls-pqc> --stage prefer
    java -version && openssl s_client -connect 127.0.0.1:8443 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:java-kotlin-tls-pqc> --expect post
    lockshift probe --host jvm-svc.example.com:443
    ```
13. **Rollback procedure:** Apply `back.patch` removing `X25519MLKEM768` from `jdk.tls.namedGroups` (or revert JDK container tag) and restart JVM.
14. **Non-reversible part:** Recorded pre-change TLS traffic remains classical-only.
15. **When NOT to apply:** Stuck on JDK 8/11/17/21 without upgrade path — **front with a hybrid edge** (do NOT assume `KEM.getInstance("ML-KEM")` enables hybrid TLS!).
16. **Sources:**
    - https://openjdk.org/jeps/527 (checked 2026-12-26, `official`)
    - `spec/06-detection.md §6.2 & §14` (checked 2026-12-26, `lab-measured` / `official`)

---

### 3.4 `dotnet-tls-pqc` — C# / .NET

1. **Recipe ID:** `dotnet-tls-pqc`
2. **Prerequisites & exact minimum versions:** **.NET 10** for native PQC APIs (`MLKem`, `MLDsa`, `SlhDsa`, `CompositeMLDsa`). For TLS (`SslStream` / Kestrel), group negotiation is delegated to the **OS**:
   - **Linux:** OpenSSL **≥ 3.5.6** (or 3.6.2+ / 4.x) — on by default.
   - **Windows:** Schannel (Windows Server 2025 / Windows 11 24H2+ updates) — **ships OFF by default** and must be enabled via `Enable-TlsEccCurve` / group policy!
3. **Current state (before):** Running on Linux with OpenSSL 3.0, or Windows with Schannel PQ curve disabled, or `SslProtocols.Tls12` hard-coded.
4. **Target state (after):** `SslProtocols.None` (lets OS negotiate TLS 1.3), Linux OpenSSL ≥ 3.5.6 with tiered `openssl.cnf`, or Windows policy enabling `X25519MLKEM768`.
5. **Detecting rule IDs:** `CS-TLS-MAX12`, `CS-TLS-OLD-WEAK`, `CS-TLS-DEFAULT`, `CS-MLKEM-PQC`, `CS-MLDSA-PQC`.
6. **Step-by-step migration procedure:**
   1. Remove hard-coded `SslProtocols.Tls12` in Kestrel / `SslClientAuthenticationOptions` / `HttpClientHandler`.
   2. On **Linux**: upgrade container base image to OpenSSL ≥ 3.5.6 and apply `openssl-conf-hybrid`.
   3. On **Windows**: Schannel uses an **underscore** in its curve identifier (`X25519_MLKEM768` — verify exact name via `Get-TlsEccCurve` on the target build!). Enable via `Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0` (or **AD Group Policy `ECC Curve Order`** on domain-joined fleets, otherwise `gpupdate` silently reverts PowerShell changes!). Restart IIS/service (or reboot) and verify with a live `T1`/`T2` probe.
   4. For app-layer crypto, migrate to .NET 10 `System.Security.Cryptography.MLKem` / `MLDsa` / `CompositeMLDsa`.
7. **Concrete example patch:**
   ```diff
   --- a/Program.cs
   +++ b/Program.cs
   @@ -2,5 +2,5 @@
    builder.WebHost.ConfigureKestrel(k => k.ConfigureHttpsDefaults(h =>
    {
   -    h.SslProtocols = SslProtocols.Tls12;
   +    // Let OS (OpenSSL 3.5+ / enabled Schannel) negotiate TLS 1.3 + hybrid
   +    h.SslProtocols = SslProtocols.None;
    }));
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - Windows hosts silently negotiate classical `X25519` / `P-256` until `Enable-TlsEccCurve` is configured.
    - Hard-coded `SecurityProtocolType.Tls12` in legacy .NET Framework apps blocks TLS 1.3 completely.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:dotnet-tls-pqc> --stage prefer
    openssl s_client -connect 127.0.0.1:5001 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:dotnet-tls-pqc> --expect post
    lockshift probe --host dotnet.example.com:443
    ```
13. **Rollback procedure:** On Windows run `Disable-TlsEccCurve -Name X25519_MLKEM768` (or revert AD GPO) and restart IIS/service; on Linux revert `openssl.cnf` / base image; apply `back.patch`.
14. **Non-reversible part:** Recorded pre-change TLS traffic remains classical-only.
15. **When NOT to apply:** Legacy .NET Framework on unsupported Windows Server (cannot negotiate TLS 1.3 hybrid) — **front with a hybrid edge**.
16. **Sources:**
    - https://devblogs.microsoft.com/dotnet/post-quantum-cryptography-in-dotnet/ (checked 2026-12-26, `official`)
    - https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-elliptic-curves (checked 2026-12-26, `official`)

---

### 3.5 `rust-tls-pqc` — Rust (`rustls` & OpenSSL crate)

1. **Recipe ID:** `rust-tls-pqc`
2. **Prerequisites & exact minimum versions:** `rustls` **≥ 0.23.27** with default `aws-lc-rs` crypto provider (enables `X25519MLKEM768` by default). *(Versions < 0.23.27 needed feature `prefer-post-quantum`.)* **Trap:** `ring` provider has **NO** ML-KEM!
3. **Current state (before):** `Cargo.toml` uses `rustls` with `default-features = false` and `features = ["ring"]`, OR overrides `CryptoProvider { kx_groups }` without `X25519MLKEM768`, OR uses `openssl` crate linked to OpenSSL 3.0.
4. **Target state (after):** `rustls >= 0.23.27` with `aws_lc_rs` provider (`prefer-post-quantum` enabled), or `openssl` crate linked against OpenSSL ≥ 3.5.6 with tiered `set_groups_list("?*X25519MLKEM768/?*X25519:?secp384r1")`.
5. **Detecting rule IDs:** `RS-TLS-GROUPS-OFF`, `RS-TLS-GROUPS-ON`, `RS-MLKEM-PQC`, `RS-MLDSA-PQC`, `DEP-CARGO-*`.
6. **Step-by-step migration procedure:**
   1. Inspect `Cargo.lock` and `Cargo.toml` feature flags for `rustls` (`ring` vs `aws_lc_rs`, `prefer-post-quantum`).
   2. Switch provider from `ring` to `aws_lc_rs` (requires C/CMake toolchain for `aws-lc-sys` build).
   3. Ensure `CryptoProvider::kx_groups` includes `rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768` first.
   4. Run `cargo test` and probe the compiled binary with `T1`/`T2`.
7. **Concrete example patch:**
   ```diff
   --- a/Cargo.toml
   +++ b/Cargo.toml
   @@ -1,3 +1,3 @@
    [dependencies]
   -rustls = { version = "0.23.26", default-features = false, features = ["ring", "std", "tls12"] }
   +rustls = { version = "0.23.44", default-features = false, features = ["aws_lc_rs", "prefer-post-quantum", "std", "tls12"] }
   +# Note: aws-lc-sys requires cmake + C compiler (clang/gcc) in the build stage (watch Alpine/musl cross-compiles!)
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26). Binary size grows due to `aws-lc-sys` static link (*exact delta not yet measured in lab*).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - `default-features = false` silently drops `prefer-post-quantum`.
    - Cross-compiling `aws-lc-sys` fails on minimal toolchains lacking `cmake` / C compiler (or FIPS build flags).
    - `ring`-only crates cannot offer `X25519MLKEM768`.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:rust-tls-pqc> --stage prefer
    cargo tree -e features -i rustls
    openssl s_client -connect 127.0.0.1:8443 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:rust-tls-pqc> --expect post
    lockshift probe --host 127.0.0.1:8443
    ```
13. **Rollback procedure:** Apply `back.patch` reverting `Cargo.toml` / `Cargo.lock` and rebuild.
14. **Non-reversible part:** Recorded pre-change TLS traffic remains classical-only.
15. **When NOT to apply:** Embedded/no_std target where `aws-lc-sys` cannot compile (use `ml-kem` crate only with standard protocol combiner or **front with a hybrid edge**).
16. **Sources:**
    - https://docs.rs/rustls/latest/rustls/ (checked 2026-12-26, `official`)
    - `spec/06-detection.md §6.2 & §14` (`rustls` 0.23.26/27/44 checked 2026-12-26, `official`)

---

### 3.6 `c-cpp-tls-pqc` — C / C++ (OpenSSL, BoringSSL/AWS-LC, wolfSSL, mbedTLS, GnuTLS)

1. **Recipe ID:** `c-cpp-tls-pqc`
2. **Prerequisites & exact minimum versions:** OpenSSL **≥ 3.5.6** (or 3.6.2+ / 4.x) for `SSL_CTX_set1_groups_list` tiered syntax and `EVP_PKEY_encapsulate`/`decapsulate`. For BoringSSL, AWS-LC, wolfSSL, mbedTLS, and GnuTLS: verify exact linked library gate in your KB/vendor notes (*some library version gates marked unverified in `06 §14`*).
3. **Current state (before):** Code calls `SSL_CTX_set_tmp_ecdh` (single curve), `SSL_CTX_set1_curves_list("P-256")`, `SSL_CTX_set1_groups_list("X25519MLKEM768:X25519")` (flat!), `TLSv1_2_method()`, or `CURLOPT_SSL_EC_CURVES` pinning classical curves.
4. **Target state (after):** Use `TLS_method()` with `SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)`, omit hardcoded curve list (or pass strict tiered `"X25519MLKEM768/X25519:secp384r1:secp256r1"` without `?`/`*` on OpenSSL ≥ 3.5.6). For app-layer KEM use `EVP_PKEY_encapsulate`/`decapsulate` with standard HPKE/CMS framing.
5. **Detecting rule IDs:** `C-TLS-GROUPS-OFF`, `C-TLS-GROUPS-ON`, `C-TLS-MAX12`, `C-TLS-OLD-WEAK`, `C-TLS-RSAKT`, `C-MLKEM-PQC`, `C-MLDSA-PQC`.
6. **Step-by-step migration procedure:**
   1. Confirm linked library version (`ldd` / `pkg-config --modversion openssl`).
   2. Replace `TLSv1_2_method()` with `TLS_method()` + `SSL_CTX_set_min_proto_version`.
   3. Replace `SSL_CTX_set_tmp_ecdh` and flat `set1_groups_list` with tiered `SSL_CTX_set1_groups_list` (check return value `== 1`!).
   4. Rebuild and verify against `T1`/`T2` probes.
7. **Concrete example patch:**
   ```diff
   --- a/src/tls.c
   +++ b/src/tls.c
   @@ -1,4 +1,5 @@
   -SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
   -SSL_CTX_set1_groups_list(ctx, "X25519:prime256v1");
   +SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
   +if (SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768/X25519:secp384r1:secp256r1") != 1) {
   +    return -1;
   +}
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** Underlying OpenSSL 4.1.1 primitive cost: `X25519` encaps `0.139 ms` / decaps `0.074 ms`; `ML-KEM-768` encaps `0.037 ms` / decaps `0.062 ms` (`lab/results/openssl-4.1.1-speed.txt`, 2026-12-26, i5-12450HX).
10. **Known breakages & observable symptoms:**
    - Ignoring the return value of `SSL_CTX_set1_groups_list` hides typos (`0` return).
    - Flat `:` list fails to upgrade T2 clients.
    - Embedded devices with small TLS record/handshake buffers (e.g., < 4 KB static buffer in mbedTLS) fail to allocate hybrid shares.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:c-cpp-tls-pqc> --stage prefer
    openssl s_client -connect 127.0.0.1:8443 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:c-cpp-tls-pqc> --expect post
    lockshift probe --host 127.0.0.1:8443
    ```
13. **Rollback procedure:** Apply `back.patch`, rebuild, and restart daemon.
14. **Non-reversible part:** Recorded pre-change TLS traffic remains classical-only.
15. **When NOT to apply:** Vendor-locked OpenSSL 1.1.1/3.0 binary without source rebuild — **front with a hybrid edge** and **ask vendor**.
16. **Sources:**
    - https://docs.openssl.org/3.5/man3/SSL_CTX_set1_groups_list/ (checked 2026-12-26, `official`)
    - `lab/results/openssl-4.1.1-speed.txt` (checked 2026-12-26, `lab-measured`)

---

### 3.7 `php-tls-pqc` — PHP

1. **Recipe ID:** `php-tls-pqc`
2. **Prerequisites & exact minimum versions:** PHP (8.3–8.5+) linked against **system OpenSSL ≥ 3.5.6** (check `php -r 'echo OPENSSL_VERSION_TEXT, "\n";'`). For native PHP PQC APIs (ML-KEM/ML-DSA userland): **wait and monitor**.
3. **Current state (before):** Linked to OpenSSL 3.0, OR stream context sets `ecdh_curve` to a single curve, OR `CURLOPT_SSLVERSION` caps TLS 1.2, OR `openssl_sign()` omits arg 4 (defaults to **SHA-1**!).
4. **Target state (after):** Upgrade OS/container image to OpenSSL ≥ 3.5.6 so `ext-openssl` & `ext-curl` TLS handshakes inherit hybrid `X25519MLKEM768` automatically; remove single-curve `ecdh_curve` pins; pass explicit `OPENSSL_ALGO_SHA256` (or move away from legacy signing). Native PHP PQC APIs: **wait and monitor** / **front with a hybrid edge** for public ingress.
5. **Detecting rule IDs:** `PHP-TLS-*`, `PHP-SIG-SHA1-WEAK`, `PHP-PKEY-GEN`, `PHP-RSA-ENC`, `DOCKER-BASE`.
6. **Step-by-step migration procedure:**
   1. Check `php -r 'echo OPENSSL_VERSION_TEXT, "\n";'` in the production container/host.
   2. Upgrade base image to Debian 13 / Ubuntu 26.04 / Alpine 3.22+ (OpenSSL 3.5+).
   3. Remove `ecdh_curve` single-curve pins and `STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT` pins; fix missing `alg` arg on `openssl_sign()`.
   4. Front PHP-FPM behind hybrid nginx/Caddy/HAProxy.
7. **Concrete example patch:**
   ```diff
   --- a/src/http.php
   +++ b/src/http.php
   @@ -1,5 +1,4 @@
    $ctx = stream_context_create([
      'ssl' => [
   -    'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT,
   -    'ecdh_curve' => 'prime256v1',
   +    'verify_peer' => true,
      ],
    ]);
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - `openssl_sign($data, $sig, $key)` with omitted 4th arg silently signs with **SHA-1**.
    - Setting `ecdh_curve` in PHP stream context restricts negotiation to one classical curve.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:php-tls-pqc> --stage prefer
    php -r 'echo OPENSSL_VERSION_TEXT, "\n";'
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:php-tls-pqc> --expect post
    ```
13. **Rollback procedure:** Apply `back.patch` and revert base image tag.
14. **Non-reversible part:** Recorded pre-change TLS traffic remains classical-only.
15. **When NOT to apply:** Shared hosting locked to OpenSSL 3.0 — **front with a hybrid edge** and **ask vendor**. Native PHP PQC primitives: **wait and monitor**.
16. **Sources:**
    - https://www.php.net/manual/en/context.ssl.php (checked 2026-12-26, `official`)
    - `spec/06-detection.md §5.8` (checked 2026-12-26, `official`)

---

### 3.8 `ruby-tls-pqc` — Ruby (`openssl` gem)

1. **Recipe ID:** `ruby-tls-pqc`
2. **Prerequisites & exact minimum versions:** Ruby `openssl` gem **≥ 4.1** (adds `PKey#encapsulate`/`decapsulate` & `generate_key("ML-DSA-65")`) linked against system **OpenSSL ≥ 3.5.6** (or 3.6.2+ / 4.x). Check `ruby -ropenssl -e 'puts OpenSSL::OPENSSL_LIBRARY_VERSION, OpenSSL::VERSION'`.
3. **Current state (before):** Linked to OpenSSL 3.0, OR `SSLContext#ecdh_curves=` pins classical curves, OR `max_version = :TLS1_2`.
4. **Target state (after):** System OpenSSL ≥ 3.5.6 + `openssl` gem ≥ 4.1; remove classical-only `ecdh_curves=` / `max_version = :TLS1_2`, or set strict tiered `ctx.groups = "X25519MLKEM768/X25519:secp384r1"` (no `?`/`*` on servers, where supported by gem version).
5. **Detecting rule IDs:** `RB-TLS-GROUPS-OFF`, `RB-TLS-GROUPS-ON`, `RB-MLKEM-PQC`, `RB-RSA-*`, `RB-ECDH-KEX`.
6. **Step-by-step migration procedure:**
   1. Verify linked OpenSSL and gem version in production container.
   2. Upgrade base image to OpenSSL ≥ 3.5.6 and bump `openssl` gem ≥ 4.1 in `Gemfile.lock`.
   3. Remove `max_version = :TLS1_2` and classical-only `ecdh_curves=` settings.
   4. Probe live TLS server/client handshake.
7. **Concrete example patch:**
   ```diff
   --- a/config/tls.rb
   +++ b/config/tls.rb
   @@ -1,3 +1,3 @@
    ctx = OpenSSL::SSL::SSLContext.new
   -ctx.max_version = :TLS1_2
   -ctx.ecdh_curves = "X25519:prime256v1"
   +ctx.min_version = :TLS1_2
   +# Inherits OpenSSL 3.5+ tiered defaults automatically
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - Older `openssl` gem versions ignore or fail on `groups=`; upgrading gem without upgrading system OpenSSL leaves TLS classical-only.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:ruby-tls-pqc> --stage prefer
    ruby -ropenssl -e 'puts OpenSSL::OPENSSL_LIBRARY_VERSION, OpenSSL::VERSION'
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:ruby-tls-pqc> --expect post
    lockshift probe --host 127.0.0.1:8443
    ```
13. **Rollback procedure:** Apply `back.patch` and revert `Gemfile.lock` / base image.
14. **Non-reversible part:** Recorded pre-change TLS traffic remains classical-only.
15. **When NOT to apply:** Stuck on system OpenSSL 3.0 — **front with a hybrid edge**.
16. **Sources:**
    - https://github.com/ruby/openssl (checked 2026-12-26, `official`)
    - `spec/06-detection.md §5.9 & §14` (checked 2026-12-26, `official`)

---

## 4. Databases & queues

### 4.1 `postgres-tls-hybrid` — PostgreSQL (18+ `ssl_groups` default-off trap!)

1. **Recipe ID:** `postgres-tls-hybrid`
2. **Prerequisites & exact minimum versions:** PostgreSQL **18+** (or 19.0) linked against **OpenSSL ≥ 3.5.6** (or 3.6.2+ / 4.x) for `ssl_groups`. PostgreSQL ≤ 17 has only single-curve `ssl_ecdh_curve` (cannot offer hybrid + classical fallback cleanly!).
3. **Current state (before):** **Critical default-off trap!** Even on OpenSSL 3.5+, PostgreSQL 18 and 19.0 default `ssl_groups` to **`X25519:prime256v1`** (classical-only!). Omitting `ssl_groups` leaves PostgreSQL rejecting hybrid-only clients (`lab-measured`!).
4. **Target state (after):** `ssl = on`, `ssl_min_protocol_version = 'TLSv1.2'` (or `'TLSv1.3'` strict), and explicit **strict** tiered `ssl_groups = 'X25519MLKEM768/X25519:secp384r1:prime256v1'` (no `?`/`*` on OpenSSL ≥ 3.5.6; PostgreSQL accepts `/` syntax per `lab/logs/postgres18.log`!).
5. **Detecting rule IDs:** `CFG-PG`, `CFG-PG-GROUPS-DEFAULT-OFF`, `X-GROUPS-FLAT`, `NET-STARTTLS-*`.
6. **Step-by-step migration procedure:**
   1. Check `SHOW server_version;`, `SHOW ssl;`, and `SHOW ssl_groups;`.
   2. Verify linked OpenSSL version (`ldd $(which postgres) | grep ssl`).
   3. Standardize on **either** `postgresql.conf` **or** `ALTER SYSTEM SET ssl_groups = ...` (never mix — `postgresql.auto.conf` silently shadows `postgresql.conf`, so `back.patch` on `postgresql.conf` won't roll back an `ALTER SYSTEM` change!).
   4. Reload with `SELECT pg_reload_conf();` (context is `sighup` — zero restart required!).
   5. **CRITICAL (`OP-10`):** do **not** trust `SHOW ssl_groups;` alone! Check server logs for zero `SSL configuration was not reloaded`, check `SELECT * FROM pg_file_settings WHERE error IS NOT NULL;`, and run a live `T1`/`T2` probe!
7. **Concrete example patch:**
   ```diff
   --- a/etc/postgresql/18/main/postgresql.conf
   +++ b/etc/postgresql/18/main/postgresql.conf
   @@ -1,3 +1,5 @@
    ssl = on
    ssl_min_protocol_version = 'TLSv1.2'
   +# Default in PG 18/19 is X25519:prime256v1 (classical ONLY) even on OpenSSL 3.5+!
   +ssl_groups = 'X25519MLKEM768/X25519:secp384r1:prime256v1'
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.* (Note: persistent connection pools amortize TLS handshakes.)
10. **Known breakages & observable symptoms (`lab-measured`, `lab/results/postgres-18.7.txt`, `lab/logs/postgres18.log`, `lab/logs/postgres19.log`, 2026-12-26):**
    - Unconfigured PG 18.3, PG 18.7, and PG 19.0 default `SHOW ssl_groups` to `X25519:prime256v1` and refuse hybrid-only clients with: `LOG: could not accept SSL connection: no suitable key share`.
    - Flat `X25519MLKEM768:X25519:prime256v1` gives no HRR (T2 stays classical); tiered `X25519MLKEM768/X25519:prime256v1` and `?*` syntax both enforce HRR!
    - Misspelt group name (e.g., `X25519MLKEM76`) on SIGHUP is **safely refused** and old settings remain active: `could not set group names specified in ssl_groups: No valid groups found` / `SSL configuration was not reloaded`.
    - `ALTER SYSTEM RESET ssl_groups;` + reload rolls back cleanly.
    - Managed RDS/Cloud SQL/Azure PG instances: check vendor docs / **ask vendor** (often cannot edit `ssl_groups`).
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:postgres-tls-hybrid> --stage prefer --config /etc/postgresql/18/main/postgresql.conf
    # For PostgreSQL 17+ direct TLS (without SSLRequest), use: -alpn postgresql (omit -starttls postgres)
    openssl s_client -starttls postgres -connect 127.0.0.1:5432 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:postgres-tls-hybrid> --expect post
    lockshift probe --host 127.0.0.1:5432 --starttls postgres
    # WARNING: SHOW ssl_groups lies on failed reload (lab/results/postgres-18.7.txt) — check pg_file_settings + live probe!
    psql "sslmode=require host=127.0.0.1" -c "SELECT name, error FROM pg_file_settings WHERE error IS NOT NULL;"
    ```
13. **Rollback procedure:** Apply `back.patch` (if using `postgresql.conf`) **OR** `ALTER SYSTEM RESET ssl_groups;` (if using `ALTER SYSTEM` — `back.patch` cannot revert `postgresql.auto.conf`!), then run `SELECT pg_reload_conf();` and re-probe live.
14. **Non-reversible part:** Recorded pre-change DB wire traffic remains classical-only.
15. **When NOT to apply:** PostgreSQL ≤ 17 (cannot use `ssl_groups`; upgrade to PG 18+ or tunnel over hybrid VPN/service mesh/proxy — **front with a hybrid edge**). Managed DB without `ssl_groups` knob: **ask vendor**.
16. **Sources:**
    - https://www.postgresql.org/docs/18/runtime-config-connection.html#GUC-SSL-GROUPS (checked 2026-12-26, `official`)
    - `lab/logs/postgres18.log`, `lab/logs/postgres19.log` (checked 2026-12-26, `lab-measured`)

---

### 4.2 `mysql-mariadb-tls-hybrid` — MySQL & MariaDB

1. **Recipe ID:** `mysql-mariadb-tls-hybrid`
2. **Prerequisites & exact minimum versions:**
   - **MySQL 26.x** (26.7+/26.10 manual) linked against OpenSSL **≥ 3.5.0** (3.5.6+ recommended) exposes `tls_kex`, `force_pqc`, plus channel-specific variants (`admin_tls_kex`, `replication_tls_kex`, `group_replication_tls_kex`, `mysqlx_tls_kex`). Exact defaults for older **MySQL 8.x/9.x** and **MariaDB**: *`unverified` — run live probe!*
   - **MariaDB:** follows linked system OpenSSL ≥ 3.5.6 (*`unverified` minimum MariaDB version — confirm via live probe*).
3. **Current state (before):** Linked to OpenSSL 3.0, or `tls_version` omits `TLSv1.3`, or `tls_kex` / replication / admin channels left classical.
4. **Target state (after):** OpenSSL ≥ 3.5.6+, `tls_version = TLSv1.2,TLSv1.3`, and `X25519MLKEM768` configured on main, admin, replication, Group Replication, and X Plugin channels. *(Do **not** bundle `require_secure_transport = ON` in the same step — enforce it separately after auditing all plaintext clients/healthchecks!)*
5. **Detecting rule IDs:** `CFG-MYSQL`, `NET-STARTTLS-*`.
6. **Step-by-step migration procedure:**
   1. Probe MySQL/MariaDB TLS greeting with `openssl s_client -starttls mysql`.
   2. Verify linked OpenSSL version and `SHOW VARIABLES LIKE 'tls_%';`.
   3. Upgrade server/OS to OpenSSL ≥ 3.5.6 (and MySQL 26.x where applicable).
   4. Configure `tls_version` and (on MySQL 26.x) `tls_kex` **plus** `admin_tls_kex`, `replication_tls_kex`, `group_replication_tls_kex`, and `mysqlx_tls_kex` using canonical colon-separated group names (`secp256r1`, **not** `prime256v1`!).
   5. In a **separate** hardening step after verifying zero plaintext clients, enable `require_secure_transport = ON` (avoids `caching_sha2_password_public_key_path` RSA exchange over cleartext).
7. **Concrete example patch:**
   ```diff
   --- a/etc/mysql/conf.d/tls.cnf
   +++ b/etc/mysql/conf.d/tls.cnf
   @@ -1,3 +1,8 @@
    [mysqld]
   -tls_version = TLSv1.2
   +tls_version = TLSv1.2,TLSv1.3
   +# MySQL 26.x + OpenSSL >= 3.5.6 (canonical names — 'secp256r1', NOT 'prime256v1'; verify ?*/ syntax before use):
   +# tls_kex = "X25519MLKEM768:X25519:secp384r1:secp256r1"
   +# admin_tls_kex = "X25519MLKEM768:X25519:secp384r1:secp256r1"
   +# replication_tls_kex = "X25519MLKEM768:X25519:secp384r1:secp256r1"
   +# group_replication_tls_kex = "X25519MLKEM768:X25519:secp384r1:secp256r1"
   +# mysqlx_tls_kex = "X25519MLKEM768:X25519:secp384r1:secp256r1"
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - Older MySQL 8.x rejects unknown `tls_kex` / `force_pqc` variable at startup.
    - Legacy MySQL connectors (older JDBC/Python drivers) stuck on TLS 1.2 stay classical.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:mysql-mariadb-tls-hybrid> --stage prefer --config /etc/mysql/conf.d/tls.cnf
    openssl s_client -starttls mysql -connect 127.0.0.1:3306 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:mysql-mariadb-tls-hybrid> --expect post
    lockshift probe --host 127.0.0.1:3306 --starttls mysql
    ```
13. **Rollback procedure:** Apply `back.patch` and restart MySQL/MariaDB.
14. **Non-reversible part:** Recorded pre-change DB/replication traffic remains classical-only.
15. **When NOT to apply:** Managed RDS/Aurora/Cloud SQL without PQC TLS controls (**ask vendor**), or older MySQL/MariaDB linked to OpenSSL 3.0 (**front with a hybrid edge** / mTLS proxy).
16. **Sources:**
    - https://dev.mysql.com/doc/ (MySQL 26.x PQC TLS docs, checked 2026-12-26, `official` / `secondary` for 8.x/9.x)
    - https://mariadb.com/kb/en/ (checked 2026-12-26, `official`)

---

### 4.3 `redis-tls-hybrid` — Redis / Valkey

1. **Recipe ID:** `redis-tls-hybrid`
2. **Prerequisites & exact minimum versions:** Redis **8.x** (tested 8.0.5 on Ubuntu 26.04) or Valkey linked against **OpenSSL ≥ 3.5.6** (or 3.6.2+ / 4.x). Redis inherits **`OPENSSL_CONF`** (`lab-measured`!).
3. **Current state (before):** Plaintext port `6379`, OR TLS linked against OpenSSL 3.0, OR host `OPENSSL_CONF` pins `Groups = X25519`.
4. **Target state (after):** `tls-port 6380` enabled (with certs + `tls-replication yes` / `tls-cluster yes` as needed), `tls-protocols "TLSv1.2 TLSv1.3"`, linked to OpenSSL ≥ 3.5.6 with strict tiered `openssl.cnf` (`X25519MLKEM768/X25519:secp384r1:prime256v1`).
5. **Detecting rule IDs:** `CFG-OPENSSL`, `NET-CLEARTEXT`, `NET-TLS-*`.
6. **Step-by-step migration procedure:**
   1. Confirm `redis-server` links OpenSSL ≥ 3.5.6 (`ldd $(which redis-server) | grep ssl`) and check persistence (`RDB`/`AOF`) / Sentinel failover before restarting standalone Redis!
   2. Verify effective `OPENSSL_CONF` passed to the Redis systemd unit / container.
   3. Apply `openssl-conf-hybrid` (strict tiered `/` syntax) and configure `tls-port`, certs, `tls-replication`/`tls-cluster`, and `tls-protocols "TLSv1.2 TLSv1.3"` in `redis.conf`.
   4. Restart Redis (or rolling failover with Sentinel/Cluster) and probe `tls-port 6380`.
7. **Concrete example patch:**
   ```diff
   --- a/etc/redis/redis.conf
   +++ b/etc/redis/redis.conf
   @@ -1,3 +1,9 @@
   -tls-protocols "TLSv1.2"
   +tls-port 6380
   +tls-cert-file /etc/redis/tls/redis.crt
   +tls-key-file /etc/redis/tls/redis.key
   +tls-ca-cert-file /etc/redis/tls/ca.crt
   +tls-replication yes
   +tls-cluster yes
   +tls-protocols "TLSv1.2 TLSv1.3"
   +# Key exchange group preference comes from OpenSSL 3.5.6+ / OPENSSL_CONF (strict tiered '/')
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms (`lab-measured`, `lab/ubuntu-26.04/redis.log`, 2026-12-26):**
    - `OPENSSL_CONF` with `Groups = X25519` causes Redis 8.0.5 to reject hybrid-only clients with: `Error accepting a client connection: error:0A000065:SSL routines::no suitable key share`.
    - Flat `:` list in `OPENSSL_CONF` leaves T2 clients classical.
    - Restarting standalone Redis without RDB/AOF persistence drops all in-memory data!
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:redis-tls-hybrid> --stage prefer --config /etc/redis/redis.conf
    openssl s_client -connect 127.0.0.1:6380 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:redis-tls-hybrid> --expect post
    lockshift probe --host 127.0.0.1:6380
    ```
13. **Rollback procedure:** Restore previous `OPENSSL_CONF` / `back.patch` and restart Redis.
14. **Non-reversible part:** Recorded pre-change Redis traffic remains classical-only.
15. **When NOT to apply:** Redis runs on OpenSSL 3.0 or managed cloud cache without hybrid TLS (**front with a hybrid edge** / stunnel/Envoy sidecar, and **ask vendor**).
16. **Sources:**
    - https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/ (checked 2026-12-26, `official`)
    - `lab/ubuntu-26.04/redis.log` (checked 2026-12-26, `lab-measured`)

---

### 4.4 `kafka-tls-hybrid` — Apache Kafka

1. **Recipe ID:** `kafka-tls-hybrid`
2. **Prerequisites & exact minimum versions:** Kafka brokers/Java clients depend on the **JDK** (**JDK 27 JEP 527**, or verified JDK 25 Oct 2026 update — see `java-kotlin-tls-pqc`). Native `librdkafka` clients depend on linked **OpenSSL ≥ 3.5.6**.
3. **Current state (before):** Brokers run JDK 17/21 (classical TLS only — even `21.0.13` lacks hybrid TLS group), OR `ssl.enabled.protocols=TLSv1.2`.
4. **Target state (after):** Brokers on JDK 27 (or verified JDK 25 update), `ssl.enabled.protocols=TLSv1.3,TLSv1.2` across inter-broker and client listeners; hybrid-capable clients/mesh sidecars.
5. **Detecting rule IDs:** `JV-TLS-GROUPS-OFF`, `JV-TLS-MAX12`, `CFG-JAVASEC`, `NET-TLS-*`.
6. **Step-by-step migration procedure:**
   1. Inventory broker JVM versions, client libraries (`kafka-clients` vs `librdkafka` vs Sarama/franz-go), and inter-broker TLS settings.
   2. Upgrade one broker in staging to JDK 27 and probe listener with `T1`/`T2`.
   3. Ensure `ssl.enabled.protocols=TLSv1.3,TLSv1.2` in `server.properties` (and remove restrictive `jdk.tls.namedGroups`).
   4. For JDK 17/21 fleets that cannot upgrade yet: **front with a hybrid edge** (Envoy/mTLS proxy) or **wait and monitor** JDK 17/21 2027 backports.
7. **Concrete example patch:**
   ```diff
   --- a/config/server.properties
   +++ b/config/server.properties
   @@ -1,2 +1,2 @@
   -ssl.enabled.protocols=TLSv1.2
   +ssl.enabled.protocols=TLSv1.3,TLSv1.2
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - Mixing JDK 17/21 brokers with JDK 27 brokers gracefully falls back to classical `X25519` — easy to miss without probing every broker!
    - Managed Kafka (MSK, Confluent Cloud, Event Hubs): **ask vendor** for broker PQC TLS ETA.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:kafka-tls-hybrid> --stage prefer
    lockshift probe --host broker1.internal:9093
    openssl s_client -connect broker1.internal:9093 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:kafka-tls-hybrid> --expect post
    lockshift probe --host broker1.internal:9093
    ```
13. **Rollback procedure:** Apply `back.patch` / roll broker image back to previous JDK and restart broker rolling-style.
14. **Non-reversible part:** Recorded pre-change Kafka stream traffic remains classical-only.
15. **When NOT to apply:** Brokers stuck on JDK 8/11/17/21 without upgrade path (**wait and monitor** 2027 LTS backport / **front with a hybrid edge**).
16. **Sources:**
    - https://openjdk.org/jeps/527 (checked 2026-12-26, `official`)
    - https://kafka.apache.org/documentation/#security_ssl (checked 2026-12-26, `official`)

---

### 4.5 `rabbitmq-tls-hybrid` — RabbitMQ

1. **Recipe ID:** `rabbitmq-tls-hybrid`
2. **Prerequisites & exact minimum versions:** RabbitMQ **4.x** (4.2+ observed in managed PQC rollouts) running on **Erlang/OTP** compiled against **OpenSSL ≥ 3.5.6** (3.6.2+ / 4.x).
3. **Current state (before):** Erlang/OTP linked to OpenSSL 3.0, OR `ssl_options.versions` pinned to `['tlsv1.2']`.
4. **Target state (after):** OpenSSL ≥ 3.5.6+, `ssl_options.versions.1 = tlsv1.3`, `ssl_options.versions.2 = tlsv1.2` across AMQPS (`5671`), MQTTS (`8883`), and HTTPS management (`15671`).
5. **Detecting rule IDs:** `CFG-OPENSSL`, `NET-TLS-*`.
6. **Step-by-step migration procedure:**
   1. Verify linked OpenSSL **and** Erlang TLS groups: `rabbitmqctl eval 'crypto:info_lib().'` and `rabbitmqctl eval 'ssl:groups().'`.
   2. Upgrade OS/base image + Erlang/OTP to OpenSSL ≥ 3.5.6.
   3. Enable `tlsv1.3` across AMQPS (`ssl_options.*`), MQTTS (`mqtt.ssl_options.*`), and management HTTPS (`management.ssl.*`) in `rabbitmq.conf` (keep `tlsv1.2` during transition).
   4. Drain/fail over queues cleanly before restarting each cluster node, then probe ports `5671`, `8883`, and `15671` with `T1`/`T2`.
7. **Concrete example patch:**
   ```diff
   --- a/etc/rabbitmq/rabbitmq.conf
   +++ b/etc/rabbitmq/rabbitmq.conf
   @@ -1,2 +1,7 @@
   -ssl_options.versions.1 = tlsv1.2
   +ssl_options.versions.1 = tlsv1.3
   +ssl_options.versions.2 = tlsv1.2
   +mqtt.ssl_options.versions.1 = tlsv1.3
   +mqtt.ssl_options.versions.2 = tlsv1.2
   +management.ssl.versions.1 = tlsv1.3
   +management.ssl.versions.2 = tlsv1.2
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - Erlang `ssl` module can have its own `eccs` / curve filtering — always confirm with a live probe rather than assuming `info_lib()` is sufficient.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:rabbitmq-tls-hybrid> --stage prefer
    lockshift probe --host rmq.internal:5671
    openssl s_client -connect rmq.internal:5671 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:rabbitmq-tls-hybrid> --expect post
    lockshift probe --host rmq.internal:5671
    ```
13. **Rollback procedure:** Apply `back.patch` and restart RabbitMQ node.
14. **Non-reversible part:** Recorded pre-change AMQP/MQTT traffic remains classical-only.
15. **When NOT to apply:** Erlang/OTP linked to OpenSSL < 3.5 (**front with a hybrid edge** or upgrade Erlang/image). Managed brokers: **ask vendor**.
16. **Sources:**
    - https://www.rabbitmq.com/docs/ssl (checked 2026-12-26, `official`)
    - https://www.cloudamqp.com/blog/ (RabbitMQ 4.2+ PQC TLS, checked 2026-12-26, `secondary`)

---

## 5. Mail

### 5.1 `postfix-tls-hybrid` — Postfix (and `tls_eecdh_auto_curves` / `DEFAULT` trap!)

1. **Recipe ID:** `postfix-tls-hybrid`
2. **Prerequisites & exact minimum versions:** Postfix **3.10+** (tested 3.10.6 on Ubuntu 26.04) or **3.11+** (updated defaults) linked against **OpenSSL ≥ 3.5.6** (or 3.6.2+ / 4.x; **3.5.0–3.5.5** hits `CVE-2026-2673` when `DEFAULT` is interpolated!).
3. **Current state (before):** Postfix **3.10.6** default negotiates classical **`x25519`** even on OpenSSL 3.5.5 (`lab-measured`!). Setting `smtpd_tls_eecdh_grade = strong`/`ultra` pins one classical curve. Postfix 3.11+ defaults to `?X25519MLKEM768:DEFAULT` (flat colon — **not** preferred if `DEFAULT` flattens tiers!).
4. **Target state (after):** Defer to OpenSSL 3.5.6+ tiered `openssl.cnf` by setting **`tls_eecdh_auto_curves =`** and **`tls_ffdhe_auto_groups =`** empty (so `openssl.cnf` controls `/` tiers!), OR set explicit `tls_eecdh_auto_curves` verified with `T2` probe. Keep opportunistic `smtpd_tls_security_level = may` on port 25 MX so legacy MTAs do not fail!
5. **Detecting rule IDs:** `CFG-POSTFIX`, `CFG-OSSL-DEFAULT-BUG`, `X-GROUPS-FLAT`, `NET-STARTTLS-*`.
6. **Step-by-step migration procedure:**
   1. Check `postconf mail_version`, OpenSSL version (`ldd /usr/lib/postfix/sbin/smtpd | grep ssl`), and Debian/Ubuntu **chroot** flag in `/etc/postfix/master.cf` (if `smtpd` runs chrooted in `/var/spool/postfix`, set `tls_config_file` + `tls_config_name` explicitly or keep the chroot `/etc/ssl/openssl.cnf` copy in sync!).
   2. Ensure `openssl.cnf` uses strict tiered `/` syntax (`openssl-conf-hybrid`).
   3. In `main.cf`, clear `tls_eecdh_auto_curves =` and `tls_ffdhe_auto_groups =` **for inbound `smtpd`** (or explicitly configure a verified list — test with `T2_star` on loopback!). **Outbound caution (`OP-12`):** clearing `tls_eecdh_auto_curves` globally also affects outbound `smtp`! Keep outbound `smtp` conservative (via `smtp_tls_policy_maps` or `master.cf -o` override) until WAN drops on > 1,400 B ClientHellos are ruled out.
   4. Run **`postfix check`** before `postfix reload`, then monitor `/var/log/mail.log` for `Anonymous TLS connection established` vs `SSL_accept error` and plaintext fallback.
7. **Concrete example patch:**
   ```diff
   --- a/etc/postfix/main.cf
   +++ b/etc/postfix/main.cf
   @@ -1,3 +1,5 @@
    smtpd_tls_security_level = may
   -smtpd_tls_eecdh_grade = strong
   +# Defer group selection to OpenSSL 3.5.6+ tiered openssl.cnf:
   +tls_eecdh_auto_curves =
   +tls_ffdhe_auto_groups =
   +smtpd_tls_loglevel = 1
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms (`lab-measured`, `lab/logs/postfix-3.10.6.log`, 2026-12-26):**
    - Postfix 3.10.6 default negotiates `key-exchange x25519` and refuses hybrid-only clients with `SSL_accept error ... no suitable key share`.
    - Clearing `tls_eecdh_auto_curves =` and `tls_ffdhe_auto_groups =` negotiated `key-exchange X25519MLKEM768` with a default client. **Lab gap (`OP-12`):** `postfix-3.10.6.log` did **not** test `T2_star` HRR preference — `T2_star` behavior with empty `tls_eecdh_auto_curves` is *not yet measured in lab*.
    - On Postfix 3.11+ with OpenSSL 3.5.0–3.5.5, `?X25519MLKEM768:DEFAULT` hits `CVE-2026-2673` (flat preference!).
    - Oversized outbound `ClientHello` to strict firewalls on port 25 can trigger **opportunistic plaintext downgrade**.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:postfix-tls-hybrid> --stage prefer --config /etc/postfix/main.cf
    sudo postfix check
    openssl s_client -starttls smtp -connect 127.0.0.1:25 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:postfix-tls-hybrid> --expect post
    lockshift probe --host mx.example.com:25 --starttls smtp
    grep 'TLS connection established' /var/log/mail.log | tail -n 10
    ```
13. **Rollback procedure:** Apply `back.patch` and run `postfix reload`.
14. **Non-reversible part:** Recorded pre-change SMTP transit traffic remains classical-only (and email content is often stored in plaintext on intermediate relays unless end-to-end encrypted!).
15. **When NOT to apply:** Postfix links OpenSSL < 3.5.0, or outbound mail relay reaches strict middleboxes that silently drop > 1,400 B ClientHello (limit client side while keeping server side hybrid!).
16. **Sources:**
    - https://www.postfix.org/postconf.5.html#tls_eecdh_auto_curves (checked 2026-12-26, `official`)
    - `lab/logs/postfix-3.10.6.log`, `lab/ubuntu-26.04/mail.sh` (checked 2026-12-26, `lab-measured`)

---

### 5.2 `mail-starttls-dovecot` — STARTTLS & Dovecot (IMAP/POP3)

1. **Recipe ID:** `mail-starttls-dovecot`
2. **Prerequisites & exact minimum versions:** Dovecot **2.4+** (note config syntax changes from 2.3 — e.g. `ssl_server_cert_file`!) linked against **OpenSSL ≥ 3.5.6** (or 3.6.2+ / 4.x).
3. **Current state (before):** `ssl_curve_list` pinned to classical curves, or `ssl_min_protocol` < TLSv1.2, or running on OpenSSL 3.0.
4. **Target state (after):** `ssl_min_protocol = TLSv1.2`, empty `ssl_curve_list` (inherits OpenSSL 3.5.6+ tiered default) or explicit strict tiered `X25519MLKEM768/X25519:secp384r1` (no `?`/`*`), plus implicit TLS ports (`993`/`995`) preferred over STARTTLS (`143`/`110`).
5. **Detecting rule IDs:** `CFG-DOVECOT`, `NET-STARTTLS-*`, `NET-CLEARTEXT`.
6. **Step-by-step migration procedure:**
   1. Verify Dovecot version (`dovecot --version`) and OpenSSL version.
   2. Apply `openssl-conf-hybrid` with tiered `/` syntax.
   3. Update `ssl_curve_list` (remove classical-only pin) and enforce implicit TLS where clients support it.
   4. Check config with `doveconf -n` and reload Dovecot.
7. **Concrete example patch:**
   ```diff
   --- a/etc/dovecot/conf.d/10-ssl.conf
   +++ b/etc/dovecot/conf.d/10-ssl.conf
   @@ -1,3 +1,3 @@
    ssl_min_protocol = TLSv1.2
   -ssl_curve_list = X25519:prime256v1
   +# Strict tiered '/' (no '?'/'*') or leave empty to inherit OpenSSL 3.5.6+ default
   +ssl_curve_list = X25519MLKEM768/X25519:secp384r1:prime256v1
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - Legacy mail clients using STARTTLS on `143`/`110` or TLS 1.2 stay classical.
    - Misspelt curve name in `ssl_curve_list` breaks TLS listener startup.
    - **Protocol note:** STARTTLS on opportunistic channels is vulnerable to active stripping attacks unless enforced with MTA-STS / DANE / implicit TLS.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:mail-starttls-dovecot> --stage prefer --config /etc/dovecot/conf.d/10-ssl.conf
    doveconf -n | grep -iE 'ssl_(curve|min_protocol)'
    openssl s_client -starttls imap -connect 127.0.0.1:143 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:mail-starttls-dovecot> --expect post
    lockshift probe --host mail.example.com:993
    ```
13. **Rollback procedure:** Apply `back.patch`, verify `doveconf -n`, reload Dovecot.
14. **Non-reversible part:** Recorded pre-change IMAP/POP3 sessions remain classical-only.
15. **When NOT to apply:** Dovecot linked to OpenSSL < 3.5.0 (**front with a hybrid edge** e.g. HAProxy/nginx stream proxy).
16. **Sources:**
    - https://doc.dovecot.org/main/core/config/ssl.html (checked 2026-12-26, `official`)
    - `spec/06-detection.md §7` (checked 2026-12-26, `official`)

---

### 5.3 `mail-smime-pqc` — S/MIME (CMS)

1. **Recipe ID:** `mail-smime-pqc`
2. **Prerequisites & exact minimum versions:** Depends on mail client support for CMS KEMRecipientInfo (`RFC 9629`), CMS ML-KEM (`RFC 9936`, finalized `2026`), and composite ML-DSA (`RFC 10082`, finalized `2026-11`). Most mainstream MUAs (Outlook, Apple Mail, Thunderbird) **do not yet interoperably send/verify PQC S/MIME** as of 2026-12-26.
3. **Current state (before):** RSA-2048/4096 or P-256 S/MIME certificates for signing and encryption.
4. **Target state (after):** **Honest outcome: `wait and monitor` + `ask vendor`.** Stopgap today: move P-256 S/MIME keys to P-384 / RSA-3072 (before Feb/Mar 2027 P-256 CA distrust dates if publicly rooted) and transport sensitive attachments via hybrid-encrypted `age -pq` / portal instead of S/MIME encryption.
5. **Detecting rule IDs:** `CERT-KEY`, `CERT-P256-CA`, `CS-CMS-SIG`, `CS-CMS-ENC`, `SH-SIGN`.
6. **Step-by-step migration procedure:**
   1. Inventory S/MIME issuers and check if any CA key is P-256 (public root deadline!).
   2. Track vendor roadmaps for RFC 9629 / RFC 10082 support using the vendor questionnaire (`spec/11-organisation.md`).
   3. For highly confidential emails with multi-year secrecy, encrypt payload separately using `age -pq` (`data-age-pq`) rather than relying on RSA-encrypted S/MIME.
7. **Concrete example patch:**
   *(No drop-in MUA patch exists today — transitional OpenSSL CMS RSA-3072 stopgap example for internal scripts only:)*
   ```diff
   --- a/scripts/gen-smime.sh
   +++ b/scripts/gen-smime.sh
   @@ -1,1 +1,1 @@
   -openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout smime.key -out smime.csr
   +openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -keyout smime.key -out smime.csr
   ```
8. **Size delta (`lab-measured` component basis):** Moving P-256 → P-384 leaf cert DER: **427 B → 490 B** (+63 B). Future ML-DSA-65 cert DER: **5,553 B** (+5,126 B) + **3,309 B** signature (`lab/results/sizes-openssl-4.1.1.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:** Sending PQ/composite S/MIME to unprepared recipients causes unreadable attachments or "untrusted/unknown algorithm" warnings.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:mail-smime-pqc> --stage prefer
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:mail-smime-pqc> --expect post
    ```
13. **Rollback procedure:** Keep previous S/MIME cert/key active alongside new cert until all recipients decrypt/verify cleanly.
14. **Non-reversible part:** Archived S/MIME emails encrypted with RSA-2048/ECDH remain decryptable retroactively once quantum computers arrive.
15. **When NOT to apply:** Never deploy pure PQ S/MIME certs to external correspondents who have not confirmed MUA support (**wait and monitor** / **ask vendor**).
16. **Sources:**
    - `spec/01-threat-model.md §5 & §8` (checked 2026-12-26, `official`)
    - `lab/results/sizes-openssl-4.1.1.txt` (checked 2026-12-26, `lab-measured`)

---

### 5.4 `mail-openpgp-pqc` — OpenPGP (RFC 9980 v6 composite vs GnuPG draft trap)

1. **Recipe ID:** `mail-openpgp-pqc`
2. **Prerequisites & exact minimum versions:** Implementations supporting **RFC 9980** (published June 2026, extending RFC 9580 v6 keys) — e.g., Sequoia PGP / supporting libraries. **Interop trap:** GnuPG uses its own Kyber packet (**algorithm ID 8**) which is **NOT** RFC 9980 (IDs **30–36**)!
3. **Current state (before):** OpenPGP v4 RSA / Ed25519 / Cv25519 keys, or GnuPG proprietary Kyber packet 8 keys.
4. **Target state (after):** Standard **RFC 9980** v6 composite keys (`ML-KEM-768 + X25519`, `ML-DSA-65 + Ed25519`) or standalone `SLH-DSA` for long-lived release signing once all counterparties support RFC 9980. For heterogeneous ecosystems: **wait and monitor** (or use `age -pq` for automated file encryption).
5. **Detecting rule IDs:** `KEY-PGP`, `GO-PGP-ENC`, `GO-PGP-SIG`, `JS-PGP-ENC`, `CI-SIGN`, `SH-KEYGEN`.
6. **Step-by-step migration procedure:**
   1. Audit existing PGP keys (`KEY-PGP` distinguishes RSA/EC, RFC 9980 IDs 30–36, and GnuPG ID 8).
   2. Confirm recipient/tooling support for RFC 9980 v6 before switching encryption subkeys.
   3. Maintain classical subkeys/keys in parallel during transition; never assume GnuPG packet-8 keys interoperate with Sequoia/other RFC 9980 tools.
7. **Concrete example patch:**
   *(Tooling-dependent; example policy change for automated build pipelines migrating file encryption away from legacy PGP to `age -pq` — see `data-age-pq`.)*
   ```diff
   --- a/scripts/encrypt-artifact.sh
   +++ b/scripts/encrypt-artifact.sh
   @@ -1,1 +1,2 @@
   -gpg --encrypt --recipient ops@example.com "$FILE"
   +# Use RFC-standard / hybrid age -pq for automated transfers when recipients support it
   +age -R recipients-pq.txt -o "${FILE}.age" "$FILE"
   ```
8. **Size delta (`standard-derived` / `lab-measured` component basis):** `ML-KEM-768` ciphertext (**1,088 B**) + `X25519` (**32 B**) = **1,120 B** vs classical Cv25519 **32 B**; `ML-DSA-65` sig **3,309 B** + `Ed25519` **64 B** = **3,373 B** vs Ed25519 **64 B** (`lab/results/sizes-openssl-4.1.1.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - Older PGP clients (and tools lacking v6 / RFC 9980) reject v6 PQC keys with `unsupported packet version` / `unknown public key algorithm`.
    - GnuPG packet 8 hybrid keys fail to parse in strict RFC 9980 tools.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:mail-openpgp-pqc> --stage prefer
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:mail-openpgp-pqc> --expect post
    ```
13. **Rollback procedure:** Re-publish/retain v4 fallback key and switch automation back to classical recipient key until counterparties upgrade.
14. **Non-reversible part:** Historically encrypted OpenPGP archives remain quantum-vulnerable until re-encrypted.
15. **When NOT to apply:** Public mailing lists or partner ecosystems not yet supporting RFC 9980 v6 (**wait and monitor**).
16. **Sources:**
    - https://www.rfc-editor.org/rfc/rfc9980.html (checked 2026-12-26, `official` — finalized `2026-06`)
    - `spec/06-detection.md §8.1` (checked 2026-12-26, `official`)

---

## 6. VPN

### 6.1 `vpn-wireguard-psk` — WireGuard (PSK mitigation vs wait and monitor)

1. **Recipe ID:** `vpn-wireguard-psk`
2. **Prerequisites & exact minimum versions:** Any WireGuard implementation (`wg genpsk`). WireGuard protocol itself is **non-agile** and hardcoded to `X25519`.
3. **Current state (before):** WireGuard peers configured with `PrivateKey` / `PublicKey` only (no `PresharedKey`) — vulnerable to `harvest-now-decrypt-later` and `classical: warned` (Curve25519).
4. **Target state (after):** **Honest outcome: `wait and monitor` (for native WireGuard v2) + interim PSK mitigation.** Add a unique, randomly generated 256-bit `PresharedKey` **per peer pair** (rotated periodically via secure out-of-band channel or hybrid bootstrap daemon like Rosenpass — note: third-party tools must be independently reviewed!). **Never** mark PSK-protected WireGuard as fully `pqc`/`ok` if PSK distribution is manual or static.
5. **Detecting rule IDs:** `CFG-WG`, `CFG-WG-KEX`, `KEY-WG`.
6. **Step-by-step migration procedure:**
   1. Generate a fresh 256-bit symmetric PSK per peer pair with **atomic `0600` permissions** (no world-readable TOCTOU race!): `(umask 077 && wg genpsk > /dev/shm/peer.psk)` — **never** commit to git or paste in chat!
   2. Distribute out-of-band (or automate zero-downtime rotation via a reviewed PQ-authenticated daemon like Rosenpass).
   3. Add `PresharedKey = <value>` under `[Peer]` on **both** ends during a brief maintenance window (simultaneous edit causes a brief tunnel drop!).
   4. Reload in `bash` via `sudo wg syncconf wg0 <(sudo wg-quick strip wg0)` (on `dash`/POSIX `sh` or `systemd-networkd`/`NetworkManager`, write stripped config to a `0600` temp file instead of `<(...)`).
   5. Rotate PSK on schedule (e.g., quarterly or automated via Rosenpass).
7. **Concrete example patch:**
   ```diff
   --- a/etc/wireguard/wg0.conf
   +++ b/etc/wireguard/wg0.conf
   @@ -5,4 +5,5 @@
    [Peer]
    PublicKey = <peer-public-key>
    AllowedIPs = 10.10.0.2/32
   +# Per-peer 256-bit PSK mitigates HNDL only if generated & shared securely
   +PresharedKey = <redacted-from-wg-genpsk>
   ```
8. **Size delta (`standard-derived`):** **0 B** on the wire (WireGuard Noise handshake mixes the 32-byte PSK into the existing symmetric key schedule; `wg0.conf` adds ~59 B per peer).
9. **Measured speed delta:** **~0%** (pure symmetric mixing; *not yet measured in lab — run `lockshift rehearse --speed`*).
10. **Known breakages & observable symptoms:**
    - Mismatched or one-sided `PresharedKey` silently drops all handshakes (`latest handshake` stops updating; zero error message in client!).
    - Reusing one PSK across all peers defeats per-peer isolation.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:vpn-wireguard-psk> --stage prefer --config /etc/wireguard/wg0.conf
    # Verify both peers share identical PSK fingerprint without printing the key
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:vpn-wireguard-psk> --expect post
    # Disable shell tracing & never emit raw PSK bytes; print only PRESENT/MISSING per peer:
    set +x; sudo wg show wg0 dump | awk 'NR>1 {print $1, ($3=="(none)"?"MISSING":"PRESENT")}'
    ```
13. **Rollback procedure:** Remove `PresharedKey` line on both peers and run `wg syncconf`.
14. **Non-reversible part:** Past WireGuard traffic recorded before PSK activation remains exposed to future quantum decryption. Also if the PSK itself was shared over a quantum-vulnerable channel (e.g., classical SSH/email), the PSK offers **no** quantum protection!
15. **When NOT to apply:** Unmanaged consumer mesh where you cannot rotate PSKs securely — **ask vendor** / migrate high-sensitivity tunnels to `vpn-ipsec-strongswan` (RFC 9370).
16. **Sources:**
    - https://www.wireguard.com/protocol/ (checked 2026-12-26, `official`)
    - `spec/06-detection.md §7` (checked 2026-12-26, `official`)

---

### 6.2 `vpn-ipsec-strongswan` — IPsec / IKEv2 (`strongSwan`)

1. **Recipe ID:** `vpn-ipsec-strongswan`
2. **Prerequisites & exact minimum versions:** strongSwan **≥ 6.0.0** (tested 6.0.4 on Ubuntu 26.04; **≥ 6.0.2** includes supported PQ methods by default) supporting **RFC 9370** (multiple key exchanges) and **RFC 9242** (`IKE_INTERMEDIATE`), plus a crypto plugin providing ML-KEM (`openssl` 3.5+, `ml`, `botan`, or `wolfssl`).
3. **Current state (before):** `swanctl.conf` / `ipsec.conf` uses classical `proposals = aes256gcm16-prfsha256-x25519` (or weak `modp1024`).
4. **Target state (after):** Hybrid IKEv2 proposal `aes256gcm16-prfsha256-x25519-ke1_mlkem768` **AND** matching hybrid PFS on CHILD_SA `esp_proposals = aes256gcm16-x25519-ke1_mlkem768` (**no PRF inside `esp_proposals`!**). For **CNSA 2.0 / 10+ year secrecy:** `proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024` and `esp_proposals = aes256gcm16-ecp384-ke1_mlkem1024` (`prfsha384`, never `prfsha256`!). Optionally add a `ke1_none` fallback proposal during Stage 2 for non-RFC-9370 peers, or RFC 8784 `ppk`.
5. **Detecting rule IDs:** `CFG-STRONGSWAN`.
6. **Step-by-step migration procedure:**
   1. Run `swanctl --list-algs` on **both** peers to verify `ML_KEM_768` (and `ML_KEM_1024` if needed) is loaded.
   2. Enable IKEv2 fragmentation (`fragmentation = yes`, tune `charon.fragment_size` e.g. `1280` for NAT-T / PPPoE / IPv6 paths!) because `IKE_INTERMEDIATE` carries ML-KEM shares > 1,500 B MTU.
   3. Update **both** `proposals` (with `prfsha256`/`prfsha384`) **and** `esp_proposals` (**without** PRF, **with** `-ke1_mlkem768`/`-ke1_mlkem1024`!). Append `,aes256gcm16-prfsha256-x25519` (or `ke1_none`) during Stage 2 if legacy peers must stay connected.
   4. Reload via `swanctl --load-conns` and cycle the SA (`swanctl --terminate --ike site-to-site && swanctl --initiate --child net` — `--load-conns` alone does **not** rekey existing SAs!), then verify with `swanctl --list-sas`.
7. **Concrete example patch:**
   ```diff
   --- a/etc/swanctl/swanctl.conf
   +++ b/etc/swanctl/swanctl.conf
   @@ -2,6 +2,7 @@
        site-to-site {
            version = 2
   -        proposals = aes256gcm16-prfsha256-x25519
   +        fragmentation = yes
   +        # Stage 2 transitional fallback adds ke1_none; drop fallback in Stage 4:
   +        proposals = aes256gcm16-prfsha256-x25519-ke1_mlkem768,aes256gcm16-prfsha256-x25519
            children {
                net {
   -                esp_proposals = aes256gcm16-x25519
   +                # NO prfsha* in esp_proposals (IKE-only)! Include ke1_mlkem768 for hybrid CHILD_SA rekeys:
   +                esp_proposals = aes256gcm16-x25519-ke1_mlkem768
   ```
8. **Size delta (`standard-derived`):** `IKE_INTERMEDIATE` adds **1,184 B** (ML-KEM-768 pub) + **1,088 B** (ciphertext) over UDP — exceeds typical 1,280–1,500 B IPv6/IPv4 MTU without IKEv2 fragmentation!
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - **Critical CHILD_SA rekey downgrade (`CR-01`):** omitting `ke1_mlkem768` from `esp_proposals` silently reverts every hourly CHILD_SA rekey to classical X25519-only PFS! Putting `prfsha256` inside `esp_proposals` is invalid syntax in strongSwan.
    - UDP firewalls dropping fragmented IKE packets stall at `IKE_INTERMEDIATE`! Enable `fragmentation = yes` (RFC 7383) and test across the real WAN path.
    - Peer without RFC 9370 returns `NO_PROPOSAL_CHOSEN` unless fallback proposal exists.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:vpn-ipsec-strongswan> --stage prefer --config /etc/swanctl/swanctl.conf
    swanctl --list-algs | grep -i ml_kem
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:vpn-ipsec-strongswan> --expect post
    swanctl --list-sas | grep -iE 'ML_KEM|ke1'
    ```
13. **Rollback procedure:** Apply `back.patch`, run `sudo swanctl --load-conns`, and force SA rebuild: `sudo swanctl --terminate --ike site-to-site && sudo swanctl --initiate --child net`.
14. **Non-reversible part:** Recorded pre-change IPsec traffic remains classical-only.
15. **When NOT to apply:** Hardware VPN gateway (Cisco/Fortinet/Palo Alto/AWS Site-to-Site) lacking RFC 9370 support — **ask vendor** (and consider RFC 8784 PPK interim mitigation if supported).
16. **Sources:**
    - https://docs.strongswan.org/docs/latest/config/IKEv2CipherSuites.html (checked 2026-12-26, `official`)
    - https://www.rfc-editor.org/rfc/rfc9370.html (checked 2026-12-26, `official`)

---

### 6.3 `vpn-openvpn-hybrid` — OpenVPN

1. **Recipe ID:** `vpn-openvpn-hybrid`
2. **Prerequisites & exact minimum versions:** OpenVPN **≥ 2.7.0** (present in Ubuntu 26.04 lab) linked against **OpenSSL ≥ 3.5.6** (or 3.6.2+ / 4.x).
3. **Current state (before):** OpenVPN 2.5/2.6 or OpenSSL 3.0, OR `ecdh-curve` / `dh` pins classical parameters, OR `tls-version-min 1.2` without hybrid groups.
4. **Target state (after):** OpenVPN 2.7+ with OpenSSL ≥ 3.5.6, `tls-version-min 1.2`, and either **unset `tls-groups`** (inherits OpenSSL 3.5.6+ tiered default!) or explicit `tls-groups X25519MLKEM768:X25519:secp384r1:prime256v1` (*note: OpenVPN 2.7 docs specify colon-separated syntax; OpenSSL `/` / `?` parsing in OpenVPN is `unverified` — test via `openvpn --show-groups` & live `T2` probe!*). Keep `tls-crypt-v2` static control-channel key (symmetric 256-bit) enabled.
5. **Detecting rule IDs:** `CFG-OPENVPN`, `KEY-PEM-*`.
6. **Step-by-step migration procedure:**
   1. Verify OpenVPN and linked OpenSSL versions (`openvpn --version`).
   2. Check `tls-groups` support on both server and client builds (older desktop/mobile clients stay classical).
   3. Update `server.conf` (remove classical-only `ecdh-curve` / weak `dh`, configure `tls-groups` or leave unset for OpenSSL 3.5.6+ default). Note restarting `openvpn-server` drops active VPN tunnels!
   4. Test over UDP and TCP (`proto udp` handles fragmented TLS control packets via OpenVPN reliability layer, though check MTU!).
7. **Concrete example patch:**
   ```diff
   --- a/etc/openvpn/server.conf
   +++ b/etc/openvpn/server.conf
   @@ -1,3 +1,4 @@
    tls-version-min 1.2
   -ecdh-curve prime256v1
   +# OpenVPN 2.7 + OpenSSL >= 3.5.6 (colon-separated per docs; test '/' HRR support on target build!):
   +tls-groups X25519MLKEM768:X25519:secp384r1:prime256v1
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello over OpenVPN control channel (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - Older OpenVPN clients fail or fall back depending on whether classical groups remain in `tls-groups`.
    - Commercial VPN appliances / mobile apps lagging behind OpenSSL 3.5 remain classical.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:vpn-openvpn-hybrid> --stage prefer --config /etc/openvpn/server.conf
    openvpn --show-groups | grep -i mlkem
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:vpn-openvpn-hybrid> --expect post
    ```
13. **Rollback procedure:** Apply `back.patch` and restart `openvpn-server`.
14. **Non-reversible part:** Recorded pre-change VPN sessions remain classical-only.
15. **When NOT to apply:** OpenVPN linked to OpenSSL < 3.5.0 (**ask vendor** / upgrade OS or migrate to strongSwan RFC 9370).
16. **Sources:**
    - https://openvpn.net/community-resources/reference-manual-for-openvpn-2-7/ (checked 2026-12-26, `official` — verify exact `tls-groups` directive name on your 2.7 build with `openvpn --help`)

---

## 7. Data at rest

> **Global honesty note for all data-at-rest recipes:** Migrating encryption keys **protects only newly written or freshly re-encrypted copies**. Any ciphertext previously stolen, backed up, or transmitted over a classical key-wrapping channel **cannot be retroactively protected** — assume old copies remain exposed to future quantum decryption. Symmetric encryption (`AES-128/256-GCM`, `ChaCha20-Poly1305`) is **not** a quantum finding (Grover does not break it in practice; `spec/01-threat-model.md §2`).

### 7.1 `data-envelope-rewrap` — Envelope encryption & re-wrapping RSA-OAEP DEKs

1. **Recipe ID:** `data-envelope-rewrap`
2. **Prerequisites & exact minimum versions:** Target library supporting hybrid KEM / HPKE (e.g., Go ≥ 1.27 `crypto/hpke`, Python `cryptography` ≥ 47, OpenSSL ≥ 3.5.6) **or** symmetric AES-256 key-wrapping inside a KMS/HSM (`AES-KW` / `AES-GCM-SIV`).
3. **Current state (before):** Data Encryption Keys (DEKs, e.g., AES-256 keys) are wrapped with `RSA-OAEP-256` / `RSA1_5` / `ECDH-ES` and stored in DB columns (`BINARY(256)` = exact RSA-2048 hint!).
4. **Target state (after):** Dual-read / write-new envelope format (`v1` classical, `v2` hybrid `MLKEM768X25519` or symmetric KMS `SYMMETRIC_DEFAULT` AES-256-GCM wrap), followed by a background re-wrap job that reads `v1`, unwraps the DEK in memory, re-wraps under `v2`, and leaves the bulk ciphertext untouched!
5. **Detecting rule IDs:** `GO-RSA-ENC`, `GO-RSA-DEC`, `PY-RSA-ENC`, `JS-RSA-ENC`, `JV-RSA-ENC`, `CS-RSA-ENC`, `C-RSA-ENC`, `RS-RSA-ENC`, `PHP-RSA-ENC`, `RB-RSA-ENC`, `SQL-WRAPPED`.
6. **Step-by-step migration procedure:**
   1. Audit `UNIQUE`/B-tree indexes and `CHECK` constraints on `wrapped_dek` first.
   2. Add **nullable additive** columns (`wrapped_dek_v2`, `wrap_alg` with **no** fabricated `'rsa-oaep-256'` default!) — do **not** alter `wrapped_dek` in place (avoids `ACCESS EXCLUSIVE` locks and full-table rewrites; aligned with `spec/10-patch-apply-rollback.md §5.2`).
   3. Deploy **dual-read** across all consumers (`wrapped_dek_v2` first, fallback to `wrapped_dek`), then switch writers to `v2`.
   4. Run an idempotent batched background job to re-wrap legacy rows into `wrapped_dek_v2` (leaving bulk ciphertexts untouched!).
   5. Verify `COUNT(*) WHERE wrapped_dek_v2 IS NULL == 0` across live tables before retiring the old column in a later cleanup step.
7. **Concrete example patch (additive widen-before-write — PostgreSQL & MySQL variants shown separately!):**
   ```diff
   --- a/migrations/0042_add_wrapped_dek_v2_pg.sql
   +++ b/migrations/0042_add_wrapped_dek_v2_pg.sql
   @@ -0,0 +1,6 @@
   +-- PostgreSQL (up — non-blocking additive columns; no fabricated legacy default!):
   +ALTER TABLE encrypted_records
   +    ADD COLUMN IF NOT EXISTS wrapped_dek_v2 BYTEA,
   +    ADD COLUMN IF NOT EXISTS wrap_alg VARCHAR(64) DEFAULT 'unknown-legacy',
   +    ADD COLUMN IF NOT EXISTS wrap_kid VARCHAR(64);
   +-- MySQL equivalent: ADD COLUMN wrapped_dek_v2 VARBINARY(2048) NULL, ...
   +-- Paired rollback (down — ONLY after stopping v2 writers & draining/rewrapping v2 rows!):
   +-- ALTER TABLE encrypted_records DROP COLUMN IF EXISTS wrapped_dek_v2, DROP COLUMN IF EXISTS wrap_alg, DROP COLUMN IF EXISTS wrap_kid;
   ```
8. **Size delta (`lab-measured` component basis):**
   - `RSA-2048` wrapped DEK: **256 B**.
   - `MLKEM768X25519` HPKE `enc` (**1,120 B**) + AES-GCM wrapped 32 B DEK (48 B) = **1,168 B** (+**912 B** per row).
   - Symmetric AES-256 KMS wrap: typically ~**100–200 B** (provider-specific; no asymmetric lattice overhead!).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - Forgetting to widen `BINARY(256)` / `VARCHAR(512)` truncates hybrid wrapped DEKs and causes permanent decryption failure!
    - Older replicas/workers lacking `v2` reader crash when consuming newly wrapped records.
    - Re-wrapping **without** keeping old backups re-encrypted leaves stolen historic snapshots exposed.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:data-envelope-rewrap> --stage prefer
    # Test dual-read of both v1 and v2 rows in staging before bulk re-wrap
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:data-envelope-rewrap> --expect post
    # DB check: SELECT wrap_alg, COUNT(*) FROM encrypted_records GROUP BY wrap_alg;
    ```
13. **Rollback procedure:** Switch writer config back to `v1` while keeping `v2` reader deployed. Do **not** shrink the DB column while any `v2` rows exist.
14. **Non-reversible part:** Any `v1` RSA-OAEP wrapped DEK that was copied/exfiltrated/backed up before re-wrapping **cannot** be retroactively protected — re-wrapping stops exposure only for *future* captures (and note: if bulk data itself must change key, re-encrypt the data too, not just the DEK!).
15. **When NOT to apply:** External systems or immutable write-once storage holding old envelopes you cannot rewrite (document as accepted residual risk with retention expiry date).
16. **Sources:**
    - https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf (checked 2026-12-26, `official`)
    - `lab/results/sizes-openssl-4.1.1.txt` (checked 2026-12-26, `lab-measured`)

---

### 7.2 `data-kms-pqc` — Cloud KMS & Vault (AWS KMS, GCP Cloud KMS, Azure Key Vault, HashiCorp Vault)

1. **Recipe ID:** `data-kms-pqc`
2. **Prerequisites & exact minimum versions (checked 2026-12-26):**
   - **AWS KMS:** native `ML_DSA_44/65/87` (`key_usage = "SIGN_VERIFY"`) and `ML_KEM_512/768/1024` (**requires `key_usage = "ENCAPSULATE_DECAPSULATE"`** — cannot be used with `Encrypt`/`Decrypt` or S3 SSE-KMS!). **Use 768 or 1024, NEVER 512 default!** Symmetric `SYMMETRIC_DEFAULT` (AES-256) is already quantum-resistant.
   - **GCP Cloud KMS:** `PQ_*` algorithm variants (verify regional GA status in GCP console/docs).
   - **Azure Key Vault / Managed HSM:** **NO native `ML-KEM` or `ML-DSA` key types as of 2026-12-26** — honest outcome: **`wait and monitor` / `ask vendor`** for asymmetric PQ; use **symmetric AES-256 (`oct-HSM`)** to wrap app-generated PQ keys!
   - **HashiCorp Vault Enterprise Transit:** supports `ml-dsa` (and hybrid signature modes per Vault Enterprise version).
3. **Current state (before):** KMS keys created with `RSA_2048`/`RSA_4096`/`ECC_NIST_P256` for `ENCRYPT_DECRYPT` / `KEY_AGREEMENT` / `SIGN_VERIFY`, or missing `KeyUsage`.
4. **Target state (after):**
   - For **encryption / envelope wrapping:** prefer symmetric `AES-256` (`SYMMETRIC_DEFAULT` / `oct-HSM`) wherever both encryptor and decryptor can call KMS — simplest, smallest, zero quantum weakness! Where asymmetric public-key encapsulation is required, use `ML-KEM-768` / `ML-KEM-1024` (AWS/GCP) or app-layer hybrid HPKE wrapped by AES-256 KMS key (Azure).
   - For **signing:** migrate to `ML_DSA_65`/`ML_DSA_87` (or Vault hybrid) when verifiers support it; exit `ECC_NIST_P256` to `P-384` if classical signing must remain for now.
5. **Detecting rule IDs:** `IAC-AWS-KMS`, `IAC-GCP`, `IAC-AZURE`, `GO-KMS-GEN`, `IMP-AWS-KMS`, `IMP-VAULT`.
6. **Step-by-step migration procedure:**
   1. Run `aws kms list-keys` + `describe-key` (or Vault transit `LIST`) and import metadata via `IMP-AWS-KMS` / `IMP-VAULT`.
   2. Separate `ENCRYPT_DECRYPT` (read-later — prioritize!) from `SIGN_VERIFY` (forge-later).
   3. Provision a **new** KMS key (never destroy old key immediately!); keep old key enabled for decryption/verification during dual-read.
   4. Migrate writers to the new key alias, re-wrap stored DEKs (`data-envelope-rewrap`), and monitor KMS CloudTrail/audit logs for zero legacy calls before scheduling key retirement.
7. **Concrete example patch (AWS Terraform KMS — NEW parallel key + alias cutover, NEVER mutate `key_spec` in place!):**
   ```diff
   --- a/infra/kms.tf
   +++ b/infra/kms.tf
   @@ -1,4 +1,18 @@
    resource "aws_kms_key" "data_wrap" {
   -  customer_master_key_spec = "RSA_2048"
   -  key_usage                = "ENCRYPT_DECRYPT"
   +  key_spec  = "RSA_2048"
   +  key_usage = "ENCRYPT_DECRYPT"
   +  # Retain old key with prevent_destroy so historic ciphertexts are NEVER lost!
   +  lifecycle { prevent_destroy = true }
    }
   +
   +resource "aws_kms_key" "data_wrap_sym" {
   +  # Symmetric AES-256 wrapping avoids asymmetric quantum risk when KMS is online
   +  key_spec            = "SYMMETRIC_DEFAULT"
   +  key_usage           = "ENCRYPT_DECRYPT"
   +  enable_key_rotation = true
   +  lifecycle { prevent_destroy = true }
   +}
   +
   +resource "aws_kms_alias" "data_wrap_active" {
   +  name          = "alias/data-wrap-active"
   +  target_key_id = aws_kms_key.data_wrap_sym.key_id
   +}
   ```
   *(For asymmetric `ML_KEM_768`/`ML_KEM_1024` in AWS KMS, set `key_usage = "ENCAPSULATE_DECAPSULATE"`.)*
8. **Size delta (`standard-derived` / `lab-measured`):** `SYMMETRIC_DEFAULT` ciphertext is smaller than `RSA-2048` OAEP (256 B); AWS `ML_DSA_65` signatures are **3,309 B** (+3,238 B vs P-256 **71 B**; `lab/results/sizes-openssl-4.1.1.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — cloud API RTT dominates primitive latency; run `lockshift rehearse --speed` against staging KMS.*
10. **Known breakages & observable symptoms:**
    - Deleting or disabling an old KMS key while backups/rows still reference its ARN causes **permanent data loss**.
    - Azure Key Vault Terraform rejects unknown `ML-DSA`/`ML-KEM` `key_type` values.
    - KMS key policy mismatches block the new alias.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:data-kms-pqc> --stage prefer
    terraform plan -target=aws_kms_key.data_wrap
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:data-kms-pqc> --expect post
    aws kms describe-key --key-id alias/data-wrap --query 'KeyMetadata.[KeySpec,KeyUsage,KeyState]'
    ```
13. **Rollback procedure:** Point alias back to the previous KMS key ARN (kept enabled for decryption/verify!).
14. **Non-reversible part:** **KMS key deletion (`PendingDeletion` → deleted) permanently destroys all data wrapped only by that key.** Recorded/backed-up ciphertexts wrapped under the old RSA key remain exposed retroactively.
15. **When NOT to apply:** Azure Key Vault / Managed HSM expecting native asymmetric PQC key types (**wait and monitor** / **ask vendor**; use `oct-HSM` AES-256 wrap). Never use `ML_KEM_512` as default.
16. **Sources:**
    - https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-concepts.html (checked 2026-12-26, `official`)
    - https://developer.hashicorp.com/vault/docs/secrets/transit (checked 2026-12-26, `official`)
    - https://cloud.google.com/kms/docs (checked 2026-12-26, `official`)
    - https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys (checked 2026-12-26, `secondary` for PQC gap)

---

### 7.3 `data-age-pq` — `age` file encryption (`-pq` hybrid `mlkem768x25519`)

1. **Recipe ID:** `data-age-pq`
2. **Prerequisites & exact minimum versions:** `age` **≥ 1.3.0** (`age-keygen -pq` opt-in hybrid `mlkem768x25519` + `age-inspect`); `age 1.4.0` is available (*whether `1.4.0` switches `age-keygen` to hybrid by default is `unverified` — check release notes or pass `-pq` explicitly!*). (`filippo.io/age` library ≥ 1.3.1 for Go callers.)
3. **Current state (before):** Files encrypted to classical `age1...` (`X25519`) or `ssh-rsa` recipients (`AGE-SECRET-KEY-1...`).
4. **Target state (after):** Hybrid `age1pq1...` (`mlkem768x25519` HPKE stanza, `AGE-SECRET-KEY-PQ-1...`), verified via `age-inspect`.
5. **Detecting rule IDs:** `KEY-AGE`, `GO-AGE-ENC`, `SH-KEYGEN`.
6. **Step-by-step migration procedure:**
   1. Upgrade `age` CLI on **all** decrypting machines/backup recovery hosts to **≥ 1.3.0** (1.4.0+ preferred) **first**!
   2. Generate hybrid identity with atomic `0600` permissions: `(umask 077 && age-keygen -pq -o identity-pq.txt)` (store offline backup safely!).
   3. During transition, encrypt via `-R recipients.txt` containing **both** `age1...` (classical recovery) and `age1pq1...` (hybrid) recipients — drop the classical line only after recovery hosts are upgraded!
   4. Re-encrypt high-value static files/secrets and verify decryption with `age -d -i identity-pq.txt`.
   5. Keep old `identity.txt` securely until all old `.age` archives are re-encrypted or expired.
7. **Concrete example patch:**
   ```diff
   --- a/scripts/backup-encrypt.sh
   +++ b/scripts/backup-encrypt.sh
   @@ -1,2 +1,2 @@
   -age -r age1classicalexample... -o backup.tar.zst.age backup.tar.zst
   +# Hybrid mlkem768x25519 recipient (requires age >= 1.3.0 on decrypt host)
   +age -r age1pq1hybridexample... -o backup.tar.zst.age backup.tar.zst
   ```
8. **Size delta (`standard-derived`):** Classical `X25519` stanza header ~100 B; `mlkem768x25519` stanza carries **1,120 B** encapsulated key (~**1,500 B** base64-encoded header line, +~**1.4 KB** per file regardless of file size!).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.* (Bulk file encryption remains symmetric ChaCha20-Poly1305!)
10. **Known breakages & observable symptoms:**
    - `age` < 1.3.0 cannot decrypt `mlkem768x25519` files (`unknown recipient type` / stanza error).
    - Do **not** mix `age` private keys into git repos or logs (`KEY-AGE` flags them!).
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:data-age-pq> --stage prefer
    age-inspect backup.tar.zst.age | grep -i mlkem768x25519
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:data-age-pq> --expect post
    age -d -i identity-pq.txt backup.tar.zst.age | sha256sum
    ```
13. **Rollback procedure:** Re-encrypt new backups to the old `age1...` recipient while keeping `identity-pq.txt` to decrypt any files already written in hybrid format.
14. **Non-reversible part:** Old `.age` files encrypted to `age1...` (X25519) remain exposed if copied prior to re-encryption. Losing `identity-pq.txt` causes **permanent** data loss.
15. **When NOT to apply:** Recovery environments/runbooks still locked to `age` ≤ 1.2.x (upgrade recovery tooling **first**!).
16. **Sources:**
    - https://github.com/FiloSottile/age/releases (v1.3.0 / v1.4.0, checked 2026-12-26, `official`)
    - `spec/06-detection.md §8.1 & §14` (checked 2026-12-26, `official`)

---

### 7.4 `data-backups-pqc` — Backups & long-term archives

1. **Recipe ID:** `data-backups-pqc`
2. **Prerequisites & exact minimum versions:** Backup tool supporting symmetric AES-256/ChaCha20-Poly1305 (e.g., `restic`, `borg`, `kopia`) **or** client-side hybrid wrapper (`age >= 1.3.0` `-pq` / `data-age-pq`).
3. **Current state (before):** Backups encrypted with RSA-2048/X25519 asymmetric keys, sent over classical TLS to object storage, or relying only on server-side encryption (SSE) with classical KMS key wrapping.
4. **Target state (after):** Client-side encryption using **AES-256 / ChaCha20-Poly1305** (derived from high-entropy passphrase/KDF or wrapped via `age -pq` hybrid key), uploaded over hybrid TLS 1.3 (`X25519MLKEM768` / `SecP384r1MLKEM1024` for 10+ year archives).
5. **Detecting rule IDs:** `KEY-AGE`, `KEY-PGP`, `IAC-AWS-KMS`, `SQL-WRAPPED`.
6. **Step-by-step migration procedure:**
   1. Classify backups by retention lifetime (Mosca: `retention years` vs migration + horizon!).
   2. Verify **how** each backup tool protects its master key (pure symmetric passphrase/KMS AES-256 = OK; RSA/X25519 wrapper = migrate!).
   3. Switch new backup jobs to `age -pq` / symmetric AES-256 client-side encryption.
   4. For multi-year archives still needed in 10+ years, re-encrypt into a fresh hybrid-protected repository and test a **full restore** on an isolated host.
   5. Document any immutable WORM/cold archives that cannot be rewritten.
7. **Concrete example patch:**
   ```diff
   --- a/scripts/nightly-backup.sh
   +++ b/scripts/nightly-backup.sh
   @@ -1,2 +1,7 @@
   -pg_dump app | zstd | openssl smime -encrypt -aes256 -out backup.cms rsa2048.pem
   +# Fail pipeline if pg_dump or zstd crashes; write timestamped .tmp + atomic mv (never overwrite prior backup!):
   +set -euo pipefail
   +OUT="backup-$(date -u +%Y%m%dT%H%M%SZ).sql.zst.age"
   +pg_dump app | zstd | age -R /etc/backup/recipients-pq.txt -o "${OUT}.tmp"
   +test -s "${OUT}.tmp" && mv "${OUT}.tmp" "${OUT}"
   ```
8. **Size delta (`standard-derived`):** +~**1.4 KB** header overhead per archive file with `age -pq` (bulk payload size unchanged).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - Disaster-recovery bastion lacking `age >= 1.3.0` or offline copy of `identity-pq.txt` cannot restore backups during an outage!
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:data-backups-pqc> --stage prefer
    # Perform real restore drill from staging archive into isolated DB
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:data-backups-pqc> --expect post
    age-inspect backup.sql.zst.age
    ```
13. **Rollback procedure:** Revert backup script to previous format while keeping both recovery keys accessible for the full retention period.
14. **Non-reversible part:** **Previously exported or exfiltrated backups encrypted under RSA/X25519 cannot be retroactively protected.** Deleting old backups destroys recovery history.
15. **When NOT to apply:** Never switch backup encryption format without first verifying a full restore with your disaster-recovery runbook and offline key escrow!
16. **Sources:**
    - `spec/01-threat-model.md §2 & §3` (checked 2026-12-26, `official`)
    - https://github.com/FiloSottile/age/releases (checked 2026-12-26, `official`)

---

## 8. Signatures

### 8.1 `sig-packages-containers` — Packages & containers (`cosign` / Sigstore, GPG, RPM/DEB)

1. **Recipe ID:** `sig-packages-containers`
2. **Prerequisites & exact minimum versions:** Depends on ecosystem! As of 2026-12-26, mainstream **Sigstore / `cosign` keyless** signs with **ECDSA P-256** short-lived Fulcio certs anchored in Rekor transparency log; **RPM/DEB/npm/PyPI** signing ecosystems are actively migrating toward PQC/RFC 9980. Check exact version of `cosign` / `rpm` / `apt` before relying on PQ signing.
3. **Current state (before):** Container images signed with `cosign` ECDSA P-256 (keyless or long-lived key — `classical: warned`!), or packages signed with RSA/GPG v4 keys.
4. **Target state (after):** **Honest outcome: `wait and monitor` (public Sigstore/distro ecosystems) + immediate hygiene:**
   - Replace static long-lived P-256 keys with **short-lived keyless/OIDC** signing or **P-384 / RSA-3072** stopgap where supported.
   - Pin digests (`sha256:...` — Grover-safe!) in deployment manifests.
   - Anchor release transparency logs / RFC 3161 timestamps so historic signatures prove *when* they were created.
   - Where internal artifact verification is fully self-controlled, evaluate **dual-signing** (classical + `ML-DSA-65` / `SLH-DSA` detached signature verified in CI).
5. **Detecting rule IDs:** `CI-SIGN`, `CI-KEYS`, `SH-SIGN`, `KEY-COSIGN`, `KEY-PGP`.
6. **Step-by-step migration procedure:**
   1. Inventory all release workflows (`cosign sign`, `gpg --detach-sign`, `rpmsign`, `goreleaser`).
   2. Ensure all container deployments reference immutable `sha256:` image digests.
   3. Upgrade signing keys off P-256 to P-384 / RSA-3072 where supported (stopgap) and **keep** transparency log / timestamp proofs.
   4. For closed internal registries, optionally emit a sidecar detached `ML-DSA-65` signature (`openssl dgst`) verified alongside `cosign` until Sigstore ships GA PQC support.
7. **Concrete example patch** *(manual / CI-guard step — `lockshift apply` does **not** auto-edit `.github/workflows/*.yml` per `spec/10-patch-apply-rollback.md §1.2`! Pin an OpenSSL 3.5+ runner image for any `ML-DSA` step!)*:
   ```diff
   --- a/.github/workflows/release.yml
   +++ b/.github/workflows/release.yml
   @@ -10,2 +10,3 @@
        - run: cosign sign --yes ${{ env.IMAGE }}@${{ steps.build.outputs.digest }}
   +    # Requires OpenSSL >= 3.5 runner (ubuntu-24.04 ships 3.0!):
   +    # - run: openssl pkeyutl -sign -inkey "$MLDSA_KEY" -rawin -in manifest.json -out manifest.json.mldsa65.sig
   ```
8. **Size delta (`lab-measured`):** `ML-DSA-65` detached signature: **3,309 B** (+3,238 B vs P-256 **71 B**); `SLH-DSA-SHA2-128s`: **7,856 B** (`lab/results/sizes-openssl-4.1.1.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - Transparency logs (Rekor) and OCI annotation limits may reject oversized PQ signatures or certificates if enabled prematurely.
    - Downstream `cosign verify` / `apt` / `rpm` clients without PQ support reject unknown signature OIDs.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:sig-packages-containers> --stage prefer
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:sig-packages-containers> --expect post
    # Keyless cosign v2/v3 requires explicit identity & issuer flags:
    cosign verify --certificate-identity "$OIDC_ID" --certificate-oidc-issuer "$OIDC_ISSUER" "$IMAGE@$DIGEST"
    ```
13. **Rollback procedure:** Remove optional sidecar PQ signature step while keeping classical verification active; do not delete historic transparency-log entries.
14. **Non-reversible part:** Published container tags and transparency-log entries are immutable.
15. **When NOT to apply:** Public open-source packages whose consumers rely on stock `cosign`, `pip`, `npm`, `apt`, or `dnf` verification (**wait and monitor** / **ask vendor**).
16. **Sources:**
    - https://docs.sigstore.dev/ (checked 2026-12-26, `official`)
    - `lab/results/sizes-openssl-4.1.1.txt` (checked 2026-12-26, `lab-measured`)

---

### 8.2 `sig-firmware-hashbased` — Firmware & long-lived roots of trust (LMS/XMSS vs SLH-DSA)

1. **Recipe ID:** `sig-firmware-hashbased`
2. **Prerequisites & exact minimum versions:**
   - **LMS / HSS or XMSS (NIST SP 800-208):** requires **HSM / dedicated hardware with strictly monotonic, non-clonable state counter**. Approved by **CNSA 2.0** for firmware signing!
   - **SLH-DSA (FIPS 205):** **stateless** hash-based alternative (no lattice assumption; **NOT** listed in CNSA 2.0!). Supported in OpenSSL ≥ 3.5+ / .NET 10 / BouncyCastle (verify bootloader support!).
   - **ML-DSA-87 (FIPS 204):** smaller signatures than SLH-DSA, but lattice-based (pair with hash-based if hedging diversity).
3. **Current state (before):** Firmware / Secure Boot / hardware root of trust verifies RSA-2048 or ECDSA P-256 signatures embedded in ROM/flash for 10–20 year device lifetimes (highest `forge-later` priority!).
4. **Target state (after):** Embed a **hash-based** (LMS/XMSS with HSM state discipline, or SLH-DSA where profile allows) **plus/or** dual-key root verification table in new hardware revisions **now**, because already-shipped immutable ROM cannot be upgraded later!
5. **Detecting rule IDs:** `CERT-KEY` (with `codeSigning` EKU), `SH-SIGN`, `CI-SIGN`, `C-SIG`, `C-VER`.
6. **Step-by-step migration procedure:**
   1. Classify device lifetime (Mosca: `15 years > migration + horizon` → urgent forge-later!).
   2. **Decide stateful vs stateless:**
      - If using **LMS/XMSS**: **MUST** run inside a FIPS-validated HSM enforcing monotonic state persistence. **NEVER** store an LMS/XMSS private key in a VM snapshot, git repo, S3 backup, or multi-region replicated file (reusing a one-time signature index **catastrophically leaks the private key!**).
      - If you lack HSM state discipline (or want stateless software CI signing): prefer **SLH-DSA** (larger signature, zero state hazard!).
   3. Size-check bootloader flash, OTA header, and RAM verification buffers.
   4. Burn **both** old classical root and new PQ root (dual-verify) in next hardware revision; sign firmware images with both during fleet transition.
7. **Concrete example patch (boot manifest / verification policy concept):**
   ```diff
   --- a/firmware/signing-policy.yaml
   +++ b/firmware/signing-policy.yaml
   @@ -1,3 +1,5 @@
    root_keys:
   -  - { alg: "ECDSA-P256", slot: 0 }
   +  # Keep slot 0 intact so already-shipped hardware ROMs never break!
   +  - { alg: "ECDSA-P256", slot: 0, legacy: true }
   +  - { alg: "ECDSA-P384", slot: 1, transitional: true }
   +  # Size HSS multi-tree to avoid exhausting 2^10=1,024 sigs (e.g. 2-level H10/H10 = 1,048,576 sigs) + alert on leaf depletion:
   +  - { alg: "HSS-LMS-SHA256-M32-H10/H10-W4", slot: 2, state_storage: "hsm-monotonic-only" }
   ```
8. **Size delta (`lab-measured` OpenSSL 4.1.1 sizes for SLH-DSA & ML-DSA; `standard-derived` RFC 8554 / SP 800-208 for LMS):**
   - `SLH-DSA-SHA2-128s`: pub **50 B** (SPKI DER), sig **7,856 B** (+**7,785 B** vs P-256 **71 B**).
   - `SLH-DSA-SHA2-192s`: pub **66 B**, sig **16,224 B**.
   - `SLH-DSA-SHA2-256s`: pub **82 B**, sig **29,792 B**.
   - `ML-DSA-87`: pub **2,614 B**, sig **4,627 B**.
   - `LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W4` (`n=m=32, p=67, h=10`, RFC 8554 §3 & §5.4): public key **56 B**, LMS signature **2,508 B** (1-level HSS wrapper adds 4 B `L` → **2,512 B**; 2-level HSS `H10/H10` ≈ **5.1 KB**).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.* (Note: SLH-DSA-**s** variants are small-sig / slower-sign; **f** variants are faster-sign / much larger-sig — e.g. `128f` = 17,088 B!)
10. **Known breakages & observable symptoms:**
    - **Catastrophic LMS/XMSS state reuse:** restoring a VM/file backup or cloning a signing key reuses a leaf index → **forges arbitrary firmware**!
    - Bootloader flash/stack overflow from 8–50 KB SLH-DSA signatures.
    - Exhausting LMS tree leaves (`2^h` signatures) permanently bricks further signing under that root — size `h` or use HSS multi-tree!
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:sig-firmware-hashbased> --stage prefer
    # Verify bootloader slot size, RAM stack, and dual-verify OTA rollback in HIL lab
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:sig-firmware-hashbased> --expect post
    # Confirm HSM-enforced monotonic state counter (for LMS/XMSS) in evidence log
    ```
13. **Rollback procedure:** Bootloader retains slot 0 classical verification during field trial; disable slot 1 only via signed policy update before shipping irreversible fuses.
14. **Non-reversible part:** **Hardware OTP/eFuse root hashes are permanent.** **LMS/XMSS leaf-index reuse permanently compromises the root key.**
15. **When NOT to apply:** Never deploy LMS/XMSS in software without strictly monotonic hardware state enforcement. Never place `SLH-DSA` in a strict **CNSA 2.0** profile without checking CNSA's LMS/XMSS mandate (**ask vendor** for HSM SP 800-208 support).
16. **Sources:**
    - https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf (checked 2026-12-26, `official`)
    - https://csrc.nist.gov/pubs/fips/205/final (checked 2026-12-26, `official`)
    - `lab/results/sizes-openssl-4.1.1.txt` (checked 2026-12-26, `lab-measured`)

---

### 8.3 `sig-documents-ltv` — Documents & long-term validation (PAdES / CAdES / XAdES + RFC 3161)

1. **Recipe ID:** `sig-documents-ltv`
2. **Prerequisites & exact minimum versions:** ETSI/ISO document signing profiles (PAdES, CAdES, XAdES) adopting PQC / composite CMS (RFC 10082) + **RFC 3161 trusted timestamps (TSA)**. Most PDF viewers (Acrobat, Preview, LibreOffice) and qualified trust service providers (eIDAS / Kamu SM / etc.) **do not yet verify PQ PDF signatures interoperably** as of 2026-12-26.
3. **Current state (before):** Documents signed with RSA-2048 or ECDSA P-256 without embedded long-term validation (LTV) evidence or timestamps.
4. **Target state (after):** **Honest outcome: `wait and monitor` + `ask vendor` (for native PQ PAdES/CAdES/XAdES).** Immediate action that **works today**:
   - Move signing keys off P-256 to **P-384 / RSA-3072** stopgap.
   - Embed **full LTV evidence** (certs, CRL/OCSP responses) + **RFC 3161 timestamp tokens** with **SHA-384 / SHA-512** digest so you can prove *when* a document was signed before a future break.
   - Plan periodic **archive timestamp re-stamping** (ERS / PAdES-B-LTA) before legacy algorithms are deprecated!
5. **Detecting rule IDs:** `CERT-KEY` (with `emailProtection`/doc signing), `CS-CMS-SIG`, `JV-SAML-TOK`, `SH-SIGN`.
6. **Step-by-step migration procedure:**
   1. Enable **LTV + RFC 3161 timestamping** (PAdES-B-LTA / CAdES-A / XAdES-A) on every legal/regulatory document workflow **now**.
   2. Request PQC roadmap from your QTSP / PDF vendor (`spec/11-organisation.md` questionnaire).
   3. Transition signing keys off P-256 to P-384 / RSA-3072 (check jurisdiction trust rules!).
   4. Schedule automated re-timestamping with a PQ TSA once standardized and legally recognized.
7. **Concrete example patch (policy/config illustration for enabling SHA-384 LTV timestamping):**
   ```diff
   --- a/config/signing.yaml
   +++ b/config/signing.yaml
   @@ -1,3 +1,5 @@
    profile: PAdES-B-B
   -hash: SHA-256
   +profile: PAdES-B-LTA
   +hash: SHA-384
   +tsa_url: https://tsa.example.com/rfc3161
   +embed_validation_material: true
   ```
8. **Size delta (`standard-derived` / `lab-measured` component basis):** Adding LTV CRL/OCSP/chain + RFC 3161 token adds ~**4–15 KB** per PDF today; future `ML-DSA-65` cert + signature adds ~**8.9 KB** per signer (`lab/results/sizes-openssl-4.1.1.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - Non-standard PQ signatures inside PDFs show "Invalid / Unknown Signature" in Adobe Acrobat and government portals.
    - Missing archive timestamps leave historic legal documents unprovable once signing CA certs expire or algorithms depreciate.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:sig-documents-ltv> --stage prefer
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:sig-documents-ltv> --expect post
    # Verify PAdES-B-LTA timestamp token & revocation material present
    ```
13. **Rollback procedure:** Revert profile to previous ETSI level if downstream portal rejects LTA extension; preserve existing signed archival copies.
14. **Non-reversible part:** Un-timestamped documents signed before migration cannot retroactively gain cryptographic proof of signing time.
15. **When NOT to apply:** Never deploy proprietary PQ PDF signatures for legally binding external documents (**wait and monitor** / **ask vendor** / qualified trust provider).
16. **Sources:**
    - https://www.rfc-editor.org/rfc/rfc3161.html (checked 2026-12-26, `official`)
    - `spec/01-threat-model.md §3 & §8` (checked 2026-12-26, `official`)

---

## 9. PKI

### 9.1 `pki-internal-ca-pqc` — Internal / private CA (`ML-DSA-65/87`, composite X.509)

1. **Recipe ID:** `pki-internal-ca-pqc`
2. **Prerequisites & exact minimum versions:** Controlled private trust stores where **both** servers and clients support ML-DSA / composite X.509 (OpenSSL **≥ 3.5.0**, Go ≥ 1.27 for `crypto/mldsa` — **verify TLS wire support on your exact server/client pair first!**). **NOT for public web browsers.**
3. **Current state (before):** Internal root/issuing CA uses RSA-2048 or ECDSA P-256 (`CERT-P256-CA` — private PKIs are outside browser distrust deadlines, but still quantum `forge-later` + `classical: warned`).
4. **Target state (after):** Stand up a **parallel** internal PQ root/intermediate CA (`ML-DSA-65` for issuing/leaves, `ML-DSA-87` for root — or **composite ML-DSA** per RFC 10073 where hybrid PKI is required), keep classical root in trust stores during dual-stack transition, and verify chain size budgets.
5. **Detecting rule IDs:** `CERT-KEY`, `CERT-P256-CA`, `CERT-LONG`, `CERT-PQC`, `GO-X509-CERT`, `PY-X509-CERT`, `CS-X509-CERT`, `STORE-TRUST`.
6. **Step-by-step migration procedure:**
   1. Separate internal trust stores from public WebPKI roots.
   2. Build a **new parallel** PQ Root CA (offline, `ML-DSA-87` or composite) + Issuing CA (`ML-DSA-65`).
   3. Push the new PQ Root cert to client trust stores **first** (additively; do not remove classical root yet!).
   4. Pilot mTLS / internal service certs on isolated services, checking `iwnd` / handshake round-trip impact and client parsers.
   5. Verified in lab (`lab/results/go-1.27.5-tls.txt`): Go 1.27.5 `crypto/tls` **natively serves & verifies** `ML-DSA-44/65/87` and mixed `P-384 CA + ML-DSA-65 leaf` chains over TLS 1.3 (`X25519MLKEM768`). Still verify non-Go peers individually!
7. **Concrete example patch (OpenSSL 3.5+ test CA key generation):**
   ```diff
   --- a/pki/Makefile
   +++ b/pki/Makefile
   @@ -1,2 +1,3 @@
   -ca-key:
   -	openssl ecparam -name prime256v1 -genkey -noout -out ca.key
   +ca-key:
   +	# Private PKI parallel ML-DSA-65/87 CA (OpenSSL >= 3.5) — do NOT replace public web CAs!
   +	openssl genpkey -algorithm ML-DSA-87 -out ca-mldsa87.key
   ```
8. **Size delta (`lab-measured`, `lab/results/sizes-openssl-4.1.1.txt` & `tls-handshake-sizes-openssl-4.1.1.txt`, 2026-12-26):**
   - **Single leaf DER:** `P-256` **427 B** → `ML-DSA-65` **5,553 B** (+**5,126 B**, **13.0×**); `ML-DSA-87` **7,511 B** (+**7,084 B**).
   - **2-cert (Leaf+CA) TLS 1.3 wire handshake total (`X25519MLKEM768`):** `P-384` **3,508 B** → `ML-DSA-44` **9,363 B** → `ML-DSA-65` **11,781 B** → `ML-DSA-87` **15,057 B** (exceeds `IW10` ≈ 14.6 KB → **computed +1 extra RTT**!).
   - **PKCS#8 private key encoding note:** Go 1.27.5 writes **54 B** seed-only RFC 9881 PKCS#8 keys; OpenSSL 4.1.1 writes **2,626 / 4,098 / 4,962 B** expanded keys.
9. **Measured speed delta (`lab-measured`, `lab/results/go-1.27.5-tls-bench.txt`, 2026-12-26, Go 1.27.5, i5-12450HX, TCP loopback):**
   - `ML-DSA-44 / X25519MLKEM768`: **2.64 ms** (`164.7 KB/op`).
   - `ML-DSA-65 / X25519MLKEM768`: **3.37 ms** (`183.5 KB/op`) — virtually identical to `RSA-2048 / X25519MLKEM768` (**3.36 ms**)!
   - `ML-DSA-87 / X25519MLKEM768`: **3.97 ms** (`219.7 KB/op`).
10. **Known breakages & observable symptoms:**
    - Legacy TLS clients/proxies fail to parse ML-DSA X.509 OIDs (`unknown signature algorithm`).
    - Large certificate chains (~16–23 KB) exceed `IW10` (10 × 1,460 B ≈ 14.6 KB), adding **computed** extra RTTs on high-latency links.
    - Ingress/Gateway controllers may silently fall back to fake default certs (`cert-manager` caveat!).
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:pki-internal-ca-pqc> --stage prefer --config ./pki/
    trap 'kill ${SRV_PID:-} 2>/dev/null' EXIT
    openssl s_server -accept 127.0.0.1:18443 -cert leaf-mldsa65.pem -key leaf-mldsa65.key -cert_chain inter-mldsa65.pem >/dev/null 2>&1 &
    SRV_PID=$!; sleep 1
    openssl s_client -connect 127.0.0.1:18443 -CAfile root-mldsa87.pem -brief </dev/null
    # Test cross-tool PKCS#8 loading (Go 54 B seed-only vs OpenSSL expanded key!) before rollout
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:pki-internal-ca-pqc> --expect post
    lockshift probe --host internal.example.com:443
    ```
13. **Rollback procedure:** Switch server certificate back to the classical dual-stack cert while keeping the PQ root distributed in trust stores for retry.
14. **Non-reversible part:** Removing a classical root from deployed clients/devices prematurely locks out any service still chaining to it.
15. **When NOT to apply:** **Public websites / external browsers** (public PQ certificates are **not** accepted by browsers yet — use `pki-exit-p256-ca` for public web!).
16. **Sources:**
    - https://csrc.nist.gov/pubs/fips/204/final (checked 2026-12-26, `official`)
    - `lab/results/sizes-openssl-4.1.1.txt` (checked 2026-12-26, `lab-measured`)
    - `spec/01-threat-model.md §8.5` (checked 2026-12-26, `official`)

---

### 9.2 `pki-exit-p256-ca` — Exiting P-256 CA chains (Feb/Mar 2027 browser deadlines!)

1. **Recipe ID:** `pki-exit-p256-ca`
2. **Prerequisites & exact minimum versions:** **Public WebPKI operational deadline (NOT quantum-dependent!):**
   - `2026-12-10` Apple: no new P-256 subordinate CAs *(secondary)*
   - `2027-01-15` Apple: P-256 CA keys may not sign new subscriber certs *(secondary)*
   - `2027-02-23` Windows: Microsoft plans to withdraw trust in P-256 roots *(BSI reporting)*
   - `2027-03-15` Chrome, Edge, Apple: **reject ANY public chain with a P-256 CA key**! (Leaf keys unaffected for now; private PKIs excluded.)
3. **Current state (before):** Public TLS server presents a certificate chain whose issuing intermediate CA or root CA uses **ECDSA P-256** (`prime256v1`/`secp256r1`). **Chrome warns ~25% of unexpired trusted TLS certs sit under P-256 CAs**, and 90-day certs issued from 15 Dec 2026 can break before expiry!
4. **Target state (after):** Re-issue public TLS certificates from an **ECDSA P-384** or **RSA-3072/4096** CA chain (stopgap! Does **not** protect against quantum computers, paired with `X25519MLKEM768` key exchange for confidentiality).
5. **Detecting rule IDs:** `CERT-P256-CA`, `CERT-KEY`, `STORE-TRUST`, `NET-TLS-*`.
6. **Step-by-step migration procedure:**
   1. Inspect **full served chain** (leaf + intermediates + root in trust store) on every public endpoint (`T11` probe).
   2. Identify any intermediate or root CA using `P-256` (`CERT-P256-CA` marks public vs private using bundled public root list).
   3. Request re-issuance from your CA using a **P-384 or RSA-3072/4096 intermediate/root chain** (e.g., Let's Encrypt / DigiCert / Sectigo P-384/RSA hierarchy).
   4. Deploy updated fullchain bundle **before 2027-01-15 / 2027-02-23 / 2027-03-15**!
   5. Verify **zero** P-256 CA keys remain anywhere in the served chain or alternate cross-signs.
7. **Concrete example patch (cert-manager / ACME requesting P-384 leaf & checking CA hierarchy):**
   ```diff
   --- a/k8s/certificate.yaml
   +++ b/k8s/certificate.yaml
   @@ -6,3 +6,4 @@
      privateKey:
        algorithm: ECDSA
   -    size: 256
   +    size: 384
   +    rotationPolicy: Always
      issuerRef:
   -    name: letsencrypt-p256
   +    name: letsencrypt-p384-or-rsa
   ```
   *(Note: changing the **leaf** key alone does NOT fix a P-256 **CA** key! Ensure `issuerRef` points to an issuer chaining to a P-384 or RSA root/intermediate!)*
8. **Size delta (`lab-measured`, `lab/results/sizes-openssl-4.1.1.txt`, 2026-12-26):**
   - `P-256` leaf DER **427 B** → `P-384` leaf DER **490 B** (+**63 B**); `RSA-3072` leaf DER **1,080 B** (+**653 B**).
9. **Measured speed delta:** Negligible (< 1 ms TLS handshake difference; *exact timing not yet measured in lab — run `lockshift rehearse --speed`*).
10. **Known breakages & observable symptoms:**
    - Failure to migrate before **2027-03-15** causes hard browser TLS errors (`NET::ERR_CERT_AUTHORITY_INVALID` / distrusted CA) for **every** visitor on Chrome, Edge, and Apple devices.
    - Embedded clients with pinned old intermediate certs break if you omit cross-chain compatibility testing.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:pki-exit-p256-ca> --stage prefer
    lockshift probe --host staging.example.com:443
    # Use a fresh temp dir (avoid stale /tmp/c*.pem) AND verify full chain to trust-store root:
    TMP=$(mktemp -d) && trap 'rm -rf "$TMP"' EXIT
    openssl s_client -connect staging.example.com:443 -showcerts </dev/null 2>/dev/null | \
      awk -v d="$TMP" '/BEGIN CERT/{i++} {print > d"/c"i".pem"}'
    for f in "$TMP"/c*.pem; do openssl x509 -in "$f" -noout -subject -text | grep -E 'subject=|Public Key Algorithm|ASN1 OID'; done
    openssl verify -show_chain -untrusted "$TMP/c2.pem" "$TMP/c1.pem"
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:pki-exit-p256-ca> --expect post
    lockshift probe --host app.example.com:443
    # Confirm NO intermediate or root CA in chain reports prime256v1 / secp256r1
    ```
13. **Rollback procedure:** Only revert to the old chain prior to the browser distrust date if an emergency client breaks; after **2027-03-15** rolling back to a P-256 CA breaks browsers!
14. **Non-reversible part:** Once browser/OS root stores distrust P-256 CA keys, re-trusting them is outside your control. Also P-384/RSA-3072 is a **classical stopgap only** (still quantum-vulnerable forge-later).
15. **When NOT to apply:** Private PKIs with no browser/OS public root dependency are **exempt** from the Feb/Mar 2027 browser dates (still prioritize planning their PQ transition).
16. **Sources:**
    - https://blog.google/security/keeping-https-connections-safe-in-chrome/ (checked 2026-12-26, `official`)
    - https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/ (checked 2026-12-26, `official`)
    - `spec/01-threat-model.md §5` (checked 2026-12-26, `official` / `secondary` for Apple dates)

---

### 9.3 `pki-acme-automation` — ACME certificate automation

1. **Recipe ID:** `pki-acme-automation`
2. **Prerequisites & exact minimum versions:** Modern ACME client (`certbot`, `lego`, `acme.sh`, `caddy`, `cert-manager`) supporting `--key-type ecdsa --elliptic-curve secp384r1` (or `rsa --rsa-key-size 3072`).
3. **Current state (before):** Manual certificate renewal, 1-year lifetimes, or ACME generating `secp256r1` / `rsa:2048` keys with static reuse.
4. **Target state (after):** Fully automated renewal (short-lived ≤ 45–90 day certs, fresh key per renewal), using **P-384** or **RSA-3072** today and ready to swap key type/CA profile once public WebPKI accepts PQ chains (**agility enabler**!).
5. **Detecting rule IDs:** `K8S-CERTMGR`, `SH-KEYGEN`, `CERT-LONG`, `CERT-P256-CA`.
6. **Step-by-step migration procedure:**
   1. Automate issuance/renewal/reload hooks across all public hosts (test renewal dry-run!).
   2. Switch ACME key type from `secp256r1`/`rsa:2048` to `secp384r1` (or `rsa:3072` if legacy client requires RSA).
   3. Confirm the issuing CA chain contains **no** P-256 CA key (`pki-exit-p256-ca`).
   4. Enable key rotation on every renewal (never reuse CSRs indefinitely).
7. **Concrete example patch:**
   ```diff
   --- a/scripts/renew-cert.sh
   +++ b/scripts/renew-cert.sh
   @@ -1,2 +1,3 @@
   -certbot certonly --webroot -d app.example.com --key-type ecdsa --elliptic-curve secp256r1
   +# Omit --force-renewal in cron scripts (burns rate limits!); run --force-renewal --new-key ONCE manually on switchover:
   +certbot certonly --webroot -w /var/www/html -d app.example.com --key-type ecdsa --elliptic-curve secp384r1 --new-key --deploy-hook "systemctl reload nginx"
   ```
8. **Size delta (`lab-measured`):** `P-256` leaf DER **427 B** → `P-384` leaf DER **490 B** (+**63 B**; `lab/results/sizes-openssl-4.1.1.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - Broken reload hook serves expired or old cached cert after renewal.
    - Switching from RSA to ECDSA breaks ancient clients (e.g., Windows Server 2008 / Java 6).
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:pki-acme-automation> --stage prefer
    certbot renew --dry-run
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:pki-acme-automation> --expect post
    lockshift probe --host app.example.com:443
    ```
13. **Rollback procedure:** Apply `back.patch` and reissue with previous key type.
14. **Non-reversible part:** ACME CA rate limits apply; revoked certs cannot be un-revoked.
15. **When NOT to apply:** Hardware appliances lacking ACME support (**ask vendor** for EST/SCEP/ACME automation).
16. **Sources:**
    - https://www.rfc-editor.org/rfc/rfc8555.html (checked 2026-12-26, `official`)
    - https://eff-certbot.readthedocs.io/ (checked 2026-12-26, `official`)

---

### 9.4 `pki-cert-pinning` — Exiting static certificate / SPKI pinning

1. **Recipe ID:** `pki-cert-pinning`
2. **Prerequisites & exact minimum versions:** App release cycle reaching mobile/CLI/IoT clients **before** CA/key rotation (`pki-exit-p256-ca` or future PQC cert migration).
3. **Current state (before):** Mobile apps, API clients, or reverse proxies hard-code SHA-256 SPKI pins or leaf certificates (`TrustManager`, OkHttp `CertificatePinner`, `network_security_config.xml`, `HPKP`).
4. **Target state (after):** Replace static leaf/intermediate pins with standard platform/curated root trust stores + Certificate Transparency / DANE / short-lived ACME (or, if pinning is mandated, **pin at least 2 backup roots of different key families** with a remote kill-switch!).
5. **Detecting rule IDs:** `CERT-KEY`, `JV-TLS-*`, `NET-TLS-*` *(and manual review of app pin configs)*.
6. **Step-by-step migration procedure:**
   1. Audit mobile apps, SDKs, CLI binaries, and proxy configs for hard-coded SHA-256 SPKI hashes or bundled leaf `.pem` files.
   2. Release a client update **removing** static leaf/intermediate pins (or adding the new P-384/RSA-3072 CA backup pin).
   3. Wait until telemetry confirms legacy pinned client versions have drained before rotating server CA/leaf keys.
7. **Concrete example patch (Android `network_security_config.xml`):**
   ```diff
   --- a/app/src/main/res/xml/network_security_config.xml
   +++ b/app/src/main/res/xml/network_security_config.xml
   @@ -1,6 +1,4 @@
    <network-security-config>
      <domain-config>
        <domain includeSubdomains="true">api.example.com</domain>
   -    <pin-set>
   -      <pin digest="SHA-256">STATIC_LEAF_PIN_BASE64==</pin>
   -    </pin-set>
   +    <!-- Rely on system root store + short-lived ACME certs for agility -->
      </domain-config>
    </network-security-config>
   ```
8. **Size delta:** **0 B** (or smaller client config).
9. **Measured speed delta:** **0 ms** (faster/safer incident rotation).
10. **Known breakages & observable symptoms:** Rotating a CA or switching P-256 → P-384 / ML-DSA immediately bricks **100%** of clients holding a stale pin (`SSLPeerUnverifiedException` / `certificate pinning failure`)!
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:pki-cert-pinning> --stage prefer
    lockshift probe --host staging.example.com:443
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:pki-cert-pinning> --expect post
    ```
13. **Rollback procedure:** Keep the previously pinned key/cert active on the server until pinned clients upgrade.
14. **Non-reversible part:** Un-upgradable IoT devices with burned-in pins remain bricked if their pinned CA is retired before device replacement.
15. **When NOT to apply:** High-security closed hardware fleets where pinning is contractually mandated (instead: always maintain **backup pins** + rotation plan).
16. **Sources:**
    - https://owasp.org/www-community/controls/Certificate_and_Public_Key_Pinning (checked 2026-12-26, `official` — OWASP advises against static pinning in general apps)

---

### 9.5 `pki-hsm-readiness` — Hardware Security Modules (HSMs)

1. **Recipe ID:** `pki-hsm-readiness`
2. **Prerequisites & exact minimum versions:** Vendor-specific PKCS#11 v3.2 / firmware release supporting **ML-KEM**, **ML-DSA**, and/or **SP 800-208 LMS/XMSS**.
3. **Current state (before):** On-prem or cloud HSMs restricted to classical RSA/ECDSA/AES, older PKCS#11 v2.40 interfaces, and small buffer/session limits.
4. **Target state (after):** **Honest outcome: `ask vendor`.** Send the vendor questionnaire from `spec/11-organisation.md` covering: (1) firmware upgrade path for FIPS 203/204/205 & SP 800-208, (2) FIPS 140-3 Level 3 re-validation date, (3) PKCS#11 v3.2 buffer/object sizing for ML-DSA/SLH-DSA keys, (4) backup/clone prevention for stateful LMS/XMSS, and (5) throughput benchmarks.
5. **Detecting rule IDs:** `STORE-P12`, `STORE-JKS`, `CERT-KEY` *(physical/cloud HSMs are listed under `not_looked_at` until imported or answered!)*.
6. **Step-by-step migration procedure:**
   1. Inventory every HSM model, firmware version, FIPS level, and dependent application.
   2. Issue the TR/EN vendor questionnaire (`spec/11-organisation.md`).
   3. Verify PKCS#11 buffer sizing in staging before attempting ML-DSA key imports (`ML-DSA-87` PKCS#8 DER = **4,962 B** vs P-256 **138 B**!).
   4. Budget hardware refresh if EOL HSM cannot receive PQ firmware.
7. **Concrete example patch:**
   *(No code patch — procurement/tracking record in `.lockshift/vendors/`.)*
   ```diff
   --- a/.lockshift/vendors/hsm-prod.yaml
   +++ b/.lockshift/vendors/hsm-prod.yaml
   @@ -1,3 +1,5 @@
    vendor: "HSM Vendor"
   -pqc_status: unknown
   +pqc_status: asked
   +asked_date: 2026-12-26
   +questions: ["FIPS 203/204/205 firmware ETA", "SP 800-208 LMS state guarantee", "PKCS#11 v3.2"]
   ```
8. **Size delta (`lab-measured`):** `ML-DSA-87` private key DER **4,962 B** (**36×** larger than P-256 **138 B**; `lab/results/sizes-openssl-4.1.1.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — ask vendor for HSM ops/s under FIPS mode.*
10. **Known breakages & observable symptoms:** Legacy PKCS#11 drivers return `CKR_BUFFER_TOO_SMALL` or `CKR_MECHANISM_INVALID` on PQ key objects.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:pki-hsm-readiness> --stage prefer
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:pki-hsm-readiness> --expect post
    ```
13. **Rollback procedure:** Keep classical partitions online in parallel until PQ firmware is validated end-to-end.
14. **Non-reversible part:** Hardware EOL replacements require lead times and capital budget; irreversible key-ceremony migrations cannot undo exposed classical key exports.
15. **When NOT to apply:** Never load unvalidated beta HSM firmware into regulated production roots of trust.
16. **Sources:**
    - https://docs.oasis-open.org/pkcs11/pkcs11-base/v3.2/ (checked 2026-12-26, `official` / PKCS#11 v3.2)
    - `spec/11-organisation.md` vendor questionnaire (checked 2026-12-26)

---

## 10. Cloud-native

### 10.1 `k8s-certmanager-ingress-secrets` — Kubernetes (`cert-manager`, Ingress, Secrets)

1. **Recipe ID:** `k8s-certmanager-ingress-secrets`
2. **Prerequisites & exact minimum versions:**
   - **`cert-manager`:** **v1.22+** shifts ECDSA default toward **P-384** and adds alpha ML-DSA support behind feature gate `--feature-gates=MLDSAPrivateKeys=true` (internal/SelfSigned issuers only — verify Ingress controller parsing!).
   - **Ingress / Gateway API:** controller binary must ship OpenSSL ≥ 3.5.6 (nginx/HAProxy) or Go ≥ 1.24 (Traefik/contour) — see `nginx-tls-hybrid` / `traefik-tls-hybrid`.
3. **Current state (before):** `Certificate.spec.privateKey` omitted (**defaults to RSA-2048!**), Ingress ConfigMap sets flat/classical `ssl-ecdh-curve`, or `tls.crt` comes from a P-256 CA (`pki-exit-p256-ca`).
4. **Target state (after):** Explicit `privateKey: { algorithm: ECDSA, size: 384, rotationPolicy: Always }` for public certs (with non-P-256 CA issuer!), tiered `ssl-ecdh-curve` / `ssl-conf-command` on Ingress controller, and optional experimental `MLDSA` **only** for isolated internal testing.
5. **Detecting rule IDs:** `K8S-CERTMGR`, `K8S-INGRESS`, `K8S-SECRET`, `K8S-FLAGS`, `K8S-SA`, `IMP-K8S`.
6. **Step-by-step migration procedure:**
   1. Audit cluster manifests (and optional `IMP-K8S` export stripped of Secret data values!).
   2. Set `privateKey.algorithm: ECDSA`, `size: 384`, `rotationPolicy: Always` on `Certificate` resources (and confirm `issuerRef` does NOT chain to a P-256 public CA!).
   3. Update Ingress controller ConfigMap/Helm values for hybrid TLS (`X25519MLKEM768`, tiered `/`), and check `--tls-min-version` / `GODEBUG` flags on control-plane components.
   4. **Do NOT** enable alpha `MLDSAPrivateKeys` on public Ingresses until your Ingress controller parses ML-DSA keys cleanly!
7. **Concrete example patch:**
   ```diff
   --- a/k8s/cert-and-ingress.yaml
   +++ b/k8s/cert-and-ingress.yaml
   @@ -6,3 +6,7 @@
    spec:
      secretName: api-tls
   +  privateKey:
   +    algorithm: ECDSA
   +    size: 384
   +    rotationPolicy: Always
      issuerRef:
        name: letsencrypt-prod
   ```
8. **Size delta (`lab-measured`):** `P-256` → `P-384` leaf DER +**63 B**; experimental `ML-DSA-65` Secret `tls.crt` ≈ **7,574 B PEM** (+~**6.9 KB** vs P-256 **635 B**; `lab/results/sizes-openssl-4.1.1.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.*
10. **Known breakages & observable symptoms:**
    - Ingress/Gateway controllers running older Go/OpenSSL fail to parse `ML-DSA` Secrets and silently fall back to fake default certificates (`InvalidCertificateRef`).
    - Kubernetes `Secret` objects are base64-encoded (not encrypted!) in etcd unless KMS encryption-at-rest is enabled!
    - Note `K8S-SA`: `--service-account-signing-key-file` signs RS256/ES256 projected tokens (`wait and monitor` upstream K8s PQ SA tokens).
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:k8s-certmanager-ingress-secrets> --stage prefer
    kubectl apply --dry-run=server -f ./k8s/cert-and-ingress.yaml
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:k8s-certmanager-ingress-secrets> --expect post
    lockshift probe --host api.example.com:443
    ```
13. **Rollback procedure:** Apply `back.patch` via `kubectl apply` and trigger `cert-manager` renewal if needed.
14. **Non-reversible part:** Recorded pre-change Ingress TLS traffic remains classical-only. Secret values accidentally committed to Git must be treated as compromised and rotated immediately.
15. **When NOT to apply:** Never enable experimental `ML-DSA` certs on public Ingresses or unsupported Ingress controllers (**wait and monitor**).
16. **Sources:**
    - https://cert-manager.io/docs/reference/api-docs/#cert-manager.io/v1.CertificatePrivateKey (checked 2026-12-26, `official`)
    - https://kubernetes.io/docs/concepts/configuration/secret/ (checked 2026-12-26, `official`)

---

### 10.2 `terraform-iac-pqc` — Terraform / OpenTofu (and the state file key warning!)

1. **Recipe ID:** `terraform-iac-pqc`
2. **Prerequisites & exact minimum versions:** Current AWS / GCP / Azure / TLS providers supporting `-PQ-` ALB policies (`cloud-aws-alb-cloudfront`), KMS `SYMMETRIC_DEFAULT` / `ML_DSA_*` / `ML_KEM_*` (`data-kms-pqc`), and `ecdsa_curve = "P384"`.
3. **Current state (before):** Omitted `ssl_policy` on `aws_lb_listener` (silently deploys `ELBSecurityPolicy-2016-08`!), `aws_kms_key` using `RSA_2048`, **and `tls_private_key` writing raw private keys in plaintext inside `terraform.tfstate`!**
4. **Target state (after):** Explicit hybrid TLS policies in every LB resource, symmetric/PQ KMS specs, and **no** production private keys generated via `tls_private_key` stored in Terraform state (use ACME/Vault/KMS/cert-manager instead!).
5. **Detecting rule IDs:** `IAC-AWS-ELB-POLICY`, `IAC-AWS-CF`, `IAC-AWS-KMS`, `IAC-AWS-CERT`, `IAC-GCP`, `IAC-AZURE`, `IAC-TF-TLS`.
6. **Step-by-step migration procedure:**
   1. Audit Terraform state backend encryption (AES-256 KMS / SSE + strict IAM access).
   2. Explicitly add `ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"` to all AWS HTTPS listeners.
   3. Replace `tls_private_key` (where used for production certs/SSH keys) with external secret/CA generation so raw private keys never enter `terraform.tfstate`.
   4. Upgrade `ecdsa_curve = "P256"` → `"P384"` where `tls_private_key` remains strictly for ephemeral lab/test use.
   5. Run `terraform plan` carefully to ensure zero unintended resource replacements!
7. **Concrete example patch:**
   ```diff
   --- a/infra/lb.tf
   +++ b/infra/lb.tf
   @@ -1,5 +1,11 @@
    resource "aws_lb_listener" "https" {
      load_balancer_arn = aws_lb.web.arn
      port              = 443
      protocol          = "HTTPS"
   +  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
      certificate_arn   = aws_acm_certificate.web.arn
   +  # If AWS Load Balancer Controller manages ssl_policy via Ingress annotation, add:
   +  # lifecycle { ignore_changes = [ssl_policy] }
    }
    resource "aws_kms_key" "data_wrap" {
      # ...
   +  lifecycle { prevent_destroy = true }
    }
   ```
8. **Size delta:** **0 B** config drift (state file grows by a few bytes for policy string).
9. **Measured speed delta:** **0 ms** (`terraform apply` latency unchanged).
10. **Known breakages & observable symptoms:**
    - **State file exposure:** `tls_private_key` writes unencrypted PEM private key material into `terraform.tfstate` (and plan artifacts in CI!). Treat any historic state snapshot containing production private keys as sensitive.
    - Changing `key_spec` on `aws_kms_key` **forces replacement** (destroying the old key if `prevent_destroy` is missing!). Always create a *new* KMS resource instead!
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:terraform-iac-pqc> --stage prefer
    terraform plan
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:terraform-iac-pqc> --expect post
    ```
13. **Rollback procedure:** Apply `back.patch` and run `terraform apply`. Never force-destroy KMS keys during rollback.
14. **Non-reversible part:** Private keys already written into `terraform.tfstate` history/versions remain readable to anyone with historic state access — rotate those keys out-of-band!
15. **When NOT to apply:** Never change an existing production `aws_kms_key.customer_master_key_spec` in place — Terraform will replace/delete it! Add a new resource instead.
16. **Sources:**
    - https://developer.hashicorp.com/terraform/language/state/sensitive-data (checked 2026-12-26, `official`)
    - https://registry.terraform.io/providers/hashicorp/tls/latest/docs/resources/private_key (checked 2026-12-26, `official`)

---

### 10.3 `mesh-istio-envoy` — Service mesh (Istio / Envoy / ztunnel)

1. **Recipe ID:** `mesh-istio-envoy`
2. **Prerequisites & exact minimum versions:**
   - **Istio ≥ 1.32:** `X25519MLKEM768` **on by default** for mesh/gateway TLS (and `ztunnel` Ambient mode from 1.32.2+).
   - **Istio 1.26–1.31:** opt-in via `meshConfig.tlsDefaults.ecdhCurves`.
   - **Note:** `fips-140-2` / `fips-140-3` compliance policy forces classical-only!
3. **Current state (before):** Istio < 1.32 with default `meshConfig` (classical), or explicit `ecdhCurves` without `X25519MLKEM768`, or `STRICT` mTLS running only classical X25519/P-256.
4. **Target state (after):** Upgrade to Istio ≥ 1.32 (or set `meshConfig.tlsDefaults.ecdhCurves: ["X25519MLKEM768", "X25519", "P-384"]` while keeping **`minProtocolVersion: TLSV1_2`** on 1.26–1.31 until Stage 4 telemetry proves zero TLS 1.2 clients!).
5. **Detecting rule IDs:** `CFG-ENVOY`, `K8S-INGRESS`.
6. **Step-by-step migration procedure:**
   1. Check `istioctl version` and inspect `meshConfig.tlsDefaults` / `compliance_policies`.
   2. Rehearse Istio 1.32+ upgrade (or Helm `values.yaml` `meshConfig.tlsDefaults` edit — avoid deprecated `IstioOperator`!) in staging namespace with canary gateway.
   3. Probe ingress gateway (`T1`/`T2`) and verify sidecar/ztunnel east-west handshake metrics.
   4. Roll out across production gateways and workloads incrementally.
7. **Concrete example patch (Helm `values.yaml` — `IstioOperator` is deprecated!):**
   ```diff
   --- a/infra/istio-values.yaml
   +++ b/infra/istio-values.yaml
   @@ -1,3 +1,10 @@
    meshConfig:
   +  tlsDefaults:
   +    # Keep TLSV1_2 during Stage 2/3; restrict to TLSV1_3 only in Stage 4 after telemetry!
   +    minProtocolVersion: TLSV1_2
   +    ecdhCurves:
   +      - "X25519MLKEM768"
   +      - "X25519"
   +      - "P-384"
   ```
8. **Size delta (`lab-measured` wire basis):** +**1,184 B** ClientHello / +**1,088 B** ServerHello per east-west/ingress TLS 1.3 handshake (`lab/results/openssl-4.1.1-hrr-wire.txt`, 2026-12-26).
9. **Measured speed delta:** *not yet measured in lab — run `lockshift rehearse --speed`.* (Keep-alive HTTP/2 / gRPC pools amortize handshake overhead.)
10. **Known breakages & observable symptoms:**
    - Setting `minProtocolVersion: TLSV1_3` cuts off external TLS 1.2 clients reaching Istio Ingress Gateway (keep `TLSV1_2` on public gateways until telemetry confirms 0% TLS 1.2!).
    - Older Envoy sidecars in mixed-version meshes silently fall back to classical `X25519`.
    - `compliance_policies: fips-140-2` silently overrides `ecdhCurves` to classical.
11. **Rehearsal command:**
    ```bash
    lockshift rehearse <step-id:mesh-istio-envoy> --stage prefer
    istioctl analyze -A
    openssl s_client -connect ingress.staging.internal:443 -tls1_3 -groups '*X25519:X25519MLKEM768' -brief </dev/null
    ```
12. **Verification command:**
    ```bash
    lockshift prove <step-id:mesh-istio-envoy> --expect post
    lockshift probe --host ingress.example.com:443
    ```
13. **Rollback procedure:** Apply `back.patch` (reverts `meshConfig.tlsDefaults`) and wait for xDS config push across proxies.
14. **Non-reversible part:** Recorded pre-change east-west or ingress mesh traffic remains classical-only.
15. **When NOT to apply:** Istio < 1.26 (upgrade mesh first or **front with a hybrid edge**). FIPS-mandated meshes without PQ-validated BoringSSL/Envoy: **ask vendor**.
16. **Sources:**
    - https://istio.io/latest/docs/reference/config/istio.mesh.v1alpha1/ (checked 2026-12-26, `official`)
    - https://www.cncf.io/blog/ (Istio 1.32 PQC post, 2026-12-18, checked 2026-12-26, `secondary` / `official` via `06 §14`)

---

## Appendix: Coverage & honest-outcome summary

| Category | Count | Recipes with immediate hybrid/PQ action | Honest outcome (`wait and monitor` / `front with a hybrid edge` / `ask vendor`) |
|---|---|---|---|
| 1. Priority core | 8 | `openssl-conf-hybrid`, `nginx-tls-hybrid`, `go-tls-hybrid`, `go-app-mlkem-hpke`, `ssh-kex-hybrid` | `ssh-host-user-keys` & `ssh-git-commit-signing` (external ecosystems: wait), `jwt-jws-jwe-migration` (IdPs: ask vendor / wait) |
| 2. Edges & LBs | 7 | `apache-tls-hybrid`, `haproxy-tls-hybrid`, `caddy-tls-hybrid`, `traefik-tls-hybrid`, `envoy-tls-hybrid`, `cloud-aws-alb-cloudfront`, Cloudflare/GCP | Azure App Gateway (`front with a hybrid edge` + `ask vendor`) |
| 3. Languages | 8 | Node 22/24, Python (+ OpenSSL 3.5+), JDK 27, .NET 10, Rust `rustls`, C/C++, PHP (TLS), Ruby | JDK 17/21 (`front` / wait), PHP native PQC APIs (wait) |
| 4. Databases & queues | 5 | `postgres-tls-hybrid` (18+/19), `mysql-mariadb-tls-hybrid` (26.x / OpenSSL 3.5+), `redis-tls-hybrid`, `kafka-tls-hybrid` (JDK 27), `rabbitmq-tls-hybrid` | Managed DBs/brokers (`ask vendor`); PG ≤17 (`front` / upgrade) |
| 5. Mail | 4 | `postfix-tls-hybrid`, `mail-starttls-dovecot` | `mail-smime-pqc` (wait / ask vendor), `mail-openpgp-pqc` (external: wait) |
| 6. VPN | 3 | `vpn-ipsec-strongswan`, `vpn-openvpn-hybrid`, `vpn-wireguard-psk` (interim PSK) | WireGuard native v2 (wait); legacy VPN appliances (ask vendor) |
| 7. Data at rest | 4 | `data-envelope-rewrap`, `data-kms-pqc` (AWS/GCP/Vault/symmetric), `data-age-pq`, `data-backups-pqc` | Azure Key Vault asymmetric PQC (wait / ask vendor) |
| 8. Signatures | 3 | `sig-firmware-hashbased` (SP 800-208 / SLH-DSA) | `sig-packages-containers` & `sig-documents-ltv` (wait / ask vendor) |
| 9. PKI | 5 | `pki-internal-ca-pqc`, `pki-exit-p256-ca`, `pki-acme-automation`, `pki-cert-pinning` | `pki-hsm-readiness` (ask vendor) |
| 10. Cloud-native | 3 | `k8s-certmanager-ingress-secrets`, `terraform-iac-pqc`, `mesh-istio-envoy` | Public Ingress ML-DSA certs (wait); FIPS meshes (ask vendor) |
| **Total** | **50** | — | — |
