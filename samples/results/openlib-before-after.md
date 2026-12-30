# Openlib Sample — Before / After Verification

> **DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY**
>
> Measured on `2026-12-28` with Lockshift `v0.6.0` against `samples/openlib/` (community library path, `spec/14-test-plan.md §7.2`).

## 1. Static Inventory & Honest Unknowns

- Files parsed: `5` | Assets found: `9` | Complete: `true`
- **Public API stays `unknown`:**
  - `src/lib.rs` `x25519_dalek` (`RS-ECDH-KEX`): `use=unknown` ("your users decide" — no deployment context guessed from library code)
  - `src/lib.rs` `ed25519_dalek` (`RS-ED25519-SIG`): `use=unknown`
- **Release signing separated:**
  - `.github/workflows/release.yml` (`CI-SIGN`, `cosign-installer`, `cosign sign`, `gpg --detach-sign`): `3` assets classified `use=code-signing`
- **Python bindings:** `python/openlib_bindings.py` (`PY-ECDH-KEX`, `PY-ED25519-GEN`) detected with `use=unknown`.
- **Plan steps (`3`):** `default-rust-tls-pqc`, `default-sig-firmware-hashbased`, `default-openssl-conf-hybrid`.

## 2. Community Sharing & CI Gate Verification

| Check | Expected | Measured Result |
|---|---|---|
| Redacted `STATUS` report (`--type status --format md --redacted`) | Contains counts, coverage, date; zero local machine paths | PASS — zero occurrences of `<TEMP_DIR>` or `<HOME>` |
| `lockshift ci --write-baseline` | Baseline written from clean sample | PASS |
| PR regression adding `rsa.generate_private_key(..., key_size=2048)` | `lockshift ci` exits `1` | PASS — exited `1` |

Note: `openlib` is a library crate with no live TLS server, so no live OpenSSL handshake transcript applies to this sample (see [webshop-before-after.md](webshop-before-after.md) and [openssl-handshake-before-after.txt](openssl-handshake-before-after.txt)).
