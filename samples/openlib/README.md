# openlib (Community Path)

> **DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY**
>
> A small Rust file-encryption library with Python bindings, format version byte, and release-signing CI workflow (`cosign sign` + `gpg --detach-sign`). Used to test Lockshift's community path (`spec/14-test-plan.md §7.2`). No private keys or certificates are committed here.

Key expectations:
- Public API (`x25519_dalek` + `ed25519_dalek`) stays `use: unknown` with `"your users decide"` / no decisive caller evidence.
- Release signing (`cosign sign`, `gpg --detach-sign`) is detected separately (`CI-SIGN`, `use: code-signing`).
- Redacted `STATUS` report contains counts, coverage, and date — no contributor machine paths.
- `lockshift ci` fails with exit `1` on a PR adding a new RSA call (checked by `samples/run.sh`).
