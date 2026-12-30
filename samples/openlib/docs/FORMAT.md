# Envelope Format

> **DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY**

Version byte `0x01` denotes the legacy X25519 + Ed25519 envelope format.
A future migration adds version byte `0x02` (readers first, writers second)
so existing archives remain readable during rollout.
