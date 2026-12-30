# ADR-0001: Initial Architecture and Operating Conventions

- **Status**: Accepted
- **Date**: 2026-12-26
- **Context**: Baseline captured during handover (`HANDOVER.md §4`) and repository bootstrap prior to writing application code.

## Decisions

### 1. Product Scope and Language
- **Own the full migration journey** (map, rank, plan, rehearse, patch, rollback, prove, report). Many scanners and agent skills exist; no open tool reviewed covers all stages end-to-end ("not found" is not a claim of "none exists" — never write "first" or "only").
- **Implementation language**: Go 1.27, compiled as a single static binary. Standard library provides hybrid TLS, `crypto/mlkem`, `crypto/mldsa`, and `crypto/hpke` with hybrid KEMs, maintained by the Go team, with simple single-binary installation.
- **Reports and UI languages**: English and Turkish.

### 2. Data Model, Risk, and Honesty Rules
- **Plain-text `.relock/` workspace folder**: Human-readable, reviewable in pull requests; no central server and no account required.
- **Two separate clocks**: Track confidentiality (`read-later`) and authenticity (`forge-later`) independently — never collapse them into one blended score.
- **No proprietary "Q-day" prediction**: Planning years come from explicit, versioned, official regulatory/standards profiles (`internal/kb/`) with source URL and check date; reports flag data older than 45 days.
- **Hybrid first**: `X25519MLKEM768` by default (`SecP384r1MLKEM1024` for long-lived/CNSA profiles); **never** recommend `ML-KEM-512` as a default. Stay safe while at least one half holds.
- **AES-128 and SHA-256 are not findings** unless a specific profile requires higher margins.
- **Unknown `use` stays unknown** and becomes an explicit question rather than a silent best-case assumption.
- **No fabricated claims or measurements**: Every standards claim carries URL, check date, and provenance (`official` / `secondary` / `lab-measured` / `unverified`). Speed deltas and handshake claims come from real runs or are explicitly marked unmeasured.

### 3. Rehearsal, Patching, and Evidence
- **Real handshakes on loopback before any change**: Verify interoperability empirically rather than relying solely on version tables.
- **Patches always ship with a matching rollback** (`forward.patch` + `back.patch`). The local dashboard is read-only and never applies patches; the user stays in control.
- **Tamper-evident evidence**: Append-only hash chain with optional dual signature (**Ed25519 + ML-DSA-65**; both must verify so uncertainty on Curve25519 does not weaken integrity while ML-DSA-65 holds). Limits of local clocks and unpublished heads are documented openly.
- **Benchmark integrity**: Label the evaluation corpus independently from rule authors, holding out 30 % before writing rules.

### 4. Security Boundary: Local User-Bound Host Confirmation
- A cloned `.relock/workspace.yaml` must **not** be able to trick Relock into probing an arbitrary host ("confused deputy" / SSRF via repo).
- `workspace.yaml` (committed in git) holds **only** the host inventory — never an authoritative `confirmed: true` flag.
- Confirmation state is stored **outside git**, bound to the local OS user, in XDG config storage (e.g., `~/.config/relock/confirmations.json`, mode `0600`), keyed by `(workspace_id, host, port, protocol, local_user)`.
- Hosts imported from a cloned repo require fresh confirmation by the current local user before the first active probe.

### 5. Workstation Container Convention (Rootless Podman)
- This workstation uses **rootless Podman 6.2.1** (`podman` / `podman-compose`) with **no Docker daemon**.
- All container commands in scripts, tests, and lab harnesses must:
  - Use fully-qualified image references (e.g., `docker.io/library/debian:trixie`, `docker.io/library/nginx:...`, `docker.io/library/golang:...`).
  - Bind strictly to `127.0.0.1` and use unprivileged ports (`>= 1024`).
  - Never touch existing user containers or enable boot autostart.
- Ephemeral private keys and certificates generated during lab runs live outside the repository (e.g., `/tmp/relock-lab-*`) and are never committed.

### 6. Visibility and Release Policy
- Build vertically and in stages (Stage 1: map/probe/CBOM/SARIF for one nginx + Go service; Stage 2: risk/plan/rehearse; Stage 3: patch/rollback/evidence/report; Stage 4: dashboard/i18n).
- **Repository stays strictly `PRIVATE`**. No package publishing (npm, PyPI, Go proxy, container registries) and no public release without explicit owner approval.
- **Third-party scanners are not executed** without explicit owner approval (documentation-only comparison so far).

## Consequences
- Fresh agents can verify repository rules immediately without re-deriving them from chat history.
- Spec chapters `00`, `05`, `06`, `09`, `12`, and `13` must remain aligned on external user-bound confirmation storage (`~/.config/relock/confirmations.json`).
- Lab scripts must work without root daemon privileges and avoid hardcoded Docker socket assumptions.
