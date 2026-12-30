# ADR-0003: Rename Working Name `relock` to `lockshift` (`v0.6.0`)

- **Status**: Accepted
- **Date**: 2026-12-28
- **Version**: `v0.6.0` (private repository `kekurttel/lockshift`, pre-release; no package published)
- **Supersedes / Builds on**: [ADR-0001](0001-initial-architecture.md), [ADR-0002](0002-stage5-release.md)

## Context

`relock` was adopted as a temporary working name during Phases A–C (`v0.1.0`–`v0.5.0`). On 2026-12-26, availability checks showed `relock` was already taken on both npm (`200`) and PyPI (`200`), while `lockshift`, `rekeyed`, and `relocksmith` were free on both registries (`404`).

On 2026-12-28, the owner chose **`lockshift`** as the permanent product, CLI, module, and private repository name, and authorized renaming the private GitHub repository `kekurttel/relock` → `kekurttel/lockshift`.

## Registry Availability Verification (2026-12-28)

Checked read-only immediately prior to the rename:
- `https://registry.npmjs.org/lockshift` → HTTP **`404`** (available)
- `https://pypi.org/pypi/lockshift/json` → HTTP **`404`** (available)
- `https://proxy.golang.org/github.com/kekurttel/lockshift/@latest` → HTTP **`404`** (available)

No package was published to any registry, and repository visibility remains strictly **`PRIVATE`**.

## Decisions & Rename Scope

Renamed across active source, CLI, tests, specs (`spec/00`–`spec/14`), skill (`skills/lockshift/`), scripts, samples, and README:
- **Go module & CLI package**: `github.com/kekurttel/relock` → `github.com/kekurttel/lockshift`; `cmd/relock` → `cmd/lockshift`; `toolVersion` bumped `0.5.0` → `0.6.0`.
- **Workspace & config paths**: `.relock/` → `.lockshift/`, `.relockignore` → `.lockshiftignore`, `~/.config/relock/` → `~/.config/lockshift/`. A non-fatal migration hint is emitted on stderr when `.relock/` exists and `.lockshift/` does not.
- **Inline code directives**: `relock:ignore`, `relock:ignore-file`, `relock:use=` → `lockshift:ignore`, `lockshift:ignore-file`, `lockshift:use=`.
- **CBOM / SARIF identifiers**: `relock:*` → `lockshift:*`, `relockAssetId/v1` → `lockshiftAssetId/v1`, `RELOCK-` → `LOCKSHIFT-`.
- **Evidence domain separation**: `relock-evidence-v1` → `lockshift-evidence-v1`, `relock-evidence-head-v1` → `lockshift-evidence-head-v1`.
- **Web dashboard**: `X-Relock-CSRF` → `X-Lockshift-CSRF`, `X-Relock-Session` → `X-Lockshift-Session`, `relock_<port>_sid` → `lockshift_<port>_sid`, browser localStorage keys `relock-*` → `lockshift-*`.
- **Network probe identifiers**: `SSH-2.0-Relock` → `SSH-2.0-Lockshift`, `relock.invalid` → `lockshift.invalid`.
- **Agent contract**: `relock-agent-v1` → `lockshift-agent-v1`.
- **Environment variables**: `RELOCK_BIN` → `LOCKSHIFT_BIN`.

## Historical Records Preserved Unchanged

To preserve auditability and benchmark provenance, the following historical records were intentionally **not** rewritten:
- `KUANTUM-PROMPT.md`, `HANDOVER.md`
- `docs/decisions/0001-initial-architecture.md`, `docs/decisions/0002-stage5-release.md`
- `bench/held-out.sha256` and external held-out corpus path `~/.local/share/relock-held-out/`
- `bench/PROVENANCE.md` split salt `relock-stage1-split-2026-12-26-v1`
- `bench/results/stage1-dev.json` and `bench/results/v0.5.0-*.json`
- `lab/results/*`
- `spec/REVIEW.md` body (1-line header note added pointing to this ADR)
- Mentions of `relocksmith` where listed as an earlier 2026-12-26 candidate.

## Consequences

- Existing pre-`v0.6.0` workspaces using `.relock/` will see a clear EN/TR stderr hint instructing the user to rename `.relock/` to `.lockshift/`.
- Pre-`v0.6.0` inline `relock:ignore` / `relock:use=` directives must be updated to `lockshift:ignore` / `lockshift:use=`.
- Pre-`v0.6.0` signed evidence logs created under `relock-evidence-v1` / `relock-evidence-head-v1` are domain-separated from `v0.6.0+` (`lockshift-evidence-v1` / `lockshift-evidence-head-v1`).
- Repository remains strictly **`PRIVATE`** and unpublished until explicit owner instruction.
