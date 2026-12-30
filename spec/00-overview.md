# Lockshift: specification

State of knowledge: **2026-12-26**. Claims across this specification carry provenance tags (`official` | `standard-derived` | `lab-measured` | `secondary` | `reasoning` | `unverified`) with source URL and checked date (`13 §2`).

Lockshift takes a team from "where do we even use RSA?" to "this is replaced, here is the proof", for the move to post-quantum cryptography.

Tagline: change the locks before they break.

## 1. What problem it solves

Many tools list quantum-vulnerable cryptography. The list is only the first part of the work. What teams lack is everything after it: which item first, who does it, what breaks, how to go back, how to show it was done. Lockshift owns that journey:

1. **Map** all cryptography in one model: code, dependencies, configs, live TLS and SSH endpoints, certificates, key files, tokens, data at rest, vendors.
2. **Rank** by how long the data must stay secret, how exposed it is and how hard it is to change. Two clocks, never mixed: steal-now, read-later (key exchange, encryption) and forge-later (signatures, identity).
3. **Plan**: ordered steps with owner, date, dependencies, effort and the profile that sets the planning date.
4. **Rehearse** before touching anything: real handshakes on this machine between a copy of the planned configuration and a set of old and new clients; size budgets for headers, cookies, columns, packets.
5. **Change** by patches the user reads and applies — **hybrid first** (classical and post-quantum locks combined) — each with a matching way back.
6. **Prove** each step: scan and probe again, compare, record in an append-only evidence log that can be signed.
7. **Report** to managers and external assessors, export a cryptography inventory (**CBOM**, Cryptography Bill of Materials — like an SBOM for encryption), and guard against new vulnerable use in CI.

## 2. Three kinds of user, three guided paths

| | Solo developer | Open-source community | Company |
|---|---|---|---|
| Start | `lockshift` in a repo, 1 command | `lockshift` in a repo, answers public | workspace with many systems |
| First result | under a minute: 3 things to do now | public status page + issues to file | inventory by system and owner |
| Decides | alone | maintainers, by pull request | roles: owner, approver, security-lead, auditor |
| Plan | a checklist | milestones and good-first-issues | waves with dates, exceptions, vendors |
| Proof | green check in CI | badge with a link to the evidence file | evidence log, reports, CBOM |

The paths differ in wording, defaults and what is hidden. The engine is one.

## 3. Principles (hard rules)

- **No home-made cryptography.** Only standard algorithms (never an unapproved or custom cryptographic **primitive** — building block such as a cipher, KEM, or signature) through maintained libraries. The tool never suggests a primitive outside the knowledge base.
- **Keys stay unseen.** A private key found on disk is reported by path, type, size and permissions. Its content is parsed in memory for the type only and never printed, copied, hashed into an output or logged. (A hash of a private key is a fingerprint an attacker can test guesses against, so none is stored; the public part's fingerprint is stored when it can be derived.)
- **Local at runtime.** No telemetry, no runtime network access except probes of hosts the user listed and confirmed. The knowledge base ships embedded inside the binary. (Optional weekly/45-day upstream drift checks run in Lockshift's own build/CI maintenance pipeline, never in the user's binary; `13 §3.4`.)
- **Probe only what is yours.** A host must be listed in `.lockshift/workspace.yaml` **and** confirmed by the **local OS user** in the per-user confirmation store outside the repository (`~/.config/lockshift/confirmations.json`, respecting a validated `$XDG_CONFIG_HOME` that is never inside any repo/workspace; `01 §9.1`, `05 §1.1`, `06 §9`). A cloned `workspace.yaml` never grants permission to probe a host. No IP ranges, no discovery scan.
- **Patches, not edits.** Lockshift writes `.patch` files. Applying is `git apply` by the user, or `lockshift apply` after an explicit yes, on a clean tree only.
- **Hybrid first.** Classical and post-quantum together, so a flaw in either alone does not expose the data.
- **Say what is unknown.** Every finding has a confidence; every area not looked at is listed under "not covered". An empty list never reads as "safe".
- **No fear.** RSA-2048 is not publicly known to be broken by anyone today. Texts state estimates with source and date — no single "Q-day", no countdowns, and no unsupported "first" or "only" claims.
- **No certificate, not legal advice.** Lockshift is not an audit, accreditation, certification, or legal advice; regulatory profiles do not establish legal compliance. High-value and regulated systems require review by a qualified cryptography specialist. Every report says so on page one.
- **Swap again.** The new algorithms can also fall. What matters most is being able to change: each recipe leaves the algorithm in one configurable place, and the plan tracks `lattice-only` dependence as its own item.

## 4. What Lockshift does not do

Quantum key distribution; random number hardware; blockchains' consensus changes; breaking anything; managing production keys; deploying.

## 5. Specification map

| Chapter | File | Scope |
|---|---|---|
| 00 | `spec/00-overview.md` | Problem, three guided paths, hard rules |
| 01 | `spec/01-threat-model.md` | Quantum threat model, Dec 2026 ECC question, Nov 2026 lattice papers, attacker model |
| 02 | `spec/02-standards-algorithms.md` | FIPS/SP standards, RFCs vs drafts, parameter sizes, library support matrix |
| 03 | `spec/03-timelines-regulation.md` | Global and Turkish timelines, regulatory profiles |
| 04 | `spec/04-users-paths.md` | Solo, community, and company journeys; executive one-pager (EN/TR) |
| 05 | `spec/05-asset-model.md` | Asset/workspace model, IDs, JSON Schemas, multi-repo, CycloneDX CBOM mapping |
| 06 | `spec/06-detection.md` | Code, dependency, config, IaC, key, probe, SQL, and import detection rules |
| 07 | `spec/07-risk.md` | Two clocks, operational deadlines, `warned`, worked Mosca examples, tie-breakers |
| 08 | `spec/08-recipes.md` | Migration recipes with patches, deltas, rehearsal, verification, rollback |
| 09 | `spec/09-rehearsal.md` | Loopback handshake lab, middlebox tests, size budgets, `go/stop`, traffic logs |
| 10 | `spec/10-patch-apply-rollback.md` | Patch generation, staged rollout, rollback rehearsal, recovery |
| 11 | `spec/11-organisation.md` | Roles, exceptions, suppressions, vendor questionnaire, evidence, reports (EN/TR) |
| 12 | `spec/12-interface.md` | Canonical CLI verbs/flags/errors, dashboard wireframes, accessibility, security |
| 13 | `spec/13-architecture.md` | Go package layout, interfaces, `internal/kb` governance, reproducible builds |
| 14 | `spec/14-test-plan.md` | Test gates, corpus, fuzzing, sample systems, tampering, performance budgets |
