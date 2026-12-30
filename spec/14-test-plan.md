# Test plan

A security tool that is wrong in silence does harm. This chapter says how we
find out where Lockshift is wrong, and how we speak about it. Rule ids are those of
06.

## 1. What must be true before a release

| # | Gate | Tool |
|---|---|---|
| G1 | `go vet`, race detector, unit, golden, property tests pass on Linux, macOS, Windows | CI |
| G2 | each fuzz target ran 10 min since its last change, corpus replayed | nightly |
| G3 | dev corpus: no metric below the last release by more than 1 point without a written reason | `lockshift-bench dev` |
| G4 | the three sample systems go through the whole journey, before/after as in §7 | e2e |
| G5 | key canary test (§8) finds nothing | e2e |
| G6 | budgets of §11 | bench machine |
| G7 | clean-install test (§12) | containers without Go |
| G8 | every number in README, docs, dashboard texts equals `bench/results/<version>.json` | `bench/check-numbers` |
| G9 | held-out set scored once, result published whether better or worse | milestone only |
| G10 | KB freshness ≤ 45 days at release, all `lab/results/` & `internal/kb/` paths resolve, zero `unverified` gates defaulted `on`/`off`, page-one disclaimer & `not legal advice` verified (`AU-20`) | CI |

## 2. Unit and table tests

- **One rule, at least five cases**: positive with constant argument; positive
  through alias import; positive with unresolved argument; negative with a local
  symbol of the same name; negative inside comment and string. A meta-test reads
  the rule registry and fails when a rule id has no such cases, no KB source, or
  no line in 06. It also fails on a rule in 06 that does not exist in code.
- **Lexers**: the trap list of 06 §1.2; invariant "concatenated token texts plus
  gaps = input bytes"; line and column checked against a second, naive counter.
- **Resolver**: each data-flow form allowed, and each form *not* followed, with
  the expected `unresolved(reason)`.
- **`warned` curves**: P-256, P-384, X25519 alone, X25519 inside a hybrid, unknown curve;
  no text for `warned` contains forbidden fear/certification terms (`"broken"`, `"unsafe"`, `"cracked"`, `"compromised"`, `"dead"`, `"Q-day"`, countdown strings, `"first"`, `"only"`, `"100%"`, `"quantum-safe"`, `"quantum-proof"`, `"certified"`, `"compliant"`, `"audit report"`, and Turkish `"kırık"`, `"kırıldı"`, `"güvensiz"`, `"tehlikeli"`, `"%100"`, `"sertifikalı"`, `"uyumlu"`, `"denetim raporu"`; `AU-20`).
- **`use` inference**: one case per row U1-U10 and one per "must stay unknown"
  line. Wrongly certain is a failure; unknown where a verdict was possible is a
  counted miss.
- **Config semantics**: nginx inheritance and default server; sshd `+ - ^` and
  `Match`; OpenSSL `? * - / DEFAULT`; Apache vhost merge; `java.security`
  property override; Postfix `master.cf -o`; missing directive (PostgreSQL,
  ELB policy, cert-manager, `openssl_sign`) where *absence* is the finding.
- **Version gates**: table test over 06 §6.2 at boundary −1, boundary, +1, with
  distribution suffixes (`3.0.13-0ubuntu3`, `3.5.4-1~deb13u1`), epochs, `rc`.
- **Risk** (07): hand-computed examples with a fixed clock; the date comes from an
  injected clock everywhere, no `time.Now()` in the engine.

## 3. Property tests

`testing/quick` or a small generator, seed printed on failure.

| Property | Statement |
|---|---|
| ids stable | adding blank lines, comments, reformatting, moving a function in the file does not change any asset id |
| ids distinct | two assets in one scan never share an id |
| order free | file walk order, parallelism (1, 4, 32 workers), map order: byte-identical `inventory.json` |
| scan twice | second scan: no new, no gone, only `last_seen` changes |
| monotone coverage | removing a file from the scanned set never turns `complete:false` into a cleaner result; assets there become `stale`, not `gone` |
| rename safe | renaming variables does not change findings (names are hints only); renaming columns may |
| comment neutral | inserting any corpus text as a comment changes nothing (except `lockshift:` directives) |
| patch pair | `forward` then `back` = original tree bytes; `forward` twice is refused |
| YAML | load → save → load keeps user fields, comments, key order; Lockshift-owned fields only change |
| CBOM | export → import = same assets for the fields CycloneDX can carry; list of lost fields is explicit |
| risk monotone | more secrecy years never lowers a band; more exposure never lowers a rank inside one band; `unknown` never ranks lower than the best known value |
| redactor | for random secrets in every known format, no window of 8 consecutive characters appears in any output |
| evidence | any single-bit change, line removal, swap or truncation before the head is detected (§9) |

## 4. Golden tests

`testdata/golden/<area>/<case>/{input/, args, stdout, stderr, exit, files/}`.
Updated only with `go test -update`; the reviewer sees the diff. Times, paths,
version strings are normalised. Areas: `scan`, `risk`, `plan`, `fix` (patches),
`report` (md, html, sarif, csv, cbom), `ci`, both languages, narrow terminal,
`NO_COLOR`.

- CBOM output is validated against the official 1.6 and 1.7 JSON schemas, SARIF
  against 2.1.0; schemas are vendored with their hash.
- **Handshake goldens**: recorded server flights (bytes) for T1-T10 of 06 §9.1,
  replayed by a loopback server. First set: the seven servers measured there.
  Each release adds nginx, HAProxy, Envoy, PostgreSQL, Postfix, OpenSSH 8.9 / 9.6
  / 10.x from containers. Verdict and stored bytes are compared.
- Turkish text: every message id exists in both languages, placeholders match (ASCII uppercase only),
  upper-casing uses the Turkish rule (`i → İ`) in TR and never on algorithm names.
- Compliance & wording goldens (`AU-20`): (a) page-one disclaimer & `"not legal advice"` across EN/TR templates, (b) 45-day KB staleness banner triggered at `--as-of = kb_date + 46d`, (c) `tr-advisory` prints `"no official text found (resmî metin bulunamadı)"` and refuses standalone `Q`, (d) separate `excepted` vs `suppressed` counts in management reports, (e) EN/TR field parity.

## 5. Fuzzing

Go native fuzzing. Oracle for all: no panic, no hang (> 1 s per 64 KiB), memory
≤ 64 × input + 32 MiB, and the stated invariant.

| Target | Extra invariant |
|---|---|
| each lexer (9) | tokens cover the input in order |
| each config reader, HCL, TOML, YAML front, Dockerfile, SQL DDL | parse(print(parse(x))) is stable where a printer exists |
| PEM/DER walker, PKCS#12, JKS, OpenSSH, PuTTY, PGP packets, JWK, age | never returns private field content; length fields larger than the rest are errors |
| TLS server flight parser, HRR, ServerKeyExchange, certificate message | verdict ∈ the closed list |
| SSH banner + KEXINIT | ≤ 10 lists, total ≤ 256 KiB |
| STARTTLS dialogues | state machine ends in ≤ 20 messages |
| CBOM, SPDX, SARIF, AWS, K8s, Vault importers | `value` / `data` contents never in the result |
| evidence reader, workspace reader | verify(x) = ok only for the untouched chain |
| suppression comment parser | no directive without rule id and reason |
| HTML report | output re-parsed: no script element or `on*` attribute from input |

Seeds: the dev corpus, one minimal valid file per format, every past crash.
Differential fuzzing where a second reader exists: Go lexer results versus
`go/parser`; certificate fields versus `crypto/x509` (public data only); YAML
versus the library.

## 6. The labelled corpus

### 6.1 Purpose and size

| Part | Files (minimum) | Content |
|---|---|---|
| Source, 10 languages: Go, Python, JavaScript/TypeScript, Java, Kotlin, C#, C/C++, Rust, PHP, Ruby | 40 per language | 20 with positives, 14 hard negatives, 6 unknown-use or unresolved |
| Configs and IaC | 120 | every row of 06 §7: `on`, `off-explicit`, `off-version`, `depends`, missing directive |
| Dependencies | 60 | every format of 06 §6.1, with transitive case and trap |
| Keys and certificates | 80 | generated at test time by a script with fixed parameters; see §8 |
| Imports, SQL, CI, shell | 60 | |

Plus **real repositories**: 20 public projects, 2 per language, pinned by commit
and *not copied* (list of URL, commit, path, licence); only a random sample of
places is labelled there (§6.5).

### 6.2 Independence

The weakness of every self-made benchmark is that the author of the rule writes
the test the rule passes. Therefore:

1. Labellers work from **library documentation and a one-page labelling guide**,
   not from 06, the rule files or Lockshift's output. A labeller has not written a
   rule for that language. Person or AI agent does not matter; separate session,
   no access to `internal/scan`, recorded in `bench/PROVENANCE.md`.
2. The case author writes code first, then labels. A second labeller labels
   blind. Agreement (Cohen's kappa on "finding yes/no", raw agreement on family
   and use) is published. Disputes go to a third; if still disputed the label is
   `ambiguous` and is not scored, but counted.
3. A label may only be changed in a pull request without rule changes, with a
   reason. `bench/LABEL_CHANGES.md` lists all. Labels fixed after seeing Lockshift's
   output are marked `post-hoc`.
4. Hard negatives are written against *any* scanner: MD5 cache keys, a class
   called `RSA`, algorithm names in docs, disabled-algorithm lists, `des` as a
   word, a mocked crypto module, verify-only code, generated code.

### 6.3 Split

- `bench/dev`: 70 %, public, used daily.
- `bench/held-out`: 30 %, stratified by language and case type, chosen by
  `sha256(case id + salt)` **before** the first rule is written. Kept encrypted
  or outside the repository; only the hash of the archive is committed at the
  start, so later changes would show.
- Scored at milestones only (beta, 1.0, each minor release), one run, by
  someone who does not then tune on it. Each run is a line in
  `bench/HELD_OUT_RUNS.md` with tool commit and full result.
- After a run, *aggregates per language* are shared with rule authors, never the
  failing cases. When a set was scored three times it is **burnt**: published,
  moved to dev, and a new one is written.
- If dev and held-out differ by more than 5 points of F1, README shows the
  held-out number and says so.

### 6.4 Label format

`<file>.labels.yaml` next to the file, never inside it (a comment would help
scanners and people guess).

```yaml
file: svc/wrap.py
scope: prod
labels:
  - id: py-0113-1
    span: [41, 43]           # lines where a reader would point
    family: RSA
    params: {bits: 3072}     # or unresolved
    kind: public-key-encryption
    role: encrypt
    use: data-encryption     # or unknown = "must be unknown"
    class: quantum           # quantum | weak | pqc | inventory
    must: true               # false = nice to have, not counted as a miss
negatives:
  - span: [12, 12]
    why: md5 as cache key
```

### 6.5 Matching a finding to a label

A finding matches a label when **all** hold: same file; the finding's line lies in
`span` ± 2 lines; same algorithm family after normalising (`prime256v1` = `P-256`,
`RS256` = RSA). Assignment is one to one, maximum matching, closest line first.

- Second finding on an already matched label = `duplicate`: reported separately,
  counted as a false positive in the strict score.
- Extra finding on a line with an `ambiguous` label: not scored.
- Class `inventory` findings are scored on their own, never mixed in.
- Finding in a file with no label for it: false positive. The scorer prints it, a
  human decides whether the *corpus* is wrong (then rule 6.2.3).
- Fields are scored **on matched pairs only**: `use`, `params`, `role`, `kind`.

Real repositories have no complete truth. Precision: a random sample of 100
findings per language judged by two people. Recall: 100 places per language drawn
from a *different* method (plain text search for a broad word list, random
sample, judged by hand). Reported as "estimated", with interval, never merged
into the corpus numbers.

### 6.6 Metrics

| Metric | Definition |
|---|---|
| Precision | TP / (TP + FP), high and medium confidence, scope prod |
| Recall | TP / (TP + FN), over labels with `must: true` |
| F1 | harmonic mean; shown only together with both |
| Hard-negative rate | share of negative spans with a finding |
| Use accuracy | correct `use` / matched pairs |
| **False certainty** | label says `unknown`, Lockshift gave a `use`; or the other verdict than labelled. The number we care about most |
| Honest unknown | label has a `use`, Lockshift says unknown: a miss, less bad |
| Params accuracy | exact bits/curve; `unresolved` where the label says so counts as right |
| Posture accuracy | exact posture for configs, exact verdict for probes |
| Coverage honesty | files planted as unreadable, broken, unsupported that appear in the coverage record: must be 100 % |

Per language **and** macro average (each language weighs the same). 95 % Wilson
interval with every proportion. `n` always shown. No average over code, configs
and keys: three separate tables.

Targets for 1.0, on held-out: precision ≥ 0.95, recall ≥ 0.85 per language,
false certainty ≤ 2 %, hard-negative rate ≤ 3 %. Targets are not results: they may
not be printed in README.

## 7. End-to-end sample systems

`samples/`, each with `docker-compose.yml`, `expected.yaml` (planted items with
rule id, step, before, after) and `run.sh`. Images pinned by digest. Where Docker
is missing the handshake part runs natively (Go servers, local Node) and the
report says which variant ran. Each sample has a banner: *deliberately
vulnerable, never deploy*.

### 7.1 `webshop` (solo/small team path)

nginx on Debian 12 → Go API → Python worker; Node front; OpenSSH; private CA;
PostgreSQL 18.

Before and after are what the run must show; they are not yet measured.

| # | Planted | Rule | Before | After |
|---|---|---|---|---|
| W1 | nginx, no curve line, OpenSSL 3.0 image | `X-BASE-CONFIG` | probe `classical-only` | image Debian 13: `hybrid-preferred` |
| W2 | second vhost with `ssl_ecdh_curve X25519:prime256v1` | `CFG-NGINX-GROUPS-OFF` | after W1 alone still `classical-only` | tiered list: `hybrid-preferred` |
| W3 | Go API built with Go 1.27 but `go 1.23` in `go.mod` | `GO-TLS-GODEBUG` | T1 alert | T1 SH 4588 after the `go` line changes |
| W4 | Node service `ecdhCurve: 'X25519'`, TLS 1.2 RSA suites | `JS-TLS-GROUPS-OFF`, `NET-TLS-RSAKT` | T1 alert, T8 accepted | T1 ok, T8 alert |
| W5 | Python worker: AES-GCM file key wrapped with RSA-OAEP, 3 sample files | `PY-RSA-ENC`, use data-encryption (U5) | old files open with the RSA key | new files hybrid; old files still open; re-wrap job converts and proves by count |
| W6 | wrapped key in `BINARY(256)` | `SQL-WRAPPED` | size budget fails in rehearsal | column widened by migration first |
| W7 | JWT RS256, sent as cookie | `GO-JWT-TOK`, `JS-JWT-TOK` | 07 band later/watch | not changed; plan shows size budget for ML-DSA-65 (3,309-byte signature, about 4.4 KB in base64url: over the 4,096-byte cookie) → advice, not patch |
| W8 | sshd `KexAlgorithms curve25519-sha256` | `CFG-SSHD-GROUPS-OFF` | KEXINIT without PQ | `mlkem768x25519-sha256` first |
| W9 | private CA RSA-2048, leaf RSA; a SHA-1 signed leaf | `CERT-KEY`, `CERT-SIG-SHA1-WEAK` | group 1 and forge-later apart | SHA-1 leaf replaced now; CA is a dated step |
| W9b | chain with a P-256 CA, private root | `CERT-P256-CA` | marked `warned`, text says the browser dates do not cover private PKI | P-384 or RSA-3072 CA step |
| W10 | PostgreSQL 18, `ssl = on`, no `ssl_groups` | `CFG-PG-GROUPS-DEFAULT-OFF` | STARTTLS probe classical | `ssl_groups` with PQ group |
| W11 | MD5 ETag, `rsa` in docs, test key in `testdata/` | none in plan | 0 to-dos | 0 |
| W12 | `mix()` ECDH helper without caller | `use` unknown | one question | answered in YAML, then ranked |
| W13 | `.env` with a WireGuard key, world-readable RSA key | `KEY-WG`, `KEY-EXPOSED` | path only in every output | |
| W14 | broken PHP file | coverage | exit 3, listed | fixed → complete |

The run asserts: exact set of planned items; each `forward.patch` applies on a
clean tree; services start; handshake verdicts; `back.patch` restores the
**before** verdict; evidence chain verifies; second scan marks items `gone` only
where the file was parsed.

### 7.2 `openlib` (community path)

A small file-encryption library in Rust with Python bindings: X25519 + Ed25519
API, format version byte, docs, CI that signs releases with cosign and GPG.
Expected: `use` stays unknown for the public API with "your users decide";
recipe adds a second format version, readers first, writers later; release
signing is its own step; STATUS page and badge contain counts, coverage and date,
no path of a contributor's machine; `lockshift ci` on a pull request adding an RSA
call: exit 1, on a pull request adding a suppression: shown.

### 7.3 `company` (company path)

Four systems: `portal` (critical, Java/Spring + ELB Terraform), `billing` (C#,
SAML, KMS list import), `iot-gateway` (C, firmware signing, MQTT, 20-year
devices), `reports` (PHP + Ruby, internal). Six vendors: one PQ-ready, one with a
date, one refusing, one silent and overdue, one with a contradicting CBOM, one
end-of-life. People: owner, approver, lead, auditor; one person is both owner and
approver on `portal`.
Expected: the firmware root in the long forge-later band **above** all token
items; the ELB listener without `ssl_policy` found; conflict between vendor CBOM
and probe shown; self-approval flagged; no `applied` without rehearsal unless
overridden with a reason; expired exception reopens and fails `lockshift ci`;
management page without jargon (word list check) and with the same totals as the
auditor's report; unconfirmed host: **zero packets** (asserted by a listener).

### 7.4 Handshake protocol for before/after

Same probe set, three runs each, all identical or the result is `unstable`.
Server under test and prober in one compose network, loopback only. Stored: verdict,
group, bytes, tool and library versions, raw first flights. A before/after claim
in the docs links to that file. `openssl s_client` (≥ 3.5) is the second witness
for T1 and T2: disagreement fails the test.

Middlebox cases from 09: ClientHello cut at 1, 100, 1,200 bytes; a proxy that
drops hellos > 1,400 bytes (must give `size-intolerant`, never `classical-only`);
one that drops by group id; a load balancer alternating two servers (`mixed`).

## 8. Secrets never leave

1. **Canary**: a script generates every key format of 06 §8.1 and embeds known
   private values. After running *all* commands (scan, plan, reports in every
   format, dashboard crawl, `--debug`, a forced panic, SARIF, evidence) search
   all output files, stdout, stderr, HTTP bodies, temp directories and the crash
   text for the private fields as raw bytes, hex (both cases), base64 at three
   alignments, base64url, decimal, and for SHA-1/256/512 of the whole file.
   Any hit fails the release.
2. Same with the K8s JSON (including `stringData`, `binaryData`, `last-applied-configuration`, `managedFields`, and `\u0064ata` escapes), CBOM `value` (JSON + XML), JWK `d`/`p`/`q`/`dp`/`dq`/`qi`/`oth`/`k`/`priv` (RFC 9964 AKP 32-byte seed, `CR-05`), and **embedded-secret config files** (`wg0.conf`, `.ovpn`, `terraform.tfstate`, K8s `Secret` YAML; `AT-09`).
3. `strace`-style test in CI on Linux across **`scan`, `fix`, `apply`, `back`, `import`, `report`, and `serve`** (`AT-26`): during `scan`, no `connect`, no `execve`, no write outside `.lockshift/` and temp dir, no open outside root; red-team cases verify `filter.<name>.clean` RCE block, out-of-workspace `repos[].path` rejection, `$XDG_CONFIG_HOME` hijack rejection, `::ffff:127.0.0.1` / `0.0.0.0` SSRF rejection, cross-port cookie risk mitigation, and `--format github` workflow-command injection escaping.
4. During `probe`: connections only to the confirmed address and port; DNS answer
   changed between check and connect (rebinding) → refused.
5. No test key in the repository: keys are generated in the test. The scan of
   Lockshift's own repository must therefore list zero private keys.

## 9. Evidence tampering

Start: a log of 200 lines, signed and unsigned.

| Attack | Unsigned chain | Signed | With anchored head |
|---|---|---|---|
| change one byte in line *k* | found, line named | found | found |
| delete, insert, swap, duplicate a line | found | found | found |
| delete oldest prefix lines (before genesis) | found (genesis mismatch, `AT-11`) | found | found |
| cut the last *n* lines | **not found by the chain alone** | not found alone | found |
| rewrite everything from *k* with fresh hashes | **not found** | found (**only** if key externally pinned) | found |
| replace the whole file with another valid log | **not found** | found (other key) | found |
| verification public-key substitution inside `.lockshift/` (`AU-20`) | – | found (pinned external key mismatch) | found |
| forge `actor_kind: "machine"` or forward-date clock (`AU-20`) | warning / self-asserted note | distinct-key check / forward warning | anchored commit/TSA |
| repeat 90-day renewal of `classical: broken` exception (`AU-20`) | CI exit `1` | CI exit `1` | CI exit `1` |
| CBOM export stripping `coverage_complete: false` / empty-scope exit `0` (`AU-20`) | CI fail | CI fail | CI fail |
| strip signatures (downgrade) | – | found (`--require-signed` / pinned CI check) | found |
| keep Ed25519, forge or drop ML-DSA, and the reverse | – | found, both must verify | found |
| reorder JSON keys, duplicate JSON keys, add spaces | found (exact bytes + dup-key reject) | found | found |
| clock set back / forward | note "time runs backwards / ahead" | note | note |
| two people append in parallel (git merge) | fork reported, `evidence merge` validates both sub-chains & writes merge entry; no silent sort | same (dual-signed) | |

The undocumented/undetected cells are tested **as documented limits**: `verify` must
print *"This verifies integrity and order of recorded entries up to head X; it does NOT prove unrecorded events did not occur or that the log was not truncated after X — compare X against your externally anchored report or signed git tag."* A test greps for that sentence (`CR-06`, `AU-08`).

## 10. Dashboard security

Automated against `lockshift serve` on a random port:

- binds 127.0.0.1/::1 only; no token → 401 on every route, static files included;
  token from the start URL moves to a cookie `HttpOnly; SameSite=Strict`, the URL
  is replaced; constant-time comparison; new token per start.
- `Host: evil.example`, `Host: 127.0.0.1.nip.io`, missing Host → 403 (DNS
  rebinding). `Origin` foreign, `null` or missing on writes → 403. `GET` never
  changes state. Simple-form content types → 415.
- Headers: `Content-Security-Policy: default-src 'none'` plus self with hashes,
  `X-Content-Type-Options`, `Referrer-Policy: no-referrer`, `frame-ancestors
  'none'`; no request to any other origin (checked with a headless browser log).
- Stored XSS: payloads in file names, symbols, certificate subjects and SANs, SSH
  banners, CBOM names, vendor answers, YAML notes; both languages; also the HTML
  report opened from disk, CSV (`=cmd()` prefix neutralised), Markdown STATUS
  (links, images), terminal output (ESC, OSC 8, bidi controls).
- Path traversal in every id and file parameter; oversized body; 1,000 parallel
  requests; slow client.
- Endpoints that must not exist: apply a patch, add `confirmed: true`, probe an
  unconfirmed host, read a file by path. Tested by route listing.
- Two tabs edit the same step: second write gets 409, no lost update.

## 11. Performance budgets

Machine and method are part of every number: CPU, cores, RAM, disk, OS, commit,
warm or cold cache, median of 5.

| Case | Budget |
|---|---|
| 1 million lines, all 10 languages, about 8,000 files, 4 cores, warm cache | < 30 s, < 1 GiB RSS |
| same, prefilter only (no crypto inside) | < 5 s |
| 100,000 lines (typical repo), `lockshift` with first advice | < 5 s |
| one 2 MiB file of the worst language | < 2 s |
| lock file, 64 MiB | < 5 s, < 256 MiB |
| repeat scan with cache of unchanged files | < 20 % of the first |
| probe of one host, all TLS probes | < 60 s, ≤ 16 connections |
| dashboard, 10,000 assets | first view < 1 s, filter < 200 ms |
| binary size | < 30 MB |

The million lines come from a deterministic generator (`bench/gen -seed 1`) that
mixes corpus files with neutral code in natural proportions, **and** from one real
large repository. A generator alone flatters the prefilter. Regression alarm at
+15 %. Hostile inputs (one 2 MiB line, 1,000-deep nesting, YAML bombs, ReDoS
strings) must stay within the per-file limit; Go's `regexp` is linear, and lexers
must have no backtracking.

## 12. Clean-install test

Fresh containers of Debian, Ubuntu, Alpine, Fedora, plus macOS and Windows
runners, **no Go, no git config, no network after download**:

1. follow the README install commands literally (extracted from the README by the
   test, so the text is what is tested);
2. verify checksum and signature as the README says; a changed byte must fail;
3. `lockshift version`, `lockshift doctor`, `lockshift` in the sample repository, HTML
   report, `lockshift serve` and one page load;
4. `HOME` read-only, path with spaces and `ğüşıöç`, not a git repository, a git
   worktree, a shallow clone, run as root and as normal user;
5. uninstall leaves only `.lockshift/`;
6. every command shown in README and docs is executed once, its output compared
   by shape. A document example that does not run fails the build.

The static binary is checked with `ldd` ("not a dynamic executable") and a
reproducible build: two machines, same hash.

## 13. Trials with people

Before 1.0, five people who did not build it, at least two without security
background: goal "find the first three things to fix in this repo and fix one",
thinking aloud, 30 minutes. We record where they stop. Pass: four of five finish;
nobody believes afterwards that "RSA is broken today", "the tool says we are
safe", or **"Lockshift certifies legal compliance / replaces an independent audit"** (`AU-24`). Results go into the docs with the number of people.

## 14. Honest numbers

- README shows a number only if `bench/results/*.json` contains it, with version,
  date, set (`held-out` / `dev`), n, interval, and a link to how it was made.
- Preferred sentence: *"On our own held-out set (n = 412 labelled places, 10
  languages, written by us, labelled independently of the rules) Lockshift 1.0 found
  87 % (83-90) of the places and 96 % (94-98) of its findings were right."* The
  figures in this example are invented to show the form and must be replaced.
- Always beside it: weakest language with its number, false certainty, what is not
  covered. Never: "detects all", "100 %", "quantum-safe", "zero false positives",
  a rounded-up figure, a best-language figure alone, a target as a result.
- No held-out run yet → the README says "not measured yet". Dev numbers are
  labelled "tuned on this set, expect less".
- Worse results are published in the same place as better ones.
- Speed: with the machine. Handshake sizes: measured or computed, said which.
- Claims about quantum computers and deadlines: source and date from the KB.

## 15. Fair comparison with other scanners

Only publish a comparison if all of this holds; otherwise publish none.

1. **Question first**: write down what is compared (finding places in code, or
   CBOM quality, or endpoint verdicts) before running. The journey after the list
   is not something scanners claim, so it is not scored against them.
2. **Tools**: current release, version and date noted, run by their own docs,
   default *and* the setting their docs recommend for this task. Not run: a tool
   whose licence forbids it, or which needs an account; it is listed as "not
   compared, because".
3. **Common ground**: each tool is scored only on languages and libraries its docs
   say it supports, in one table, and on the whole set in a second. Example:
   sonar-cryptography documents Java (JCA, BouncyCastle lightweight), Python
   (pyca/cryptography) and Go standard library; a zero for PHP there is not a
   weakness we may headline.
4. **Neutral set**: the held-out set, plus at least one set **not made by us**
   (for example a published ground-truth CBOM benchmark such as Cryben, if its
   licence allows, or the sample of real repositories). Ours alone is not enough:
   we chose the cases.
5. **Same scorer**, output mapped by a small public adapter per tool. Findings a
   tool reports at another granularity (component instead of occurrence) are also
   scored per file. Things labelled by us as inventory are not a false positive
   for a tool whose job is a full CBOM.
6. **Right to reply**: send maintainers setup and raw output two weeks before
   publishing; publish corrections with our error named.
7. Show where Lockshift loses. If it loses nowhere, assume the set is biased and look
   again.
8. Everything needed to repeat it is in `bench/compare/`: versions, commands, raw
   outputs, adapters. No logos, no adjectives.

Known related work, so we do not claim to be first: CBOMkit/sonar-cryptography;
CodeAnt's vendor benchmark of 11 tools (December 2026, `secondary` — URL & check
date to be added when benchmarked; more than half rule-test files, says so
itself); the Crypsy paper with the Cryben corpus (Go, Ruby, nginx;
https://arxiv.org/abs/2608.04857, checked `2026-12-26`, `secondary` / preprint
citation), which also reports how counting rules alone move recall: our
matching rules in §6.5 are written down for that reason (`AU-20`).

## 16. Layout and commands

```
bench/dev/<lang|config|deps|keys|sql|import>/<case>/   files + *.labels.yaml
bench/held-out.sha256   bench/HELD_OUT_RUNS.md   bench/PROVENANCE.md
bench/gen/   bench/score/   bench/compare/   bench/results/<version>.json
samples/{webshop,openlib,company}/
go test ./...                 unit, golden, property, short fuzz seeds
go run ./bench/score -set dev
./samples/run.sh webshop      e2e; needs Docker, else the native subset
```

CI: every push = `go test`, dev score, lint, own-repo scan. Nightly = fuzz, e2e,
performance, clean install, link check of KB sources. Weekly = version gates of
06 §6.2 against upstream (new releases open an issue, never change the KB alone).

Order of building: label guide and split **before** rules; lexers; Go, Python, JS;
configs and probe with `webshop`; then the other languages, each with its corpus
part first.
