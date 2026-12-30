# Architecture

Lockshift is a single statically linked **Go 1.27** binary with minimal external dependencies (`gopkg.in/yaml.v3` or comment-preserving YAML AST library, `golang.org/x/crypto/ssh`, and `golang.org/x/tools` only if needed). Go is chosen because its standard library ships maintained hybrid TLS (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), `crypto/mlkem`, `crypto/mldsa`, and `crypto/hpke` (`00`, `HANDOVER.md §4`).

## 1. Package layout (unified with `06` and `HANDOVER.md §7`)

```text
cmd/lockshift              CLI entrypoint, flag parsing, exit codes (0/1/2/3)
internal/model          canonical types (05), ID/collision/rename logic, JSON/YAML round trip
internal/kb             embedded knowledge base: algorithms, sizes, deadlines, profiles,
                        posture gates, products, recipes, oid_map, roots/ (CCADB/Mozilla)
internal/confirm        per-user local host confirmation store (~/.config/lockshift/confirmations.json)
internal/i18n           EN/TR message catalogs, Turkish casing helper (i → İ)
internal/scan           walker, limits, scope classifier, redactor, ignore rules, coverage record
  lang/go               go/parser + go/ast analyser
  lang/{python,js,java,csharp,c,rust,php,ruby}   hand-written lexers + resolvers (06 §1.2)
  deps/                 lock/manifest parsers, Dockerfile/image OpenSSL resolver (06 §6)
  config/               server/service configs: nginx, apache, haproxy, caddy, traefik, envoy,
                        sshd, postfix, dovecot, pg, mysql, openssl, cryptopol, javasec, vpn (06 §7)
  iac/                  IaC, K8s, CI, and shell rules: IAC-*, K8S-*, CI-*, SH-* (06 §7.1)
  keys/                 zero-decode structural PEM/DER/OpenSSH/PuTTY/PGP/age/JWK/keystore reader (06 §8)
  sql/                  DDL / migration column size scanner (06 §10)
  imp/                  CycloneDX 1.6/1.7, SPDX, SARIF, AWS KMS, K8s, Vault, keytool, CSV (06 §11)
internal/probe          raw ClientHello instrument R, Go TLS G, STARTTLS, SSH KEXINIT (06 §9)
internal/risk           two clocks, operational deadlines, warned, tie-breakers (07)
internal/plan           waves, dependencies, gates, effort ordering
internal/rehearse       loopback TLS server, split-hello & middlebox proxies, size budgets, --speed (09)
internal/fix            deterministic unified diff generation (forward/back), safe git check (10)
internal/evidence       SHA-256 hash chain, dual Ed25519 + ML-DSA-65 signing, fork merge (11)
internal/report         management, auditor, CBOM (1.6/1.7), SARIF, CSV, STATUS, badge (11)
internal/web            127.0.0.1 HTTP server, CSRF/Host/Origin guards, 409 locking, embedded UI (12)
bench/                  labelled corpus (dev / held-out hash), scorer, generators (14 §6)
samples/                deliberately vulnerable e2e systems: webshop, openlib, company (14 §7)
```

**Unified `iac/` decision:** All IaC, Kubernetes, CI signing, and shell keygen rules (`IAC-*`, `K8S-*`, `CI-*`, `SH-*` from `06 §7.1`) live in **`internal/scan/iac/`**, while server/service config parsers (`CFG-*` from `06 §7`) live in **`internal/scan/config/`**. This aligns `HANDOVER.md §7`, `06 §7.1`, and `13`.

**Dependency DAG (no circular imports):**
```text
cmd/lockshift → internal/web, internal/report, internal/fix, internal/rehearse,
             internal/plan, internal/risk, internal/probe, internal/scan,
             internal/evidence, internal/confirm, internal/i18n, internal/kb, internal/model
internal/web → model, kb, risk, plan, rehearse, evidence, report, i18n
internal/report → model, kb, risk, plan, evidence, i18n
internal/fix → model, kb, rehearse, evidence
internal/rehearse → model, kb, probe
internal/plan → model, kb, risk
internal/risk → model, kb
internal/probe → model, kb, confirm
internal/scan → model, kb
internal/evidence → model
internal/kb, internal/model, internal/confirm, internal/i18n → stdlib (+ yaml) only
```

## 2. Core Go module interfaces

Every engine package accepts an explicit **`Clock`** (`func() time.Time`) — no direct `time.Now()` calls inside engines (`14 §2`) — and a `context.Context` for cancellation and timeouts.

```go
package model

type Clock func() time.Time

func ComputeAssetID(kind, system, canonicalLocator, algFamily, role string) string
func ResolveCollisions(assets []Asset) []Asset
func MatchRenames(prev, curr []Asset) (matched []RenamePair, remainingPrev, remainingCurr []Asset)

// Safe repository inspection (never calls repo git hooks/fsmonitor).
type WorkspaceStore interface {
    LoadWorkspace() (*Workspace, error)
    LoadInventory() (*Inventory, error)
    SaveInventory(inv *Inventory) error
    LoadPlan() (*Plan, error)
    SavePlanAtomic(p *Plan, expectedVersion int) error // returns ErrConflict (HTTP 409)
}
```

```go
package kb

// Unified canonical provenance enum (aligned with 01, 02, 03; AU-13).
type Confidence string // "official" | "standard-derived" | "lab-measured" | "secondary" | "reasoning" | "unverified"

type SourceRef struct {
    URL           string     `yaml:"url" json:"url"`
    Title         string     `yaml:"title" json:"title"`
    Kind          string     `yaml:"source_kind" json:"source_kind"` // "agency"|"standards-body"|"expert-group"|"preprint"|"press"|"upstream-release"
    Checked       string     `yaml:"checked" json:"checked"`         // YYYY-MM-DD
    Confidence    Confidence `yaml:"confidence" json:"confidence"`
    ContentSHA256 string     `yaml:"content_sha256,omitempty" json:"content_sha256,omitempty"`
}

type Database interface {
    CheckedDate() time.Time
    IsStale(now time.Time, maxAgeDays int) (bool, int) // default maxAgeDays = 45
    Algorithm(nameOrOID string) (AlgorithmEntry, bool)
    Curve(name string) (CurveEntry, bool)
    VersionGate(component, version string) PostureGate
    Profile(id string) (ProfileEntry, bool)
    Recipe(id string) (RecipeEntry, bool)
    IsPublicRootSPKI(spkiSHA256 [32]byte) (PublicRoot, bool) // CERT-P256-CA
    OperationalDeadlines(kind string) []DeadlineEntry
}
```

```go
package scan

type Options struct {
    Root      string
    RepoID    string
    System    string
    Excludes  []string
    Scope     string // "prod" | "all" | ...
    OStores   bool   // opt-in /etc/ssl, /etc/ssh (keychains never)
    Timeout   time.Duration
    Limits    Limits // defaults from 06 §13
    NoCache   bool
}

type Scanner interface {
    Scan(ctx context.Context, opts Options) (*model.Inventory, error)
}
```

```go
package probe

type Authorizer interface {
    IsConfirmed(workspaceKey, address string, port int, proto, osUser string) (ConfirmEntry, bool)
}

type Prober interface {
    ProbeHost(ctx context.Context, h model.Host, opts ProbeOptions) (*ProbeResult, error)
}
```

```go
package risk

type Evaluator interface {
    Rank(inv *model.Inventory, ws *model.Workspace, profiles []kb.ProfileEntry, asOf time.Time) (*RiskReport, error)
}
```

```go
package rehearse

type Runner interface {
    Rehearse(ctx context.Context, step model.Step, opts Options) (*RehearsalResult, error)
    Benchmark(ctx context.Context, opts SpeedOptions) (*SpeedResult, error)
}
```

```go
package fix

type Generator interface {
    Generate(ctx context.Context, step model.Step) (*PatchBundle, error) // forward.patch, back.patch, README.md
    Apply(ctx context.Context, step model.Step, opts ApplyOptions) error // clean tree required
    Rollback(ctx context.Context, step model.Step, opts ApplyOptions) error
}
```

```go
package evidence

type Log interface {
    Append(entry Entry) (Entry, error)
    Head() (string, error)
    Verify(opts VerifyOptions) (*VerifyReport, error) // checks chain + dual sig + fork
    Merge(parentHeads [2]string, actor string) (Entry, error)
    SignHead(privPath string) (DualSignature, error)
}
```

## 3. Knowledge base (`internal/kb`) schema and governance

All algorithm facts, sizes, version gates, deadlines, profiles, recipes, and public root hashes ship **embedded inside the binary** (`//go:embed`) — zero runtime network calls (`00 §3`).

### 3.1 Layout

```text
internal/kb/
  meta.yaml                 kb_version, checked_date, freshness_limit_days (45)
  algorithms.yaml           families, OIDs, quantum/classical/warned rules, draft flags
  sizes.yaml                key/sig/ciphertext/cert bytes (with provenance: standard-derived | lab-measured)
  posture.yaml              library/OS/image version gates (06 §6.2, §6.3)
  deadlines.yaml            operational dates (e.g. P-256 CA browser distrust) + source + confidence
  profiles/                 canonical profile files: baseline-nist.yaml, us-cnsa-2.yaml, us-federal-omb.yaml,
                            eu-roadmap.yaml, de-bsi.yaml, fr-anssi.yaml, uk-ncsc.yaml, ca-cccs.yaml,
                            au-asd.yaml, sg-csa.yaml, kr-kpqc.yaml, jp-cryptrec.yaml, in-cert-in.yaml,
                            tr-advisory.yaml (AU-05)
  recipes/                  metadata for 08 recipes (min versions, size deltas, rule links)
  roots/public-roots.json   bundled CCADB / Mozilla NSS public CA root SPKI SHA-256 list (CERT-P256-CA)
  sources.yaml              central bibliography checked by CI link checker
```

### 3.2 Entry contract (every row requires provenance)

```yaml
- id: tls-group-x25519mlkem768
  iana_id: 4588
  family: X25519MLKEM768
  quantum: pqc
  classical: ok
  diversity: hybrid
  client_share_bytes: 1216
  server_share_bytes: 1120
  recommended: true
  sources:
    - url: "https://www.rfc-editor.org/rfc/rfc10024.html"
      checked: "2026-12-26"
      confidence: official
```

A CI meta-test fails the build if:
- any row lacks `sources[].url`, `sources[].title`, `sources[].source_kind`, `sources[].checked`, or valid `sources[].confidence`;
- any `sources[].url` is a bare domain homepage (without an allowlisted exception and written rationale, `AU-19`);
- any `profile` sets `binding: true` without ≥ 1 `confidence: official` non-homepage primary source (`AU-04`, `AU-19`);
- any rule in `06` has no corresponding KB source or unit test (`14 §2`);
- any `profile` tries to allow `ML-KEM-512` as default or weaken `classical: broken`.

### 3.3 Bundled public root list (`internal/kb/roots/`)

`CERT-P256-CA` (`06 §8.1`, `07 §1.3`) must distinguish **public CA chains** (subject to Apple/Microsoft/Chrome/Edge 2027 P-256 CA distrust dates) from **private PKIs** (outside browser rules).
- Contains **public SPKI SHA-256 hashes**, subject CN/O, trust-store source (`Mozilla NSS` / `CCADB`), and `checked` date — **no private keys, no live fetching**.
- Refreshed during KB maintenance PRs under the same two-reviewer governance rule.
- If a scanned/probed chain does not terminate in a recognised entry and is not clearly self-signed/internal, Lockshift marks `operational_deadline.scope = "unknown"` rather than guessing.

### 3.4 Freshness, updates, and two-reviewer governance

Because a compromised or stale knowledge base could steer many teams wrongly (`01 §9.4`):
1. **No silent auto-update:** Lockshift never downloads KB updates at runtime.
2. **45-day freshness check:** `kb.IsStale(asOf, 45)` flags any build whose `meta.yaml:checked_date` is > 45 days old, printing the mandatory page-one banner in CLI, dashboard, and reports (`01 §8.10`, `07 §3.4`).
3. **Weekly drift monitor (CI):** Checks upstream version gates (`06 §6.2`), RFC/FIPS status, and CCADB root list. Changes open a pull request — **never** commit automatically.
4. **45-day Turkey agency re-check (CI):** Scheduled job checks `kamusm.gov.tr`, `bddk.org.tr`, `usom.gov.tr`, `siberguvenlik.gov.tr`, `kvkk.gov.tr`, `resmigazete.gov.tr`, `btk.gov.tr`, and `tcmb.gov.tr` (opening a human-reviewed PR if new official text appears, `03 §5`, `AU-19`).
5. **Two-reviewer rule:** `CODEOWNERS` protects `internal/kb/**`. Every PR modifying `internal/kb/` requires **two independent human reviewers** (cryptography accuracy + source verification), passing schema validation, rule cross-check, and source-link check.

## 4. Untrusted input and defence-in-depth

Every external byte (scanned repo files, configs, certificates, private key files, live server flights, imported CBOMs, dashboard requests) is treated as hostile (`01 §9`, `14 §8`, `14 §10`):

| Boundary | Hard controls |
|---|---|
| Filesystem walk | Open below root handle (`os.Root` in Go 1.24+), no symlinks escaping root, regular files only (no FIFOs/devices), skip Unix hardlinks (`nlink > 1`, `AT-16`), pinned `os.Root` handle through `renameat` |
| Zero execution | Never runs `setup.py`, Gradle, `go list`, `helm`, `terraform`, or target repo hooks/`core.fsmonitor`/`filter.*`/`diff.*` (`AT-01`) |
| Resource limits | `2 MiB` source, `64 MiB` lockfile, `256 MiB` import (streamed), `10m` default whole-scan timeout, nesting caps (JSON 200, YAML 64, XML/HCL/TOML/SQL 64, ASN.1 32), wrapped `yaml.v3` decoder w/ `64 MiB` absolute expansion cap, config `include` cycle/depth `8`/`4 MiB` cap, XML DTD/entity expansion disabled globally (`AT-13`), linear-time `regexp` only, goroutine panic recovery without argument dumps (`AT-10`) |
| Private keys | Fixed `1 MiB` buffer via `io.LimitReader` (never `io.ReadAll`), structural skip-by-length parser (never `x509.ParsePKCS8PrivateKey`), `defer clear(buf)`, `GOTRACEBACK=none` around key parsing, no hash of file/private bytes, extended redactor on all `evidence` snippets (`AT-10`) |
| Network probes | Local user-bound confirmation store only, `.Unmap()` + full special-IP blocklist + resolve-once pinned IP dialer, `≤ 16` sequential conns/host, wire byte caps, `5 s` conn / `60 s` host timeout (`AT-05`, `AT-15`) |
| Output encoding | Escaped HTML/JS + strict CSP (incl. `base-uri 'none'; form-action 'self'; object-src 'none'`), CSV formula neutralisation (`;`/`|`/`＝` safe, `AT-20`), Markdown/GitHub workflow escaping (`AT-14`), centralized terminal sanitizer for C0/C1/OSC-52/bidi (`AT-19`) |
| Fuzzing | Native Go fuzz targets on every lexer, config/DDL reader, key/cert walker, TLS/SSH/STARTTLS parser, importer, suppression parser, HTML renderer (`14 §5`) |

## 5. Static binary distribution and reproducible builds

### 5.1 Reproducible build command

```sh
export CGO_ENABLED=0
export GOTOOLCHAIN=go1.27.5
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)

go build \
  -mod=readonly \
  -trimpath \
  -buildvcs=false \
  -ldflags="-s -w -buildid= \
    -X lockshift/internal/buildinfo.Version=${VERSION} \
    -X lockshift/internal/buildinfo.Commit=${COMMIT}" \
  -o "dist/lockshift_${GOOS}_${GOARCH}${EXT}" \
  ./cmd/lockshift
```

- `KBDate` is **never** overridden by `-ldflags` (`AT-26`) — it is read strictly from the embedded `internal/kb/meta.yaml:checked_date`.
- **Verification:** Two independent builds on different machines with the same commit and pinned `GOTOOLCHAIN` must produce byte-identical SHA-256 hashes (`14 §12`); release notes publish the second independent builder's attestation/hash (`AU-19`).
- **Static link check (Linux):** `ldd dist/lockshift_linux_amd64` reports `"not a dynamic executable"`.
- **Binary size budget:** `< 30 MB` per platform (`14 §11`).

### 5.2 Release matrix and artifacts

Targets: `linux/{amd64,arm64}`, `darwin/{amd64,arm64}`, `windows/{amd64,arm64}`.
Each release attaches:
1. Archive (`.tar.gz` / `.zip`) containing the single binary + `LICENSE` + `README.md`.
2. `SHA256SUMS` covering all archives.
3. Detached dual release signature (Ed25519 + ML-DSA-65) over `SHA256SUMS`.
4. CycloneDX SBOM of Lockshift itself (`lockshift.cdx.json`) generated during build.
5. Signed `kb-manifest.json` enumerating `meta.yaml:checked_date`, SHA-256 of `internal/kb/`, and the exact count/list of `secondary` and `unverified` entries shipped in the release (`AU-19`).
6. `bench/results/<version>.json` provenance for every published accuracy/speed claim (`14 §14`).

**Distribution policy (`HANDOVER.md §4`, `§8`):** Repository stays **private** and **no packages are published** to npm, PyPI, Homebrew, or container registries until the owner explicitly approves opening and confirms the final package name. Clean-install verification (`14 §12`) runs in fresh Debian, Ubuntu, Alpine, Fedora, macOS, and Windows environments with no Go toolchain and no post-download network access.
