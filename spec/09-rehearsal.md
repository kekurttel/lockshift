# Rehearsal

"What would break?" is answered on the user's machine **before** any change is applied. Lockshift runs real handshakes on loopback (`127.0.0.1` / `::1`), replays middlebox failure modes, checks size budgets against limits found in the user's own configs and schemas, optionally benchmarks local speed, and outputs an explicit `go`, `go with conditions`, or `stop` verdict.

Rehearsal **never** contacts external hosts or mutates target configs.

## 1. Handshake lab

Lockshift launches a TLS server on an ephemeral loopback port (`127.0.0.1:0`) configured with the **planned** parameters (parsed from the config/recipe: TLS versions, group list incl. flat `:` vs tiered `/`, certificate type, chain length) and runs the fixed client matrix below — then repeats the exact same matrix against **today's** parameters for a before/after diff.

### 1.1 Client matrix

| Client profile | TLS | Groups offered (wire IDs) | Key shares sent | Why you care / models |
|---|---|---|---|---|
| `modern-hybrid` | 1.3 | `[4588, 29, 23]` | `4588` (`X25519MLKEM768`) + `29` | Today's Chrome/Edge/Firefox/Go 1.24+/OpenSSL 3.5+ users |
| `modern-classical` | 1.3 | `[29, 23, 24]` | `29` (`X25519`) | Recent browsers/tools without PQ support yet (probe `T5`) |
| `hrr-x25519-only` | 1.3 | `[4588, 29]` | **`29` only** | Catches flat `:` vs tiered `/` trap! HRR→4588 = preferred; SH→29 = supported, not preferred (`T2`) |
| `hrr-empty` | 1.3 | `[4588, 29, 23, 24]` (and reverse) | **none** | Forces a retry (**HRR**) so the server reveals its true group order (`T3a/T3b`) |
| `p256-hybrid` | 1.3 | `[4587, 23]` | `4587` (`SecP256r1MLKEM768`) | Clients preferring NIST P-256 hybrid |
| `cnsa-hybrid` | 1.3 | `[4589, 24]` | `4589` (`SecP384r1MLKEM1024`) | Long-lived secrecy / transitional CNSA-like buyers (`01 §8.2`) |
| `cnsa-pure` | 1.3 | `[514]` | `514` (`MLKEM1024`) | Only needed for US National Security / CNSA 2.0 buyers; safe to fail on normal web apps |
| `tls12-ecdhe` | 1.2 | `ecdhe` (`29, 23, 24`) | n/a | Older TLS 1.2 clients (`T7`) |
| `tls12-dhe` | 1.2 | `dhe` | n/a | Legacy TLS 1.2 DHE clients (`T9`, `OP-35`) |
| `tls12-rsa` | 1.2 | none (`TLS_RSA_WITH_*` only) | n/a | Detects RSA key-transport risk (no forward secrecy; `T8`) |
| `legacy-tls11` | 1.1 | none | n/a | Verifies TLS 1.1/1.0 is **rejected** (`NET-TLS-OLD-WEAK`) |
| `session-resume-hrr` | 1.3 | `[4588, 29]` | `29` + PSK ticket | Verifies stateless HRR cookie & session resumption across workers (`OP-35`) |
| `mldsa-44/65/87` | 1.3 | `[4588, 29]` | `4588` | ML-DSA leaf + intermediate cert chains (optional mTLS client-cert variant; Go 1.27.5 & OpenSSL ≥ 3.5) |
| `draft-kyber-neg` | 1.3 | `[25497]` (`X25519Kyber768Draft00`) | `25497` | Negative check: obsolete draft must **not** be accepted as migrated |
| `mlkem512-neg` | 1.3 | `[512]` (`MLKEM512`) | `512` | Policy check (`01 §8.4`): server must **not** offer/accept `MLKEM512` by default |

**TLS engine backends:**
- Primary: Go `crypto/tls` + Lockshift's raw ClientHello instrument **R** (`06 §9.1`, valid ephemeral shares via `crypto/ecdh` and `crypto/mlkem`).
- **Go 1.27.5 ML-DSA TLS status (`lab-measured`, 2026-12-26, `lab/results/go-1.27.5-tls.txt`):** Go 1.27.5 `crypto/tls` **natively serves and validates ML-DSA certificate chains** over TLS 1.3 with `X25519MLKEM768`! Measured chains (single-SAN lab certs): `ML-DSA-44` (`totalChainDER = 7,945 B`), `ML-DSA-65` (`totalChainDER = 11,003 B`), `ML-DSA-87` (`totalChainDER = 14,919 B` — exceeds IW10 `14,600 B`!), and hybrid `P-384 CA + ML-DSA-65 leaf` (`totalChainDER = 2,754 B`). Go 1.27.5 also supports `SecP256r1MLKEM768` (`4587`), `SecP384r1MLKEM1024` (`4589`), and opt-in `MLKEM1024` (`514`).
- Secondary witness: when `openssl` ≥ 3.5 is installed on the host, Lockshift optionally runs `openssl s_server` / `s_client` to cross-verify `T1`, `T2`, and ML-DSA chains (`14 §7.4`).

**Per-client reported fields:** `result` (`ok | fail | unexpected-ok`), `tls_alert` (numeric + name), `negotiated_version`, `negotiated_group` (name + IANA ID), `hrr_triggered` (`bool`), `client_hello_bytes` (measured), `server_flight_bytes` (measured), `round_trips_measured` (wire exchanges observed on loopback), `extra_rtt_iw10_computed` (**always labelled `computed, not measured`** — see §1.4).

### 1.2 Split ClientHello simulation

A loopback TCP proxy forwards bytes between client and server while slicing the ClientHello across two or more TCP segments with a small inter-segment delay (default 5 ms):

| Cut point | Failure mode tested |
|---|---|
| `1 byte` | Pathological byte-by-byte stream framing |
| `5 bytes` | Split right after the TLS record header |
| `100 bytes` | Split inside extensions before `key_share` |
| `1,200 bytes` | Split inside the `1,184`-byte `ML-KEM-768` share within `X25519MLKEM768` (`T1 = 1,395 B` in `lab/results/probe-instrument-r.txt`, `CR-20`; actual cut adjusted dynamically to mid-`key_share`) |
| `1,400 bytes` | Classic single-MSS TCP packet boundary |
| `CH2` / server flight | Also splits post-HRR second `ClientHello` (`CH2 = 1,506 B` measured) and large server `Certificate` flights (`OP-35`) |

Pass criterion: identical negotiated group and version as the unsplit run. Timeout/reset/parse error → `stop` (framing bug in server/proxy).

### 1.3 HelloRetryRequest (HRR) simulation

- `hrr-x25519-only` (T2) verifies the server's **preference tiering**, distinguishing flat OpenSSL syntax `X25519MLKEM768:X25519` (accepts `X25519` without HRR!) from tiered syntax `X25519MLKEM768 / X25519` (triggers HRR — server asks client to retry with a bigger key share — and upgrades to `X25519MLKEM768`).
- HRR is recognised strictly by the RFC 8446 §4.1.3 fixed `random` sentinel (see footnote[^hrr]).
- Lockshift records: HRR triggered (yes/no), requested group, extra RTT (`+1 RTT`, **measured** on loopback for HRR itself), and whether the second ClientHello succeeds without stateless-cookie/session errors.

[^hrr]: RFC 8446 §4.1.3 HRR `ServerHello.random` sentinel: `CF 21 AD 74 E5 9A 61 11 BE 1D 8C 02 1E 65 B8 91 C2 A2 11 16 7A BB 8C 5E 07 9E 09 E2 C8 A8 33 9C`.

### 1.4 Large certificate chain & IW10 overflow (`computed, not measured`)

Lockshift tests chain sizes representing classical baselines vs ML-DSA chains (lab-measured tiny single-SAN DER leaf certs, OpenSSL 4.1.1, 2026-12-26, `lab/results/sizes-openssl-4.1.1.txt`):

| Algorithm | Leaf DER (`lab-measured`, OpenSSL 4.1.1) | Leaf + 1 intermediate (`lab-measured`, Go 1.27.5) | Leaf + 2 intermediates (est.) |
|---|---|---|---|
| RSA-2048 | 824 B | 1,648 B | ~2,459 B |
| P-256 | 427 B | 857 B | ~1,272 B |
| P-384 | 490 B | 977 B | ~1,452 B |
| ML-DSA-44 | 4,024 B | 8,048 B | ~12,059 B |
| ML-DSA-65 | 5,553 B | 11,106 B | ~16,646 B |
| ML-DSA-87 | 7,511 B | 15,022 B | ~22,520 B |

*(Lab-measured tiny single-SAN certs from `lab/results/sizes-openssl-4.1.1.txt` and `lab/results/sizes-go-1.27.5.txt`, 2026-12-26. Note: minor ±100 B variation across `go-1.27.5-tls.txt` (`ML-DSA-44` 2-cert `7,945 B`) vs `sizes-go-1.27.5.txt` (`8,048 B`) reflects Subject/SAN differences (`OP-35`). In Go 1.27.5 TLS loopback, `ML-DSA-87` root+leaf alone measured `14,919 B`, already exceeding IW10 `14,600 B`! Real certificates with multiple SANs, SCTs, and OCSP/CRL/policy URLs are larger — pass `--mss` and include stapled OCSP/SCT overhead when known.)*

**IW10 extra round-trip calculation (ALWAYS labelled `computed, not measured`):**
*Plain English:* **IW10** (`10 × 1,460 B ≈ 14.6 KB`) is how much data a server can send in its very first burst of packets before waiting for an acknowledgment. If your certificate chain exceeds it, the handshake pauses for extra round trips (`NV-09`). Under standard TCP slow start (`CR-14`):
```
iw10_bytes   = 10 × mss_bytes             (default mss_bytes = 1460 → 14,600 B; lower for IPv6/VPN)
extra_rtts   = max(0, ceil(log2(server_flight_bytes / iw10_bytes + 1)) - 1)
extra_rtt_iw10_basis = "computed, not measured"
```
Examples: `≤ 14,600 B → 0`, `14,601–43,800 B` (incl. `ML-DSA-87` `15,057 B`) `→ 1`, `43,801–102,200 B → 2`. Every CLI line, JSON record, dashboard card, and report containing `extra_rtt_iw10_computed` MUST display **`(computed, not measured)`** because loopback has near-zero RTT and does not model real WAN congestion windows, packet loss, TLS record framing/compression, or middlebox pacing.

### 1.5 Middlebox simulation

| Fault injector | Behavior | Required Lockshift verdict |
|---|---|---|
| `drop-large-hello` | Drops any ClientHello > `1,400` bytes (TCP silence / timeout) | `size-intolerant` (**never** `classical-only`!) |
| `rst-large-hello` | Sends TCP RST for ClientHello > `1,400` bytes | `size-intolerant` |
| `drop-group-4588` | Drops ClientHello containing codepoint `4588` even when padded `T6` passes | `unknown (possible group filter)` |
| `strip-keyshare` | Strips unknown `key_share` entries silently | `protocol-error` or `hrr` observation recorded |
| `lb-alternating` | Alternates between a hybrid server and a classical-only server | `mixed` (**never** `hybrid-preferred`!) |

## 2. Size budgets

Every recipe in `08` declares the artifact bytes it changes. Lockshift compares the projected size against limits **found in the user's own config/schema files** (preferred), or documented defaults clearly marked `(default, not found in repo)`.

Reference sizes (OpenSSL 4.1.1 lab-measured, `2026-12-26`, `lab/results/sizes-openssl-4.1.1.txt`):
- `ML-KEM-768`: SPKI DER `1,206 B`, Ciphertext `1,088 B`
- `ML-KEM-1024`: SPKI DER `1,590 B`, Ciphertext `1,568 B`
- `ML-DSA-44`: SPKI DER `1,334 B`, Sig `2,420 B` (`~3,227 B` base64url), Leaf DER `4,024 B`
- `ML-DSA-65`: SPKI DER `1,974 B`, Sig `3,309 B` (`~4,412 B` base64url), Leaf DER `5,553 B`
- `ML-DSA-87`: SPKI DER `2,614 B`, Sig `4,627 B` (`~6,170 B` base64url), Leaf DER `7,511 B`
- `SLH-DSA-SHA2-128s`: SPKI DER `50 B`, Sig `7,856 B` (`~10,475 B` base64url)

| Surface | Limit checked | Default (marked if not from repo) | Formula / failure example |
|---|---|---|---|
| Browser cookie | Cookie byte limit (incl. attrs!) | `4,096 B` | `len(name) + 1 + b64u(len(header)) + 1 + b64u(len(payload)) + 1 + b64u(sig_bytes) + len(attrs)` (`CR-13`, `OP-15`). **`ML-DSA-44` sample `Set-Cookie` = `3,579 B` (WARN — verify with real claims + attrs); `ML-DSA-65` = `4,764 B` (`4,704 B` JWT, `jwt-sizes-go-1.27.5.txt`) > `4,096 B` → `FAIL`**. Also check sum of all domain cookies (`Cookie:` header). |
| nginx | `large_client_header_buffers` (req) **+ `proxy_buffer_size` / `fastcgi_buffer_size` / `grpc_buffer_size` (resp)** | `4 × 8 KiB` (req) / **`4–8 KiB` (resp!)** | Large `ML-DSA-65/87` `Set-Cookie` or `WWW-Authenticate` response headers trigger **`502 Bad Gateway`** (`OP-15`) |
| Apache httpd | `LimitRequestFieldSize` | `8,190 B` | Single request header line |
| Node.js | `--max-http-header-size` | `16,384 B` (16 KiB) | Sum of all request headers |
| HAProxy | `tune.bufsize` | `16,384 B` | Entire request/response buffer incl. headers |
| Envoy | `max_request_headers_kb` / `max_response_headers_kb` | `60 KiB` | Total request / response headers (`OP-15`) |
| AWS ALB / CDN / WAF | Header limits (cloud default) | `16 KiB` single / `64 KiB` total | Confirm against current provider docs (incl. response headers) |
| Server heap / concurrency | Per-handshake TLS memory | Warn on `+50%+` delta | Go 1.27.5 lab benchmark (`go-1.27.5-tls-bench.txt`): `X25519MLKEM768` heap `+61–65%` (`74.1 → 119.5 KB/op`); `ML-DSA-87` `219.7 KB/op` (`OP-16`) |
| SQL columns (`06 §10`) | `BINARY(N)`, `VARBINARY(N)`, `VARCHAR(N)` | From DDL | `raw_bytes` (binary) or `ceil(raw_bytes * 4 / 3)` (base64 text); `BINARY(256)` fails ML-KEM-768 ciphertext (`1,088 B`) & ML-DSA-65 sig (`3,309 B`) |
| DNS / UDP | EDNS0 / UDP payload | `1,232 B` (Flag Day) / `512 B` legacy / `1,472 B` Ethernet MTU | Truncation (`TC=1`) → TCP fallback |
| QUIC / DTLS | Initial datagram MTU | `1,200 B` (QUIC minimum) | ClientHello with `X25519MLKEM768` (~1,379 B) spans > 1 datagram; triggers amplification/retry budget check |
| MQTT / CoAP | Broker max packet / UDP MTU | Broker config or `1,152 B` (CoAP) | Flag for `stop` / `condition` if payload exceeds |
| QR codes / smart cards / HSM buffers | Not measurable locally | n/a | Listed explicitly as **`question`** ("verify hardware buffer limit with vendor") |

## 3. Speed benchmark (`lockshift rehearse --speed`)

`lockshift rehearse --speed` runs local micro-benchmarks and loopback handshake timings, printing classical, hybrid, and pure PQ side by side:
- **Operations timed:** `keygen`, `encap`, `decap` (X25519, P-256, P-384, ML-KEM-768, ML-KEM-1024, X25519MLKEM768); `sign`, `verify` (RSA-2048, P-256, Ed25519, ML-DSA-44/65/87); full TLS 1.3 loopback handshake (RPS & p50/p95 latency).
- **Methodology:** 100 warmup ops (or 100 ms), 1,000+ timed ops (or 1 s window), reports median + p95 + exact machine tuple (`OS`, `kernel`, `CPU model`, `cores`, `Go version`, `OpenSSL version`, `date`).
- **Rule:** Documentation cites speed numbers **only** from recorded `lab/results/` files with that machine tuple — never synthetic estimates.

## 4. Decision criteria: `go` / `go with conditions` / `stop`

Synthetic fault-injector self-tests (§1.5: confirming the *probe* classifies `drop-large-hello` as `size-intolerant` and `lb-alternating` as `mixed`) are evaluated **separately** from the target verdict so `go` remains reachable (`OP-16`). Passing `--stage observe|allow|prefer|disable` enforces stage-specific gates:

| Verdict | Triggered when **any** condition holds | Required action |
|---|---|---|
| **`stop`** | (a) `modern-hybrid` fails handshake; (b) **`--stage prefer` or `disable`** and `hrr-x25519-only` stays classical (flat `:` list); (c) server accepts `MLKEM512` by default; (d) server accepts **`legacy-tls11`** or **`draft-kyber-neg`** as migrated (`OP-16`); (e) config fails syntax check / bad group name (`X-GROUPS-FATAL`); (f) split `ClientHello`/`CH2`/server-flight fails framing; (g) a hard size budget overflows (`FAIL`, e.g., cookie > 4,096 B or SQL column too narrow); (h) rollback (`back.patch`) fails to restore baseline verdict; (i) `tls12-ecdhe` fails when stage `< disable` | Blocks `applied` in company workspaces. Fix config/size limit, re-rehearse, OR an `approver` overrides with written reason (logged to `evidence.jsonl` as **`override`** with `gate_bypassed: "rehearsal"`, `OP-33`) |
| **`go with conditions`** | All core handshakes pass, **but**: (a) `--stage allow` and `hrr-x25519-only` stays classical (`hybrid-supported`); (b) `cnsa-hybrid`/`cnsa-pure` fails when not required by active profile; (c) `tls12-rsa` (`NET-TLS-RSAKT`) still open; (d) `computed` IW10 extra RTT ≥ 1; (e) server heap delta ≥ `+50%` under concurrency; (f) optional ML-DSA chain witness absent; (g) unknown hardware buffer / QR / HSM question outstanding; (h) real client telemetry not yet observed | Proceed only after recording owners/mitigations for each listed condition; monitor traffic counters (`§6`) |
| **`go`** | All required clients pass for `--stage`; HRR tiering matches stage; `MLKEM512`, `legacy-tls11`, and `draft-kyber-neg` rejected; no `stop` size overflow; split-hello passes; rollback verified; zero unresolved conditions | Cleared for staged rollout (`10`) |

In a `company` workspace, `lockshift apply` / marking a step `applied` requires a recorded rehearsal with verdict `go` or `go with conditions` (or an explicit `override` recorded in `evidence.jsonl`, requiring a distinct second approver on `critical` systems per `11 §1`).

## 5. Rehearsal JSON artifact (`.lockshift/rehearsals/<id>.json`)

```json
{
  "schema_version": "1.0.0",
  "id": "reh-20261226-edge-01",
  "step_id": "step-nginx-hybrid",
  "stage": "allow",
  "timestamp": "2026-12-26T12:00:00Z",
  "tool_version": "0.1.0",
  "go_version": "go1.27.5",
  "openssl_version": "4.1.1",
  "verdict": "go with conditions",
  "conditions": ["flat list stays X25519 on T2; switch to tiered '/' syntax before --stage prefer"],
  "baseline_clients": [],
  "planned_clients": [
    {
      "profile": "hrr-x25519-only",
      "result": "ok",
      "tls_alert": null,
      "negotiated_version": "TLSv1.3",
      "negotiated_group": "X25519",
      "negotiated_group_id": 29,
      "hrr_triggered": false,
      "client_hello_bytes": 215,
      "server_flight_bytes": 840,
      "round_trips_measured": 1,
      "extra_rtt_iw10_computed": 0,
      "extra_rtt_iw10_basis": "computed, not measured"
    }
  ],
  "split_hello": { "cuts_bytes": [1, 5, 100, 1200, 1400], "ch2_and_server_flight": true, "all_passed": true },
  "middlebox_self_test": { "drop_large_hello_classified_as": "size-intolerant", "lb_alternating_classified_as": "mixed", "passed": true },
  "size_budgets": [
    {
      "surface": "cookie",
      "limit_bytes": 4096,
      "limit_source": "default",
      "projected_bytes": 4764,
      "status": "fail",
      "note": "ML-DSA-65 sample Set-Cookie (4,764 B; JWT 4,704 B, Go 1.27.5 lab-measured) exceeds 4,096 B cookie limit"
    }
  ],
  "rollback_verified": true,
  "unobserved_notice": "Rehearsal cannot see real client populations. Enable group-logging snippets (§6) before disabling classical fallback."
}
```

## 6. Real client traffic logging (what rehearsal cannot see)

Loopback rehearsal **cannot** see your real client population (old mobile OSes, corporate TLS-inspecting proxies, embedded IoT devices). Before disabling classical fallback, add aggregated counters for `(tls_version, negotiated_group)` **plus TLS-layer handshake errors** — **never** log client PII (`$remote_addr`), tokens, or session IDs.

**Important blind spot (`OP-17`):** HTTP access logs only record *completed* TLS handshakes. Clients dropped by middleboxes, oversized `ClientHello` blackholes, or TLS alert `40` failures fail **before** HTTP — pair every snippet below with error-log / Prometheus `ssl_handshake_errors` / TCP reset counters!

**Stage-exit recommendation:** Collect 7–30 days covering full business cycles. Track error budgets **per client class/ASN/partner** (not just global average, which hides small-partner outages!) and exclude allowlisted healthchecks/scanners from Stage 4 denominator.

### 6.1 nginx (unified format shared with `08 §1.2`; `OP-06`, `NV-22`)
*(On Debian 13 nginx 1.26.3 + OpenSSL 3.5.10, `$ssl_curve` logs hex **`0x11ec`** instead of `X25519MLKEM768`! Repeat `access_log` inside any `server`/`location` that overrides `access_log`.)*
```nginx
log_format tls_pqc '$time_iso8601 tls=$ssl_protocol curve=$ssl_curve '
                   'offered=$ssl_curves cipher=$ssl_cipher status=$status';
access_log /var/log/nginx/tls-groups.log tls_pqc buffer=32k flush=5s;
```
Aggregate daily (matching both name and hex ID `0x11ec`):
```sh
awk '{for(i=1;i<=NF;i++) if($i~/^(tls|curve)=/) printf "%s ", $i; print ""}' \
  /var/log/nginx/tls-groups.log | sort | uniq -c | sort -rn
grep -Ec 'curve=(X25519MLKEM768|0x11ec)' /var/log/nginx/tls-groups.log
```
Also monitor `/var/log/nginx/error.log` for `SSL_do_handshake() failed` / `no suitable key share`.

### 6.2 HAProxy (`OP-08`)
**Append** to your **existing** `log-format` rather than replacing it (so request timing/backend visibility is preserved). Do **not** use nonexistent `ssl_fc_supported_groups_bin`.
```haproxy
# Append these fields to your existing log-format:
#   tls=%[ssl_fc_protocol] curve=%[ssl_fc_curve] resumed=%[ssl_fc_is_resumed]
```
*(Verify `ssl_fc_curve` with `haproxy -vv` and `haproxy -c`; pair with `show stat` `ssl_failed_handshake` counters.)*

### 6.3 Apache httpd (`mod_ssl`; `OP-07`)
```apache
# Always available in stock mod_ssl (TLS version + cipher suite):
LogFormat "%{%Y-%m-%dT%H:%M:%S%z}t tls=%{SSL_PROTOCOL}x cipher=%{SSL_CIPHER}x status=%>s" tls_pqc
CustomLog /var/log/apache2/tls-groups.log tls_pqc
# Stock mod_ssl does NOT expose negotiated TLS 1.3 group variables (e.g. SSL_SHARED_GROUP
# does not exist). Use passive pcap / front-edge metrics or lockshift prove probes instead.
```

### 6.4 Envoy (`OP-17`)
```yaml
access_log:
  - name: envoy.access_loggers.file
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog
      path: /var/log/envoy/tls-groups.log
      log_format:
        json_format:
          time: "%START_TIME%"
          tls: "%DOWNSTREAM_TLS_VERSION%"
          cipher: "%DOWNSTREAM_TLS_CIPHER%"
          # Note: check Envoy version docs for negotiated key-exchange group formatter;
          # do NOT log %DOWNSTREAM_TLS_SESSION_ID%.
          status: "%RESPONSE_CODE%"
```
Pair with Prometheus `/stats/prometheus`: `listener.*.ssl.handshakes`, `listener.*.ssl.connection_error`, `listener.*.ssl.handshake_timeout`, `listener.*.ssl.ciphers.*`, and `listener.*.ssl.versions.*`.
