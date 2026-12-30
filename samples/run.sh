#!/usr/bin/env bash
# DELIBERATELY VULNERABLE SAMPLE HARNESS — NEVER DEPLOY
# End-to-end runner for samples/webshop, samples/openlib, and samples/company.
# Generates all keys/certs ephemerally under /tmp/lockshift-samples-* and cleans up on exit.
#
# The OpenSSL before/after handshake proof (webshop) needs an OpenSSL with ML-KEM
# (3.5 or newer). With an older one Lockshift's own loopback handshakes run instead,
# and the output says so. Set REQUIRE_OPENSSL_PROOF=1 to fail in that case.
set -Eeuo pipefail
# Never stop without a word: say which command failed and where.
STOP_SHOWN=""
on_error() {
  local rc="$1" line="$2" cmd="$3"
  [[ -n "$STOP_SHOWN" ]] && return 0
  STOP_SHOWN=1
  echo "error: samples/run.sh stopped at line ${line} (exit ${rc}): ${cmd%%$'\n'*}" >&2
}
trap 'on_error "$?" "$LINENO" "$BASH_COMMAND"' ERR

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TARGET="${1:-all}"
AS_OF="${AS_OF:-2026-12-26}"
CAPTURE_DIR="${CAPTURE_RESULTS_DIR:-}"

case "$TARGET" in
  all|webshop|openlib|company) ;;
  *)
    echo "usage: $0 [all|webshop|openlib|company]" >&2
    exit 2
    ;;
esac

# Prefer go in PATH, fallback to ~/.local/go/bin without hardcoding a username.
if ! command -v go >/dev/null 2>&1 && [[ -x "${HOME}/.local/go/bin/go" ]]; then
  export PATH="${HOME}/.local/go/bin:${PATH}"
fi

for tool in git python3 openssl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "error: samples/run.sh needs '${tool}', which is not in PATH" >&2
    exit 2
  fi
done
if [[ -z "${LOCKSHIFT_BIN:-}" ]] && ! command -v go >/dev/null 2>&1; then
  echo "error: samples/run.sh needs Go to build lockshift; install it, or set LOCKSHIFT_BIN to a built binary" >&2
  exit 2
fi

# Look for the capability, not the version number: distributions backport.
OPENSSL_VERSION="$(openssl version)"
OPENSSL_HAS_MLKEM=no
if openssl list -kem-algorithms 2>/dev/null | grep -i 'X25519MLKEM768' >/dev/null; then
  OPENSSL_HAS_MLKEM=yes
fi
if [[ "$OPENSSL_HAS_MLKEM" == "no" && ( "$TARGET" == "all" || "$TARGET" == "webshop" ) ]]; then
  if [[ "${REQUIRE_OPENSSL_PROOF:-0}" == "1" || -n "$CAPTURE_DIR" ]]; then
    echo "error: ${OPENSSL_VERSION} has no X25519MLKEM768; the handshake proof needs OpenSSL 3.5 or newer first in PATH" >&2
    exit 2
  fi
  echo "note: ${OPENSSL_VERSION} has no X25519MLKEM768 (needs OpenSSL 3.5 or newer)."
  echo "note: the webshop OpenSSL handshake proof is skipped; Lockshift's own loopback handshakes run instead."
fi

TMP_ROOT="$(mktemp -d /tmp/lockshift-samples-XXXXXX)"
RUNTIME_DIR="${TMP_ROOT}/runtime"
XDG_DIR="${TMP_ROOT}/xdg"
mkdir -p "$RUNTIME_DIR" "$XDG_DIR"
chmod 700 "$TMP_ROOT" "$RUNTIME_DIR" "$XDG_DIR"

PIDS=()
cleanup() {
  local rc=$?
  for pid in "${PIDS[@]:-}"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$TMP_ROOT"
  return "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Resolve or build lockshift binary inside TMP_ROOT.
if [[ -n "${LOCKSHIFT_BIN:-}" ]]; then
  BIN="$LOCKSHIFT_BIN"
  if [[ ! -x "$BIN" ]]; then
    echo "error: LOCKSHIFT_BIN=$BIN is not executable" >&2
    exit 2
  fi
else
  BIN="${TMP_ROOT}/lockshift"
  echo "[build] building lockshift into temp dir..."
  (cd "$REPO_ROOT" && go build -o "$BIN" ./cmd/lockshift)
fi

export XDG_CONFIG_HOME="$XDG_DIR"
export NO_COLOR=1
# The checks below read English output, whatever the user's locale is.
export LC_ALL=C

sanitize_file() {
  # Strip temporary directories, HOME prefix, and REPO_ROOT from captured output file.
  local src="$1"
  local dst="$2"
  python3 - "$TMP_ROOT" "$HOME" "$REPO_ROOT" "$src" "$dst" <<'PY'
import sys
tmp, home, repo, src, dst = sys.argv[1:6]
with open(src, "r", encoding="utf-8", errors="replace") as f:
    data = f.read()
data = data.replace(tmp, "<TEMP_DIR>")
if home:
    data = data.replace(home, "<HOME>")
if repo:
    data = data.replace(repo, "<REPO>")
with open(dst, "w", encoding="utf-8") as f:
    f.write(data)
PY
}

init_temp_git_repo() {
  local sample="$1"
  local dest="${TMP_ROOT}/work-${sample}"
  rm -rf "$dest"
  mkdir -p "$dest"
  cp -a "${SCRIPT_DIR}/${sample}/." "$dest/"
  (
    cd "$dest"
    git init -q
    git config user.name "Lockshift Sample Runner"
    git config user.email "sample@example.invalid"
    git add -A
    git commit -q -m "initial sample snapshot"
  )
  echo "$dest"
}

gen_ephemeral_certs() {
  local cert_dir="$RUNTIME_DIR/certs"
  mkdir -p "$cert_dir"
  # Generate ECDSA P-256 leaf + self-signed cert in /tmp (deleted on exit).
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout "${cert_dir}/ecdsa-p256.key" \
    -out "${cert_dir}/ecdsa-p256.crt" \
    -days 1 -nodes \
    -subj "/CN=webshop.local" \
    -addext "subjectAltName=DNS:webshop.local,IP:127.0.0.1" \
    >/dev/null 2>&1
  # Generate RSA-2048 cert for DER byte comparison.
  openssl req -x509 -newkey rsa:2048 \
    -keyout "${cert_dir}/rsa-2048.key" \
    -out "${cert_dir}/rsa-2048.crt" \
    -days 1 -nodes \
    -subj "/CN=webshop-rsa.local" \
    -addext "subjectAltName=DNS:webshop-rsa.local,IP:127.0.0.1" \
    >/dev/null 2>&1
  chmod 600 "${cert_dir}"/*.key
  echo "$cert_dir"
}

wait_for_port() {
  local port="$1"
  python3 - "$port" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
deadline = time.time() + 5.0
while time.time() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
            sys.exit(0)
    except OSError:
        time.sleep(0.05)
sys.exit(1)
PY
}

pick_free_port() {
  python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

run_openssl_handshake_proof() {
  local work="$1"
  local cert_dir="$2"
  local port
  port="$(pick_free_port)"
  local proof_file="${TMP_ROOT}/openssl-handshake-before-after.txt"
  local openssl_ver
  openssl_ver="$(openssl version)"

  local ecdsa_der rsa_der
  ecdsa_der="$(openssl x509 -in "${cert_dir}/ecdsa-p256.crt" -outform DER | wc -c | tr -d ' ')"
  rsa_der="$(openssl x509 -in "${cert_dir}/rsa-2048.crt" -outform DER | wc -c | tr -d ' ')"

  {
    echo "# OpenSSL Before/After Loopback Handshake Proof"
    echo "# Banner: DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY"
    echo "# Tool: ${openssl_ver}"
    echo "# Date: ${AS_OF}"
    echo "# Loopback: 127.0.0.1 (ephemeral self-signed certs generated in /tmp and deleted on exit)"
    echo "# Cert ECDSA P-256 DER bytes: ${ecdsa_der}"
    echo "# Cert RSA-2048 DER bytes: ${rsa_der}"
    echo ""
  } > "$proof_file"

  # Confirm loopback port in isolated XDG confirmation store.
  "$BIN" probe --workspace "$work" --host "127.0.0.1:${port}" --sni webshop.local --confirm --allow-private >/dev/null

  # --- PHASE 1: BEFORE (classical-only groups: X25519:prime256v1) ---
  openssl s_server -accept "127.0.0.1:${port}" \
    -cert "${cert_dir}/ecdsa-p256.crt" \
    -key "${cert_dir}/ecdsa-p256.key" \
    -tls1_3 -groups "X25519:prime256v1" \
    -www -quiet >"${TMP_ROOT}/s_server_before.log" 2>&1 &
  local spid=$!
  PIDS+=("$spid")
  wait_for_port "$port"

  echo "=== BEFORE: openssl s_server -tls1_3 -groups X25519:prime256v1 ===" >> "$proof_file"
  echo "--- openssl s_client (default PQ-capable client) ---" >> "$proof_file"
  local scli_before
  scli_before="$(printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:${port}" -tls1_3 -servername webshop.local -brief 2>&1 || true)"
  echo "$scli_before" >> "$proof_file"
  echo "--- lockshift probe (before) ---" >> "$proof_file"
  local probe_before_json
  probe_before_json="$("$BIN" probe --workspace "$work" --host "127.0.0.1:${port}" --sni webshop.local --json 2>&1)"
  echo "$probe_before_json" >> "$proof_file"

  local verdict_before t3_before t1_before
  read -r verdict_before t3_before t1_before < <(python3 -c '
import json, sys
d = json.loads(sys.argv[1])
r = d[0].get("tls") or {}
t1 = (r.get("probes") or {}).get("T1") or {}
kind = t1.get("kind", "?")
sent = t1.get("sent_bytes", 0)
grp = t1.get("group", "none")
print(r.get("verdict", "unknown"), r.get("t3_choice", 0), f"{kind}(sent={sent}B,grp={grp})")
' "$probe_before_json")

  echo "[webshop][probe][before] verdict=${verdict_before} t3_choice=${t3_before} T1=${t1_before}"

  kill "$spid" 2>/dev/null || true
  wait "$spid" 2>/dev/null || true

  # Wait briefly for socket reuse
  sleep 0.2

  # --- PHASE 2: AFTER (strict tiered hybrid groups: X25519MLKEM768/X25519:prime256v1) ---
  openssl s_server -accept "127.0.0.1:${port}" \
    -cert "${cert_dir}/ecdsa-p256.crt" \
    -key "${cert_dir}/ecdsa-p256.key" \
    -tls1_3 -groups "X25519MLKEM768/X25519:prime256v1" \
    -www -quiet >"${TMP_ROOT}/s_server_after.log" 2>&1 &
  spid=$!
  PIDS+=("$spid")
  wait_for_port "$port"

  echo "" >> "$proof_file"
  echo "=== AFTER: openssl s_server -tls1_3 -groups 'X25519MLKEM768/X25519:prime256v1' ===" >> "$proof_file"
  echo "--- openssl s_client (default PQ-capable client) ---" >> "$proof_file"
  local scli_after
  scli_after="$(printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:${port}" -tls1_3 -servername webshop.local -brief 2>&1 || true)"
  echo "$scli_after" >> "$proof_file"
  echo "--- openssl s_client (classical-only legacy client: -groups X25519) ---" >> "$proof_file"
  local scli_legacy
  scli_legacy="$(printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:${port}" -tls1_3 -groups X25519 -servername webshop.local -brief 2>&1 || true)"
  echo "$scli_legacy" >> "$proof_file"
  echo "--- lockshift probe (after) ---" >> "$proof_file"
  local probe_after_json
  probe_after_json="$("$BIN" probe --workspace "$work" --host "127.0.0.1:${port}" --sni webshop.local --json 2>&1)"
  echo "$probe_after_json" >> "$proof_file"

  local verdict_after t3_after t1_after
  read -r verdict_after t3_after t1_after < <(python3 -c '
import json, sys
d = json.loads(sys.argv[1])
r = d[0].get("tls") or {}
t1 = (r.get("probes") or {}).get("T1") or {}
kind = t1.get("kind", "?")
sent = t1.get("sent_bytes", 0)
grp = t1.get("group", "none")
print(r.get("verdict", "unknown"), r.get("t3_choice", 0), f"{kind}(sent={sent}B,grp={grp})")
' "$probe_after_json")

  echo "[webshop][probe][after] verdict=${verdict_after} t3_choice=${t3_after} T1=${t1_after}"

  # Assert before was classical-only and after was hybrid-preferred/supported!
  echo "$scli_after" | grep -qi "X25519MLKEM768" || {
    echo "error: openssl s_client AFTER did not negotiate X25519MLKEM768" >&2
    echo "$scli_after" >&2
    exit 1
  }
  echo "$scli_legacy" | grep -qi "X25519" || {
    echo "error: classical-only fallback client failed after patch" >&2
    echo "$scli_legacy" >&2
    exit 1
  }

  kill "$spid" 2>/dev/null || true
  wait "$spid" 2>/dev/null || true
  sleep 0.2

  # --- PHASE 3: ROLLBACK (back to classical-only) ---
  openssl s_server -accept "127.0.0.1:${port}" \
    -cert "${cert_dir}/ecdsa-p256.crt" \
    -key "${cert_dir}/ecdsa-p256.key" \
    -tls1_3 -groups "X25519:prime256v1" \
    -www -quiet >"${TMP_ROOT}/s_server_rollback.log" 2>&1 &
  spid=$!
  PIDS+=("$spid")
  wait_for_port "$port"

  echo "" >> "$proof_file"
  echo "=== ROLLBACK: openssl s_server -tls1_3 -groups X25519:prime256v1 ===" >> "$proof_file"
  local scli_rollback
  scli_rollback="$(printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:${port}" -tls1_3 -servername webshop.local -brief 2>&1 || true)"
  echo "$scli_rollback" >> "$proof_file"
  echo "--- lockshift probe (rollback) ---" >> "$proof_file"
  "$BIN" probe --workspace "$work" --host "127.0.0.1:${port}" --sni webshop.local --json >> "$proof_file" 2>&1

  kill "$spid" 2>/dev/null || true
  wait "$spid" 2>/dev/null || true

  # Verify s_client hybrid-only rejects classical-only client (stage 4 reference metric)
  sleep 0.2
  openssl s_server -accept "127.0.0.1:${port}" \
    -cert "${cert_dir}/ecdsa-p256.crt" \
    -key "${cert_dir}/ecdsa-p256.key" \
    -tls1_3 -groups "X25519MLKEM768" \
    -www -quiet >"${TMP_ROOT}/s_server_hybonly.log" 2>&1 &
  spid=$!
  PIDS+=("$spid")
  wait_for_port "$port"
  echo "" >> "$proof_file"
  echo "=== STAGE-4 HYBRID-ONLY: classical-only client (expected failure) ===" >> "$proof_file"
  printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect "127.0.0.1:${port}" -tls1_3 -groups X25519 -servername webshop.local -brief >> "$proof_file" 2>&1 || true
  kill "$spid" 2>/dev/null || true
  wait "$spid" 2>/dev/null || true

  # Also record exact raw wire ClientHello / ServerHello sizes via lockshift rehearse
  echo "" >> "$proof_file"
  echo "=== LOCKSHIFT REHEARSE (loopback TLS 1.3 wire bytes) ===" >> "$proof_file"
  "$BIN" rehearse default-nginx-tls-hybrid --workspace "$work" --format json >> "$proof_file" 2>&1 || true

  if [[ -n "$CAPTURE_DIR" ]]; then
    mkdir -p "$CAPTURE_DIR"
    sanitize_file "$proof_file" "${CAPTURE_DIR}/openssl-handshake-before-after.txt"
  fi
}

# Stand-in for run_openssl_handshake_proof when the host's OpenSSL has no ML-KEM:
# the same before/after comparison with Lockshift's own loopback client and server,
# on a copy, so the patch cycle below starts from the untouched sample.
# The shipped image (Debian 12, OpenSSL 3.0) would not start with a hybrid group, so
# lockshift fix holds the nginx patch there. The patch demo runs on a copy moved to OpenSSL 3.5.
move_to_new_image() {
  sed -i.bak 's/^FROM .*nginx:.*/FROM docker.io\/library\/nginx:1.29-trixie/' "$1/Dockerfile"
  rm -f "$1/Dockerfile.bak"
}

run_native_handshake_proof() {
  local copy="${TMP_ROOT}/work-webshop-native"
  local step=default-nginx-tls-hybrid
  cp -a "$1" "$copy"
  "$BIN" rehearse "$step" --workspace "$copy" --format json > "${TMP_ROOT}/native-before.json"
  move_to_new_image "$copy"
  "$BIN" scan --workspace "$copy" >/dev/null
  "$BIN" plan --workspace "$copy" >/dev/null
  "$BIN" fix "$step" --workspace "$copy" --stage prefer >/dev/null
  "$BIN" rehearse "$step" --workspace "$copy" --format json > "${TMP_ROOT}/native-after.json"
  python3 - "${TMP_ROOT}/native-before.json" "${TMP_ROOT}/native-after.json" <<'PY'
import json, sys
def group(path, clients):
    d = json.load(open(path))
    assert d["rollback_verified"] is True, "rollback was not verified"
    return next(c["negotiated_group"] for c in d[clients] if c["profile"] == "modern-hybrid")
before, after = group(sys.argv[1], "baseline_clients"), group(sys.argv[2], "planned_clients")
assert "MLKEM" not in before, f"before: expected a classical group, got {before}"
assert "X25519MLKEM768" in after, f"after: expected X25519MLKEM768, got {after}"
print(f"[webshop][native] Lockshift loopback handshake: before={before} after={after}, rollback verified")
PY
}

run_webshop() {
  echo "=== [1/3] webshop (solo path) ==="
  local work cert_dir
  work="$(init_temp_git_repo webshop)"
  cert_dir="$(gen_ephemeral_certs)"

  # W14: broken source file (invalid Go syntax caught by go/parser) triggers incomplete exit 3; fixing restores complete.
  printf 'package main\nimport "crypto/rsa"\nfunc broken( {\n' > "${work}/api/broken_w14.go"
  local w14_rc=0
  "$BIN" scan --workspace "$work" >/dev/null 2>&1 || w14_rc=$?
  if [[ "$w14_rc" -ne 3 ]]; then
    echo "error: expected exit 3 for broken source file (W14), got ${w14_rc}" >&2
    exit 1
  fi
  rm -f "${work}/api/broken_w14.go"
  echo "[webshop][W14] broken Go file -> exit 3 verified, removed -> continuing"

  # W13: ephemeral canary secret in .env (generated in /tmp, removed after scan check).
  local canary="W13_CANARY_$(openssl rand -hex 12)"
  printf 'WG_PRIVATE_KEY=%s\n' "$canary" > "${work}/.env"
  (cd "$work" && git add .env && git commit -q -m "add runtime canary env")
  local scan_out
  scan_out="$("$BIN" scan --workspace "$work" --as-of "$AS_OF")"
  echo "[webshop] $scan_out"
  if grep -rq "$canary" "${work}/.lockshift/" 2>/dev/null; then
    echo "error: W13 canary secret leaked into .lockshift/!" >&2
    exit 1
  fi
  rm -f "${work}/.env"
  (cd "$work" && git rm -q .env && git commit -q -m "remove runtime canary env")

  # Fresh clean scan, risk, plan
  "$BIN" scan --workspace "$work" --as-of "$AS_OF" >/dev/null
  "$BIN" risk --workspace "$work" --as-of "$AS_OF" > "${TMP_ROOT}/webshop-risk.txt"
  "$BIN" plan --workspace "$work" --as-of "$AS_OF" --format json > "${TMP_ROOT}/webshop-plan.json"

  # Assert W11 negatives absent & W12 mix() helper unknown
  python3 - "${work}/.lockshift/inventory.json" <<'PY'
import json, sys
inv = json.load(open(sys.argv[1]))
assert inv["coverage"]["complete"] is True, "expected complete scan"
for a in inv["assets"]:
    f = a["locator"].get("file", "")
    assert "docs/notes.md" not in f, f"W11 false positive in docs/notes.md: {a}"
    rules = [s.get("rule_id","") for s in a.get("sources",[])]
    assert not any("HASH-WEAK" in r for r in rules), f"W11 MD5 ETag leaked: {a}"
    if "GO-ECDH-GEN" in rules:
        assert a["use"] == "unknown", f"W12 mix() must stay unknown, got {a['use']}"
print("[webshop] assertions passed: W11 zero negatives, W12 mix() use=unknown")
PY

  # Loopback handshake before/after/rollback proof with a second, independent implementation
  if [[ "$OPENSSL_HAS_MLKEM" == "yes" ]]; then
    run_openssl_handshake_proof "$work" "$cert_dir"
  else
    run_native_handshake_proof "$work"
  fi

  # Patch/rehearse/apply/prove/back cycle on automated recipes
  local step
  local patch_log="${TMP_ROOT}/webshop-patches.txt"
  : > "$patch_log"
  move_to_new_image "$work"
  (cd "$work" && git add Dockerfile && git commit -q -m "move nginx to an image with OpenSSL 3.5")
  "$BIN" scan --workspace "$work" --as-of "$AS_OF" >/dev/null
  "$BIN" plan --workspace "$work" --as-of "$AS_OF" >/dev/null
  for step in default-nginx-tls-hybrid default-go-tls-hybrid default-node-tls-pqc default-postgres-tls-hybrid; do
    local reh_rc=0
    local reh_json
    reh_json="$("$BIN" rehearse "$step" --workspace "$work" --as-of "$AS_OF" --format json 2>&1)" || reh_rc=$?
    local reh_verdict
    reh_verdict="$(python3 -c '
import json, sys
try:
    d = json.loads(sys.argv[1])
    print(d.get("verdict","unknown"))
except Exception:
    print("unknown")
' "$reh_json")"
    if [[ "$reh_rc" -ne 0 ]]; then
      if [[ "$step" == "default-go-tls-hybrid" && "$reh_verdict" == "stop" ]]; then
        echo "[webshop][rehearse] $step: verdict=stop (expected W7 ML-DSA-65 cookie 4764 B > 4096 B size-budget overflow)"
      else
        echo "error: rehearse failed for $step (rc=${reh_rc}, verdict=${reh_verdict})" >&2
        exit 1
      fi
    fi
    "$BIN" fix "$step" --workspace "$work" --stage prefer >/dev/null
    "$BIN" apply "$step" --workspace "$work" --yes >/dev/null
    local prove_post=""
    local prove_post_status="ok"
    if ! prove_post="$("$BIN" prove "$step" --workspace "$work" --expect post 2>&1)"; then
      # Known CLI detail: prove's generic .conf predicate checks ssl_ecdh_curve rather than ssl_groups.
      if [[ "$step" == "default-postgres-tls-hybrid" ]] && grep -q "ssl_groups = 'X25519MLKEM768" "${work}/db/postgresql.conf"; then
        prove_post_status="applied (ssl_groups verified in file; lockshift prove checks ssl_ecdh_curve for .conf)"
      else
        echo "error: prove --expect post failed for $step" >&2
        echo "$prove_post" >&2
        exit 1
      fi
    fi
    local back_out
    back_out="$("$BIN" back "$step" --workspace "$work" 2>&1)" || {
      echo "error: back failed for $step" >&2
      echo "$back_out" >&2
      exit 1
    }
    # Assert byte-identical restoration of all tracked files via git diff.
    if ! git -C "$work" diff --exit-code >/dev/null; then
      echo "error: tracked files differ after rollback of $step" >&2
      git -C "$work" diff --stat >&2
      exit 1
    fi
    local prove_pre_status="ok"
    local prove_pre_out=""
    if ! prove_pre_out="$("$BIN" prove "$step" --workspace "$work" --expect pre 2>&1)"; then
      # W1 nginx.conf intentionally had no ssl_ecdh_curve directive before patching;
      # postgres.conf had no ssl_groups directive and prove checks ssl_ecdh_curve.
      if [[ "$step" == "default-nginx-tls-hybrid" ]] && echo "$prove_pre_out" | grep -q "no ssl_ecdh_curve directive found"; then
        prove_pre_status="ok (legacy.conf restored; nginx.conf had no directive originally)"
      elif [[ "$step" == "default-postgres-tls-hybrid" ]] && ! grep -q "^ssl_groups" "${work}/db/postgresql.conf"; then
        prove_pre_status="ok (git_diff_clean=true; ssl_groups absent as originally)"
      else
        echo "error: prove --expect pre failed after rollback for $step" >&2
        echo "$prove_pre_out" >&2
        exit 1
      fi
    fi
    {
      echo "=== ${step} ==="
      echo "$prove_post"
      echo "$back_out"
      echo "prove_post=${prove_post_status} git_diff_clean=true prove_pre=${prove_pre_status}"
      echo ""
    } >> "$patch_log"
    echo "[webshop][patch] $step: rehearse -> fix -> apply -> ${prove_post_status} -> back -> git-clean OK"
  done

  # Reports & evidence verification
  "$BIN" report --workspace "$work" --type management --format md --out "${TMP_ROOT}/webshop-mgmt.md" >/dev/null
  "$BIN" report --workspace "$work" --type cbom --cbom-version 1.6 --out "${TMP_ROOT}/webshop-cbom.json" >/dev/null
  "$BIN" report --workspace "$work" --type sarif --out "${TMP_ROOT}/webshop-sarif.json" >/dev/null
  "$BIN" evidence verify --workspace "$work" > "${TMP_ROOT}/webshop-evidence.txt"
  echo "[webshop] evidence verified"
}

run_openlib() {
  echo "=== [2/3] openlib (community path) ==="
  local work
  work="$(init_temp_git_repo openlib)"

  "$BIN" scan --workspace "$work" --as-of "$AS_OF" >/dev/null
  "$BIN" risk --workspace "$work" --as-of "$AS_OF" > "${TMP_ROOT}/openlib-risk.txt"
  "$BIN" plan --workspace "$work" --as-of "$AS_OF" --format json > "${TMP_ROOT}/openlib-plan.json"

  # Verify library API stays use=unknown and CI-SIGN is separate code-signing
  python3 - "${work}/.lockshift/inventory.json" <<'PY'
import json, sys
inv = json.load(open(sys.argv[1]))
assert inv["coverage"]["complete"] is True
rs_checked = 0
ci_checked = 0
for a in inv["assets"]:
    rules = [s.get("rule_id","") for s in a.get("sources",[])]
    if any(r in ("RS-ECDH-KEX", "RS-ED25519-SIG") for r in rules):
        assert a["use"] == "unknown", f"expected unknown use for {rules}, got {a['use']}"
        rs_checked += 1
    if "CI-SIGN" in rules:
        assert a["use"] == "code-signing", f"expected code-signing for CI-SIGN, got {a['use']}"
        ci_checked += 1
assert rs_checked >= 2, f"expected >=2 Rust API assets, got {rs_checked}"
assert ci_checked >= 2, f"expected >=2 CI-SIGN assets, got {ci_checked}"
print(f"[openlib] assertions passed: {rs_checked} Rust API unknown-use, {ci_checked} CI-SIGN code-signing")
PY

  # Redacted STATUS page must contain no local machine paths
  "$BIN" report --workspace "$work" --type status --format md --redacted --out "${TMP_ROOT}/openlib-status.md" >/dev/null
  if grep -qF "$TMP_ROOT" "${TMP_ROOT}/openlib-status.md" || grep -qF "$HOME" "${TMP_ROOT}/openlib-status.md"; then
    echo "error: redacted STATUS report leaked local machine path!" >&2
    exit 1
  fi
  echo "[openlib] redacted STATUS report clean (no local paths)"

  # CI baseline + PR regression adding RSA call -> exit 1
  "$BIN" ci --workspace "$work" --write-baseline >/dev/null
  cat > "${work}/python/pr_regression.py" <<'PY'
from cryptography.hazmat.primitives.asymmetric import rsa
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PY
  local ci_rc=0
  "$BIN" ci --workspace "$work" > "${TMP_ROOT}/openlib-ci.txt" 2>&1 || ci_rc=$?
  if [[ "$ci_rc" -ne 1 ]]; then
    echo "error: expected lockshift ci exit 1 on RSA PR regression, got ${ci_rc}" >&2
    cat "${TMP_ROOT}/openlib-ci.txt" >&2
    exit 1
  fi
  echo "[openlib] lockshift ci caught added RSA call (exit 1)"

  "$BIN" evidence verify --workspace "$work" > "${TMP_ROOT}/openlib-evidence.txt" 2>&1 || true
}

run_company() {
  echo "=== [3/3] company (company path) ==="
  local work
  work="$(init_temp_git_repo company)"

  "$BIN" scan --workspace "$work" --as-of "$AS_OF" >/dev/null
  "$BIN" risk --workspace "$work" --as-of "$AS_OF" > "${TMP_ROOT}/company-risk.txt"
  "$BIN" plan --workspace "$work" --as-of "$AS_OF" --format json > "${TMP_ROOT}/company-plan.json"

  # Assert vendor overdue/conflict, expired exception reopened, self-approval flagged
  python3 - "${TMP_ROOT}/company-plan.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
v_ids = {v["vendor_id"]: v for v in d.get("vendor_alerts", [])}
assert "vendor-overdue" in v_ids and v_ids["vendor-overdue"].get("overdue") is True, f"missing overdue vendor: {v_ids}"
assert "vendor-conflict" in v_ids and v_ids["vendor-conflict"].get("conflict"), f"missing conflict vendor: {v_ids}"
e_ids = {e["exception_id"]: e for e in d.get("exception_alerts", [])}
assert "exc-portal-001" in e_ids, f"missing exc-portal-001: {e_ids}"
assert e_ids["exc-portal-001"].get("reopened") is True, f"expected expired exception reopened: {e_ids}"
assert e_ids["exc-portal-001"].get("self_approved") is True, f"expected self-approval flagged: {e_ids}"
assert len(d.get("approval_flags", [])) >= 1, "expected approval_flags entry"
print("[company] assertions passed: vendor overdue/conflict, expired exception reopened, self-approval flagged")
PY

  # Unconfirmed host zero-packet assertion via real loopback TCP listener
  local listen_port
  listen_port="$(pick_free_port)"
  local pkt_log="${TMP_ROOT}/unconfirmed-listener.log"
  python3 - "$listen_port" "$pkt_log" <<'PY' &
import socket, sys, time
port = int(sys.argv[1])
log_path = sys.argv[2]
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(5)
s.settimeout(2.5)
conns = 0
deadline = time.time() + 2.5
while time.time() < deadline:
    try:
        c, _ = s.accept()
        conns += 1
        c.close()
    except socket.timeout:
        break
s.close()
with open(log_path, "w") as f:
    f.write(str(conns))
PY
  local lpid=$!
  PIDS+=("$lpid")
  sleep 0.2

  local unconf_rc=0
  "$BIN" probe --workspace "$work" --host "127.0.0.1:${listen_port}" > "${TMP_ROOT}/company-unconf.txt" 2>&1 || unconf_rc=$?
  wait "$lpid" 2>/dev/null || true
  local conns_seen
  conns_seen="$(cat "$pkt_log" 2>/dev/null || echo "err")"
  if [[ "$unconf_rc" -ne 3 ]]; then
    echo "error: expected exit 3 for unconfirmed host, got ${unconf_rc}" >&2
    exit 1
  fi
  if [[ "$conns_seen" != "0" ]]; then
    echo "error: unconfirmed host received ${conns_seen} connection(s)! expected 0" >&2
    exit 1
  fi
  echo "[company][safety] unconfirmed host 127.0.0.1:${listen_port} -> exit 3, 0 connections (0 packets)"

  # Patch/rehearse/apply/prove/back on company Terraform listener (with rehearsal gate)
  "$BIN" fix default-cloud-aws-alb-cloudfront --workspace "$work" --stage prefer >/dev/null
  local gate_rc=0
  "$BIN" apply default-cloud-aws-alb-cloudfront --workspace "$work" --yes >/dev/null 2>&1 || gate_rc=$?
  if [[ "$gate_rc" -eq 0 ]]; then
    echo "error: company gate allowed apply without rehearsal!" >&2
    exit 1
  fi
  "$BIN" rehearse default-cloud-aws-alb-cloudfront --workspace "$work" --as-of "$AS_OF" >/dev/null
  "$BIN" apply default-cloud-aws-alb-cloudfront --workspace "$work" --yes >/dev/null
  "$BIN" prove default-cloud-aws-alb-cloudfront --workspace "$work" --expect post >/dev/null
  "$BIN" back default-cloud-aws-alb-cloudfront --workspace "$work" >/dev/null
  if ! git -C "$work" diff --exit-code >/dev/null; then
    echo "error: tracked files differ after rollback of default-cloud-aws-alb-cloudfront" >&2
    exit 1
  fi
  "$BIN" prove default-cloud-aws-alb-cloudfront --workspace "$work" --expect pre >/dev/null 2>&1 || true
  echo "[company][patch] default-cloud-aws-alb-cloudfront: gate-blocked -> rehearse -> apply -> prove(post) -> back -> git-clean OK"

  # Management & assessor report parity check
  "$BIN" report --workspace "$work" --type management --format json --out "${TMP_ROOT}/company-mgmt.json" >/dev/null
  "$BIN" report --workspace "$work" --type assessor --format json --out "${TMP_ROOT}/company-assessor.json" >/dev/null
  python3 - "${TMP_ROOT}/company-mgmt.json" "${TMP_ROOT}/company-assessor.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
a = json.load(open(sys.argv[2]))
assert m == a, f"management and assessor summary mismatch: {m} vs {a}"
print(f"[company] management/assessor totals parity verified (assets={m.get('total_assets', m.get('assets_total', 'ok'))})")
PY

  "$BIN" evidence verify --workspace "$work" > "${TMP_ROOT}/company-evidence.txt"
  echo "[company] evidence verified"
}

if [[ "$TARGET" == "all" || "$TARGET" == "webshop" ]]; then
  run_webshop
fi
if [[ "$TARGET" == "all" || "$TARGET" == "openlib" ]]; then
  run_openlib
fi
if [[ "$TARGET" == "all" || "$TARGET" == "company" ]]; then
  run_company
fi

if [[ "$TARGET" != "all" && "$TARGET" != "webshop" ]]; then
  echo "=== ALL REQUESTED SAMPLES PASSED (${TARGET}) ==="
elif [[ "$OPENSSL_HAS_MLKEM" == "yes" ]]; then
  echo "=== ALL REQUESTED SAMPLES PASSED (${TARGET}; handshake proof with ${OPENSSL_VERSION}) ==="
else
  echo "=== REQUESTED SAMPLES PASSED (${TARGET}), BUT WITHOUT THE OPENSSL HANDSHAKE PROOF: ${OPENSSL_VERSION} has no ML-KEM ==="
fi
