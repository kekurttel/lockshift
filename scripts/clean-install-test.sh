#!/usr/bin/env bash
set -euo pipefail

# Clean-install, reproducibility, and edge-case verification for Lockshift.
# Follows spec/14-test-plan.md §12 using rootless Podman (no Docker daemon,
# no Go, no git config, no network inside the container).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
IMAGE="${CLEAN_INSTALL_IMAGE:-docker.io/library/debian:trixie-slim}"
MAX_BYTES=30000000

if [[ -n "${GO_BIN:-}" ]]; then
  GO_CMD="$GO_BIN"
elif [[ -x "$HOME/.local/go/bin/go" ]]; then
  GO_CMD="$HOME/.local/go/bin/go"
elif command -v go >/dev/null 2>&1; then
  GO_CMD="$(command -v go)"
else
  echo "error: Go toolchain not found (set GO_BIN)" >&2
  exit 1
fi

if ! command -v podman >/dev/null 2>&1; then
  echo "error: podman is required for clean-install container verification" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/lockshift-clean-install.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$WORK_DIR/build-a" "$WORK_DIR/build-b" "$WORK_DIR/dist" \
  "$WORK_DIR/workspace/sample" "$WORK_DIR/workspace/test proje ğüşıöç" \
  "$WORK_DIR/ro-home"

echo "==> Step 1: Reproducible static binary build (x2)"
(
  cd "$REPO_ROOT"
  CGO_ENABLED=0 "$GO_CMD" build -trimpath -buildvcs=false -o "$WORK_DIR/build-a/lockshift" ./cmd/lockshift
  CGO_ENABLED=0 "$GO_CMD" build -trimpath -buildvcs=false -o "$WORK_DIR/build-b/lockshift" ./cmd/lockshift
)

HASH_A="$(sha256sum "$WORK_DIR/build-a/lockshift" | awk '{print $1}')"
HASH_B="$(sha256sum "$WORK_DIR/build-b/lockshift" | awk '{print $1}')"
echo "    build A sha256: $HASH_A"
echo "    build B sha256: $HASH_B"
if [[ "$HASH_A" != "$HASH_B" ]]; then
  echo "FAIL: builds are not reproducible!" >&2
  exit 1
fi
echo "    OK: identical SHA-256 across two independent builds"

SIZE_BYTES="$(stat -c%s "$WORK_DIR/build-a/lockshift")"
SIZE_MIB="$(awk -v b="$SIZE_BYTES" 'BEGIN { printf "%.2f", b / 1048576 }')"
echo "    binary size: $SIZE_BYTES bytes (${SIZE_MIB} MiB, budget < ${MAX_BYTES} bytes)"
if [[ "$SIZE_BYTES" -ge "$MAX_BYTES" ]]; then
  echo "FAIL: binary exceeds 30 MB budget ($SIZE_BYTES >= $MAX_BYTES)" >&2
  exit 1
fi

LDD_OUT="$(LC_ALL=C ldd "$WORK_DIR/build-a/lockshift" 2>&1 || true)"
echo "    ldd: $LDD_OUT"
if [[ "$LDD_OUT" != *"not a dynamic executable"* ]]; then
  echo "FAIL: binary is not statically linked!" >&2
  exit 1
fi

cp "$WORK_DIR/build-a/lockshift" "$WORK_DIR/dist/lockshift"
(
  cd "$WORK_DIR/dist"
  sha256sum lockshift > lockshift.sha256
)

# Populate minimal non-git sample repo and Turkish/space path fixture.
populate_fixture() {
  local dir="$1"
  cat > "$dir/nginx.conf" <<'EOF'
events {}
http {
  server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1;
  }
}
EOF
  cat > "$dir/go.mod" <<'EOF'
module example.test/cleaninstall

go 1.23
EOF
  cat > "$dir/main.go" <<'EOF'
package main

import "crypto/tls"

func serverConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	}
}

func main() {}
EOF
}

populate_fixture "$WORK_DIR/workspace/sample"
populate_fixture "$WORK_DIR/workspace/test proje ğüşıöç"
chmod 555 "$WORK_DIR/ro-home"

echo "==> Step 2: Clean-install verification in Go-less offline Podman container ($IMAGE)"
podman run --rm --network=none \
  -v "$WORK_DIR/dist:/dist:ro" \
  -v "$WORK_DIR/workspace:/work:rw" \
  -v "$WORK_DIR/ro-home:/ro-home:ro" \
  -e LC_ALL=C.UTF-8 \
  -e LANG=C.UTF-8 \
  "$IMAGE" bash -euo pipefail -c '
echo "  [container] Confirming no Go toolchain and no git"
if command -v go >/dev/null 2>&1; then
  echo "FAIL: go unexpectedly present in container" >&2
  exit 1
fi
if command -v git >/dev/null 2>&1; then
  echo "FAIL: git unexpectedly present in container" >&2
  exit 1
fi

echo "  [container] Installing binary and verifying SHA-256 checksum"
mkdir -p /tmp/install
cp /dist/lockshift /dist/lockshift.sha256 /tmp/install/
(cd /tmp/install && sha256sum -c lockshift.sha256)
cp /tmp/install/lockshift /usr/local/bin/lockshift
chmod 0755 /usr/local/bin/lockshift

echo "  [container] Testing corrupted-byte checksum rejection"
cp /tmp/install/lockshift /tmp/install/lockshift-corrupt
# Corrupt byte at offset 100 without Python or perl.
printf "\xff" | dd of=/tmp/install/lockshift-corrupt bs=1 seek=100 count=1 conv=notrunc status=none 2>/dev/null || {
  # Fallback if dd is absent: flip via head/tail.
  { head -c 100 /tmp/install/lockshift; printf "\xff"; tail -c +102 /tmp/install/lockshift; } > /tmp/install/lockshift-corrupt
}
BAD_HASH="$(sha256sum /tmp/install/lockshift-corrupt | awk "{print \$1}")"
EXPECTED_HASH="$(awk "{print \$1}" /tmp/install/lockshift.sha256)"
if [[ "$BAD_HASH" == "$EXPECTED_HASH" ]]; then
  echo "FAIL: corrupted copy had identical checksum!" >&2
  exit 1
fi
if (cd /tmp/install && printf "%s  lockshift-corrupt\n" "$EXPECTED_HASH" | sha256sum -c - >/dev/null 2>&1); then
  echo "FAIL: sha256sum accepted corrupted binary!" >&2
  exit 1
fi
rm -rf /tmp/install
echo "    OK: corrupted-byte check rejected"

echo "  [container] Running lockshift version & lockshift doctor (from workspace dir)"
cd /work/sample
VERSION_OUT="$(lockshift version)"
echo "    $VERSION_OUT" | head -n 1
DOCTOR_OUT="$(lockshift doctor)"
echo "    $(echo "$DOCTOR_OUT" | head -n 1)"

echo "  [container] Verifying lockshift doctor rejects / as workspace root (config dir safety)"
if (cd / && lockshift doctor >/dev/null 2>&1); then
  echo "FAIL: lockshift doctor unexpectedly allowed config dir inside /" >&2
  exit 1
fi
echo "    OK: config dir inside workspace root / rejected"

echo "  [container] Running guided lockshift --non-interactive in non-git sample repo"
cd /work/sample
[[ ! -d .git ]]
lockshift --non-interactive >/tmp/guided.out
head -n 3 /tmp/guided.out | sed "s/^/    /"
[[ -f .lockshift/workspace.yaml ]]
[[ -f .lockshift/inventory.json ]]

echo "  [container] Generating EN & TR HTML management reports"
lockshift report --type management --format html --lang en --out /work/sample/mgmt-en.html
lockshift report --type management --format html --lang tr --out /work/sample/mgmt-tr.html
[[ -s /work/sample/mgmt-en.html ]]
[[ -s /work/sample/mgmt-tr.html ]]
grep -qi "<!doctype html>" /work/sample/mgmt-en.html
grep -qi "<!doctype html>" /work/sample/mgmt-tr.html
echo "    OK: EN & TR HTML reports generated"

echo "  [container] Testing lockshift serve loopback auth flow (bash /dev/tcp)"
SERVE_LOG="/tmp/serve.log"
lockshift serve --port 18443 >"$SERVE_LOG" 2>&1 &
SERVE_PID=$!
stop_serve() {
  kill -TERM "$SERVE_PID" 2>/dev/null || true
  wait "$SERVE_PID" 2>/dev/null || true
}
trap stop_serve EXIT

AUTH_URL=""
for _ in $(seq 1 40); do
  if grep -q "http://127.0.0.1:18443/auth?code=" "$SERVE_LOG" 2>/dev/null; then
    AUTH_URL="$(grep -oE "http://127.0.0.1:18443/auth\?code=[A-Za-z0-9_-]+" "$SERVE_LOG" | head -n 1)"
    break
  fi
  sleep 0.1
done
if [[ -z "$AUTH_URL" ]]; then
  echo "FAIL: lockshift serve did not print launch URL" >&2
  cat "$SERVE_LOG" >&2
  exit 1
fi

http_get() {
  local path="$1"
  exec 3<>/dev/tcp/127.0.0.1/18443
  printf "GET %s HTTP/1.1\r\nHost: 127.0.0.1:18443\r\nConnection: close\r\n\r\n" "$path" >&3
  cat <&3
  exec 3>&-
}

UNAUTH_RESP="$(http_get "/")"
UNAUTH_STATUS="$(printf "%s" "$UNAUTH_RESP" | head -n 1 | tr -d "\r")"
echo "    unauth GET / -> $UNAUTH_STATUS"
[[ "$UNAUTH_STATUS" == *"401"* ]]

AUTH_PATH="${AUTH_URL#http://127.0.0.1:18443}"
AUTH_RESP="$(http_get "$AUTH_PATH")"
AUTH_STATUS="$(printf "%s" "$AUTH_RESP" | head -n 1 | tr -d "\r")"
echo "    auth GET /auth?code=... -> $AUTH_STATUS"
[[ "$AUTH_STATUS" == *"303"* ]]
printf "%s" "$AUTH_RESP" | grep -qi "^Set-Cookie:.*HttpOnly"
printf "%s" "$AUTH_RESP" | grep -qi "^Set-Cookie:.*SameSite=Strict"

stop_serve
trap - EXIT

echo "  [container] Edge case: read-only HOME (/ro-home mounted :ro)"
HOME=/ro-home XDG_CONFIG_HOME=/ro-home/.config lockshift version >/dev/null
HOME=/ro-home XDG_CONFIG_HOME=/ro-home/.config lockshift scan /work/sample >/dev/null
HOME=/ro-home XDG_CONFIG_HOME=/ro-home/.config lockshift report --type management --format html --out /work/sample/ro-home-mgmt.html
[[ -s /work/sample/ro-home-mgmt.html ]]
echo "    OK: version/scan/report work with read-only HOME"

echo "  [container] Edge case: path with spaces and Turkish characters"
cd "/work/test proje ğüşıöç"
[[ ! -d .git ]]
lockshift --non-interactive >/tmp/tr-guided.out
lockshift report --type management --format html --lang tr --out "/work/test proje ğüşıöç/rapor-tr.html"
[[ -f "/work/test proje ğüşıöç/.lockshift/inventory.json" ]]
[[ -s "/work/test proje ğüşıöç/rapor-tr.html" ]]
echo "    OK: spaces + Turkish chars (test proje ğüşıöç) non-git repo passed"

echo "  [container] Uninstall leaves only .lockshift/"
rm -f /usr/local/bin/lockshift
[[ -d /work/sample/.lockshift ]]
echo "    OK: binary removed cleanly; workspace data intact"
'

echo "==> PASS: clean-install, reproducibility, and edge-case checks succeeded."
