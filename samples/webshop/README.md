# webshop (Solo / Small Team Path)

> **DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY**
>
> This repository contains intentionally outdated cryptographic settings for end-to-end testing of Lockshift. Do not run it in production or expose any port outside `127.0.0.1`. No private keys or certificates are committed here; `samples/run.sh` generates ephemeral test keys in `/tmp/lockshift-samples-*` and deletes them on exit.

Layout matching `spec/14-test-plan.md §7.1`:
- `Dockerfile` — `nginx:1.27-bookworm` (OpenSSL 3.0 base image, `DOCKER-BASE`)
- `nginx/nginx.conf` — default vhost without `ssl_ecdh_curve` (`X-BASE-CONFIG`)
- `nginx/conf.d/legacy.conf` — second vhost with `ssl_ecdh_curve X25519:prime256v1;` (`CFG-NGINX-GROUPS-OFF`)
- `api/go.mod` — `go 1.23` (`GO-TLS-GODEBUG` toolchain gate)
- `api/main.go` — Go API with `tls.Config{MaxVersion: tls.VersionTLS12}`, RS256 JWT cookie (`GO-JWT-TOK`), and unknown-use `mix()` ECDH helper
- `worker/wrap.py` — Python worker wrapping AES-GCM file keys with RSA-OAEP (`PY-RSA-ENC`, U5) plus MD5 ETag non-security negative
- `front/server.js` — Node.js HTTPS service with `ecdhCurve: 'X25519'` (`JS-TLS-GROUPS-OFF`) and RS256 JWT cookie (`JS-JWT-TOK`)
- `ops/sshd_config` — OpenSSH config with `KexAlgorithms curve25519-sha256` (`CFG-SSHD-GROUPS-OFF`)
- `db/postgresql.conf` — PostgreSQL 18 config with `ssl = on` and missing `ssl_groups` (`CFG-PG-GROUPS-DEFAULT-OFF`)
- `db/schema.sql` — `BINARY(256)` `wrapped_key` column (`SQL-WRAPPED`)
- `docs/notes.md` — prose mentioning RSA/MD5/DES (negative)
