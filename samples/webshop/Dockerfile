# DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY
# Debian 12 (bookworm) ships OpenSSL 3.0.x (classical-only TLS 1.3 groups).
FROM docker.io/library/nginx:1.27-bookworm

COPY nginx/nginx.conf /etc/nginx/nginx.conf
COPY nginx/conf.d/legacy.conf /etc/nginx/conf.d/legacy.conf
