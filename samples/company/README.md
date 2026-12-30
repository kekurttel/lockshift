# company (Company Path)

> **DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY**
>
> Four systems (`portal`, `billing`, `iot-gateway`, `reports`), six vendor statuses, four people (with intentional self-approval on `portal`), an expired exception, and an unconfirmed host entry used to assert zero packets sent (`spec/14-test-plan.md §7.3`). No private keys or secrets are committed here.

Systems:
- `portal/` — critical, Java/Spring TLS + Terraform `aws_lb_listener` missing `ssl_policy` (`IAC-AWS-ELB-POLICY`)
- `billing/` — important, C# JWT/RSA + SAML reference + AWS KMS JSON export (`IMP-AWS-KMS`)
- `iot-gateway/` — critical, C firmware signing (`C-SIG`, 20-year device lifetime) + MQTT TLS
- `reports/` — normal, PHP `openssl_sign` missing 4th arg (`PHP-SIG-SHA1-WEAK`) + Ruby `ecdh_curves = 'prime256v1'`
