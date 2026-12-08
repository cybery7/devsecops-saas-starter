# Security Policy

## Included Hardening Controls

- **Password Storage:** `crypto.scrypt` with unique 16-byte salt and `crypto.timingSafeEqual`.
- **JWT Verification:** Explicit `HS256` algorithm check (blocks `alg: none`), timing-safe HMAC comparison, strict `exp` enforcement.
- **RBAC:** Role-gated routes (`admin`, `member`, `viewer`) with automatic audit logging on `401` and `403`.
- **HTTP Hardening:** Strict CSP, HSTS, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, per-IP rate limiting, request ID correlation.
- **Container & CI:** Non-root Docker runtime, `read_only` rootfs, `cap_drop: [ALL]`, `npm audit`, and Trivy filesystem/IaC scanning in GitHub Actions.

## Reporting a Vulnerability

Please report vulnerabilities privately via [GitHub Security Advisories](https://github.com/Aliakbar4k/devsecops-saas-starter/security/advisories/new).
