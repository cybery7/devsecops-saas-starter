# DevSecOps SaaS Starter Kit

[![DevSecOps CI Pipeline](https://github.com/Aliakbar4k/devsecops-saas-starter/actions/workflows/ci.yml/badge.svg)](https://github.com/Aliakbar4k/devsecops-saas-starter/actions/workflows/ci.yml)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e?style=flat-square)](./LICENSE)

**Production-Ready DevSecOps SaaS Starter Template** (Node.js + TypeScript + Express) with security controls baked in from commit #1.

---

## What's Included

- **Authentication & Password Hardening:** `scrypt` password hashing with random salt + timing-safe comparison.
- **Signed JWT Auth (`HS256`):** Zero-dependency JWT implementation with explicit algorithm validation (blocks `alg: none`), timing-safe HMAC check, and strict expiry.
- **Role-Based Access Control (RBAC):** Clean `authenticate` and `requireRole(['admin'])` middleware.
- **Structured Security Audit Logging:** JSON audit events for registration, login, failed auth, RBAC denials, and admin actions with `X-Request-Id` correlation.
- **Hardened HTTP & Docker:** Strict CSP/HSTS headers, rate limiting, non-root multi-stage `Dockerfile`, `read_only: true`, and `cap_drop: [ALL]`.
- **Automated DevSecOps CI:** Typecheck, security tests, production build, `npm audit`, and **Trivy** filesystem/IaC scanning on every push.

---

## API Endpoints

| Method | Endpoint | Access | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Health check |
| `POST` | `/api/auth/register` | Public | Register user (first user can bootstrap `admin`) |
| `POST` | `/api/auth/login` | Public | Authenticate and receive JWT |
| `GET` | `/api/me` | Authenticated | Current user profile from verified JWT |
| `GET` | `/api/admin/audit-logs` | `admin` only | View structured security audit log trail |

---

## Quick Start

```bash
git clone https://github.com/Aliakbar4k/devsecops-saas-starter.git
cd devsecops-saas-starter
cp .env.example .env
npm install
npm test
npm run dev
```

Or run in hardened Docker:

```bash
docker compose up --build -d
```

---

## Security & License

- See [SECURITY.md](./SECURITY.md) for security controls and vulnerability reporting.
- Licensed under [MIT](./LICENSE).
