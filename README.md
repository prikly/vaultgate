# VaultGate

**Multi-tenant API gateway, distributed rate limiter, and tamper-evident audit service** built with TypeScript, Redis, and PostgreSQL.

## Architecture

```mermaid
flowchart LR
  Caller["Client Request (API Key / Webhook)"] --> Auth["Key Prefix Lookup + Constant-Time SHA-256"]
  Auth --> RBAC["Wildcard RBAC Scope Check"]
  RBAC --> Limit["Token-Bucket / Redis Rate Limiter"]
  Limit --> Proxy["Upstream Service"]
  Limit --> Audit["Append-Only Hash-Chained Audit Log (PostgreSQL)"]
```

## Implemented (Milestone 1)

- **API Key Engine (`src/api-keys.ts`):** Generates prefix-routed keys (`vg_live_<prefix>_<secret>`) and validates SHA-256 hashes with `crypto.timingSafeEqual`.
- **RBAC Scope Evaluator (`src/rbac.ts`):** Matches granular `action:resource` permissions with wildcard support (`read:*`, `*:invoices`, `*`).
- **HMAC Webhook Verifier (`src/webhook.ts`):** Signs and verifies `t=<ts>,v1=<hmac>` headers with replay-window checks.
- **Token-Bucket Rate Limiter (`src/rate-limiter.ts`):** Deterministic quota enforcement with refill calculation and `retryAfterMs` reporting.
- **PostgreSQL Schema (`migrations/001_init.sql`):** Multi-tenant `tenants`, `api_keys`, and hash-chained `audit_logs`.

## Upcoming Milestones

- **M2:** Atomic Redis Lua sliding-window rate limiter & reverse proxy middleware
- **M3:** Tenant CRUD / key rotation API + audit hash-chain verifier
- **M4:** Admin & telemetry console (`web/`)
- **M5:** Burst load testing & Docker Compose deployment

## Local Development

```bash
npm install
npm run typecheck
npm test
```
