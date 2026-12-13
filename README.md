# VaultGate

**Multi-tenant API gateway, distributed rate limiter, and tamper-evident audit service** built with TypeScript, Redis, and PostgreSQL.

## Architecture

```mermaid
flowchart LR
  Caller["Client Request (API Key / Webhook)"] --> Auth["Postgres Prefix Lookup + Constant-Time SHA-256"]
  Auth --> RBAC["Wildcard RBAC Scope Check"]
  RBAC --> Limit["Redis Lua Token-Bucket Limiter"]
  Limit --> Breaker["Upstream Circuit Breaker"]
  Breaker --> Proxy["Upstream Service (+ X-VaultGate-Tenant)"]
  Limit --> Audit["Append-Only Hash-Chained Audit Log (PostgreSQL)"]
  Admin["Admin & Telemetry API"] --> Store["Tenant/Key Rotation + Audit Verify + /metrics"]
```

## Implemented (Milestones 1–3)

- **API Key & Webhook Security (`src/api-keys.ts`, `src/webhook.ts`):** Prefix-routed `vg_live_*` keys with constant-time SHA-256 verification and replay-protected HMAC-SHA256 webhook signatures.
- **RBAC Scope Evaluator (`src/rbac.ts`):** Granular `action:resource` permissions with wildcard support.
- **Atomic Redis Lua Rate Limiter (`src/redis-rate-limiter.ts`):** Distributed token-bucket script emitting `X-RateLimit-*` and `Retry-After` headers.
- **Reverse Proxy & Circuit Breaker (`src/gateway.ts`, `src/circuit-breaker.ts`):** Authenticates requests, injects `X-VaultGate-Tenant`, trips open on upstream failures, and records metrics/audit logs.
- **PostgreSQL Tenant Store & Hash-Chained Audit Log (`src/store.ts`, `src/audit.ts`, `src/admin-server.ts`):** Tenant/key issuance, atomic key rotation/revocation, SHA-256 hash-chained `audit_logs` with tamper verification (`/audit/verify`), and `/metrics`.
- **Automated Verification:** Unit + live Redis + live PostgreSQL 16 integration tests in GitHub Actions CI.

## Upcoming Milestones

- **M4:** Admin & telemetry console (`web/`)
- **M5:** Burst load testing & Docker Compose deployment

## Local Development

```bash
npm install
npm run typecheck
npm test   # requires local Redis & PostgreSQL
```
