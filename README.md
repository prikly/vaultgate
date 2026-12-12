# VaultGate

**Multi-tenant API gateway, distributed rate limiter, and tamper-evident audit service** built with TypeScript, Redis, and PostgreSQL.

## Architecture

```mermaid
flowchart LR
  Caller["Client Request (API Key / Webhook)"] --> Auth["Key Prefix Lookup + Constant-Time SHA-256"]
  Auth --> RBAC["Wildcard RBAC Scope Check"]
  RBAC --> Limit["Redis Lua Token-Bucket Limiter"]
  Limit --> Breaker["Upstream Circuit Breaker"]
  Breaker --> Proxy["Upstream Service (+ X-VaultGate-Tenant)"]
  Limit --> Audit["Append-Only Hash-Chained Audit Log (PostgreSQL)"]
```

## Implemented (Milestones 1–2)

- **API Key & Webhook Security (`src/api-keys.ts`, `src/webhook.ts`):** Prefix-routed `vg_live_*` keys with constant-time SHA-256 verification and replay-protected HMAC-SHA256 webhook signatures.
- **RBAC Scope Evaluator (`src/rbac.ts`):** Matches granular `action:resource` permissions with wildcard support.
- **Atomic Redis Lua Rate Limiter (`src/redis-rate-limiter.ts`):** Distributed token-bucket script emitting `X-RateLimit-*` and `Retry-After` headers.
- **Reverse Proxy & Circuit Breaker (`src/gateway.ts`, `src/circuit-breaker.ts`):** Authenticates requests, injects `X-VaultGate-Tenant`, trips open on upstream failures, and emits structured audit events.
- **PostgreSQL Schema (`migrations/001_init.sql`):** Multi-tenant `tenants`, `api_keys`, and hash-chained `audit_logs`.
- **Automated Verification:** Unit + live Redis & HTTP gateway integration tests in GitHub Actions CI.

## Upcoming Milestones

- **M3:** Tenant CRUD / key rotation API + audit hash-chain verifier
- **M4:** Admin & telemetry console (`web/`)
- **M5:** Burst load testing & Docker Compose deployment

## Local Development

```bash
npm install
npm run typecheck
npm test   # requires local Redis at redis://127.0.0.1:6379
```
