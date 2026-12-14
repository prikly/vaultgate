# VaultGate

**Multi-tenant API gateway, distributed rate limiter, and tamper-evident audit service** built with TypeScript, Redis, PostgreSQL, and React.

## Architecture

```mermaid
flowchart LR
  UI["React Security Console (web/)"] --> Admin["Admin & Telemetry API (/admin/*, /metrics)"]
  Caller["Client Request (API Key / Webhook)"] --> Auth["Postgres Prefix Lookup + Constant-Time SHA-256"]
  Auth --> RBAC["Wildcard RBAC Scope Check"]
  RBAC --> Limit["Redis Lua Token-Bucket Limiter"]
  Limit --> Breaker["Upstream Circuit Breaker"]
  Breaker --> Proxy["Upstream Service (+ X-VaultGate-Tenant)"]
  Limit --> Audit["Append-Only Hash-Chained Audit Log (PostgreSQL)"]
```

## Implemented (Milestones 1–4)

- **API Key & Webhook Security (`src/api-keys.ts`, `src/webhook.ts`):** Prefix-routed `vg_live_*` keys with constant-time SHA-256 verification and replay-protected HMAC-SHA256 webhook signatures.
- **RBAC & Redis Lua Rate Limiter (`src/rbac.ts`, `src/redis-rate-limiter.ts`):** Wildcard `action:resource` scope matching and atomic token-bucket rate limiting (`X-RateLimit-*`).
- **Reverse Proxy & Circuit Breaker (`src/gateway.ts`, `src/circuit-breaker.ts`):** Authenticated tenant forwarding and upstream failure isolation.
- **Postgres Tenant Store & Hash-Chained Audit Log (`src/store.ts`, `src/audit.ts`, `src/admin-server.ts`):** Tenant CRUD, key issuance/rotation/revocation, SHA-256 hash-chain tamper verification, and `/metrics`.
- **Security & Telemetry Console (`web/`):** React + TypeScript + Vite console for managing tenants, rotating/revoking API keys, inspecting metrics, and verifying audit chain integrity.
- **Automated Verification:** Core + live Redis + live PostgreSQL 16 integration tests and React/Vite build verification in GitHub Actions CI.

## Upcoming Milestone (M5)

- Burst load testing script & Docker Compose deployment stack.

## Local Development

```bash
npm install
npm --prefix web install
npm run typecheck
npm run web:build
npm test   # requires local Redis & PostgreSQL
```
