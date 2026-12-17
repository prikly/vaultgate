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

## Features

- **API Key & Webhook Security (`src/api-keys.ts`, `src/webhook.ts`):** Prefix-routed `vg_live_*` keys with constant-time SHA-256 verification and replay-protected HMAC-SHA256 webhook signatures.
- **RBAC & Redis Lua Rate Limiter (`src/rbac.ts`, `src/redis-rate-limiter.ts`):** Wildcard `action:resource` scope matching and atomic token-bucket rate limiting (`X-RateLimit-*`).
- **Reverse Proxy & Circuit Breaker (`src/gateway.ts`, `src/circuit-breaker.ts`):** Authenticated tenant forwarding and upstream failure isolation.
- **Postgres Tenant Store & Hash-Chained Audit Log (`src/store.ts`, `src/audit.ts`, `src/admin-server.ts`):** Tenant CRUD, key issuance/rotation/revocation, SHA-256 hash-chain tamper verification, `/metrics`, and OpenAPI spec ([`docs/openapi.yaml`](./docs/openapi.yaml)).
- **Security & Telemetry Console (`web/`):** React + TypeScript console served directly by `bin.ts` alongside the reverse proxy.
- **Docker & Load Benchmark (`docker-compose.yml`, `scripts/load_test.ts`):** Full multi-container deployment (`redis`, `postgres`, `vaultgate`).

## Burst Load Verification

Measured locally against Redis 7 (`npm run bench`, 80 concurrent requests across 2 tenants):
- **Throughput:** `~1,423` req/sec (`56 ms` total)
- **Tenant Alpha (cap 25):** `25` allowed (`200`), `15` throttled (`429`)
- **Tenant Beta (cap 10):** `10` allowed (`200`), `30` throttled (`429`)
- **Test suite:** `8/8` unit, Redis Lua, HTTP gateway, and PostgreSQL 16 integration tests passing in CI.

## Quick Start

```bash
# Run with Docker Compose
docker compose up --build

# Or run locally (requires Redis & PostgreSQL)
npm install && npm --prefix web install
npm run web:build
npm test
npm run bench
npm start   # Admin UI: http://127.0.0.1:4200 | Proxy: http://127.0.0.1:4201
```
