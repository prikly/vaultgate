-- VaultGate Initial PostgreSQL Schema
-- Multi-tenant API keys and append-only hash-chained audit trail.

CREATE TABLE IF NOT EXISTS tenants (
  id UUID PRIMARY KEY,
  slug VARCHAR(64) NOT NULL UNIQUE,
  name VARCHAR(128) NOT NULL,
  rate_limit_capacity INTEGER NOT NULL DEFAULT 100,
  rate_limit_refill_per_sec NUMERIC(10, 2) NOT NULL DEFAULT 10.00,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS api_keys (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  key_prefix CHAR(8) NOT NULL UNIQUE,
  key_hash CHAR(64) NOT NULL,
  scopes TEXT[] NOT NULL DEFAULT ARRAY['read:*'],
  revoked_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys (tenant_id);

CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGSERIAL PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  actor_key_prefix CHAR(8),
  action VARCHAR(128) NOT NULL,
  resource VARCHAR(256) NOT NULL,
  status_code SMALLINT NOT NULL,
  request_ip INET,
  prev_hash CHAR(64) NOT NULL,
  entry_hash CHAR(64) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_time
  ON audit_logs (tenant_id, created_at DESC);
