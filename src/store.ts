import { randomUUID } from "node:crypto";
import type { Pool } from "pg";
import { issueApiKey, type KeyEnvironment } from "./api-keys.js";
import type { TenantKeyRecord } from "./gateway.js";

export interface TenantRecord {
  id: string;
  slug: string;
  name: string;
  rateLimitCapacity: number;
  rateLimitRefillPerSec: number;
  createdAt: Date;
}

export interface IssuedTenantKey {
  keyId: string;
  plaintextKey: string;
  prefix: string;
  scopes: string[];
  expiresAt: Date | null;
}

export interface TenantKeySummary {
  id: string;
  tenantId: string;
  prefix: string;
  scopes: string[];
  revokedAt: Date | null;
  expiresAt: Date | null;
  createdAt: Date;
}

/**
 * PostgreSQL-backed store for multi-tenant configurations and API key lifecycles.
 */
export class PostgresTenantStore {
  constructor(private readonly pool: Pool) {}

  async listTenants(): Promise<TenantRecord[]> {
    const res = await this.pool.query<{
      id: string;
      slug: string;
      name: string;
      rate_limit_capacity: number;
      rate_limit_refill_per_sec: string;
      created_at: Date;
    }>(
      `SELECT id, slug, name, rate_limit_capacity, rate_limit_refill_per_sec, created_at
       FROM tenants
       ORDER BY created_at DESC`
    );
    return res.rows.map((row) => ({
      id: row.id,
      slug: row.slug,
      name: row.name,
      rateLimitCapacity: Number(row.rate_limit_capacity),
      rateLimitRefillPerSec: Number(row.rate_limit_refill_per_sec),
      createdAt: new Date(row.created_at),
    }));
  }

  async listKeysForTenant(tenantId: string): Promise<TenantKeySummary[]> {
    const res = await this.pool.query<{
      id: string;
      tenant_id: string;
      key_prefix: string;
      scopes: string[];
      revoked_at: Date | null;
      expires_at: Date | null;
      created_at: Date;
    }>(
      `SELECT id, tenant_id, key_prefix, scopes, revoked_at, expires_at, created_at
       FROM api_keys
       WHERE tenant_id = $1
       ORDER BY created_at DESC`,
      [tenantId]
    );
    return res.rows.map((row) => ({
      id: row.id,
      tenantId: row.tenant_id,
      prefix: row.key_prefix.trim(),
      scopes: row.scopes,
      revokedAt: row.revoked_at ? new Date(row.revoked_at) : null,
      expiresAt: row.expires_at ? new Date(row.expires_at) : null,
      createdAt: new Date(row.created_at),
    }));
  }

  async createTenant(input: {
    slug: string;
    name: string;
    rateLimitCapacity?: number;
    rateLimitRefillPerSec?: number;
  }): Promise<TenantRecord> {
    const id = randomUUID();
    const capacity = input.rateLimitCapacity ?? 100;
    const refill = input.rateLimitRefillPerSec ?? 10;

    const res = await this.pool.query<{
      id: string;
      slug: string;
      name: string;
      rate_limit_capacity: number;
      rate_limit_refill_per_sec: string;
      created_at: Date;
    }>(
      `INSERT INTO tenants (id, slug, name, rate_limit_capacity, rate_limit_refill_per_sec)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, slug, name, rate_limit_capacity, rate_limit_refill_per_sec, created_at`,
      [id, input.slug, input.name, capacity, refill]
    );

    const row = res.rows[0];
    return {
      id: row.id,
      slug: row.slug,
      name: row.name,
      rateLimitCapacity: Number(row.rate_limit_capacity),
      rateLimitRefillPerSec: Number(row.rate_limit_refill_per_sec),
      createdAt: new Date(row.created_at),
    };
  }

  async issueKey(
    tenantId: string,
    options: { scopes?: string[]; environment?: KeyEnvironment; expiresAt?: Date | null } = {}
  ): Promise<IssuedTenantKey> {
    const keyId = randomUUID();
    const issued = issueApiKey(options.environment ?? "live");
    const scopes = options.scopes && options.scopes.length > 0 ? options.scopes : ["read:*"];
    const expiresAt = options.expiresAt ?? null;

    await this.pool.query(
      `INSERT INTO api_keys (id, tenant_id, key_prefix, key_hash, scopes, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [keyId, tenantId, issued.prefix, issued.keyHash, scopes, expiresAt]
    );

    return {
      keyId,
      plaintextKey: issued.plaintextKey,
      prefix: issued.prefix,
      scopes,
      expiresAt,
    };
  }

  async revokeKey(keyId: string): Promise<boolean> {
    const res = await this.pool.query(
      "UPDATE api_keys SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL",
      [keyId]
    );
    return (res.rowCount ?? 0) > 0;
  }

  async rotateKey(keyId: string): Promise<IssuedTenantKey | null> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const existing = await client.query<{
        tenant_id: string;
        scopes: string[];
        expires_at: Date | null;
      }>(
        "SELECT tenant_id, scopes, expires_at FROM api_keys WHERE id = $1 AND revoked_at IS NULL FOR UPDATE",
        [keyId]
      );

      if (existing.rows.length === 0) {
        await client.query("ROLLBACK");
        return null;
      }

      const { tenant_id, scopes, expires_at } = existing.rows[0];
      await client.query("UPDATE api_keys SET revoked_at = NOW() WHERE id = $1", [keyId]);

      const newKeyId = randomUUID();
      const issued = issueApiKey("live");
      await client.query(
        `INSERT INTO api_keys (id, tenant_id, key_prefix, key_hash, scopes, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [newKeyId, tenant_id, issued.prefix, issued.keyHash, scopes, expires_at]
      );

      await client.query("COMMIT");
      return {
        keyId: newKeyId,
        plaintextKey: issued.plaintextKey,
        prefix: issued.prefix,
        scopes,
        expiresAt: expires_at ? new Date(expires_at) : null,
      };
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  async resolveKeyByPrefix(prefix: string): Promise<TenantKeyRecord | null> {
    const res = await this.pool.query<{
      tenant_id: string;
      slug: string;
      key_prefix: string;
      key_hash: string;
      scopes: string[];
      rate_limit_capacity: number;
      rate_limit_refill_per_sec: string;
      revoked_at: Date | null;
      expires_at: Date | null;
    }>(
      `SELECT
         t.id AS tenant_id,
         t.slug,
         k.key_prefix,
         k.key_hash,
         k.scopes,
         t.rate_limit_capacity,
         t.rate_limit_refill_per_sec,
         k.revoked_at,
         k.expires_at
       FROM api_keys k
       JOIN tenants t ON t.id = k.tenant_id
       WHERE k.key_prefix = $1`,
      [prefix]
    );

    if (res.rows.length === 0) return null;
    const row = res.rows[0];
    return {
      tenantId: row.tenant_id,
      tenantSlug: row.slug,
      prefix: row.key_prefix.trim(),
      keyHash: row.key_hash,
      scopes: row.scopes,
      rateLimit: {
        capacity: Number(row.rate_limit_capacity),
        refillPerSecond: Number(row.rate_limit_refill_per_sec),
      },
      revokedAt: row.revoked_at ? new Date(row.revoked_at) : null,
      expiresAt: row.expires_at ? new Date(row.expires_at) : null,
    };
  }
}
