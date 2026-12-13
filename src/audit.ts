import { createHash } from "node:crypto";
import type { Pool } from "pg";

export const AUDIT_GENESIS_HASH = "0".repeat(64);

export interface AuditEntryInput {
  tenantId: string;
  actorKeyPrefix: string | null;
  action: string;
  resource: string;
  statusCode: number;
  requestIp?: string | null;
  createdAt?: Date;
}

export interface StoredAuditEntry {
  id: number;
  tenantId: string;
  actorKeyPrefix: string | null;
  action: string;
  resource: string;
  statusCode: number;
  prevHash: string;
  entryHash: string;
  createdAt: Date;
}

export interface AuditChainVerification {
  valid: boolean;
  checkedCount: number;
  brokenAtId?: number;
}

export function computeAuditEntryHash(input: {
  prevHash: string;
  tenantId: string;
  actorKeyPrefix: string | null;
  action: string;
  resource: string;
  statusCode: number;
  createdAtIso: string;
}): string {
  const canonical = [
    input.prevHash,
    input.tenantId,
    input.actorKeyPrefix ?? "",
    input.action,
    input.resource,
    String(input.statusCode),
    input.createdAtIso,
  ].join("|");
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

/**
 * Append-only PostgreSQL audit trail with per-tenant SHA-256 hash chaining
 * so retrospective tampering can be detected cryptographically.
 */
export class PostgresAuditLog {
  constructor(private readonly pool: Pool) {}

  async append(entry: AuditEntryInput): Promise<StoredAuditEntry> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      // Serialize hash-chain appends per tenant
      await client.query("SELECT id FROM tenants WHERE id = $1 FOR UPDATE", [entry.tenantId]);

      const prevRes = await client.query<{ entry_hash: string }>(
        "SELECT entry_hash FROM audit_logs WHERE tenant_id = $1 ORDER BY id DESC LIMIT 1",
        [entry.tenantId]
      );
      const prevHash = prevRes.rows[0]?.entry_hash ?? AUDIT_GENESIS_HASH;
      const createdAt = entry.createdAt ?? new Date();
      const entryHash = computeAuditEntryHash({
        prevHash,
        tenantId: entry.tenantId,
        actorKeyPrefix: entry.actorKeyPrefix,
        action: entry.action,
        resource: entry.resource,
        statusCode: entry.statusCode,
        createdAtIso: createdAt.toISOString(),
      });

      const insertRes = await client.query<{
        id: string;
        created_at: Date;
      }>(
        `INSERT INTO audit_logs
          (tenant_id, actor_key_prefix, action, resource, status_code, request_ip, prev_hash, entry_hash, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id, created_at`,
        [
          entry.tenantId,
          entry.actorKeyPrefix,
          entry.action,
          entry.resource,
          entry.statusCode,
          entry.requestIp ?? null,
          prevHash,
          entryHash,
          createdAt,
        ]
      );

      await client.query("COMMIT");
      return {
        id: Number(insertRes.rows[0].id),
        tenantId: entry.tenantId,
        actorKeyPrefix: entry.actorKeyPrefix,
        action: entry.action,
        resource: entry.resource,
        statusCode: entry.statusCode,
        prevHash,
        entryHash,
        createdAt: new Date(insertRes.rows[0].created_at),
      };
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  async listForTenant(tenantId: string, limit: number = 50): Promise<StoredAuditEntry[]> {
    const res = await this.pool.query<{
      id: string;
      tenant_id: string;
      actor_key_prefix: string | null;
      action: string;
      resource: string;
      status_code: number;
      prev_hash: string;
      entry_hash: string;
      created_at: Date;
    }>(
      `SELECT id, tenant_id, actor_key_prefix, action, resource, status_code, prev_hash, entry_hash, created_at
       FROM audit_logs
       WHERE tenant_id = $1
       ORDER BY id DESC
       LIMIT $2`,
      [tenantId, limit]
    );

    return res.rows.map((r) => ({
      id: Number(r.id),
      tenantId: r.tenant_id,
      actorKeyPrefix: r.actor_key_prefix ? r.actor_key_prefix.trim() : null,
      action: r.action,
      resource: r.resource,
      statusCode: Number(r.status_code),
      prevHash: r.prev_hash,
      entryHash: r.entry_hash,
      createdAt: new Date(r.created_at),
    }));
  }

  async verifyChain(tenantId: string): Promise<AuditChainVerification> {
    const res = await this.pool.query<{
      id: string;
      tenant_id: string;
      actor_key_prefix: string | null;
      action: string;
      resource: string;
      status_code: number;
      prev_hash: string;
      entry_hash: string;
      created_at: Date;
    }>(
      `SELECT id, tenant_id, actor_key_prefix, action, resource, status_code, prev_hash, entry_hash, created_at
       FROM audit_logs
       WHERE tenant_id = $1
       ORDER BY id ASC`,
      [tenantId]
    );

    let expectedPrev = AUDIT_GENESIS_HASH;
    for (const row of res.rows) {
      const id = Number(row.id);
      const actorPrefix = row.actor_key_prefix ? row.actor_key_prefix.trim() : null;
      if (row.prev_hash !== expectedPrev) {
        return { valid: false, checkedCount: res.rows.length, brokenAtId: id };
      }
      const recomputed = computeAuditEntryHash({
        prevHash: row.prev_hash,
        tenantId: row.tenant_id,
        actorKeyPrefix: actorPrefix,
        action: row.action,
        resource: row.resource,
        statusCode: Number(row.status_code),
        createdAtIso: new Date(row.created_at).toISOString(),
      });
      if (recomputed !== row.entry_hash) {
        return { valid: false, checkedCount: res.rows.length, brokenAtId: id };
      }
      expectedPrev = row.entry_hash;
    }

    return { valid: true, checkedCount: res.rows.length };
  }
}
