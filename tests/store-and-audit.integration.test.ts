import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Pool } from "pg";
import {
  createAdminHandler,
  MetricsCollector,
  parseApiKey,
  PostgresAuditLog,
  PostgresTenantStore,
} from "../src/index.js";

const DATABASE_URL = process.env.DATABASE_URL ?? "postgresql://localhost:5432/postgres";

describe("VaultGate PostgreSQL tenant store, audit hash-chain & admin API", () => {
  const schema = `vg_test_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
  const adminPool = new Pool({ connectionString: DATABASE_URL });
  let pool: Pool;
  let store: PostgresTenantStore;
  let auditLog: PostgresAuditLog;

  before(async () => {
    await adminPool.query(`CREATE SCHEMA ${schema}`);
    const sep = DATABASE_URL.includes("?") ? "&" : "?";
    pool = new Pool({
      connectionString: `${DATABASE_URL}${sep}options=-c%20search_path%3D${schema}`,
    });
    const migrationSql = readFileSync(
      new URL("../../migrations/001_init.sql", import.meta.url),
      "utf8"
    );
    await pool.query(migrationSql);
    store = new PostgresTenantStore(pool);
    auditLog = new PostgresAuditLog(pool);
  });

  after(async () => {
    await pool.end();
    await adminPool.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
    await adminPool.end();
  });

  it("manages tenant keys, rotation, revocation, audit hash-chain tamper detection, and /metrics", async () => {
    const metrics = new MetricsCollector();
    const server = createServer(createAdminHandler({ store, auditLog, metrics }));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as AddressInfo).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      // 1. Create tenant via Admin API
      const tRes = await fetch(`${baseUrl}/admin/tenants`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          slug: "nimbus-ai",
          name: "Nimbus AI",
          rateLimitCapacity: 50,
          rateLimitRefillPerSec: 5,
        }),
      });
      assert.equal(tRes.status, 201);
      const { tenant } = (await tRes.json()) as { tenant: { id: string } };

      // 2. Issue API key and verify Postgres resolution
      const kRes = await fetch(`${baseUrl}/admin/tenants/${tenant.id}/keys`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scopes: ["read:models", "write:jobs"] }),
      });
      assert.equal(kRes.status, 201);
      const { key } = (await kRes.json()) as { key: { keyId: string; plaintextKey: string; prefix: string } };
      assert.ok(parseApiKey(key.plaintextKey));

      const resolved = await store.resolveKeyByPrefix(key.prefix);
      assert.ok(resolved);
      assert.equal(resolved.revokedAt, null);

      // 3. Rotate key -> old key revoked, new key active
      const rotRes = await fetch(`${baseUrl}/admin/keys/${key.keyId}/rotate`, { method: "POST" });
      assert.equal(rotRes.status, 200);
      const { key: newKey } = (await rotRes.json()) as { key: { keyId: string; prefix: string } };
      const oldAfterRotate = await store.resolveKeyByPrefix(key.prefix);
      const newAfterRotate = await store.resolveKeyByPrefix(newKey.prefix);
      assert.ok(oldAfterRotate?.revokedAt);
      assert.equal(newAfterRotate?.revokedAt, null);

      // 4. Append 3 chained audit entries and verify cryptographic integrity
      await auditLog.append({
        tenantId: tenant.id,
        actorKeyPrefix: newKey.prefix,
        action: "POST",
        resource: "/jobs",
        statusCode: 201,
      });
      const second = await auditLog.append({
        tenantId: tenant.id,
        actorKeyPrefix: newKey.prefix,
        action: "GET",
        resource: "/models",
        statusCode: 200,
      });
      await auditLog.append({
        tenantId: tenant.id,
        actorKeyPrefix: newKey.prefix,
        action: "DELETE",
        resource: "/models/1",
        statusCode: 403,
      });

      const verifyOk = await fetch(`${baseUrl}/admin/tenants/${tenant.id}/audit/verify`);
      assert.equal(verifyOk.status, 200);
      assert.deepEqual(await verifyOk.json(), { valid: true, checkedCount: 3 });

      // 5. Simulate tampering on row #2 and assert verifyChain detects it (409 Conflict)
      await pool.query("UPDATE audit_logs SET status_code = 200 WHERE id = $1", [second.id]);
      await pool.query("UPDATE audit_logs SET action = 'TAMPERED' WHERE id = $1", [second.id]);
      const verifyBad = await fetch(`${baseUrl}/admin/tenants/${tenant.id}/audit/verify`);
      assert.equal(verifyBad.status, 409);
      const badBody = (await verifyBad.json()) as { valid: boolean; brokenAtId: number };
      assert.equal(badBody.valid, false);
      assert.equal(badBody.brokenAtId, second.id);

      // 6. Verify /metrics endpoint
      metrics.record({
        tenantId: tenant.id,
        keyPrefix: newKey.prefix,
        method: "GET",
        path: "/models",
        statusCode: 200,
        latencyMs: 14,
      });
      const mRes = await fetch(`${baseUrl}/metrics`);
      assert.equal(mRes.status, 200);
      const mBody = (await mRes.json()) as { totalRequests: number; p95LatencyMs: number };
      assert.equal(mBody.totalRequests, 1);
      assert.equal(mBody.p95LatencyMs, 14);

      const promRes = await fetch(`${baseUrl}/metrics/prometheus`);
      assert.equal(promRes.status, 200);
      const promText = await promRes.text();
      assert.ok(promText.includes("vaultgate_requests_total 1"));
      assert.ok(promText.includes('vaultgate_responses_total{status="200"} 1'));
    } finally {
      server.close();
    }
  });
});
