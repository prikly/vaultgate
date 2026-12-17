import { createServer } from "node:http";
import { resolve } from "node:path";
import { Pool } from "pg";
import { createAdminHandler, MetricsCollector } from "./admin-server.js";
import { PostgresAuditLog } from "./audit.js";
import { createGatewayHandler } from "./gateway.js";
import { RedisTokenBucketLimiter } from "./redis-rate-limiter.js";
import { PostgresTenantStore } from "./store.js";

const adminPort = Number(process.env.ADMIN_PORT ?? 4200);
const gatewayPort = Number(process.env.GATEWAY_PORT ?? 4201);
const upstreamBaseUrl = process.env.UPSTREAM_URL ?? "http://127.0.0.1:4202";
const databaseUrl = process.env.DATABASE_URL ?? "postgresql://localhost:5432/postgres";
const staticDir = resolve(process.cwd(), "web/dist");

const pool = new Pool({ connectionString: databaseUrl });
const store = new PostgresTenantStore(pool);
const auditLog = new PostgresAuditLog(pool);
const metrics = new MetricsCollector();
const rateLimiter = new RedisTokenBucketLimiter();

const adminServer = createServer(createAdminHandler({ store, auditLog, metrics, staticDir }));
const gatewayServer = createServer(
  createGatewayHandler({
    upstreamBaseUrl,
    rateLimiter,
    resolveKeyByPrefix: (prefix) => store.resolveKeyByPrefix(prefix),
    onAudit: async (ev) => {
      metrics.record(ev);
      await auditLog.append({
        tenantId: ev.tenantId,
        actorKeyPrefix: ev.keyPrefix,
        action: ev.method,
        resource: ev.path,
        statusCode: ev.statusCode,
      });
    },
  })
);

adminServer.listen(adminPort, () => {
  console.log(`VaultGate Admin & Console listening on http://127.0.0.1:${adminPort}`);
});
gatewayServer.listen(gatewayPort, () => {
  console.log(`VaultGate Reverse Proxy listening on http://127.0.0.1:${gatewayPort}`);
});

async function shutdown() {
  adminServer.close();
  gatewayServer.close();
  await rateLimiter.close();
  await pool.end();
}

process.on("SIGINT", () => void shutdown());
process.on("SIGTERM", () => void shutdown());
