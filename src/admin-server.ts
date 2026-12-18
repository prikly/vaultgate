import { existsSync, readFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { extname, join, resolve } from "node:path";
import type { PostgresAuditLog } from "./audit.js";
import type { AuditEvent } from "./gateway.js";
import type { PostgresTenantStore } from "./store.js";

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json",
};

function tryServeStatic(res: ServerResponse, staticDir: string | undefined, pathname: string): boolean {
  if (!staticDir || !existsSync(staticDir)) return false;
  const rel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
  const root = resolve(staticDir);
  const target = resolve(join(root, rel));
  if (!target.startsWith(root) || !existsSync(target)) return false;
  res.writeHead(200, { "Content-Type": MIME_TYPES[extname(target)] ?? "application/octet-stream" });
  res.end(readFileSync(target));
  return true;
}

export class MetricsCollector {
  private total = 0;
  private readonly statusCounts: Record<string, number> = {};
  private readonly latencies: number[] = [];

  record(event: AuditEvent): void {
    this.total += 1;
    const key = String(event.statusCode);
    this.statusCounts[key] = (this.statusCounts[key] ?? 0) + 1;
    this.latencies.push(event.latencyMs);
    if (this.latencies.length > 5000) {
      this.latencies.shift();
    }
  }

  snapshot(): {
    totalRequests: number;
    statusCounts: Record<string, number>;
    avgLatencyMs: number;
    p95LatencyMs: number;
  } {
    if (this.latencies.length === 0) {
      return { totalRequests: 0, statusCounts: {}, avgLatencyMs: 0, p95LatencyMs: 0 };
    }
    const sorted = [...this.latencies].sort((a, b) => a - b);
    const sum = sorted.reduce((acc, v) => acc + v, 0);
    const p95Idx = Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95));
    return {
      totalRequests: this.total,
      statusCounts: { ...this.statusCounts },
      avgLatencyMs: Number((sum / sorted.length).toFixed(2)),
      p95LatencyMs: sorted[p95Idx],
    };
  }
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  return JSON.parse(raw) as Record<string, unknown>;
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
  });
  res.end(JSON.stringify(payload));
}

/**
 * Admin & Telemetry HTTP handler managing tenants, key issuance/rotation/revocation,
 * cryptographic audit verification, and gateway latency metrics.
 */
export function createAdminHandler(deps: {
  store: PostgresTenantStore;
  auditLog: PostgresAuditLog;
  metrics: MetricsCollector;
  staticDir?: string;
}) {
  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const method = req.method ?? "GET";
    const url = new URL(req.url ?? "/", "http://localhost");
    const path = url.pathname;

    if (method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
      });
      res.end();
      return;
    }

    try {
      if (method === "GET" && path === "/metrics") {
        sendJson(res, 200, deps.metrics.snapshot());
        return;
      }

      if (method === "GET" && path === "/metrics/prometheus") {
        const snap = deps.metrics.snapshot();
        const lines = [
          "# HELP vaultgate_requests_total Total proxied requests",
          "# TYPE vaultgate_requests_total counter",
          `vaultgate_requests_total ${snap.totalRequests}`,
          "# HELP vaultgate_latency_avg_ms Average gateway latency in ms",
          "# TYPE vaultgate_latency_avg_ms gauge",
          `vaultgate_latency_avg_ms ${snap.avgLatencyMs}`,
          "# HELP vaultgate_latency_p95_ms 95th percentile gateway latency in ms",
          "# TYPE vaultgate_latency_p95_ms gauge",
          `vaultgate_latency_p95_ms ${snap.p95LatencyMs}`,
          ...Object.entries(snap.statusCounts).map(
            ([code, cnt]) => `vaultgate_responses_total{status="${code}"} ${cnt}`
          ),
          "",
        ];
        res.writeHead(200, { "Content-Type": "text/plain; version=0.0.4; charset=utf-8" });
        res.end(lines.join("\n"));
        return;
      }

      if (method === "GET" && path === "/admin/tenants") {
        const tenants = await deps.store.listTenants();
        sendJson(res, 200, { count: tenants.length, tenants });
        return;
      }

      const listKeysMatch = /^\/admin\/tenants\/([^/]+)\/keys$/.exec(path);
      if (method === "GET" && listKeysMatch) {
        const keys = await deps.store.listKeysForTenant(decodeURIComponent(listKeysMatch[1]));
        sendJson(res, 200, { count: keys.length, keys });
        return;
      }

      if (method === "POST" && path === "/admin/tenants") {
        const body = await readJsonBody(req);
        if (typeof body.slug !== "string" || typeof body.name !== "string") {
          sendJson(res, 400, { error: "slug and name are required" });
          return;
        }
        const tenant = await deps.store.createTenant({
          slug: body.slug,
          name: body.name,
          rateLimitCapacity: typeof body.rateLimitCapacity === "number" ? body.rateLimitCapacity : undefined,
          rateLimitRefillPerSec:
            typeof body.rateLimitRefillPerSec === "number" ? body.rateLimitRefillPerSec : undefined,
        });
        sendJson(res, 201, { tenant });
        return;
      }

      const issueMatch = /^\/admin\/tenants\/([^/]+)\/keys$/.exec(path);
      if (method === "POST" && issueMatch) {
        const body = await readJsonBody(req);
        const scopes = Array.isArray(body.scopes)
          ? body.scopes.filter((s): s is string => typeof s === "string")
          : undefined;
        const issued = await deps.store.issueKey(decodeURIComponent(issueMatch[1]), { scopes });
        sendJson(res, 201, { key: issued });
        return;
      }

      const rotateMatch = /^\/admin\/keys\/([^/]+)\/rotate$/.exec(path);
      if (method === "POST" && rotateMatch) {
        const rotated = await deps.store.rotateKey(decodeURIComponent(rotateMatch[1]));
        if (!rotated) {
          sendJson(res, 404, { error: "active key not found" });
          return;
        }
        sendJson(res, 200, { key: rotated });
        return;
      }

      const revokeMatch = /^\/admin\/keys\/([^/]+)\/revoke$/.exec(path);
      if (method === "POST" && revokeMatch) {
        const ok = await deps.store.revokeKey(decodeURIComponent(revokeMatch[1]));
        sendJson(res, ok ? 200 : 404, ok ? { revoked: true } : { error: "active key not found" });
        return;
      }

      const auditVerifyMatch = /^\/admin\/tenants\/([^/]+)\/audit\/verify$/.exec(path);
      if (method === "GET" && auditVerifyMatch) {
        const result = await deps.auditLog.verifyChain(decodeURIComponent(auditVerifyMatch[1]));
        sendJson(res, result.valid ? 200 : 409, result);
        return;
      }

      const auditListMatch = /^\/admin\/tenants\/([^/]+)\/audit$/.exec(path);
      if (method === "GET" && auditListMatch) {
        const entries = await deps.auditLog.listForTenant(decodeURIComponent(auditListMatch[1]));
        sendJson(res, 200, { count: entries.length, entries });
        return;
      }

      if (method === "GET" && tryServeStatic(res, deps.staticDir, path)) {
        return;
      }

      sendJson(res, 404, { error: "not_found" });
    } catch (err) {
      sendJson(res, 400, {
        error: "bad_request",
        message: err instanceof Error ? err.message : "Request failed",
      });
    }
  };
}
