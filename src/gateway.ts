import type { IncomingMessage, ServerResponse } from "node:http";
import { parseApiKey, verifyApiKeyHash } from "./api-keys.js";
import { CircuitBreaker, CircuitOpenError } from "./circuit-breaker.js";
import type { TokenBucketPolicy } from "./rate-limiter.js";
import { hasRequiredScope } from "./rbac.js";
import { buildRateLimitHeaders, type RateLimiter } from "./redis-rate-limiter.js";

export interface TenantKeyRecord {
  tenantId: string;
  tenantSlug: string;
  prefix: string;
  keyHash: string;
  scopes: string[];
  rateLimit: TokenBucketPolicy;
  revokedAt?: Date | null;
  expiresAt?: Date | null;
}

export interface AuditEvent {
  tenantId: string;
  keyPrefix: string | null;
  method: string;
  path: string;
  statusCode: number;
  latencyMs: number;
}

export interface GatewayOptions {
  upstreamBaseUrl: string;
  rateLimiter: RateLimiter;
  resolveKeyByPrefix: (prefix: string) => Promise<TenantKeyRecord | null>;
  resolveRequiredScope?: (method: string, path: string) => string;
  routeRateLimits?: Record<string, TokenBucketPolicy>;
  circuitBreaker?: CircuitBreaker;
  onAudit?: (event: AuditEvent) => Promise<void> | void;
}

function resolveEffectivePolicy(
  method: string,
  path: string,
  defaultPolicy: TokenBucketPolicy,
  overrides?: Record<string, TokenBucketPolicy>
): { policy: TokenBucketPolicy; bucketSuffix: string } {
  if (!overrides) return { policy: defaultPolicy, bucketSuffix: "" };
  const routeKey = `${method.toUpperCase()} ${path.split("?")[0]}`;
  if (overrides[routeKey]) {
    return { policy: overrides[routeKey], bucketSuffix: `:${routeKey}` };
  }
  const pathOnly = path.split("?")[0];
  if (overrides[pathOnly]) {
    return { policy: overrides[pathOnly], bucketSuffix: `:${pathOnly}` };
  }
  return { policy: defaultPolicy, bucketSuffix: "" };
}

function extractBearerOrApiKey(req: IncomingMessage): string | null {
  const apiKeyHeader = req.headers["x-api-key"];
  if (typeof apiKeyHeader === "string" && apiKeyHeader.trim()) {
    return apiKeyHeader.trim();
  }
  const auth = req.headers.authorization;
  if (typeof auth === "string" && auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  return null;
}

function defaultScopeForRequest(method: string, path: string): string {
  const upper = method.toUpperCase();
  const action = upper === "GET" || upper === "HEAD" ? "read" : "write";
  const segment = path.split("/").filter(Boolean)[0] ?? "proxy";
  return `${action}:${segment}`;
}

async function readBodyBuffer(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

function sendJson(
  res: ServerResponse,
  statusCode: number,
  body: Record<string, unknown>,
  extraHeaders: Record<string, string> = {}
): void {
  res.writeHead(statusCode, {
    "Content-Type": "application/json",
    ...extraHeaders,
  });
  res.end(JSON.stringify(body));
}

/**
 * Creates a reverse-proxy HTTP request handler enforcing API key authentication,
 * RBAC scope verification, distributed rate limiting, and upstream circuit breaking.
 */
export function createGatewayHandler(options: GatewayOptions) {
  const breaker = options.circuitBreaker ?? new CircuitBreaker();
  const resolveScope = options.resolveRequiredScope ?? defaultScopeForRequest;

  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const startedAt = Date.now();
    const method = req.method ?? "GET";
    const path = req.url ?? "/";

    const rawKey = extractBearerOrApiKey(req);
    const parsed = rawKey ? parseApiKey(rawKey) : null;
    if (!rawKey || !parsed) {
      sendJson(res, 401, { error: "unauthorized", message: "Missing or malformed API key" });
      return;
    }

    const record = await options.resolveKeyByPrefix(parsed.prefix);
    if (
      !record ||
      record.revokedAt ||
      (record.expiresAt && record.expiresAt.getTime() <= Date.now()) ||
      !verifyApiKeyHash(rawKey, record.keyHash)
    ) {
      sendJson(res, 401, { error: "unauthorized", message: "Invalid or revoked API key" });
      return;
    }

    const requiredScope = resolveScope(method, path);
    if (!hasRequiredScope(record.scopes, requiredScope)) {
      await options.onAudit?.({
        tenantId: record.tenantId,
        keyPrefix: record.prefix,
        method,
        path,
        statusCode: 403,
        latencyMs: Date.now() - startedAt,
      });
      sendJson(res, 403, { error: "forbidden", requiredScope });
      return;
    }

    const { policy: effectiveLimit, bucketSuffix } = resolveEffectivePolicy(
      method,
      path,
      record.rateLimit,
      options.routeRateLimits
    );
    const decision = await options.rateLimiter.consume(
      `tenant:${record.tenantId}${bucketSuffix}`,
      effectiveLimit
    );
    const rlHeaders = buildRateLimitHeaders(effectiveLimit, decision);

    if (!decision.allowed) {
      await options.onAudit?.({
        tenantId: record.tenantId,
        keyPrefix: record.prefix,
        method,
        path,
        statusCode: 429,
        latencyMs: Date.now() - startedAt,
      });
      sendJson(res, 429, { error: "rate_limited", retryAfterMs: decision.retryAfterMs }, rlHeaders);
      return;
    }

    const bodyBuf = method === "GET" || method === "HEAD" ? undefined : await readBodyBuffer(req);
    const targetUrl = new URL(path, options.upstreamBaseUrl).toString();

    try {
      const upstreamRes = await breaker.execute(async () => {
        const response = await fetch(targetUrl, {
          method,
          headers: {
            "content-type": String(req.headers["content-type"] ?? "application/json"),
            "x-vaultgate-tenant": record.tenantSlug,
            "x-vaultgate-key-prefix": record.prefix,
          },
          body: bodyBuf && bodyBuf.length > 0 ? new Uint8Array(bodyBuf) : undefined,
        });
        if (response.status >= 500) {
          throw new Error(`Upstream returned ${response.status}`);
        }
        return response;
      });

      const responsePayload = Buffer.from(await upstreamRes.arrayBuffer());
      res.writeHead(upstreamRes.status, {
        "Content-Type": upstreamRes.headers.get("content-type") ?? "application/json",
        ...rlHeaders,
      });
      res.end(responsePayload);

      await options.onAudit?.({
        tenantId: record.tenantId,
        keyPrefix: record.prefix,
        method,
        path,
        statusCode: upstreamRes.status,
        latencyMs: Date.now() - startedAt,
      });
    } catch (err) {
      const statusCode = err instanceof CircuitOpenError ? 503 : 502;
      await options.onAudit?.({
        tenantId: record.tenantId,
        keyPrefix: record.prefix,
        method,
        path,
        statusCode,
        latencyMs: Date.now() - startedAt,
      });
      sendJson(
        res,
        statusCode,
        {
          error: statusCode === 503 ? "circuit_open" : "bad_gateway",
          message: err instanceof Error ? err.message : "Upstream failure",
        },
        rlHeaders
      );
    }
  };
}
