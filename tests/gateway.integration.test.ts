import { after, describe, it } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Redis } from "ioredis";
import {
  type AuditEvent,
  CircuitBreaker,
  CircuitOpenError,
  createGatewayHandler,
  issueApiKey,
  RedisSlidingWindowLimiter,
  RedisTokenBucketLimiter,
  type TenantKeyRecord,
} from "../src/index.js";

const REDIS_URL = process.env.REDIS_URL ?? "redis://127.0.0.1:6379";

describe("VaultGate Redis Lua limiter, circuit breaker & gateway", () => {
  const prefix = `vgtest-${randomUUID().slice(0, 8)}`;
  const redis = new Redis(REDIS_URL);
  const limiter = new RedisTokenBucketLimiter({ redis, keyPrefix: prefix });

  after(async () => {
    const keys = await redis.keys(`${prefix}:*`);
    if (keys.length > 0) {
      await redis.del(...keys);
    }
    await redis.quit();
  });

  it("enforces atomic token-bucket limits under concurrent Redis bursts", async () => {
    const decisions = await Promise.all(
      Array.from({ length: 6 }, () =>
        limiter.consume("burst-key", { capacity: 3, refillPerSecond: 1 }, 1, 100_000)
      )
    );

    const allowedCount = decisions.filter((d) => d.allowed).length;
    const blockedCount = decisions.filter((d) => !d.allowed).length;
    assert.equal(allowedCount, 3);
    assert.equal(blockedCount, 3);
  });

  it("enforces atomic sliding-window limits and per-route quota overrides", async () => {
    const swLimiter = new RedisSlidingWindowLimiter({ redis, keyPrefix: `${prefix}:sw` });
    const decisions = await Promise.all(
      Array.from({ length: 4 }, () =>
        swLimiter.consume("sw-key", { capacity: 2, refillPerSecond: 1 }, 1, 200_000)
      )
    );
    assert.equal(decisions.filter((d) => d.allowed).length, 2);
    assert.equal(decisions.filter((d) => !d.allowed).length, 2);

    const upstream = createServer((_, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end('{"ok":true}');
    });
    await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
    const upPort = (upstream.address() as AddressInfo).port;

    const issued = issueApiKey("live");
    const rec: TenantKeyRecord = {
      tenantId: randomUUID(),
      tenantSlug: "route-test",
      prefix: issued.prefix,
      keyHash: issued.keyHash,
      scopes: ["write:*", "read:*"],
      rateLimit: { capacity: 50, refillPerSecond: 10 },
    };

    const gw = createServer(
      createGatewayHandler({
        upstreamBaseUrl: `http://127.0.0.1:${upPort}`,
        rateLimiter: swLimiter,
        resolveKeyByPrefix: async (p) => (p === rec.prefix ? rec : null),
        routeRateLimits: {
          "POST /inference": { capacity: 1, refillPerSecond: 0.1 },
        },
      })
    );
    await new Promise<void>((r) => gw.listen(0, "127.0.0.1", r));
    const gwPort = (gw.address() as AddressInfo).port;

    try {
      const r1 = await fetch(`http://127.0.0.1:${gwPort}/inference`, {
        method: "POST",
        headers: { "x-api-key": issued.plaintextKey },
        body: "{}",
      });
      const r2 = await fetch(`http://127.0.0.1:${gwPort}/inference`, {
        method: "POST",
        headers: { "x-api-key": issued.plaintextKey },
        body: "{}",
      });
      assert.equal(r1.status, 200);
      assert.equal(r1.headers.get("x-ratelimit-limit"), "1");
      assert.equal(r2.status, 429);
    } finally {
      gw.close();
      upstream.close();
    }
  });

  it("opens circuit breaker after threshold and recovers in half-open state", async () => {
    const breaker = new CircuitBreaker({ failureThreshold: 2, cooldownMs: 150 });
    await assert.rejects(() =>
      breaker.execute(async () => {
        throw new Error("boom 1");
      }, 1000)
    );
    await assert.rejects(() =>
      breaker.execute(async () => {
        throw new Error("boom 2");
      }, 1010)
    );

    await assert.rejects(() => breaker.execute(async () => "ok", 1050), CircuitOpenError);

    // After cooldown expires, half-open probe succeeds and closes circuit
    const recovered = await breaker.execute(async () => "healthy", 1200);
    assert.equal(recovered, "healthy");
    assert.equal(breaker.getState(1201), "closed");
  });

  it("authenticates keys, enforces RBAC, forwards tenant headers, and rate-limits over HTTP", async () => {
    let failUpstream = false;
    const upstream = createServer((req, res) => {
      if (failUpstream) {
        res.writeHead(500);
        res.end("upstream error");
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          tenant: req.headers["x-vaultgate-tenant"],
          keyPrefix: req.headers["x-vaultgate-key-prefix"],
        })
      );
    });

    await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
    const upstreamPort = (upstream.address() as AddressInfo).port;

    const issued = issueApiKey("live");
    const record: TenantKeyRecord = {
      tenantId: randomUUID(),
      tenantSlug: "acme-corp",
      prefix: issued.prefix,
      keyHash: issued.keyHash,
      scopes: ["read:orders"],
      rateLimit: { capacity: 2, refillPerSecond: 0.1 },
    };

    const audits: AuditEvent[] = [];
    const gateway = createServer(
      createGatewayHandler({
        upstreamBaseUrl: `http://127.0.0.1:${upstreamPort}`,
        rateLimiter: limiter,
        circuitBreaker: new CircuitBreaker({ failureThreshold: 1, cooldownMs: 5000 }),
        resolveKeyByPrefix: async (p) => (p === record.prefix ? record : null),
        onAudit: (ev) => {
          audits.push(ev);
        },
      })
    );

    await new Promise<void>((resolve) => gateway.listen(0, "127.0.0.1", resolve));
    const gwPort = (gateway.address() as AddressInfo).port;
    const baseUrl = `http://127.0.0.1:${gwPort}`;

    try {
      // 1. Missing key -> 401
      const unauth = await fetch(`${baseUrl}/orders`);
      assert.equal(unauth.status, 401);

      // 2. Insufficient scope (POST requires write:orders) -> 403
      const forbidden = await fetch(`${baseUrl}/orders`, {
        method: "POST",
        headers: { Authorization: `Bearer ${issued.plaintextKey}` },
        body: "{}",
      });
      assert.equal(forbidden.status, 403);

      // 3. Valid GET within quota -> 200 with tenant context & rate-limit headers
      const ok1 = await fetch(`${baseUrl}/orders`, {
        headers: { "x-api-key": issued.plaintextKey },
      });
      assert.equal(ok1.status, 200);
      assert.equal(ok1.headers.get("x-ratelimit-limit"), "2");
      const okBody = (await ok1.json()) as { tenant: string; keyPrefix: string };
      assert.equal(okBody.tenant, "acme-corp");
      assert.equal(okBody.keyPrefix, issued.prefix);

      // 4. Exhaust second token -> 200, third -> 429
      const ok2 = await fetch(`${baseUrl}/orders`, {
        headers: { "x-api-key": issued.plaintextKey },
      });
      assert.equal(ok2.status, 200);

      const limited = await fetch(`${baseUrl}/orders`, {
        headers: { "x-api-key": issued.plaintextKey },
      });
      assert.equal(limited.status, 429);
      assert.ok(audits.length >= 4);
    } finally {
      gateway.close();
      upstream.close();
    }
  });
});
