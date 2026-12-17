import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Redis } from "ioredis";
import {
  createGatewayHandler,
  issueApiKey,
  RedisTokenBucketLimiter,
  type TenantKeyRecord,
} from "../src/index.js";

const REDIS_URL = process.env.REDIS_URL ?? "redis://127.0.0.1:6379";

async function main() {
  const prefix = `vgload-${randomUUID().slice(0, 8)}`;
  const redis = new Redis(REDIS_URL);
  const limiter = new RedisTokenBucketLimiter({ redis, keyPrefix: prefix });

  const upstream = createServer((_, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"ok":true}');
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  const upstreamPort = (upstream.address() as AddressInfo).port;

  const keyA = issueApiKey("live");
  const keyB = issueApiKey("live");
  const records = new Map<string, TenantKeyRecord>([
    [
      keyA.prefix,
      {
        tenantId: randomUUID(),
        tenantSlug: "tenant-alpha",
        prefix: keyA.prefix,
        keyHash: keyA.keyHash,
        scopes: ["read:*"],
        rateLimit: { capacity: 25, refillPerSecond: 1 },
      },
    ],
    [
      keyB.prefix,
      {
        tenantId: randomUUID(),
        tenantSlug: "tenant-beta",
        prefix: keyB.prefix,
        keyHash: keyB.keyHash,
        scopes: ["read:*"],
        rateLimit: { capacity: 10, refillPerSecond: 1 },
      },
    ],
  ]);

  const gateway = createServer(
    createGatewayHandler({
      upstreamBaseUrl: `http://127.0.0.1:${upstreamPort}`,
      rateLimiter: limiter,
      resolveKeyByPrefix: async (p) => records.get(p) ?? null,
    })
  );
  await new Promise<void>((r) => gateway.listen(0, "127.0.0.1", r));
  const gwPort = (gateway.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${gwPort}`;

  const t0 = performance.now();
  const [resA, resB] = await Promise.all([
    Promise.all(
      Array.from({ length: 40 }, () =>
        fetch(`${baseUrl}/items`, { headers: { "x-api-key": keyA.plaintextKey } }).then((r) => r.status)
      )
    ),
    Promise.all(
      Array.from({ length: 40 }, () =>
        fetch(`${baseUrl}/items`, { headers: { "x-api-key": keyB.plaintextKey } }).then((r) => r.status)
      )
    ),
  ]);
  const elapsedMs = performance.now() - t0;

  gateway.close();
  upstream.close();
  const keys = await redis.keys(`${prefix}:*`);
  if (keys.length > 0) await redis.del(...keys);
  await redis.quit();

  const summary = {
    totalRequests: 80,
    elapsedMs: Math.round(elapsedMs),
    requestsPerSec: Math.round((80 / elapsedMs) * 1000),
    tenantAlpha: {
      allowed200: resA.filter((s) => s === 200).length,
      rateLimited429: resA.filter((s) => s === 429).length,
    },
    tenantBeta: {
      allowed200: resB.filter((s) => s === 200).length,
      rateLimited429: resB.filter((s) => s === 429).length,
    },
  };
  console.log(JSON.stringify(summary));
}

void main();
