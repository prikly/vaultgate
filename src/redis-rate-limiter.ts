import { Redis } from "ioredis";
import type { RateLimitDecision, TokenBucketPolicy } from "./rate-limiter.js";

const TOKEN_BUCKET_LUA = `
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refillPerSec = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local nowMs = tonumber(ARGV[4])

local state = redis.call('HMGET', key, 'tokens', 'lastRefillMs')
local tokens = tonumber(state[1])
local lastRefillMs = tonumber(state[2])

if tokens == nil or lastRefillMs == nil then
  tokens = capacity
  lastRefillMs = nowMs
else
  local elapsedSec = math.max(0, (nowMs - lastRefillMs) / 1000.0)
  tokens = math.min(capacity, tokens + elapsedSec * refillPerSec)
  lastRefillMs = nowMs
end

local allowed = 0
local retryAfterMs = 0

if tokens >= cost then
  tokens = tokens - cost
  allowed = 1
else
  local deficit = cost - tokens
  retryAfterMs = math.ceil((deficit / refillPerSec) * 1000)
end

local resetAfterMs = math.ceil(((capacity - tokens) / refillPerSec) * 1000)
local ttlSec = math.max(10, math.ceil((capacity / refillPerSec) * 2))

redis.call('HSET', key, 'tokens', tostring(tokens), 'lastRefillMs', tostring(lastRefillMs))
redis.call('EXPIRE', key, ttlSec)

return { allowed, math.floor(tokens), resetAfterMs, retryAfterMs }
`;

export interface RateLimiter {
  consume(
    key: string,
    policy: TokenBucketPolicy,
    cost?: number,
    nowMs?: number
  ): Promise<RateLimitDecision> | RateLimitDecision;
}

export function buildRateLimitHeaders(
  policy: TokenBucketPolicy,
  decision: RateLimitDecision
): Record<string, string> {
  const headers: Record<string, string> = {
    "X-RateLimit-Limit": String(policy.capacity),
    "X-RateLimit-Remaining": String(decision.remaining),
    "X-RateLimit-Reset": String(Math.ceil(decision.resetAfterMs / 1000)),
  };
  if (!decision.allowed && decision.retryAfterMs > 0) {
    headers["Retry-After"] = String(Math.max(1, Math.ceil(decision.retryAfterMs / 1000)));
  }
  return headers;
}

/**
 * Atomic distributed Token Bucket rate limiter backed by a Redis Lua script.
 */
export class RedisTokenBucketLimiter implements RateLimiter {
  private readonly redis: Redis;
  private readonly ownsClient: boolean;
  private readonly prefix: string;

  constructor(options: { redis?: Redis; redisUrl?: string; keyPrefix?: string } = {}) {
    if (options.redis) {
      this.redis = options.redis;
      this.ownsClient = false;
    } else {
      this.redis = new Redis(options.redisUrl ?? process.env.REDIS_URL ?? "redis://127.0.0.1:6379", {
        maxRetriesPerRequest: 3,
      });
      this.ownsClient = true;
    }
    this.prefix = options.keyPrefix ?? "vg:rl";
  }

  async consume(
    key: string,
    policy: TokenBucketPolicy,
    cost: number = 1,
    nowMs: number = Date.now()
  ): Promise<RateLimitDecision> {
    if (policy.capacity <= 0 || policy.refillPerSecond <= 0) {
      throw new RangeError("capacity and refillPerSecond must be positive");
    }
    if (cost <= 0) {
      throw new RangeError("cost must be positive");
    }

    const res = (await this.redis.eval(
      TOKEN_BUCKET_LUA,
      1,
      `${this.prefix}:${key}`,
      policy.capacity,
      policy.refillPerSecond,
      cost,
      nowMs
    )) as [number, number, number, number];

    return {
      allowed: Number(res[0]) === 1,
      remaining: Number(res[1]),
      resetAfterMs: Number(res[2]),
      retryAfterMs: Number(res[3]),
    };
  }

  async close(): Promise<void> {
    if (this.ownsClient) {
      await this.redis.quit();
    }
  }
}

const SLIDING_WINDOW_LUA = `
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local windowMs = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local nowMs = tonumber(ARGV[4])
local memberPrefix = ARGV[5]

local cutoff = nowMs - windowMs
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)

local current = redis.call('ZCARD', key)
if current + cost <= capacity then
  for i = 1, cost do
    redis.call('ZADD', key, nowMs, memberPrefix .. ':' .. tostring(i))
  end
  redis.call('PEXPIRE', key, windowMs + 1000)
  return { 1, math.max(0, capacity - current - cost), windowMs, 0 }
end

local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
local oldestScore = tonumber(oldest[2]) or nowMs
local retryAfterMs = math.max(1, (oldestScore + windowMs) - nowMs)
return { 0, math.max(0, capacity - current), windowMs, retryAfterMs }
`;

/**
 * Atomic distributed Sliding-Window Log rate limiter backed by a Redis Sorted Set Lua script.
 */
export class RedisSlidingWindowLimiter implements RateLimiter {
  private readonly redis: Redis;
  private readonly ownsClient: boolean;
  private readonly prefix: string;
  private seq = 0;

  constructor(options: { redis?: Redis; redisUrl?: string; keyPrefix?: string } = {}) {
    if (options.redis) {
      this.redis = options.redis;
      this.ownsClient = false;
    } else {
      this.redis = new Redis(options.redisUrl ?? process.env.REDIS_URL ?? "redis://127.0.0.1:6379", {
        maxRetriesPerRequest: 3,
      });
      this.ownsClient = true;
    }
    this.prefix = options.keyPrefix ?? "vg:sw";
  }

  async consume(
    key: string,
    policy: TokenBucketPolicy,
    cost: number = 1,
    nowMs: number = Date.now()
  ): Promise<RateLimitDecision> {
    if (policy.capacity <= 0 || policy.refillPerSecond <= 0) {
      throw new RangeError("capacity and refillPerSecond must be positive");
    }
    if (cost <= 0) {
      throw new RangeError("cost must be positive");
    }

    const windowMs = Math.max(1000, Math.ceil((policy.capacity / policy.refillPerSecond) * 1000));
    this.seq += 1;
    const memberPrefix = `${nowMs}:${this.seq}`;

    const res = (await this.redis.eval(
      SLIDING_WINDOW_LUA,
      1,
      `${this.prefix}:${key}`,
      policy.capacity,
      windowMs,
      cost,
      nowMs,
      memberPrefix
    )) as [number, number, number, number];

    return {
      allowed: Number(res[0]) === 1,
      remaining: Number(res[1]),
      resetAfterMs: Number(res[2]),
      retryAfterMs: Number(res[3]),
    };
  }

  async close(): Promise<void> {
    if (this.ownsClient) {
      await this.redis.quit();
    }
  }
}
