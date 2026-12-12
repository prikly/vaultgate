export interface TokenBucketPolicy {
  capacity: number;
  refillPerSecond: number;
}

export interface RateLimitDecision {
  allowed: boolean;
  remaining: number;
  resetAfterMs: number;
  retryAfterMs: number;
}

interface BucketState {
  tokens: number;
  lastRefillMs: number;
}

/**
 * In-memory Token Bucket rate limiter (baseline implementation before Redis Lua adapter in M2).
 */
export class InMemoryTokenBucketLimiter {
  private readonly buckets = new Map<string, BucketState>();

  consume(
    key: string,
    policy: TokenBucketPolicy,
    cost: number = 1,
    nowMs: number = Date.now()
  ): RateLimitDecision {
    if (policy.capacity <= 0 || policy.refillPerSecond <= 0) {
      throw new RangeError("capacity and refillPerSecond must be positive");
    }
    if (cost <= 0) {
      throw new RangeError("cost must be positive");
    }

    const existing = this.buckets.get(key) ?? {
      tokens: policy.capacity,
      lastRefillMs: nowMs,
    };

    const elapsedSeconds = Math.max(0, (nowMs - existing.lastRefillMs) / 1000);
    const replenished = Math.min(
      policy.capacity,
      existing.tokens + elapsedSeconds * policy.refillPerSecond
    );

    if (replenished < cost) {
      this.buckets.set(key, { tokens: replenished, lastRefillMs: nowMs });
      const deficit = cost - replenished;
      const retryAfterMs = Math.ceil((deficit / policy.refillPerSecond) * 1000);
      const resetAfterMs = Math.ceil(((policy.capacity - replenished) / policy.refillPerSecond) * 1000);
      return {
        allowed: false,
        remaining: Math.floor(replenished),
        resetAfterMs,
        retryAfterMs,
      };
    }

    const remainingTokens = replenished - cost;
    this.buckets.set(key, { tokens: remainingTokens, lastRefillMs: nowMs });
    const resetAfterMs = Math.ceil(((policy.capacity - remainingTokens) / policy.refillPerSecond) * 1000);

    return {
      allowed: true,
      remaining: Math.floor(remainingTokens),
      resetAfterMs,
      retryAfterMs: 0,
    };
  }
}
