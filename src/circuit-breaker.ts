export type CircuitState = "closed" | "open" | "half_open";

export interface CircuitBreakerOptions {
  failureThreshold?: number;
  cooldownMs?: number;
}

export class CircuitOpenError extends Error {
  constructor(message = "Upstream circuit breaker is open") {
    super(message);
    this.name = "CircuitOpenError";
  }
}

/**
 * Protects downstream services from cascading overload using closed/open/half-open transitions.
 */
export class CircuitBreaker {
  private state: CircuitState = "closed";
  private consecutiveFailures = 0;
  private openedAtMs = 0;
  private readonly failureThreshold: number;
  private readonly cooldownMs: number;

  constructor(options: CircuitBreakerOptions = {}) {
    this.failureThreshold = Math.max(1, options.failureThreshold ?? 5);
    this.cooldownMs = Math.max(100, options.cooldownMs ?? 15_000);
  }

  getState(nowMs: number = Date.now()): CircuitState {
    if (this.state === "open" && nowMs - this.openedAtMs >= this.cooldownMs) {
      this.state = "half_open";
    }
    return this.state;
  }

  async execute<T>(fn: () => Promise<T>, nowMs: number = Date.now()): Promise<T> {
    const current = this.getState(nowMs);
    if (current === "open") {
      throw new CircuitOpenError();
    }

    try {
      const result = await fn();
      this.consecutiveFailures = 0;
      this.state = "closed";
      return result;
    } catch (err) {
      this.consecutiveFailures += 1;
      if (this.state === "half_open" || this.consecutiveFailures >= this.failureThreshold) {
        this.state = "open";
        this.openedAtMs = nowMs;
      }
      throw err;
    }
  }
}
