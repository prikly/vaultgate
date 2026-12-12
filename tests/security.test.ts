import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  hasRequiredScope,
  InMemoryTokenBucketLimiter,
  issueApiKey,
  parseApiKey,
  signWebhookPayload,
  verifyApiKeyHash,
  verifyWebhookSignature,
} from "../src/index.js";

describe("VaultGate security primitives", () => {
  it("issues, parses, and verifies prefixed API keys in constant time", () => {
    const issued = issueApiKey("live");
    const parsed = parseApiKey(issued.plaintextKey);

    assert.ok(parsed);
    assert.equal(parsed.environment, "live");
    assert.equal(parsed.prefix, issued.prefix);
    assert.equal(verifyApiKeyHash(issued.plaintextKey, issued.keyHash), true);
    assert.equal(verifyApiKeyHash(`${issued.plaintextKey.slice(0, -1)}0`, issued.keyHash), false);
  });

  it("evaluates wildcard RBAC scopes accurately", () => {
    assert.equal(hasRequiredScope(["read:*"], "read:orders"), true);
    assert.equal(hasRequiredScope(["read:*"], "write:orders"), false);
    assert.equal(hasRequiredScope(["*:invoices"], "delete:invoices"), true);
    assert.equal(hasRequiredScope(["*"], "admin:tenants"), true);
  });

  it("validates HMAC-SHA256 webhook signatures and rejects stale timestamps", () => {
    const payload = JSON.stringify({ event: "key.rotated", tenant: "acme" });
    const secret = "whsec_super_secret_key";
    const ts = 1_765_000_000;
    const header = signWebhookPayload(payload, secret, ts);

    assert.deepEqual(
      verifyWebhookSignature(payload, header, secret, { nowSeconds: ts + 30 }),
      { valid: true }
    );
    assert.deepEqual(
      verifyWebhookSignature(payload, header, secret, { nowSeconds: ts + 600, toleranceSeconds: 300 }),
      { valid: false, reason: "timestamp_expired" }
    );
    assert.deepEqual(
      verifyWebhookSignature('{"tampered":true}', header, secret, { nowSeconds: ts + 10 }),
      { valid: false, reason: "signature_mismatch" }
    );
  });

  it("enforces token-bucket quotas and refills smoothly over time", () => {
    const limiter = new InMemoryTokenBucketLimiter();
    const policy = { capacity: 2, refillPerSecond: 1 };

    const r1 = limiter.consume("tenant:acme", policy, 1, 10_000);
    const r2 = limiter.consume("tenant:acme", policy, 1, 10_000);
    const r3 = limiter.consume("tenant:acme", policy, 1, 10_000);
    assert.equal(r1.allowed, true);
    assert.equal(r2.allowed, true);
    assert.equal(r3.allowed, false);
    assert.equal(r3.retryAfterMs, 1000);

    // After 1000ms, 1 token has refilled
    const r4 = limiter.consume("tenant:acme", policy, 1, 11_000);
    assert.equal(r4.allowed, true);
    assert.equal(r4.remaining, 0);
  });
});
