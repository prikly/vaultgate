import { createHmac, timingSafeEqual } from "node:crypto";

export interface WebhookVerifyResult {
  valid: boolean;
  reason?: "malformed_header" | "timestamp_expired" | "signature_mismatch";
}

/**
 * Signs a webhook payload using `t=<unixSeconds>,v1=<hmacHex>`.
 */
export function signWebhookPayload(
  payload: string,
  secret: string,
  timestampSeconds: number = Math.floor(Date.now() / 1000)
): string {
  const signedContent = `${timestampSeconds}.${payload}`;
  const digest = createHmac("sha256", secret).update(signedContent, "utf8").digest("hex");
  return `t=${timestampSeconds},v1=${digest}`;
}

/**
 * Verifies an incoming webhook signature with replay-window protection and constant-time comparison.
 */
export function verifyWebhookSignature(
  payload: string,
  signatureHeader: string,
  secret: string,
  options: { nowSeconds?: number; toleranceSeconds?: number } = {}
): WebhookVerifyResult {
  const parts = Object.fromEntries(
    signatureHeader
      .split(",")
      .map((part) => part.trim().split("="))
      .filter((pair): pair is [string, string] => pair.length === 2)
  );

  const timestamp = Number(parts.t);
  const signatureHex = parts.v1;
  if (!Number.isInteger(timestamp) || !signatureHex || !/^[a-f0-9]{64}$/i.test(signatureHex)) {
    return { valid: false, reason: "malformed_header" };
  }

  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const tolerance = options.toleranceSeconds ?? 300;
  if (Math.abs(nowSeconds - timestamp) > tolerance) {
    return { valid: false, reason: "timestamp_expired" };
  }

  const expectedHex = createHmac("sha256", secret)
    .update(`${timestamp}.${payload}`, "utf8")
    .digest("hex");

  const actualBuf = Buffer.from(signatureHex, "hex");
  const expectedBuf = Buffer.from(expectedHex, "hex");

  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
    return { valid: false, reason: "signature_mismatch" };
  }

  return { valid: true };
}
