import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

export type KeyEnvironment = "live" | "test";

export interface IssuedApiKey {
  plaintextKey: string;
  prefix: string;
  keyHash: string;
}

export interface ParsedApiKey {
  environment: KeyEnvironment;
  prefix: string;
  secret: string;
}

const KEY_PATTERN = /^vg_(live|test)_([a-f0-9]{8})_([a-f0-9]{48})$/;

export function hashApiKeySecret(secret: string): string {
  return createHash("sha256").update(secret, "utf8").digest("hex");
}

/**
 * Issues a prefixed API key (`vg_live_<8-hex-prefix>_<48-hex-secret>`).
 * Only the prefix and SHA-256 hash should be persisted in PostgreSQL.
 */
export function issueApiKey(environment: KeyEnvironment = "live"): IssuedApiKey {
  const prefix = randomBytes(4).toString("hex");
  const secret = randomBytes(24).toString("hex");
  const plaintextKey = `vg_${environment}_${prefix}_${secret}`;

  return {
    plaintextKey,
    prefix,
    keyHash: hashApiKeySecret(plaintextKey),
  };
}

export function parseApiKey(token: string): ParsedApiKey | null {
  const match = KEY_PATTERN.exec(token.trim());
  if (!match) return null;

  return {
    environment: match[1] as KeyEnvironment,
    prefix: match[2],
    secret: match[3],
  };
}

/**
 * Performs constant-time verification of a candidate API key against a stored SHA-256 hex digest.
 */
export function verifyApiKeyHash(candidateKey: string, storedHashHex: string): boolean {
  if (!parseApiKey(candidateKey)) return false;

  const candidateBuf = Buffer.from(hashApiKeySecret(candidateKey), "hex");
  const storedBuf = Buffer.from(storedHashHex, "hex");
  if (candidateBuf.length !== storedBuf.length) return false;

  return timingSafeEqual(candidateBuf, storedBuf);
}
