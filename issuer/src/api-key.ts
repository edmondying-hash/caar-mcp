import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

/** SHA-256 of `pepper || key`. The key itself is never stored. */
export function hashApiKey(key: string, pepper: string): Buffer {
  return createHash("sha256").update(pepper, "utf8").update("\0", "utf8").update(key, "utf8").digest();
}

export function hashApiKeyHex(key: string, pepper: string): string {
  return hashApiKey(key, pepper).toString("hex");
}

export function apiKeyMatches(presented: string, expectedHex: string, pepper: string): boolean {
  if (!/^[0-9a-f]{64}$/.test(expectedHex)) {
    return false;
  }
  const got = hashApiKey(presented, pepper);
  const expected = Buffer.from(expectedHex, "hex");
  return got.length === expected.length && timingSafeEqual(got, expected);
}

/** 256-bit bearer token. Prefix makes logs and vaults recognizable. */
export function generateApiKey(): string {
  return `cak_${randomBytes(32).toString("base64url")}`;
}

export function bearerToken(header: string | undefined): string | null {
  if (header === undefined || typeof header !== "string") {
    return null;
  }
  const match = /^Bearer ([A-Za-z0-9._~+-]{16,256})$/.exec(header);
  if (match === null) {
    return null;
  }
  return match[1] ?? null;
}
