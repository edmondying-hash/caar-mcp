/**
 * RFC 8785 JSON Canonicalization Scheme (JCS).
 *
 * Signatures and digests are computed over these UTF-8 bytes. Object keys are
 * sorted by UTF-16 code units (JavaScript's native `<` / `>` string comparison),
 * and numbers use ECMAScript's `Number.prototype.toString()` representation per
 * RFC 8785 §3.2.2.3.
 */

import { createHash, timingSafeEqual } from "node:crypto";
import { CanonicalizationError, Malformed } from "./errors.js";

function hasLoneSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= text.length) {
        return true;
      }
      const next = text.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        return true;
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function serializeString(value: string): string {
  if (hasLoneSurrogate(value)) {
    throw new CanonicalizationError("string contains lone UTF-16 surrogate");
  }
  return JSON.stringify(value);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function serializeValue(value: unknown, seen: Set<object>): string {
  if (value === null) {
    return "null";
  }
  const kind = typeof value;
  if (kind === "boolean") {
    return value ? "true" : "false";
  }
  if (kind === "number") {
    if (!Number.isFinite(value as number)) {
      throw new CanonicalizationError("non-finite numbers are not RFC 8785 canonicalizable");
    }
    if (Object.is(value, -0)) {
      return "0";
    }
    return String(value);
  }
  if (kind === "string") {
    return serializeString(value as string);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      throw new CanonicalizationError("circular structure is not RFC 8785 canonicalizable");
    }
    seen.add(value);
    try {
      const parts: string[] = [];
      for (let i = 0; i < value.length; i += 1) {
        if (!(i in value) || value[i] === undefined) {
          throw new CanonicalizationError("array contains undefined or empty slot");
        }
        parts.push(serializeValue(value[i], seen));
      }
      return `[${parts.join(",")}]`;
    } finally {
      seen.delete(value);
    }
  }
  if (isPlainObject(value)) {
    if (seen.has(value)) {
      throw new CanonicalizationError("circular structure is not RFC 8785 canonicalizable");
    }
    seen.add(value);
    try {
      // RFC 8785 §3.2.3: sort property names by UTF-16 code units.
      const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const parts: string[] = [];
      for (const key of keys) {
        const entry = value[key];
        if (entry === undefined) {
          throw new CanonicalizationError(`object property ${key} has value undefined`);
        }
        parts.push(`${serializeString(key)}:${serializeValue(entry, seen)}`);
      }
      return `{${parts.join(",")}}`;
    } finally {
      seen.delete(value);
    }
  }
  throw new CanonicalizationError(`value of type ${kind} is not RFC 8785 canonicalizable`);
}

/** Return the RFC 8785 canonical UTF-8 encoding of `value`. */
export function canonicalize(value: unknown): Buffer {
  const serialized = serializeValue(value, new Set());
  return Buffer.from(serialized, "utf-8");
}

export function sha256Hex(data: Buffer | Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

/** SHA-256 lowercase hex of the JCS encoding of `value`.
 *
 * CapCert `tool_digests` pins, tool-binding documents, and manifests keep
 * this encoding. Hop claims and receipt binding use `jsonDigestB64u`.
 */
export function jsonDigest(value: unknown): string {
  return sha256Hex(canonicalize(value));
}

/** Unpadded base64url of SHA-256. 32 bytes, 43 characters. */
export function sha256B64u(data: Buffer | Uint8Array | string): string {
  return createHash("sha256").update(data).digest("base64url");
}

/** Unpadded base64url SHA-256 of the JCS encoding of `value`. */
export function jsonDigestB64u(value: unknown): string {
  return sha256B64u(canonicalize(value));
}

const HEX64_RE = /^[0-9a-f]{64}$/;
const B64U_SHA256_RE = /^[A-Za-z0-9_-]{43}$/;

/** True for a canonical unpadded base64url encoding of exactly 32 bytes. */
export function digestB64uOk(value: unknown): value is string {
  if (typeof value !== "string" || !B64U_SHA256_RE.test(value)) {
    return false;
  }
  const raw = Buffer.from(value, "base64url");
  return raw.length === 32 && raw.toString("base64url") === value;
}

/** Decode a SHA-256 written as lowercase hex or unpadded base64url. */
export function sha256DigestBytes(value: unknown): Buffer | null {
  if (typeof value !== "string") {
    return null;
  }
  if (HEX64_RE.test(value)) {
    return Buffer.from(value, "hex");
  }
  if (!B64U_SHA256_RE.test(value)) {
    return null;
  }
  const raw = Buffer.from(value, "base64url");
  if (raw.length !== 32 || raw.toString("base64url") !== value) {
    return null;
  }
  return raw;
}

/** Hop encoding of a SHA-256 pin.
 *
 * CapCert pins and `toolBindingDigest` stay lowercase hex. A v1 hop stores
 * the same 32 bytes as unpadded base64url. A value that is already that
 * encoding is returned unchanged.
 */
export function toHopDigest(value: string): string {
  const raw = sha256DigestBytes(value);
  if (raw === null) {
    throw new Malformed("digest must be lowercase SHA-256 hex or unpadded base64url SHA-256");
  }
  return raw.toString("base64url");
}

/** Compare two SHA-256 digests that may use hex or unpadded base64url. */
export function sameSha256(left: unknown, right: unknown): boolean {
  const leftRaw = sha256DigestBytes(left);
  const rightRaw = sha256DigestBytes(right);
  if (leftRaw === null || rightRaw === null || leftRaw.length !== rightRaw.length) {
    return false;
  }
  return timingSafeEqual(leftRaw, rightRaw);
}
