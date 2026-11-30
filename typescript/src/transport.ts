/**
 * Transport-agnostic hop carriage.
 *
 * TEN sends a hop as the `X-CAAR-Hop` header: unpadded base64url of the RFC 8785
 * bytes of the hop object. `args_digest` is SHA-256 of the raw request body.
 * Verification does not read MCP `_meta`.
 */

import { ArgsDigestMismatch, Malformed } from "./errors.js";
import {
  type VerifiedHop,
  type SignHopOptions,
  signHop,
  verifyHop,
  verifyHopAsync,
  requestBodyDigest,
} from "./hop.js";
import { b64uDecode, b64uEncode, sameDigest } from "./keys.js";
import type { AsyncNonceStore, NonceStore } from "./nonce.js";
import type { VerifyHopAsyncOptions, VerifyHopOptions } from "./hop.js";
import { canonicalize } from "./canonical.js";

export const HOP_HEADER = "X-CAAR-Hop";

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** Base64url of the JCS encoding of `hop`, including `hop_signature`. */
export function encodeHopHeader(hop: object): string {
  if (!isPlainObject(hop)) {
    throw new Malformed("hop must be an object");
  }
  return b64uEncode(canonicalize(hop));
}

/** Decode `X-CAAR-Hop`. The payload must be RFC 8785 JSON. */
export function decodeHopHeader(header: string): Record<string, unknown> {
  const raw = b64uDecode(header, "X-CAAR-Hop");
  let hop: unknown;
  try {
    hop = JSON.parse(raw.toString("utf-8"));
  } catch {
    throw new Malformed("X-CAAR-Hop is not JSON");
  }
  if (!isPlainObject(hop)) {
    throw new Malformed("X-CAAR-Hop must be an object");
  }
  if (!canonicalize(hop).equals(raw)) {
    throw new Malformed("X-CAAR-Hop is not RFC 8785 JSON");
  }
  return hop;
}

export function signRequestHop(
  options: Omit<SignHopOptions, "arguments" | "requestBody"> & { body: Uint8Array },
): ReturnType<typeof signHop> {
  const { body, ...rest } = options;
  return signHop({ ...rest, arguments: null, requestBody: body });
}

export function verifyRequestHop(
  header: string,
  options: Omit<VerifyHopOptions, "arguments"> & { body: Uint8Array },
): VerifiedHop {
  const { body, ...rest } = options;
  const hop = decodeHopHeader(header);
  const verified = verifyHop(hop, rest);
  if (!sameDigest(verified.argsDigest, requestBodyDigest(body))) {
    throw new ArgsDigestMismatch("request body does not match the signed args_digest");
  }
  return verified;
}

export async function verifyRequestHopAsync(
  header: string,
  options: Omit<VerifyHopAsyncOptions, "arguments"> & { body: Uint8Array },
): Promise<VerifiedHop> {
  const { body, ...rest } = options;
  const hop = decodeHopHeader(header);
  const verified = await verifyHopAsync(hop, rest);
  if (!sameDigest(verified.argsDigest, requestBodyDigest(body))) {
    throw new ArgsDigestMismatch("request body does not match the signed args_digest");
  }
  return verified;
}

export type { AsyncNonceStore, NonceStore };
