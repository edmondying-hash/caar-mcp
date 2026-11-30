/**
 * Receipts signed by the server CapCert subject key (`caar.receipt/v0`).
 *
 * The signature covers the hop id, nonce, tool digest, argument digest, and a
 * digest of the tool result (`caar.result/v0`). It does not cover `_meta`, so
 * attaching the receipt cannot change the bytes it signs.
 */

import { KeyObject, randomUUID } from "node:crypto";
import { canonicalize, jsonDigest } from "./canonical.js";
import { Malformed, ReceiptInvalid } from "./errors.js";
import { HopEnvelope, VerifiedHop } from "./hop.js";
import {
  loadPublicKey,
  publicKeyB64u,
  sameDigest,
  samePublicKey,
  signBytes,
  verifyBytes,
} from "./keys.js";
import { ensureUtc, formatTime, parseTime, utcNow } from "./timeutil.js";

export const RECEIPT_VERSION = "caar.receipt/v0";
export const RESULT_VERSION = "caar.result/v0";

export interface ResultMaterial {
  v: typeof RESULT_VERSION;
  content: unknown[];
  is_error: boolean;
  result_type: string;
  structured_content: unknown;
}

export interface WireToolResult {
  content?: unknown[];
  isError?: boolean;
  resultType?: string;
  structuredContent?: unknown;
  _meta?: Record<string, unknown>;
}

export interface ReceiptBody {
  v: typeof RECEIPT_VERSION;
  receipt_id: string;
  hop_id: string;
  nonce: string;
  tool_name: string;
  tool_digest: string;
  args_digest: string;
  result_digest: string;
  status: "ok" | "error";
  issued_at: string;
  server_cert_id: string;
}

export interface SignedReceipt extends ReceiptBody {
  signature: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function resultMaterial(options: {
  content: unknown[];
  isError: boolean;
  resultType: string;
  structuredContent: unknown;
}): ResultMaterial {
  const { content, isError, resultType, structuredContent } = options;
  if (!Array.isArray(content)) {
    throw new Malformed("tool result content must be a list");
  }
  if (typeof resultType !== "string" || !resultType) {
    throw new Malformed("tool result type must be a non-empty string");
  }
  return {
    v: RESULT_VERSION,
    content,
    is_error: Boolean(isError),
    result_type: resultType,
    structured_content: structuredContent === undefined ? null : structuredContent,
  };
}

export function resultDigestFromWire(result: WireToolResult): string {
  if (!isPlainObject(result)) {
    throw new Malformed("tool result must be an object");
  }
  const content = (result.content === undefined ? [] : result.content) as unknown[];
  const resultType =
    typeof result.resultType === "string" && result.resultType ? result.resultType : "complete";
  return jsonDigest(
    resultMaterial({
      content,
      isError: Boolean(result.isError ?? false),
      resultType,
      structuredContent: result.structuredContent === undefined ? null : result.structuredContent,
    }),
  );
}

export interface SignReceiptOptions {
  privateKey: KeyObject;
  serverSubjectPublicKey: string;
  serverCertId: string;
  hop: VerifiedHop;
  result: WireToolResult;
  now?: Date | null;
}

export function signReceipt(options: SignReceiptOptions): SignedReceipt {
  const {
    privateKey,
    serverSubjectPublicKey,
    serverCertId,
    hop,
    result,
    now = null,
  } = options;
  if (!samePublicKey(serverSubjectPublicKey, publicKeyB64u(privateKey))) {
    throw new ReceiptInvalid("receipt signing key is not the server CapCert subject");
  }
  const nowDate = now === null ? utcNow() : ensureUtc(now, "now");
  const status: "ok" | "error" = result.isError ? "error" : "ok";
  const body: ReceiptBody = {
    v: RECEIPT_VERSION,
    receipt_id: randomUUID(),
    hop_id: hop.hopId,
    nonce: hop.nonce,
    tool_name: hop.toolName,
    tool_digest: hop.toolDigest,
    args_digest: hop.argsDigest,
    result_digest: resultDigestFromWire(result),
    status,
    issued_at: formatTime(nowDate),
    server_cert_id: serverCertId,
  };
  const signature = signBytes(privateKey, canonicalize(body));
  return { ...body, signature };
}

export interface VerifyReceiptOptions {
  serverSubjectPublicKey: string;
  serverCertId: string;
  hop: Pick<HopEnvelope, "hop_id" | "nonce" | "tool_name" | "tool_digest" | "args_digest">;
  resultDigest: string;
  now?: Date | null;
  maxAgeMs?: number;
  maxFutureSkewMs?: number;
}

/** Verify a receipt under the pinned server subject key, not a key from the receipt. */
export function verifyReceipt(
  receipt: unknown,
  options: VerifyReceiptOptions,
): ReceiptBody {
  const {
    serverSubjectPublicKey,
    serverCertId,
    hop,
    resultDigest,
    now = null,
    maxAgeMs = 5 * 60 * 1000,
    maxFutureSkewMs = 60 * 1000,
  } = options;

  if (!isPlainObject(receipt)) {
    throw new Malformed("receipt must be an object");
  }
  const signature = receipt.signature;
  if (typeof signature !== "string") {
    throw new Malformed("receipt signature is missing");
  }
  const body: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(receipt)) {
    if (key !== "signature") {
      body[key] = value;
    }
  }
  if (body.v !== RECEIPT_VERSION) {
    throw new Malformed("unsupported receipt version");
  }
  for (const field of [
    "receipt_id",
    "hop_id",
    "nonce",
    "tool_name",
    "server_cert_id",
    "status",
  ] as const) {
    const val = body[field];
    if (typeof val !== "string" || !val) {
      throw new Malformed(`receipt ${field} must be a non-empty string`);
    }
  }
  if (body.status !== "ok" && body.status !== "error") {
    throw new Malformed("receipt status must be ok or error");
  }
  verifyBytes(loadPublicKey(serverSubjectPublicKey), signature, canonicalize(body), "receipt");
  if (body.server_cert_id !== serverCertId) {
    throw new ReceiptInvalid("receipt server_cert_id does not match the pinned CapCert");
  }
  if (body.hop_id !== hop.hop_id || body.nonce !== hop.nonce) {
    throw new ReceiptInvalid("receipt is not bound to this hop");
  }
  if (body.tool_name !== hop.tool_name) {
    throw new ReceiptInvalid("receipt tool_name does not match the hop");
  }
  if (!sameDigest(body.tool_digest, hop.tool_digest)) {
    throw new ReceiptInvalid("receipt tool_digest does not match the hop");
  }
  if (!sameDigest(body.args_digest, hop.args_digest)) {
    throw new ReceiptInvalid("receipt args_digest does not match the hop");
  }
  if (!sameDigest(body.result_digest, resultDigest)) {
    throw new ReceiptInvalid("receipt result_digest does not match the tool result");
  }
  const nowDate = now === null ? utcNow() : ensureUtc(now, "now");
  const issuedAt = parseTime(body.issued_at, "issued_at");
  if (
    issuedAt.getTime() > nowDate.getTime() + maxFutureSkewMs ||
    issuedAt.getTime() < nowDate.getTime() - maxAgeMs
  ) {
    throw new ReceiptInvalid("receipt issued_at is outside the accepted window");
  }
  return body as unknown as ReceiptBody;
}
