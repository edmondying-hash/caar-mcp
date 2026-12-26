/**
 * Receipts signed by the server CapCert subject key (`caar.receipt/v1`).
 *
 * The signature covers the SHA-256 digest of the exact hop token that
 * authorized the call (`hop`, which also binds its aud, ctx, jti, CapCert and
 * parent digests), the tool name, tool digest, argument digest, and a digest
 * of the tool result (`caar.result/v0`). It does not cover `_meta`, so
 * attaching the receipt cannot change the bytes it signs. Absent `alg` means
 * EdDSA. `server_key_id` is a signed hint and is not a verification key.
 */

import { type KeyObject, randomUUID } from "node:crypto";
import { canonicalize, digestB64uOk, jsonDigestB64u } from "./canonical.js";
import { type EventCallback, emit } from "./events.js";
import { Malformed, ReceiptInvalid } from "./errors.js";
import { type SignedHop, type VerifiedHop, decodeToken } from "./hop.js";
import { tokenDigest } from "./present.js";
import {
  bindAlgorithm,
  loadPublicKey,
  publicKeyB64u,
  sameDigest,
  samePublicKey,
  verifyBytes,
} from "./keys.js";
import {
  type Signer,
  type SyncSigner,
  asSigner,
  asSyncSigner,
  signEncodedAsync,
  signEncodedSync,
  signatureClaims,
} from "./signer.js";
import { ensureUtc, formatTime, parseTime, utcNow } from "./timeutil.js";

export const RECEIPT_VERSION = "caar.receipt/v1";
export const RESULT_VERSION = "caar.result/v0";

const RECEIPT_REQUIRED = new Set([
  "v",
  "receipt_id",
  "hop",
  "tool_name",
  "tool_digest",
  "args_digest",
  "result_digest",
  "status",
  "issued_at",
  "server_cert_id",
]);
const RECEIPT_OPTIONAL = new Set(["alg", "server_key_id"]);
const RECEIPT_ALLOWED = new Set([...RECEIPT_REQUIRED, ...RECEIPT_OPTIONAL]);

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
  hop: string;
  tool_name: string;
  tool_digest: string;
  args_digest: string;
  result_digest: string;
  status: "ok" | "error";
  issued_at: string;
  server_cert_id: string;
  alg?: string;
  server_key_id?: string;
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
  return jsonDigestB64u(
    resultMaterial({
      content,
      isError: Boolean(result.isError ?? false),
      resultType,
      structuredContent: result.structuredContent === undefined ? null : result.structuredContent,
    }),
  );
}

export interface SignReceiptOptions {
  privateKey: KeyObject | SyncSigner;
  serverSubjectPublicKey: string;
  serverCertId: string;
  hop: VerifiedHop;
  result: WireToolResult;
  now?: Date | null;
  includeAlg?: boolean | null;
  serverKeyId?: string | null;
}

export function signReceipt(options: SignReceiptOptions): SignedReceipt {
  const body = receiptBody(options);
  return {
    ...body,
    signature: signEncodedSync(asSyncSigner(options.privateKey), canonicalize(body)),
  };
}

/** Async `signReceipt`. The signer may return a Promise from `sign`. */
export async function signReceiptAsync(
  options: SignReceiptOptions & { privateKey: KeyObject | Signer },
): Promise<SignedReceipt> {
  const body = receiptBody(options);
  return {
    ...body,
    signature: await signEncodedAsync(asSigner(options.privateKey), canonicalize(body)),
  };
}

function receiptBody(options: SignReceiptOptions): ReceiptBody {
  const {
    privateKey,
    serverSubjectPublicKey,
    serverCertId,
    hop,
    result,
    now = null,
    includeAlg = null,
    serverKeyId = null,
  } = options;
  const signer = asSyncSigner(privateKey);
  if (!samePublicKey(serverSubjectPublicKey, publicKeyB64u(signer))) {
    throw new ReceiptInvalid("receipt signing key is not the server CapCert subject");
  }
  const nowDate = now === null ? utcNow() : ensureUtc(now, "now");
  const status: "ok" | "error" = result.isError ? "error" : "ok";
  const body: ReceiptBody = {
    v: RECEIPT_VERSION,
    receipt_id: randomUUID(),
    hop: hop.digest,
    tool_name: hop.toolName,
    tool_digest: hop.toolDigest,
    args_digest: hop.argsDigest,
    result_digest: resultDigestFromWire(result),
    status,
    issued_at: formatTime(nowDate),
    server_cert_id: serverCertId,
    ...signatureClaims(signer, {
      includeAlg,
      keyId: serverKeyId,
      keyIdField: "server_key_id",
    }),
  };
  return body;
}

export interface VerifyReceiptOptions {
  serverSubjectPublicKey: string;
  /** The server CapCert's subject_alg. Required for an SLH-DSA server key. */
  serverSubjectAlg?: string | null;
  serverCertId: string;
  /** The hop token that authorized the call, or the SignedHop / VerifiedHop holding it. */
  hop: string | SignedHop | VerifiedHop;
  resultDigest: string;
  now?: Date | null;
  maxAgeMs?: number;
  maxFutureSkewMs?: number;
  onEvent?: EventCallback | null;
}

/** Verify a receipt under the pinned server subject key, not a key from the receipt. */
function verifyReceiptInternal(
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
  const keys = Object.keys(body);
  const unknown = keys.filter((key) => !RECEIPT_ALLOWED.has(key)).sort();
  if (unknown.length > 0) {
    throw new Malformed(`receipt has unknown fields: ${unknown.join(", ")}`);
  }
  const missing = [...RECEIPT_REQUIRED].filter((key) => !keys.includes(key)).sort();
  if (missing.length > 0) {
    throw new Malformed(`receipt is missing required fields: ${missing.join(", ")}`);
  }
  if (body.v !== RECEIPT_VERSION) {
    throw new Malformed("unsupported receipt version");
  }
  if (Object.prototype.hasOwnProperty.call(body, "alg") && typeof body.alg !== "string") {
    throw new Malformed("alg must be a string");
  }
  if (Object.prototype.hasOwnProperty.call(body, "server_key_id")) {
    const keyId = body.server_key_id;
    if (typeof keyId !== "string" || !keyId) {
      throw new Malformed("server_key_id must be a non-empty string");
    }
  }
  // Pass `serverSubjectAlg` (the server CapCert's subject_alg) for an SLH-DSA server key.
  const serverKey = loadPublicKey(serverSubjectPublicKey, options.serverSubjectAlg ?? null);
  bindAlgorithm(body, serverKey);
  for (const field of [
    "receipt_id",
    "tool_name",
    "server_cert_id",
    "status",
  ] as const) {
    const val = body[field];
    if (typeof val !== "string" || !val) {
      throw new Malformed(`receipt ${field} must be a non-empty string`);
    }
  }
  for (const field of ["hop", "tool_digest", "args_digest", "result_digest"] as const) {
    if (!digestB64uOk(body[field])) {
      throw new Malformed(`receipt ${field} must be unpadded base64url SHA-256`);
    }
  }
  if (body.status !== "ok" && body.status !== "error") {
    throw new Malformed("receipt status must be ok or error");
  }
  verifyBytes(serverKey, signature, canonicalize(body), "receipt");
  if (body.server_cert_id !== serverCertId) {
    throw new ReceiptInvalid("receipt server_cert_id does not match the pinned CapCert");
  }
  const token = typeof hop === "string" ? hop : (hop as { token?: unknown } | null)?.token;
  if (typeof token !== "string") {
    throw new Malformed("hop must be a token, SignedHop or VerifiedHop");
  }
  const { claims } = decodeToken(token);
  if (!sameDigest(body.hop, tokenDigest(token))) {
    throw new ReceiptInvalid("receipt is not bound to this hop");
  }
  if (body.tool_name !== claims.tool) {
    throw new ReceiptInvalid("receipt tool_name does not match the hop");
  }
  if (!sameDigest(body.tool_digest, claims.tdg)) {
    throw new ReceiptInvalid("receipt tool_digest does not match the hop");
  }
  if (!sameDigest(body.args_digest, claims.adg)) {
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

/** Verify a receipt under the pinned server subject key, with optional events. */
export function verifyReceipt(
  receipt: unknown,
  options: VerifyReceiptOptions,
): ReceiptBody {
  const { onEvent = null, ...rest } = options;
  const receiptId = isPlainObject(receipt) ? receipt.receipt_id : null;
  try {
    const result = verifyReceiptInternal(receipt, rest);
    emit(onEvent, "receipt_verified", {
      receipt_id: result.receipt_id,
      tool_name: result.tool_name,
      status: result.status,
      server_cert_id: result.server_cert_id,
    });
    return result;
  } catch (err) {
    emit(onEvent, "receipt_rejected", {
      code: (err as { code?: string }).code ?? "error",
      message: err instanceof Error ? err.message : String(err),
      receipt_id: receiptId,
    });
    throw err;
  }
}
