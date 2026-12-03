/**
 * Signed hop envelopes (`caar.hop/v0`).
 *
 * `hop_signature` is a signature over the JCS encoding of the envelope with
 * that field removed. Verification uses the subject public key inside the
 * issuer-signed CapCert, and the algorithm of that key. `signer_public_key` or
 * `public_key` on the envelope, when present, must equal that subject key and
 * are never the verification key. Absent `alg` means EdDSA. A non-Ed25519
 * subject key requires an explicit `alg`, which must match the CapCert
 * `subject_alg`.
 */

import { type KeyObject, createHash, randomBytes, randomUUID } from "node:crypto";
import { capcertAnchorId, coerceRegistry, requireDistinctAnchors, requireOneSubject } from "./anchor.js";
import { digestHexOk } from "./binding.js";
import { canonicalize, jsonDigest } from "./canonical.js";
import {
  CapCert,
  ROLE_CALLER,
  certNotAfter,
  verifyCapcert,
} from "./capcert.js";
import {
  AnchorNotAccepted,
  ArgsDigestMismatch,
  AudienceMismatch,
  CapCertKeyMismatch,
  DownstreamViolation,
  HopExpired,
  HopFuture,
  HopStale,
  Malformed,
  ReplayError,
  ScopeViolation,
  ToolPoisoned,
} from "./errors.js";
import {
  bindAlgorithm,
  loadSubjectPublicKey,
  publicKeyB64u,
  sameDigest,
  samePublicKey,
  verifyBytes,
} from "./keys.js";
import {
  DEFAULT_FRESHNESS_WINDOW_MS,
  type AsyncNonceStore,
  MemoryNonceStore,
  NonceCache,
  type NonceStore,
} from "./nonce.js";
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

export const HOP_VERSION = "caar.hop/v0" as const;
export const MAX_HOP_DEPTH = 4;
export const DEFAULT_FUTURE_SKEW_MS = 30 * 1000;

const ENVELOPE_KEY_FIELDS = ["signer_public_key", "public_key"] as const;
const HOP_REQUIRED = new Set([
  "v",
  "hop_id",
  "nonce",
  "issued_at",
  "expires_at",
  "capcert",
  "audience",
  "tool_name",
  "scopes",
  "args_digest",
  "tool_digest",
  "downstream",
  "parent_hop",
]);
const HOP_OPTIONAL = new Set(["signer_public_key", "public_key", "backing_capcerts", "alg"]);
const HOP_ALLOWED = new Set([...HOP_REQUIRED, ...HOP_OPTIONAL]);
const NONCE_RE = /^[A-Za-z0-9_-]{22,}$/;

export interface DownstreamGrant {
  allowed_tools: string[];
  allowed_scopes: string[];
}

export interface HopEnvelope {
  v: typeof HOP_VERSION;
  hop_id: string;
  nonce: string;
  issued_at: string;
  expires_at: string;
  capcert: CapCert;
  audience: string;
  tool_name: string;
  scopes: string[];
  args_digest: string;
  tool_digest: string;
  downstream: DownstreamGrant | null;
  parent_hop: HopEnvelope | null;
  signer_public_key?: string;
  public_key?: string;
  backing_capcerts?: CapCert[];
  alg?: string;
  hop_signature: string;
}

export interface VerifiedHop {
  readonly hopId: string;
  readonly nonce: string;
  readonly toolName: string;
  readonly scopes: readonly string[];
  readonly argsDigest: string;
  readonly toolDigest: string;
  readonly issuedAt: Date;
  readonly expiresAt: Date;
  readonly subjectPublicKey: string;
  readonly capcert: CapCert;
  readonly raw: HopEnvelope;
  readonly audience: string;
}

export function requestBodyDigest(body: Uint8Array): string {
  return createHash("sha256").update(body).digest("hex");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function argsDigest(argumentsObj: Record<string, unknown> | null | undefined): string {
  const effective = argumentsObj === null || argumentsObj === undefined ? {} : argumentsObj;
  if (!isPlainObject(effective)) {
    throw new Malformed("tool arguments must be a JSON object");
  }
  return jsonDigest(effective);
}

export interface SignHopOptions {
  privateKey: KeyObject | SyncSigner;
  capcert: CapCert;
  anchor: unknown;
  backingCapcerts?: readonly CapCert[] | null;
  toolName: string;
  scopes: string[];
  arguments?: Record<string, unknown> | null;
  toolDigest: string;
  audience: string;
  now?: Date | null;
  ttlMs?: number;
  downstream?: DownstreamGrant | null;
  parentHop?: HopEnvelope | null;
  hopId?: string | null;
  nonce?: string | null;
  maxFutureSkewMs?: number;
  freshnessWindowMs?: number;
  includeAlg?: boolean | null;
  requestBody?: Uint8Array | null;
}

/** Sign a hop with the CapCert subject's private key or `Signer`. */
export function signHop(options: SignHopOptions): HopEnvelope {
  const body = hopBody(options);
  return {
    ...body,
    hop_signature: signEncodedSync(asSyncSigner(options.privateKey), canonicalize(body)),
  };
}

/** Async `signHop`. The signer may return a Promise from `sign`. */
export async function signHopAsync(
  options: SignHopOptions & { privateKey: KeyObject | Signer },
): Promise<HopEnvelope> {
  const body = hopBody(options);
  return {
    ...body,
    hop_signature: await signEncodedAsync(asSigner(options.privateKey), canonicalize(body)),
  };
}

function hopBody(options: SignHopOptions): Omit<HopEnvelope, "hop_signature"> {
  const {
    privateKey,
    capcert,
    anchor,
    toolName,
    scopes,
    arguments: args = null,
    toolDigest,
    audience,
    now = null,
    ttlMs = 60 * 1000,
    downstream = null,
    parentHop = null,
    hopId = null,
    nonce = null,
    maxFutureSkewMs = DEFAULT_FUTURE_SKEW_MS,
    freshnessWindowMs = DEFAULT_FRESHNESS_WINDOW_MS,
    backingCapcerts = null,
    includeAlg = null,
    requestBody = null,
  } = options;

  const signer = asSyncSigner(privateKey);
  const nowDate = now === null ? utcNow() : ensureUtc(now, "now");
  const verified = verifyCapcert(capcert, anchor, {
    now: nowDate,
    expectedRole: ROLE_CALLER,
    toolName,
  });
  const subject = verified.subject_public_key;
  if (!samePublicKey(subject, publicKeyB64u(signer))) {
    throw new CapCertKeyMismatch("hop signing key is not the CapCert subject");
  }
  if (!digestHexOk(toolDigest)) {
    throw new Malformed("tool_digest must be lowercase sha256 hex");
  }
  if (typeof audience !== "string" || !audience) {
    throw new Malformed("hop audience must be a non-empty string");
  }
  const scopeList = stringList(scopes, "scopes");
  const verifiedBacking = verifyBackingCapcerts(backingCapcerts, {
    anchor,
    now: nowDate,
    toolName,
    subjectPublicKey: verified.subject_public_key,
  });
  if (verifiedBacking.length > 0) {
    requireDistinctAnchors([
      verified as unknown as Record<string, unknown>,
      ...(verifiedBacking as unknown as Record<string, unknown>[]),
    ]);
  }
  checkCallerGrant(verified, toolName, scopeList, toolDigest, downstream);
  const policy = coerceRegistry(anchor).policyFor(toolName);
  if (policy.kind === "require-all") {
    const anchorIds = requireDistinctAnchors([
      verified as unknown as Record<string, unknown>,
      ...(verifiedBacking as unknown as Record<string, unknown>[]),
    ]);
    if (!policy.coverageOk(anchorIds)) {
      throw new AnchorNotAccepted("call is not backed by every required anchor");
    }
    for (const extra of verifiedBacking) {
      checkCallerGrant(extra, toolName, scopeList, toolDigest, downstream);
    }
  }

  const issuedAt = nowDate;
  let expiresAt = new Date(nowDate.getTime() + ttlMs);
  const certExpiry = certNotAfter(verified as unknown as Record<string, unknown>);
  if (expiresAt.getTime() > certExpiry.getTime()) {
    expiresAt = certExpiry;
  }
  if (expiresAt.getTime() <= issuedAt.getTime()) {
    throw new HopExpired("CapCert expires before the hop can be issued");
  }

  const resolvedHopId = hopId ?? randomUUID();
  const resolvedNonce = nonce ?? randomBytes(16).toString("base64url");
  if (typeof resolvedHopId !== "string" || !resolvedHopId) {
    throw new Malformed("hop_id must be a non-empty string");
  }
  checkNonce(resolvedNonce);

  const normalizedDownstream = downstream !== null ? normalizeDownstream(downstream) : null;
  if (parentHop !== null) {
    // Confirm the embedded grant is real before the child signs it.
    verifyHop(parentHop, {
      anchor,
      now: nowDate,
      nonceCache: new NonceCache({ windowMs: freshnessWindowMs }),
      recordNonce: false,
      maxFutureSkewMs,
      freshnessWindowMs,
    });
  }

  const body = {
    v: HOP_VERSION,
    hop_id: resolvedHopId,
    nonce: resolvedNonce,
    issued_at: formatTime(issuedAt),
    expires_at: formatTime(expiresAt),
    capcert: structuredClone(verified),
    audience,
    tool_name: toolName,
    scopes: scopeList,
    args_digest: requestBody !== null ? requestBodyDigest(requestBody) : argsDigest(args),
    tool_digest: toolDigest,
    downstream: normalizedDownstream,
    parent_hop: parentHop !== null ? structuredClone(parentHop) : null,
    ...(verifiedBacking.length > 0
      ? { backing_capcerts: verifiedBacking.map((cert) => structuredClone(cert)) }
      : {}),
    ...signatureClaims(signer, { includeAlg }),
  };
  return body;
}

export interface VerifyHopOptions {
  anchor: unknown;
  now?: Date | null;
  nonceCache: NonceStore;
  recordNonce?: boolean;
  arguments?: Record<string, unknown> | null;
  expectedAudience?: string | null;
  maxFutureSkewMs?: number;
  freshnessWindowMs?: number;
  revoked?: ReadonlySet<string> | null;
}

/** Verify a hop. The CapCert subject key is the only hop verification key. */
export function verifyHop(hop: unknown, options: VerifyHopOptions): VerifiedHop {
  return verifyHopInternal(hop, options, 0, undefined);
}

export interface VerifyHopAsyncOptions extends Omit<VerifyHopOptions, "nonceCache"> {
  nonceStore: AsyncNonceStore;
}

/**
 * Verify a hop, then record the nonce on `nonceStore`.
 *
 * Signature checks stay synchronous. The async store is used only for the
 * atomic check-and-record that the sync path performs on `NonceStore`.
 */
export async function verifyHopAsync(hop: unknown, options: VerifyHopAsyncOptions): Promise<VerifiedHop> {
  const {
    nonceStore,
    recordNonce = true,
    freshnessWindowMs = DEFAULT_FRESHNESS_WINDOW_MS,
    ...rest
  } = options;
  if (recordNonce) {
    const storeWindow = nonceStore.windowMs;
    if (typeof storeWindow === "number" && storeWindow < freshnessWindowMs) {
      throw new Malformed("nonce store window must be at least the hop freshness_window");
    }
  }
  const verified = verifyHop(hop, {
    ...rest,
    nonceCache: new MemoryNonceStore({ windowMs: freshnessWindowMs }),
    recordNonce: false,
    freshnessWindowMs,
  });
  if (recordNonce) {
    if (!(await nonceStore.checkAndRecord(verified.nonce, verified.issuedAt))) {
      throw new ReplayError("nonce was already used");
    }
  }
  return verified;
}

function verifyHopInternal(
  hop: unknown,
  options: VerifyHopOptions,
  depth: number,
  seenInput: Set<string> | undefined,
): VerifiedHop {
  const {
    anchor,
    now = null,
    nonceCache,
    recordNonce = true,
    arguments: args = null,
    expectedAudience = null,
    maxFutureSkewMs = DEFAULT_FUTURE_SKEW_MS,
    freshnessWindowMs = DEFAULT_FRESHNESS_WINDOW_MS,
    revoked = null,
  } = options;

  if (depth > MAX_HOP_DEPTH) {
    throw new Malformed("hop chain is too deep");
  }
  if (!isPlainObject(hop)) {
    throw new Malformed("hop must be an object");
  }
  if (expectedAudience !== null && (typeof expectedAudience !== "string" || !expectedAudience)) {
    throw new Malformed("expected_audience must be a non-empty string");
  }
  if (recordNonce) {
    const storeWindow = nonceCache?.windowMs;
    if (typeof storeWindow === "number" && storeWindow < freshnessWindowMs) {
      throw new Malformed("nonce store window must be at least the hop freshness_window");
    }
  }
  const nowDate = now === null ? utcNow() : ensureUtc(now, "now");
  const signature = hop.hop_signature;
  if (typeof signature !== "string") {
    throw new Malformed("hop_signature is missing");
  }
  const body: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(hop)) {
    if (key !== "hop_signature") {
      body[key] = structuredClone(value);
    }
  }
  checkHopShape(body);
  const presented = verifyPresentedCallerCerts(body, anchor, nowDate, revoked);
  const capcert = presented[0]!;
  const subject = capcert.subject_public_key;
  rejectUnboundKey(body, subject);
  const subjectKey = loadSubjectPublicKey(capcert as unknown as Record<string, unknown>);
  bindAlgorithm(body, subjectKey);
  verifyBytes(subjectKey, signature, canonicalize(body), "hop");

  const issuedAt = parseTime(body.issued_at, "issued_at");
  const expiresAt = parseTime(body.expires_at, "expires_at");
  const certExpiry = certNotAfter(capcert as unknown as Record<string, unknown>);
  const certStart = parseTime(capcert.not_before, "not_before");

  if (expiresAt.getTime() <= issuedAt.getTime()) {
    throw new Malformed("hop expires_at must be after issued_at");
  }
  if (issuedAt.getTime() < certStart.getTime() || expiresAt.getTime() > certExpiry.getTime()) {
    throw new Malformed("hop lifetime is outside the CapCert lifetime");
  }
  if (issuedAt.getTime() > nowDate.getTime() + maxFutureSkewMs) {
    throw new HopFuture("hop issued_at is outside the future clock skew");
  }
  if (nowDate.getTime() - issuedAt.getTime() > freshnessWindowMs) {
    throw new HopStale("hop issued_at is outside the freshness window");
  }
  if (nowDate.getTime() >= expiresAt.getTime()) {
    throw new HopExpired("hop is expired");
  }
  if (expectedAudience !== null && body.audience !== expectedAudience) {
    throw new AudienceMismatch("hop audience does not match the verifying server");
  }
  const scopes = [...(body.scopes as string[])];
  for (const presentedCert of presented) {
    checkCallerGrant(
      presentedCert,
      body.tool_name as string,
      scopes,
      body.tool_digest as string,
      body.downstream as DownstreamGrant | null,
    );
  }

  const seen = new Set(seenInput);
  const hopId = body.hop_id as string;
  if (seen.has(hopId)) {
    throw new Malformed("hop chain repeats hop_id");
  }
  seen.add(hopId);

  if (body.parent_hop !== null) {
    const parent = verifyHopInternal(
      body.parent_hop,
      {
        anchor,
        now: nowDate,
        nonceCache,
        recordNonce: false,
        maxFutureSkewMs,
        freshnessWindowMs,
        revoked,
      },
      depth + 1,
      seen,
    );
    checkDownstream(parent, body, expiresAt);
  }

  if (args !== null && !sameDigest(body.args_digest, argsDigest(args))) {
    throw new ArgsDigestMismatch("arguments do not match the signed args_digest");
  }

  if (recordNonce) {
    if (!nonceCache.checkAndRecord(body.nonce as string, issuedAt)) {
      throw new ReplayError("nonce was already used");
    }
  }

  return Object.freeze({
    hopId,
    nonce: body.nonce as string,
    toolName: body.tool_name as string,
    scopes: Object.freeze(scopes),
    argsDigest: body.args_digest as string,
    toolDigest: body.tool_digest as string,
    issuedAt,
    expiresAt,
    subjectPublicKey: subject,
    capcert,
    raw: hop as unknown as HopEnvelope,
    audience: body.audience as string,
  });
}

function rejectUnboundKey(body: Record<string, unknown>, subject: string): void {
  for (const field of ENVELOPE_KEY_FIELDS) {
    if (!(field in body)) {
      continue;
    }
    const claimed = body[field];
    if (typeof claimed !== "string" || !samePublicKey(claimed, subject)) {
      throw new CapCertKeyMismatch(
        `${field} does not match the CapCert subject public key; ` +
          "hop_signature is not checked against an envelope key",
      );
    }
  }
}

function arraysEqual(left: unknown[], right: string[]): boolean {
  return left.length === right.length && left.every((item, idx) => item === right[idx]);
}

function checkHopShape(body: Record<string, unknown>): void {
  const keys = Object.keys(body);
  const unknown = keys.filter((k) => !HOP_ALLOWED.has(k)).sort();
  if (unknown.length > 0) {
    throw new Malformed(`hop has unknown fields: ${unknown.join(", ")}`);
  }
  const keySet = new Set(keys);
  const missing = [...HOP_REQUIRED].filter((k) => !keySet.has(k)).sort();
  if (missing.length > 0) {
    throw new Malformed(`hop is missing required fields: ${missing.join(", ")}`);
  }
  if (body.v !== HOP_VERSION) {
    throw new Malformed("unsupported hop version");
  }
  if (Object.prototype.hasOwnProperty.call(body, "alg") && typeof body.alg !== "string") {
    throw new Malformed("alg must be a string");
  }
  for (const field of ["hop_id", "nonce", "audience", "tool_name"] as const) {
    const val = body[field];
    if (typeof val !== "string" || !val) {
      throw new Malformed(`hop ${field} must be a non-empty string`);
    }
  }
  checkNonce(body.nonce as string);
  if (!digestHexOk(body.args_digest) || !digestHexOk(body.tool_digest)) {
    throw new Malformed("hop digests must be lowercase sha256 hex");
  }
  const scopes = body.scopes;
  const sortedScopes = stringList(scopes, "scopes");
  if (!Array.isArray(scopes) || !arraysEqual(scopes, sortedScopes)) {
    throw new Malformed("hop scopes must be sorted unique strings");
  }
  if (!isPlainObject(body.capcert)) {
    throw new Malformed("hop capcert must be an object");
  }
  if (Object.prototype.hasOwnProperty.call(body, "backing_capcerts")) {
    const extras = body.backing_capcerts;
    if (!Array.isArray(extras) || extras.length === 0 || !extras.every((item) => isPlainObject(item))) {
      throw new Malformed("backing_capcerts must be a non-empty list of CapCerts");
    }
  }
  if (body.downstream !== null) {
    const norm = normalizeDownstream(body.downstream);
    const raw = body.downstream as Record<string, unknown>;
    if (
      !arraysEqual(raw.allowed_tools as unknown[], norm.allowed_tools) ||
      !arraysEqual(raw.allowed_scopes as unknown[], norm.allowed_scopes)
    ) {
      throw new Malformed("hop downstream must be sorted unique string lists");
    }
  }
  if (body.parent_hop !== null && !isPlainObject(body.parent_hop)) {
    throw new Malformed("parent_hop must be an object or null");
  }
}

function checkNonce(nonce: string): void {
  if (!NONCE_RE.test(nonce)) {
    throw new Malformed("nonce must be at least 128 bits of unpadded base64url");
  }
}

function normalizeDownstream(value: unknown): DownstreamGrant {
  if (!isPlainObject(value)) {
    throw new Malformed("downstream must be an object");
  }
  const keys = Object.keys(value).sort();
  if (keys.length !== 2 || keys[0] !== "allowed_scopes" || keys[1] !== "allowed_tools") {
    throw new Malformed("downstream has unknown fields");
  }
  return {
    allowed_tools: stringList(value.allowed_tools, "downstream.allowed_tools"),
    allowed_scopes: stringList(value.allowed_scopes, "downstream.allowed_scopes"),
  };
}

function stringList(values: unknown, what: string): string[] {
  if (!Array.isArray(values) || !values.every((item) => typeof item === "string" && item.length > 0)) {
    throw new Malformed(`${what} must be a list of non-empty strings`);
  }
  const unique = new Set(values);
  if (unique.size !== values.length) {
    throw new Malformed(`${what} contains duplicates`);
  }
  return [...values].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function isSubset(items: readonly string[], allowed: readonly string[]): boolean {
  const allowedSet = new Set(allowed);
  return items.every((item) => allowedSet.has(item));
}

function verifyBackingCapcerts(
  backing: readonly CapCert[] | null,
  options: {
    anchor: unknown;
    now: Date;
    toolName: string;
    subjectPublicKey: string;
    revoked?: ReadonlySet<string> | null;
  },
): CapCert[] {
  if (backing === null) {
    return [];
  }
  if (!Array.isArray(backing)) {
    throw new Malformed("backing_capcerts must be a non-empty list of CapCerts");
  }
  const verified: CapCert[] = [];
  for (const cert of backing) {
    const extra = verifyCapcert(cert, options.anchor, {
      now: options.now,
      revoked: options.revoked ?? null,
      expectedRole: ROLE_CALLER,
      toolName: options.toolName,
    });
    if (extra.subject_public_key !== options.subjectPublicKey) {
      throw new CapCertKeyMismatch("backing CapCerts must share the caller subject key");
    }
    verified.push(extra);
  }
  if (verified.length > 0) {
    const ids = verified.map((extra) => capcertAnchorId(extra as unknown as Record<string, unknown>));
    if (new Set(ids).size !== ids.length) {
      throw new Malformed("CapCerts repeat an anchor");
    }
  }
  return verified;
}

function verifyPresentedCallerCerts(
  body: Record<string, unknown>,
  anchor: unknown,
  now: Date,
  revoked: ReadonlySet<string> | null,
): CapCert[] {
  const toolName = body.tool_name as string;
  const extras = (body.backing_capcerts as unknown[] | undefined) ?? [];
  const policy = coerceRegistry(anchor).policyFor(toolName);
  if (policy.kind === "require-all") {
    const verified = [body.capcert, ...extras].map((cert) =>
      verifyCapcert(cert, anchor, {
        now,
        revoked,
        expectedRole: ROLE_CALLER,
        toolName,
      }),
    );
    requireOneSubject(verified as unknown as Record<string, unknown>[]);
    const anchorIds = requireDistinctAnchors(verified as unknown as Record<string, unknown>[]);
    if (!policy.coverageOk(anchorIds)) {
      throw new AnchorNotAccepted("call is not backed by every required anchor");
    }
    return verified;
  }
  const primary = verifyCapcert(body.capcert, anchor, {
    now,
    revoked,
    expectedRole: ROLE_CALLER,
    toolName,
  });
  const verifiedExtras: CapCert[] = [];
  for (const cert of extras) {
    const extra = verifyCapcert(cert, anchor, {
      now,
      revoked,
      expectedRole: ROLE_CALLER,
      toolName,
    });
    if (extra.subject_public_key !== primary.subject_public_key) {
      throw new CapCertKeyMismatch("backing CapCerts must share the caller subject key");
    }
    verifiedExtras.push(extra);
  }
  if (verifiedExtras.length > 0) {
    requireDistinctAnchors([
      primary as unknown as Record<string, unknown>,
      ...(verifiedExtras as unknown as Record<string, unknown>[]),
    ]);
  }
  return [primary];
}

function checkCallerGrant(
  capcert: CapCert,
  toolName: string,
  scopes: string[],
  toolDigest: string,
  downstream: DownstreamGrant | null,
): void {
  if (!capcert.allowed_tools.includes(toolName)) {
    throw new ScopeViolation(`tool '${toolName}' is not in the CapCert allowed_tools`);
  }
  if (!isSubset(scopes, capcert.allowed_scopes)) {
    throw new ScopeViolation("hop scopes are not a subset of the CapCert allowed_scopes");
  }
  const pinned = capcert.tool_digests[toolName];
  if (pinned !== undefined && !sameDigest(pinned, toolDigest)) {
    throw new ToolPoisoned("hop tool_digest does not match the CapCert pin");
  }
  if (downstream === null) {
    return;
  }
  const grant = normalizeDownstream(downstream);
  if (!isSubset(grant.allowed_tools, capcert.allowed_tools)) {
    throw new DownstreamViolation("downstream tools widen the CapCert");
  }
  if (!isSubset(grant.allowed_scopes, capcert.allowed_scopes)) {
    throw new DownstreamViolation("downstream scopes widen the CapCert");
  }
}

function checkDownstream(parent: VerifiedHop, child: Record<string, unknown>, childExpiry: Date): void {
  const grant = parent.raw.downstream;
  if (!isPlainObject(grant)) {
    throw new DownstreamViolation("parent hop grants no downstream call");
  }
  const allowedTools = grant.allowed_tools as string[];
  const allowedScopes = grant.allowed_scopes as string[];
  if (!allowedTools.includes(child.tool_name as string)) {
    throw new DownstreamViolation("child tool is outside the parent downstream grant");
  }
  if (!isSubset(child.scopes as string[], allowedScopes)) {
    throw new DownstreamViolation("child scopes widen the parent downstream grant");
  }
  if (isPlainObject(child.downstream)) {
    if (!isSubset(child.downstream.allowed_tools as string[], allowedTools)) {
      throw new DownstreamViolation("child downstream tools widen the parent grant");
    }
    if (!isSubset(child.downstream.allowed_scopes as string[], allowedScopes)) {
      throw new DownstreamViolation("child downstream scopes widen the parent grant");
    }
  }
  if (childExpiry.getTime() > parent.expiresAt.getTime()) {
    throw new DownstreamViolation("child hop outlives the parent grant");
  }
}
