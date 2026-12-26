/**
 * Signed hops, wire version `caar.hop/v1`.
 *
 *     token     = B64U(claims) "." B64U(signature)
 *     claims    = RFC 8785 (JCS) bytes of the claims object
 *     signature = Sign(subject key, "caar.hop/v1" || 0x00 || claims)
 *
 * Each part is base64url exactly once. The claims name the signing CapCert
 * (`cap`), backing CapCerts (`bck`) and the parent hop (`par`) by unpadded
 * base64url SHA-256 instead of embedding them. The artifacts travel in a
 * `caar.present/v1` presentation or are already in the verifier's cache.
 *
 * The only verification key is the subject key of the issuer-signed CapCert
 * whose JCS digest equals `cap`. `alg` is required and must equal that key's
 * algorithm (the CapCert `subject_alg`). There is no default.
 */

import { type KeyObject, randomBytes } from "node:crypto";
import { coerceRegistry, requireDistinctAnchors, requireOneSubject } from "./anchor.js";
import { canonicalize, digestB64uOk, jsonDigestB64u, sameSha256, sha256B64u, toHopDigest } from "./canonical.js";
import { type CapCert, ROLE_CALLER, certNotAfter, verifyCapcert } from "./capcert.js";
import {
  AlgMismatch,
  AnchorNotAccepted,
  ArgsDigestMismatch,
  ArtifactUnknown,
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
import { type EventCallback, emit } from "./events.js";
import {
  algorithmOfPublicKey,
  b64uDecode,
  b64uEncode,
  bindAlgorithm,
  loadSubjectPublicKey,
  publicKeyB64u,
  sameDigest,
  samePublicKey,
  verifyBytes,
} from "./keys.js";
import { DEFAULT_FRESHNESS_WINDOW_MS, type AsyncNonceStore, type NonceStore } from "./nonce.js";
import {
  type ArtifactStore,
  KIND_CAPCERT,
  KIND_HOP,
  MAX_TOKEN_CHARS,
  Presentation,
  type PresentationWire,
  buildPresentation,
  capcertDigest,
  parsePresentation,
  ref,
  tokenDigest,
} from "./present.js";
import { type Signer, type SyncSigner, asSigner, asSyncSigner, signEncodedAsync, signEncodedSync } from "./signer.js";
import { ensureUtc, parseTime, utcNow } from "./timeutil.js";

export const HOP_VERSION = "caar.hop/v1" as const;
export const SIGNING_PREFIX: Buffer = Buffer.concat([Buffer.from(HOP_VERSION, "ascii"), Buffer.from([0])]);
export const MAX_HOP_DEPTH = 4;
export const MAX_CTX_CHARS = 1024;
export const CTX_MCP = "mcp:tools/call" as const;
export const CTX_FUNCTIONS = "fn:call" as const;
export const DEFAULT_FUTURE_SKEW_MS = 30 * 1000;

const REQUIRED = ["v", "alg", "cap", "aud", "ctx", "tool", "scp", "tdg", "adg", "iat", "exp", "jti"];
const OPTIONAL = ["bck", "dsg", "par"];
const ALLOWED = new Set([...REQUIRED, ...OPTIONAL]);
const NONCE_RE = /^[A-Za-z0-9_-]{22,128}$/;
const CTX_RE = /^[\x21-\x7e]+(?: [\x21-\x7e]+)*$/;
const METHOD_RE = /^[A-Z]+$/;
const MAX_TIME = Number.MAX_SAFE_INTEGER;

export interface DownstreamGrant {
  tools: string[];
  scopes: string[];
}

export interface HopClaims {
  v: typeof HOP_VERSION;
  alg: string;
  cap: string;
  bck?: string[];
  aud: string;
  ctx: string;
  tool: string;
  scp: string[];
  tdg: string;
  adg: string;
  iat: number;
  exp: number;
  jti: string;
  dsg?: DownstreamGrant;
  par?: string;
}

/** A freshly signed hop plus the artifacts a verifier may need. */
export interface SignedHop {
  readonly token: string;
  readonly digest: string;
  readonly claims: HopClaims;
  readonly expiresAt: Date;
  /** Signing, backing and ancestor CapCerts. */
  readonly capcerts: readonly CapCert[];
  /** Ancestor tokens, nearest parent first. */
  readonly hops: readonly string[];
  presentation(): PresentationWire;
}

export interface VerifiedHop {
  readonly token: string;
  readonly digest: string;
  readonly jti: string;
  /** Alias of `jti`. */
  readonly nonce: string;
  readonly alg: string;
  readonly toolName: string;
  readonly scopes: readonly string[];
  readonly argsDigest: string;
  readonly toolDigest: string;
  readonly audience: string;
  readonly ctx: string;
  readonly issuedAt: Date;
  readonly expiresAt: Date;
  readonly subjectPublicKey: string;
  readonly capcert: CapCert;
  readonly claims: HopClaims;
  readonly parent: VerifiedHop | null;
  readonly capcerts: readonly CapCert[];
  readonly hops: readonly string[];
  presentation(): PresentationWire;
}

export function requestBodyDigest(body: Uint8Array): string {
  if (!(body instanceof Uint8Array)) {
    throw new Malformed("request body must be bytes");
  }
  return sha256B64u(body);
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
  return jsonDigestB64u(effective);
}

export function checkCtx(value: unknown): string {
  if (typeof value !== "string" || value.length > MAX_CTX_CHARS || !CTX_RE.test(value)) {
    throw new Malformed("hop ctx must be printable ASCII with single spaces");
  }
  return value;
}

/** `ctx` for an HTTP request: `http:<METHOD> <origin-form target>`. */
export function httpCtx(method: string, target: string): string {
  if (typeof method !== "string" || !METHOD_RE.test(method)) {
    throw new Malformed("HTTP method must be an uppercase token");
  }
  if (typeof target !== "string" || !target.startsWith("/") || !/^[\x21-\x7e]+$/.test(target)) {
    throw new Malformed("HTTP target must be an origin-form path without spaces");
  }
  return checkCtx(`http:${method} ${target}`);
}

export function encodeToken(claims: HopClaims, signature: string): string {
  return `${b64uEncode(canonicalize(claims))}.${signature}`;
}

/** Split and strictly decode a token. Does not verify anything. */
export function decodeToken(token: unknown): { claims: HopClaims; raw: Buffer; signature: string } {
  if (typeof token !== "string" || !token || token.length > MAX_TOKEN_CHARS) {
    throw new Malformed("hop token must be a non-empty string within the size limit");
  }
  const parts = token.split(".");
  if (parts.length !== 2) {
    throw new Malformed("hop token must be two base64url segments");
  }
  const raw = b64uDecode(parts[0], "hop claims");
  b64uDecode(parts[1], "hop signature");
  let claims: unknown;
  try {
    claims = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
  } catch {
    throw new Malformed("hop claims are not JSON");
  }
  if (!isPlainObject(claims) || !canonicalize(claims).equals(raw)) {
    throw new Malformed("hop claims are not RFC 8785 JSON");
  }
  checkShape(claims);
  return { claims: claims as unknown as HopClaims, raw, signature: parts[1]! };
}

function stringList(values: unknown, what: string): string[] {
  if (!Array.isArray(values) || !values.every((item) => typeof item === "string" && item.length > 0)) {
    throw new Malformed(`${what} must be a list of non-empty strings`);
  }
  if (new Set(values).size !== values.length) {
    throw new Malformed(`${what} contains duplicates`);
  }
  return [...(values as string[])].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function sameList(left: unknown, right: string[]): boolean {
  return Array.isArray(left) && left.length === right.length && left.every((item, i) => item === right[i]);
}

function isSubset(items: readonly string[], allowed: readonly string[]): boolean {
  const allowedSet = new Set(allowed);
  return items.every((item) => allowedSet.has(item));
}

function normalizeDownstream(value: unknown): DownstreamGrant {
  if (!isPlainObject(value)) {
    throw new Malformed("downstream grant must be {tools, scopes}");
  }
  const keys = Object.keys(value).sort();
  if (keys.length !== 2 || keys[0] !== "scopes" || keys[1] !== "tools") {
    throw new Malformed("downstream grant must be {tools, scopes}");
  }
  return { tools: stringList(value.tools, "dsg.tools"), scopes: stringList(value.scopes, "dsg.scopes") };
}

/** Accept `{tools, scopes}` or the CapCert spelling `{allowed_tools, allowed_scopes}`. */
function coerceDownstream(value: unknown): DownstreamGrant {
  if (isPlainObject(value) && "allowed_tools" in value && "allowed_scopes" in value && Object.keys(value).length === 2) {
    return normalizeDownstream({ tools: value.allowed_tools, scopes: value.allowed_scopes });
  }
  return normalizeDownstream(value);
}

function checkNonce(nonce: unknown): void {
  if (typeof nonce !== "string" || !NONCE_RE.test(nonce)) {
    throw new Malformed("jti must be 22 to 128 base64url characters (at least 128 bits)");
  }
}

function checkShape(claims: Record<string, unknown>): void {
  const keys = Object.keys(claims);
  const unknown = keys.filter((key) => !ALLOWED.has(key)).sort();
  if (unknown.length > 0) {
    throw new Malformed(`hop has unknown claims: ${unknown.join(", ")}`);
  }
  const missing = REQUIRED.filter((key) => !Object.prototype.hasOwnProperty.call(claims, key)).sort();
  if (missing.length > 0) {
    throw new Malformed(`hop is missing required claims: ${missing.join(", ")}`);
  }
  if (claims.v !== HOP_VERSION) {
    throw new Malformed("unsupported hop version");
  }
  for (const name of ["alg", "aud", "tool"]) {
    if (typeof claims[name] !== "string" || !claims[name]) {
      throw new Malformed(`hop ${name} must be a non-empty string`);
    }
  }
  checkCtx(claims.ctx);
  checkNonce(claims.jti);
  for (const name of ["cap", "tdg", "adg"]) {
    if (!digestB64uOk(claims[name])) {
      throw new Malformed(`hop ${name} must be unpadded base64url SHA-256`);
    }
  }
  if (!sameList(claims.scp, stringList(claims.scp, "scp"))) {
    throw new Malformed("hop scp must be sorted unique strings");
  }
  for (const name of ["iat", "exp"]) {
    const value = claims[name];
    if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0 || value > MAX_TIME) {
      throw new Malformed(`hop ${name} must be a positive integer of seconds`);
    }
  }
  if ((claims.exp as number) <= (claims.iat as number)) {
    throw new Malformed("hop exp must be after iat");
  }
  if ("bck" in claims) {
    const backing = claims.bck;
    if (!Array.isArray(backing) || backing.length === 0 || !backing.every((item) => digestB64uOk(item))) {
      throw new Malformed("hop bck must be a non-empty list of unpadded base64url SHA-256");
    }
    const sorted = [...new Set(backing as string[])].sort();
    if (!sameList(backing, sorted) || (backing as unknown[]).includes(claims.cap)) {
      throw new Malformed("hop bck must be sorted, unique and distinct from cap");
    }
  }
  if ("dsg" in claims) {
    const norm = normalizeDownstream(claims.dsg);
    const raw = claims.dsg as Record<string, unknown>;
    if (!sameList(raw.tools, norm.tools) || !sameList(raw.scopes, norm.scopes)) {
      throw new Malformed("hop dsg must hold sorted unique tools and scopes");
    }
  }
  if ("par" in claims && !digestB64uOk(claims.par)) {
    throw new Malformed("hop par must be unpadded base64url SHA-256");
  }
}

function epochSeconds(date: Date): number {
  return Math.floor(date.getTime() / 1000);
}

// ----------------------------------------------------------------- signing

export interface SignHopOptions {
  privateKey: KeyObject | SyncSigner;
  capcert: CapCert;
  anchor: unknown;
  backingCapcerts?: readonly CapCert[] | null;
  toolName: string;
  scopes: string[];
  toolDigest: string;
  audience: string;
  ctx: string;
  arguments?: Record<string, unknown> | null;
  requestBody?: Uint8Array | null;
  now?: Date | null;
  ttlMs?: number;
  downstream?: DownstreamGrant | { allowed_tools: string[]; allowed_scopes: string[] } | null;
  parent?: SignedHop | VerifiedHop | null;
  nonce?: string | null;
  maxFutureSkewMs?: number;
  freshnessWindowMs?: number;
}

/** Sign a v1 hop with the CapCert subject's private key or sync `Signer`. */
export function signHop(options: SignHopOptions): SignedHop {
  const { claims, own } = prepare(options, asSyncSigner(options.privateKey));
  const signature = signEncodedSync(asSyncSigner(options.privateKey), Buffer.concat([SIGNING_PREFIX, canonicalize(claims)]));
  return finish(claims, signature, own, options.parent ?? null);
}

/** Async `signHop`. The signer may return a Promise from `sign` (KMS, HSM). */
export async function signHopAsync(
  options: Omit<SignHopOptions, "privateKey"> & { privateKey: KeyObject | Signer },
): Promise<SignedHop> {
  const signer = asSigner(options.privateKey);
  const { claims, own } = prepare(options as SignHopOptions, signer);
  const signature = await signEncodedAsync(signer, Buffer.concat([SIGNING_PREFIX, canonicalize(claims)]));
  return finish(claims, signature, own, options.parent ?? null);
}

function makeSigned(
  token: string,
  claims: HopClaims,
  capcerts: CapCert[],
  hops: string[],
): SignedHop {
  return Object.freeze({
    token,
    digest: tokenDigest(token),
    claims,
    expiresAt: new Date(claims.exp * 1000),
    capcerts: Object.freeze(capcerts),
    hops: Object.freeze(hops),
    presentation: () => buildPresentation(capcerts, hops),
  });
}

function finish(
  claims: HopClaims,
  signature: string,
  own: CapCert[],
  parent: SignedHop | VerifiedHop | null,
): SignedHop {
  const certs = [...own];
  let hops: string[] = [];
  if (parent !== null) {
    certs.push(...parent.capcerts);
    hops = [parent.token, ...parent.hops];
  }
  return makeSigned(encodeToken(claims, signature), claims, certs, hops);
}

function prepare(options: SignHopOptions, signer: Signer): { claims: HopClaims; own: CapCert[] } {
  const {
    capcert,
    anchor,
    toolName,
    scopes,
    arguments: args = null,
    toolDigest,
    audience,
    ctx,
    now = null,
    ttlMs = 60 * 1000,
    downstream = null,
    parent = null,
    nonce = null,
    maxFutureSkewMs = DEFAULT_FUTURE_SKEW_MS,
    freshnessWindowMs = DEFAULT_FRESHNESS_WINDOW_MS,
    backingCapcerts = null,
    requestBody = null,
  } = options;
  const nowDate = now === null ? utcNow() : ensureUtc(now, "now");
  if (typeof toolName !== "string" || !toolName) {
    throw new Malformed("toolName must be a non-empty string");
  }
  const verified = verifyCapcert(capcert, anchor, { now: nowDate, expectedRole: ROLE_CALLER, toolName });
  if (!samePublicKey(verified.subject_public_key, publicKeyB64u(signer))) {
    throw new CapCertKeyMismatch("hop signing key is not the CapCert subject");
  }
  const subjectAlg = algorithmOfPublicKey(loadSubjectPublicKey(verified as unknown as Record<string, unknown>));
  if (signer.alg !== subjectAlg) {
    throw new AlgMismatch(`signer alg '${signer.alg}' is not the CapCert subject_alg '${subjectAlg}'`);
  }
  const toolClaim = toHopDigest(toolDigest);
  if (typeof audience !== "string" || !audience) {
    throw new Malformed("hop audience must be a non-empty string");
  }
  checkCtx(ctx);
  if (args !== null && requestBody !== null) {
    throw new Malformed("pass arguments or requestBody, not both");
  }
  const scopeList = stringList(scopes, "scopes");
  const grant = downstream !== null ? coerceDownstream(downstream) : null;
  const verifiedBacking: CapCert[] = [];
  for (const cert of backingCapcerts ?? []) {
    const extra = verifyCapcert(cert, anchor, { now: nowDate, expectedRole: ROLE_CALLER, toolName });
    if (extra.subject_public_key !== verified.subject_public_key) {
      throw new CapCertKeyMismatch("backing CapCerts must share the caller subject key");
    }
    verifiedBacking.push(extra);
  }
  let granting: CapCert[] = [verified, ...verifiedBacking];
  if (verifiedBacking.length > 0) {
    requireDistinctAnchors(granting as unknown as Record<string, unknown>[]);
  }
  const policy = coerceRegistry(anchor).policyFor(toolName);
  if (policy.kind === "require-all") {
    if (!policy.coverageOk(requireDistinctAnchors(granting as unknown as Record<string, unknown>[]))) {
      throw new AnchorNotAccepted("call is not backed by every required anchor");
    }
  } else {
    granting = [verified];
  }
  for (const cert of granting) {
    checkCallerGrant(cert, toolName, scopeList, toolClaim, grant);
  }
  const iat = epochSeconds(nowDate);
  const exp = Math.min(
    epochSeconds(new Date(nowDate.getTime() + ttlMs)),
    epochSeconds(certNotAfter(verified as unknown as Record<string, unknown>)),
  );
  if (exp <= iat) {
    throw new HopExpired("CapCert expires before the hop can be issued");
  }
  const claims: HopClaims = {
    v: HOP_VERSION,
    alg: subjectAlg,
    cap: capcertDigest(verified),
    aud: audience,
    ctx,
    tool: toolName,
    scp: scopeList,
    tdg: toolClaim,
    adg: requestBody !== null ? requestBodyDigest(requestBody) : argsDigest(args),
    iat,
    exp,
    jti: nonce ?? randomBytes(16).toString("base64url"),
  };
  if (verifiedBacking.length > 0) {
    claims.bck = [...new Set(verifiedBacking.map((cert) => capcertDigest(cert)))].sort();
  }
  if (grant !== null) {
    claims.dsg = grant;
  }
  if (parent !== null) {
    // Confirm the parent grant is real, and allows this child, before signing.
    const resolver = new Resolver(parsePresentation(parent.presentation()), null, nowDate);
    const parentVerified = verifyMember(parent.token, {
      resolver,
      anchor,
      now: nowDate,
      revoked: null,
      maxFutureSkewMs,
      freshnessWindowMs,
      depth: 1,
      seen: new Set([claims.jti]),
    });
    claims.par = parentVerified.digest;
    checkDownstream(parentVerified, claims);
  }
  checkShape(claims as unknown as Record<string, unknown>);
  return { claims, own: [verified, ...verifiedBacking] };
}

// ------------------------------------------------------------ verification

class Resolver {
  constructor(
    readonly presentation: Presentation,
    readonly cache: ArtifactStore | null,
    readonly now: Date,
  ) {}

  capcert(digest: string): CapCert | null {
    return this.presentation.capcert(digest) ?? this.cache?.getCapcert(digest, this.now) ?? null;
  }

  hop(digest: string): string | null {
    return this.presentation.hop(digest) ?? this.cache?.getHop(digest, this.now) ?? null;
  }
}

export interface VerifyHopOptions {
  anchor: unknown;
  nonceCache: NonceStore;
  expectedAudience: string;
  expectedCtx: string;
  arguments?: Record<string, unknown> | null;
  body?: Uint8Array | null;
  presentation?: PresentationWire | Presentation | null;
  cache?: ArtifactStore | null;
  now?: Date | null;
  recordNonce?: boolean;
  maxFutureSkewMs?: number;
  freshnessWindowMs?: number;
  revoked?: ReadonlySet<string> | null;
  onEvent?: EventCallback | null;
}

/**
 * Verify a v1 hop token and bind it to this request.
 *
 * Exactly one of `arguments` (JCS digest) or `body` (SHA-256 of raw bytes) is
 * required, and so are `expectedAudience` and `expectedCtx`. A missing
 * artifact throws `ArtifactUnknown` before any nonce is consumed. On success
 * the nonce is recorded and the CapCerts and parent tokens are cached.
 */
function verifyHopInternal(token: unknown, options: VerifyHopOptions): VerifiedHop {
  const { nonceCache, recordNonce = true, freshnessWindowMs = DEFAULT_FRESHNESS_WINDOW_MS } = options;
  checkStoreWindow(recordNonce, nonceCache?.windowMs, freshnessWindowMs);
  const { verified, nowDate } = verifyTop(token, options);
  if (recordNonce && !nonceCache.checkAndRecord(verified.jti, verified.issuedAt)) {
    throw new ReplayError("jti was already used");
  }
  remember(options.cache ?? null, verified, nowDate);
  return verified;
}

export interface VerifyHopAsyncOptions extends Omit<VerifyHopOptions, "nonceCache"> {
  nonceStore: AsyncNonceStore;
}

/** `verifyHop` with an async nonce store. Signature checks stay synchronous. */
async function verifyHopAsyncInternal(token: unknown, options: VerifyHopAsyncOptions): Promise<VerifiedHop> {
  const { nonceStore, recordNonce = true, freshnessWindowMs = DEFAULT_FRESHNESS_WINDOW_MS } = options;
  checkStoreWindow(recordNonce, nonceStore.windowMs, freshnessWindowMs);
  const { verified, nowDate } = verifyTop(token, options);
  if (recordNonce && !(await nonceStore.checkAndRecord(verified.jti, verified.issuedAt))) {
    throw new ReplayError("jti was already used");
  }
  remember(options.cache ?? null, verified, nowDate);
  return verified;
}

function checkStoreWindow(recordNonce: boolean, storeWindow: number | undefined, freshnessWindowMs: number): void {
  if (recordNonce && typeof storeWindow === "number" && storeWindow < freshnessWindowMs) {
    throw new Malformed("nonce store window must be at least the hop freshness_window");
  }
}

function verifyTop(
  token: unknown,
  options: Omit<VerifyHopOptions, "nonceCache">,
): { verified: VerifiedHop; nowDate: Date } {
  const {
    anchor,
    expectedAudience,
    expectedCtx,
    arguments: args = null,
    body = null,
    presentation = null,
    cache = null,
    now = null,
    maxFutureSkewMs = DEFAULT_FUTURE_SKEW_MS,
    freshnessWindowMs = DEFAULT_FRESHNESS_WINDOW_MS,
    revoked = null,
  } = options;
  if (typeof expectedAudience !== "string" || !expectedAudience) {
    throw new Malformed("expectedAudience must be a non-empty string");
  }
  checkCtx(expectedCtx);
  if ((args === null) === (body === null)) {
    throw new Malformed("pass exactly one of arguments or body");
  }
  const expectedArgs = body !== null ? requestBodyDigest(body) : argsDigest(args);
  const nowDate = now === null ? utcNow() : ensureUtc(now, "now");
  const resolver = new Resolver(parsePresentation(presentation), cache, nowDate);
  const verified = verifyMember(token, {
    resolver,
    anchor,
    now: nowDate,
    revoked,
    maxFutureSkewMs,
    freshnessWindowMs,
    depth: 0,
    seen: new Set(),
  });
  if (verified.audience !== expectedAudience) {
    throw new AudienceMismatch("hop aud does not match the verifying server");
  }
  if (verified.ctx !== expectedCtx) {
    throw new AudienceMismatch("hop ctx does not match this request");
  }
  if (!sameDigest(verified.argsDigest, expectedArgs)) {
    throw new ArgsDigestMismatch("request does not match the signed adg");
  }
  return { verified, nowDate };
}

function remember(cache: ArtifactStore | null, verified: VerifiedHop, now: Date): void {
  if (cache === null) {
    return;
  }
  for (const cert of verified.capcerts) {
    cache.putCapcert(cert, { expiresAt: certNotAfter(cert as unknown as Record<string, unknown>), now });
  }
  for (let node = verified.parent; node !== null; node = node.parent) {
    cache.putHop(node.token, { expiresAt: node.expiresAt, now });
  }
}

interface MemberOptions {
  resolver: Resolver;
  anchor: unknown;
  now: Date;
  revoked: ReadonlySet<string> | null;
  maxFutureSkewMs: number;
  freshnessWindowMs: number;
  depth: number;
  seen: ReadonlySet<string>;
}

function verifyMember(token: unknown, options: MemberOptions): VerifiedHop {
  const { resolver, anchor, now, revoked, maxFutureSkewMs, freshnessWindowMs, depth } = options;
  if (depth > MAX_HOP_DEPTH) {
    throw new Malformed("hop chain is too deep");
  }
  const { claims, raw, signature } = decodeToken(token);
  const refs = [claims.cap, ...(claims.bck ?? [])];
  const found = refs.map((digest) => resolver.capcert(digest));
  const missing = refs.filter((_, i) => found[i] === null).map((digest) => ref(KIND_CAPCERT, digest));
  if (missing.length > 0) {
    throw new ArtifactUnknown("hop references CapCerts the verifier does not hold", missing);
  }
  const certs = found as CapCert[];
  const toolName = claims.tool;
  const verifiedCerts = certs.map((cert) =>
    verifyCapcert(cert, anchor, { now, revoked, expectedRole: ROLE_CALLER, toolName }),
  );
  const primary = verifiedCerts[0]!;
  if (verifiedCerts.length > 1) {
    requireOneSubject(verifiedCerts as unknown as Record<string, unknown>[]);
    requireDistinctAnchors(verifiedCerts as unknown as Record<string, unknown>[]);
  }
  const policy = coerceRegistry(anchor).policyFor(toolName);
  let granting: CapCert[] = [primary];
  if (policy.kind === "require-all") {
    if (!policy.coverageOk(requireDistinctAnchors(verifiedCerts as unknown as Record<string, unknown>[]))) {
      throw new AnchorNotAccepted("call is not backed by every required anchor");
    }
    granting = verifiedCerts;
  }
  const subjectKey = loadSubjectPublicKey(primary as unknown as Record<string, unknown>);
  bindAlgorithm({ alg: claims.alg }, subjectKey);
  verifyBytes(subjectKey, signature, Buffer.concat([SIGNING_PREFIX, raw]), "hop");
  const issuedAt = new Date(claims.iat * 1000);
  const expiresAt = new Date(claims.exp * 1000);
  const certStart = Math.floor(parseTime(primary.not_before, "not_before").getTime() / 1000) * 1000;
  const certEnd = certNotAfter(primary as unknown as Record<string, unknown>).getTime();
  if (issuedAt.getTime() < certStart || expiresAt.getTime() > certEnd) {
    throw new Malformed("hop lifetime is outside the CapCert lifetime");
  }
  if (issuedAt.getTime() > now.getTime() + maxFutureSkewMs) {
    throw new HopFuture("hop iat is outside the future clock skew");
  }
  if (now.getTime() - issuedAt.getTime() > freshnessWindowMs) {
    throw new HopStale("hop iat is outside the freshness window");
  }
  if (now.getTime() >= expiresAt.getTime()) {
    throw new HopExpired("hop is expired");
  }
  for (const cert of granting) {
    checkCallerGrant(cert, toolName, claims.scp, claims.tdg, claims.dsg ?? null);
  }
  if (options.seen.has(claims.jti)) {
    throw new Malformed("hop chain repeats a jti");
  }
  const seen = new Set(options.seen);
  seen.add(claims.jti);
  let parent: VerifiedHop | null = null;
  const chainCerts = [...certs];
  let chainHops: string[] = [];
  if (claims.par !== undefined) {
    const parentToken = resolver.hop(claims.par);
    if (parentToken === null) {
      throw new ArtifactUnknown("hop references a parent hop the verifier does not hold", [ref(KIND_HOP, claims.par)]);
    }
    parent = verifyMember(parentToken, { ...options, depth: depth + 1, seen });
    checkDownstream(parent, claims);
    chainCerts.push(...parent.capcerts);
    chainHops = [parent.token, ...parent.hops];
  }
  return Object.freeze({
    token: token as string,
    digest: tokenDigest(token),
    jti: claims.jti,
    nonce: claims.jti,
    alg: claims.alg,
    toolName,
    scopes: Object.freeze([...claims.scp]),
    argsDigest: claims.adg,
    toolDigest: claims.tdg,
    audience: claims.aud,
    ctx: claims.ctx,
    issuedAt,
    expiresAt,
    subjectPublicKey: primary.subject_public_key,
    capcert: primary,
    claims,
    parent,
    capcerts: Object.freeze(chainCerts),
    hops: Object.freeze(chainHops),
    presentation: () => buildPresentation(chainCerts, chainHops),
  });
}

export interface AcceptPresentationOptions {
  anchor: unknown;
  cache: ArtifactStore;
  now?: Date | null;
  revoked?: ReadonlySet<string> | null;
  maxFutureSkewMs?: number;
  freshnessWindowMs?: number;
}

/**
 * Verify every artifact in `presentation` and cache it (preflight).
 *
 * All or nothing. CapCerts must verify as caller CapCerts under `anchor`. Hop
 * tokens must verify but are not audience- or request-bound and consume no
 * nonce; they can only ever be used as a parent.
 */
export function acceptPresentation(
  presentation: PresentationWire | Presentation,
  options: AcceptPresentationOptions,
): { accepted: string[] } {
  const {
    anchor,
    cache,
    now = null,
    revoked = null,
    maxFutureSkewMs = DEFAULT_FUTURE_SKEW_MS,
    freshnessWindowMs = DEFAULT_FRESHNESS_WINDOW_MS,
  } = options;
  if (!cache || typeof cache.putCapcert !== "function" || typeof cache.putHop !== "function") {
    throw new Malformed("cache must be an ArtifactStore");
  }
  const nowDate = now === null ? utcNow() : ensureUtc(now, "now");
  const parsed = parsePresentation(presentation);
  const certs: CapCert[] = [];
  for (const digest of parsed.capcerts.keys()) {
    certs.push(verifyCapcert(parsed.capcert(digest), anchor, { now: nowDate, revoked, expectedRole: ROLE_CALLER }));
  }
  const resolver = new Resolver(parsed, cache, nowDate);
  const hops = [...parsed.hops.values()].map((token) =>
    verifyMember(token, {
      resolver,
      anchor,
      now: nowDate,
      revoked,
      maxFutureSkewMs,
      freshnessWindowMs,
      depth: 1,
      seen: new Set(),
    }),
  );
  const accepted: string[] = [];
  for (const cert of certs) {
    if (cache.putCapcert(cert, { expiresAt: certNotAfter(cert as unknown as Record<string, unknown>), now: nowDate })) {
      accepted.push(ref(KIND_CAPCERT, capcertDigest(cert)));
    }
  }
  for (const hop of hops) {
    if (cache.putHop(hop.token, { expiresAt: hop.expiresAt, now: nowDate })) {
      accepted.push(ref(KIND_HOP, hop.digest));
    }
  }
  return { accepted };
}

// ------------------------------------------------------------------ grants

function checkCallerGrant(
  capcert: CapCert,
  toolName: string,
  scopes: readonly string[],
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
  if (pinned !== undefined && !sameSha256(pinned, toolDigest)) {
    throw new ToolPoisoned("hop tool_digest does not match the CapCert pin");
  }
  if (downstream === null) {
    return;
  }
  if (!isSubset(downstream.tools, capcert.allowed_tools)) {
    throw new DownstreamViolation("downstream tools widen the CapCert");
  }
  if (!isSubset(downstream.scopes, capcert.allowed_scopes)) {
    throw new DownstreamViolation("downstream scopes widen the CapCert");
  }
}

function checkDownstream(parent: VerifiedHop, child: HopClaims): void {
  const grant = parent.claims.dsg;
  if (grant === undefined) {
    throw new DownstreamViolation("parent hop grants no downstream call");
  }
  if (!grant.tools.includes(child.tool)) {
    throw new DownstreamViolation("child tool is outside the parent downstream grant");
  }
  if (!isSubset(child.scp, grant.scopes)) {
    throw new DownstreamViolation("child scopes widen the parent downstream grant");
  }
  if (child.dsg !== undefined) {
    if (!isSubset(child.dsg.tools, grant.tools)) {
      throw new DownstreamViolation("child downstream tools widen the parent grant");
    }
    if (!isSubset(child.dsg.scopes, grant.scopes)) {
      throw new DownstreamViolation("child downstream scopes widen the parent grant");
    }
  }
  if (child.exp > parent.claims.exp) {
    throw new DownstreamViolation("child hop outlives the parent grant");
  }
}

/** Verify a v1 hop token; emits `hop_verified` / `hop_rejected` through `onEvent`. */
export function verifyHop(token: unknown, options: VerifyHopOptions): VerifiedHop {
  const { onEvent = null, ...rest } = options;
  try {
    const result = verifyHopInternal(token, rest);
    emit(onEvent, "hop_verified", {
      tool: result.toolName,
      jti: result.jti,
      audience: result.audience,
      ctx: result.ctx,
      args_digest: result.argsDigest,
    });
    return result;
  } catch (err) {
    emit(onEvent, "hop_rejected", {
      code: (err as { code?: string }).code ?? "error",
      message: err instanceof Error ? err.message : String(err),
      audience: options.expectedAudience,
      ctx: options.expectedCtx,
    });
    throw err;
  }
}

/** `verifyHop` with an async nonce store, with optional events. */
export async function verifyHopAsync(
  token: unknown,
  options: VerifyHopAsyncOptions,
): Promise<VerifiedHop> {
  const { onEvent = null, ...rest } = options;
  try {
    const result = await verifyHopAsyncInternal(token, rest as VerifyHopAsyncOptions);
    emit(onEvent, "hop_verified", {
      tool: result.toolName,
      jti: result.jti,
      audience: result.audience,
      ctx: result.ctx,
      args_digest: result.argsDigest,
    });
    return result;
  } catch (err) {
    emit(onEvent, "hop_rejected", {
      code: (err as { code?: string }).code ?? "error",
      message: err instanceof Error ? err.message : String(err),
      audience: options.expectedAudience,
      ctx: options.expectedCtx,
    });
    throw err;
  }
}
