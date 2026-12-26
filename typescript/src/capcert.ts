/**
 * CapCert: an issuer-signed capability certificate bound to a subject key.
 *
 * The signature is verified against the configured trust anchor. A public key
 * carried inside the certificate is never the verification key. If the document
 * contains `issuer_public_key`, it must equal the selected anchor key or
 * verification fails. `issuer_key_id` only chooses which anchor key to try.
 * `alg` must match that key. Absent `alg` means EdDSA.
 */

import { randomUUID } from "node:crypto";
import fs from "node:fs";
import {
  TenTrustBackend,
  TrustAnchor,
  TrustAnchorKey,
  type TrustAnchorOptions,
  capcertAnchorId,
  coerceRegistry,
  parseAnchorId,
  requireDistinctAnchors,
  requireOneSubject,
} from "./anchor.js";
import { digestHexOk } from "./binding.js";
import { canonicalize } from "./canonical.js";
import { type EventCallback, emit } from "./events.js";
import {
  AnchorNotAccepted,
  CapCertEpochMismatch,
  CapCertExpired,
  CapCertKeyMismatch,
  CapCertNotYetValid,
  CapCertRevoked,
  Malformed,
  RevocationExpired,
  RevocationNotYetValid,
  RoleViolation,
} from "./errors.js";
import {
  ALG_EDDSA,
  algorithmOfPublicKey,
  bindAlgorithm,
  bindSubjectAlgorithm,
  loadPublicKey,
  loadSubjectPublicKey,
  type PrivateKeyLike,
  publicKeyB64u,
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

export const CAPCERT_VERSION = "caar.capcert/v0" as const;
export const DEFAULT_CAPCERT_LIFETIME_MS = 24 * 60 * 60 * 1000;

export const ROLE_CALLER = "caller" as const;
export const ROLE_SERVER = "server" as const;
export type CapCertRole = typeof ROLE_CALLER | typeof ROLE_SERVER;
export const VALID_ROLES: ReadonlySet<string> = new Set([ROLE_CALLER, ROLE_SERVER]);

const CAPCERT_REQUIRED = new Set([
  "v",
  "cert_id",
  "issuer_id",
  "subject_id",
  "subject_public_key",
  "role",
  "epoch",
  "not_before",
  "allowed_tools",
  "allowed_scopes",
  "tool_digests",
]);
const CAPCERT_OPTIONAL = new Set([
  "not_after",
  "expires_at",
  "issuer_public_key",
  "anchor",
  "issuer_party_id",
  "alg",
  "subject_alg",
  "issuer_key_id",
]);
const CAPCERT_ALLOWED = new Set([...CAPCERT_REQUIRED, ...CAPCERT_OPTIONAL]);

export interface CapCert {
  v: typeof CAPCERT_VERSION;
  cert_id: string;
  issuer_id: string;
  subject_id: string;
  subject_public_key: string;
  role: CapCertRole;
  epoch: number;
  not_before: string;
  not_after?: string;
  expires_at?: string;
  allowed_tools: string[];
  allowed_scopes: string[];
  tool_digests: Record<string, string>;
  issuer_public_key?: string;
  /** Omitted on the wire means `ten`. */
  anchor?: string;
  /** Party that owns the issuer key. Omitted means `issuer_id` is that party. */
  issuer_party_id?: string;
  alg?: string;
  /** Algorithm of `subject_public_key`. Absent means EdDSA. */
  subject_alg?: string;
  issuer_key_id?: string;
  signature: string;
}

export { TrustAnchor, TrustAnchorKey };
export type { TrustAnchorOptions };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function stringSet(values: unknown, what: string): string[] {
  if (!Array.isArray(values) || !values.every((item) => typeof item === "string" && item.length > 0)) {
    throw new Malformed(`${what} must be a list of non-empty strings`);
  }
  const unique = new Set(values);
  if (unique.size !== values.length) {
    throw new Malformed(`${what} contains duplicates`);
  }
  return [...values].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function arraysEqual(left: unknown[], right: string[]): boolean {
  return left.length === right.length && left.every((item, idx) => item === right[idx]);
}

function normalizeDigests(digests: unknown, tools: string[]): Record<string, string> {
  if (!isPlainObject(digests)) {
    throw new Malformed("tool_digests must be an object");
  }
  const toolSet = new Set(tools);
  const clean: Record<string, string> = {};
  for (const [name, digest] of Object.entries(digests)) {
    if (!toolSet.has(name)) {
      throw new Malformed("tool_digests keys must be members of allowed_tools");
    }
    if (!digestHexOk(digest)) {
      throw new Malformed("tool_digests values must be lowercase sha256 hex");
    }
    clean[name] = digest;
  }
  return clean;
}

export interface IssueCapCertOptions {
  issuerPrivateKey: PrivateKeyLike | SyncSigner;
  issuerId: string;
  subjectId: string;
  subjectPublicKey: string;
  /** Required for an SLH-DSA subject key; otherwise inferred and checked. */
  subjectAlg?: string | null;
  epoch: number;
  notBefore: Date;
  expiresAt?: Date | null;
  notAfter?: Date | null;
  lifetimeMs?: number;
  allowedTools: string[];
  allowedScopes: string[];
  role: CapCertRole;
  toolDigests?: Record<string, string> | null;
  certId?: string | null;
  anchor?: string | null;
  issuerPartyId?: string | null;
  includeAlg?: boolean | null;
  issuerKeyId?: string | null;
}

/** Sign a CapCert with the issuer key. The subject key is inside the signed body. */
export function issueCapcert(options: IssueCapCertOptions): CapCert {
  const signer = asSyncSigner(options.issuerPrivateKey);
  const body = capcertBody(options, signer);
  const signature = signEncodedSync(signer, canonicalize(body));
  return { ...body, signature };
}

/** `issueCapcert` options for the async path: the issuer may be any `Signer`, including a remote (KMS) one. */
export type IssueCapCertAsyncOptions = Omit<IssueCapCertOptions, "issuerPrivateKey"> & {
  issuerPrivateKey: PrivateKeyLike | Signer;
};

/** Async `issueCapcert`. The signer may return a Promise from `sign` and need not implement `signSync`. */
export async function issueCapcertAsync(options: IssueCapCertAsyncOptions): Promise<CapCert> {
  const signer = asSigner(options.issuerPrivateKey);
  const body = capcertBody(options, signer);
  const signature = await signEncodedAsync(signer, canonicalize(body));
  return { ...body, signature };
}

function capcertBody(
  options: Omit<IssueCapCertOptions, "issuerPrivateKey">,
  signer: Signer,
): Omit<CapCert, "signature"> {
  const {
    issuerId,
    subjectId,
    subjectPublicKey,
    epoch,
    notBefore,
    expiresAt = null,
    notAfter = null,
    lifetimeMs = DEFAULT_CAPCERT_LIFETIME_MS,
    allowedTools,
    allowedScopes,
    role,
    toolDigests = null,
    certId = null,
    anchor = null,
    issuerPartyId = null,
    includeAlg = null,
    issuerKeyId = null,
    subjectAlg: subjectAlgOption = null,
  } = options;

  if (typeof issuerId !== "string" || !issuerId) {
    throw new Malformed("issuer_id must be a non-empty string");
  }
  if (typeof subjectId !== "string" || !subjectId) {
    throw new Malformed("subject_id must be a non-empty string");
  }
  if (!Number.isInteger(epoch) || epoch < 0) {
    throw new Malformed("epoch must be a non-negative integer");
  }
  if (typeof role !== "string" || !VALID_ROLES.has(role)) {
    throw new Malformed("CapCert role must be 'caller' or 'server'");
  }
  // `subjectAlg` is only needed for SLH-DSA (32 bytes, same as Ed25519).
  loadPublicKey(subjectPublicKey, subjectAlgOption);
  const start = ensureUtc(notBefore, "not_before");
  const end = resolveNotAfter(start, expiresAt, notAfter, lifetimeMs);
  if (end.getTime() <= start.getTime()) {
    throw new Malformed("not_after must be after not_before");
  }
  const tools = stringSet(allowedTools, "allowed_tools");
  const scopes = stringSet(allowedScopes, "allowed_scopes");
  const digests = normalizeDigests(toolDigests ?? {}, tools);
  const resolvedCertId = certId ?? randomUUID();
  if (typeof resolvedCertId !== "string" || !resolvedCertId) {
    throw new Malformed("cert_id must be a non-empty string");
  }
  const formattedEnd = formatTime(end);
  const body = {
    v: CAPCERT_VERSION,
    cert_id: resolvedCertId,
    issuer_id: issuerId,
    subject_id: subjectId,
    subject_public_key: subjectPublicKey,
    role,
    epoch,
    not_before: formatTime(start),
    not_after: formattedEnd,
    expires_at: formattedEnd,
    allowed_tools: tools,
    allowed_scopes: scopes,
    tool_digests: digests,
    ...signatureClaims(signer, {
      includeAlg,
      keyId: issuerKeyId,
      keyIdField: "issuer_key_id",
    }),
  };
  // Omitted anchor is `ten` on verify. Issuance leaves it off unless the
  // caller names one, so v0.4 certificates stay byte-identical.
  let signedBody: typeof body & { anchor?: string; issuer_party_id?: string; subject_alg?: string } = body;
  if (anchor !== null) {
    signedBody = { ...signedBody, anchor: parseAnchorId(anchor) };
  }
  if (issuerPartyId !== null) {
    if (typeof issuerPartyId !== "string" || !issuerPartyId) {
      throw new Malformed("issuer_party_id must be a non-empty string");
    }
    if (issuerPartyId !== issuerId) {
      throw new Malformed("issuer_party_id does not match issuer_id");
    }
    signedBody = { ...signedBody, issuer_party_id: issuerPartyId };
  }
  const subjectAlg = algorithmOfPublicKey(loadPublicKey(subjectPublicKey, subjectAlgOption));
  if (subjectAlgOption !== null && subjectAlgOption !== undefined && subjectAlgOption !== subjectAlg) {
    throw new Malformed("subject_alg does not match the subject public key");
  }
  if (subjectAlg !== ALG_EDDSA) {
    signedBody = { ...signedBody, subject_alg: subjectAlg };
  } else if (includeAlg) {
    signedBody = { ...signedBody, subject_alg: ALG_EDDSA };
  }
  return signedBody;
}

export const REVOCATION_LIST_VERSION = "caar.revocations/v0" as const;
const REVOCATION_REQUIRED = new Set(["v", "issuer_id", "issued_at", "not_after", "revoked"]);
const REVOCATION_OPTIONAL = new Set(["alg", "issuer_key_id"]);
const DEFAULT_REVOCATION_FUTURE_SKEW_MS = 60 * 1000;

export interface SignedRevocationList {
  v: typeof REVOCATION_LIST_VERSION;
  issuer_id: string;
  issued_at: string;
  not_after: string;
  revoked: string[];
  alg?: string;
  issuer_key_id?: string;
  signature: string;
}

function revokedIds(revoked: unknown): string[] {
  if (!Array.isArray(revoked)) {
    throw new Malformed("revoked cert ids must be a list of non-empty strings");
  }
  const seen = new Set<string>();
  for (const item of revoked) {
    if (typeof item !== "string" || !item) {
      throw new Malformed("revoked cert ids must be non-empty strings");
    }
    if (seen.has(item)) {
      throw new Malformed("revoked cert ids contain duplicates");
    }
    seen.add(item);
  }
  return [...seen].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

export interface SignRevocationListOptions {
  privateKey: PrivateKeyLike | SyncSigner;
  issuerId: string;
  revoked: readonly string[];
  issuedAt?: Date | null;
  lifetimeMs?: number;
  notAfter?: Date | null;
  includeAlg?: boolean | null;
  issuerKeyId?: string | null;
}

function revocationBody(options: SignRevocationListOptions): Omit<SignedRevocationList, "signature"> {
  const {
    issuerId,
    revoked,
    issuedAt = null,
    lifetimeMs = 7 * 24 * 60 * 60 * 1000,
    notAfter = null,
    includeAlg = null,
    issuerKeyId = null,
  } = options;
  if (typeof issuerId !== "string" || !issuerId) {
    throw new Malformed("revocation list issuer_id must be a non-empty string");
  }
  if (!Number.isFinite(lifetimeMs) || lifetimeMs <= 0) {
    throw new Malformed("revocation list lifetime must be positive");
  }
  const ids = revokedIds(revoked);
  const now = issuedAt === null ? utcNow() : ensureUtc(issuedAt, "issued_at");
  const end = notAfter === null ? new Date(now.getTime() + lifetimeMs) : ensureUtc(notAfter, "not_after");
  if (end.getTime() <= now.getTime()) {
    throw new Malformed("revocation list not_after must be after issued_at");
  }
  return {
    v: REVOCATION_LIST_VERSION,
    issuer_id: issuerId,
    issued_at: formatTime(now),
    not_after: formatTime(end),
    revoked: ids,
    ...signatureClaims(asSigner(options.privateKey as PrivateKeyLike | Signer), {
      includeAlg,
      keyId: issuerKeyId,
      keyIdField: "issuer_key_id",
    }),
  };
}

/** Sign a revocation list document with the issuer key. */
export function signRevocationList(options: SignRevocationListOptions): SignedRevocationList {
  const body = revocationBody(options);
  return {
    ...body,
    signature: signEncodedSync(asSyncSigner(options.privateKey), canonicalize(body)),
  };
}

/** Async `signRevocationList`; the signer may be a remote (KMS) `Signer`. */
export async function signRevocationListAsync(
  options: Omit<SignRevocationListOptions, "privateKey"> & { privateKey: PrivateKeyLike | Signer },
): Promise<SignedRevocationList> {
  const body = revocationBody(options as SignRevocationListOptions);
  return {
    ...body,
    signature: await signEncodedAsync(asSigner(options.privateKey), canonicalize(body)),
  };
}

export interface VerifyRevocationListOptions {
  anchor?: TrustAnchor | null;
  publicKey?: unknown;
  issuerId?: string | null;
  now?: Date | null;
  maxFutureSkewMs?: number;
}

/** Verify a signed `caar.revocations/v0` document and return its cert ids. */
export function verifyRevocationList(
  document: unknown,
  options: VerifyRevocationListOptions = {},
): Set<string> {
  const {
    anchor = null,
    publicKey = null,
    issuerId = null,
    now = null,
    maxFutureSkewMs = DEFAULT_REVOCATION_FUTURE_SKEW_MS,
  } = options;
  if (!isPlainObject(document)) {
    throw new Malformed("revocation list must be an object");
  }
  const signature = document.signature;
  if (typeof signature !== "string") {
    throw new Malformed("revocation list signature is missing");
  }
  const body: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(document)) {
    if (key !== "signature") {
      body[key] = structuredClone(value);
    }
  }
  const keys = Object.keys(body);
  if (
    !keys.every((key) => REVOCATION_REQUIRED.has(key) || REVOCATION_OPTIONAL.has(key)) ||
    ![...REVOCATION_REQUIRED].every((key) => keys.includes(key))
  ) {
    throw new Malformed("revocation list has unknown or missing fields");
  }
  if (body.v !== REVOCATION_LIST_VERSION) {
    throw new Malformed("unsupported revocation list version");
  }
  const docIssuer = body.issuer_id;
  if (typeof docIssuer !== "string" || !docIssuer) {
    throw new Malformed("revocation list issuer_id must be a non-empty string");
  }
  const keyId = body.issuer_key_id;
  if (keyId !== undefined && (typeof keyId !== "string" || !keyId)) {
    throw new Malformed("issuer_key_id must be a non-empty string");
  }
  if (body.alg !== undefined && typeof body.alg !== "string") {
    throw new Malformed("alg must be a string");
  }
  const ids = revokedIds(body.revoked);
  if (!Array.isArray(body.revoked) || body.revoked.length !== ids.length || body.revoked.some((v, i) => v !== ids[i])) {
    throw new Malformed("revocation list revoked ids must be sorted");
  }
  if (anchor !== null) {
    if (!(anchor instanceof TrustAnchor)) {
      throw new Malformed("anchor must be a TrustAnchor");
    }
    if (docIssuer !== anchor.issuerId) {
      throw new CapCertKeyMismatch("revocation list issuer_id does not match the trust anchor");
    }
    if (issuerId !== null && docIssuer !== issuerId) {
      throw new CapCertKeyMismatch("revocation list issuer_id does not match the expected issuer");
    }
    let selected: TrustAnchorKey | null = null;
    if (keyId === undefined) {
      return verifyWithKey(body, signature, anchor.publicKey, now, maxFutureSkewMs, ids);
    }
    if (anchor.keyId === keyId) {
      return verifyWithKey(body, signature, anchor.publicKey, now, maxFutureSkewMs, ids);
    }
    for (const item of anchor.keys) {
      if (item.keyId === keyId) {
        selected = item;
        break;
      }
    }
    if (selected === null) {
      // The key id is a hint; fall back to the primary anchor key and let
      // signature verification decide.
      return verifyWithKey(body, signature, anchor.publicKey, now, maxFutureSkewMs, ids);
    }
    return verifyWithKey(body, signature, selected.publicKey, now, maxFutureSkewMs, ids);
  }
  if (publicKey !== null) {
    if (issuerId !== null && docIssuer !== issuerId) {
      throw new CapCertKeyMismatch("revocation list issuer_id does not match the expected issuer");
    }
    const key =
      typeof publicKey === "string"
        ? loadPublicKey(publicKey)
        : (publicKey as ReturnType<typeof loadPublicKey>);
    return verifyWithKey(body, signature, key, now, maxFutureSkewMs, ids);
  }
  throw new Malformed("revocation list verification requires an anchor or publicKey");
}

function verifyWithKey(
  body: Record<string, unknown>,
  signature: string,
  key: ReturnType<typeof loadPublicKey>,
  now: Date | null,
  maxFutureSkewMs: number,
  ids: string[],
): Set<string> {
  bindAlgorithm(body, key);
  verifyBytes(key, signature, canonicalize(body), "revocation");
  const issuedAt = parseTime(body.issued_at, "issued_at");
  const notAfter = parseTime(body.not_after, "not_after");
  if (notAfter.getTime() <= issuedAt.getTime()) {
    throw new Malformed("revocation list not_after must be after issued_at");
  }
  const nowDate = now === null ? utcNow() : ensureUtc(now, "now");
  if (issuedAt.getTime() > nowDate.getTime() + maxFutureSkewMs) {
    throw new RevocationNotYetValid("revocation list issued_at is outside the future clock skew");
  }
  if (nowDate.getTime() >= notAfter.getTime()) {
    throw new RevocationExpired("revocation list not_after has passed");
  }
  return new Set(ids);
}

export interface LoadRevocationListOptions extends VerifyRevocationListOptions {
  requireSigned?: boolean;
}

/** Load revoked CapCert ids from a JSON file; signed documents are verified. */
export function loadRevocationList(
  filePath: string,
  options: LoadRevocationListOptions = {},
): Set<string> {
  const { anchor = null, publicKey = null, issuerId = null, now = null, maxFutureSkewMs, requireSigned = false } = options;
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(filePath, "utf-8"));
  } catch {
    throw new Malformed("revocation file is not readable JSON");
  }
  if (isPlainObject(raw) && ("signature" in raw || raw.v === REVOCATION_LIST_VERSION)) {
    return verifyRevocationList(raw, { anchor, publicKey, issuerId, now, maxFutureSkewMs });
  }
  if (requireSigned || anchor !== null || publicKey !== null) {
    throw new Malformed("revocation file is not a signed revocation list");
  }
  let values: unknown;
  if (isPlainObject(raw)) {
    values = "revoked" in raw ? raw.revoked : raw.cert_ids;
    if (values === undefined) {
      throw new Malformed("revocation file needs a revoked list");
    }
  } else if (Array.isArray(raw)) {
    values = raw;
  } else {
    throw new Malformed("revocation file must be a list or an object");
  }
  if (!Array.isArray(values) || !values.every((item) => typeof item === "string" && item.length > 0)) {
    throw new Malformed("revoked cert ids must be non-empty strings");
  }
  return new Set(values);
}

/** Load a signed revocation list, refusing unsigned files. */
export function loadSignedRevocationList(
  filePath: string,
  options: VerifyRevocationListOptions = {},
): Set<string> {
  return loadRevocationList(filePath, { ...options, requireSigned: true });
}

/** Signed end of a CapCert. `not_after` wins; `expires_at` must match it. */
export function certNotAfter(cert: Record<string, unknown>): Date {
  const notAfter = cert.not_after;
  const expiresAt = cert.expires_at;
  if (notAfter === undefined && expiresAt === undefined) {
    throw new Malformed("CapCert needs not_after or expires_at");
  }
  const end = parseTime(notAfter !== undefined ? notAfter : expiresAt, "not_after");
  if (notAfter !== undefined && expiresAt !== undefined) {
    const other = parseTime(expiresAt, "expires_at");
    if (other.getTime() !== end.getTime()) {
      throw new Malformed("not_after and expires_at disagree");
    }
  }
  return end;
}

export interface VerifyCapCertOptions {
  now?: Date | null;
  revoked?: ReadonlySet<string> | null;
  expectedRole?: CapCertRole | null;
  toolName?: string | null;
  enforcePolicy?: boolean;
  onEvent?: EventCallback | null;
}

/**
 * Verify `cert` under `anchor`. Returns a deep copy of the document.
 *
 * `anchor` is a `TrustAnchor` or a `TrustAnchorRegistry`. A bare `TrustAnchor`
 * is accept-ten-only. The verification key comes from that backend.
 *
 * `require-all` coverage is a property of a call, not of this single
 * certificate. Hop and server call paths check that every required anchor
 * was presented.
 */
function verifyCapcertInternal(
  cert: unknown,
  anchor: unknown,
  options: VerifyCapCertOptions = {},
): CapCert {
  if (!isPlainObject(cert)) {
    throw new Malformed("CapCert must be an object");
  }
  const registry = coerceRegistry(anchor);
  const { now = null, revoked = null, expectedRole = null, toolName = null, enforcePolicy = true } = options;
  if (expectedRole !== null && (typeof expectedRole !== "string" || !VALID_ROLES.has(expectedRole))) {
    throw new Malformed("expected_role must be 'caller' or 'server'");
  }
  if (toolName !== null && (typeof toolName !== "string" || !toolName)) {
    throw new Malformed("tool_name must be a non-empty string");
  }
  const nowDate = now === null ? utcNow() : ensureUtc(now, "now");
  const signature = cert.signature;
  if (typeof signature !== "string") {
    throw new Malformed("CapCert signature is missing");
  }
  const body: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(cert)) {
    if (key !== "signature") {
      body[key] = structuredClone(value);
    }
  }
  checkShape(body);
  bindSubjectAlgorithm(body);
  const anchorId = capcertAnchorId(body);
  registry.assertExclusiveKeys();
  if (enforcePolicy) {
    registry.enforceMember(anchorId, toolName);
  }
  const backend = registry.require(anchorId);
  if (
    backend instanceof TenTrustBackend &&
    backend.legacySingleKey &&
    backend.anchor !== null &&
    !Object.prototype.hasOwnProperty.call(body, "issuer_party_id")
  ) {
    const echoed = body.issuer_public_key;
    const anchorKey = publicKeyB64u(backend.anchor.publicKey);
    if (echoed !== undefined && !samePublicKey(String(echoed), anchorKey)) {
      throw new CapCertKeyMismatch("issuer_public_key does not match the trust anchor");
    }
    bindAlgorithm(body, backend.anchor.publicKey);
    verifyBytes(backend.anchor.publicKey, signature, canonicalize(body), "capcert");
    if (body.issuer_id !== backend.anchor.issuerId) {
      throw new CapCertKeyMismatch("issuer_id does not match the trust anchor");
    }
    const certEpoch = body.epoch;
    if (
      typeof certEpoch !== "number" ||
      !Number.isInteger(certEpoch) ||
      certEpoch > backend.anchor.epoch ||
      certEpoch < backend.anchor.epoch - backend.anchor.epochGrace
    ) {
      throw new CapCertEpochMismatch(
        `CapCert epoch ${String(body.epoch)} is outside the accepted anchor epoch window ` +
          `(${backend.anchor.epoch - backend.anchor.epochGrace}..${backend.anchor.epoch})`,
      );
    }
  } else {
    const echoed = body.issuer_public_key;
    const verificationKey = backend.trust({
      issuerPublicKey: typeof echoed === "string" ? echoed : null,
      subjectId: String(body.subject_id),
      subjectPublicKey: String(body.subject_public_key),
      role: String(body.role),
      scopes: body.allowed_scopes as string[],
      now: nowDate,
      cert: body,
    });
    const selected = typeof verificationKey === "string" ? loadPublicKey(verificationKey) : verificationKey;
    bindAlgorithm(body, selected);
    verifyBytes(selected, signature, canonicalize(body), "capcert");
  }
  if (revoked !== null && revoked.has(body.cert_id as string)) {
    throw new CapCertRevoked("CapCert is revoked");
  }
  const notBefore = parseTime(body.not_before, "not_before");
  const end = certNotAfter(body);
  if (end.getTime() <= notBefore.getTime()) {
    throw new Malformed("not_after must be after not_before");
  }
  if (nowDate.getTime() < notBefore.getTime()) {
    throw new CapCertNotYetValid("CapCert is not yet valid");
  }
  if (nowDate.getTime() >= end.getTime()) {
    throw new CapCertExpired("CapCert is expired");
  }
  if (expectedRole !== null && body.role !== expectedRole) {
    throw new RoleViolation(
      `CapCert role '${String(body.role)}' does not match expected role '${expectedRole}'`,
    );
  }
  return { ...(body as Omit<CapCert, "signature">), signature };
}

function checkShape(body: Record<string, unknown>): void {
  const keys = Object.keys(body);
  const unknown = keys.filter((k) => !CAPCERT_ALLOWED.has(k)).sort();
  if (unknown.length > 0) {
    throw new Malformed(`CapCert has unknown fields: ${unknown.join(", ")}`);
  }
  const keySet = new Set(keys);
  const missing = [...CAPCERT_REQUIRED].filter((k) => !keySet.has(k)).sort();
  if (missing.length > 0) {
    throw new Malformed(`CapCert is missing required fields: ${missing.join(", ")}`);
  }
  if (body.v !== CAPCERT_VERSION) {
    throw new Malformed("unsupported CapCert version");
  }
  if (Object.prototype.hasOwnProperty.call(body, "alg") && typeof body.alg !== "string") {
    throw new Malformed("alg must be a string");
  }
  if (Object.prototype.hasOwnProperty.call(body, "issuer_key_id")) {
    const keyId = body.issuer_key_id;
    if (typeof keyId !== "string" || !keyId) {
      throw new Malformed("issuer_key_id must be a non-empty string");
    }
  }
  for (const field of ["cert_id", "issuer_id", "subject_id", "subject_public_key"] as const) {
    const val = body[field];
    if (typeof val !== "string" || !val) {
      throw new Malformed(`CapCert ${field} must be a non-empty string`);
    }
  }
  loadSubjectPublicKey(body);
  const epoch = body.epoch;
  if (typeof epoch !== "number" || !Number.isInteger(epoch) || epoch < 0) {
    throw new Malformed("CapCert epoch must be a non-negative integer");
  }
  const role = body.role;
  if (typeof role !== "string" || !VALID_ROLES.has(role)) {
    throw new Malformed("CapCert role must be 'caller' or 'server'");
  }
  if (Object.prototype.hasOwnProperty.call(body, "anchor")) {
    if (typeof body.anchor !== "string" || !body.anchor) {
      throw new Malformed("CapCert anchor must be a non-empty string");
    }
    parseAnchorId(body.anchor);
  }
  if (Object.prototype.hasOwnProperty.call(body, "issuer_party_id")) {
    const partyId = body.issuer_party_id;
    if (typeof partyId !== "string" || !partyId) {
      throw new Malformed("issuer_party_id must be a non-empty string");
    }
  }
  const tools = body.allowed_tools;
  const scopes = body.allowed_scopes;
  const sortedTools = stringSet(tools, "allowed_tools");
  const sortedScopes = stringSet(scopes, "allowed_scopes");
  if (!arraysEqual(tools as unknown[], sortedTools)) {
    throw new Malformed("allowed_tools must be sorted unique strings");
  }
  if (!arraysEqual(scopes as unknown[], sortedScopes)) {
    throw new Malformed("allowed_scopes must be sorted unique strings");
  }
  normalizeDigests(body.tool_digests, sortedTools);
}

function resolveNotAfter(
  notBefore: Date,
  expiresAt: Date | null,
  notAfter: Date | null,
  lifetimeMs: number,
): Date {
  if (typeof lifetimeMs !== "number" || !Number.isFinite(lifetimeMs) || lifetimeMs <= 0) {
    throw new Malformed("lifetime must be positive");
  }
  if (expiresAt !== null && notAfter !== null) {
    const left = Math.floor(ensureUtc(expiresAt, "expires_at").getTime() / 1000) * 1000;
    const right = Math.floor(ensureUtc(notAfter, "not_after").getTime() / 1000) * 1000;
    if (left !== right) {
      throw new Malformed("not_after and expires_at must be the same instant");
    }
    return new Date(right);
  }
  if (notAfter !== null) {
    return ensureUtc(notAfter, "not_after");
  }
  if (expiresAt !== null) {
    return ensureUtc(expiresAt, "expires_at");
  }
  return new Date(notBefore.getTime() + lifetimeMs);
}

export function loadCapcertSet(
  primary: CapCert,
  backing: readonly CapCert[] | null,
  anchor: unknown,
  options: {
    now?: Date | null;
    revoked?: ReadonlySet<string> | null;
    expectedRole: CapCertRole;
    applyServerPolicyToPrimary: boolean;
  },
): CapCert[] {
  const registry = coerceRegistry(anchor);
  const { now = null, revoked = null, expectedRole, applyServerPolicyToPrimary } = options;
  let verifiedPrimary: CapCert;
  if (applyServerPolicyToPrimary) {
    verifiedPrimary = verifyCapcert(primary, anchor, { now, revoked, expectedRole });
  } else {
    verifiedPrimary = verifyCapcert(primary, anchor, { now, revoked, expectedRole, enforcePolicy: false });
    const anchorId = capcertAnchorId(verifiedPrimary as unknown as Record<string, unknown>);
    if (!registry.acceptsAnywhere(anchorId)) {
      throw new AnchorNotAccepted(`anchor '${anchorId}' is not accepted`);
    }
  }
  const verified = [verifiedPrimary];
  for (const cert of backing ?? []) {
    verified.push(
      verifyCapcert(cert, anchor, { now, revoked, expectedRole, enforcePolicy: false }),
    );
  }
  requireOneSubject(verified as unknown as Record<string, unknown>[]);
  const anchorIds = requireDistinctAnchors(verified as unknown as Record<string, unknown>[]);
  if (registry.policy.kind === "require-all" && !registry.policy.coverageOk(anchorIds)) {
    throw new AnchorNotAccepted("call is not backed by every required anchor");
  }
  return verified;
}

export function serverCapcertsForCall(
  primary: CapCert,
  backing: readonly CapCert[] | null,
  anchor: unknown,
  options: {
    now?: Date | null;
    revoked?: ReadonlySet<string> | null;
    toolName: string;
  },
): CapCert[] {
  const registry = coerceRegistry(anchor);
  const policy = registry.policyFor(options.toolName);
  const { now = null, revoked = null, toolName } = options;
  if (policy.kind === "require-all") {
    const verified = [primary, ...(backing ?? [])].map((cert) =>
      verifyCapcert(cert, anchor, { now, revoked, expectedRole: ROLE_SERVER, toolName }),
    );
    requireOneSubject(verified as unknown as Record<string, unknown>[]);
    const anchorIds = requireDistinctAnchors(verified as unknown as Record<string, unknown>[]);
    if (!policy.coverageOk(anchorIds)) {
      throw new AnchorNotAccepted("call is not backed by every required anchor");
    }
    return verified;
  }
  return [verifyCapcert(primary, anchor, { now, revoked, expectedRole: ROLE_SERVER, toolName })];
}

export function defaultWindow(now: Date, ttlMs: number = 60 * 60 * 1000): [Date, Date] {
  const base = ensureUtc(now, "now");
  return [new Date(base.getTime() - 1000), new Date(base.getTime() + ttlMs)];
}

/** Verify `cert` under `anchor`; emits optional `onEvent` verification events. */
export function verifyCapcert(
  cert: unknown,
  anchor: unknown,
  options: VerifyCapCertOptions = {},
): CapCert {
  const { onEvent = null, ...rest } = options;
  const certId = isPlainObject(cert) ? cert.cert_id : null;
  try {
    const result = verifyCapcertInternal(cert, anchor, rest);
    emit(onEvent, "capcert_verified", {
      cert_id: result.cert_id,
      issuer_id: result.issuer_id,
      role: result.role,
      subject_id: result.subject_id,
    });
    return result;
  } catch (err) {
    emit(onEvent, "capcert_rejected", {
      code: (err as { code?: string }).code ?? "error",
      message: err instanceof Error ? err.message : String(err),
      cert_id: certId,
    });
    throw err;
  }
}
