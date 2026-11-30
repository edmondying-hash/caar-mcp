/**
 * CapCert: an issuer-signed capability certificate bound to an Ed25519 subject key.
 *
 * The signature is verified against the configured trust anchor. A public key
 * carried inside the certificate is never the verification key. If the document
 * contains `issuer_public_key`, it must equal the anchor or verification fails.
 */

import { KeyObject, randomUUID } from "node:crypto";
import fs from "node:fs";
import { digestHexOk } from "./binding.js";
import { canonicalize } from "./canonical.js";
import {
  CapCertEpochMismatch,
  CapCertExpired,
  CapCertKeyMismatch,
  CapCertNotYetValid,
  CapCertRevoked,
  Malformed,
  RoleViolation,
} from "./errors.js";
import {
  isEd25519PrivateKey,
  isEd25519PublicKey,
  loadPublicKey,
  publicKeyB64u,
  samePublicKey,
  signBytes,
  verifyBytes,
} from "./keys.js";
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
const CAPCERT_OPTIONAL = new Set(["not_after", "expires_at", "issuer_public_key"]);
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
  signature: string;
}

/** Out-of-band issuer identity. Not read from the certificate. */
export class TrustAnchor {
  readonly issuerId: string;
  readonly publicKey: KeyObject;
  readonly epoch: number;

  constructor(issuerId: string, publicKey: KeyObject, epoch: number) {
    if (typeof issuerId !== "string" || !issuerId) {
      throw new Malformed("issuer_id must be a non-empty string");
    }
    if (!Number.isInteger(epoch) || epoch < 0) {
      throw new Malformed("epoch must be a non-negative integer");
    }
    if (!isEd25519PublicKey(publicKey)) {
      throw new Malformed("trust anchor public_key must be an Ed25519 public key");
    }
    this.issuerId = issuerId;
    this.publicKey = publicKey;
    this.epoch = epoch;
    Object.freeze(this);
  }
}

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
  issuerPrivateKey: KeyObject;
  issuerId: string;
  subjectId: string;
  subjectPublicKey: string;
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
}

/** Sign a CapCert with the issuer key. The subject key is inside the signed body. */
export function issueCapcert(options: IssueCapCertOptions): CapCert {
  const {
    issuerPrivateKey,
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
  } = options;

  if (!isEd25519PrivateKey(issuerPrivateKey)) {
    throw new Malformed("issuer_private_key must be an Ed25519 private key");
  }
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
  loadPublicKey(subjectPublicKey);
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
  };
  const signature = signBytes(issuerPrivateKey, canonicalize(body));
  return { ...body, signature };
}

/** Load revoked CapCert ids from a JSON list or `{"revoked": [...]}`. */
export function loadRevocationList(filePath: string): Set<string> {
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(filePath, "utf-8"));
  } catch {
    throw new Malformed("revocation file is not readable JSON");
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
}

/**
 * Verify `cert` under `anchor`. Returns a deep copy of the document.
 *
 * The anchor public key is the only key that can make the signature succeed.
 */
export function verifyCapcert(
  cert: unknown,
  anchor: TrustAnchor,
  options: VerifyCapCertOptions = {},
): CapCert {
  if (!isPlainObject(cert)) {
    throw new Malformed("CapCert must be an object");
  }
  if (!(anchor instanceof TrustAnchor)) {
    throw new Malformed("anchor must be a TrustAnchor");
  }
  const { now = null, revoked = null, expectedRole = null } = options;
  if (expectedRole !== null && (typeof expectedRole !== "string" || !VALID_ROLES.has(expectedRole))) {
    throw new Malformed("expected_role must be 'caller' or 'server'");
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
  if (body.issuer_public_key !== undefined) {
    if (!samePublicKey(String(body.issuer_public_key), publicKeyB64u(anchor.publicKey))) {
      throw new CapCertKeyMismatch("issuer_public_key does not match the trust anchor");
    }
  }
  verifyBytes(anchor.publicKey, signature, canonicalize(body), "capcert");
  if (body.issuer_id !== anchor.issuerId) {
    throw new CapCertKeyMismatch("issuer_id does not match the trust anchor");
  }
  if (body.epoch !== anchor.epoch) {
    throw new CapCertEpochMismatch(
      `CapCert epoch ${String(body.epoch)} does not match anchor epoch ${anchor.epoch}`,
    );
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
  for (const field of ["cert_id", "issuer_id", "subject_id", "subject_public_key"] as const) {
    const val = body[field];
    if (typeof val !== "string" || !val) {
      throw new Malformed(`CapCert ${field} must be a non-empty string`);
    }
  }
  loadPublicKey(body.subject_public_key);
  const epoch = body.epoch;
  if (typeof epoch !== "number" || !Number.isInteger(epoch) || epoch < 0) {
    throw new Malformed("CapCert epoch must be a non-negative integer");
  }
  const role = body.role;
  if (typeof role !== "string" || !VALID_ROLES.has(role)) {
    throw new Malformed("CapCert role must be 'caller' or 'server'");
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

export function defaultWindow(now: Date, ttlMs: number = 60 * 60 * 1000): [Date, Date] {
  const base = ensureUtc(now, "now");
  return [new Date(base.getTime() - 1000), new Date(base.getTime() + ttlMs)];
}
