/**
 * Two-tier issuer keys: an offline root key delegates short-lived issuing keys.
 *
 * The root signs two documents, both over `ROOT_SIGNING_PREFIX || JCS(body)`:
 *
 * - `caar.issuing-delegation/v1`: one issuing public key, its `alg` and
 *   `key_id`, the party and epoch, and a validity window. Lifetime is capped
 *   (`DEFAULT_MAX_DELEGATION_SECONDS`, never above `HARD_MAX_DELEGATION_SECONDS`).
 * - `caar.root-revocation/v1`: revokes one issuing key (by `key_id` and public key).
 *
 * The trust document (`caar.ten-trust/v1`) carries the root's public key, the
 * delegations, and the revocations. A verifier pins only the root
 * (`RootKey`). `verifyTrustDocument` turns a document into `PartyIssuerKey`
 * values that carry the delegation window, so `TenTrustBackend` enforces the
 * chain CapCert -> delegation -> root at each verification. Nothing here is
 * carried in a hop.
 *
 * The root `alg` is any supported signature algorithm. Hybrid
 * `ML-DSA-65-Ed25519` roots verify with the same code path.
 */

import { randomUUID } from "node:crypto";
import { PartyIssuerKey, TenRelationship, TenTrustBackend } from "./anchor.js";
import { canonicalize } from "./canonical.js";
import { DelegationExpired, DelegationInvalid, Malformed, UnsupportedAlg } from "./errors.js";
import {
  SUPPORTED_ALGS,
  algorithmOfPublicKey,
  loadPublicKey,
  publicKeyB64u,
  verifyBytes,
  type PrivateKeyLike,
  type PublicKeyLike,
} from "./keys.js";
import { asSigner, asSyncSigner, signEncodedAsync, signEncodedSync, type Signer, type SyncSigner } from "./signer.js";
import { ensureUtc, formatTime, parseTime, utcNow } from "./timeutil.js";

export const DELEGATION_VERSION = "caar.issuing-delegation/v1" as const;
export const ROOT_REVOCATION_VERSION = "caar.root-revocation/v1" as const;
export const TRUST_DOCUMENT_VERSION = "caar.ten-trust/v1" as const;
/** Domain separation: root signatures never verify as CapCert, hop, receipt or manifest bytes. */
export const ROOT_SIGNING_PREFIX = Buffer.from("caar.root-signed/v1\n", "utf8");
export const DEFAULT_MAX_DELEGATION_SECONDS = 30 * 86_400;
export const HARD_MAX_DELEGATION_SECONDS = 90 * 86_400;

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const DELEGATION_FIELDS = [
  "v",
  "delegation_id",
  "party_id",
  "epoch",
  "root_key_id",
  "key_id",
  "alg",
  "public_key",
  "not_before",
  "not_after",
  "signature",
] as const;
const REVOCATION_FIELDS = [
  "v",
  "revocation_id",
  "party_id",
  "root_key_id",
  "key_id",
  "public_key",
  "revoked_at",
  "reason",
  "signature",
] as const;

export interface IssuingDelegation {
  v: typeof DELEGATION_VERSION;
  delegation_id: string;
  party_id: string;
  epoch: number;
  root_key_id: string;
  key_id: string;
  alg: string;
  public_key: string;
  not_before: string;
  not_after: string;
  signature: string;
}

export interface RootRevocation {
  v: typeof ROOT_REVOCATION_VERSION;
  revocation_id: string;
  party_id: string;
  root_key_id: string;
  key_id: string;
  public_key: string;
  revoked_at: string;
  reason: string;
  signature: string;
}

export interface TrustDocumentSignature {
  key_id: string;
  alg: string;
  signature: string;
}

export interface TrustDocumentV1 {
  v: typeof TRUST_DOCUMENT_VERSION;
  party_id: string;
  epoch: number;
  issued_at: string;
  root: { key_id: string; alg: string; public_key: string };
  active_key_id: string;
  delegations: IssuingDelegation[];
  revocations: RootRevocation[];
  signatures: TrustDocumentSignature[];
}

function checkId(value: unknown, what: string): string {
  if (typeof value !== "string" || !ID_RE.test(value)) {
    throw new Malformed(`${what} must be 1-128 characters from [A-Za-z0-9._-]`);
  }
  return value;
}

function checkParty(value: unknown): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 128) {
    throw new Malformed("party_id must be a non-empty string");
  }
  return value;
}

function checkEpoch(value: unknown): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    throw new Malformed("epoch must be a non-negative integer");
  }
  return value;
}

function checkMaxLifetime(value: number | undefined): number {
  const max = value ?? DEFAULT_MAX_DELEGATION_SECONDS;
  if (!Number.isInteger(max) || max < 60 || max > HARD_MAX_DELEGATION_SECONDS) {
    throw new Malformed(`max delegation lifetime must be 60-${HARD_MAX_DELEGATION_SECONDS} seconds`);
  }
  return max;
}

function exactFields(doc: unknown, fields: readonly string[], what: string): Record<string, unknown> {
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) {
    throw new DelegationInvalid(`${what} must be a JSON object`);
  }
  const record = doc as Record<string, unknown>;
  const keys = Object.keys(record);
  if (keys.length !== fields.length || !fields.every((name) => Object.prototype.hasOwnProperty.call(record, name))) {
    throw new DelegationInvalid(`${what} has missing or unknown fields`);
  }
  return record;
}

/** Canonical key for an algorithm, or a `Malformed` error. */
function typedKey(publicKey: unknown, alg: unknown, what: string): { alg: string; key: PublicKeyLike; b64u: string } {
  if (typeof alg !== "string" || !SUPPORTED_ALGS.has(alg)) {
    throw new UnsupportedAlg(`${what} alg is not supported`);
  }
  let key: PublicKeyLike;
  try {
    key = loadPublicKey(publicKey, alg);
  } catch {
    throw new Malformed(`${what} public key does not match its alg`);
  }
  if (algorithmOfPublicKey(key) !== alg) {
    throw new Malformed(`${what} public key does not match its alg`);
  }
  return { alg, key, b64u: publicKeyB64u(key) };
}

/** The root public key a verifier pins out of band. */
export class RootKey {
  readonly keyId: string;
  readonly alg: string;
  readonly publicKey: string;
  readonly key: PublicKeyLike;

  constructor(keyId: string, publicKey: string, alg: string) {
    this.keyId = checkId(keyId, "root key_id");
    const typed = typedKey(publicKey, alg, "root");
    this.alg = typed.alg;
    this.publicKey = typed.b64u;
    this.key = typed.key;
    Object.freeze(this);
  }

  static fromJson(value: unknown): RootKey {
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
      throw new Malformed("root must be an object with key_id, alg, public_key");
    }
    const record = value as Record<string, unknown>;
    if (Object.keys(record).some((name) => name !== "key_id" && name !== "alg" && name !== "public_key")) {
      throw new Malformed("root has unknown fields");
    }
    return new RootKey(record.key_id as string, record.public_key as string, record.alg as string);
  }

  toJson(): { key_id: string; alg: string; public_key: string } {
    return { key_id: this.keyId, alg: this.alg, public_key: this.publicKey };
  }
}

/** Bytes the root signs for a delegation or revocation body (without `signature`). */
/** Bytes the root signs: the prefix and the JCS of the document without `signature`. */
export function rootSigningBytes(doc: object): Buffer {
  const { signature: _signature, ...body } = doc as Record<string, unknown>;
  return Buffer.concat([ROOT_SIGNING_PREFIX, canonicalize(body)]);
}

export interface DelegationOptions {
  rootKeyId: string;
  partyId: string;
  epoch: number;
  keyId: string;
  /** Issuing public key, unpadded base64url (as `publicKeyB64u`). */
  publicKey: string;
  alg: string;
  notBefore?: Date | null;
  notAfter?: Date | null;
  lifetimeSeconds?: number;
  maxLifetimeSeconds?: number;
  delegationId?: string | null;
}

function delegationBody(options: DelegationOptions): Omit<IssuingDelegation, "signature"> {
  const typed = typedKey(options.publicKey, options.alg, "issuing key");
  const start = ensureUtc(options.notBefore ?? utcNow(), "not_before");
  const startSec = new Date(Math.floor(start.getTime() / 1000) * 1000);
  const max = checkMaxLifetime(options.maxLifetimeSeconds);
  let end: Date;
  if (options.notAfter !== undefined && options.notAfter !== null) {
    end = ensureUtc(options.notAfter, "not_after");
  } else {
    const lifetime = options.lifetimeSeconds ?? max;
    if (!Number.isInteger(lifetime) || lifetime <= 0) {
      throw new Malformed("delegation lifetime must be a positive integer of seconds");
    }
    end = new Date(startSec.getTime() + lifetime * 1000);
  }
  const endSec = new Date(Math.floor(end.getTime() / 1000) * 1000);
  const lifetime = (endSec.getTime() - startSec.getTime()) / 1000;
  if (lifetime <= 0) {
    throw new Malformed("delegation not_after must be after not_before");
  }
  if (lifetime > max) {
    throw new Malformed(`delegation lifetime exceeds ${max} seconds`);
  }
  return {
    v: DELEGATION_VERSION,
    delegation_id: checkId(options.delegationId ?? randomUUID(), "delegation_id"),
    party_id: checkParty(options.partyId),
    epoch: checkEpoch(options.epoch),
    root_key_id: checkId(options.rootKeyId, "root_key_id"),
    key_id: checkId(options.keyId, "key_id"),
    alg: typed.alg,
    public_key: typed.b64u,
    not_before: formatTime(startSec),
    not_after: formatTime(endSec),
  };
}

/** Sign an issuing-key delegation with an in-process root key. */
export function signDelegation(root: PrivateKeyLike | SyncSigner, options: DelegationOptions): IssuingDelegation {
  const body = delegationBody(options);
  return { ...body, signature: signEncodedSync(asSyncSigner(root), rootSigningBytes(body)) };
}

/** Sign an issuing-key delegation with any `Signer`, including a KMS-held root. */
export async function signDelegationAsync(
  root: PrivateKeyLike | Signer,
  options: DelegationOptions,
): Promise<IssuingDelegation> {
  const body = delegationBody(options);
  return { ...body, signature: await signEncodedAsync(asSigner(root), rootSigningBytes(body)) };
}

export interface RootRevocationOptions {
  rootKeyId: string;
  partyId: string;
  keyId: string;
  publicKey: string;
  alg: string;
  reason: string;
  revokedAt?: Date | null;
  revocationId?: string | null;
}

function revocationBody(options: RootRevocationOptions): Omit<RootRevocation, "signature"> {
  const typed = typedKey(options.publicKey, options.alg, "revoked key");
  const reason = options.reason;
  if (typeof reason !== "string" || !/^[\u0020-\u007e]{1,200}$/.test(reason)) {
    throw new Malformed("reason must be 1-200 printable ASCII characters");
  }
  return {
    v: ROOT_REVOCATION_VERSION,
    revocation_id: checkId(options.revocationId ?? randomUUID(), "revocation_id"),
    party_id: checkParty(options.partyId),
    root_key_id: checkId(options.rootKeyId, "root_key_id"),
    key_id: checkId(options.keyId, "key_id"),
    public_key: typed.b64u,
    revoked_at: formatTime(ensureUtc(options.revokedAt ?? utcNow(), "revoked_at")),
    reason,
  };
}

export function signRootRevocation(root: PrivateKeyLike | SyncSigner, options: RootRevocationOptions): RootRevocation {
  const body = revocationBody(options);
  return { ...body, signature: signEncodedSync(asSyncSigner(root), rootSigningBytes(body)) };
}

export async function signRootRevocationAsync(
  root: PrivateKeyLike | Signer,
  options: RootRevocationOptions,
): Promise<RootRevocation> {
  const body = revocationBody(options);
  return { ...body, signature: await signEncodedAsync(asSigner(root), rootSigningBytes(body)) };
}

export interface VerifiedDelegation {
  delegationId: string;
  partyId: string;
  epoch: number;
  keyId: string;
  alg: string;
  publicKey: string;
  notBefore: Date;
  notAfter: Date;
  document: IssuingDelegation;
}

export interface VerifyDelegationOptions {
  /** When set, the delegation must be valid at this time. */
  now?: Date | null;
  maxLifetimeSeconds?: number;
  partyId?: string | null;
  epoch?: number | null;
}

function verifyRootSignature(root: RootKey, record: Record<string, unknown>): void {
  if (record.root_key_id !== root.keyId) {
    throw new DelegationInvalid("document names a different root key");
  }
  const { signature, ...body } = record;
  if (typeof signature !== "string") {
    throw new DelegationInvalid("root signature is missing");
  }
  try {
    verifyBytes(root.key, signature, rootSigningBytes(body), "root");
  } catch {
    throw new DelegationInvalid("root signature did not verify under the pinned root key");
  }
}

/** Verify one delegation under the pinned root. Throws `DelegationInvalid` or `DelegationExpired`. */
export function verifyDelegation(
  doc: unknown,
  root: RootKey,
  options: VerifyDelegationOptions = {},
): VerifiedDelegation {
  if (!(root instanceof RootKey)) {
    throw new Malformed("root must be a RootKey");
  }
  const record = exactFields(doc, DELEGATION_FIELDS, "delegation");
  if (record.v !== DELEGATION_VERSION) {
    throw new DelegationInvalid("delegation version is not supported");
  }
  verifyRootSignature(root, record);
  let partyId: string;
  let epoch: number;
  let keyId: string;
  let typed: { alg: string; b64u: string };
  let notBefore: Date;
  let notAfter: Date;
  try {
    checkId(record.delegation_id, "delegation_id");
    partyId = checkParty(record.party_id);
    epoch = checkEpoch(record.epoch);
    keyId = checkId(record.key_id, "key_id");
    typed = typedKey(record.public_key, record.alg, "issuing key");
    notBefore = parseTime(record.not_before, "not_before");
    notAfter = parseTime(record.not_after, "not_after");
  } catch (err) {
    throw new DelegationInvalid(`delegation is malformed: ${err instanceof Error ? err.message : "invalid"}`);
  }
  if (typed.b64u !== record.public_key) {
    throw new DelegationInvalid("delegation public key is not canonical");
  }
  const max = checkMaxLifetime(options.maxLifetimeSeconds);
  const lifetime = (notAfter.getTime() - notBefore.getTime()) / 1000;
  if (lifetime <= 0) {
    throw new DelegationInvalid("delegation not_after must be after not_before");
  }
  if (lifetime > max) {
    throw new DelegationInvalid(`delegation lifetime exceeds the ${max}-second cap`);
  }
  if (options.partyId != null && partyId !== options.partyId) {
    throw new DelegationInvalid("delegation names a different party");
  }
  if (options.epoch != null && epoch !== options.epoch) {
    throw new DelegationInvalid("delegation names a different epoch");
  }
  if (options.now != null) {
    const now = ensureUtc(options.now, "now");
    if (now.getTime() < notBefore.getTime()) {
      throw new DelegationExpired("issuer key delegation is not yet valid");
    }
    if (now.getTime() >= notAfter.getTime()) {
      throw new DelegationExpired("issuer key delegation has expired");
    }
  }
  return {
    delegationId: record.delegation_id as string,
    partyId,
    epoch,
    keyId,
    alg: typed.alg,
    publicKey: typed.b64u,
    notBefore,
    notAfter,
    document: record as unknown as IssuingDelegation,
  };
}

export interface VerifiedRootRevocation {
  revocationId: string;
  partyId: string;
  keyId: string;
  publicKey: string;
  revokedAt: Date;
  reason: string;
  document: RootRevocation;
}

/** Verify one root-signed revocation under the pinned root. */
export function verifyRootRevocation(
  doc: unknown,
  root: RootKey,
  options: { partyId?: string | null } = {},
): VerifiedRootRevocation {
  if (!(root instanceof RootKey)) {
    throw new Malformed("root must be a RootKey");
  }
  const record = exactFields(doc, REVOCATION_FIELDS, "root revocation");
  if (record.v !== ROOT_REVOCATION_VERSION) {
    throw new DelegationInvalid("root revocation version is not supported");
  }
  verifyRootSignature(root, record);
  let partyId: string;
  let revokedAt: Date;
  try {
    checkId(record.revocation_id, "revocation_id");
    partyId = checkParty(record.party_id);
    checkId(record.key_id, "key_id");
    if (typeof record.public_key !== "string" || record.public_key.length === 0) {
      throw new Malformed("public_key must be a string");
    }
    revokedAt = parseTime(record.revoked_at, "revoked_at");
    if (typeof record.reason !== "string" || !/^[\u0020-\u007e]{1,200}$/.test(record.reason)) {
      throw new Malformed("reason must be 1-200 printable ASCII characters");
    }
  } catch (err) {
    throw new DelegationInvalid(`root revocation is malformed: ${err instanceof Error ? err.message : "invalid"}`);
  }
  if (options.partyId != null && partyId !== options.partyId) {
    throw new DelegationInvalid("root revocation names a different party");
  }
  return {
    revocationId: record.revocation_id as string,
    partyId,
    keyId: record.key_id as string,
    publicKey: record.public_key as string,
    revokedAt,
    reason: record.reason as string,
    document: record as unknown as RootRevocation,
  };
}

/** True when `revocation` names this issuing key (by key_id or by public key). */
export function revocationCovers(revocation: VerifiedRootRevocation, keyId: string, publicKey: string): boolean {
  return revocation.keyId === keyId || revocation.publicKey === publicKey;
}

export interface VerifiedTrustDocument {
  partyId: string;
  epoch: number;
  activeKeyId: string;
  issuedAt: Date;
  root: RootKey;
  delegations: VerifiedDelegation[];
  revocations: VerifiedRootRevocation[];
  /** One entry per issuing key, with the merged delegation window and the revoked flag. */
  parties: PartyIssuerKey[];
}

export interface VerifyTrustDocumentOptions {
  /** Used to pick among non-contiguous delegation windows for one key. Default: now. */
  now?: Date | null;
  maxLifetimeSeconds?: number;
  /** Expected party. Default: the document's own `party_id`. */
  partyId?: string | null;
}

/** Merge chained (overlapping or touching) windows; keep the chain that holds `now`, else the latest. */
function mergeWindows(items: VerifiedDelegation[], now: Date): { notBefore: Date; notAfter: Date } {
  const sorted = [...items].sort((a, b) => a.notBefore.getTime() - b.notBefore.getTime());
  const chains: Array<{ notBefore: Date; notAfter: Date }> = [];
  for (const item of sorted) {
    const last = chains[chains.length - 1];
    if (last !== undefined && item.notBefore.getTime() <= last.notAfter.getTime()) {
      if (item.notAfter.getTime() > last.notAfter.getTime()) {
        last.notAfter = item.notAfter;
      }
    } else {
      chains.push({ notBefore: item.notBefore, notAfter: item.notAfter });
    }
  }
  const t = now.getTime();
  const holding = chains.find((chain) => chain.notBefore.getTime() <= t && t < chain.notAfter.getTime());
  if (holding !== undefined) {
    return holding;
  }
  const future = chains.find((chain) => chain.notBefore.getTime() > t);
  return future ?? chains[chains.length - 1]!;
}

/**
 * Verify a `caar.ten-trust/v1` document against the pinned root.
 *
 * Every delegation and revocation must verify under `root`. The document's
 * `signatures` (by issuing keys, over the document without `signatures`) are
 * checked when present; a signature by a key that is not delegated fails.
 * Expired or revoked keys are kept, flagged, so verification reports
 * `delegation_expired` or `revoked` rather than an unknown key.
 */
export function verifyTrustDocument(
  doc: unknown,
  root: RootKey,
  options: VerifyTrustDocumentOptions = {},
): VerifiedTrustDocument {
  if (!(root instanceof RootKey)) {
    throw new Malformed("root must be a RootKey");
  }
  const record = exactFields(
    doc,
    ["v", "party_id", "epoch", "issued_at", "root", "active_key_id", "delegations", "revocations", "signatures"],
    "trust document",
  );
  if (record.v !== TRUST_DOCUMENT_VERSION) {
    throw new DelegationInvalid("trust document version is not supported");
  }
  let partyId: string;
  let epoch: number;
  let issuedAt: Date;
  let activeKeyId: string;
  try {
    partyId = checkParty(record.party_id);
    epoch = checkEpoch(record.epoch);
    issuedAt = parseTime(record.issued_at, "issued_at");
    activeKeyId = checkId(record.active_key_id, "active_key_id");
  } catch (err) {
    throw new DelegationInvalid(`trust document is malformed: ${err instanceof Error ? err.message : "invalid"}`);
  }
  if (options.partyId != null && partyId !== options.partyId) {
    throw new DelegationInvalid("trust document names a different party");
  }
  let published: RootKey;
  try {
    published = RootKey.fromJson(record.root);
  } catch {
    throw new DelegationInvalid("trust document root is malformed");
  }
  if (published.keyId !== root.keyId || published.alg !== root.alg || published.publicKey !== root.publicKey) {
    throw new DelegationInvalid("trust document root does not match the pinned root");
  }
  if (!Array.isArray(record.delegations) || record.delegations.length === 0 || record.delegations.length > 64) {
    throw new DelegationInvalid("trust document must carry 1-64 delegations");
  }
  if (!Array.isArray(record.revocations) || record.revocations.length > 256) {
    throw new DelegationInvalid("trust document revocations must be a list of at most 256");
  }
  if (!Array.isArray(record.signatures) || record.signatures.length > 16) {
    throw new DelegationInvalid("trust document signatures must be a list of at most 16");
  }
  const maxLifetimeSeconds = options.maxLifetimeSeconds;
  const delegations = record.delegations.map((item) =>
    verifyDelegation(item, root, { maxLifetimeSeconds, partyId, epoch }),
  );
  const revocations = record.revocations.map((item) => verifyRootRevocation(item, root, { partyId }));
  const byKey = new Map<string, VerifiedDelegation[]>();
  for (const item of delegations) {
    const list = byKey.get(item.keyId) ?? [];
    if (list.length > 0 && (list[0]!.publicKey !== item.publicKey || list[0]!.alg !== item.alg)) {
      throw new DelegationInvalid(`delegations for key_id '${item.keyId}' name different keys`);
    }
    list.push(item);
    byKey.set(item.keyId, list);
  }
  const now = ensureUtc(options.now ?? utcNow(), "now");
  const parties: PartyIssuerKey[] = [];
  for (const [keyId, list] of [...byKey.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const first = list[0]!;
    const window = mergeWindows(list, now);
    const revoked = revocations.some((rev) => revocationCovers(rev, keyId, first.publicKey));
    parties.push(
      new PartyIssuerKey(partyId, first.publicKey, epoch, {
        alg: first.alg,
        keyId,
        revoked,
        notBefore: window.notBefore,
        notAfter: window.notAfter,
      }),
    );
  }
  if (!byKey.has(activeKeyId)) {
    throw new DelegationInvalid("active_key_id has no delegation");
  }
  const { signatures, ...signedBody } = record;
  const signedBytes = canonicalize(signedBody);
  for (const item of signatures as unknown[]) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      throw new DelegationInvalid("trust document signature is malformed");
    }
    const sig = item as Record<string, unknown>;
    const key = parties.find((party) => party.keyId === sig.key_id);
    if (key === undefined || sig.alg !== key.alg || typeof sig.signature !== "string") {
      throw new DelegationInvalid("trust document is signed by a key with no delegation");
    }
    try {
      verifyBytes(loadPublicKey(key.publicKey, key.alg), sig.signature, signedBytes, "root");
    } catch {
      throw new DelegationInvalid("trust document signature did not verify");
    }
  }
  return { partyId, epoch, activeKeyId, issuedAt, root, delegations, revocations, parties };
}

/** A `TenTrustBackend` over the delegated keys of a verified trust document. */
export function rootedTenBackend(
  doc: unknown,
  root: RootKey,
  options: VerifyTrustDocumentOptions & { relationships?: readonly TenRelationship[] | null } = {},
): TenTrustBackend {
  const verified = verifyTrustDocument(doc, root, options);
  return new TenTrustBackend(null, { parties: verified.parties, relationships: options.relationships ?? null });
}
