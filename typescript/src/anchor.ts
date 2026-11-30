/**
 * Trust-anchor backends.
 *
 * A verifier asks a backend whether an issuer is trusted for a CapCert
 * (issuer key, subject, role, scopes, time) and raises the existing typed
 * errors when it is not. `TenTrustBackend` wraps today's `TrustAnchor`.
 * `CachedRegistryBackend` is an in-memory test double of a synced registry
 * cache: it applies a max-age limit and fails closed past it. It does not
 * talk to a chain.
 *
 * The default acceptance policy is accept-ten-only. A server may instead
 * accept any anchor in a set, or require a call to be backed by every anchor
 * in a set. A tool may override the server policy.
 */

import { KeyObject } from "node:crypto";
import {
  AnchorCacheStale,
  AnchorKeyConflict,
  AnchorNotAccepted,
  CapCertEpochMismatch,
  CapCertKeyMismatch,
  CapCertRevoked,
  Malformed,
  RoleViolation,
  ScopeViolation,
} from "./errors.js";
import { isEd25519PublicKey, loadPublicKey, publicKeyB64u, samePublicKey } from "./keys.js";
import { ensureUtc } from "./timeutil.js";

export const ANCHOR_TEN = "ten";
export const CHAIN_PREFIX = "chain:";
const CHAIN_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export function parseAnchorId(value: unknown): string {
  if (typeof value !== "string" || !value) {
    throw new AnchorNotAccepted("anchor is not an accepted trust-anchor id");
  }
  if (value === ANCHOR_TEN) {
    return ANCHOR_TEN;
  }
  if (value.startsWith(CHAIN_PREFIX)) {
    const registryId = value.slice(CHAIN_PREFIX.length);
    if (CHAIN_ID.test(registryId)) {
      return value;
    }
  }
  throw new AnchorNotAccepted("anchor is not an accepted trust-anchor id");
}

export function capcertAnchorId(cert: Record<string, unknown>): string {
  if (!Object.prototype.hasOwnProperty.call(cert, "anchor")) {
    return ANCHOR_TEN;
  }
  return parseAnchorId(cert.anchor);
}

export function requireOneSubject(certs: ReadonlyArray<Record<string, unknown>>): void {
  const subjects = new Set(certs.map((cert) => cert.subject_public_key));
  if (subjects.size !== 1 || ![...subjects].every((item) => typeof item === "string" && item.length > 0)) {
    throw new CapCertKeyMismatch("CapCerts must share one subject key");
  }
}

export function requireDistinctAnchors(certs: ReadonlyArray<Record<string, unknown>>): Set<string> {
  const ids = certs.map((cert) => capcertAnchorId(cert));
  if (new Set(ids).size !== ids.length) {
    throw new Malformed("CapCerts repeat an anchor");
  }
  return new Set(ids);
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

export interface TrustQuery {
  issuerPublicKey: string | null;
  subjectId: string;
  subjectPublicKey: string;
  role: string;
  scopes: readonly string[];
  now: Date;
  cert: Record<string, unknown>;
}

export interface TrustAnchorBackend {
  readonly anchorId: string;
  issuerKeys(): ReadonlySet<string>;
  trust(query: TrustQuery): string;
}

function queryMatchesCert(query: TrustQuery): void {
  const cert = query.cert;
  const scopes = cert.allowed_scopes;
  const sameScopes =
    Array.isArray(scopes) &&
    scopes.length === query.scopes.length &&
    scopes.every((item, index) => item === query.scopes[index]);
  if (
    query.subjectId !== cert.subject_id ||
    query.subjectPublicKey !== cert.subject_public_key ||
    query.role !== cert.role ||
    !sameScopes
  ) {
    throw new Malformed("trust query does not match the CapCert");
  }
  const echoed = cert.issuer_public_key;
  if (
    query.issuerPublicKey !== null &&
    echoed !== undefined &&
    !samePublicKey(query.issuerPublicKey, String(echoed))
  ) {
    throw new Malformed("trust query does not match the CapCert");
  }
}

export class TenTrustBackend implements TrustAnchorBackend {
  readonly kind = "ten" as const;
  readonly anchorId = ANCHOR_TEN;
  readonly anchor: TrustAnchor;

  constructor(anchor: TrustAnchor) {
    if (!(anchor instanceof TrustAnchor)) {
      throw new Malformed("TEN backend requires a TrustAnchor");
    }
    this.anchor = anchor;
  }

  issuerKeys(): ReadonlySet<string> {
    return new Set([publicKeyB64u(this.anchor.publicKey)]);
  }

  trust(query: TrustQuery): string {
    queryMatchesCert(query);
    const key = publicKeyB64u(this.anchor.publicKey);
    const echoed = query.cert.issuer_public_key;
    if (echoed !== undefined && !samePublicKey(String(echoed), key)) {
      throw new CapCertKeyMismatch("issuer_public_key does not match the trust anchor");
    }
    if (query.issuerPublicKey !== null && !samePublicKey(query.issuerPublicKey, key)) {
      throw new CapCertKeyMismatch("issuer_public_key does not match the trust anchor");
    }
    if (query.cert.issuer_id !== this.anchor.issuerId) {
      throw new CapCertKeyMismatch("issuer_id does not match the trust anchor");
    }
    if (query.cert.epoch !== this.anchor.epoch) {
      throw new CapCertEpochMismatch(
        `CapCert epoch ${String(query.cert.epoch)} does not match anchor epoch ${this.anchor.epoch}`,
      );
    }
    return key;
  }
}

export class AcceptTenOnly {
  readonly kind = "ten-only" as const;

  acceptsMember(anchorId: string): boolean {
    return anchorId === ANCHOR_TEN;
  }

  coverageOk(anchorIds: ReadonlySet<string>): boolean {
    return anchorIds.has(ANCHOR_TEN);
  }
}

export class AcceptAnyOf {
  readonly kind = "any-of" as const;
  readonly anchors: ReadonlySet<string>;

  constructor(anchors: Iterable<string>) {
    const values = new Set(anchors);
    if (values.size === 0) {
      throw new Malformed("accept-any-of requires at least one anchor");
    }
    for (const anchorId of values) {
      parseAnchorId(anchorId);
    }
    this.anchors = values;
  }

  acceptsMember(anchorId: string): boolean {
    return this.anchors.has(anchorId);
  }

  coverageOk(anchorIds: ReadonlySet<string>): boolean {
    for (const anchorId of this.anchors) {
      if (anchorIds.has(anchorId)) {
        return true;
      }
    }
    return false;
  }
}

export class RequireAll {
  readonly kind = "require-all" as const;
  readonly anchors: ReadonlySet<string>;

  constructor(anchors: Iterable<string>) {
    const unique = new Set(anchors);
    if (unique.size < 2) {
      throw new Malformed("require-all requires at least two anchors");
    }
    for (const anchorId of unique) {
      parseAnchorId(anchorId);
    }
    this.anchors = unique;
  }

  acceptsMember(anchorId: string): boolean {
    return this.anchors.has(anchorId);
  }

  coverageOk(anchorIds: ReadonlySet<string>): boolean {
    for (const anchorId of this.anchors) {
      if (!anchorIds.has(anchorId)) {
        return false;
      }
    }
    return true;
  }
}

export type AnchorPolicy = AcceptTenOnly | AcceptAnyOf | RequireAll;

function asPolicy(policy: AnchorPolicy, what: string): AnchorPolicy {
  if (!(policy instanceof AcceptTenOnly || policy instanceof AcceptAnyOf || policy instanceof RequireAll)) {
    throw new Malformed(`${what} must be accept-ten-only, accept-any-of, or require-all`);
  }
  return policy;
}

export class TrustAnchorRegistry {
  readonly policy: AnchorPolicy;
  readonly toolPolicies: ReadonlyMap<string, AnchorPolicy>;
  private readonly backends = new Map<string, TrustAnchorBackend>();

  constructor(
    backends: readonly TrustAnchorBackend[],
    options: { policy?: AnchorPolicy | null; toolPolicies?: ReadonlyMap<string, AnchorPolicy> | null } = {},
  ) {
    if (!Array.isArray(backends) || backends.length === 0) {
      throw new Malformed("trust-anchor registry needs at least one backend");
    }
    for (const backend of backends) {
      const anchorId = parseAnchorId(backend.anchorId);
      if (this.backends.has(anchorId)) {
        throw new Malformed(`duplicate trust-anchor backend '${anchorId}'`);
      }
      const keys = backend.issuerKeys();
      if (!(keys instanceof Set) || keys.size === 0) {
        throw new Malformed("trust-anchor backend must trust at least one issuer key");
      }
      this.backends.set(anchorId, backend);
    }
    this.policy = options.policy == null ? new AcceptTenOnly() : asPolicy(options.policy, "policy");
    const toolPolicies = new Map<string, AnchorPolicy>();
    for (const [name, toolPolicy] of options.toolPolicies ?? []) {
      if (typeof name !== "string" || !name) {
        throw new Malformed("tool policy names must be non-empty strings");
      }
      if (toolPolicies.has(name)) {
        throw new Malformed(`duplicate tool policy '${name}'`);
      }
      toolPolicies.set(name, asPolicy(toolPolicy, "tool policy"));
    }
    this.toolPolicies = toolPolicies;
    this.requireNamedBackends(this.policy);
    for (const toolPolicy of this.toolPolicies.values()) {
      this.requireNamedBackends(toolPolicy);
    }
    this.assertExclusiveKeys();
  }

  private requireNamedBackends(policy: AnchorPolicy): void {
    const needed = policy instanceof AcceptTenOnly ? [ANCHOR_TEN] : [...policy.anchors];
    const missing = needed.filter((anchorId) => !this.backends.has(anchorId)).sort();
    if (missing.length > 0) {
      throw new Malformed(
        `acceptance policy names an anchor with no registered backend: ${missing.join(", ")}`,
      );
    }
  }

  policyFor(toolName: string | null): AnchorPolicy {
    if (toolName !== null && this.toolPolicies.has(toolName)) {
      return this.toolPolicies.get(toolName)!;
    }
    return this.policy;
  }

  acceptsAnywhere(anchorId: string): boolean {
    if (this.policy.acceptsMember(anchorId)) {
      return true;
    }
    for (const policy of this.toolPolicies.values()) {
      if (policy.acceptsMember(anchorId)) {
        return true;
      }
    }
    return false;
  }

  require(anchorId: string): TrustAnchorBackend {
    const backend = this.backends.get(anchorId);
    if (backend === undefined) {
      throw new AnchorNotAccepted(`anchor '${anchorId}' is not accepted`);
    }
    return backend;
  }

  assertExclusiveKeys(): void {
    const seen = new Map<string, string>();
    for (const [anchorId, backend] of this.backends) {
      const keys = backend.issuerKeys();
      if (!(keys instanceof Set) || keys.size === 0) {
        throw new Malformed("trust-anchor backend must trust at least one issuer key");
      }
      for (const raw of keys) {
        if (typeof raw !== "string" || !raw) {
          throw new Malformed("issuer public key must be a non-empty string");
        }
        const canonical = publicKeyB64u(loadPublicKey(raw));
        const previous = seen.get(canonical);
        if (previous !== undefined && previous !== anchorId) {
          throw new AnchorKeyConflict(`issuer public key is trusted by ${previous} and ${anchorId}`);
        }
        seen.set(canonical, anchorId);
      }
    }
  }

  enforceMember(anchorId: string, toolName: string | null): void {
    if (!this.policyFor(toolName).acceptsMember(anchorId)) {
      throw new AnchorNotAccepted(`anchor '${anchorId}' is not accepted`);
    }
  }

  enforceCoverage(anchorIds: ReadonlySet<string>, toolName: string | null): void {
    const policy = this.policyFor(toolName);
    if (policy.kind === "require-all" && !policy.coverageOk(anchorIds)) {
      throw new AnchorNotAccepted("call is not backed by every required anchor");
    }
  }
}

export type AnchorConfig = TrustAnchor | TrustAnchorRegistry;

export function coerceRegistry(anchor: unknown): TrustAnchorRegistry {
  if (anchor instanceof TrustAnchorRegistry) {
    return anchor;
  }
  if (anchor instanceof TrustAnchor) {
    return new TrustAnchorRegistry([new TenTrustBackend(anchor)]);
  }
  throw new Malformed("anchor must be a TrustAnchor or TrustAnchorRegistry");
}

export class CachedIssuer {
  readonly issuerId: string;
  readonly publicKey: string;
  readonly epoch: number;

  constructor(issuerId: string, publicKey: string, epoch: number) {
    if (typeof issuerId !== "string" || !issuerId) {
      throw new Malformed("issuer_id must be a non-empty string");
    }
    if (typeof publicKey !== "string" || !publicKey) {
      throw new Malformed("issuer public key must be a non-empty string");
    }
    if (!Number.isInteger(epoch) || epoch < 0) {
      throw new Malformed("epoch must be a non-negative integer");
    }
    this.issuerId = issuerId;
    this.publicKey = publicKeyB64u(loadPublicKey(publicKey));
    this.epoch = epoch;
  }
}

export class CachedGrant {
  readonly issuerPublicKey: string;
  readonly subjectId: string;
  readonly subjectPublicKey: string;
  readonly role: string;
  readonly scopes: ReadonlySet<string>;
  readonly tools: ReadonlySet<string>;

  constructor(
    issuerPublicKey: string,
    subjectId: string,
    subjectPublicKey: string,
    role: string,
    scopes: Iterable<string>,
    tools: Iterable<string>,
  ) {
    if (typeof subjectId !== "string" || !subjectId) {
      throw new Malformed("subject_id must be a non-empty string");
    }
    if (role !== "caller" && role !== "server") {
      throw new Malformed("grant role must be 'caller' or 'server'");
    }
    this.issuerPublicKey = publicKeyB64u(loadPublicKey(issuerPublicKey));
    this.subjectPublicKey = publicKeyB64u(loadPublicKey(subjectPublicKey));
    this.subjectId = subjectId;
    this.role = role;
    this.scopes = stringSet(scopes, "grant scopes");
    this.tools = stringSet(tools, "grant tools");
  }
}

function stringSet(values: Iterable<string>, what: string): ReadonlySet<string> {
  const items = [...values];
  if (!items.every((item) => typeof item === "string" && item.length > 0)) {
    throw new Malformed(`${what} must be a set of non-empty strings`);
  }
  const unique = new Set(items);
  if (unique.size !== items.length) {
    throw new Malformed(`${what} contains duplicates`);
  }
  return unique;
}

export interface CachedSnapshot {
  issuers?: readonly CachedIssuer[] | null;
  grants?: readonly CachedGrant[] | null;
  syncedAt?: Date | null;
  revoked?: ReadonlySet<string> | readonly string[] | null;
}

export class CachedRegistryBackend implements TrustAnchorBackend {
  readonly kind = "chain" as const;
  readonly anchorId: string;
  private maxAgeMs: number;
  private issuers: CachedIssuer[] = [];
  private grants: CachedGrant[] = [];
  private revoked = new Set<string>();
  private syncedAt: Date;

  constructor(
    registryId: string,
    options: {
      issuers: readonly CachedIssuer[];
      grants: readonly CachedGrant[];
      syncedAt: Date;
      maxAgeMs: number;
      revoked?: ReadonlySet<string> | readonly string[] | null;
    },
  ) {
    this.anchorId = parseAnchorId(`${CHAIN_PREFIX}${registryId}`);
    if (!registryId || this.anchorId !== `${CHAIN_PREFIX}${registryId}`) {
      throw new AnchorNotAccepted("anchor is not an accepted trust-anchor id");
    }
    this.maxAgeMs = maxAge(options.maxAgeMs);
    this.syncedAt = ensureUtc(options.syncedAt, "synced_at");
    this.updateSnapshot({
      issuers: options.issuers,
      grants: options.grants,
      revoked: options.revoked ?? null,
      syncedAt: options.syncedAt,
    });
  }

  updateSnapshot(snapshot: CachedSnapshot): void {
    if (snapshot.issuers != null) {
      if (!Array.isArray(snapshot.issuers) || snapshot.issuers.length === 0) {
        throw new Malformed("cached registry needs at least one issuer");
      }
      if (!snapshot.issuers.every((item) => item instanceof CachedIssuer)) {
        throw new Malformed("cached issuers must be CachedIssuer values");
      }
      const seen = new Set<string>();
      for (const issuer of snapshot.issuers) {
        if (seen.has(issuer.publicKey)) {
          throw new Malformed("cached registry repeats an issuer public key");
        }
        seen.add(issuer.publicKey);
      }
      this.issuers = [...snapshot.issuers];
    }
    if (snapshot.grants != null) {
      if (!Array.isArray(snapshot.grants)) {
        throw new Malformed("cached grants must be a list");
      }
      if (!snapshot.grants.every((item) => item instanceof CachedGrant)) {
        throw new Malformed("cached grants must be CachedGrant values");
      }
      const known = new Set(this.issuers.map((issuer) => issuer.publicKey));
      for (const grant of snapshot.grants) {
        if (!known.has(grant.issuerPublicKey)) {
          throw new Malformed("cached grant names an issuer key that is not in the cache");
        }
      }
      this.grants = [...snapshot.grants];
    }
    if (snapshot.revoked != null) {
      const values = [...snapshot.revoked];
      if (!values.every((item) => typeof item === "string" && item.length > 0)) {
        throw new Malformed("cached revocations must be cert ids");
      }
      this.revoked = new Set(values);
    }
    if (snapshot.syncedAt != null) {
      this.syncedAt = ensureUtc(snapshot.syncedAt, "synced_at");
    }
  }

  issuerKeys(): ReadonlySet<string> {
    return new Set(this.issuers.map((issuer) => issuer.publicKey));
  }

  trust(query: TrustQuery): string {
    queryMatchesCert(query);
    this.checkFresh(query.now);
    const echoed = query.cert.issuer_public_key;
    let selected = echoed === undefined ? query.issuerPublicKey : String(echoed);
    if (selected === null) {
      if (this.issuers.length === 1) {
        selected = this.issuers[0]!.publicKey;
      } else {
        throw new CapCertKeyMismatch("issuer public key is not in the trust cache");
      }
    }
    const canonical = publicKeyB64u(loadPublicKey(selected));
    const issuer = this.issuers.find((item) => item.publicKey === canonical);
    if (issuer === undefined) {
      throw new CapCertKeyMismatch("issuer public key is not in the trust cache");
    }
    if (query.cert.issuer_id !== issuer.issuerId) {
      throw new CapCertKeyMismatch("issuer_id does not match the trust cache");
    }
    if (query.cert.epoch !== issuer.epoch) {
      throw new CapCertEpochMismatch(
        `CapCert epoch ${String(query.cert.epoch)} does not match anchor epoch ${issuer.epoch}`,
      );
    }
    const certId = query.cert.cert_id;
    if (typeof certId === "string" && this.revoked.has(certId)) {
      throw new CapCertRevoked("CapCert is revoked");
    }
    const subjectKey = publicKeyB64u(loadPublicKey(query.subjectPublicKey));
    const matches = this.grants.filter(
      (grant) =>
        grant.issuerPublicKey === issuer.publicKey &&
        grant.subjectPublicKey === subjectKey &&
        grant.subjectId === query.subjectId,
    );
    if (matches.length === 0) {
      throw new CapCertKeyMismatch("issuer is not trusted for this subject");
    }
    const roleMatches = matches.filter((grant) => grant.role === query.role);
    if (roleMatches.length === 0) {
      throw new RoleViolation("issuer is not trusted for this role");
    }
    const scopeSet = new Set(query.scopes);
    const tools = query.cert.allowed_tools;
    if (!Array.isArray(tools)) {
      throw new Malformed("allowed_tools must be a list of non-empty strings");
    }
    const toolSet = new Set(tools as string[]);
    const granted = roleMatches.filter(
      (grant) => isSubset(scopeSet, grant.scopes) && isSubset(toolSet, grant.tools),
    );
    if (granted.length === 0) {
      if (roleMatches.some((grant) => isSubset(scopeSet, grant.scopes))) {
        throw new ScopeViolation("tools are not granted by the trust cache");
      }
      throw new ScopeViolation("scopes are not granted by the trust cache");
    }
    return issuer.publicKey;
  }

  private checkFresh(now: Date): void {
    const current = ensureUtc(now, "now").getTime();
    const synced = this.syncedAt.getTime();
    if (current < synced || current - synced > this.maxAgeMs) {
      throw new AnchorCacheStale("trust cache is older than its max age");
    }
  }
}

function isSubset(items: ReadonlySet<string>, allowed: ReadonlySet<string>): boolean {
  for (const item of items) {
    if (!allowed.has(item)) {
      return false;
    }
  }
  return true;
}

function maxAge(value: number): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw new Malformed("max_age must be a non-negative timedelta");
  }
  return value;
}
