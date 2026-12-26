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

import {
  AnchorCacheStale,
  AnchorKeyConflict,
  AnchorNotAccepted,
  CapCertEpochMismatch,
  CapCertKeyMismatch,
  CapCertRevoked,
  DelegationExpired,
  DelegationInvalid,
  IssuerPartyMismatch,
  Malformed,
  UnknownKeyId,
  UnsupportedAlg,
  RoleViolation,
  ScopeViolation,
} from "./errors.js";
import {
  SUPPORTED_ALGS,
  type PublicKeyLike,
  algorithmOfPublicKey,
  isSupportedPublicKey,
  loadPublicKey,
  publicKeyB64u,
  samePublicKey,
} from "./keys.js";
import { ensureUtc, parseTime } from "./timeutil.js";

export const ANCHOR_TEN = "ten";
export const CHAIN_PREFIX = "chain:";
/** Absent `alg` on a CapCert means this value. ES256 is a separate signer change. */
export const ALG_EDDSA = "EdDSA";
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

/** One issuer public key addressed by `issuer_key_id` during rotation. */
export class TrustAnchorKey {
  readonly publicKey: PublicKeyLike;
  readonly keyId: string;

  constructor(publicKey: PublicKeyLike, keyId: string) {
    if (!isSupportedPublicKey(publicKey)) {
      throw new Malformed("trust anchor key must be an Ed25519 or P-256 public key");
    }
    if (typeof keyId !== "string" || !keyId) {
      throw new Malformed("trust anchor key_id must be a non-empty string");
    }
    this.publicKey = publicKey;
    this.keyId = keyId;
    Object.freeze(this);
  }
}

export interface TrustAnchorOptions {
  keyId?: string | null;
  keys?: readonly TrustAnchorKey[];
  /** Number of earlier epochs still accepted during a rollover (`epoch - grace` .. `epoch`). */
  epochGrace?: number | null;
}

/** Out-of-band issuer identity. Not read from the certificate. */
export class TrustAnchor {
  readonly issuerId: string;
  readonly publicKey: PublicKeyLike;
  readonly epoch: number;
  readonly epochGrace: number;
  readonly keyId: string | null;
  readonly keys: readonly TrustAnchorKey[];

  constructor(
    issuerId: string,
    publicKey: PublicKeyLike,
    epoch: number,
    options: TrustAnchorOptions = {},
  ) {
    if (typeof issuerId !== "string" || !issuerId) {
      throw new Malformed("issuer_id must be a non-empty string");
    }
    if (!Number.isInteger(epoch) || epoch < 0) {
      throw new Malformed("epoch must be a non-negative integer");
    }
    if (!isSupportedPublicKey(publicKey)) {
      throw new Malformed("trust anchor public_key must be an Ed25519 or P-256 public key");
    }
    const epochGrace = options.epochGrace ?? 0;
    if (!Number.isInteger(epochGrace) || epochGrace < 0) {
      throw new Malformed("epoch_grace must be a non-negative integer");
    }
    const keyId = options.keyId ?? null;
    if (keyId !== null && !keyId) {
      throw new Malformed("trust anchor key_id must be a non-empty string");
    }
    const keys = options.keys ?? [];
    if (!Array.isArray(keys)) {
      throw new Malformed("trust anchor keys must be an array of TrustAnchorKey");
    }
    const seen = new Set<string>();
    if (keyId !== null) {
      seen.add(keyId);
    }
    for (const item of keys) {
      if (!(item instanceof TrustAnchorKey)) {
        throw new Malformed("trust anchor keys must be TrustAnchorKey values");
      }
      if (seen.has(item.keyId)) {
        throw new Malformed("trust anchor key ids must be unique");
      }
      seen.add(item.keyId);
    }
    this.issuerId = issuerId;
    this.publicKey = publicKey;
    this.epoch = epoch;
    this.epochGrace = epochGrace;
    this.keyId = keyId;
    this.keys = Object.freeze([...keys]);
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
  /** A base64url key, or a typed key (required for SLH-DSA issuers). */
  trust(query: TrustQuery): string | PublicKeyLike;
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

/** One issuer public key TEN has registered to a party. */
export class PartyIssuerKey {
  readonly partyId: string;
  readonly publicKey: string;
  readonly epoch: number;
  readonly alg: string;
  readonly keyId: string | null;
  readonly revoked: boolean;
  /** Start of the root delegation window, or null for a key pinned directly. */
  readonly notBefore: Date | null;
  /** End of the root delegation window (exclusive). A CapCert may not outlive it. */
  readonly notAfter: Date | null;
  /** Number of earlier epochs still accepted during a rollover. */
  readonly epochGrace: number;

  constructor(
    partyId: string,
    publicKey: string,
    epoch: number,
    options: {
      alg?: string | null;
      keyId?: string | null;
      revoked?: boolean;
      notBefore?: Date | null;
      notAfter?: Date | null;
      epochGrace?: number | null;
    } = {},
  ) {
    if (typeof partyId !== "string" || !partyId) {
      throw new Malformed("party_id must be a non-empty string");
    }
    const alg = options.alg ?? ALG_EDDSA;
    if (!SUPPORTED_ALGS.has(alg)) {
      throw new UnsupportedAlg(`unsupported alg '${String(alg)}'`);
    }
    const keyId = options.keyId ?? null;
    if (keyId !== null && (typeof keyId !== "string" || !keyId)) {
      throw new Malformed("issuer key_id must be a non-empty string");
    }
    if (!Number.isInteger(epoch) || epoch < 0) {
      throw new Malformed("epoch must be a non-negative integer");
    }
    const epochGrace = options.epochGrace ?? 0;
    if (!Number.isInteger(epochGrace) || epochGrace < 0) {
      throw new Malformed("epoch_grace must be a non-negative integer");
    }
    let loaded: PublicKeyLike;
    try {
      loaded = loadPublicKey(publicKey, alg);
    } catch (err) {
      if (err instanceof Malformed) {
        throw new Malformed("issuer key alg does not match the public key");
      }
      throw err;
    }
    if (algorithmOfPublicKey(loaded) !== alg) {
      throw new Malformed("issuer key alg does not match the public key");
    }
    this.partyId = partyId;
    this.publicKey = publicKeyB64u(loaded);
    this.epoch = epoch;
    this.epochGrace = epochGrace;
    this.alg = alg;
    this.keyId = keyId;
    this.revoked = options.revoked ?? false;
    const notBefore = options.notBefore ?? null;
    const notAfter = options.notAfter ?? null;
    this.notBefore = notBefore === null ? null : ensureUtc(notBefore, "delegation not_before");
    this.notAfter = notAfter === null ? null : ensureUtc(notAfter, "delegation not_after");
    if (this.notBefore !== null && this.notAfter !== null && this.notAfter.getTime() <= this.notBefore.getTime()) {
      throw new Malformed("delegation not_after must be after not_before");
    }
  }
}

function certEnd(cert: Record<string, unknown>): Date {
  const raw = cert.not_after ?? cert.expires_at;
  return parseTime(raw, "not_after");
}

/** Enforce a delegated issuing key's validity window at `now`. */
function checkDelegationWindow(selected: PartyIssuerKey, now: Date, cert: Record<string, unknown>): void {
  if (selected.notBefore !== null && now.getTime() < selected.notBefore.getTime()) {
    throw new DelegationExpired("issuer key delegation is not yet valid");
  }
  if (selected.notAfter !== null) {
    if (now.getTime() >= selected.notAfter.getTime()) {
      throw new DelegationExpired("issuer key delegation has expired");
    }
    if (certEnd(cert).getTime() > selected.notAfter.getTime()) {
      throw new DelegationInvalid("CapCert outlives its issuer key delegation");
    }
  }
}

/** A relationship TEN uses to narrow what a party's CapCert may grant. */
export class TenRelationship {
  readonly partyId: string;
  readonly subjectId: string;
  readonly subjectPublicKey: string;
  readonly role: string;
  readonly scopes: ReadonlySet<string>;
  readonly tools: ReadonlySet<string>;

  constructor(
    partyId: string,
    subjectId: string,
    subjectPublicKey: string,
    role: string,
    scopes: Iterable<string>,
    tools: Iterable<string>,
  ) {
    if (typeof partyId !== "string" || !partyId) {
      throw new Malformed("party_id must be a non-empty string");
    }
    if (typeof subjectId !== "string" || !subjectId) {
      throw new Malformed("subject_id must be a non-empty string");
    }
    if (role !== "caller" && role !== "server") {
      throw new Malformed("relationship role must be 'caller' or 'server'");
    }
    this.partyId = partyId;
    this.subjectId = subjectId;
    this.subjectPublicKey = publicKeyB64u(loadPublicKey(subjectPublicKey));
    this.role = role;
    this.scopes = stringSet(scopes, "relationship scopes");
    this.tools = stringSet(tools, "relationship tools");
  }
}

export interface TenTrustBackendOptions {
  parties?: readonly PartyIssuerKey[] | null;
  relationships?: readonly TenRelationship[] | null;
}

/**
 * TEN as a registry of per-party issuer keys, not a global issuer.
 *
 * A `TrustAnchor` is a registry of one party. Pass `parties` for more than one.
 */
export class TenTrustBackend implements TrustAnchorBackend {
  readonly kind = "ten" as const;
  readonly anchorId = ANCHOR_TEN;
  readonly anchor: TrustAnchor | null;
  private readonly legacy: boolean;
  private readonly parties: readonly PartyIssuerKey[];
  private readonly relationships: readonly TenRelationship[] | null;

  constructor(anchor?: TrustAnchor | null, options: TenTrustBackendOptions = {}) {
    const parties = options.parties ?? null;
    if (anchor != null && parties != null) {
      throw new Malformed("pass a TrustAnchor or party keys, not both");
    }
    if (anchor != null) {
      if (!(anchor instanceof TrustAnchor)) {
        throw new Malformed("TEN backend requires a TrustAnchor");
      }
      this.anchor = anchor;
      this.legacy = true;
      this.parties = partiesFromAnchor(anchor);
    } else if (parties != null) {
      if (!Array.isArray(parties) || parties.length === 0 || !parties.every((item) => item instanceof PartyIssuerKey)) {
        throw new Malformed("TEN party keys must be PartyIssuerKey values");
      }
      this.anchor = null;
      this.legacy = false;
      this.parties = indexParties(parties);
    } else {
      throw new Malformed("TEN backend needs a TrustAnchor or at least one party key");
    }
    const relationships = options.relationships ?? null;
    if (relationships == null) {
      this.relationships = null;
    } else {
      if (!Array.isArray(relationships) || !relationships.every((item) => item instanceof TenRelationship)) {
        throw new Malformed("TEN relationships must be TenRelationship values");
      }
      const known = new Set(this.parties.map((party) => party.partyId));
      for (const item of relationships) {
        if (!known.has(item.partyId)) {
          throw new Malformed("TEN relationship names a party with no registered key");
        }
      }
      this.relationships = relationships;
    }
  }

  /** True for a one-key TrustAnchor with no key id. */
  get legacySingleKey(): boolean {
    return this.legacy && this.parties.length === 1 && this.parties[0]!.keyId === null;
  }

  issuerKeys(): ReadonlySet<string> {
    return new Set(this.parties.filter((party) => !party.revoked).map((party) => party.publicKey));
  }

  trust(query: TrustQuery): string | PublicKeyLike {
    queryMatchesCert(query);
    const partyId = partyIdOf(query.cert);
    const selected = this.selectKey(partyId, query.cert);
    if (selected.revoked) {
      throw new CapCertRevoked("issuer key is revoked");
    }
    checkDelegationWindow(selected, ensureUtc(query.now, "now"), query.cert);
    const certEpoch = query.cert.epoch;
    if (
      typeof certEpoch !== "number" ||
      !Number.isInteger(certEpoch) ||
      certEpoch > selected.epoch ||
      certEpoch < selected.epoch - selected.epochGrace
    ) {
      throw new CapCertEpochMismatch(
        `CapCert epoch ${String(query.cert.epoch)} is outside the accepted anchor epoch window ` +
          `(${selected.epoch - selected.epochGrace}..${selected.epoch})`,
      );
    }
    this.narrow(selected, query);
    // Typed by the registered alg, so a 32-byte SLH-DSA key is not read as Ed25519.
    return loadPublicKey(selected.publicKey, selected.alg);
  }

  private selectKey(partyId: string, cert: Record<string, unknown>): PartyIssuerKey {
    const echoed = cert.issuer_public_key;
    const keyId = cert.issuer_key_id;
    if (keyId !== undefined && (typeof keyId !== "string" || !keyId)) {
      throw new Malformed("issuer_key_id must be a non-empty string");
    }
    const owned = this.parties.filter((item) => item.partyId === partyId);
    if (echoed !== undefined) {
      if (typeof echoed !== "string" || !echoed) {
        throw new CapCertKeyMismatch("issuer public key is not registered to this party");
      }
      const canonical = publicKeyB64u(loadPublicKey(echoed));
      const owner = this.parties.find((item) => item.publicKey === canonical);
      if (owner === undefined) {
        throw new CapCertKeyMismatch("issuer public key is not registered to this party");
      }
      if (owner.partyId !== partyId) {
        throw new IssuerPartyMismatch("issuer key is not registered to this party");
      }
      if (typeof keyId === "string" && owner.keyId !== keyId) {
        throw new CapCertKeyMismatch("issuer_key_id does not match the registered key");
      }
      return owner;
    }
    if (typeof keyId === "string") {
      const matches = owned.filter((item) => item.keyId === keyId);
      if (matches.length === 0) {
        if (owned.length === 0) {
          throw new IssuerPartyMismatch("issuer key is not registered to this party");
        }
        throw new UnknownKeyId(`unknown issuer_key_id '${keyId}'`);
      }
      return matches[0]!;
    }
    if (owned.length === 1) {
      return owned[0]!;
    }
    if (this.legacy && owned.length > 0) {
      return owned[0]!;
    }
    if (owned.length === 0) {
      throw new IssuerPartyMismatch("issuer key is not registered to this party");
    }
    throw new CapCertKeyMismatch("issuer public key is not registered to this party");
  }

  private narrow(selected: PartyIssuerKey, query: TrustQuery): void {
    if (this.relationships === null) {
      return;
    }
    const subjectKey = publicKeyB64u(loadPublicKey(query.subjectPublicKey));
    const sameParty = this.relationships.filter((item) => item.partyId === selected.partyId);
    const sameSubject = sameParty.filter(
      (item) => item.subjectId === query.subjectId && item.subjectPublicKey === subjectKey,
    );
    if (sameSubject.length === 0) {
      throw new CapCertKeyMismatch("issuer is not trusted for this subject");
    }
    const roleMatches = sameSubject.filter((item) => item.role === query.role);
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
      (item) => isSubset(scopeSet, item.scopes) && isSubset(toolSet, item.tools),
    );
    if (granted.length > 0) {
      return;
    }
    if (roleMatches.some((item) => isSubset(scopeSet, item.scopes))) {
      throw new ScopeViolation("tools are not granted by the party relationship");
    }
    throw new ScopeViolation("scopes are not granted by the party relationship");
  }
}

function partiesFromAnchor(anchor: TrustAnchor): PartyIssuerKey[] {
  const epochGrace = anchor.epochGrace ?? 0;
  const primary = new PartyIssuerKey(anchor.issuerId, publicKeyB64u(anchor.publicKey), anchor.epoch, {
    alg: algorithmOfPublicKey(anchor.publicKey),
    keyId: anchor.keyId,
    epochGrace,
  });
  const extras = anchor.keys.map(
    (item) =>
      new PartyIssuerKey(anchor.issuerId, publicKeyB64u(item.publicKey), anchor.epoch, {
        alg: algorithmOfPublicKey(item.publicKey),
        keyId: item.keyId,
        epochGrace,
      }),
  );
  return indexParties([primary, ...extras]);
}

function indexParties(parties: readonly PartyIssuerKey[]): PartyIssuerKey[] {
  const seenKeys = new Set<string>();
  const seenIds = new Set<string>();
  for (const item of parties) {
    if (seenKeys.has(item.publicKey)) {
      throw new Malformed("issuer public key is registered to more than one party");
    }
    seenKeys.add(item.publicKey);
    const identity = `${item.partyId}\0${item.keyId ?? ""}`;
    if (seenIds.has(identity)) {
      throw new Malformed("party issuer key_id must be unique");
    }
    seenIds.add(identity);
  }
  return [...parties];
}

function partyIdOf(cert: Record<string, unknown>): string {
  const issuerId = cert.issuer_id;
  if (typeof issuerId !== "string" || !issuerId) {
    throw new Malformed("issuer_id must be a non-empty string");
  }
  const partyId = cert.issuer_party_id === undefined ? issuerId : cert.issuer_party_id;
  if (typeof partyId !== "string" || !partyId) {
    throw new Malformed("issuer_party_id must be a non-empty string");
  }
  if (partyId !== issuerId) {
    throw new IssuerPartyMismatch("issuer_party_id does not match issuer_id");
  }
  return partyId;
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
  readonly epochGrace: number;

  constructor(issuerId: string, publicKey: string, epoch: number, epochGrace = 0) {
    if (typeof issuerId !== "string" || !issuerId) {
      throw new Malformed("issuer_id must be a non-empty string");
    }
    if (typeof publicKey !== "string" || !publicKey) {
      throw new Malformed("issuer public key must be a non-empty string");
    }
    if (!Number.isInteger(epoch) || epoch < 0) {
      throw new Malformed("epoch must be a non-negative integer");
    }
    if (!Number.isInteger(epochGrace) || epochGrace < 0) {
      throw new Malformed("epoch_grace must be a non-negative integer");
    }
    this.issuerId = issuerId;
    this.publicKey = publicKeyB64u(loadPublicKey(publicKey));
    this.epoch = epoch;
    this.epochGrace = epochGrace;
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
    const certEpoch = query.cert.epoch;
    if (
      typeof certEpoch !== "number" ||
      !Number.isInteger(certEpoch) ||
      certEpoch > issuer.epoch ||
      certEpoch < issuer.epoch - issuer.epochGrace
    ) {
      throw new CapCertEpochMismatch(
        `CapCert epoch ${String(query.cert.epoch)} is outside the accepted anchor epoch window ` +
          `(${issuer.epoch - issuer.epochGrace}..${issuer.epoch})`,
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
