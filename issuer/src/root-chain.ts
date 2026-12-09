/**
 * Two-tier issuer keys on the service side.
 *
 * The root key is offline (AWS KMS, disabled by default, MFA-only; or a
 * software root in demo mode). This process never holds it. It holds only
 * issuing keys, and each one needs a root-signed delegation
 * (`caar.issuing-delegation/v1`) that matches its key id, alg, public key,
 * party, and epoch and is valid now. Without one the process does not start.
 *
 * Configuration (none of it is secret):
 *
 * - `CAAR_ISSUER_ROOT`: `{"key_id","alg","public_key"}`, the pinned root.
 * - `CAAR_ISSUER_DELEGATIONS` or `CAAR_ISSUER_DELEGATIONS_FILE`: a JSON list
 *   of signed delegations (`{"delegations":[...]}` also accepted).
 * - `CAAR_ISSUER_ROOT_REVOCATIONS`: optional JSON list of root-signed revocations.
 *   Break-glass revocations posted to `/v1/root/revocations` are stored and
 *   merged at startup.
 * - `CAAR_ISSUER_MAX_DELEGATION_DAYS`: lifetime cap, default 30, at most 90.
 */

import fs from "node:fs";
import {
  TRUST_DOCUMENT_VERSION,
  formatTime,
  type TrustDocumentV1,
  DEFAULT_MAX_DELEGATION_SECONDS,
  Ed25519Signer,
  HARD_MAX_DELEGATION_SECONDS,
  RootKey,
  TenTrustBackend,
  generatePqSigner,
  revocationCovers,
  rootedTenBackend,
  signDelegation,
  verifyDelegation,
  verifyRootRevocation,
  type IssuingDelegation,
  type RootRevocation,
  type Signer,
  type SyncSigner,
  type TrustAnchorBackend,
  type TrustQuery,
  type VerifiedDelegation,
  type VerifiedRootRevocation,
} from "caar-mcp";
import { ConfigError } from "./http-error.js";
import type { IssuerAlg, LoadedIssuerKeys } from "./keys.js";

const MAX_JSON = 256 * 1024;

export interface RootChain {
  root: RootKey;
  /** In-memory software root (demo only). Production never holds the root. */
  softwareRoot: SyncSigner | null;
  delegations: VerifiedDelegation[];
  revocations: VerifiedRootRevocation[];
  maxDelegationSeconds: number;
  partyId: string;
  epoch: number;
}

function readJson(env: NodeJS.ProcessEnv, name: string, fileName: string | null): unknown | undefined {
  const inline = env[name];
  const file = fileName === null ? undefined : env[fileName];
  if (inline !== undefined && inline !== "" && file !== undefined && file !== "") {
    throw new ConfigError(`set ${name} or ${fileName}, not both`);
  }
  let text: string | undefined;
  if (inline !== undefined && inline !== "") {
    text = inline;
  } else if (file !== undefined && file !== "") {
    try {
      const stat = fs.statSync(file);
      if (stat.size > MAX_JSON) {
        throw new ConfigError(`${fileName} is too large`);
      }
      text = fs.readFileSync(file, "utf8");
    } catch (err) {
      if (err instanceof ConfigError) {
        throw err;
      }
      throw new ConfigError(`${fileName} could not be read`);
    }
  }
  if (text === undefined) {
    return undefined;
  }
  if (text.length > MAX_JSON) {
    throw new ConfigError(`${name} is too large`);
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new ConfigError(`${name} is not valid JSON`);
  }
}

function asList(value: unknown, field: string, what: string): unknown[] {
  if (Array.isArray(value)) {
    return value;
  }
  if (typeof value === "object" && value !== null && Array.isArray((value as Record<string, unknown>)[field])) {
    return (value as Record<string, unknown[]>)[field]!;
  }
  throw new ConfigError(`${what} must be a JSON list`);
}

export function maxDelegationSecondsFromEnv(env: NodeJS.ProcessEnv): number {
  const raw = env.CAAR_ISSUER_MAX_DELEGATION_DAYS;
  if (raw === undefined || raw === "") {
    return DEFAULT_MAX_DELEGATION_SECONDS;
  }
  if (!/^[0-9]+$/.test(raw)) {
    throw new ConfigError("CAAR_ISSUER_MAX_DELEGATION_DAYS must be an integer");
  }
  const seconds = Number(raw) * 86_400;
  if (seconds < 86_400 || seconds > HARD_MAX_DELEGATION_SECONDS) {
    throw new ConfigError("CAAR_ISSUER_MAX_DELEGATION_DAYS must be 1-90");
  }
  return seconds;
}

function softwareRootSigner(alg: IssuerAlg): SyncSigner {
  if (alg === "ML-DSA-65" || alg === "ML-DSA-65-Ed25519") {
    return generatePqSigner(alg, "demo-root");
  }
  return new Ed25519Signer(null, "demo-root");
}

/** Sign delegations for every signing key with the in-memory software root. */
export function signSoftwareDelegations(
  root: SyncSigner,
  keys: LoadedIssuerKeys,
  options: { partyId: string; epoch: number; now: Date; maxDelegationSeconds: number },
): IssuingDelegation[] {
  const out: IssuingDelegation[] = [];
  for (const [keyId, signer] of [...keys.signers.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
    out.push(
      signDelegation(root, {
        rootKeyId: root.keyId,
        partyId: options.partyId,
        epoch: options.epoch,
        keyId,
        alg: signer.alg,
        publicKey: signer.publicKeyB64u(),
        notBefore: options.now,
        lifetimeSeconds: options.maxDelegationSeconds,
        maxLifetimeSeconds: options.maxDelegationSeconds,
      }),
    );
  }
  return out;
}

/**
 * Load the pinned root, delegations and revocations. Production needs all of
 * the root and delegation settings. Demo mode without `CAAR_ISSUER_ROOT`
 * mints a software root in memory (same alg as the demo issuer key, so the
 * PQ preview runs a PQ root) and delegates every signing key.
 */
export function loadRootChain(
  env: NodeJS.ProcessEnv,
  options: { mode: "production" | "demo"; partyId: string; epoch: number; keys: LoadedIssuerKeys; now: Date },
): RootChain {
  const maxDelegationSeconds = maxDelegationSecondsFromEnv(env);
  const rootJson = readJson(env, "CAAR_ISSUER_ROOT", null);
  let root: RootKey;
  let softwareRoot: SyncSigner | null = null;
  let delegationDocs: unknown[];
  if (rootJson === undefined) {
    if (options.mode !== "demo") {
      throw new ConfigError("production mode requires CAAR_ISSUER_ROOT (the pinned root public key)");
    }
    const active = options.keys.signers.get(options.keys.activeKeyId);
    softwareRoot = softwareRootSigner((active?.alg ?? "EdDSA") as IssuerAlg);
    root = new RootKey(softwareRoot.keyId, softwareRoot.publicKeyB64u(), softwareRoot.alg);
    delegationDocs = signSoftwareDelegations(softwareRoot, options.keys, {
      partyId: options.partyId,
      epoch: options.epoch,
      now: options.now,
      maxDelegationSeconds,
    });
  } else {
    try {
      root = RootKey.fromJson(rootJson);
    } catch {
      throw new ConfigError("CAAR_ISSUER_ROOT must be {key_id, alg, public_key} with a supported alg");
    }
    const raw = readJson(env, "CAAR_ISSUER_DELEGATIONS", "CAAR_ISSUER_DELEGATIONS_FILE");
    if (raw === undefined) {
      throw new ConfigError("CAAR_ISSUER_ROOT requires CAAR_ISSUER_DELEGATIONS or CAAR_ISSUER_DELEGATIONS_FILE");
    }
    delegationDocs = asList(raw, "delegations", "CAAR_ISSUER_DELEGATIONS");
  }
  if (delegationDocs.length === 0 || delegationDocs.length > 64) {
    throw new ConfigError("CAAR_ISSUER_DELEGATIONS needs 1-64 delegations");
  }
  const delegations = delegationDocs.map((doc, index) => {
    try {
      return verifyDelegation(doc, root, {
        maxLifetimeSeconds: maxDelegationSeconds,
        partyId: options.partyId,
        epoch: options.epoch,
      });
    } catch (err) {
      const reason = err instanceof Error ? err.message : "invalid";
      throw new ConfigError(`delegation ${index} was rejected: ${reason}`);
    }
  });
  const revocationsRaw = readJson(env, "CAAR_ISSUER_ROOT_REVOCATIONS", null);
  const revocationDocs = revocationsRaw === undefined ? [] : asList(revocationsRaw, "revocations", "CAAR_ISSUER_ROOT_REVOCATIONS");
  const revocations = revocationDocs.map((doc, index) => {
    try {
      return verifyRootRevocation(doc, root, { partyId: options.partyId });
    } catch (err) {
      const reason = err instanceof Error ? err.message : "invalid";
      throw new ConfigError(`root revocation ${index} was rejected: ${reason}`);
    }
  });
  return {
    root,
    softwareRoot,
    delegations,
    revocations: dedupeRevocations(revocations),
    maxDelegationSeconds,
    partyId: options.partyId,
    epoch: options.epoch,
  };
}

export function dedupeRevocations(list: VerifiedRootRevocation[]): VerifiedRootRevocation[] {
  const seen = new Set<string>();
  const out: VerifiedRootRevocation[] = [];
  for (const item of list) {
    if (!seen.has(item.revocationId)) {
      seen.add(item.revocationId);
      out.push(item);
    }
  }
  return out;
}

export function isRevoked(chain: RootChain, keyId: string, publicKey: string): boolean {
  return chain.revocations.some((rev) => revocationCovers(rev, keyId, publicKey));
}

/** The delegation for `signer` valid at `now` with the latest end, or null. */
export function currentDelegation(chain: RootChain, signer: Signer, now: Date): VerifiedDelegation | null {
  const publicKey = signer.publicKeyB64u();
  let best: VerifiedDelegation | null = null;
  for (const item of chain.delegations) {
    if (item.keyId !== signer.keyId || item.publicKey !== publicKey || item.alg !== signer.alg) {
      continue;
    }
    if (now.getTime() < item.notBefore.getTime() || now.getTime() >= item.notAfter.getTime()) {
      continue;
    }
    if (best === null || item.notAfter.getTime() > best.notAfter.getTime()) {
      best = item;
    }
  }
  return best;
}

/**
 * Startup check: every signing key has a valid, unexpired, unrevoked
 * delegation that matches it. Throws `ConfigError` otherwise.
 */
export function requireDelegatedSigners(chain: RootChain, keys: LoadedIssuerKeys, now: Date): Map<string, VerifiedDelegation> {
  const out = new Map<string, VerifiedDelegation>();
  for (const [keyId, signer] of keys.signers) {
    if (isRevoked(chain, keyId, signer.publicKeyB64u())) {
      throw new ConfigError(`issuing key '${keyId}' is revoked by the root; remove it from CAAR_ISSUER_KEYS`);
    }
    const delegation = currentDelegation(chain, signer, now);
    if (delegation === null) {
      const named = chain.delegations.filter((item) => item.keyId === keyId);
      const why =
        named.length === 0
          ? "has no root delegation"
          : named.some((item) => item.publicKey !== signer.publicKeyB64u() || item.alg !== signer.alg)
            ? "has a delegation for a different public key or alg"
            : "has no delegation valid now (expired or not yet valid)";
      throw new ConfigError(`issuing key '${keyId}' ${why}; run the root ceremony`);
    }
    out.set(keyId, delegation);
  }
  return out;
}

/** Delegations worth publishing at `now`: not yet expired. */
export function publishableDelegations(chain: RootChain, now: Date): IssuingDelegation[] {
  return chain.delegations
    .filter((item) => item.notAfter.getTime() > now.getTime())
    .sort((a, b) =>
      a.keyId === b.keyId ? a.notBefore.getTime() - b.notBefore.getTime() : a.keyId < b.keyId ? -1 : 1,
    )
    .map((item) => item.document);
}

export function publishableRevocations(chain: RootChain): RootRevocation[] {
  return chain.revocations.map((item) => item.document);
}

/**
 * Stable registry backend whose key set follows the chain. `beforeUse` lets
 * the runtime refresh it (renewal, expiry, revocation) before each check.
 */
export class LiveTenBackend implements TrustAnchorBackend {
  readonly anchorId = "ten";
  current: TenTrustBackend;

  constructor(
    initial: TenTrustBackend,
    private readonly beforeUse: (() => void) | null = null,
  ) {
    this.current = initial;
  }

  issuerKeys(): ReadonlySet<string> {
    this.beforeUse?.();
    return this.current.issuerKeys();
  }

  trust(query: TrustQuery) {
    this.beforeUse?.();
    return this.current.trust(query);
  }
}

/** The trust document body without `signatures` (what issuing keys sign). */
export function unsignedTrustBody(chain: RootChain, activeKeyId: string, now: Date): Omit<TrustDocumentV1, "signatures"> {
  const delegations = publishableDelegations(chain, now);
  if (!delegations.some((item) => item.key_id === activeKeyId)) {
    throw new ConfigError("active issuer key has no published delegation");
  }
  return {
    v: TRUST_DOCUMENT_VERSION,
    party_id: chain.partyId,
    epoch: chain.epoch,
    issued_at: formatTime(new Date(Math.floor(now.getTime() / 1000) * 1000)),
    root: chain.root.toJson(),
    active_key_id: activeKeyId,
    delegations,
    revocations: publishableRevocations(chain),
  };
}

/** Local TEN backend built from the chain through the same verifier TEN runs. */
export function backendFromChain(chain: RootChain, activeKeyId: string, now: Date): TenTrustBackend {
  return rootedTenBackend({ ...unsignedTrustBody(chain, activeKeyId, now), signatures: [] }, chain.root, {
    now,
    maxLifetimeSeconds: chain.maxDelegationSeconds,
    partyId: chain.partyId,
  });
}
