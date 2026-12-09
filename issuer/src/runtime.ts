import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  TrustAnchorRegistry,
  verifyDelegation,
  verifyRootRevocation,
  type Signer,
  type VerifiedDelegation,
  type VerifiedRootRevocation,
} from "caar-mcp";
import { windowRemainingSeconds, type AdminWindow } from "./admin-window.js";
import { WebhookAlerter, type AlertSink } from "./alert.js";
import type { ServiceConfig } from "./config.js";
import { SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import { FailureTracker, type DeceptionConfig } from "./deception.js";
import { createDemoState, type DemoState } from "./demo.js";
import { ConfigError, HttpError } from "./http-error.js";
import type { Logger } from "./log.js";
import type { ClientPolicy } from "./policy.js";
import { describeIssuerKeys, verifyRemoteSigners, type PublishedKey } from "./keys.js";
import { measureSampleHop, type IssuerPreview } from "./preview.js";
import {
  LiveTenBackend,
  backendFromChain,
  currentDelegation,
  dedupeRevocations,
  isRevoked,
  requireDelegatedSigners,
  signSoftwareDelegations,
  type RootChain,
} from "./root-chain.js";
import type { ClientRecord, Store } from "./store.js";
import { TotpVerifier } from "./totp.js";
import { buildTrustDocument, type TrustDocument } from "./trust.js";

const SOFTWARE_RENEW_BEFORE_MS = 86_400_000;
const EXPIRY_WARN_MS = 7 * 86_400_000;
const MAX_ADMIN_SESSIONS = 8;

export interface Runtime {
  mode: "production" | "demo";
  partyId: string;
  epoch: number;
  activeKeyId: string;
  signers: ReadonlyMap<string, Signer>;
  publishedKeys: readonly PublishedKey[];
  /** Stable registry; its backend follows the current trust document. */
  registry: TrustAnchorRegistry;
  trustDocument: TrustDocument;
  chain: RootChain;
  adminKeyHash: Buffer;
  pepper: string;
  limits: ServiceConfig["limits"];
  trustProxy: boolean;
  maxTtlSeconds: number;
  /** `CAAR_ISSUER_ALLOW_PQ_SUBJECTS`: accept ML-DSA-65, the hybrid and SLH-DSA-SHA2-128s subjects. */
  allowPqSubjects: boolean;
  notBeforeSkewSeconds: number;
  revocationListCap: number;
  serviceVersion: string;
  preview: IssuerPreview;
  store: Store;
  logger: Logger;
  demo: DemoState | null;
  adminWindow: AdminWindow;
  totp: TotpVerifier | null;
  deception: DeceptionConfig;
  failures: FailureTracker;
  alerts: AlertSink;
  clock: () => Date;
  policyView(client: ClientRecord): ClientPolicy;
  /** Active signer and its delegation at `now`, or a 503 (and an alert). */
  issuingKey(now: Date): Promise<{ signer: Signer; delegation: VerifiedDelegation }>;
  /** Current trust document, rebuilt when a published delegation has expired. */
  currentTrust(): Promise<TrustDocument>;
  applyRootRevocation(revocation: VerifiedRootRevocation): Promise<void>;
  openAdminSession(now: Date): { token: string; expiresAt: Date };
  adminSessionValid(token: string, now: Date): boolean;
}

export interface RuntimeOptions {
  clock?: () => Date;
  alerts?: AlertSink;
}

export async function buildRuntime(
  config: ServiceConfig,
  store: Store,
  logger: Logger,
  options: RuntimeOptions = {},
): Promise<Runtime> {
  const clock = options.clock ?? ((): Date => new Date());
  // KMS keys are checked against their pins before anything is signed.
  const remote = await verifyRemoteSigners(config.keys);
  if (remote > 0) {
    logger.info("issuer_kms_verified", {
      keys: describeIssuerKeys(config.keys).filter((key) => key.kms_key !== undefined),
    });
  }
  const chain: RootChain = { ...config.chain, delegations: [...config.chain.delegations] };
  // Break-glass revocations accepted earlier are re-verified and applied.
  const stored = await store.rootRevocations(1_000);
  const restored = stored.map((doc) => {
    try {
      return verifyRootRevocation(doc, chain.root, { partyId: chain.partyId });
    } catch {
      throw new ConfigError("a stored root revocation no longer verifies under CAAR_ISSUER_ROOT");
    }
  });
  chain.revocations = dedupeRevocations([...chain.revocations, ...restored]);
  const startedAt = clock();
  requireDelegatedSigners(chain, config.keys, startedAt);

  const alerts =
    options.alerts ??
    new WebhookAlerter({
      url: config.alerts.url,
      maxPerMinute: config.alerts.maxPerMinute,
      timeoutMs: config.alerts.timeoutMs,
      service: SERVICE_NAME,
      logger,
    });

  const heldSigners = (): Map<string, Signer> =>
    new Map(
      [...config.keys.signers].filter(([keyId, signer]) => !isRevoked(chain, keyId, signer.publicKeyB64u())),
    );

  // Software (demo) roots renew a delegation when it is this close to its end.
  const renewBefore = Math.min(SOFTWARE_RENEW_BEFORE_MS, (chain.maxDelegationSeconds * 1000) / 4);
  const activeKeyId = config.keys.activeKeyId;

  /** Renew (software root), drop expired delegations, and say when to look again. */
  function maintain(now: Date): number {
    if (chain.softwareRoot !== null) {
      const due = [...config.keys.signers.values()].some((signer) => {
        const current = currentDelegation(chain, signer, now);
        return current === null || current.notAfter.getTime() - now.getTime() <= renewBefore;
      });
      if (due) {
        const fresh = signSoftwareDelegations(chain.softwareRoot, config.keys, {
          partyId: chain.partyId,
          epoch: chain.epoch,
          now,
          maxDelegationSeconds: chain.maxDelegationSeconds,
        });
        chain.delegations.push(...fresh.map((doc) => verifyDelegation(doc, chain.root)));
        logger.info("software_root_renewed", { delegations: fresh.length });
      }
    }
    const live = chain.delegations.filter((item) => item.notAfter.getTime() > now.getTime());
    if (live.length > 0 && live.length !== chain.delegations.length) {
      chain.delegations = live;
    }
    let next = Number.POSITIVE_INFINITY;
    for (const item of chain.delegations) {
      for (const at of [item.notBefore.getTime(), item.notAfter.getTime()]) {
        if (at > now.getTime()) {
          next = Math.min(next, at);
        }
      }
      if (chain.softwareRoot !== null) {
        next = Math.min(next, Math.max(now.getTime() + 1_000, item.notAfter.getTime() - renewBefore));
      }
    }
    return next;
  }

  let refreshAt = maintain(startedAt);
  let chainVersion = 0;
  const live = new LiveTenBackend(backendFromChain(chain, activeKeyId, startedAt), () => refreshIfDue());
  const registry = new TrustAnchorRegistry([live]);

  function refresh(now: Date): void {
    refreshAt = maintain(now);
    chainVersion += 1;
    try {
      live.current = backendFromChain(chain, activeKeyId, now);
    } catch (err) {
      // No live delegation for the active key: keep the last backend (its
      // windows already reject new certificates) and alert.
      logger.error("trust_refresh_failed", { reason: err instanceof Error ? err.message : "error" });
      alerts.notify("delegation_expired", { key_id: activeKeyId, action: "run the root ceremony" });
      refreshAt = Math.min(refreshAt, now.getTime() + 60_000);
    }
  }

  function refreshIfDue(): void {
    const now = clock();
    if (now.getTime() >= refreshAt) {
      refresh(now);
    }
  }

  let trustDocument = await buildTrustDocument({ chain, activeKeyId, signers: heldSigners(), now: startedAt });
  let trustVersion = chainVersion;
  let rebuilding: Promise<TrustDocument> | null = null;

  async function currentTrust(): Promise<TrustDocument> {
    refreshIfDue();
    if (trustVersion === chainVersion) {
      return trustDocument;
    }
    if (rebuilding === null) {
      const version = chainVersion;
      rebuilding = buildTrustDocument({ chain, activeKeyId, signers: heldSigners(), now: clock() })
        .then((doc) => {
          trustDocument = doc;
          trustVersion = version;
          runtime.trustDocument = doc;
          return doc;
        })
        .catch((err: unknown) => {
          // Keep serving the last document; verifiers see its windows lapse.
          // Loud, because a revocation may be missing from what is served.
          const reason = err instanceof Error ? err.message : "error";
          logger.error("trust_rebuild_failed", { reason });
          alerts.notify("trust_rebuild_failed", { reason, action: "the served trust document is stale" });
          trustVersion = version;
          return trustDocument;
        })
        .finally(() => {
          rebuilding = null;
        });
    }
    return rebuilding;
  }

  let lastExpiryWarning = 0;
  async function issuingKey(now: Date): Promise<{ signer: Signer; delegation: VerifiedDelegation }> {
    refreshIfDue();
    const signer = config.keys.signers.get(activeKeyId);
    if (signer === undefined) {
      throw new HttpError(503, "unavailable", "active issuer key is not loaded");
    }
    if (isRevoked(chain, signer.keyId, signer.publicKeyB64u())) {
      alerts.notify("issuing_key_revoked", { key_id: signer.keyId });
      throw new HttpError(503, "unavailable", "issuer signing key is unavailable");
    }
    const delegation = currentDelegation(chain, signer, now);
    if (delegation === null) {
      logger.error("delegation_expired", { key_id: signer.keyId });
      alerts.notify("delegation_expired", { key_id: signer.keyId, action: "run the root ceremony" });
      throw new HttpError(503, "unavailable", "issuer signing key is unavailable");
    }
    const left = delegation.notAfter.getTime() - now.getTime();
    if (chain.softwareRoot === null && left < EXPIRY_WARN_MS && now.getTime() - lastExpiryWarning > 12 * 3_600_000) {
      lastExpiryWarning = now.getTime();
      alerts.notify("delegation_expiring", {
        key_id: signer.keyId,
        not_after: delegation.notAfter.toISOString(),
        hours_left: Math.floor(left / 3_600_000),
      });
    }
    return { signer, delegation };
  }

  async function applyRootRevocation(revocation: VerifiedRootRevocation): Promise<void> {
    chain.revocations = dedupeRevocations([...chain.revocations, revocation]);
    refresh(clock());
    await currentTrust();
  }

  const sessions = new Map<string, number>();
  function sessionHash(token: string): Buffer {
    return createHash("sha256").update(token).digest();
  }
  function openAdminSession(now: Date): { token: string; expiresAt: Date } {
    const remaining = windowRemainingSeconds(config.adminWindow, now);
    const lifetime = Math.min(Number.isFinite(remaining) ? remaining : 300, 300) * 1000;
    const token = `cas_${randomBytes(24).toString("base64url")}`;
    for (const [key, expiry] of sessions) {
      if (expiry <= now.getTime()) {
        sessions.delete(key);
      }
    }
    while (sessions.size >= MAX_ADMIN_SESSIONS) {
      sessions.delete(sessions.keys().next().value as string);
    }
    const expiresAt = now.getTime() + lifetime;
    sessions.set(sessionHash(token).toString("hex"), expiresAt);
    return { token, expiresAt: new Date(expiresAt) };
  }
  function adminSessionValid(token: string, now: Date): boolean {
    if (!/^cas_[A-Za-z0-9_-]{32}$/.test(token)) {
      return false;
    }
    const wanted = sessionHash(token);
    for (const [key, expiry] of sessions) {
      if (timingSafeEqual(Buffer.from(key, "hex"), wanted)) {
        return expiry > now.getTime();
      }
    }
    return false;
  }

  const active = config.keys.signers.get(config.keys.activeKeyId);
  if (active === undefined) {
    throw new Error("active issuer key is not loaded");
  }
  const preview = await measureSampleHop({
    partyId: config.partyId,
    epoch: config.epoch,
    issuer: active,
    anchor: registry,
  });
  const demo = config.demoTools
    ? await createDemoState({
        partyId: config.partyId,
        epoch: config.epoch,
        issuer: active,
        anchor: registry,
      })
    : null;
  const runtime: Runtime = {
    mode: config.mode,
    partyId: config.partyId,
    epoch: config.epoch,
    activeKeyId: config.keys.activeKeyId,
    signers: config.keys.signers,
    publishedKeys: config.keys.published,
    registry,
    trustDocument,
    chain,
    adminKeyHash: config.adminKeyHash,
    pepper: config.pepper,
    limits: config.limits,
    trustProxy: config.trustProxy,
    maxTtlSeconds: config.maxTtlSeconds,
    allowPqSubjects: config.allowPqSubjects,
    notBeforeSkewSeconds: config.notBeforeSkewSeconds,
    revocationListCap: config.revocationListCap,
    serviceVersion: SERVICE_VERSION,
    preview,
    store,
    logger,
    demo,
    adminWindow: config.adminWindow,
    totp: config.adminTotpSecret === null ? null : new TotpVerifier(config.adminTotpSecret),
    deception: config.deception,
    failures: new FailureTracker(
      config.deception.failureThreshold,
      config.deception.failureWindowMs,
      config.deception.flagMs,
      config.deception.maxTracked,
    ),
    alerts,
    clock,
    policyView(client) {
      return client.policy;
    },
    issuingKey,
    currentTrust,
    applyRootRevocation,
    openAdminSession,
    adminSessionValid,
  };
  return runtime;
}
