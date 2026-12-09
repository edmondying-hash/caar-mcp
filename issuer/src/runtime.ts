import type { Signer, TrustAnchorRegistry } from "caar-mcp";
import type { ServiceConfig } from "./config.js";
import { SERVICE_VERSION } from "./config.js";
import { createDemoState, type DemoState } from "./demo.js";
import type { Logger } from "./log.js";
import type { ClientPolicy } from "./policy.js";
import { describeIssuerKeys, verifyRemoteSigners, type PublishedKey } from "./keys.js";
import { measureSampleHop, type IssuerPreview } from "./preview.js";
import type { ClientRecord, Store } from "./store.js";
import { buildTrustDocument, registryFromPublished, type TrustDocument } from "./trust.js";

export interface Runtime {
  mode: "production" | "demo";
  partyId: string;
  epoch: number;
  activeKeyId: string;
  signers: ReadonlyMap<string, Signer>;
  publishedKeys: readonly PublishedKey[];
  registry: TrustAnchorRegistry;
  trustDocument: TrustDocument;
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
  policyView(client: ClientRecord): ClientPolicy;
}

export async function buildRuntime(config: ServiceConfig, store: Store, logger: Logger): Promise<Runtime> {
  // KMS keys are checked against their pins before anything is signed.
  const remote = await verifyRemoteSigners(config.keys);
  if (remote > 0) {
    logger.info("issuer_kms_verified", {
      keys: describeIssuerKeys(config.keys).filter((key) => key.kms_key !== undefined),
    });
  }
  const registry = registryFromPublished(config.partyId, config.keys.published);
  const trustDocument = await buildTrustDocument({
    partyId: config.partyId,
    epoch: config.epoch,
    activeKeyId: config.keys.activeKeyId,
    published: config.keys.published,
    signers: config.keys.signers,
  });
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
  return {
    mode: config.mode,
    partyId: config.partyId,
    epoch: config.epoch,
    activeKeyId: config.keys.activeKeyId,
    signers: config.keys.signers,
    publishedKeys: config.keys.published,
    registry,
    trustDocument,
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
    policyView(client) {
      return client.policy;
    },
  };
}
