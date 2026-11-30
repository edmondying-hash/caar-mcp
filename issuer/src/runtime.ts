import type { SyncSigner, TrustAnchorRegistry } from "caar-mcp";
import type { ServiceConfig } from "./config.js";
import { SERVICE_VERSION } from "./config.js";
import { createDemoState, type DemoState } from "./demo.js";
import type { Logger } from "./log.js";
import type { ClientPolicy } from "./policy.js";
import type { PublishedKey } from "./keys.js";
import type { ClientRecord, Store } from "./store.js";
import { buildTrustDocument, registryFromPublished, type TrustDocument } from "./trust.js";

export interface Runtime {
  mode: "production" | "demo";
  partyId: string;
  epoch: number;
  activeKeyId: string;
  signers: ReadonlyMap<string, SyncSigner>;
  publishedKeys: readonly PublishedKey[];
  registry: TrustAnchorRegistry;
  trustDocument: TrustDocument;
  adminKeyHash: Buffer;
  pepper: string;
  limits: ServiceConfig["limits"];
  trustProxy: boolean;
  maxTtlSeconds: number;
  notBeforeSkewSeconds: number;
  revocationListCap: number;
  serviceVersion: string;
  store: Store;
  logger: Logger;
  demo: DemoState | null;
  policyView(client: ClientRecord): ClientPolicy;
}

export async function buildRuntime(config: ServiceConfig, store: Store, logger: Logger): Promise<Runtime> {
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
  const demo = config.demoTools
    ? await createDemoState({
        partyId: config.partyId,
        epoch: config.epoch,
        issuer: active,
        anchor: registry,
        maxTtlSeconds: config.maxTtlSeconds,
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
    notBeforeSkewSeconds: config.notBeforeSkewSeconds,
    revocationListCap: config.revocationListCap,
    serviceVersion: SERVICE_VERSION,
    store,
    logger,
    demo,
    policyView(client) {
      return client.policy;
    },
  };
}
