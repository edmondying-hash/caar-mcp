import { KeyObject } from "node:crypto";
import {
  Ed25519Signer,
  ES256Signer,
  generateEs256PrivateKey,
  generatePrivateKey,
  PartyIssuerKey,
  publicKeyB64u,
  RootKey,
  TenTrustBackend,
  TrustAnchorRegistry,
  signBytes,
  signDelegation,
  signRootRevocation,
  verifyDelegation,
  verifyRootRevocation,
  type Signer,
  type SyncSigner,
} from "caar-mcp";
import type { AdminWindow } from "../src/admin-window.js";
import type { AlertSink } from "../src/alert.js";
import type { ServiceConfig } from "../src/config.js";
import { DEFAULT_BAIT_PATHS, type DeceptionConfig } from "../src/deception.js";
import type { RootChain } from "../src/root-chain.js";
import { hashApiKey } from "../src/api-key.js";
import { asClassicalAlg, asClassicalKey, type PublishedKey } from "../src/keys.js";
import { createLogger, type Logger } from "../src/log.js";
import { buildRuntime, type Runtime } from "../src/runtime.js";
import { createServer } from "../src/server.js";
import { MemoryStore, type Store } from "../src/store.js";

export const PARTY_ID = "pty_test";
export const EPOCH = 1;
export const PEPPER = "test-pepper";
export const ADMIN_KEY = "admin-test-key-0123456789-abcdef";

export function publishKey(signer: Signer, revoked = false): PublishedKey {
  const pem = asClassicalKey(signer.publicKey()).export({ type: "spki", format: "pem" });
  if (typeof pem !== "string") {
    throw new Error("public key export failed");
  }
  return {
    keyId: signer.keyId,
    alg: asClassicalAlg(signer.alg),
    publicKey: signer.publicKeyB64u(),
    publicKeyPem: pem,
    epoch: EPOCH,
    revoked,
  };
}

export interface KeySet {
  ed: Ed25519Signer;
  p256: ES256Signer;
  retired: Ed25519Signer;
  /** Software root (tests only). Production keeps the root in KMS, disabled. */
  root: Ed25519Signer;
}

export function makeKeys(): KeySet {
  return {
    ed: new Ed25519Signer(generatePrivateKey(), "ed-1"),
    p256: new ES256Signer(generateEs256PrivateKey(), "p256-1"),
    retired: new Ed25519Signer(generatePrivateKey(), "ed-retired"),
    root: new Ed25519Signer(generatePrivateKey(), "root-test"),
  };
}

export function rootKeyOf(root: SyncSigner): RootKey {
  return new RootKey(root.keyId, root.publicKeyB64u(), root.alg);
}

/** Delegate `keys` (signer or bare published key) under `root`; revoke `revoke`. */
export function makeChain(
  root: SyncSigner,
  keys: Array<{ keyId: string; alg: string; publicKey: string }>,
  options: { now?: Date; lifetimeSeconds?: number; revoke?: Array<{ keyId: string; publicKey: string; alg: string }> } = {},
): RootChain {
  const now = options.now ?? new Date();
  const rootKey = rootKeyOf(root);
  const delegations = keys.map((key) =>
    verifyDelegation(
      signDelegation(root, {
        rootKeyId: root.keyId,
        partyId: PARTY_ID,
        epoch: EPOCH,
        keyId: key.keyId,
        alg: key.alg,
        publicKey: key.publicKey,
        notBefore: new Date(now.getTime() - 60_000),
        lifetimeSeconds: options.lifetimeSeconds ?? 30 * 86_400,
      }),
      rootKey,
    ),
  );
  const revocations = (options.revoke ?? []).map((key) =>
    verifyRootRevocation(
      signRootRevocation(root, {
        rootKeyId: root.keyId,
        partyId: PARTY_ID,
        keyId: key.keyId,
        publicKey: key.publicKey,
        alg: key.alg,
        reason: "retired",
        revokedAt: now,
      }),
      rootKey,
    ),
  );
  return {
    root: rootKey,
    softwareRoot: null,
    delegations,
    revocations,
    maxDelegationSeconds: 30 * 86_400,
    partyId: PARTY_ID,
    epoch: EPOCH,
  };
}

export const ALWAYS_OPEN: AdminWindow = { startSeconds: null, durationSeconds: 60, skewSeconds: 15, timeZone: "America/New_York" };

export function testDeception(overrides: Partial<DeceptionConfig> = {}): DeceptionConfig {
  return {
    decoyUrl: null,
    relayToken: null,
    timeoutMs: 2_000,
    baitPaths: new Set(DEFAULT_BAIT_PATHS),
    decoyAdminKeyHash: null,
    failureThreshold: 10,
    failureWindowMs: 600_000,
    flagMs: 3_600_000,
    maxTracked: 1_000,
    ...overrides,
  };
}

/** Records alerts in memory. */
export class MemoryAlerts implements AlertSink {
  readonly events: Array<{ event: string; fields: Record<string, unknown> }> = [];
  notify(event: string, fields: Record<string, unknown>): void {
    this.events.push({ event, fields });
  }
  async idle(): Promise<void> {}
  named(event: string): Array<Record<string, unknown>> {
    return this.events.filter((item) => item.event === event).map((item) => item.fields);
  }
}

export interface Fixture extends KeySet {
  alerts: AlertSink;
  runtime: Runtime;
  store: Store;
  logs: string[];
  url: string;
  close(): Promise<void>;
}

export async function startFixture(options: {
  demoTools?: boolean;
  ipWritePerWindow?: number;
  clientWritePerWindow?: number;
  activeKeyId?: string;
  store?: Store;
  keys?: KeySet;
  maxTtlSeconds?: number;
  allowPqSubjects?: boolean;
  /** Extra signing key (for example a KMS signer). Becomes active unless activeKeyId is set. */
  remote?: { signer: Signer; published: PublishedKey };
  logs?: string[];
  /** Replace the generated chain (root + delegations + revocations). */
  chain?: RootChain;
  delegationSeconds?: number;
  adminWindow?: AdminWindow;
  adminTotpSecret?: Buffer | null;
  deception?: Partial<DeceptionConfig>;
  alerts?: AlertSink;
  clock?: () => Date;
} = {}): Promise<Fixture> {
  const keySet = options.keys ?? makeKeys();
  const { ed, p256, retired, root } = keySet;
  const activeKeyId = options.activeKeyId ?? options.remote?.signer.keyId ?? "ed-1";
  const signers = new Map<string, Signer>();
  if (activeKeyId === "ed-1" || activeKeyId === "p256-1" || options.remote !== undefined) {
    signers.set("ed-1", ed);
    signers.set("p256-1", p256);
  }
  if (options.remote !== undefined) {
    signers.set(options.remote.signer.keyId, options.remote.signer);
  }
  if (!signers.has(activeKeyId)) {
    signers.set(activeKeyId, activeKeyId === "p256-1" ? p256 : ed);
  }
  const published = [
    publishKey(ed),
    publishKey(p256),
    publishKey(retired, true),
    ...(options.remote === undefined ? [] : [options.remote.published]),
  ].sort((a, b) =>
    a.keyId < b.keyId ? -1 : 1,
  );
  const store = options.store ?? new MemoryStore(86_400);
  const clock = options.clock ?? ((): Date => new Date());
  const chain =
    options.chain ??
    makeChain(
      root,
      [...[...signers.values()], retired].map((signer) => ({
        keyId: signer.keyId,
        alg: signer.alg,
        publicKey: signer.publicKeyB64u(),
      })),
      {
        now: clock(),
        lifetimeSeconds: options.delegationSeconds,
        revoke: [{ keyId: retired.keyId, publicKey: retired.publicKeyB64u(), alg: retired.alg }],
      },
    );
  const alerts = options.alerts ?? new MemoryAlerts();
  const logs: string[] = options.logs ?? [];
  const logger: Logger = createLogger((line) => {
    logs.push(line);
  });
  const config: ServiceConfig = {
    mode: options.demoTools ? "demo" : "production",
    partyId: PARTY_ID,
    epoch: EPOCH,
    keys: { activeKeyId, signers, published, ephemeral: false },
    adminKeyHash: hashApiKey(ADMIN_KEY, PEPPER),
    pepper: PEPPER,
    limits: {
      maxBodyBytes: 65_536,
      requestTimeoutMs: 5_000,
      ipReadPerWindow: 1_000,
      ipWritePerWindow: options.ipWritePerWindow ?? 1_000,
      clientWritePerWindow: options.clientWritePerWindow ?? 1_000,
      windowMs: 60_000,
      maxKeys: 1_000,
    },
    demoTools: options.demoTools === true,
    trustProxy: false,
    maxTtlSeconds: options.maxTtlSeconds ?? 86_400,
    allowPqSubjects: options.allowPqSubjects === true,
    notBeforeSkewSeconds: 60,
    revocationListCap: 100,
    storeKind: "memory",
    databaseUrl: null,
    allowLocalKeys: true,
    pgSsl: undefined,
    demoClientKeyHash: null,
    port: 0,
    chain,
    adminWindow: options.adminWindow ?? ALWAYS_OPEN,
    adminTotpSecret: options.adminTotpSecret ?? null,
    deception: testDeception(options.deception),
    alerts: { url: null, maxPerMinute: 10, timeoutMs: 1_000 },
  };
  const runtime = await buildRuntime(config, store, logger, { clock, alerts });
  const server = createServer(runtime);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve();
    });
  });
  const address = server.address();
  if (address === null || typeof address === "string") {
    throw new Error("test server did not bind a port");
  }
  return {
    ed,
    p256,
    retired,
    root,
    alerts,
    runtime,
    store,
    logs,
    url: `http://127.0.0.1:${address.port}`,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

export async function adminCreateClient(
  url: string,
  clientId: string,
  policy: Record<string, unknown>,
): Promise<string> {
  const response = await fetch(`${url}/v1/admin/clients`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${ADMIN_KEY}`,
    },
    body: JSON.stringify({ client_id: clientId, policy }),
  });
  const body = (await response.json()) as { ok?: boolean; api_key?: string; error?: string };
  if (response.status !== 201 || typeof body.api_key !== "string") {
    throw new Error(`admin create failed: ${response.status} ${JSON.stringify(body)}`);
  }
  return body.api_key;
}

export const CALLER_POLICY = {
  rules: [
    {
      subject_id: "adapter-1",
      subject_public_keys: [] as string[],
      roles: ["caller"],
      scopes: ["trade.read"],
      tools: ["book.top"],
      max_ttl_seconds: 900,
      require_tool_digests: false,
    },
  ],
};

export function callerPolicy(subject: KeyObject): Record<string, unknown> {
  return {
    rules: [
      {
        ...CALLER_POLICY.rules[0],
        subject_public_keys: [publicKeyB64u(subject)],
      },
    ],
  };
}

export interface IssueResult {
  status: number;
  json: {
    ok?: boolean;
    error?: string;
    message?: string;
    capcert?: { cert_id: string; issuer_key_id?: string; signature: string };
    request_id?: string;
  };
}

export async function postIssue(
  url: string,
  apiKey: string,
  subject: KeyObject | SyncSigner,
  fields: Record<string, unknown>,
  options: { idempotencyKey?: string; pop?: boolean; publicKey?: string } = {},
): Promise<IssueResult> {
  const payload = {
    subject_id: "adapter-1",
    role: "caller",
    allowed_scopes: ["trade.read"],
    allowed_tools: ["book.top"],
    ttl_seconds: 300,
    ...fields,
    subject_public_key:
      options.publicKey ?? (subject instanceof KeyObject ? publicKeyB64u(subject) : publicKeyB64u(subject.publicKey())),
  };
  const raw = Buffer.from(JSON.stringify(payload));
  const headers: Record<string, string> = {
    "content-type": "application/json",
    authorization: `Bearer ${apiKey}`,
  };
  if (options.pop !== false) {
    headers["x-caar-pop"] =
      subject instanceof KeyObject ? signBytes(subject, raw) : Buffer.from(subject.signSync(raw)).toString("base64url");
  }
  if (options.idempotencyKey !== undefined) {
    headers["idempotency-key"] = options.idempotencyKey;
  }
  const response = await fetch(`${url}/v1/capcerts`, { method: "POST", headers, body: raw });
  return { status: response.status, json: (await response.json()) as IssueResult["json"] };
}

/** A TEN registry pinned directly to issuing keys (no root), for unit tests. */
export function registryFromPublished(partyId: string, published: readonly PublishedKey[]): TrustAnchorRegistry {
  const parties = published.map(
    (key) => new PartyIssuerKey(partyId, key.publicKey, key.epoch, { alg: key.alg, keyId: key.keyId, revoked: key.revoked }),
  );
  return new TrustAnchorRegistry([new TenTrustBackend(null, { parties })]);
}

/** Production env for a test root: pinned root, delegations, and a TOTP secret. */
export function rootEnv(
  keys: Array<{ keyId: string; alg: string; publicKey: string }>,
  options: { root?: SyncSigner; partyId?: string; epoch?: number; lifetimeSeconds?: number; now?: Date } = {},
): Record<string, string> {
  const root = options.root ?? new Ed25519Signer(generatePrivateKey(), "root-test");
  const now = options.now ?? new Date();
  const delegations = keys.map((key) =>
    signDelegation(root, {
      rootKeyId: root.keyId,
      partyId: options.partyId ?? "pty_caar",
      epoch: options.epoch ?? 1,
      keyId: key.keyId,
      alg: key.alg,
      publicKey: key.publicKey,
      notBefore: new Date(now.getTime() - 60_000),
      lifetimeSeconds: options.lifetimeSeconds ?? 30 * 86_400,
    }),
  );
  return {
    CAAR_ISSUER_ROOT: JSON.stringify(rootKeyOf(root).toJson()),
    CAAR_ISSUER_DELEGATIONS: JSON.stringify(delegations),
    CAAR_ISSUER_ADMIN_TOTP_SECRET: TEST_TOTP_SECRET,
    ...EXAMPLE_WINDOW_ENV,
  };
}

/** Arbitrary example admin window, unrelated to any deployment. */
export const EXAMPLE_WINDOW_ENV = {
  CAAR_ISSUER_ADMIN_WINDOW: "08:40",
  CAAR_ISSUER_ADMIN_WINDOW_TZ: "Europe/Berlin",
  CAAR_ISSUER_ADMIN_WINDOW_SECONDS: "90",
  CAAR_ISSUER_ADMIN_WINDOW_SKEW_SECONDS: "20",
};

/** RFC 6238 test secret ("12345678901234567890"), base32. */
export const TEST_TOTP_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
