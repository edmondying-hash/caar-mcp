import { KeyObject } from "node:crypto";
import {
  Ed25519Signer,
  ES256Signer,
  generateEs256PrivateKey,
  generatePrivateKey,
  publicKeyB64u,
  signBytes,
  type Signer,
  type SyncSigner,
} from "caar-mcp";
import type { ServiceConfig } from "../src/config.js";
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
}

export function makeKeys(): KeySet {
  return {
    ed: new Ed25519Signer(generatePrivateKey(), "ed-1"),
    p256: new ES256Signer(generateEs256PrivateKey(), "p256-1"),
    retired: new Ed25519Signer(generatePrivateKey(), "ed-retired"),
  };
}

export interface Fixture extends KeySet {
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
} = {}): Promise<Fixture> {
  const { ed, p256, retired } = options.keys ?? makeKeys();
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
  };
  const runtime = await buildRuntime(config, store, logger);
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
