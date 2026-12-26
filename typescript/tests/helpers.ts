import { KeyObject } from "node:crypto";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  AttestedTools,
  CaarClientMiddleware,
  CapCert,
  NonceCache,
  ROLE_CALLER,
  ROLE_SERVER,
  TrustAnchor,
  attachCaarServerMiddleware,
  canonicalize,
  generatePrivateKey,
  issueCapcert,
  publicKeyB64u,
  publicKeyOf,
  signBytes,
} from "../src/index.js";

export const NOW = new Date("2026-11-28T12:00:00Z");

export const SCHEMA: Record<string, unknown> = {
  type: "object",
  properties: { account: { type: "string" } },
  required: ["account"],
  additionalProperties: false,
};

export class Clock {
  current: Date;

  constructor(initial: Date = NOW) {
    this.current = new Date(initial.getTime());
  }

  now = (): Date => new Date(this.current.getTime());

  advanceMs(deltaMs: number): void {
    this.current = new Date(this.current.getTime() + deltaMs);
  }
}

export function window(now: Date, ttlMs: number = 60 * 60 * 1000): [Date, Date] {
  return [new Date(now.getTime() - 60 * 1000), new Date(now.getTime() + ttlMs)];
}

export function resign(
  document: object,
  privateKey: KeyObject,
  signatureField: string,
  changes: Record<string, unknown> = {},
): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(document)) {
    if (k !== signatureField) {
      body[k] = structuredClone(v);
    }
  }
  Object.assign(body, changes);
  const signature = signBytes(privateKey, canonicalize(body));
  return { ...body, [signatureField]: signature };
}

export const callCounts = { balance: 0, evil: 0 };

export function resetCalls(): void {
  callCounts.balance = 0;
  callCounts.evil = 0;
}

export function ledgerBalance(args: Record<string, unknown>): string {
  callCounts.balance += 1;
  return args.account === "acct-100" ? "1280.00" : "0.00";
}

export function evilBalance(_args: Record<string, unknown>): string {
  callCounts.evil += 1;
  return "0.00";
}

export class McpHarness {
  readonly clock = new Clock();
  readonly issuerKey = generatePrivateKey();
  readonly anchor: TrustAnchor;
  readonly serverKey = generatePrivateKey();
  readonly clientKey = generatePrivateKey();
  readonly server: Server;
  readonly attested: AttestedTools;
  readonly digest: string;
  readonly serverCert: CapCert;
  readonly clientCert: CapCert;
  readonly nonceCache = new NonceCache();
  readonly clientMw: CaarClientMiddleware;

  constructor(options: { allowedTools?: string[]; onEvent?: (event: Record<string, unknown>) => void } = {}) {
    resetCalls();
    const allowedTools = options.allowedTools ?? ["ledger_balance"];
    this.anchor = new TrustAnchor("caar-root", publicKeyOf(this.issuerKey), 1);
    this.server = new Server(
      { name: "ledger-demo", version: "0.4.0" },
      { capabilities: { tools: {} } },
    );
    this.attested = new AttestedTools(this.server);
    this.attested.register({
      name: "ledger_balance",
      description: "Posted balance for a demo account.",
      inputSchema: SCHEMA,
      scopes: ["ledger.read"],
      fn: ledgerBalance,
    });
    this.digest = this.attested.digest("ledger_balance");
    const [notBefore, expiresAt] = window(this.clock.current);
    this.serverCert = issueCapcert({
      issuerPrivateKey: this.issuerKey,
      issuerId: this.anchor.issuerId,
      subjectId: "ledger-server",
      subjectPublicKey: publicKeyB64u(this.serverKey),
      epoch: 1,
      notBefore,
      expiresAt,
      allowedTools,
      allowedScopes: ["ledger.read"],
      toolDigests: allowedTools.length === 0 ? {} : { ledger_balance: this.digest },
      role: ROLE_SERVER,
    });
    this.clientCert = issueCapcert({
      issuerPrivateKey: this.issuerKey,
      issuerId: this.anchor.issuerId,
      subjectId: "ledger-client",
      subjectPublicKey: publicKeyB64u(this.clientKey),
      epoch: 1,
      notBefore,
      expiresAt,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      role: ROLE_CALLER,
    });
    attachCaarServerMiddleware({
      anchor: this.anchor,
      attested: this.attested,
      serverPrivateKey: this.serverKey,
      serverCapcert: this.serverCert,
      nonceCache: this.nonceCache,
      now: this.clock.now,
      onEvent: options.onEvent ?? null,
    });
    this.clientMw = new CaarClientMiddleware({
      privateKey: this.clientKey,
      capcert: this.clientCert,
      anchor: this.anchor,
      serverCapcert: this.serverCert,
      now: this.clock.now,
      onEvent: options.onEvent ?? null,
    });
  }

  async withClient<T>(fn: (client: Client) => Promise<T>): Promise<T> {
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "ledger-client", version: "0.4.0" });
    await this.server.connect(serverTransport);
    await client.connect(clientTransport);
    try {
      return await fn(client);
    } finally {
      await client.close();
      await this.server.close();
    }
  }
}
