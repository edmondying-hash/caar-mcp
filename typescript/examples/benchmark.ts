/**
 * Reproducible microbenchmark for TypeScript CAAR-MCP.
 *
 * Run from `typescript/`:
 *   npx tsx examples/benchmark.ts
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import {
  FunctionCaller,
  FunctionRegistry,
  FunctionVerifier,
  MemoryNonceStore,
  OPENAI_FORMAT,
  ROLE_CALLER,
  ROLE_SERVER,
  SqliteNonceStore,
  TrustAnchor,
  ES256Signer,
  generatePrivateKey,
  issueFunctionCapcert,
  publicKeyB64u,
  publicKeyOf,
  verifyPublishedToolList,
} from "../src/index.js";

const WARMUP = 20;
const ITERATIONS = 500;
const SCHEMA: Record<string, unknown> = {
  type: "object",
  properties: { account: { type: "string" } },
  required: ["account"],
  additionalProperties: false,
};

function ledgerBalance(args: Record<string, unknown>): string {
  return args.account === "acct-100" ? "1280.00" : "0.00";
}

function stats(samples: number[]): { median: number; p99: number } {
  const sorted = [...samples].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const median = sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
  const p99 = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.99))];
  return { median, p99 };
}

function measure(fn: () => void): { median: number; p99: number } {
  for (let i = 0; i < WARMUP; i += 1) {
    fn();
  }
  const samples: number[] = [];
  for (let i = 0; i < ITERATIONS; i += 1) {
    const start = performance.now();
    fn();
    samples.push(performance.now() - start);
  }
  return stats(samples);
}

function main(): void {
  const now = (): Date => new Date("2026-11-28T12:00:00Z");
  const registry = new FunctionRegistry();
  registry.register(ledgerBalance, {
    name: "ledger_balance",
    description: "Posted balance for a demo account.",
    parameters: SCHEMA,
    scopes: ["ledger.read"],
  });

  const issuer = generatePrivateKey();
  const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
  const serverKey = generatePrivateKey();
  const callerKey = generatePrivateKey();
  const t = now();
  const notBefore = new Date(t.getTime() - 60_000);
  const expiresAt = new Date(t.getTime() + 24 * 60 * 60 * 1000);

  const serverCert = issueFunctionCapcert(registry, {
    issuerPrivateKey: issuer,
    issuerId: anchor.issuerId,
    subjectId: "ledger-server",
    subjectPublicKey: publicKeyB64u(serverKey),
    epoch: 1,
    notBefore,
    expiresAt,
    role: ROLE_SERVER,
  });
  const callerCert = issueFunctionCapcert(registry, {
    issuerPrivateKey: issuer,
    issuerId: anchor.issuerId,
    subjectId: "ledger-client",
    subjectPublicKey: publicKeyB64u(callerKey),
    epoch: 1,
    notBefore,
    expiresAt,
    role: ROLE_CALLER,
  });

  const caller = new FunctionCaller({
    privateKey: callerKey,
    capcert: callerCert,
    anchor,
    serverCapcert: serverCert,
    now,
  });

  const memVerifier = new FunctionVerifier({
    registry,
    anchor,
    serverPrivateKey: serverKey,
    serverCapcert: serverCert,
    nonceStore: new MemoryNonceStore({ maxEntries: 100_000, now }),
    now,
  });
  const esIssuer = new ES256Signer();
  const esAnchor = new TrustAnchor("caar-root", esIssuer.publicKey(), 1);
  const esServer = new ES256Signer();
  const esCallerKey = new ES256Signer();
  const esServerCert = issueFunctionCapcert(registry, {
    issuerPrivateKey: esIssuer,
    issuerId: esAnchor.issuerId,
    subjectId: "ledger-server",
    subjectPublicKey: esServer.publicKeyB64u(),
    epoch: 1,
    notBefore,
    expiresAt,
    role: ROLE_SERVER,
  });
  const esCallerCert = issueFunctionCapcert(registry, {
    issuerPrivateKey: esIssuer,
    issuerId: esAnchor.issuerId,
    subjectId: "ledger-client",
    subjectPublicKey: esCallerKey.publicKeyB64u(),
    epoch: 1,
    notBefore,
    expiresAt,
    role: ROLE_CALLER,
  });
  const esCaller = new FunctionCaller({
    privateKey: esCallerKey,
    capcert: esCallerCert,
    anchor: esAnchor,
    serverCapcert: esServerCert,
    now,
  });
  const esVerifier = new FunctionVerifier({
    registry,
    anchor: esAnchor,
    serverPrivateKey: esServer,
    serverCapcert: esServerCert,
    nonceStore: new MemoryNonceStore({ maxEntries: 100_000, now }),
    now,
  });
  const esStats = measure(() => {
    const req = esCaller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    const res = esVerifier.dispatch(req);
    esCaller.verifyResponse(res, req);
  });

  const memStats = measure(() => {
    const req = caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    const res = memVerifier.dispatch(req);
    caller.verifyResponse(res, req);
  });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-ts-bench-"));
  const sqlStore = new SqliteNonceStore(path.join(tmpDir, "bench.sqlite"), { now });
  let sqlStats: { median: number; p99: number };
  try {
    const sqlVerifier = new FunctionVerifier({
      registry,
      anchor,
      serverPrivateKey: serverKey,
      serverCapcert: serverCert,
      nonceStore: sqlStore,
      now,
    });
    sqlStats = measure(() => {
      const req = caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
      const res = sqlVerifier.dispatch(req);
      caller.verifyResponse(res, req);
    });
  } finally {
    sqlStore.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const manifest = memVerifier.publishManifest();
  const defs = registry.export(OPENAI_FORMAT);
  const manifestStats = measure(() => {
    verifyPublishedToolList(defs, [manifest], { anchor, format: OPENAI_FORMAT, now: now() });
  });

  console.log(
    `CAAR-MCP TypeScript microbenchmark | Node ${process.version} | ${os.platform()} ${os.arch()} | warmup=${WARMUP} iterations=${ITERATIONS}`,
  );
  console.log(
    `sign+verify+receipt (MemoryNonceStore, Ed25519): median=${memStats.median.toFixed(3)} ms  p99=${memStats.p99.toFixed(3)} ms`,
  );
  console.log(
    `sign+verify+receipt (MemoryNonceStore, ES256):   median=${esStats.median.toFixed(3)} ms  p99=${esStats.p99.toFixed(3)} ms`,
  );
  console.log(
    `sign+verify+receipt (SqliteNonceStore): median=${sqlStats.median.toFixed(3)} ms  p99=${sqlStats.p99.toFixed(3)} ms`,
  );
  console.log(
    `gateway manifest verify (1 tool):       median=${manifestStats.median.toFixed(3)} ms  p99=${manifestStats.p99.toFixed(3)} ms`,
  );
}

main();
