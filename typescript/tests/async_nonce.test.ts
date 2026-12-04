import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  AsyncMemoryNonceStore,
  AsyncSqliteNonceStore,
  MemoryNonceStore,
  ROLE_CALLER,
  ReplayError,
  SqliteNonceStore,
  SyncNonceStoreAdapter,
  TrustAnchor,
  generatePrivateKey,
  issueCapcert,
  publicKeyB64u,
  publicKeyOf,
  signHop,
  verifyHopAsync,
  ArtifactUnknown,
  CTX_MCP,
} from "../src/index.js";
import { NOW, window } from "./helpers.js";

describe("async nonce stores", () => {
  it("rejects a duplicate in memory and prunes outside the window", async () => {
    let current = NOW.getTime();
    const store = new AsyncMemoryNonceStore({
      windowMs: 300_000,
      now: () => new Date(current),
    });
    expect(await store.checkAndRecord("once", NOW)).toBe(true);
    expect(await store.checkAndRecord("once", NOW)).toBe(false);
    current += 301_000;
    expect(await store.checkAndRecord("once", new Date(current))).toBe(true);
  });

  it("accepts one of eight concurrent memory inserts", async () => {
    const store = new AsyncMemoryNonceStore({ now: () => NOW });
    const results = await Promise.all(
      Array.from({ length: 8 }, () => store.checkAndRecord("same-nonce", NOW)),
    );
    expect(results.filter(Boolean)).toHaveLength(1);
    expect(results.filter((item) => !item)).toHaveLength(7);
  });

  it("restarts, prunes, and races on sqlite", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-async-nonce-"));
    try {
      const dbPath = path.join(dir, "nonces.sqlite");
      let current = NOW.getTime();
      const first = new AsyncSqliteNonceStore(dbPath, { now: () => new Date(current) });
      expect(await first.checkAndRecord("nonce-restart", NOW)).toBe(true);
      first.close();
      const second = new AsyncSqliteNonceStore(dbPath, { now: () => new Date(current) });
      expect(await second.checkAndRecord("nonce-restart", NOW)).toBe(false);
      current += 301_000;
      expect(await second.checkAndRecord("nonce-restart", new Date(current))).toBe(true);
      second.close();

      const racePath = path.join(dir, "race.sqlite");
      const race = new AsyncSqliteNonceStore(racePath, { now: () => NOW });
      await race.checkAndRecord("warmup", new Date(NOW.getTime() - 1000));
      const results = await Promise.all(
        Array.from({ length: 8 }, () => race.checkAndRecord("same-nonce", NOW)),
      );
      race.close();
      expect(results.filter(Boolean)).toHaveLength(1);
      expect(results.filter((item) => !item)).toHaveLength(7);
      const sync = new SqliteNonceStore(racePath, { now: () => NOW });
      expect(sync.checkAndRecord("same-nonce", NOW)).toBe(false);
      sync.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("records a hop once through verifyHopAsync and adapts a sync store", async () => {
    const issuer = generatePrivateKey();
    const subject = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const [notBefore, notAfter] = window(NOW);
    const cert = issueCapcert({
      issuerPrivateKey: issuer,
      issuerId: "caar-root",
      subjectId: "caller",
      subjectPublicKey: publicKeyB64u(subject),
      epoch: 1,
      notBefore,
      notAfter,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      role: ROLE_CALLER,
      toolDigests: { ledger_balance: "ab".repeat(32) },
    });
    const hop = signHop({
      privateKey: subject,
      capcert: cert,
      anchor,
      toolName: "ledger_balance",
      scopes: ["ledger.read"],
      arguments: { account: "acct-100" },
      toolDigest: "ab".repeat(32),
      audience: "ledger",
      ctx: CTX_MCP,
      now: NOW,
      nonce: "b".repeat(22),
    });
    const store = new AsyncMemoryNonceStore({ now: () => NOW });
    const bind = {
      anchor,
      now: NOW,
      expectedAudience: "ledger",
      expectedCtx: CTX_MCP,
      arguments: { account: "acct-100" },
      presentation: hop.presentation(),
    };
    // A cold miss must not consume the nonce.
    await expect(verifyHopAsync(hop.token, { ...bind, presentation: null, nonceStore: store })).rejects.toBeInstanceOf(
      ArtifactUnknown,
    );
    const verified = await verifyHopAsync(hop.token, { ...bind, nonceStore: store });
    expect(verified.nonce).toBe("b".repeat(22));
    expect(verified.jti).toBe("b".repeat(22));
    await expect(verifyHopAsync(hop.token, { ...bind, nonceStore: store })).rejects.toBeInstanceOf(ReplayError);
    const adapter = new SyncNonceStoreAdapter(new MemoryNonceStore({ now: () => NOW }));
    expect(await adapter.checkAndRecord("adapter", NOW)).toBe(true);
    expect(await adapter.checkAndRecord("adapter", NOW)).toBe(false);
  });
});
