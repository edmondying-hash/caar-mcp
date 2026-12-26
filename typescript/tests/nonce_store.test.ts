import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import {
  Malformed,
  MemoryNonceStore,
  ROLE_CALLER,
  SqliteNonceStore,
  TrustAnchor,
  generatePrivateKey,
  issueCapcert,
  publicKeyB64u,
  publicKeyOf,
  signHop,
  toolBindingDigest,
  verifyHop,
  CTX_MCP,
} from "../src/index.js";
import { Clock, NOW, SCHEMA, ledgerBalance, window } from "./helpers.js";

describe("NonceStore (MemoryNonceStore & SqliteNonceStore)", () => {
  it("persists nonces across SqliteNonceStore reopen and prunes old rows", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-nonce-"));
    try {
      const dbPath = path.join(tmpDir, "nonces.sqlite");
      const clock = new Clock(NOW);

      const store1 = new SqliteNonceStore(dbPath, { now: clock.now });
      expect(store1.checkAndRecord("nonce-1", clock.now())).toBe(true);
      expect(store1.checkAndRecord("nonce-1", clock.now())).toBe(false);
      store1.close();

      // Reopen on the same file: replay still refused.
      const store2 = new SqliteNonceStore(dbPath, { now: clock.now });
      expect(store2.checkAndRecord("nonce-1", clock.now())).toBe(false);

      // Advance past freshness window: old row gets pruned.
      clock.advanceMs(301_000);
      expect(store2.checkAndRecord("nonce-2", clock.now())).toBe(true);
      expect(store2.checkAndRecord("nonce-1", clock.now())).toBe(true);
      store2.close();

      // Reconnect after close works cleanly.
      expect(store2.checkAndRecord("nonce-2", clock.now())).toBe(false);
      expect(store2.checkAndRecord("nonce-3", clock.now())).toBe(true);
      store2.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("forgets nonces on a new MemoryNonceStore instance", () => {
    const mem1 = new MemoryNonceStore({ now: () => NOW });
    expect(mem1.checkAndRecord("mem-nonce", NOW)).toBe(true);
    expect(mem1.checkAndRecord("mem-nonce", NOW)).toBe(false);
    const mem2 = new MemoryNonceStore({ now: () => NOW });
    expect(mem2.checkAndRecord("mem-nonce", NOW)).toBe(true);
  });

  it("creates idx_nonces_issued_at and allows exactly 1 winner across 20 concurrent OS processes", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-mp-"));
    try {
      const dbPath = path.join(tmpDir, "mp_nonces.sqlite");
      const initStore = new SqliteNonceStore(dbPath, { now: () => NOW });
      expect(initStore.checkAndRecord("warmup-nonce", new Date(NOW.getTime() - 1000))).toBe(true);
      initStore.close();

      const inspectDb = new DatabaseSync(dbPath);
      const rows = inspectDb
        .prepare("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='nonces'")
        .all() as Array<{ name: string }>;
      inspectDb.close();
      expect(rows.map((r) => r.name)).toContain("idx_nonces_issued_at");

      const distNonceUrl = new URL("../dist/nonce.js", import.meta.url).href;
      const workerCode = `
        import { SqliteNonceStore } from ${JSON.stringify(distNonceUrl)};
        const dbPath = process.argv[1];
        const nonce = process.argv[2];
        const stamp = new Date("2026-11-28T12:00:00Z");
        const store = new SqliteNonceStore(dbPath, { now: () => stamp });
        const accepted = store.checkAndRecord(nonce, stamp);
        store.close();
        process.stdout.write(accepted ? "1" : "0");
      `;

      const results = await Promise.all(
        Array.from({ length: 20 }, () =>
          new Promise<string>((resolve, reject) => {
            const child = spawn(
              process.execPath,
              ["--input-type=module", "-e", workerCode, dbPath, "shared-20-proc-nonce"],
              { stdio: ["ignore", "pipe", "pipe"] },
            );
            let out = "";
            let err = "";
            child.stdout.on("data", (d) => {
              out += String(d);
            });
            child.stderr.on("data", (d) => {
              err += String(d);
            });
            child.on("close", (code) => {
              if (code !== 0) {
                reject(new Error(`worker exited ${code}: ${err}`));
              } else {
                resolve(out.trim());
              }
            });
          }),
        ),
      );

      expect(results.filter((r) => r === "1")).toHaveLength(1);
      expect(results.filter((r) => r === "0")).toHaveLength(19);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("rejects nonce stores whose windowMs is shorter than freshnessWindowMs", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-win-"));
    try {
      const issuer = generatePrivateKey();
      const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
      const callerKey = generatePrivateKey();
      const [notBefore, expiresAt] = window(NOW);
      const digest = toolBindingDigest({
        name: "ledger_balance",
        description: "Posted balance for a demo account.",
        inputSchema: SCHEMA,
        fn: ledgerBalance,
      });
      const cert = issueCapcert({
        issuerPrivateKey: issuer,
        issuerId: anchor.issuerId,
        subjectId: "caller",
        subjectPublicKey: publicKeyB64u(callerKey),
        epoch: 1,
        notBefore,
        expiresAt,
        allowedTools: ["ledger_balance"],
        allowedScopes: ["ledger.read"],
        role: ROLE_CALLER,
      });
      const hop = signHop({
        privateKey: callerKey,
        capcert: cert,
        anchor,
        toolName: "ledger_balance",
        scopes: ["ledger.read"],
        arguments: { account: "acct-100" },
        toolDigest: digest,
        audience: "ledger-server",
        ctx: CTX_MCP,
        now: NOW,
      });
      const bind = {
        expectedAudience: "ledger-server",
        expectedCtx: CTX_MCP,
        arguments: { account: "acct-100" },
        presentation: hop.presentation(),
      };

      const shortMem = new MemoryNonceStore({ windowMs: 60_000, now: () => NOW });
      expect(() =>
        verifyHop(hop.token, { ...bind, anchor, now: NOW, nonceCache: shortMem, freshnessWindowMs: 300_000 }),
      ).toThrow(Malformed);

      const shortSql = new SqliteNonceStore(path.join(tmpDir, "short.sqlite"), {
        windowMs: 60_000,
        now: () => NOW,
      });
      try {
        expect(() =>
          verifyHop(hop.token, { ...bind, anchor, now: NOW, nonceCache: shortSql, freshnessWindowMs: 300_000 }),
        ).toThrow(Malformed);
      } finally {
        shortSql.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("evicts the oldest entry at capacity instead of refusing a valid burst", () => {
    const base = NOW.getTime();
    const at = (seconds: number) => new Date(base + seconds * 1000);
    const store = new MemoryNonceStore({ maxEntries: 2, now: () => NOW });
    expect(store.checkAndRecord("first", at(0))).toBe(true);
    expect(store.checkAndRecord("second", at(1))).toBe(true);
    expect(store.checkAndRecord("third", at(2))).toBe(true);
    expect(store.size).toBe(2);
    expect(store.checkAndRecord("second", at(2))).toBe(false);
    expect(store.checkAndRecord("third", at(2))).toBe(false);
    expect(store.checkAndRecord("first", at(2))).toBe(true);
  });
});
