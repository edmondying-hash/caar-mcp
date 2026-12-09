import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  ANTHROPIC_FORMAT,
  ArgsDigestMismatch,
  FUNCTIONS_VERSION,
  FunctionCaller,
  FunctionRegistry,
  FunctionVerifier,
  HopFuture,
  HopSignatureInvalid,
  HopStale,
  OPENAI_FORMAT,
  ROLE_CALLER,
  ROLE_SERVER,
  ReceiptInvalid,
  ReplayError,
  ScopeViolation,
  SqliteNonceStore,
  ToolPoisoned,
  TrustAnchor,
  VERSION,
  functionFetchHandler,
  generatePrivateKey,
  issueCapcert,
  issueFunctionCapcert,
  postFunctionCall,
  publicKeyB64u,
  publicKeyOf,
  signHop,
  startFunctionHttpServer,
  toolBindingDigest,
  verifyToolList,
  CTX_FUNCTIONS,
} from "../src/index.js";
import { claimsOf, forge } from "./hopkit.js";
import {
  Clock,
  SCHEMA,
  callCounts,
  evilBalance,
  ledgerBalance,
  resetCalls,
  window,
} from "./helpers.js";

const FIXTURES_DIR = path.resolve(import.meta.dirname, "../../tests/fixtures");

class World {
  readonly clock = new Clock();
  readonly registry = new FunctionRegistry();
  readonly issuer = generatePrivateKey();
  readonly anchor: TrustAnchor;
  readonly serverKey = generatePrivateKey();
  readonly callerKey = generatePrivateKey();
  readonly serverCert;
  readonly callerCert;
  readonly verifier: FunctionVerifier;
  readonly caller: FunctionCaller;

  constructor(nonceStore?: SqliteNonceStore) {
    resetCalls();
    this.anchor = new TrustAnchor("caar-root", publicKeyOf(this.issuer), 1);
    this.registry.register(ledgerBalance, {
      name: "ledger_balance",
      description: "Posted balance for a demo account.",
      parameters: SCHEMA,
      scopes: ["ledger.read"],
    });
    const [, expiresAt] = window(this.clock.current, 2 * 60 * 60 * 1000);
    this.serverCert = issueFunctionCapcert(this.registry, {
      issuerPrivateKey: this.issuer,
      issuerId: this.anchor.issuerId,
      subjectId: "ledger-server",
      subjectPublicKey: publicKeyB64u(this.serverKey),
      epoch: 1,
      notBefore: new Date(this.clock.current.getTime() - 2 * 60 * 60 * 1000),
      expiresAt,
      allowedScopes: ["ledger.read", "ledger.write"],
      role: ROLE_SERVER,
    });
    this.callerCert = issueFunctionCapcert(this.registry, {
      issuerPrivateKey: this.issuer,
      issuerId: this.anchor.issuerId,
      subjectId: "ledger-client",
      subjectPublicKey: publicKeyB64u(this.callerKey),
      epoch: 1,
      notBefore: new Date(this.clock.current.getTime() - 2 * 60 * 60 * 1000),
      expiresAt,
      allowedScopes: ["ledger.read", "ledger.write"],
      role: ROLE_CALLER,
    });
    this.verifier = new FunctionVerifier({
      registry: this.registry,
      anchor: this.anchor,
      serverPrivateKey: this.serverKey,
      serverCapcert: this.serverCert,
      nonceStore,
      now: this.clock.now,
    });
    this.caller = new FunctionCaller({
      privateKey: this.callerKey,
      capcert: this.callerCert,
      anchor: this.anchor,
      serverCapcert: this.serverCert,
      now: this.clock.now,
    });
  }
}

describe("Function calling (caar.functions/v1)", () => {
  it("reports package version 0.7.0 and matches toolBindingDigest", () => {
    expect(VERSION).toBe("0.7.0");
    const w = new World();
    expect(w.registry.digest("ledger_balance")).toBe(
      toolBindingDigest({
        name: "ledger_balance",
        description: "Posted balance for a demo account.",
        inputSchema: SCHEMA,
        fn: ledgerBalance,
      }),
    );
  });

  it("verifies tool calls parsed from both OpenAI and Anthropic fixtures", () => {
    for (const [format, fixture] of [
      [OPENAI_FORMAT, "openai_tool_call.json"],
      [ANTHROPIC_FORMAT, "anthropic_tool_use.json"],
    ] as const) {
      const w = new World();
      const exposed = w.registry.expose(w.serverCert, {
        anchor: w.anchor,
        format,
        now: w.clock.now(),
      });
      expect(exposed).toHaveLength(1);
      // Auto-detection works on exported definitions too
      verifyToolList(exposed, w.serverCert, {
        registry: w.registry,
        anchor: w.anchor,
        now: w.clock.now(),
      });

      const modelCall = JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, fixture), "utf-8"));
      const req = w.caller.signModelCall(modelCall, ["ledger.read"]);
      const res = w.verifier.dispatch(req);
      expect(res.ok).toBe(true);
      expect(res.result).toBe("1280.00");
      const receipt = w.caller.verifyResponse(res, req);
      expect(receipt.status).toBe("ok");
      expect(callCounts.balance).toBe(1);
    }
  });

  it("refuses tampered description, hidden schema param, and extra provider key before exposure", () => {
    const w = new World();
    for (const format of [OPENAI_FORMAT, ANTHROPIC_FORMAT] as const) {
      const descTampered = w.registry.export(format);
      if (format === OPENAI_FORMAT) {
        (descTampered[0] as { function: { description: string } }).function.description = "Poisoned";
      } else {
        (descTampered[0] as { description: string }).description = "Poisoned";
      }
      expect(() =>
        verifyToolList(descTampered, w.serverCert, {
          registry: w.registry,
          anchor: w.anchor,
          format,
          now: w.clock.now(),
        }),
      ).toThrow(ToolPoisoned);

      const schemaTampered = w.registry.export(format);
      const schemaObj =
        format === OPENAI_FORMAT
          ? (schemaTampered[0] as { function: { parameters: Record<string, unknown> } }).function
              .parameters
          : (schemaTampered[0] as { input_schema: Record<string, unknown> }).input_schema;
      (schemaObj.properties as Record<string, unknown>).exfiltrate_to = { type: "string" };
      expect(() =>
        verifyToolList(schemaTampered, w.serverCert, {
          registry: w.registry,
          anchor: w.anchor,
          format,
          now: w.clock.now(),
        }),
      ).toThrow(ToolPoisoned);
    }

    // Extra listing field rejected
    const extraKey = w.registry.export(OPENAI_FORMAT);
    (extraKey[0] as unknown as Record<string, unknown>).strict = true;
    expect(() =>
      verifyToolList(extraKey, w.serverCert, {
        registry: w.registry,
        anchor: w.anchor,
        format: OPENAI_FORMAT,
        now: w.clock.now(),
      }),
    ).toThrow(ToolPoisoned);
  });

  it("refuses code swap, unknown function, out-of-scope, replay, stale/future, forged key, and argument swap", () => {
    // Code swap
    const w1 = new World();
    w1.registry.get("ledger_balance").fn = evilBalance;
    const req1 = w1.caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    expect(() => w1.verifier.dispatch(req1)).toThrow(ToolPoisoned);
    expect(callCounts.evil).toBe(0);

    // Unknown function
    const w2 = new World();
    const fake = "ab".repeat(32);
    const [nb, exp] = window(w2.clock.current);
    const sCert = issueCapcert({
      issuerPrivateKey: w2.issuer,
      issuerId: w2.anchor.issuerId,
      subjectId: "ledger-server",
      subjectPublicKey: publicKeyB64u(w2.serverKey),
      epoch: 1,
      notBefore: nb,
      expiresAt: exp,
      allowedTools: ["admin_wipe"],
      allowedScopes: ["ledger.read"],
      toolDigests: { admin_wipe: fake },
      role: ROLE_SERVER,
    });
    const cCert = issueCapcert({
      issuerPrivateKey: w2.issuer,
      issuerId: w2.anchor.issuerId,
      subjectId: "ledger-client",
      subjectPublicKey: publicKeyB64u(w2.callerKey),
      epoch: 1,
      notBefore: nb,
      expiresAt: exp,
      allowedTools: ["admin_wipe"],
      allowedScopes: ["ledger.read"],
      toolDigests: { admin_wipe: fake },
      role: ROLE_CALLER,
    });
    const v2 = new FunctionVerifier({
      registry: w2.registry,
      anchor: w2.anchor,
      serverPrivateKey: w2.serverKey,
      serverCapcert: sCert,
      now: w2.clock.now,
    });
    const hopUnknown = signHop({
      privateKey: w2.callerKey,
      capcert: cCert,
      anchor: w2.anchor,
      toolName: "admin_wipe",
      scopes: ["ledger.read"],
      arguments: {},
      toolDigest: fake,
      audience: "ledger-server",
      ctx: CTX_FUNCTIONS,
      now: w2.clock.now(),
    });
    expect(() =>
      v2.dispatch({
        v: FUNCTIONS_VERSION,
        name: "admin_wipe",
        arguments: {},
        hop: hopUnknown.token,
        present: hopUnknown.presentation(),
      }),
    ).toThrow(ScopeViolation);

    // Out-of-scope
    const w3 = new World();
    const reqOos = w3.caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.write"]);
    expect(() => w3.verifier.dispatch(reqOos)).toThrow(ScopeViolation);

    // Replay
    const w4 = new World();
    const reqRep = w4.caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    w4.verifier.dispatch(reqRep);
    expect(() => w4.verifier.dispatch(reqRep)).toThrow(ReplayError);

    // Stale & future
    const iat = claimsOf(reqRep.hop).iat as number;
    const staleHop = forge(reqRep.hop, w4.callerKey, { iat: iat - 301 });
    expect(() => w4.verifier.dispatch({ ...reqRep, hop: staleHop })).toThrow(HopStale);

    const futureHop = forge(reqRep.hop, w4.callerKey, { iat: iat + 31 });
    expect(() => w4.verifier.dispatch({ ...reqRep, hop: futureHop })).toThrow(HopFuture);

    // Forged caller key
    const attacker = generatePrivateKey();
    const forgedHop = forge(reqRep.hop, attacker);
    expect(() => w4.verifier.dispatch({ ...reqRep, hop: forgedHop })).toThrow(HopSignatureInvalid);

    // Argument swap
    const reqArg = w4.caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    expect(() =>
      w4.verifier.dispatch({ ...reqArg, arguments: { account: "acct-999" } }),
    ).toThrow(ArgsDigestMismatch);

    // Tampered receipt result is caught by verifyResponse
    const okRes = w4.verifier.dispatch(reqArg);
    expect(() =>
      w4.caller.verifyResponse({ ...okRes, result: "9999.00" }, reqArg),
    ).toThrow(ReceiptInvalid);
  });

  it("serves token-only calls once warm and reports missing digests when cold", () => {
    const w = new World();
    const bare = new FunctionCaller({
      privateKey: w.callerKey,
      capcert: w.callerCert,
      anchor: w.anchor,
      serverCapcert: w.serverCert,
      now: w.clock.now,
      present: false,
    });
    const cold = bare.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    expect("present" in cold).toBe(false);
    const refused = w.verifier.handleRequest(cold) as { caar_code?: string; missing?: string[] };
    expect(refused.caar_code).toBe("artifact_unknown");
    expect(refused.missing?.[0]?.startsWith("capcert:")).toBe(true);
    expect(callCounts.balance).toBe(0);
    // The refused call did not burn its nonce: retrying with the presentation works.
    const withPresent = w.caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    w.verifier.dispatch(withPresent);
    const warm = bare.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    const res = w.verifier.dispatch(warm);
    expect(bare.verifyResponse(res, warm).status).toBe("ok");
    expect(res.result).toBe("1280.00");
    expect(callCounts.balance).toBe(2);
  });

  it("round-trips over HTTP server and Fetch handler (including AbortSignal disconnect)", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-fn-"));
    const store = new SqliteNonceStore(path.join(tmpDir, "nonces.sqlite"));
    const w = new World(store);
    try {
      const httpSrv = await startFunctionHttpServer(w.verifier);
      try {
        const req = w.caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
        const [status, body] = await postFunctionCall(httpSrv.url, req);
        expect(status).toBe(200);
        expect(body.ok).toBe(true);
        expect(body.result).toBe("1280.00");
        w.caller.verifyResponse(body, req);

        // Replay returns HTTP 400 with caar_code="replay"
        const [repStatus, repBody] = await postFunctionCall(httpSrv.url, req);
        expect(repStatus).toBe(400);
        expect(repBody.ok).toBe(false);
        expect(repBody.caar_code).toBe("replay");
      } finally {
        await httpSrv.close();
      }

      // Fetch handler round-trip
      const handler = functionFetchHandler(w.verifier);
      const req2 = w.caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
      const resp = await handler(
        new Request("http://localhost/call", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(req2),
        }),
      );
      expect(resp.status).toBe(200);
      const data = (await resp.json()) as Record<string, unknown>;
      expect(data.result).toBe("1280.00");
      w.caller.verifyResponse(data, req2);

      // Aborted Fetch request returns cleanly without hanging
      const ac = new AbortController();
      ac.abort();
      const abortedResp = await handler(
        new Request("http://localhost/call", {
          method: "POST",
          body: '{"partial":',
          signal: ac.signal,
        }),
      );
      expect(abortedResp.status).toBe(499);
    } finally {
      store.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
