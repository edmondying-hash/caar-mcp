import { McpError } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";
import {
  FunctionCaller,
  FunctionRegistry,
  FunctionVerifier,
  Malformed,
  ROLE_CALLER,
  ROLE_SERVER,
  TrustAnchor,
  generatePrivateKey,
  issueFunctionCapcert,
  publicKeyB64u,
  publicKeyOf,
  validateArguments,
  verifyToolManifest,
} from "../src/index.js";
import {
  Clock,
  McpHarness,
  SCHEMA,
  callCounts,
  ledgerBalance,
  resetCalls,
  window,
} from "./helpers.js";

function makeWorld(
  fn: (args: Record<string, unknown>) => unknown | Promise<unknown>,
  options: { argumentValidator?: ((args: Record<string, unknown>, schema: Record<string, unknown>) => void) | null } = {},
) {
  const clock = new Clock();
  const registry = new FunctionRegistry();
  registry.register(fn, {
    name: "ledger_balance",
    description: "Posted balance for a demo account.",
    parameters: SCHEMA,
    scopes: ["ledger.read"],
  });
  const issuer = generatePrivateKey();
  const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
  const serverKey = generatePrivateKey();
  const callerKey = generatePrivateKey();
  const [notBefore, expiresAt] = window(clock.current);
  const serverCert = issueFunctionCapcert(registry, {
    issuerPrivateKey: issuer,
    issuerId: anchor.issuerId,
    subjectId: "ledger-server",
    subjectPublicKey: publicKeyB64u(serverKey),
    epoch: 1,
    notBefore,
    expiresAt,
    allowedScopes: ["ledger.read"],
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
    allowedScopes: ["ledger.read"],
    role: ROLE_CALLER,
  });
  const caller = new FunctionCaller({
    privateKey: callerKey,
    capcert: callerCert,
    anchor,
    serverCapcert: serverCert,
    now: clock.now,
  });
  const verifier = new FunctionVerifier({
    registry,
    anchor,
    serverPrivateKey: serverKey,
    serverCapcert: serverCert,
    now: clock.now,
    argumentValidator: options.argumentValidator ?? null,
  });
  return { clock, anchor, registry, caller, verifier };
}

describe("argument schema validation and async tools", () => {
  it("rejects missing, wrong-type, and extra arguments before running the tool", () => {
    resetCalls();
    const { caller, verifier } = makeWorld(ledgerBalance);
    for (const bad of [{}, { account: 7 }, { account: "acct-100", extra: true }]) {
      const req = caller.signCall("ledger_balance", bad as Record<string, unknown>, ["ledger.read"]);
      expect(() => verifier.dispatch(req)).toThrow(Malformed);
    }
    expect(callCounts.balance).toBe(0);
    const res = verifier.dispatch(
      caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]),
    );
    expect(res.ok).toBe(true);
    expect(callCounts.balance).toBe(1);
  });

  it("covers nested JSON Schema keywords in the default validator", () => {
    const schema = {
      type: "object",
      properties: {
        account: { type: "string", pattern: "^acct-[0-9]+$", minLength: 7 },
        amount: { type: "number", minimum: 0, exclusiveMaximum: 100, multipleOf: 5 },
        mode: { enum: ["read", "write"] },
        tags: { type: "array", items: { type: "string" }, minItems: 1, uniqueItems: true },
        note: { anyOf: [{ type: "string", maxLength: 3 }, { type: "null" }] },
      },
      required: ["account"],
      additionalProperties: false,
    };
    const good = {
      account: "acct-100",
      amount: 15,
      mode: "read",
      tags: ["a", "b"],
      note: "ok",
    };
    expect(() => validateArguments(good, schema)).not.toThrow();
    for (const bad of [
      { account: "nope" },
      { account: "acct-100", amount: 150 },
      { account: "acct-100", amount: 7 },
      { account: "acct-100", mode: "delete" },
      { account: "acct-100", tags: [] },
      { account: "acct-100", tags: ["a", "a"] },
      { account: "acct-100", note: "too long" },
      { account: "acct-100", hidden: 1 },
    ]) {
      expect(() => validateArguments(bad, schema)).toThrow(Malformed);
    }
  });

  it("lets a pluggable validator replace the default", () => {
    let calls = 0;
    const seen: Array<Record<string, unknown>> = [];
    const fn = (args: Record<string, unknown>) => {
      calls += 1;
      return String(args.account);
    };
    const { caller, verifier } = makeWorld(fn, {
      argumentValidator: (args) => {
        seen.push({ ...args });
        if (args.account !== "acct-100") {
          throw new Malformed("custom policy: only acct-100");
        }
      },
    });
    const res = verifier.dispatch(
      caller.signCall("ledger_balance", { account: "acct-100", extra: 1 }, ["ledger.read"]),
    );
    expect(res.ok).toBe(true);
    expect(res.result).toBe("acct-100");
    expect(seen).toEqual([{ account: "acct-100", extra: 1 }]);

    const bad = caller.signCall("ledger_balance", { account: "acct-999" }, ["ledger.read"]);
    expect(() => verifier.dispatch(bad)).toThrow("custom policy");
    expect(calls).toBe(1);
  });

  it("attests, dispatches, awaits, and manifests async functions", async () => {
    let calls = 0;
    async function asyncBalance(args: Record<string, unknown>): Promise<string> {
      await Promise.resolve();
      calls += 1;
      return String(args.account);
    }
    const { clock, anchor, registry, caller, verifier } = makeWorld(asyncBalance);
    const syncReq = caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    expect(() => verifier.dispatch(syncReq)).toThrow("dispatchAsync");

    // The sync refusal consumed that hop's nonce, so sign a fresh call.
    const req = caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    const res = await verifier.dispatchAsync(req);
    expect(res.ok).toBe(true);
    expect(res.result).toBe("acct-100");
    expect(calls).toBe(1);
    caller.verifyResponse(res, req);

    const handled = await verifier.handleRequestAsync(
      caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]),
    );
    expect(handled.ok).toBe(true);
    expect(calls).toBe(2);

    const manifest = verifier.publishManifest();
    const checked = verifyToolManifest(manifest, { anchor, now: clock.now() });
    expect(checked.tools[0]!.name).toBe("ledger_balance");
    expect(checked.tools[0]!.binding_digest).toBe(registry.digest("ledger_balance"));

    const bad = caller.signCall("ledger_balance", { account: 9 }, ["ledger.read"]);
    const refused = await verifier.handleRequestAsync(bad);
    expect(refused.ok).toBe(false);
    if (!refused.ok) {
      expect(refused.caar_code).toBe("malformed");
    }
  });

  it("validates MCP tools/call arguments against the signed schema", async () => {
    resetCalls();
    const h = new McpHarness();
    await h.withClient(async (client) => {
      let caught: unknown;
      try {
        await h.clientMw.callTool(
          client,
          "ledger_balance",
          { account: 123 },
          { scopes: ["ledger.read"] },
        );
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(McpError);
      expect(((caught as McpError).data as { caar_code: string }).caar_code).toBe("malformed");
    });
    expect(callCounts.balance).toBe(0);
    await h.withClient((client) =>
      h.clientMw.callTool(client, "ledger_balance", { account: "acct-100" }, { scopes: ["ledger.read"] }),
    );
    expect(callCounts.balance).toBe(1);
  });
});
