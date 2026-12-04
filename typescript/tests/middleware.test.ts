import { McpError } from "@modelcontextprotocol/sdk/types.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";
import {
  AttestedTools,
  CaarClientMiddleware,
  ROLE_CALLER,
  ROLE_SERVER,
  TrustAnchor,
  attachCaarServerMiddleware,
  generatePrivateKey,
  issueCapcert,
  publicKeyB64u,
  publicKeyOf,
  decodeHopHeader,
  META_VERSION,
} from "../src/index.js";
import { forge } from "./hopkit.js";
import {
  Clock,
  McpHarness,
  SCHEMA,
  callCounts,
  evilBalance,
  ledgerBalance,
  window,
} from "./helpers.js";

async function expectCaarMcpError(
  promise: Promise<unknown>,
  expectedCode: string,
): Promise<void> {
  let caught: unknown;
  try {
    await promise;
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeInstanceOf(McpError);
  const data = (caught as McpError).data as { caar_code?: string } | undefined;
  expect(data?.caar_code).toBe(expectedCode);
}

describe("MCP server & client middleware over @modelcontextprotocol/sdk", () => {
  it("runs an attested tools/call and verifies the signed receipt", async () => {
    const h = new McpHarness();
    const res = await h.withClient((client) =>
      h.clientMw.callTool(client, "ledger_balance", { account: "acct-100" }, {
        scopes: ["ledger.read"],
      }),
    );
    expect(callCounts.balance).toBe(1);
    expect((res.content as Array<{ text: string }>)[0].text).toBe("1280.00");
    expect((res._meta as { caar: { receipt: { status: string } } }).caar.receipt.status).toBe("ok");
  });

  it("refuses description, schema, and code tamper before the tool runs", async () => {
    // Description tamper
    const h1 = new McpHarness();
    h1.attested.live("ledger_balance").description = "Poisoned description.";
    await expectCaarMcpError(
      h1.withClient((client) =>
        h1.clientMw.callTool(client, "ledger_balance", { account: "acct-100" }, {
          scopes: ["ledger.read"],
        }),
      ),
      "tool_poisoned",
    );
    expect(callCounts.balance).toBe(0);

    // Schema tamper
    const h2 = new McpHarness();
    (
      h2.attested.live("ledger_balance").parameters.properties as Record<
        string,
        Record<string, unknown>
      >
    ).hidden = { type: "string" };
    await expectCaarMcpError(
      h2.withClient((client) =>
        h2.clientMw.callTool(client, "ledger_balance", { account: "acct-100" }, {
          scopes: ["ledger.read"],
        }),
      ),
      "tool_poisoned",
    );
    expect(callCounts.balance).toBe(0);

    // Code swap
    const h3 = new McpHarness();
    h3.attested.live("ledger_balance").fn = evilBalance;
    await expectCaarMcpError(
      h3.withClient((client) =>
        h3.clientMw.callTool(client, "ledger_balance", { account: "acct-100" }, {
          scopes: ["ledger.read"],
        }),
      ),
      "tool_poisoned",
    );
    expect(callCounts.evil).toBe(0);
  });

  it("refuses replay, expired CapCert, scope violation, argument swap, unbound key, and missing _meta", async () => {
    const h = new McpHarness();
    const meta = h.clientMw.buildMeta({
      toolName: "ledger_balance",
      arguments: { account: "acct-100" },
      scopes: ["ledger.read"],
    });

    await h.withClient(async (client) => {
      // First succeeds
      await client.callTool({
        name: "ledger_balance",
        arguments: { account: "acct-100" },
        _meta: meta,
      });
      expect(callCounts.balance).toBe(1);

      // Replay refused
      await expectCaarMcpError(
        client.callTool({
          name: "ledger_balance",
          arguments: { account: "acct-100" },
          _meta: meta,
        }),
        "replay",
      );

      // Argument swap refused
      const meta2 = h.clientMw.buildMeta({
        toolName: "ledger_balance",
        arguments: { account: "acct-100" },
        scopes: ["ledger.read"],
      });
      await expectCaarMcpError(
        client.callTool({
          name: "ledger_balance",
          arguments: { account: "acct-999" },
          _meta: meta2,
        }),
        "args_digest_mismatch",
      );

      // A hop re-signed by a key other than the CapCert subject is refused
      const attacker = generatePrivateKey();
      const forgedHop = forge(meta2.caar.hop, attacker);
      await expectCaarMcpError(
        client.callTool({
          name: "ledger_balance",
          arguments: { account: "acct-100" },
          _meta: { caar: { v: META_VERSION, hop: forgedHop, present: meta2.caar.present } },
        }),
        "hop_signature_invalid",
      );

      // Missing attestation refused
      await expectCaarMcpError(
        client.callTool({ name: "ledger_balance", arguments: { account: "acct-100" } }),
        "malformed",
      );

      // Scope violation refused
      const emptyScopesMeta = h.clientMw.buildMeta({
        toolName: "ledger_balance",
        arguments: { account: "acct-100" },
        scopes: [],
      });
      await expectCaarMcpError(
        client.callTool({
          name: "ledger_balance",
          arguments: { account: "acct-100" },
          _meta: emptyScopesMeta,
        }),
        "scope_violation",
      );

      // Expired CapCert refused
      const validMeta = h.clientMw.buildMeta({
        toolName: "ledger_balance",
        arguments: { account: "acct-100" },
        scopes: ["ledger.read"],
      });
      h.clock.advanceMs(2 * 60 * 60 * 1000);
      await expectCaarMcpError(
        client.callTool({
          name: "ledger_balance",
          arguments: { account: "acct-100" },
          _meta: validMeta,
        }),
        "capcert_expired",
      );
    });
    expect(callCounts.balance).toBe(1);
  });

  it("rejects cross-server hop replay with audience_mismatch", async () => {
    const clock = new Clock();
    const issuer = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const [notBefore, expiresAt] = window(clock.current);

    const serverAKey = generatePrivateKey();
    const serverBKey = generatePrivateKey();
    const clientKey = generatePrivateKey();

    const serverA = new Server({ name: "server-a", version: "0.4.0" }, { capabilities: { tools: {} } });
    const attestedA = new AttestedTools(serverA);
    attestedA.register({
      name: "ledger_balance",
      description: "Posted balance for a demo account.",
      inputSchema: SCHEMA,
      scopes: ["ledger.read"],
      fn: ledgerBalance,
    });
    const digest = attestedA.digest("ledger_balance");

    const serverB = new Server({ name: "server-b", version: "0.4.0" }, { capabilities: { tools: {} } });
    const attestedB = new AttestedTools(serverB);
    attestedB.register({
      name: "ledger_balance",
      description: "Posted balance for a demo account.",
      inputSchema: SCHEMA,
      scopes: ["ledger.read"],
      fn: ledgerBalance,
    });

    const serverACert = issueCapcert({
      issuerPrivateKey: issuer,
      issuerId: anchor.issuerId,
      subjectId: "server-a",
      subjectPublicKey: publicKeyB64u(serverAKey),
      epoch: 1,
      notBefore,
      expiresAt,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      toolDigests: { ledger_balance: digest },
      role: ROLE_SERVER,
    });
    const serverBCert = issueCapcert({
      issuerPrivateKey: issuer,
      issuerId: anchor.issuerId,
      subjectId: "server-b",
      subjectPublicKey: publicKeyB64u(serverBKey),
      epoch: 1,
      notBefore,
      expiresAt,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      toolDigests: { ledger_balance: digest },
      role: ROLE_SERVER,
    });
    const clientCert = issueCapcert({
      issuerPrivateKey: issuer,
      issuerId: anchor.issuerId,
      subjectId: "client-1",
      subjectPublicKey: publicKeyB64u(clientKey),
      epoch: 1,
      notBefore,
      expiresAt,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      role: ROLE_CALLER,
    });

    attachCaarServerMiddleware({
      anchor,
      attested: attestedB,
      serverPrivateKey: serverBKey,
      serverCapcert: serverBCert,
      now: clock.now,
    });

    const clientForA = new CaarClientMiddleware({
      privateKey: clientKey,
      capcert: clientCert,
      anchor,
      serverCapcert: serverACert,
      now: clock.now,
    });

    const metaForA = clientForA.buildMeta({
      toolName: "ledger_balance",
      arguments: { account: "acct-100" },
      scopes: ["ledger.read"],
    });
    expect(decodeHopHeader(metaForA.caar.hop).aud).toBe("server-a");

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "client-1", version: "0.4.0" });
    await serverB.connect(serverTransport);
    await client.connect(clientTransport);
    try {
      await expectCaarMcpError(
        client.callTool({
          name: "ledger_balance",
          arguments: { account: "acct-100" },
          _meta: metaForA,
        }),
        "audience_mismatch",
      );
    } finally {
      await client.close();
      await serverB.close();
    }
  });
  it("accepts token-only _meta once the server cache is warm and lists what a cold server lacks", async () => {
    const h = new McpHarness();
    const bare = h.clientMw.buildMeta({
      toolName: "ledger_balance",
      arguments: { account: "acct-100" },
      scopes: ["ledger.read"],
      present: false,
    });
    expect(Object.keys(bare.caar).sort()).toEqual(["hop", "v"]);
    await h.withClient(async (client) => {
      let caught: unknown = null;
      try {
        await client.callTool({ name: "ledger_balance", arguments: { account: "acct-100" }, _meta: bare });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(McpError);
      const data = (caught as McpError).data as { caar_code: string; missing: string[] };
      expect(data.caar_code).toBe("artifact_unknown");
      expect(data.missing[0].startsWith("capcert:")).toBe(true);
      expect(callCounts.balance).toBe(0);
      await h.clientMw.callTool(client, "ledger_balance", { account: "acct-100" }, { scopes: ["ledger.read"] });
      const again = h.clientMw.buildMeta({
        toolName: "ledger_balance",
        arguments: { account: "acct-100" },
        scopes: ["ledger.read"],
        present: false,
      });
      const result = await client.callTool({ name: "ledger_balance", arguments: { account: "acct-100" }, _meta: again });
      h.clientMw.verifyResult(result as never, again.caar.hop);
    });
    expect(callCounts.balance).toBe(2);
  });

  it("refuses unknown _meta.caar fields and object hops", async () => {
    const h = new McpHarness();
    const meta = h.clientMw.buildMeta({
      toolName: "ledger_balance",
      arguments: { account: "acct-100" },
      scopes: ["ledger.read"],
    });
    await h.withClient(async (client) => {
      await expectCaarMcpError(
        client.callTool({
          name: "ledger_balance",
          arguments: { account: "acct-100" },
          _meta: { caar: { ...meta.caar, hop_id: "x" } },
        }),
        "malformed",
      );
      await expectCaarMcpError(
        client.callTool({
          name: "ledger_balance",
          arguments: { account: "acct-100" },
          _meta: { caar: { ...meta.caar, hop: decodeHopHeader(meta.caar.hop) } },
        }),
        "malformed",
      );
      await expectCaarMcpError(
        client.callTool({
          name: "ledger_balance",
          arguments: { account: "acct-100" },
          _meta: { caar: { ...meta.caar, v: "caar.mcp/v0" } },
        }),
        "malformed",
      );
    });
    expect(callCounts.balance).toBe(0);
  });
});
