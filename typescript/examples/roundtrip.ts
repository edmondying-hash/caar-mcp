/**
 * Minimal MCP server and client wired with CAAR attestation in TypeScript.
 *
 * Run from `typescript/`:
 *   npx tsx examples/roundtrip.ts
 */

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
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
} from "../src/index.js";

function ledgerBalance(args: Record<string, unknown>): string {
  return args.account === "acct-100" ? "1280.00" : "0.00";
}

async function main(): Promise<void> {
  const now = (): Date => new Date();

  const issuer = generatePrivateKey();
  const anchor = new TrustAnchor("caar-root-demo", publicKeyOf(issuer), 1);
  const issuedAt = now();
  const serverKey = generatePrivateKey();
  const clientKey = generatePrivateKey();

  const server = new Server(
    { name: "ledger-demo", version: "0.4.0" },
    { capabilities: { tools: {} } },
  );
  const attested = new AttestedTools(server);
  attested.register({
    name: "ledger_balance",
    description: "Posted balance for a demo account. Not a ledger and not a shell.",
    inputSchema: {
      type: "object",
      properties: { account: { type: "string" } },
      required: ["account"],
      additionalProperties: false,
    },
    scopes: ["ledger.read"],
    fn: ledgerBalance,
  });

  const digest = attested.digest("ledger_balance");
  const notBefore = new Date(issuedAt.getTime() - 1000);
  const expiresAt = new Date(issuedAt.getTime() + 60 * 60 * 1000);

  const serverCert = issueCapcert({
    issuerPrivateKey: issuer,
    issuerId: anchor.issuerId,
    subjectId: "ledger-server",
    subjectPublicKey: publicKeyB64u(serverKey),
    epoch: anchor.epoch,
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
    subjectId: "ledger-client",
    subjectPublicKey: publicKeyB64u(clientKey),
    epoch: anchor.epoch,
    notBefore,
    expiresAt,
    allowedTools: ["ledger_balance"],
    allowedScopes: ["ledger.read"],
    role: ROLE_CALLER,
  });

  attachCaarServerMiddleware({
    anchor,
    attested,
    serverPrivateKey: serverKey,
    serverCapcert: serverCert,
    now,
  });

  const clientMw = new CaarClientMiddleware({
    privateKey: clientKey,
    capcert: clientCert,
    anchor,
    serverCapcert: serverCert,
    now,
  });

  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "ledger-client", version: "0.4.0" });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  try {
    const result = await clientMw.callTool(
      client,
      "ledger_balance",
      { account: "acct-100" },
      { scopes: ["ledger.read"] },
    );
    const receipt = (result._meta as { caar: { receipt: { receipt_id: string; status: string; tool_name: string } } }).caar.receipt;
    console.log(`balance: ${(result.content as Array<{ text: string }>)[0].text}`);
    console.log(`receipt: ${receipt.receipt_id} status=${receipt.status} tool=${receipt.tool_name}`);
    console.log("server CapCert subject verified; receipt signature matched that subject key");
    console.log("demo keys were ephemeral; replace generatePrivateKey() with a PEM before any real issuer");
  } finally {
    await client.close();
    await server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
