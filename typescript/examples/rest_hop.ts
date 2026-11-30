/**
 * REST hop, not MCP. Run from typescript/: npx tsx examples/rest_hop.ts
 *
 * The hop is the X-CAAR-Hop header. args_digest is SHA-256 of the raw body.
 */

import {
  HOP_HEADER,
  MemoryNonceStore,
  ROLE_CALLER,
  TrustAnchor,
  encodeHopHeader,
  generatePrivateKey,
  issueCapcert,
  publicKeyB64u,
  publicKeyOf,
  signRequestHop,
  verifyRequestHop,
} from "../src/index.js";

const now = new Date("2026-11-28T12:00:00Z");
const issuer = generatePrivateKey();
const caller = generatePrivateKey();
const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
const cert = issueCapcert({
  issuerPrivateKey: issuer,
  issuerId: "caar-root",
  subjectId: "caller",
  subjectPublicKey: publicKeyB64u(caller),
  epoch: 1,
  notBefore: new Date(now.getTime() - 60_000),
  notAfter: new Date(now.getTime() + 3_600_000),
  allowedTools: ["ledger_balance"],
  allowedScopes: ["ledger.read"],
  role: ROLE_CALLER,
  toolDigests: { ledger_balance: "ab".repeat(32) },
});
const body = Buffer.from('{"account":"acct-100"}');
const hop = signRequestHop({
  privateKey: caller,
  capcert: cert,
  anchor,
  toolName: "ledger_balance",
  scopes: ["ledger.read"],
  body,
  toolDigest: "ab".repeat(32),
  audience: "ledger",
  now,
});
const header = encodeHopHeader(hop);
const verified = verifyRequestHop(header, {
  body,
  anchor,
  nonceCache: new MemoryNonceStore({ now: () => now }),
  expectedAudience: "ledger",
  now,
});
console.log(`${HOP_HEADER}: ${header.slice(0, 48)}...`);
console.log(`verified ${verified.toolName} for ${body.length} body bytes`);
