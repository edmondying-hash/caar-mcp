/**
 * REST hop, not MCP. Run from typescript/: npx tsx examples/rest_hop.ts
 *
 * The hop is the X-CAAR-Hop header: the compact v1 token. `adg` is SHA-256 of
 * the raw request body and `ctx` binds the method and path. The first call
 * also sends X-CAAR-Present; after that the server's ArtifactCache resolves the
 * CapCert by digest and the token alone is enough.
 */

import {
  ArtifactCache,
  HOP_HEADER,
  MemoryNonceStore,
  PRESENT_HEADER,
  ROLE_CALLER,
  TrustAnchor,
  generatePrivateKey,
  issueCapcert,
  publicKeyB64u,
  publicKeyOf,
  requestHeaders,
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
const sign = () =>
  signRequestHop({
    privateKey: caller,
    capcert: cert,
    anchor,
    toolName: "ledger_balance",
    scopes: ["ledger.read"],
    body,
    toolDigest: "ab".repeat(32),
    audience: "ledger",
    method: "POST",
    target: "/v1/balance",
    now,
  });
const cache = new ArtifactCache();
const nonceCache = new MemoryNonceStore({ now: () => now });
const serve = (headers: Record<string, string>) =>
  verifyRequestHop(headers[HOP_HEADER], {
    presentHeader: headers[PRESENT_HEADER] ?? null,
    body,
    method: "POST",
    target: "/v1/balance",
    anchor,
    nonceCache,
    cache,
    expectedAudience: "ledger",
    now,
  });

const first = requestHeaders(sign(), { present: true });
const verified = serve(first);
console.log(`${HOP_HEADER}: ${first[HOP_HEADER].slice(0, 48)}... (${first[HOP_HEADER].length} bytes)`);
console.log(`${PRESENT_HEADER}: ${(first[PRESENT_HEADER] ?? "").length} bytes on the first call`);
serve(requestHeaders(sign()));
console.log(`verified ${verified.toolName} for ${body.length} body bytes; second call sent only ${HOP_HEADER}`);
