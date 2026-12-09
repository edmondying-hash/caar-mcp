/**
 * One measured v1 hop for the active issuer key.
 *
 * The subject is a throwaway Ed25519 key and the hop is depth 1; neither is
 * published. `xCaarHopBytes` is the `X-CAAR-Hop` token, the only header a
 * warm server needs. `xCaarPresentBytes` is the one-time `X-CAAR-Present`
 * (the CapCert by value), whose size follows the issuer alg. Compare both to
 * the 8 KB Nginx default line limit.
 */

import {
  CTX_MCP,
  Ed25519Signer,
  encodePresentHeader,
  issueCapcertAsync,
  signHop,
  type Signer,
} from "caar-mcp";

export const NGINX_HEADER_LIMIT = 8 * 1024;

const SAMPLE_DIGEST = "ab".repeat(32);

export interface IssuerPreview {
  issuerAlg: string;
  subjectAlg: "EdDSA";
  xCaarHopBytes: number;
  xCaarPresentBytes: number;
}

export async function measureSampleHop(options: {
  partyId: string;
  epoch: number;
  issuer: Signer;
  anchor: unknown;
}): Promise<IssuerPreview> {
  const subject = new Ed25519Signer(null, "sample-subject");
  const now = new Date();
  const notBefore = new Date(Math.floor(now.getTime() / 1000) * 1000);
  const cert = await issueCapcertAsync({
    issuerPrivateKey: options.issuer,
    issuerId: options.partyId,
    issuerPartyId: options.partyId,
    subjectId: "sample-caller",
    subjectPublicKey: subject.publicKeyB64u(),
    subjectAlg: "EdDSA",
    epoch: options.epoch,
    notBefore,
    notAfter: new Date(notBefore.getTime() + 300_000),
    allowedTools: ["book.top"],
    allowedScopes: ["ledger.read"],
    role: "caller",
    toolDigests: { "book.top": SAMPLE_DIGEST },
    anchor: "ten",
    includeAlg: true,
    issuerKeyId: options.issuer.keyId || null,
  });
  const hop = signHop({
    privateKey: subject,
    capcert: cert,
    anchor: options.anchor,
    toolName: "book.top",
    scopes: ["ledger.read"],
    arguments: { account: "acct-100" },
    toolDigest: SAMPLE_DIGEST,
    audience: "ledger",
    ctx: CTX_MCP,
    now,
    ttlMs: 60_000,
  });
  return {
    issuerAlg: options.issuer.alg,
    subjectAlg: "EdDSA",
    xCaarHopBytes: hop.token.length,
    xCaarPresentBytes: encodePresentHeader(hop.presentation()).length,
  };
}
