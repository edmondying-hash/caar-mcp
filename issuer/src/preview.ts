/**
 * One measured X-CAAR-Hop for the active issuer key.
 *
 * The subject is a throwaway Ed25519 key. The hop is depth 1 and is not
 * published. Callers use the byte length to see whether the header fits the
 * 8 KB Nginx default. A post-quantum subject is not part of this sample.
 */

import {
  Ed25519Signer,
  encodeHopHeader,
  issueCapcert,
  signHop,
  type SyncSigner,
} from "caar-mcp";

export const NGINX_HEADER_LIMIT = 8 * 1024;

const SAMPLE_DIGEST = "ab".repeat(32);

export interface IssuerPreview {
  issuerAlg: string;
  subjectAlg: "EdDSA";
  xCaarHopBytes: number;
}

export function measureSampleHop(options: {
  partyId: string;
  epoch: number;
  issuer: SyncSigner;
  anchor: unknown;
}): IssuerPreview {
  const subject = new Ed25519Signer(null, "sample-subject");
  const now = new Date();
  const notBefore = new Date(Math.floor(now.getTime() / 1000) * 1000);
  const cert = issueCapcert({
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
    now,
    ttlMs: 60_000,
    includeAlg: true,
  });
  return {
    issuerAlg: options.issuer.alg,
    subjectAlg: "EdDSA",
    xCaarHopBytes: encodeHopHeader(hop).length,
  };
}
