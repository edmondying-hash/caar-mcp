/**
 * Ask the issuer for a caller CapCert and verify it with TEN's ten backend.
 *
 * From issuer/, after the server is running:
 *   ISSUER_URL=http://127.0.0.1:8080 API_KEY=cak_... npx tsx examples/issue-capcert.ts
 */

import {
  PartyIssuerKey,
  TenTrustBackend,
  TrustAnchorRegistry,
  canonicalize,
  generatePrivateKey,
  loadPublicKey,
  publicKeyB64u,
  signBytes,
  verifyBytes,
  verifyCapcert,
  type CapCert,
} from "caar-mcp";

const url = process.env.ISSUER_URL ?? "";
const apiKey = process.env.API_KEY ?? "";
if (url === "" || apiKey === "") {
  process.stderr.write("Set ISSUER_URL and API_KEY\n");
  process.exit(1);
}

const subjectId = process.env.SUBJECT_ID ?? "adapter-1";
const role = process.env.ROLE ?? "caller";
const scopes = (process.env.SCOPES ?? "trade.read").split(",").filter((item) => item.length > 0);
const tools = (process.env.TOOLS ?? "book.top").split(",").filter((item) => item.length > 0);
const ttl = Number(process.env.TTL_SECONDS ?? "300");

const subject = generatePrivateKey();
const payload = {
  subject_id: subjectId,
  subject_public_key: publicKeyB64u(subject),
  role,
  allowed_scopes: scopes,
  allowed_tools: tools,
  ttl_seconds: ttl,
};
const raw = Buffer.from(JSON.stringify(payload));
const issued = await fetch(new URL("/v1/capcerts", url), {
  method: "POST",
  headers: {
    "content-type": "application/json",
    authorization: `Bearer ${apiKey}`,
    "x-caar-pop": signBytes(subject, raw),
  },
  body: raw,
});
const issueBody = (await issued.json()) as { ok?: boolean; error?: string; capcert?: CapCert };
if (!issued.ok || issueBody.capcert === undefined) {
  process.stderr.write(`issuance failed ${issued.status} ${JSON.stringify(issueBody)}\n`);
  process.exit(1);
}

const trustResponse = await fetch(new URL("/v1/trust", url));
const trust = (await trustResponse.json()) as {
  party_id: string;
  keys: Array<{ key_id: string; alg: string; public_key: string; epoch: number; revoked: boolean }>;
  signatures: Array<{ key_id: string; signature: string }>;
};
const { signatures, ...signed } = trust;
const active = trust.keys.find((key) => key.revoked !== true);
const signature = signatures.find((item) => item.key_id === active?.key_id);
if (active === undefined || signature === undefined) {
  process.stderr.write("trust document has no active key signature\n");
  process.exit(1);
}
verifyBytes(loadPublicKey(active.public_key), signature.signature, canonicalize(signed), "capcert");
const registry = new TrustAnchorRegistry([
  new TenTrustBackend(null, {
    parties: trust.keys.map(
      (key) =>
        new PartyIssuerKey(trust.party_id, key.public_key, key.epoch, {
          alg: key.alg,
          keyId: key.key_id,
          revoked: key.revoked,
        }),
    ),
  }),
]);
const revocationResponse = await fetch(new URL("/v1/revocations", url));
const revocations = (await revocationResponse.json()) as { revoked?: string[] };
const verified = verifyCapcert(issueBody.capcert, registry, { revoked: new Set(revocations.revoked ?? []) });
process.stdout.write(
  `issued ${verified.cert_id} role=${verified.role} issuer_key_id=${String(verified.issuer_key_id)} party=${verified.issuer_id}\n`,
);
process.stdout.write("verified under the published ten keys\n");
