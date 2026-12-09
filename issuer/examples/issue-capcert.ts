/**
 * Ask the issuer for a caller CapCert and verify it against the party root (rootedTenBackend).
 *
 * From issuer/, after the server is running:
 *   ISSUER_URL=http://127.0.0.1:8080 API_KEY=cak_... npx tsx examples/issue-capcert.ts
 */

import {
  generatePrivateKey,
  publicKeyB64u,
  signBytes,
  verifyCapcert,
  type CapCert,
} from "caar-mcp";
import { anchorFromTrust } from "./root-pin.js";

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

const trust = (await (await fetch(new URL("/v1/trust", url))).json()) as { root: unknown };
const { anchor: registry } = anchorFromTrust(trust);
const revocationResponse = await fetch(new URL("/v1/revocations", url));
const revocations = (await revocationResponse.json()) as { revoked?: string[] };
const verified = verifyCapcert(issueBody.capcert, registry, { revoked: new Set(revocations.revoked ?? []) });
process.stdout.write(
  `issued ${verified.cert_id} role=${verified.role} issuer_key_id=${String(verified.issuer_key_id)} party=${verified.issuer_id}\n`,
);
process.stdout.write("verified under the pinned root and its delegations\n");
