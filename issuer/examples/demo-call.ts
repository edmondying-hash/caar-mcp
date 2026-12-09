/**
 * Demo-mode call: issue a short caller cert, call echo, replay the hop, tamper the body.
 *
 * The first call sends X-CAAR-Hop and X-CAAR-Present (the CapCert by value).
 * Later calls send only the token: the server's ArtifactCache resolves the
 * CapCert by digest. When the presentation does not fit one header line, it
 * is sent first as the JSON body of POST /demo/present.
 *
 * The trust document (GET /v1/trust, caar.ten-trust/v1) is checked against a
 * root pin in CAAR_ROOT_PIN (JSON {key_id, alg, public_key}). Without it the
 * example trusts the root it was just served (trust on first use) and warns.
 *
 *   SUBJECT_ALG=ML-DSA-65   certify a PQ subject (demo issuer with
 *                           CAAR_ISSUER_ALLOW_PQ_SUBJECTS=1 only)
 *
 * The server must be started with CAAR_ISSUER_MODE=demo and CAAR_ISSUER_DEMO_TOOLS=1.
 * The API key's policy must allow subject demo-caller, tool echo, scope demo.echo.
 *
 *   ISSUER_URL=http://127.0.0.1:8080 API_KEY=cak_... npx tsx examples/demo-call.ts
 */

import { KeyObject } from "node:crypto";
import {
  HOP_HEADER,
  PRESENT_HEADER,
  requestHeaders,
  generatePrivateKey,
  generatePqSigner,
  type CapCert,
  type SyncSigner,
  type PqAlgorithm,
  publicKeyB64u,
  signBytes,
  signRequestHop,
} from "caar-mcp";
import { anchorFromTrust } from "./root-pin.js";

const url = process.env.ISSUER_URL ?? "";
const apiKey = process.env.API_KEY ?? "";
if (url === "" || apiKey === "") {
  process.stderr.write("Set ISSUER_URL and API_KEY\n");
  process.exit(1);
}

const subjectAlg = process.env.SUBJECT_ALG ?? "EdDSA";
if (!["EdDSA", "ML-DSA-65", "ML-DSA-65-Ed25519"].includes(subjectAlg)) {
  process.stderr.write("SUBJECT_ALG must be EdDSA, ML-DSA-65, or ML-DSA-65-Ed25519\n");
  process.exit(2);
}
const subject: KeyObject | SyncSigner =
  subjectAlg === "EdDSA" ? generatePrivateKey() : generatePqSigner(subjectAlg as PqAlgorithm);
const subjectPublic =
  subject instanceof KeyObject ? publicKeyB64u(subject) : (subject as SyncSigner).publicKeyB64u();
const request = {
  subject_id: "demo-caller",
  subject_public_key: subjectPublic,
  ...(subjectAlg === "EdDSA" ? {} : { subject_alg: subjectAlg }),
  role: "caller",
  allowed_scopes: ["demo.echo"],
  allowed_tools: ["echo"],
  ttl_seconds: 300,
};
const rawRequest = Buffer.from(JSON.stringify(request));
const issued = await fetch(new URL("/v1/capcerts", url), {
  method: "POST",
  headers: {
    "content-type": "application/json",
    authorization: `Bearer ${apiKey}`,
    "x-caar-pop":
      subject instanceof KeyObject
        ? signBytes(subject, rawRequest)
        : Buffer.from((subject as SyncSigner).signSync(rawRequest)).toString("base64url"),
  },
  body: rawRequest,
});
const issueBody = (await issued.json()) as { capcert?: CapCert; error?: string };
if (!issued.ok || issueBody.capcert === undefined) {
  process.stderr.write(`issuance failed ${issued.status} ${JSON.stringify(issueBody)}\n`);
  process.exit(1);
}

const demo = (await (await fetch(new URL("/demo", url))).json()) as {
  audience: string;
  tools: Array<{ name: string; digest: string }>;
};
const echo = demo.tools.find((tool) => tool.name === "echo");
if (echo === undefined) {
  process.stderr.write("demo server did not publish echo\n");
  process.exit(1);
}
const trust = (await (await fetch(new URL("/v1/trust", url))).json()) as { root: unknown };
const { anchor } = anchorFromTrust(trust);

async function call(
  body: Buffer,
  caar: Record<string, string>,
): Promise<{ status: number; error?: string; result?: unknown }> {
  const response = await fetch(new URL("/demo/call", url), {
    method: "POST",
    headers: { "content-type": "application/json", ...caar },
    body,
  });
  const json = (await response.json()) as { error?: string; result?: unknown };
  return { status: response.status, error: json.error, result: json.result };
}

const body = Buffer.from(JSON.stringify({ text: "hello" }));
const capcert = issueBody.capcert;
const sign = () =>
  signRequestHop({
    privateKey: subject,
    capcert,
    anchor,
    toolName: "echo",
    scopes: ["demo.echo"],
    body,
    toolDigest: echo.digest,
    audience: demo.audience,
    method: "POST",
    target: "/demo/call",
  });
const firstHop = sign();
const first = requestHeaders(firstHop, { present: true });
let presentNote = "";
if (first[PRESENT_HEADER] === undefined) {
  // The presentation does not fit one header line (PQ issuer and/or PQ subject):
  // upload it in the body of POST /demo/present, then send only the token.
  const presentation = JSON.stringify(firstHop.presentation());
  const uploaded = await fetch(new URL("/demo/present", url), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: presentation,
  });
  if (uploaded.status !== 200) {
    process.stderr.write(`POST /demo/present failed ${uploaded.status}\n`);
    process.exit(1);
  }
  presentNote = `body ${Buffer.byteLength(presentation)} B via POST /demo/present`;
} else {
  presentNote = `${first[PRESENT_HEADER].length} B in header`;
}
const success = await call(body, first);
process.stdout.write(
  `success ${success.status} ${JSON.stringify(success.result)} ` +
    `(${HOP_HEADER} ${first[HOP_HEADER]?.length ?? 0} B, ${PRESENT_HEADER} ${presentNote})\n`,
);
const replay = await call(body, first);
process.stdout.write(`replay ${replay.status} ${replay.error}\n`);
const tamperHop = requestHeaders(sign());
const tampered = await call(Buffer.from(JSON.stringify({ text: "hello!" })), tamperHop);
process.stdout.write(`tamper ${tampered.status} ${tampered.error}\n`);
if (success.status !== 200 || replay.error !== "replay" || tampered.error !== "args_digest_mismatch") {
  process.exit(1);
}
