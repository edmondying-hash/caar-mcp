/**
 * Demo-mode call: issue a short caller cert, call echo, replay the hop, tamper the body.
 *
 * The first call sends X-CAAR-Hop and X-CAAR-Present (the CapCert by value).
 * Later calls send only the token: the server's ArtifactCache resolves the
 * CapCert by digest.
 *
 * The server must be started with CAAR_ISSUER_MODE=demo and CAAR_ISSUER_DEMO_TOOLS=1.
 * The API key's policy must allow subject demo-caller, tool echo, scope demo.echo.
 *
 *   ISSUER_URL=http://127.0.0.1:8080 API_KEY=cak_... npx tsx examples/demo-call.ts
 */

import {
  PartyIssuerKey,
  TenTrustBackend,
  TrustAnchorRegistry,
  HOP_HEADER,
  PRESENT_HEADER,
  requestHeaders,
  generatePrivateKey,
  type CapCert,
  publicKeyB64u,
  signBytes,
  signRequestHop,
} from "caar-mcp";

const url = process.env.ISSUER_URL ?? "";
const apiKey = process.env.API_KEY ?? "";
if (url === "" || apiKey === "") {
  process.stderr.write("Set ISSUER_URL and API_KEY\n");
  process.exit(1);
}

const subject = generatePrivateKey();
const request = {
  subject_id: "demo-caller",
  subject_public_key: publicKeyB64u(subject),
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
    "x-caar-pop": signBytes(subject, rawRequest),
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
const trust = (await (await fetch(new URL("/v1/trust", url))).json()) as {
  party_id: string;
  keys: Array<{ key_id: string; alg: string; public_key: string; epoch: number; revoked: boolean }>;
};
const anchor = new TrustAnchorRegistry([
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
const first = requestHeaders(sign(), { present: true });
const success = await call(body, first);
process.stdout.write(
  `success ${success.status} ${JSON.stringify(success.result)} ` +
    `(${HOP_HEADER} ${first[HOP_HEADER]?.length ?? 0} B, ${PRESENT_HEADER} ${first[PRESENT_HEADER]?.length ?? 0} B)\n`,
);
const replay = await call(body, first);
process.stdout.write(`replay ${replay.status} ${replay.error}\n`);
const tamperHop = requestHeaders(sign());
const tampered = await call(Buffer.from(JSON.stringify({ text: "hello!" })), tamperHop);
process.stdout.write(`tamper ${tampered.status} ${tampered.error}\n`);
if (success.status !== 200 || replay.error !== "replay" || tampered.error !== "args_digest_mismatch") {
  process.exit(1);
}
