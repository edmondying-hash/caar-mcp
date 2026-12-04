import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  ALG_SLHDSA_SHA2_128S,
  AlgMismatch,
  ArgsDigestMismatch,
  ArtifactCache,
  ArtifactUnknown,
  AudienceMismatch,
  DEFAULT_HEADER_BUDGET,
  HOP_HEADER,
  Malformed,
  MemoryNonceStore,
  PRESENT_HEADER,
  ROLE_CALLER,
  TrustAnchor,
  buildPresentation,
  decodeHopHeader,
  decodePresentHeader,
  encodePresentHeader,
  generatePrivateKey,
  issueCapcert,
  loadPublicKey,
  publicKeyB64u,
  publicKeyOf,
  requestHeaders,
  signRequestHop,
  verifyHop,
  verifyRequestHop,
} from "../src/index.js";
import { NOW, window } from "./helpers.js";
import { forge } from "./hopkit.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "../..");
const BODY = Buffer.from('{"account":"acct-100"}');

function setup() {
  const issuer = generatePrivateKey();
  const caller = generatePrivateKey();
  const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
  const [notBefore, notAfter] = window(NOW);
  const cert = issueCapcert({
    issuerPrivateKey: issuer,
    issuerId: "caar-root",
    subjectId: "caller",
    subjectPublicKey: publicKeyB64u(caller),
    epoch: 1,
    notBefore,
    notAfter,
    allowedTools: ["ledger_balance"],
    allowedScopes: ["ledger.read"],
    role: ROLE_CALLER,
    toolDigests: { ledger_balance: "ab".repeat(32) },
  });
  const sign = (body: Buffer = BODY, method = "POST", target = "/v1/balance") =>
    signRequestHop({
      privateKey: caller,
      capcert: cert,
      anchor,
      toolName: "ledger_balance",
      scopes: ["ledger.read"],
      body,
      toolDigest: "ab".repeat(32),
      audience: "ledger",
      method,
      target,
      now: NOW,
    });
  return { anchor, cert, caller, sign, issuerPub: publicKeyB64u(issuer) };
}

function serve(
  anchor: TrustAnchor,
  headers: Record<string, string>,
  extra: { body?: Buffer; method?: string; target?: string; cache?: ArtifactCache; nonceCache?: MemoryNonceStore } = {},
) {
  return verifyRequestHop(headers[HOP_HEADER], {
    presentHeader: headers[PRESENT_HEADER] ?? null,
    body: extra.body ?? BODY,
    method: extra.method ?? "POST",
    target: extra.target ?? "/v1/balance",
    anchor,
    nonceCache: extra.nonceCache ?? new MemoryNonceStore({ now: () => NOW }),
    cache: extra.cache ?? null,
    expectedAudience: "ledger",
    now: NOW,
  });
}

describe("X-CAAR-Hop / X-CAAR-Present", () => {
  it("binds the raw body, method and target", () => {
    const { anchor, sign } = setup();
    const hop = sign();
    const headers = requestHeaders(hop, { present: true });
    expect(HOP_HEADER).toBe("X-CAAR-Hop");
    expect(PRESENT_HEADER).toBe("X-CAAR-Present");
    expect(decodeHopHeader(headers[HOP_HEADER]).tool).toBe("ledger_balance");
    expect(decodeHopHeader(headers[HOP_HEADER]).ctx).toBe("http:POST /v1/balance");
    expect(serve(anchor, headers).toolName).toBe("ledger_balance");
    expect(() => serve(anchor, headers, { body: Buffer.from('{"account":"other"}') })).toThrow(ArgsDigestMismatch);
    expect(() => serve(anchor, headers, { method: "PUT" })).toThrow(AudienceMismatch);
    expect(() => serve(anchor, headers, { target: "/v1/admin" })).toThrow(AudienceMismatch);
  });

  it("sends only the token once the server cache is warm", () => {
    const { anchor, sign } = setup();
    const cache = new ArtifactCache();
    const nonceCache = new MemoryNonceStore({ now: () => NOW });
    expect(() => serve(anchor, requestHeaders(sign()), { cache, nonceCache })).toThrow(ArtifactUnknown);
    serve(anchor, requestHeaders(sign(), { present: true }), { cache, nonceCache });
    const warm = requestHeaders(sign());
    expect(Object.keys(warm)).toEqual([HOP_HEADER]);
    serve(anchor, warm, { cache, nonceCache });
  });

  it("omits X-CAAR-Present when it would not fit the header budget", () => {
    const { sign } = setup();
    const hop = sign();
    expect(PRESENT_HEADER in requestHeaders(hop, { present: true, budget: 64 })).toBe(false);
    expect(DEFAULT_HEADER_BUDGET).toBe(7680);
    const encoded = encodePresentHeader(hop.presentation());
    expect(decodePresentHeader(encoded)).toEqual(hop.presentation());
    expect(() => decodePresentHeader(`${encoded}=`)).toThrow();
  });

  it("refuses SLH-DSA hop tokens on HTTP headers and still verifies them on the body path's alg check", () => {
    const { anchor, caller, sign } = setup();
    const hop = sign();
    const slh = forge(hop.token, caller, { alg: ALG_SLHDSA_SHA2_128S });
    expect(() => requestHeaders({ ...hop, token: slh })).toThrow(Malformed);
    expect(() => decodeHopHeader(slh)).toThrow(/body-only/);
    expect(() =>
      verifyRequestHop(slh, {
        body: BODY,
        method: "POST",
        target: "/v1/balance",
        anchor,
        nonceCache: new MemoryNonceStore({ now: () => NOW }),
        expectedAudience: "ledger",
        now: NOW,
      }),
    ).toThrow(/X-CAAR-Hop/);
    expect(() =>
      verifyHop(slh, {
        anchor,
        now: NOW,
        nonceCache: new MemoryNonceStore({ now: () => NOW }),
        expectedAudience: "ledger",
        expectedCtx: "http:POST /v1/balance",
        body: BODY,
        presentation: hop.presentation(),
      }),
    ).toThrow(AlgMismatch);
    const present = encodePresentHeader(buildPresentation(hop.capcerts, [slh]));
    expect(() =>
      verifyRequestHop(hop.token, {
        presentHeader: present,
        body: BODY,
        method: "POST",
        target: "/v1/balance",
        anchor,
        nonceCache: new MemoryNonceStore({ now: () => NOW }),
        expectedAudience: "ledger",
        now: NOW,
      }),
    ).toThrow(/X-CAAR-Present/);
    expect(() =>
      requestHeaders(
        { ...hop, presentation: () => buildPresentation(hop.capcerts, [slh]) },
        { present: true },
      ),
    ).toThrow(/X-CAAR-Present/);
  });

  it("verifies a TypeScript header in Python and a Python header in TypeScript", () => {
    const fresh = setup();
    const headers = requestHeaders(fresh.sign(), { present: true });
    const script = `
import json, sys
from datetime import datetime, timedelta, timezone
from caar_mcp import (
    ROLE_CALLER, TrustAnchor, generate_private_key, issue_capcert, public_key_b64u,
    request_headers, sign_request_hop, verify_request_hop,
)
from caar_mcp.keys import load_public_key
from caar_mcp.nonce import MemoryNonceStore
bundle = json.loads(sys.stdin.read())
now = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
anchor = TrustAnchor("caar-root", load_public_key(bundle["issuer"]), epoch=1)
h = bundle["headers"]
verified = verify_request_hop(
    h["X-CAAR-Hop"], present_header=h.get("X-CAAR-Present"), body=bundle["body"].encode("utf-8"),
    method="POST", target="/v1/balance", anchor=anchor,
    nonce_cache=MemoryNonceStore(now=lambda: now), expected_audience="ledger", now=now,
)
issuer = generate_private_key()
caller = generate_private_key()
cert = issue_capcert(
    issuer_private_key=issuer, issuer_id="caar-root", subject_id="py-caller",
    subject_public_key=public_key_b64u(caller), epoch=1,
    not_before=now - timedelta(minutes=1), not_after=now + timedelta(hours=1),
    allowed_tools=["ledger_balance"], allowed_scopes=["ledger.read"], role=ROLE_CALLER,
    tool_digests={"ledger_balance": "ab" * 32},
)
hop = sign_request_hop(
    private_key=caller, capcert=cert, anchor=TrustAnchor("caar-root", issuer.public_key(), epoch=1),
    tool_name="ledger_balance", scopes=["ledger.read"], body=bundle["body"].encode("utf-8"),
    tool_digest="ab" * 32, audience="ledger", method="POST", target="/v1/balance", now=now,
)
print(json.dumps({"tool": verified.tool_name, "issuer": public_key_b64u(issuer), "headers": request_headers(hop, present=True)}))
`;
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "caar-hdr-"));
    try {
      const scriptPath = path.join(tmp, "run.py");
      fs.writeFileSync(scriptPath, script);
      const res = spawnSync("python3", [scriptPath], {
        cwd: REPO_ROOT,
        env: { ...process.env, PYTHONPATH: path.join(REPO_ROOT, "src") },
        input: JSON.stringify({ headers, issuer: fresh.issuerPub, body: BODY.toString("utf-8") }),
        encoding: "utf-8",
      });
      expect(res.status, res.stderr).toBe(0);
      const out = JSON.parse(res.stdout) as { tool: string; issuer: string; headers: Record<string, string> };
      expect(out.tool).toBe("ledger_balance");
      const pyAnchor = new TrustAnchor("caar-root", loadPublicKey(out.issuer), 1);
      expect(serve(pyAnchor, out.headers).toolName).toBe("ledger_balance");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
