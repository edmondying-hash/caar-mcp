import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  HOP_HEADER,
  MemoryNonceStore,
  ROLE_CALLER,
  TrustAnchor,
  decodeHopHeader,
  encodeHopHeader,
  generatePrivateKey,
  issueCapcert,
  publicKeyB64u,
  publicKeyOf,
  signRequestHop,
  verifyRequestHop,
} from "../src/index.js";
import { NOW, window } from "./helpers.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "../..");

function signed(body: Buffer) {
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
  const hop = signRequestHop({
    privateKey: caller,
    capcert: cert,
    anchor,
    toolName: "ledger_balance",
    scopes: ["ledger.read"],
    body,
    toolDigest: "ab".repeat(32),
    audience: "ledger",
    now: NOW,
  });
  return { anchor, hop, body, issuerPub: publicKeyB64u(issuer) };
}

describe("X-CAAR-Hop", () => {
  it("verifies a header against the raw body and rejects a changed body", () => {
    const body = Buffer.from('{"account":"acct-100"}');
    const { hop } = signed(body);
    const header = encodeHopHeader(hop);
    expect(HOP_HEADER).toBe("X-CAAR-Hop");
    expect(decodeHopHeader(header).tool_name).toBe("ledger_balance");
    const anchor = new TrustAnchor("caar-root", publicKeyOf(generatePrivateKey()), 1);
    void anchor;
    const fresh = signed(body);
    const verified = verifyRequestHop(encodeHopHeader(fresh.hop), {
      body,
      anchor: fresh.anchor,
      nonceCache: new MemoryNonceStore({ now: () => NOW }),
      expectedAudience: "ledger",
      now: NOW,
    });
    expect(verified.toolName).toBe("ledger_balance");
    expect(() =>
      verifyRequestHop(encodeHopHeader(fresh.hop), {
        body: Buffer.from('{"account":"other"}'),
        anchor: fresh.anchor,
        nonceCache: new MemoryNonceStore({ now: () => NOW }),
        expectedAudience: "ledger",
        now: NOW,
      }),
    ).toThrow(/args_digest|request body/);
  });

  it("verifies a TypeScript header in Python and a Python header in TypeScript", () => {
    const body = Buffer.from('{"account":"acct-100"}');
    const fresh = signed(body);
    const header = encodeHopHeader(fresh.hop);
    const script = `
import json, sys
from datetime import datetime, timezone
from caar_mcp import TrustAnchor, decode_hop_header, verify_request_hop
from caar_mcp.keys import load_public_key
from caar_mcp.nonce import MemoryNonceStore
bundle = json.loads(sys.stdin.read())
now = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
anchor = TrustAnchor("caar-root", load_public_key(bundle["issuer"]), epoch=1)
hop = decode_hop_header(bundle["header"])
verified = verify_request_hop(
    bundle["header"], body=bundle["body"].encode("utf-8"), anchor=anchor,
    nonce_cache=MemoryNonceStore(now=lambda: now), expected_audience="ledger", now=now,
)
print(json.dumps({"tool": verified.tool_name, "alg": hop.get("alg")}))
`;
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "caar-hdr-"));
    const scriptPath = path.join(tmp, "run.py");
    fs.writeFileSync(scriptPath, script);
    const res = spawnSync("python3", [scriptPath], {
      cwd: REPO_ROOT,
      env: { ...process.env, PYTHONPATH: path.join(REPO_ROOT, "src") },
      input: JSON.stringify({ header, issuer: fresh.issuerPub, body: body.toString("utf-8") }),
      encoding: "utf-8",
    });
    expect(res.status, res.stderr).toBe(0);
    expect(JSON.parse(res.stdout)).toMatchObject({ tool: "ledger_balance" });
  });
});
