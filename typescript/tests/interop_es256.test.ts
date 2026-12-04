/**
 * Python <-> TypeScript interop for ES256 signatures and for EdDSA documents
 * that carry `alg` and `issuer_key_id`.
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  ES256Signer,
  Ed25519Signer,
  FunctionRegistry,
  MemoryNonceStore,
  ROLE_CALLER,
  ROLE_SERVER,
  TrustAnchor,
  generatePrivateKey,
  issueFunctionCapcert,
  loadPublicKey,
  publicKeyB64u,
  CTX_FUNCTIONS,
  signHop,
  signReceipt,
  signToolManifest,
  verifyCapcert,
  verifyHop,
  verifyReceipt,
  verifyToolManifest,
} from "../src/index.js";
import type { PresentationWire } from "../src/index.js";
import { NOW, SCHEMA, ledgerBalance, window } from "./helpers.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "../..");
const PY_SRC = path.join(REPO_ROOT, "src");

function runPython(script: string, inputJson?: unknown): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-py-es256-"));
  try {
    const scriptPath = path.join(tmpDir, "run.py");
    fs.writeFileSync(scriptPath, script, "utf-8");
    const res = spawnSync("python3", [scriptPath], {
      cwd: REPO_ROOT,
      env: { ...process.env, PYTHONPATH: PY_SRC },
      input: inputJson === undefined ? undefined : JSON.stringify(inputJson),
      encoding: "utf-8",
    });
    if (res.status !== 0) {
      throw new Error(`python3 failed (exit ${res.status}):\n${res.stderr}`);
    }
    return res.stdout.trim();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function pythonAvailable(): boolean {
  const res = spawnSync("python3", ["-c", "import caar_mcp; print(caar_mcp.__version__)"], {
    cwd: REPO_ROOT,
    env: { ...process.env, PYTHONPATH: PY_SRC },
    encoding: "utf-8",
  });
  return res.status === 0 && res.stdout.trim() === "0.6.0";
}

const PY_SIGN = `
import json
from datetime import datetime, timedelta, timezone
from caar_mcp import (
    ES256Signer, Ed25519Signer, FunctionRegistry, ROLE_CALLER, ROLE_SERVER,
    generate_private_key, issue_function_capcert, public_key_b64u, sign_hop,
    sign_receipt, sign_tool_manifest,
)
from caar_mcp.receipt import result_digest_from_wire

now = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
schema = {
    "type": "object",
    "properties": {"account": {"type": "string"}},
    "required": ["account"],
    "additionalProperties": False,
}
reg = FunctionRegistry()
def ledger_balance(account: str) -> str:
    return "1280.00" if account == "acct-100" else "0.00"
reg.register(ledger_balance, name="ledger_balance", description="Posted balance for a demo account.", parameters=schema, scopes=["ledger.read"])
nb, exp = now - timedelta(minutes=1), now + timedelta(hours=1)

issuer = ES256Signer(key_id="iss-es")
server = ES256Signer(key_id="srv-es")
caller = ES256Signer(key_id="cli-es")
server_cert = issue_function_capcert(
    reg, issuer_private_key=issuer, issuer_id="caar-root", subject_id="py-ledger",
    subject_public_key=public_key_b64u(server), epoch=1, not_before=nb, not_after=exp,
    role=ROLE_SERVER, cert_id="py-server-es",
)
caller_cert = issue_function_capcert(
    reg, issuer_private_key=issuer, issuer_id="caar-root", subject_id="py-caller",
    subject_public_key=public_key_b64u(caller), epoch=1, not_before=nb, not_after=exp,
    role=ROLE_CALLER, cert_id="py-caller-es",
)
from caar_mcp import TrustAnchor, verify_hop
anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1, key_id="iss-es")
manifest = sign_tool_manifest(
    private_key=server, capcert=server_cert, anchor=anchor, registry=reg,
    service_id="py-ledger", now=now,
)
hop = sign_hop(
    private_key=caller, capcert=caller_cert, anchor=anchor, tool_name="ledger_balance",
    scopes=["ledger.read"], arguments={"account": "acct-100"},
    tool_digest=caller_cert["tool_digests"]["ledger_balance"], audience="py-ledger",
    ctx="fn:call", now=now,
)
verified = verify_hop(
    hop.token, anchor=anchor, now=now, nonce_cache=__import__("caar_mcp").MemoryNonceStore(now=lambda: now),
    record_nonce=False, arguments={"account": "acct-100"}, expected_audience="py-ledger",
    expected_ctx="fn:call", presentation=hop.presentation(),
)
result = {"content": [{"type": "text", "text": "1280.00"}], "isError": False}
receipt = sign_receipt(
    private_key=server, server_subject_public_key=server_cert["subject_public_key"],
    server_cert_id=server_cert["cert_id"], hop=verified, result=result, now=now,
)

ed = Ed25519Signer(generate_private_key(), key_id="ed-1")
ed_subject = generate_private_key()
ed_cert = issue_function_capcert(
    reg, issuer_private_key=ed, issuer_id="caar-root", subject_id="ed-caller",
    subject_public_key=public_key_b64u(ed_subject), epoch=1, not_before=nb, not_after=exp,
    role=ROLE_CALLER, cert_id="ed-cert", include_alg=True,
)
print(json.dumps({
    "issuer_pub": public_key_b64u(issuer),
    "server_cert": server_cert,
    "caller_cert": caller_cert,
    "manifest": manifest,
    "hop": hop.token,
    "present": hop.presentation(),
    "receipt": receipt,
    "result_digest": result_digest_from_wire(result),
    "ed_issuer_pub": public_key_b64u(ed),
    "ed_cert": ed_cert,
}))
`;

describe.runIf(pythonAvailable())("ES256 and alg/key-id interop", () => {
  it("verifies Python ES256 documents and an EdDSA alg/key-id CapCert", () => {
    const bundle = JSON.parse(runPython(PY_SIGN)) as {
      issuer_pub: string;
      server_cert: Parameters<typeof verifyCapcert>[0];
      caller_cert: Parameters<typeof verifyCapcert>[0];
      manifest: Parameters<typeof verifyToolManifest>[0];
      hop: string;
      present: PresentationWire;
      receipt: Parameters<typeof verifyReceipt>[0];
      result_digest: string;
      ed_issuer_pub: string;
      ed_cert: Parameters<typeof verifyCapcert>[0];
    };
    const anchor = new TrustAnchor("caar-root", loadPublicKey(bundle.issuer_pub), 1, { keyId: "iss-es" });
    const server = verifyCapcert(bundle.server_cert, anchor, { now: NOW, expectedRole: ROLE_SERVER });
    expect(server.alg).toBe("ES256");
    expect(server.issuer_key_id).toBe("iss-es");
    verifyCapcert(bundle.caller_cert, anchor, { now: NOW, expectedRole: ROLE_CALLER });
    const hop = verifyHop(bundle.hop, {
      anchor,
      now: NOW,
      nonceCache: new MemoryNonceStore({ now: () => NOW }),
      arguments: { account: "acct-100" },
      expectedAudience: "py-ledger",
      expectedCtx: CTX_FUNCTIONS,
      presentation: bundle.present,
    });
    expect(hop.alg).toBe("ES256");
    expect(hop.toolName).toBe("ledger_balance");
    verifyReceipt(bundle.receipt, {
      serverSubjectPublicKey: server.subject_public_key,
      serverCertId: server.cert_id,
      hop: bundle.hop,
      resultDigest: bundle.result_digest,
      now: NOW,
    });
    expect(verifyToolManifest(bundle.manifest, { anchor, now: NOW }).service_id).toBe("py-ledger");

    const edAnchor = new TrustAnchor("caar-root", loadPublicKey(bundle.ed_issuer_pub), 1, { keyId: "ed-1" });
    const ed = verifyCapcert(bundle.ed_cert, edAnchor, { now: NOW, expectedRole: ROLE_CALLER });
    expect(ed.alg).toBe("EdDSA");
    expect(ed.issuer_key_id).toBe("ed-1");
  });

  it("verifies TypeScript ES256 documents and an EdDSA alg/key-id CapCert in Python", () => {
    const registry = new FunctionRegistry();
    registry.register(ledgerBalance, {
      name: "ledger_balance",
      description: "Posted balance for a demo account.",
      parameters: SCHEMA,
      scopes: ["ledger.read"],
    });
    const issuer = new ES256Signer(null, "iss-es");
    const server = new ES256Signer(null, "srv-es");
    const caller = new ES256Signer(null, "cli-es");
    const anchor = new TrustAnchor("caar-root", issuer.publicKey(), 1, { keyId: "iss-es" });
    const [notBefore, notAfter] = window(NOW);
    const serverCert = issueFunctionCapcert(registry, {
      issuerPrivateKey: issuer,
      issuerId: "caar-root",
      subjectId: "ts-ledger",
      subjectPublicKey: server.publicKeyB64u(),
      epoch: 1,
      notBefore,
      notAfter,
      role: ROLE_SERVER,
      certId: "ts-server-es",
    });
    const callerCert = issueFunctionCapcert(registry, {
      issuerPrivateKey: issuer,
      issuerId: "caar-root",
      subjectId: "ts-caller",
      subjectPublicKey: caller.publicKeyB64u(),
      epoch: 1,
      notBefore,
      notAfter,
      role: ROLE_CALLER,
      certId: "ts-caller-es",
    });
    const manifest = signToolManifest({
      privateKey: server,
      capcert: serverCert,
      anchor,
      registry,
      serviceId: "ts-ledger",
      now: NOW,
    });
    const hop = signHop({
      privateKey: caller,
      capcert: callerCert,
      anchor,
      toolName: "ledger_balance",
      scopes: ["ledger.read"],
      arguments: { account: "acct-100" },
      toolDigest: callerCert.tool_digests.ledger_balance,
      audience: "ts-ledger",
      ctx: CTX_FUNCTIONS,
      now: NOW,
    });
    const verified = verifyHop(hop.token, {
      anchor,
      now: NOW,
      nonceCache: new MemoryNonceStore({ now: () => NOW }),
      recordNonce: false,
      arguments: { account: "acct-100" },
      expectedAudience: "ts-ledger",
      expectedCtx: CTX_FUNCTIONS,
      presentation: hop.presentation(),
    });
    const result = { content: [{ type: "text", text: "1280.00" }], isError: false };
    const receipt = signReceipt({
      privateKey: server,
      serverSubjectPublicKey: serverCert.subject_public_key,
      serverCertId: serverCert.cert_id,
      hop: verified,
      result,
      now: NOW,
    });
    const edKey = generatePrivateKey();
    const ed = new Ed25519Signer(edKey, "ed-1");
    const edSubject = generatePrivateKey();
    const edCert = issueFunctionCapcert(registry, {
      issuerPrivateKey: ed,
      issuerId: "caar-root",
      subjectId: "ed-caller",
      subjectPublicKey: publicKeyB64u(edSubject),
      epoch: 1,
      notBefore,
      notAfter,
      role: ROLE_CALLER,
      certId: "ed-cert",
      includeAlg: true,
    });

    const py = JSON.parse(
      runPython(
        `
import json, sys
from datetime import datetime, timezone
from caar_mcp import (
    MemoryNonceStore, ROLE_CALLER, ROLE_SERVER, TrustAnchor,
    verify_capcert, verify_hop, verify_receipt, verify_tool_manifest,
)
from caar_mcp.keys import load_public_key
bundle = json.loads(sys.stdin.read())
now = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
anchor = TrustAnchor("caar-root", load_public_key(bundle["issuer_pub"]), epoch=1, key_id="iss-es")
server = verify_capcert(bundle["server_cert"], anchor, now, expected_role=ROLE_SERVER)
verify_capcert(bundle["caller_cert"], anchor, now, expected_role=ROLE_CALLER)
hop = verify_hop(
    bundle["hop"], anchor=anchor, now=now, nonce_cache=MemoryNonceStore(now=lambda: now),
    arguments={"account": "acct-100"}, expected_audience="ts-ledger",
    expected_ctx="fn:call", presentation=bundle["present"],
)
verify_receipt(
    bundle["receipt"], server_subject_public_key=server["subject_public_key"],
    server_cert_id=server["cert_id"], hop=bundle["hop"],
    result_digest=bundle["result_digest"], now=now,
)
manifest = verify_tool_manifest(bundle["manifest"], anchor=anchor, now=now)
ed_anchor = TrustAnchor("caar-root", load_public_key(bundle["ed_issuer_pub"]), epoch=1, key_id="ed-1")
ed = verify_capcert(bundle["ed_cert"], ed_anchor, now, expected_role=ROLE_CALLER)
print(json.dumps({
    "tool": hop.tool_name,
    "alg": server["alg"],
    "kid": server["issuer_key_id"],
    "service": manifest["service_id"],
    "ed_alg": ed["alg"],
    "ed_kid": ed["issuer_key_id"],
}))
`,
        {
          issuer_pub: issuer.publicKeyB64u(),
          server_cert: serverCert,
          caller_cert: callerCert,
          manifest,
          hop: hop.token,
          present: hop.presentation(),
          receipt,
          result_digest: receipt.result_digest,
          ed_issuer_pub: publicKeyB64u(edKey),
          ed_cert: edCert,
        },
      ),
    ) as { tool: string; alg: string; kid: string; service: string; ed_alg: string; ed_kid: string };
    expect(py).toEqual({
      tool: "ledger_balance",
      alg: "ES256",
      kid: "iss-es",
      service: "ts-ledger",
      ed_alg: "EdDSA",
      ed_kid: "ed-1",
    });
  });
});
