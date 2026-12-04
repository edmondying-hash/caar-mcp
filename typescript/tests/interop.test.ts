/**
 * Cross-language wire-format interoperability tests between Python `caar_mcp`
 * and TypeScript `caar-mcp`.
 *
 * Verifies:
 * 1. Encrypted PKCS#8 PEM issuer keys round-trip cleanly in both directions.
 * 2. RFC 8785 JCS bytes & SHA-256 digests match byte-for-byte on Unicode/float payloads.
 * 3. CapCert, Hop, Receipt, and ToolManifest signed in Python verify in TypeScript.
 * 4. CapCert, Hop, Receipt, and ToolManifest signed in TypeScript verify in Python.
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  AcceptAnyOf,
  CTX_FUNCTIONS,
  CachedGrant,
  CachedIssuer,
  CachedRegistryBackend,
  FunctionCaller,
  FunctionRegistry,
  FunctionVerifier,
  MemoryNonceStore,
  OPENAI_FORMAT,
  ROLE_CALLER,
  ROLE_SERVER,
  TrustAnchor,
  TrustAnchorRegistry,
  canonicalize,
  generatePrivateKey,
  issueCapcert,
  issueFunctionCapcert,
  jsonDigest,
  loadIssuerPrivateKey,
  loadIssuerPublicKey,
  publicKeyB64u,
  publicKeyOf,
  verifyCapcert,
  verifyHop,
  verifyPublishedToolList,
  verifyReceipt,
  writeIssuerKeypair,
} from "../src/index.js";
import type { PresentationWire } from "../src/index.js";
import { NOW, SCHEMA, ledgerBalance } from "./helpers.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "../..");
const PY_SRC = path.join(REPO_ROOT, "src");

function runPython(script: string, inputJson?: unknown): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-py-script-"));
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

describe.runIf(pythonAvailable())("Python <-> TypeScript cross-language interoperability", () => {
  it("produces byte-identical RFC 8785 JCS output and digests on Unicode + float payloads", () => {
    const payload = {
      "\uE000": 1e30,
      "\u{1D11E}": [333333333.33333329, -0, 0.002, true, null],
      nested: { b: "\u20ac$\x0f\nA'B\"\\\\\"/", a: 42 },
    };
    const tsBytes = canonicalize(payload).toString("utf-8");
    const tsDigest = jsonDigest(payload);

    const pyOut = JSON.parse(
      runPython(
        `
import json, sys
from caar_mcp.canonical import canonicalize, json_digest
data = json.loads(sys.stdin.read())
print(json.dumps({"jcs": canonicalize(data).decode("utf-8"), "digest": json_digest(data)}))
`,
        payload,
      ),
    ) as { jcs: string; digest: string };

    expect(tsBytes).toBe(pyOut.jcs);
    expect(tsDigest).toBe(pyOut.digest);
  });

  it("interoperates on encrypted PKCS#8 PEM issuer keys in both directions", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-interop-pem-"));
    try {
      const tsPriv = path.join(tmpDir, "ts.pem");
      const tsPub = path.join(tmpDir, "ts.pub.pem");
      const tsKey = writeIssuerKeypair(tsPriv, tsPub, "shared-passphrase");

      const pyPriv = path.join(tmpDir, "py.pem");
      const pyPub = path.join(tmpDir, "py.pub.pem");

      const pyOut = JSON.parse(
        runPython(
          `
import json, sys
from caar_mcp.keys import load_issuer_private_key, load_issuer_public_key, public_key_b64u, write_issuer_keypair
args = json.loads(sys.stdin.read())
ts_loaded = load_issuer_private_key(args["ts_priv"], "shared-passphrase")
ts_pub = load_issuer_public_key(args["ts_pub"])
py_key = write_issuer_keypair(args["py_priv"], args["py_pub"], "shared-passphrase")
print(json.dumps({
  "ts_priv_pub": public_key_b64u(ts_loaded),
  "ts_pub": public_key_b64u(ts_pub),
  "py_pub": public_key_b64u(py_key),
}))
`,
          { ts_priv: tsPriv, ts_pub: tsPub, py_priv: pyPriv, py_pub: pyPub },
        ),
      ) as { ts_priv_pub: string; ts_pub: string; py_pub: string };

      expect(pyOut.ts_priv_pub).toBe(publicKeyB64u(tsKey));
      expect(pyOut.ts_pub).toBe(publicKeyB64u(tsKey));

      const tsLoadedPyPriv = loadIssuerPrivateKey(pyPriv, "shared-passphrase");
      const tsLoadedPyPub = loadIssuerPublicKey(pyPub);
      expect(publicKeyB64u(tsLoadedPyPriv)).toBe(pyOut.py_pub);
      expect(publicKeyB64u(tsLoadedPyPub)).toBe(pyOut.py_pub);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("verifies Python-signed CapCert, Hop, Receipt, and ToolManifest in TypeScript", () => {
    const bundle = JSON.parse(
      runPython(`
import json
from datetime import datetime, timedelta, timezone
from caar_mcp import (
    FunctionCaller, FunctionRegistry, FunctionVerifier, ROLE_CALLER, ROLE_SERVER,
    TrustAnchor, generate_private_key, issue_function_capcert, public_key_b64u,
)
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

issuer = generate_private_key()
anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
server_key = generate_private_key()
caller_key = generate_private_key()
nb, exp = now - timedelta(minutes=1), now + timedelta(hours=1)
server_cert = issue_function_capcert(
    reg, issuer_private_key=issuer, issuer_id="caar-root", subject_id="py-ledger",
    subject_public_key=public_key_b64u(server_key), epoch=1, not_before=nb, expires_at=exp, role=ROLE_SERVER,
)
caller_cert = issue_function_capcert(
    reg, issuer_private_key=issuer, issuer_id="caar-root", subject_id="py-caller",
    subject_public_key=public_key_b64u(caller_key), epoch=1, not_before=nb, expires_at=exp, role=ROLE_CALLER,
)
verifier = FunctionVerifier(registry=reg, anchor=anchor, server_private_key=server_key, server_capcert=server_cert, now=lambda: now)
caller = FunctionCaller(private_key=caller_key, capcert=caller_cert, anchor=anchor, server_capcert=server_cert, now=lambda: now)
manifest = verifier.publish_manifest()
defs = reg.export(format="openai")
request = caller.sign_call("ledger_balance", {"account": "acct-100"}, ["ledger.read"])
response = verifier.dispatch(request)
print(json.dumps({
    "issuer_pub_b64u": public_key_b64u(issuer),
    "server_cert": server_cert,
    "caller_cert": caller_cert,
    "manifest": manifest,
    "defs": defs,
    "request": request,
    "response": response,
}))
`),
    ) as Record<string, unknown>;

    const issuerPubPem = Buffer.concat([
      Buffer.from("302a300506032b6570032100", "hex"),
      Buffer.from(bundle.issuer_pub_b64u as string, "base64url"),
    ]);
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-py2ts-"));
    try {
      const pemText = `-----BEGIN PUBLIC KEY-----\n${issuerPubPem.toString("base64")}\n-----END PUBLIC KEY-----\n`;
      const pubFile = path.join(tmpDir, "pub.pem");
      fs.writeFileSync(pubFile, pemText, "utf-8");
      const anchor = new TrustAnchor("caar-root", loadIssuerPublicKey(pubFile), 1);

      const serverCert = verifyCapcert(bundle.server_cert, anchor, {
        now: NOW,
        expectedRole: ROLE_SERVER,
      });
      verifyCapcert(bundle.caller_cert, anchor, { now: NOW, expectedRole: ROLE_CALLER });

      const req = bundle.request as {
        arguments: Record<string, unknown>;
        hop: string;
        present: PresentationWire;
      };
      expect(typeof req.hop).toBe("string");
      const verifiedHop = verifyHop(req.hop, {
        anchor,
        now: NOW,
        nonceCache: new MemoryNonceStore({ now: () => NOW }),
        arguments: req.arguments,
        expectedAudience: "py-ledger",
        expectedCtx: CTX_FUNCTIONS,
        presentation: req.present,
      });
      expect(verifiedHop.toolName).toBe("ledger_balance");

      const res = bundle.response as { receipt: { result_digest: string }; result: string };
      expect(res.result).toBe("1280.00");
      verifyReceipt(res.receipt, {
        serverSubjectPublicKey: serverCert.subject_public_key,
        serverCertId: serverCert.cert_id,
        hop: req.hop,
        resultDigest: res.receipt.result_digest,
        now: NOW,
      });

      const verifiedDefs = verifyPublishedToolList(
        bundle.defs as never,
        [bundle.manifest],
        { anchor, format: OPENAI_FORMAT, now: NOW },
      );
      expect(verifiedDefs).toHaveLength(1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("verifies TypeScript-signed CapCert, Hop, Receipt, and ToolManifest in Python", () => {
    const registry = new FunctionRegistry();
    registry.register(ledgerBalance, {
      name: "ledger_balance",
      description: "Posted balance for a demo account.",
      parameters: SCHEMA,
      scopes: ["ledger.read"],
    });
    const issuer = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const serverKey = generatePrivateKey();
    const callerKey = generatePrivateKey();
    const notBefore = new Date(NOW.getTime() - 60_000);
    const expiresAt = new Date(NOW.getTime() + 3_600_000);

    const serverCert = issueFunctionCapcert(registry, {
      issuerPrivateKey: issuer,
      issuerId: "caar-root",
      subjectId: "ts-ledger",
      subjectPublicKey: publicKeyB64u(serverKey),
      epoch: 1,
      notBefore,
      expiresAt,
      role: ROLE_SERVER,
    });
    const callerCert = issueFunctionCapcert(registry, {
      issuerPrivateKey: issuer,
      issuerId: "caar-root",
      subjectId: "ts-caller",
      subjectPublicKey: publicKeyB64u(callerKey),
      epoch: 1,
      notBefore,
      expiresAt,
      role: ROLE_CALLER,
    });
    const verifier = new FunctionVerifier({
      registry,
      anchor,
      serverPrivateKey: serverKey,
      serverCapcert: serverCert,
      now: () => NOW,
    });
    const caller = new FunctionCaller({
      privateKey: callerKey,
      capcert: callerCert,
      anchor,
      serverCapcert: serverCert,
      now: () => NOW,
    });
    const manifest = verifier.publishManifest();
    const defs = registry.export(OPENAI_FORMAT);
    const request = caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    const response = verifier.dispatch(request);

    const pyResult = JSON.parse(
      runPython(
        `
import json, sys
from datetime import datetime, timezone
from caar_mcp import (
    MemoryNonceStore, ROLE_CALLER, ROLE_SERVER, TrustAnchor,
    verify_capcert, verify_hop, verify_published_tool_list, verify_receipt,
)
from caar_mcp.functions.dispatch import function_result_wire
from caar_mcp.keys import load_public_key
from caar_mcp.receipt import result_digest_from_wire

bundle = json.loads(sys.stdin.read())
now = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
anchor = TrustAnchor("caar-root", load_public_key(bundle["issuer_pub_b64u"]), epoch=1)

server_cert = verify_capcert(bundle["server_cert"], anchor, now, expected_role=ROLE_SERVER)
verify_capcert(bundle["caller_cert"], anchor, now, expected_role=ROLE_CALLER)
vhop = verify_hop(
    bundle["request"]["hop"],
    anchor=anchor,
    now=now,
    nonce_cache=MemoryNonceStore(now=lambda: now),
    arguments=bundle["request"]["arguments"],
    expected_audience="ts-ledger",
    expected_ctx="fn:call",
    presentation=bundle["request"]["present"],
)
wire = function_result_wire(bundle["response"]["result"], is_error=bundle["response"]["is_error"])
receipt = verify_receipt(
    bundle["response"]["receipt"],
    server_subject_public_key=server_cert["subject_public_key"],
    server_cert_id=server_cert["cert_id"],
    hop=bundle["request"]["hop"],
    result_digest=result_digest_from_wire(wire),
    now=now,
)
verified_defs = verify_published_tool_list(
    bundle["defs"],
    [bundle["manifest"]],
    anchor=anchor,
    format="openai",
    now=now,
)
print(json.dumps({
    "tool": vhop.tool_name,
    "status": receipt["status"],
    "defs_count": len(verified_defs),
}))
`,
        {
          issuer_pub_b64u: publicKeyB64u(issuer),
          server_cert: serverCert,
          caller_cert: callerCert,
          manifest,
          defs,
          request,
          response,
        },
      ),
    ) as { tool: string; status: string; defs_count: number };

    expect(pyResult).toEqual({ tool: "ledger_balance", status: "ok", defs_count: 1 });
  });

  it("verifies a CapCert carrying anchor in both directions", () => {
    const pyBundle = JSON.parse(
      runPython(`
import json
from datetime import datetime, timedelta, timezone
from caar_mcp import ROLE_CALLER, generate_private_key, issue_capcert, public_key_b64u
now = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
issuer = generate_private_key()
subject = generate_private_key()
cert = issue_capcert(
    issuer_private_key=issuer,
    issuer_id="chain-root",
    subject_id="py-subject",
    subject_public_key=public_key_b64u(subject),
    epoch=1,
    not_before=now - timedelta(minutes=1),
    expires_at=now + timedelta(hours=1),
    allowed_tools=["ledger_balance"],
    allowed_scopes=["ledger.read"],
    role=ROLE_CALLER,
    anchor="chain:interop",
)
print(json.dumps({
    "issuer_pub": public_key_b64u(issuer),
    "subject_pub": public_key_b64u(subject),
    "cert": cert,
}))
`),
    ) as { issuer_pub: string; subject_pub: string; cert: Record<string, unknown> };

    const pyRegistry = new TrustAnchorRegistry(
      [
        new CachedRegistryBackend("interop", {
          issuers: [new CachedIssuer("chain-root", pyBundle.issuer_pub, 1)],
          grants: [
            new CachedGrant(
              pyBundle.issuer_pub,
              "py-subject",
              pyBundle.subject_pub,
              ROLE_CALLER,
              ["ledger.read"],
              ["ledger_balance"],
            ),
          ],
          syncedAt: NOW,
          maxAgeMs: 60_000,
        }),
      ],
      { policy: new AcceptAnyOf(["chain:interop"]) },
    );
    const pyVerified = verifyCapcert(pyBundle.cert, pyRegistry, { now: NOW, expectedRole: ROLE_CALLER });
    expect(pyVerified.anchor).toBe("chain:interop");

    const issuer = generatePrivateKey();
    const subject = generatePrivateKey();
    const [notBefore, expiresAt] = [new Date(NOW.getTime() - 60_000), new Date(NOW.getTime() + 3_600_000)];
    const tsCert = issueCapcert({
      issuerPrivateKey: issuer,
      issuerId: "chain-root",
      subjectId: "ts-subject",
      subjectPublicKey: publicKeyB64u(subject),
      epoch: 1,
      notBefore,
      expiresAt,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      role: ROLE_CALLER,
      anchor: "chain:interop",
    });
    const pyOut = JSON.parse(
      runPython(
        `
import json, sys
from datetime import datetime, timezone
from caar_mcp import ROLE_CALLER, verify_capcert
from caar_mcp.anchor import (
    AcceptAnyOf, CachedGrant, CachedIssuer, CachedRegistryBackend, TrustAnchorRegistry,
)
bundle = json.loads(sys.stdin.read())
now = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
backend = CachedRegistryBackend(
    "interop",
    issuers=[CachedIssuer("chain-root", bundle["issuer_pub"], 1)],
    grants=[CachedGrant(
        bundle["issuer_pub"], "ts-subject", bundle["subject_pub"], ROLE_CALLER,
        frozenset({"ledger.read"}), frozenset({"ledger_balance"}),
    )],
    synced_at=now,
    max_age=__import__("datetime").timedelta(seconds=60),
)
registry = TrustAnchorRegistry([backend], policy=AcceptAnyOf(frozenset({"chain:interop"})))
verified = verify_capcert(bundle["cert"], registry, now, expected_role=ROLE_CALLER)
print(json.dumps({"anchor": verified["anchor"], "subject_id": verified["subject_id"]}))
`,
        {
          issuer_pub: publicKeyB64u(issuer),
          subject_pub: publicKeyB64u(subject),
          cert: tsCert,
        },
      ),
    ) as { anchor: string; subject_id: string };
    expect(pyOut).toEqual({ anchor: "chain:interop", subject_id: "ts-subject" });
  });
});
