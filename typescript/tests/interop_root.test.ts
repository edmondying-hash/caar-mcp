/**
 * Root delegations, revocations and caar.ten-trust/v1 documents signed in one
 * language verify in the other (Python caar_mcp <-> TypeScript caar-mcp).
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  Ed25519Signer,
  RootKey,
  TRUST_DOCUMENT_VERSION,
  canonicalize,
  generatePrivateKey,
  signDelegation,
  signEncodedSync,
  signRootRevocation,
  verifyDelegation,
  verifyRootRevocation,
  verifyTrustDocument,
} from "../src/index.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "../..");
const PY_SRC = path.join(REPO_ROOT, "src");

function runPython(script: string, input?: unknown): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-py-root-"));
  try {
    const file = path.join(dir, "run.py");
    fs.writeFileSync(file, script, "utf-8");
    const res = spawnSync("python3", [file], {
      cwd: REPO_ROOT,
      env: { ...process.env, PYTHONPATH: PY_SRC },
      input: input === undefined ? undefined : JSON.stringify(input),
      encoding: "utf-8",
    });
    if (res.status !== 0) {
      throw new Error(`python3 failed (exit ${res.status}):\n${res.stderr}`);
    }
    return res.stdout.trim();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function pythonAvailable(): boolean {
  const res = spawnSync("python3", ["-c", "import caar_mcp; print(caar_mcp.__version__)"], {
    cwd: REPO_ROOT,
    env: { ...process.env, PYTHONPATH: PY_SRC },
    encoding: "utf-8",
  });
  return res.status === 0 && res.stdout.trim() === "0.7.0";
}

describe.runIf(pythonAvailable())("root chain interop", () => {
  it("verifies a Python-signed delegation, revocation and trust document in TypeScript", () => {
    const out = JSON.parse(
      runPython(`
import json
from datetime import datetime, timezone
from caar_mcp import Ed25519Signer, TRUST_DOCUMENT_VERSION, public_key_b64u, sign_delegation, sign_root_revocation
from caar_mcp.canonical import canonicalize
from caar_mcp.keys import sign_bytes
root = Ed25519Signer(key_id="root-py")
issuing = Ed25519Signer(key_id="ed-1")
spare = Ed25519Signer(key_id="ed-2")
now = datetime.now(timezone.utc)
def d(s):
    return sign_delegation(root, root_key_id="root-py", party_id="pty_py", epoch=1, key_id=s.key_id, alg="EdDSA",
                           public_key=public_key_b64u(s.public_key()), not_before=now, lifetime_seconds=86400)
rev = sign_root_revocation(root, root_key_id="root-py", party_id="pty_py", key_id="ed-2", alg="EdDSA",
                           public_key=public_key_b64u(spare.public_key()), reason="rotated")
body = {"v": TRUST_DOCUMENT_VERSION, "party_id": "pty_py", "epoch": 1, "issued_at": "2026-12-09T17:00:00Z",
        "root": {"key_id": "root-py", "alg": "EdDSA", "public_key": public_key_b64u(root.public_key())},
        "active_key_id": "ed-1", "delegations": [d(issuing), d(spare)], "revocations": [rev]}
doc = {**body, "signatures": [{"key_id": "ed-1", "alg": "EdDSA", "signature": sign_bytes(issuing, canonicalize(body))}]}
print(json.dumps(doc))
`),
    );
    const root = RootKey.fromJson(out.root);
    const verified = verifyTrustDocument(out, root, { partyId: "pty_py" });
    expect(verified.activeKeyId).toBe("ed-1");
    expect(verified.parties.map((p) => [p.keyId, p.revoked])).toEqual([
      ["ed-1", false],
      ["ed-2", true],
    ]);
    expect(verifyDelegation(out.delegations[0], root).keyId).toBe("ed-1");
    expect(verifyRootRevocation(out.revocations[0], root).reason).toBe("rotated");
    const tampered = { ...out.delegations[0], key_id: "ed-3" };
    expect(() => verifyDelegation(tampered, root)).toThrow();
  });

  it("verifies a TypeScript-signed delegation, revocation and trust document in Python", () => {
    const root = new Ed25519Signer(generatePrivateKey(), "root-ts");
    const issuing = new Ed25519Signer(generatePrivateKey(), "ed-1");
    const delegation = signDelegation(root, {
      rootKeyId: "root-ts",
      partyId: "pty_ts",
      epoch: 1,
      keyId: "ed-1",
      alg: "EdDSA",
      publicKey: issuing.publicKeyB64u(),
      lifetimeSeconds: 86_400,
    });
    const spare = new Ed25519Signer(generatePrivateKey(), "ed-2");
    const spareDelegation = signDelegation(root, {
      rootKeyId: "root-ts",
      partyId: "pty_ts",
      epoch: 1,
      keyId: "ed-2",
      alg: "EdDSA",
      publicKey: spare.publicKeyB64u(),
      lifetimeSeconds: 86_400,
    });
    const revocation = signRootRevocation(root, {
      rootKeyId: "root-ts",
      partyId: "pty_ts",
      keyId: "ed-2",
      alg: "EdDSA",
      publicKey: spare.publicKeyB64u(),
      reason: "rotated",
    });
    const body = {
      v: TRUST_DOCUMENT_VERSION,
      party_id: "pty_ts",
      epoch: 1,
      issued_at: "2026-12-09T17:00:00Z",
      root: new RootKey("root-ts", root.publicKeyB64u(), "EdDSA").toJson(),
      active_key_id: "ed-1",
      delegations: [delegation, spareDelegation],
      revocations: [revocation],
    };
    const doc = { ...body, signatures: [{ key_id: "ed-1", alg: "EdDSA", signature: signEncodedSync(issuing, canonicalize(body)) }] };
    const out = runPython(
      `
import json, sys
from caar_mcp import RootKey, verify_trust_document
doc = json.load(sys.stdin)
v = verify_trust_document(doc, RootKey.from_json(doc["root"]), party_id="pty_ts")
print(json.dumps({"active": v.active_key_id, "parties": [[p.key_id, p.revoked] for p in v.parties]}))
`,
      doc,
    );
    expect(JSON.parse(out)).toEqual({ active: "ed-1", parties: [["ed-1", false], ["ed-2", true]] });
  });
});
