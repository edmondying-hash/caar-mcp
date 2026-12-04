/**
 * Post-quantum algorithms in the TypeScript package, plus Python <-> TypeScript
 * interop for ML-DSA-65, ML-DSA-65-Ed25519 and SLH-DSA CapCerts and hops.
 * Skipped on Node builds without OpenSSL 3.5 (for example Node 22).
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  ALG_MLDSA65,
  ALG_MLDSA65_ED25519,
  ALG_SLHDSA_SHA2_128F,
  CompositePrivateKey,
  MemoryNonceStore,
  PartyIssuerKey,
  PqSigner,
  ROLE_CALLER,
  TenTrustBackend,
  TrustAnchor,
  TrustAnchorRegistry,
  generatePrivateKey,
  issueCapcert,
  loadPublicKey,
  pqSupported,
  publicKeyB64u,
  requestHeaders,
  signHop,
  signRequestHop,
  verifyCapcert,
  verifyHop,
  CTX_MCP,
  DEFAULT_HEADER_BUDGET,
  publicKeyOf,
} from "../src/index.js";
import type { PresentationWire, SignedHop } from "../src/index.js";
import { SUPPORTED_ALGS, b64uDecode, b64uEncode, signBytes, verifyBytes } from "../src/keys.js";
import { AlgMismatch, CapCertSignatureInvalid, HopSignatureInvalid, Malformed, UnsupportedAlg } from "../src/errors.js";
import { NOW, window } from "./helpers.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "../..");
const VECTORS = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "tests/fixtures/pq_vectors.json"), "utf-8"));
const DIGEST = "ab".repeat(32);
const pq = pqSupported(ALG_MLDSA65);
const slh = pqSupported(ALG_SLHDSA_SHA2_128F);

function cert(issuer: unknown, subjectPub: string, subjectAlg: string | null = null) {
  const [notBefore, notAfter] = window(NOW);
  return issueCapcert({
    issuerPrivateKey: issuer as never,
    issuerId: "caar-root",
    subjectId: "caller",
    subjectPublicKey: subjectPub,
    subjectAlg,
    epoch: 1,
    notBefore,
    notAfter,
    allowedTools: ["ledger_balance"],
    allowedScopes: ["ledger.read"],
    role: ROLE_CALLER,
    toolDigests: { ledger_balance: DIGEST },
  });
}

function hop(caller: unknown, capcert: ReturnType<typeof cert>, anchor: unknown) {
  return signHop({
    privateKey: caller as never,
    capcert,
    anchor,
    toolName: "ledger_balance",
    scopes: ["ledger.read"],
    arguments: { account: "acct-100" },
    toolDigest: DIGEST,
    audience: "ledger",
    ctx: CTX_MCP,
    now: NOW,
  });
}

function bind(h: SignedHop) {
  return {
    expectedAudience: "ledger",
    expectedCtx: CTX_MCP,
    arguments: { account: "acct-100" },
    presentation: h.presentation(),
  };
}

function runPython(script: string, input?: unknown): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-py-pq-"));
  try {
    const file = path.join(dir, "run.py");
    fs.writeFileSync(file, script, "utf-8");
    const res = spawnSync("python3", [file], {
      cwd: REPO_ROOT,
      env: { ...process.env, PYTHONPATH: path.join(REPO_ROOT, "src") },
      input: input === undefined ? undefined : JSON.stringify(input),
      encoding: "utf-8",
    });
    if (res.status !== 0) {
      throw new Error(`python3 failed:\n${res.stderr}`);
    }
    return res.stdout.trim();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function pythonPq(): boolean {
  const res = spawnSync(
    "python3",
    ["-c", "from cryptography.hazmat.primitives.asymmetric import mldsa; import caar_mcp.pq"],
    { cwd: REPO_ROOT, env: { ...process.env, PYTHONPATH: path.join(REPO_ROOT, "src") }, encoding: "utf-8" },
  );
  return res.status === 0;
}

describe("alg allow-list", () => {
  it("is exact and has one name per algorithm", () => {
    expect([...SUPPORTED_ALGS].sort()).toEqual(
      ["ES256", "EdDSA", "ML-DSA-65", "ML-DSA-65-Ed25519", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s"].sort(),
    );
    expect(SUPPORTED_ALGS.has("Ed25519+ML-DSA-65")).toBe(false);
  });
});

describe.skipIf(!pq)("ML-DSA-65 and composite (Node OpenSSL 3.5+)", () => {
  it("verifies the RFC 9964 ML-DSA-65 vector", () => {
    const v = VECTORS["ML-DSA-65"];
    const [h, p, s] = v.jws.split(".");
    const key = loadPublicKey(v.pub, ALG_MLDSA65);
    verifyBytes(key, s, Buffer.from(`${h}.${p}`), "capcert");
    expect(() => verifyBytes(key, s, Buffer.from(`${h}.${p}x`), "capcert")).toThrow(CapCertSignatureInvalid);
  });

  it("verifies the draft-ietf-jose-pq-composite-sigs ML-DSA-65-Ed25519 vector", () => {
    const v = VECTORS["ML-DSA-65-Ed25519"];
    const sk = CompositePrivateKey.fromRaw(b64uDecode(v.priv, "priv"));
    expect(publicKeyB64u(sk.publicKey())).toBe(v.pub);
    const [h, p, s] = v.jws.split(".");
    verifyBytes(loadPublicKey(v.pub, ALG_MLDSA65_ED25519), s, Buffer.from(`${h}.${p}`), "hop");
  });

  it("enforces exact lengths and rejects stripped composites", () => {
    const sk = CompositePrivateKey.generate();
    const pub = sk.publicKey();
    const raw = b64uDecode(signBytes(sk, Buffer.from("m")), "s");
    expect(raw.length).toBe(3373);
    for (const bad of [raw.subarray(0, 3309), raw.subarray(3309), raw.subarray(0, raw.length - 1)]) {
      expect(() => verifyBytes(pub, b64uEncode(bad), Buffer.from("m"), "hop")).toThrow(HopSignatureInvalid);
    }
    const flipped = Buffer.from(raw);
    flipped[3309] ^= 1;
    expect(() => verifyBytes(pub, b64uEncode(flipped), Buffer.from("m"), "hop")).toThrow(HopSignatureInvalid);
    expect(() => loadPublicKey(b64uEncode(Buffer.alloc(1951, 1)), ALG_MLDSA65)).toThrow(Malformed);
  });

  it("round-trips CapCert + hop with PQ issuer and PQ subject", () => {
    for (const alg of [ALG_MLDSA65, ALG_MLDSA65_ED25519] as const) {
      const issuer = new PqSigner(null, null, alg);
      const anchor = new TrustAnchor("caar-root", issuer.publicKey(), 1);
      const caller = new PqSigner(null, null, alg);
      const c = cert(issuer, caller.publicKeyB64u());
      expect(c.alg).toBe(alg);
      expect(c.subject_alg).toBe(alg);
      verifyCapcert(c, anchor, { now: NOW });
      const h = hop(caller, c, anchor);
      const v = verifyHop(h.token, { ...bind(h), anchor, now: NOW, nonceCache: new MemoryNonceStore() });
      expect(v.toolName).toBe("ledger_balance");
      expect(v.alg).toBe(alg);
      // The token carries only the signature; the PQ subject key stays in the CapCert.
      expect(h.token.length).toBeLessThan(DEFAULT_HEADER_BUDGET);
    }
  });

  it("binds alg to the issuer key (no downgrade to EdDSA)", () => {
    const issuer = new PqSigner(null, null, ALG_MLDSA65_ED25519);
    const anchor = new TrustAnchor("caar-root", issuer.publicKey(), 1);
    const c = cert(issuer, publicKeyB64u(generatePrivateKey()));
    const { alg: _alg, ...noAlg } = c as unknown as Record<string, unknown>;
    expect(() => verifyCapcert(noAlg as never, anchor, { now: NOW })).toThrow(AlgMismatch);
    expect(() =>
      verifyCapcert({ ...c, alg: "Ed25519+ML-DSA-65" } as never, anchor, { now: NOW }),
    ).toThrow(UnsupportedAlg);
  });

  it.skipIf(!pythonPq())("interops with Python both ways", () => {
    // Python issues PQ CapCerts and hops; TypeScript verifies.
    const out = runPython(`
import json
from datetime import datetime, timezone, timedelta
from caar_mcp import issue_capcert, public_key_b64u, sign_hop, TrustAnchor, ROLE_CALLER
from caar_mcp.signer import MLDSA65Signer, MLDSA65Ed25519Signer
NOW = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
res = []
for cls in (MLDSA65Signer, MLDSA65Ed25519Signer):
    issuer, caller = cls(), cls()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    cert = issue_capcert(issuer_private_key=issuer, issuer_id="caar-root", subject_id="caller",
        subject_public_key=public_key_b64u(caller), epoch=1, not_before=NOW - timedelta(minutes=1),
        not_after=NOW + timedelta(hours=1), allowed_tools=["ledger_balance"], allowed_scopes=["ledger.read"],
        role=ROLE_CALLER, tool_digests={"ledger_balance": "ab" * 32})
    hop = sign_hop(private_key=caller, capcert=cert, anchor=anchor, tool_name="ledger_balance",
        scopes=["ledger.read"], arguments={"account": "acct-100"}, tool_digest="ab" * 32, audience="ledger",
        ctx="mcp:tools/call", now=NOW)
    res.append({"issuer": public_key_b64u(issuer), "alg": cls.alg, "hop": hop.token, "present": hop.presentation()})
print(json.dumps(res))
`);
    const bundles = JSON.parse(out) as { issuer: string; alg: string; hop: string; present: PresentationWire }[];
    for (const b of bundles) {
      const anchor = new TrustAnchor("caar-root", loadPublicKey(b.issuer, b.alg), 1);
      const verified = verifyHop(b.hop, {
        anchor,
        now: NOW,
        nonceCache: new MemoryNonceStore(),
        expectedAudience: "ledger",
        expectedCtx: CTX_MCP,
        arguments: { account: "acct-100" },
        presentation: b.present,
      });
      expect(verified.alg).toBe(b.alg);
      expect(verified.toolName).toBe("ledger_balance");
    }
    // TypeScript issues; Python verifies.
    const issuer = new PqSigner(null, null, ALG_MLDSA65_ED25519);
    const caller = new PqSigner(null, null, ALG_MLDSA65);
    const anchor = new TrustAnchor("caar-root", issuer.publicKey(), 1);
    const c = cert(issuer, caller.publicKeyB64u());
    const h = hop(caller, c, anchor);
    const py = runPython(
      `
import json, sys
from datetime import datetime, timezone
from caar_mcp import TrustAnchor, NonceCache
from caar_mcp.hop import verify_hop
from caar_mcp.keys import load_public_key
data = json.load(sys.stdin)
anchor = TrustAnchor("caar-root", load_public_key(data["issuer"], alg="ML-DSA-65-Ed25519"), epoch=1)
v = verify_hop(data["hop"], anchor=anchor, now=datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc), nonce_cache=NonceCache(),
    expected_audience="ledger", expected_ctx="mcp:tools/call", arguments={"account": "acct-100"},
    presentation=data["present"])
print(v.tool_name)
`,
      { issuer: issuer.publicKeyB64u(), hop: h.token, present: h.presentation() },
    );
    expect(py).toBe("ledger_balance");
  });
});

describe.skipIf(!slh)("SLH-DSA (Node OpenSSL 3.5+)", () => {
  it("is typed by the registered alg, never by length", () => {
    const issuer = new PqSigner(null, "slh-1", ALG_SLHDSA_SHA2_128F);
    const party = new PartyIssuerKey("caar-root", issuer.publicKeyB64u(), 1, {
      alg: ALG_SLHDSA_SHA2_128F,
      keyId: "slh-1",
    });
    const registry = new TrustAnchorRegistry([new TenTrustBackend(null, { parties: [party] })]);
    const [notBefore, notAfter] = window(NOW);
    const c = issueCapcert({
      issuerPrivateKey: issuer,
      issuerId: "caar-root",
      issuerPartyId: "caar-root",
      issuerKeyId: "slh-1",
      subjectId: "caller",
      subjectPublicKey: publicKeyB64u(generatePrivateKey()),
      epoch: 1,
      notBefore,
      notAfter,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      role: ROLE_CALLER,
      toolDigests: { ledger_balance: DIGEST },
    });
    expect(c.alg).toBe(ALG_SLHDSA_SHA2_128F);
    verifyCapcert(c, registry, { now: NOW });
    // Read without alg, the 32 bytes are an Ed25519 key: the signature fails closed.
    expect(() => verifyBytes(loadPublicKey(issuer.publicKeyB64u()), c.signature, Buffer.from("x"), "capcert")).toThrow();
  });

  it("SLH-DSA subject needs subject_alg at issuance", () => {
    const issuer = generatePrivateKey();
    const caller = new PqSigner(null, null, ALG_SLHDSA_SHA2_128F);
    const typed = cert(issuer, caller.publicKeyB64u(), ALG_SLHDSA_SHA2_128F);
    expect(typed.subject_alg).toBe(ALG_SLHDSA_SHA2_128F);
    const untyped = cert(issuer, caller.publicKeyB64u());
    expect(untyped.subject_alg).toBeUndefined();
  });

  it("SLH-DSA subject hops verify over a body carrier but exceed the header budget", () => {
    const issuer = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const caller = new PqSigner(null, null, ALG_SLHDSA_SHA2_128F);
    const c = cert(issuer, caller.publicKeyB64u(), ALG_SLHDSA_SHA2_128F);
    const h = hop(caller, c, anchor);
    const v = verifyHop(h.token, { ...bind(h), anchor, now: NOW, nonceCache: new MemoryNonceStore() });
    expect(v.alg).toBe(ALG_SLHDSA_SHA2_128F);
    expect(h.token.length).toBeGreaterThan(DEFAULT_HEADER_BUDGET);
    expect(() => signRequestHop({
      privateKey: caller,
      capcert: c,
      anchor,
      toolName: "ledger_balance",
      scopes: ["ledger.read"],
      body: Buffer.from("{}"),
      toolDigest: DIGEST,
      audience: "ledger",
      method: "POST",
      target: "/call",
      now: NOW,
    })).toThrow(/body-only/);
    expect(() => requestHeaders(h)).toThrow(/body-only/);
  });
});
