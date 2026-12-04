import { generateKeyPairSync, verify as cryptoVerify } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  AlgMismatch,
  CapCertSignatureInvalid,
  ES256Signer,
  Ed25519Signer,
  FunctionRegistry,
  HopSignatureInvalid,
  Malformed,
  MemoryNonceStore,
  ROLE_CALLER,
  ROLE_SERVER,
  TrustAnchor,
  TrustAnchorKey,
  UnknownKeyId,
  UnsupportedAlg,
  canonicalize,
  generateEs256PrivateKey,
  generatePrivateKey,
  issueCapcert,
  issueFunctionCapcert,
  loadPublicKey,
  publicKeyB64u,
  publicKeyOf,
  resultDigestFromWire,
  signHop,
  signReceipt,
  signToolManifest,
  verifyCapcert,
  verifyHop,
  verifyReceipt,
  verifyToolManifest,
  CTX_MCP,
} from "../src/index.js";
import { P256_ORDER, b64uDecode, b64uEncode } from "../src/keys.js";
import { NOW, SCHEMA, ledgerBalance, resign, window } from "./helpers.js";

function anchorFor(key: ReturnType<typeof generatePrivateKey>, keyId?: string) {
  return new TrustAnchor("caar-root", publicKeyOf(key), 1, { keyId: keyId ?? null });
}

function certFor(
  issuer: ReturnType<typeof generatePrivateKey> | ES256Signer | Ed25519Signer,
  subject: ReturnType<typeof generatePrivateKey>,
  extra: { certId?: string; includeAlg?: boolean; issuerKeyId?: string; role?: "caller" | "server" } = {},
) {
  const [notBefore, notAfter] = window(NOW);
  return issueCapcert({
    issuerPrivateKey: issuer,
    issuerId: "caar-root",
    subjectId: extra.role === "server" ? "ledger" : "caller",
    subjectPublicKey: publicKeyB64u(subject),
    epoch: 1,
    notBefore,
    notAfter,
    allowedTools: ["ledger_balance"],
    allowedScopes: ["ledger.read"],
    role: extra.role ?? ROLE_CALLER,
    certId: extra.certId ?? "cert-es",
    includeAlg: extra.includeAlg ?? null,
    issuerKeyId: extra.issuerKeyId ?? null,
    toolDigests: { ledger_balance: "ab".repeat(32) },
  });
}

describe("ES256 wire format", () => {
  it("encodes an uncompressed on-curve P-256 point and rejects other points", () => {
    const key = generateEs256PrivateKey();
    const raw = b64uDecode(publicKeyB64u(key), "public key");
    expect(raw.length).toBe(65);
    expect(raw[0]).toBe(0x04);
    expect(publicKeyB64u(loadPublicKey(publicKeyB64u(key)))).toBe(publicKeyB64u(key));

    const p384 = generateKeyPairSync("ec", { namedCurve: "P-384" }).publicKey;
    const spki = p384.export({ type: "spki", format: "der" }) as Buffer;
    const point = spki.subarray(spki.length - 97);
    expect(point.length).toBe(97);
    expect(() => loadPublicKey(b64uEncode(point))).toThrow(Malformed);
    expect(() => loadPublicKey(b64uEncode(Buffer.concat([Buffer.from([0x02]), Buffer.alloc(32, 0x11)])))).toThrow(
      Malformed,
    );
    const flipped = Buffer.from(raw);
    flipped[flipped.length - 1] ^= 0x01;
    expect(() => loadPublicKey(b64uEncode(flipped))).toThrow(/not a point on P-256/);
    expect(() => new TrustAnchor("caar-root", p384, 1)).toThrow(Malformed);
  });

  it("round-trips an ES256 CapCert, hop, receipt, and manifest", () => {
    const issuer = new ES256Signer(null, "iss-1");
    const server = new ES256Signer(null, "srv");
    const caller = new ES256Signer(null, "cli");
    const registry = new FunctionRegistry();
    registry.register(ledgerBalance, {
      name: "ledger_balance",
      description: "Posted balance for a demo account.",
      parameters: SCHEMA,
      scopes: ["ledger.read"],
    });
    const [notBefore, notAfter] = window(NOW);
    const anchor = new TrustAnchor("caar-root", issuer.publicKey(), 1, { keyId: "iss-1" });
    const serverCert = issueFunctionCapcert(registry, {
      issuerPrivateKey: issuer,
      issuerId: "caar-root",
      subjectId: "ledger",
      subjectPublicKey: server.publicKeyB64u(),
      epoch: 1,
      notBefore,
      notAfter,
      role: ROLE_SERVER,
      certId: "server-es",
    });
    const callerCert = issueFunctionCapcert(registry, {
      issuerPrivateKey: issuer,
      issuerId: "caar-root",
      subjectId: "caller",
      subjectPublicKey: caller.publicKeyB64u(),
      epoch: 1,
      notBefore,
      notAfter,
      role: ROLE_CALLER,
      certId: "caller-es",
    });
    expect(serverCert.alg).toBe("ES256");
    expect(serverCert.issuer_key_id).toBe("iss-1");
    verifyCapcert(serverCert, anchor, { now: NOW, expectedRole: ROLE_SERVER });
    const hop = signHop({
      privateKey: caller,
      capcert: callerCert,
      anchor,
      toolName: "ledger_balance",
      scopes: ["ledger.read"],
      arguments: { account: "acct-100" },
      toolDigest: callerCert.tool_digests.ledger_balance,
      audience: "ledger",
      ctx: CTX_MCP,
      now: NOW,
    });
    expect(hop.claims.alg).toBe("ES256");
    expect(callerCert.subject_alg).toBe("ES256");
    const verified = verifyHop(hop.token, {
      anchor,
      now: NOW,
      nonceCache: new MemoryNonceStore({ now: () => NOW }),
      arguments: { account: "acct-100" },
      expectedAudience: "ledger",
      expectedCtx: CTX_MCP,
      presentation: hop.presentation(),
    });
    expect(verified.alg).toBe("ES256");
    const result = { content: [{ type: "text", text: "1280.00" }], isError: false };
    const receipt = signReceipt({
      privateKey: server,
      serverSubjectPublicKey: serverCert.subject_public_key,
      serverCertId: serverCert.cert_id,
      hop: verified,
      result,
      now: NOW,
    });
    expect(receipt.alg).toBe("ES256");
    expect(receipt.server_key_id).toBe("srv");
    verifyReceipt(receipt, {
      serverSubjectPublicKey: serverCert.subject_public_key,
      serverCertId: serverCert.cert_id,
      hop,
      resultDigest: resultDigestFromWire(result),
      now: NOW,
    });
    const manifest = signToolManifest({
      privateKey: server,
      capcert: serverCert,
      anchor,
      registry,
      serviceId: "ledger",
      now: NOW,
    });
    expect(manifest.alg).toBe("ES256");
    expect(verifyToolManifest(manifest, { anchor, now: NOW }).tools[0].name).toBe("ledger_balance");
  });

  it("rejects absent alg on ES256, alg mismatch, and none", () => {
    const issuer = generateEs256PrivateKey();
    const anchor = anchorFor(issuer);
    const issued = certFor(issuer, generatePrivateKey());
    expect(issued.alg).toBe("ES256");
    const stripped = resign(issued, issuer, "signature");
    delete stripped.alg;
    const resigned = resign(stripped, issuer, "signature");
    expect(() => verifyCapcert(resigned, anchor, { now: NOW })).toThrow(AlgMismatch);

    const ed = generatePrivateKey();
    const edAnchor = anchorFor(ed);
    const edCert = certFor(ed, generatePrivateKey(), { certId: "ed" });
    expect(() => verifyCapcert(resign(edCert, ed, "signature", { alg: "ES256" }), edAnchor, { now: NOW })).toThrow(
      AlgMismatch,
    );
    expect(() => verifyCapcert(resign(edCert, ed, "signature", { alg: "none" }), edAnchor, { now: NOW })).toThrow(
      UnsupportedAlg,
    );
    expect(() => verifyCapcert(resign(edCert, ed, "signature", { alg: 1 }), edAnchor, { now: NOW })).toThrow(
      Malformed,
    );
  });

  it("rejects high-S even when Node would accept it, and rejects tampering", () => {
    const issuer = generateEs256PrivateKey();
    const anchor = anchorFor(issuer);
    const issued = certFor(issuer, generatePrivateKey());
    const raw = b64uDecode(issued.signature, "signature");
    const r = raw.subarray(0, 32);
    const s = BigInt(`0x${raw.subarray(32).toString("hex")}`);
    const high = P256_ORDER - s;
    expect(high > P256_ORDER / 2n).toBe(true);
    const highBuf = Buffer.from(high.toString(16).padStart(64, "0"), "hex");
    const highSig = Buffer.concat([r, highBuf]);
    const body: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(issued)) {
      if (key !== "signature") {
        body[key] = value;
      }
    }
    expect(
      cryptoVerify("sha256", canonicalize(body), { key: publicKeyOf(issuer), dsaEncoding: "ieee-p1363" }, highSig),
    ).toBe(true);
    const forged = { ...issued, signature: b64uEncode(highSig) };
    expect(() => verifyCapcert(forged, anchor, { now: NOW })).toThrow(CapCertSignatureInvalid);

    const flipped = Buffer.from(raw);
    flipped[0] ^= 0x01;
    expect(() => verifyCapcert({ ...issued, signature: b64uEncode(flipped) }, anchor, { now: NOW })).toThrow(
      CapCertSignatureInvalid,
    );
    expect(() => verifyCapcert({ ...issued, subject_id: "other" }, anchor, { now: NOW })).toThrow(
      CapCertSignatureInvalid,
    );
  });

  it("selects a rotation key by id and does not trust the id by itself", () => {
    const primary = generatePrivateKey();
    const rotated = generatePrivateKey();
    const attacker = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(primary), 1, {
      keyId: "primary",
      keys: [new TrustAnchorKey(publicKeyOf(rotated), "rotated")],
    });
    const current = certFor(new Ed25519Signer(primary, "primary"), generatePrivateKey(), {
      certId: "current",
      includeAlg: true,
    });
    const next = certFor(new Ed25519Signer(rotated, "rotated"), generatePrivateKey(), {
      certId: "next",
      includeAlg: true,
    });
    expect(verifyCapcert(current, anchor, { now: NOW }).cert_id).toBe("current");
    expect(verifyCapcert(next, anchor, { now: NOW }).cert_id).toBe("next");

    const omitted = certFor(primary, generatePrivateKey(), { certId: "omit" });
    expect(omitted.issuer_key_id).toBeUndefined();
    expect(verifyCapcert(omitted, anchor, { now: NOW }).cert_id).toBe("omit");
    const signedByRotated = certFor(rotated, generatePrivateKey(), { certId: "no-hint" });
    expect(() => verifyCapcert(signedByRotated, anchor, { now: NOW })).toThrow(CapCertSignatureInvalid);

    const unknown = certFor(primary, generatePrivateKey(), { certId: "missing", issuerKeyId: "attacker-key" });
    expect(() => verifyCapcert(unknown, anchor, { now: NOW })).toThrow(UnknownKeyId);
    const claimed = certFor(attacker, generatePrivateKey(), { certId: "claimed", issuerKeyId: "primary" });
    expect(() => verifyCapcert(claimed, anchor, { now: NOW })).toThrow(CapCertSignatureInvalid);
    expect(
      () =>
        new TrustAnchor("caar-root", publicKeyOf(primary), 1, {
          keyId: "primary",
          keys: [new TrustAnchorKey(publicKeyOf(rotated), "primary")],
        }),
    ).toThrow(/unique/);
  });

  it("requires subject_alg for an ES256 subject and rejects a high-S hop", () => {
    const issuer = generatePrivateKey();
    const subject = generateEs256PrivateKey();
    const anchor = anchorFor(issuer);
    const issued = certFor(issuer, subject, { certId: "caller-es" });
    expect(issued.subject_alg).toBe("ES256");
    const hop = signHop({
      privateKey: subject,
      capcert: issued,
      anchor,
      toolName: "ledger_balance",
      scopes: ["ledger.read"],
      arguments: { account: "acct-100" },
      toolDigest: "ab".repeat(32),
      audience: "ledger",
      ctx: CTX_MCP,
      now: NOW,
      nonce: "a".repeat(22),
    });
    const bind = {
      anchor,
      now: NOW,
      recordNonce: false,
      expectedAudience: "ledger",
      expectedCtx: CTX_MCP,
      arguments: { account: "acct-100" },
      presentation: hop.presentation(),
    };
    verifyHop(hop.token, { ...bind, nonceCache: new MemoryNonceStore({ now: () => NOW }) });
    const [head, sig] = hop.token.split(".");
    const raw = b64uDecode(sig, "signature");
    expect(raw).toHaveLength(64);
    const high = P256_ORDER - BigInt(`0x${raw.subarray(32).toString("hex")}`);
    const malleable = `${head}.${b64uEncode(
      Buffer.concat([raw.subarray(0, 32), Buffer.from(high.toString(16).padStart(64, "0"), "hex")]),
    )}`;
    expect(() => verifyHop(malleable, { ...bind, nonceCache: new MemoryNonceStore({ now: () => NOW }) })).toThrow(
      HopSignatureInvalid,
    );
  });

  it("still verifies an EdDSA object with no alg", () => {
    const issuer = generatePrivateKey();
    const issued = certFor(issuer, generatePrivateKey(), { certId: "legacy" });
    expect(issued.alg).toBeUndefined();
    verifyCapcert(issued, anchorFor(issuer), { now: NOW });
    verifyCapcert(resign(issued, issuer, "signature", { alg: "EdDSA" }), anchorFor(issuer), { now: NOW });
  });
});
