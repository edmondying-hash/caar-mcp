import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  ALG_EDDSA,
  ALG_ES256,
  Ed25519Signer,
  ES256Signer,
  Malformed,
  ROLE_CALLER,
  TrustAnchor,
  generateEs256PrivateKey,
  generatePrivateKey,
  issueCapcert,
  issueCapcertAsync,
  publicKeyB64u,
  publicKeyOf,
  verifyCapcert,
} from "../src/index.js";
import { P256_HALF_ORDER, P256_ORDER, b64uDecode, es256SignatureIsCanonical } from "../src/keys.js";
import { asSyncSigner } from "../src/signer.js";
import { NOW, window } from "./helpers.js";

function issue(
  signer: Ed25519Signer | ES256Signer | ReturnType<typeof generatePrivateKey>,
  subject: ReturnType<typeof generatePrivateKey>,
  extra: { certId?: string; includeAlg?: boolean; issuerKeyId?: string } = {},
) {
  const [notBefore, notAfter] = window(NOW);
  return issueCapcert({
    issuerPrivateKey: signer,
    issuerId: "caar-root",
    subjectId: "caller",
    subjectPublicKey: publicKeyB64u(subject),
    epoch: 1,
    notBefore,
    notAfter,
    allowedTools: ["ledger_balance"],
    allowedScopes: ["ledger.read"],
    role: ROLE_CALLER,
    certId: extra.certId ?? "cert-signer",
    includeAlg: extra.includeAlg ?? null,
    issuerKeyId: extra.issuerKeyId ?? null,
  });
}

describe("signer interface", () => {
  it("matches raw Ed25519 bytes and can emit alg plus key id", () => {
    const key = generatePrivateKey();
    const subject = generatePrivateKey();
    const raw = issue(key, subject);
    const wrapped = issue(new Ed25519Signer(key), subject);
    expect(raw.alg).toBeUndefined();
    expect(raw.issuer_key_id).toBeUndefined();
    expect(wrapped).toEqual(raw);

    const identified = issue(new Ed25519Signer(key, "root-1"), subject, {
      certId: "named",
      includeAlg: true,
    });
    expect(identified.alg).toBe(ALG_EDDSA);
    expect(identified.issuer_key_id).toBe("root-1");
    const anchor = new TrustAnchor("caar-root", publicKeyOf(key), 1, { keyId: "root-1" });
    expect(verifyCapcert(identified, anchor, { now: NOW }).cert_id).toBe("named");
  });

  it("emits low-S ES256 signatures", () => {
    const signer = new ES256Signer(null, "p256-1");
    const seen = new Set<string>();
    let cert = issue(signer, generateEs256PrivateKey(), { certId: "c0" });
    for (let index = 0; index < 12; index += 1) {
      cert = issue(signer, generateEs256PrivateKey(), { certId: `c${index}` });
      const raw = b64uDecode(cert.signature, "signature");
      expect(es256SignatureIsCanonical(raw)).toBe(true);
      const s = BigInt(`0x${raw.subarray(32).toString("hex")}`);
      expect(s >= 1n && s <= P256_HALF_ORDER && s < P256_ORDER).toBe(true);
      seen.add(cert.signature);
      expect(cert.alg).toBe(ALG_ES256);
      expect(cert.issuer_key_id).toBe("p256-1");
    }
    expect(seen.size).toBeGreaterThan(1);
    const anchor = new TrustAnchor("caar-root", signer.publicKey(), 1, { keyId: "p256-1" });
    verifyCapcert(cert, anchor, { now: NOW });
  });

  it("wraps a raw P-256 key and rejects other curves", () => {
    const signer = asSyncSigner(generateEs256PrivateKey());
    expect(signer.alg).toBe(ALG_ES256);
    const p384 = generateKeyPairSync("ec", { namedCurve: "P-384" }).privateKey;
    expect(() => asSyncSigner(p384)).toThrow(Malformed);
  });

  it("uses an async-only signer from the async API", async () => {
    const key = generatePrivateKey();
    const remote = {
      alg: "EdDSA" as const,
      keyId: "kms-1",
      publicKey: () => publicKeyOf(key),
      publicKeyB64u: () => publicKeyB64u(key),
      signSync: () => {
        throw new Malformed("async signer must be used with the async signing API");
      },
      sign: async (payload: Uint8Array) => cryptoSign(null, Buffer.from(payload), key),
    };
    const subject = generatePrivateKey();
    expect(() => issue(remote as unknown as Ed25519Signer, subject)).toThrow(/async signing API/);
    const [notBefore, notAfter] = window(NOW);
    const cert = await issueCapcertAsync({
      issuerPrivateKey: remote,
      issuerId: "caar-root",
      subjectId: "caller",
      subjectPublicKey: publicKeyB64u(subject),
      epoch: 1,
      notBefore,
      notAfter,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      role: ROLE_CALLER,
      certId: "async-cert",
      includeAlg: true,
    });
    expect(cert.alg).toBe("EdDSA");
    expect(cert.issuer_key_id).toBe("kms-1");
    const anchor = new TrustAnchor("caar-root", publicKeyOf(key), 1, { keyId: "kms-1" });
    expect(verifyCapcert(cert, anchor, { now: NOW }).cert_id).toBe("async-cert");
  });

  it("issues with a remote signer that has no signSync and returns DER ES256", async () => {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const remote = {
      alg: ALG_ES256,
      keyId: "kms-es-1",
      publicKey: () => publicKey,
      publicKeyB64u: () => publicKeyB64u(publicKey),
      // DER, as a KMS returns it; the async path must normalize to low-S r||s.
      sign: async (payload: Uint8Array) => cryptoSign("sha256", Buffer.from(payload), privateKey),
    };
    const subject = generatePrivateKey();
    const [notBefore, notAfter] = window(NOW);
    const cert = await issueCapcertAsync({
      issuerPrivateKey: remote,
      issuerId: "caar-root",
      subjectId: "caller",
      subjectPublicKey: publicKeyB64u(subject),
      epoch: 1,
      notBefore,
      notAfter,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      role: ROLE_CALLER,
      certId: "remote-es-cert",
      includeAlg: true,
      issuerKeyId: "kms-es-1",
    });
    expect(cert.alg).toBe(ALG_ES256);
    expect(cert.issuer_key_id).toBe("kms-es-1");
    const sig = b64uDecode(cert.signature, "signature");
    expect(sig.length).toBe(64);
    expect(es256SignatureIsCanonical(sig)).toBe(true);
    const anchor = new TrustAnchor("caar-root", publicKey, 1, { keyId: "kms-es-1" });
    expect(verifyCapcert(cert, anchor, { now: NOW }).cert_id).toBe("remote-es-cert");
  });

  it("refuses to omit alg on ES256 and rejects an empty key id", () => {
    expect(() => issue(new ES256Signer(), generatePrivateKey(), { includeAlg: false })).toThrow(
      /must include alg/,
    );
    expect(() => new Ed25519Signer(generatePrivateKey(), "")).toThrow(Malformed);
  });
});
