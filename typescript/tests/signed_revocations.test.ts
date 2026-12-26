import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  CapCertRevoked,
  Malformed,
  REVOCATION_LIST_VERSION,
  RevocationExpired,
  RevocationNotYetValid,
  RevocationSignatureInvalid,
  ROLE_CALLER,
  TrustAnchor,
  generatePrivateKey,
  issueCapcert,
  loadRevocationList,
  loadSignedRevocationList,
  publicKeyB64u,
  publicKeyOf,
  signRevocationList,
  verifyCapcert,
  verifyRevocationList,
} from "../src/index.js";
import { NOW, window } from "./helpers.js";

function setup() {
  const issuer = generatePrivateKey();
  const subject = generatePrivateKey();
  const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
  const [notBefore, expiresAt] = window(NOW);
  const cert = issueCapcert({
    issuerPrivateKey: issuer,
    issuerId: "caar-root",
    subjectId: "subject",
    subjectPublicKey: publicKeyB64u(subject),
    epoch: 1,
    notBefore,
    expiresAt,
    allowedTools: ["ledger_balance"],
    allowedScopes: ["ledger.read"],
    role: ROLE_CALLER,
  });
  return { issuer, subject, anchor, cert };
}

describe("signed revocation lists", () => {
  it("verifies and revokes a CapCert", () => {
    const { issuer, anchor, cert } = setup();
    const document = signRevocationList({
      privateKey: issuer,
      issuerId: "caar-root",
      revoked: [cert.cert_id],
      issuedAt: NOW,
      lifetimeMs: 24 * 60 * 60 * 1000,
    });
    expect(document.v).toBe(REVOCATION_LIST_VERSION);
    expect(document.revoked).toEqual([cert.cert_id]);
    const ids = verifyRevocationList(document, { anchor, now: NOW });
    expect([...ids]).toEqual([cert.cert_id]);
    expect([...verifyRevocationList(document, { publicKey: publicKeyOf(issuer), now: NOW })]).toEqual([
      cert.cert_id,
    ]);
    expect(() => verifyCapcert(cert, anchor, { now: NOW, revoked: ids })).toThrow(CapCertRevoked);
  });

  it("refuses tampered and attacker-signed revocation lists", () => {
    const { issuer, anchor, cert } = setup();
    const document = signRevocationList({
      privateKey: issuer,
      issuerId: "caar-root",
      revoked: [cert.cert_id],
      issuedAt: NOW,
    });
    const tampered = structuredClone(document);
    tampered.revoked.push("attacker-cert");
    expect(() => verifyRevocationList(tampered, { anchor, now: NOW })).toThrow(
      RevocationSignatureInvalid,
    );
    const forged = signRevocationList({
      privateKey: generatePrivateKey(),
      issuerId: "caar-root",
      revoked: [cert.cert_id],
      issuedAt: NOW,
    });
    expect(() => verifyRevocationList(forged, { anchor, now: NOW })).toThrow(
      RevocationSignatureInvalid,
    );
  });

  it("enforces expiry and future skew", () => {
    const { issuer, anchor, cert } = setup();
    const document = signRevocationList({
      privateKey: issuer,
      issuerId: "caar-root",
      revoked: [cert.cert_id],
      issuedAt: NOW,
      lifetimeMs: 10_000,
    });
    expect(() =>
      verifyRevocationList(document, {
        anchor,
        now: new Date(NOW.getTime() + 20_000),
      }),
    ).toThrow(RevocationExpired);
    const future = signRevocationList({
      privateKey: issuer,
      issuerId: "caar-root",
      revoked: [cert.cert_id],
      issuedAt: new Date(NOW.getTime() + 120_000),
    });
    expect(() => verifyRevocationList(future, { anchor, now: NOW })).toThrow(
      RevocationNotYetValid,
    );
  });

  it("verifies signed files and refuses unsigned when a key is supplied", () => {
    const { issuer, anchor, cert } = setup();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-rev-"));
    try {
      const signedPath = path.join(dir, "signed.json");
      fs.writeFileSync(
        signedPath,
        JSON.stringify(
          signRevocationList({
            privateKey: issuer,
            issuerId: "caar-root",
            revoked: [cert.cert_id],
            issuedAt: NOW,
          }),
        ),
      );
      expect([...loadRevocationList(signedPath, { anchor, now: NOW })]).toEqual([cert.cert_id]);
      expect([...loadSignedRevocationList(signedPath, { anchor, now: NOW })]).toEqual([
        cert.cert_id,
      ]);

      const unsignedPath = path.join(dir, "unsigned.json");
      fs.writeFileSync(unsignedPath, JSON.stringify({ revoked: [cert.cert_id] }));
      expect([...loadRevocationList(unsignedPath)]).toEqual([cert.cert_id]);
      expect(() => loadRevocationList(unsignedPath, { anchor, now: NOW })).toThrow(Malformed);
      expect(() => loadSignedRevocationList(unsignedPath, { anchor, now: NOW })).toThrow(Malformed);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
