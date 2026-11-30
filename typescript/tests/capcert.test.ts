import { verify as cryptoVerify } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  CapCertEpochMismatch,
  CapCertExpired,
  CapCertKeyMismatch,
  CapCertNotYetValid,
  CapCertRevoked,
  CapCertSignatureInvalid,
  DEFAULT_CAPCERT_LIFETIME_MS,
  ROLE_CALLER,
  TrustAnchor,
  b64uDecode,
  canonicalize,
  generatePrivateKey,
  issueCapcert,
  loadRevocationList,
  publicKeyB64u,
  publicKeyOf,
  signBytes,
  verifyCapcert,
} from "../src/index.js";
import { NOW, resign, window } from "./helpers.js";

function issue(
  issuer: ReturnType<typeof generatePrivateKey>,
  anchor: TrustAnchor,
  subject: ReturnType<typeof generatePrivateKey>,
  overrides: Partial<Parameters<typeof issueCapcert>[0]> = {},
) {
  const [notBefore, expiresAt] = window(NOW);
  return issueCapcert({
    issuerPrivateKey: issuer,
    issuerId: anchor.issuerId,
    subjectId: "subject",
    subjectPublicKey: publicKeyB64u(subject),
    epoch: anchor.epoch,
    notBefore,
    expiresAt,
    allowedTools: ["ledger_balance"],
    allowedScopes: ["ledger.read"],
    role: ROLE_CALLER,
    ...overrides,
  });
}

describe("CapCert issuance, verification, lifetime, and revocation", () => {
  it("round-trips and binds the subject key", () => {
    const issuer = generatePrivateKey();
    const subject = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 3);
    const cert = issue(issuer, anchor, subject);
    const verified = verifyCapcert(cert, anchor, { now: NOW });
    expect(verified.subject_public_key).toBe(publicKeyB64u(subject));
    expect(verified.epoch).toBe(3);
    expect(verified.allowed_tools).toContain("ledger_balance");
  });

  it("rejects a swapped subject key as signature invalid", () => {
    const issuer = generatePrivateKey();
    const subject = generatePrivateKey();
    const other = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const cert = issue(issuer, anchor, subject);
    cert.subject_public_key = publicKeyB64u(other);
    expect(() => verifyCapcert(cert, anchor, { now: NOW })).toThrow(CapCertSignatureInvalid);
  });

  it("requires exact epoch match with anchor", () => {
    const issuer = generatePrivateKey();
    const subject = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const cert = issue(issuer, anchor, subject, { epoch: 2 });
    expect(() => verifyCapcert(cert, anchor, { now: NOW })).toThrow(CapCertEpochMismatch);
  });

  it("rejects expired and not-yet-valid CapCerts", () => {
    const issuer = generatePrivateKey();
    const subject = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const [notBefore, expiresAt] = window(NOW, 10 * 60 * 1000);
    const cert = issue(issuer, anchor, subject, { notBefore, expiresAt });
    expect(() =>
      verifyCapcert(cert, anchor, { now: new Date(expiresAt.getTime() + 1000) }),
    ).toThrow(CapCertExpired);
    expect(() =>
      verifyCapcert(cert, anchor, { now: new Date(notBefore.getTime() - 5000) }),
    ).toThrow(CapCertNotYetValid);
  });

  it("rejects a self-signed cert even when it names its own issuer_public_key", () => {
    const issuer = generatePrivateKey();
    const attacker = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const attackerAnchor = new TrustAnchor("caar-root", publicKeyOf(attacker), 1);
    const base = issue(attacker, attackerAnchor, attacker);
    const body: Record<string, unknown> = { ...base, issuer_public_key: publicKeyB64u(attacker) };
    delete body.signature;
    const forged = { ...body, signature: signBytes(attacker, canonicalize(body)) };
    expect(
      cryptoVerify(
        null,
        canonicalize(body),
        publicKeyOf(attacker),
        b64uDecode(forged.signature, "sig"),
      ),
    ).toBe(true);
    expect(() => verifyCapcert(forged, anchor, { now: NOW })).toThrow(CapCertKeyMismatch);
  });

  it("rejects a self-signed cert without an echoed key as signature invalid", () => {
    const issuer = generatePrivateKey();
    const attacker = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const forged = issue(attacker, new TrustAnchor("caar-root", publicKeyOf(attacker), 1), attacker);
    expect(() => verifyCapcert(forged, anchor, { now: NOW })).toThrow(CapCertSignatureInvalid);
  });

  it("supports resign helper", () => {
    const issuer = generatePrivateKey();
    const subject = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const cert = issue(issuer, anchor, subject);
    const changed = resign(cert as unknown as Record<string, unknown>, issuer, "signature", {
      subject_id: "other-subject",
    });
    const verified = verifyCapcert(changed, anchor, { now: NOW });
    expect(verified.subject_id).toBe("other-subject");
  });

  it("defaults lifetime to 24 hours and enforces JSON revocation list", () => {
    const issuer = generatePrivateKey();
    const subject = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const cert = issueCapcert({
      issuerPrivateKey: issuer,
      issuerId: "caar-root",
      subjectId: "caller",
      subjectPublicKey: publicKeyB64u(subject),
      epoch: 1,
      notBefore: NOW,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      certId: "cert-to-revoke",
      role: ROLE_CALLER,
    });
    expect(cert.not_after).toBe(cert.expires_at);
    const verified = verifyCapcert(cert, anchor, {
      now: new Date(NOW.getTime() + 60 * 60 * 1000),
    });
    expect(verified.not_after).toBe(cert.not_after);
    expect(() =>
      verifyCapcert(cert, anchor, {
        now: new Date(NOW.getTime() + DEFAULT_CAPCERT_LIFETIME_MS + 1000),
      }),
    ).toThrow(CapCertExpired);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-rev-"));
    try {
      const revPath = path.join(tmpDir, "revoked.json");
      fs.writeFileSync(revPath, JSON.stringify({ revoked: ["cert-to-revoke"] }), "utf-8");
      const revoked = loadRevocationList(revPath);
      expect(() => verifyCapcert(cert, anchor, { now: NOW, revoked })).toThrow(CapCertRevoked);
      try {
        verifyCapcert(cert, anchor, { now: NOW, revoked });
      } catch (err) {
        expect((err as CapCertRevoked).code).toBe("revoked");
      }
      expect(verifyCapcert(cert, anchor, { now: NOW }).cert_id).toBe("cert-to-revoke");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
