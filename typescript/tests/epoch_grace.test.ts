import { describe, expect, it } from "vitest";
import {
  AcceptAnyOf,
  CachedGrant,
  CachedIssuer,
  CachedRegistryBackend,
  CapCertEpochMismatch,
  PartyIssuerKey,
  ROLE_CALLER,
  TenTrustBackend,
  TrustAnchor,
  TrustAnchorRegistry,
  generatePrivateKey,
  issueCapcert,
  publicKeyB64u,
  publicKeyOf,
  verifyCapcert,
} from "../src/index.js";
import { NOW, window } from "./helpers.js";

function cert(
  issuer: ReturnType<typeof generatePrivateKey>,
  subject: ReturnType<typeof generatePrivateKey>,
  epoch: number,
  anchor: string | null = null,
) {
  const [notBefore, expiresAt] = window(NOW);
  return issueCapcert({
    issuerPrivateKey: issuer,
    issuerId: "caar-root",
    subjectId: "subject",
    subjectPublicKey: publicKeyB64u(subject),
    epoch,
    notBefore,
    expiresAt,
    allowedTools: ["ledger_balance"],
    allowedScopes: ["ledger.read"],
    role: ROLE_CALLER,
    anchor,
  });
}

describe("trust anchor epoch rollover grace", () => {
  it("accepts earlier epochs inside the grace window and rejects future epochs", () => {
    const issuer = generatePrivateKey();
    const subject = generatePrivateKey();
    const old = cert(issuer, subject, 1);
    const current = cert(issuer, subject, 2);
    const future = cert(issuer, subject, 3);
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 2, { epochGrace: 1 });
    expect(verifyCapcert(old, anchor, { now: NOW }).epoch).toBe(1);
    expect(verifyCapcert(current, anchor, { now: NOW }).epoch).toBe(2);
    expect(() => verifyCapcert(future, anchor, { now: NOW })).toThrow(CapCertEpochMismatch);

    const strict = new TrustAnchor("caar-root", publicKeyOf(issuer), 2);
    expect(() => verifyCapcert(old, strict, { now: NOW })).toThrow(CapCertEpochMismatch);
  });

  it("propagates grace through PartyIssuerKey and CachedIssuer", () => {
    const issuer = generatePrivateKey();
    const subject = generatePrivateKey();
    const old = cert(issuer, subject, 1);
    const pub = publicKeyB64u(publicKeyOf(issuer));

    const backend = new TenTrustBackend(null, {
      parties: [new PartyIssuerKey("caar-root", pub, 2, { epochGrace: 1 })],
    });
    expect(
      verifyCapcert(old, new TrustAnchorRegistry([backend]), {
        now: NOW,
        enforcePolicy: false,
      }).epoch,
    ).toBe(1);

    const graceCert = cert(issuer, subject, 1, "chain:grace-registry");
    const strictCert = cert(issuer, subject, 1, "chain:strict-registry");
    const grant = new CachedGrant(
      pub,
      "subject",
      publicKeyB64u(publicKeyOf(subject)),
      ROLE_CALLER,
      ["ledger.read"],
      ["ledger_balance"],
    );
    const cached = new CachedRegistryBackend("grace-registry", {
      issuers: [new CachedIssuer("caar-root", pub, 2, 1)],
      grants: [grant],
      syncedAt: NOW,
      maxAgeMs: 24 * 60 * 60 * 1000,
    });
    const registry = new TrustAnchorRegistry([cached], {
      policy: new AcceptAnyOf(["chain:grace-registry"]),
    });
    expect(verifyCapcert(graceCert, registry, { now: NOW }).epoch).toBe(1);

    const strictCached = new CachedRegistryBackend("strict-registry", {
      issuers: [new CachedIssuer("caar-root", pub, 2)],
      grants: [grant],
      syncedAt: NOW,
      maxAgeMs: 24 * 60 * 60 * 1000,
    });
    const strictRegistry = new TrustAnchorRegistry([strictCached], {
      policy: new AcceptAnyOf(["chain:strict-registry"]),
    });
    expect(() => verifyCapcert(strictCert, strictRegistry, { now: NOW })).toThrow(
      CapCertEpochMismatch,
    );
  });
});
