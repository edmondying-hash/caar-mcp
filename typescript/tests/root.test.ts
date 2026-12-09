import { describe, expect, it } from "vitest";
import {
  ALG_MLDSA65_ED25519,
  CapCertRevoked,
  DEFAULT_MAX_DELEGATION_SECONDS,
  DelegationExpired,
  DelegationInvalid,
  ES256Signer,
  Ed25519Signer,
  HARD_MAX_DELEGATION_SECONDS,
  ROOT_SIGNING_PREFIX,
  RootKey,
  TRUST_DOCUMENT_VERSION,
  TrustAnchorRegistry,
  canonicalize,
  generatePqSigner,
  generatePrivateKey,
  issueCapcert,
  pqSupported,
  publicKeyB64u,
  rootSigningBytes,
  rootedTenBackend,
  signDelegation,
  signDelegationAsync,
  signEncodedSync,
  signRootRevocation,
  verifyCapcert,
  verifyDelegation,
  verifyRootRevocation,
  verifyTrustDocument,
  type IssuingDelegation,
  type RootRevocation,
  type SyncSigner,
  type TrustDocumentV1,
} from "../src/index.js";

const PARTY = "pty_caar";
const NOW = new Date("2026-12-09T17:00:00Z");
const MIN = 60_000;
const DAY = 86_400_000;

const rootOf = (signer: SyncSigner): RootKey => new RootKey(signer.keyId, signer.publicKeyB64u(), signer.alg);

function delegate(
  root: SyncSigner,
  issuing: SyncSigner,
  options: { keyId?: string; notBefore?: Date; lifetimeSeconds?: number; maxLifetimeSeconds?: number } = {},
): IssuingDelegation {
  return signDelegation(root, {
    rootKeyId: root.keyId,
    partyId: PARTY,
    epoch: 1,
    keyId: options.keyId ?? issuing.keyId,
    alg: issuing.alg,
    publicKey: issuing.publicKeyB64u(),
    notBefore: options.notBefore ?? new Date(NOW.getTime() - MIN),
    lifetimeSeconds: options.lifetimeSeconds ?? 30 * 86_400,
    maxLifetimeSeconds: options.maxLifetimeSeconds,
  });
}

function trustDoc(
  root: SyncSigner,
  delegations: IssuingDelegation[],
  revocations: RootRevocation[] = [],
  signers: SyncSigner[] = [],
  active = "ed-1",
): TrustDocumentV1 {
  const body = {
    v: TRUST_DOCUMENT_VERSION,
    party_id: PARTY,
    epoch: 1,
    issued_at: "2026-12-09T17:00:00Z",
    root: rootOf(root).toJson(),
    active_key_id: active,
    delegations,
    revocations,
  };
  const bytes = canonicalize(body);
  return {
    ...body,
    signatures: signers.map((s) => ({ key_id: s.keyId, alg: s.alg, signature: signEncodedSync(s, bytes) })),
  } as TrustDocumentV1;
}

function certFor(issuing: SyncSigner, options: { notBefore?: Date; lifetimeMs?: number; keyId?: string } = {}) {
  const notBefore = options.notBefore ?? NOW;
  return issueCapcert({
    issuerPrivateKey: issuing,
    issuerId: PARTY,
    issuerPartyId: PARTY,
    subjectId: "adapter-1",
    subjectPublicKey: publicKeyB64u(generatePrivateKey()),
    epoch: 1,
    notBefore,
    notAfter: new Date(notBefore.getTime() + (options.lifetimeMs ?? 10 * MIN)),
    allowedTools: ["book.top"],
    allowedScopes: ["trade.read"],
    role: "caller",
    anchor: "ten",
    includeAlg: true,
    issuerKeyId: options.keyId ?? issuing.keyId,
  });
}

describe("root delegations", () => {
  const root = new Ed25519Signer(generatePrivateKey(), "root-2026");
  const issuing = new Ed25519Signer(generatePrivateKey(), "ed-1");

  it("round-trips and rejects tampering, another root and another party", async () => {
    const doc = delegate(root, issuing);
    const verified = verifyDelegation(doc, rootOf(root), { partyId: PARTY, epoch: 1 });
    expect(verified.notAfter.getTime() - verified.notBefore.getTime()).toBe(30 * DAY);
    expect(rootSigningBytes(doc).subarray(0, ROOT_SIGNING_PREFIX.length).toString()).toBe("caar.root-signed/v1\n");
    for (const [field, value] of [["key_id", "ed-2"], ["not_after", "2027-12-01T00:00:00Z"], ["epoch", 2]] as const) {
      expect(() => verifyDelegation({ ...doc, [field]: value } as unknown, rootOf(root))).toThrow(DelegationInvalid);
    }
    expect(() => verifyDelegation(doc, rootOf(new Ed25519Signer(generatePrivateKey(), "root-2026")))).toThrow(DelegationInvalid);
    expect(() => verifyDelegation(doc, rootOf(root), { partyId: "pty_other" })).toThrow(DelegationInvalid);
    expect(() => verifyDelegation({ ...doc, extra: 1 }, rootOf(root))).toThrow(DelegationInvalid);
    const asyncDoc = await signDelegationAsync(root, {
      rootKeyId: root.keyId,
      partyId: PARTY,
      epoch: 1,
      keyId: "ed-1",
      alg: issuing.alg,
      publicKey: issuing.publicKeyB64u(),
    });
    expect(verifyDelegation(asyncDoc, rootOf(root)).keyId).toBe("ed-1");
  });

  it("enforces the lifetime cap at signing and at verification", () => {
    expect(DEFAULT_MAX_DELEGATION_SECONDS).toBe(30 * 86_400);
    expect(HARD_MAX_DELEGATION_SECONDS).toBe(90 * 86_400);
    expect(() => delegate(root, issuing, { lifetimeSeconds: 31 * 86_400 })).toThrow();
    const long = delegate(root, issuing, { lifetimeSeconds: 60 * 86_400, maxLifetimeSeconds: 90 * 86_400 });
    expect(() => verifyDelegation(long, rootOf(root))).toThrow(DelegationInvalid);
    expect(verifyDelegation(long, rootOf(root), { maxLifetimeSeconds: 60 * 86_400 }).keyId).toBe("ed-1");
    expect(() => delegate(root, issuing, { lifetimeSeconds: 91 * 86_400, maxLifetimeSeconds: 91 * 86_400 })).toThrow();
    expect(() => verifyDelegation(long, rootOf(root), { maxLifetimeSeconds: HARD_MAX_DELEGATION_SECONDS + 1 })).toThrow();
  });
});

describe("trust document v1 and the chain CapCert -> delegation -> root", () => {
  const root = new Ed25519Signer(generatePrivateKey(), "root-2026");
  const issuing = new Ed25519Signer(generatePrivateKey(), "ed-1");
  const p256 = new ES256Signer(null, "p256-1");

  it("verifies the chain and enforces the delegation window", () => {
    const doc = trustDoc(root, [delegate(root, issuing), delegate(root, p256)], [], [issuing, p256]);
    const verified = verifyTrustDocument(doc, rootOf(root), { now: NOW, partyId: PARTY });
    expect(verified.parties.map((p) => p.keyId)).toEqual(["ed-1", "p256-1"]);
    const registry = new TrustAnchorRegistry([rootedTenBackend(doc, rootOf(root), { now: NOW })]);
    expect(verifyCapcert(certFor(issuing), registry, { now: new Date(NOW.getTime() + MIN) }).subject_id).toBe("adapter-1");
    expect(verifyCapcert(certFor(p256), registry, { now: new Date(NOW.getTime() + MIN) }).alg).toBe("ES256");

    const later = new Date(NOW.getTime() + 31 * DAY);
    const lateRegistry = new TrustAnchorRegistry([rootedTenBackend(doc, rootOf(root), { now: later })]);
    expect(() => verifyCapcert(certFor(issuing, { notBefore: later }), lateRegistry, { now: new Date(later.getTime() + MIN) })).toThrow(
      DelegationExpired,
    );
    const straddle = new Date(NOW.getTime() + 30 * DAY - 5 * MIN);
    expect(() =>
      verifyCapcert(certFor(issuing, { notBefore: straddle, lifetimeMs: 10 * MIN }), registry, {
        now: new Date(straddle.getTime() + MIN),
      }),
    ).toThrow(DelegationInvalid);
    expect(() =>
      verifyCapcert(certFor(new Ed25519Signer(generatePrivateKey(), "ed-9")), registry, { now: new Date(NOW.getTime() + MIN) }),
    ).toThrow();
  });

  it("rejects another root, a tampered or forged document, and mixed keys", () => {
    const doc = trustDoc(root, [delegate(root, issuing)], [], [issuing]);
    expect(() => verifyTrustDocument(doc, rootOf(new Ed25519Signer(generatePrivateKey(), "root-2026")))).toThrow(DelegationInvalid);
    expect(() => verifyTrustDocument({ ...doc, issued_at: "2026-12-09T18:00:00Z" }, rootOf(root), { now: NOW })).toThrow(DelegationInvalid);
    expect(() => verifyTrustDocument({ ...doc, active_key_id: "ed-9" }, rootOf(root), { now: NOW })).toThrow(DelegationInvalid);
    const forged = trustDoc(root, [delegate(root, issuing)], [], [new Ed25519Signer(generatePrivateKey(), "ed-1")]);
    expect(() => verifyTrustDocument(forged, rootOf(root), { now: NOW })).toThrow(DelegationInvalid);
    const other = new Ed25519Signer(generatePrivateKey(), "ed-1");
    expect(() => verifyTrustDocument(trustDoc(root, [delegate(root, issuing), delegate(root, other)]), rootOf(root))).toThrow(
      DelegationInvalid,
    );
    expect(() => verifyTrustDocument({ ...doc, v: "caar.ten-trust/v0" }, rootOf(root))).toThrow(DelegationInvalid);
  });

  it("merges renewals into one window", () => {
    const first = delegate(root, issuing, { lifetimeSeconds: 86_400 });
    const second = delegate(root, issuing, { notBefore: new Date(NOW.getTime() + 20 * 3_600_000), lifetimeSeconds: 86_400 });
    const verified = verifyTrustDocument(trustDoc(root, [first, second]), rootOf(root), {
      now: new Date(NOW.getTime() + 23 * 3_600_000),
    });
    expect(verified.parties[0]?.notAfter?.toISOString()).toBe(new Date(NOW.getTime() + 44 * 3_600_000).toISOString());
  });

  it("applies root-signed revocations", () => {
    const revocation = signRootRevocation(root, {
      rootKeyId: root.keyId,
      partyId: PARTY,
      keyId: "ed-1",
      alg: issuing.alg,
      publicKey: issuing.publicKeyB64u(),
      reason: "compromised",
      revokedAt: NOW,
    });
    expect(verifyRootRevocation(revocation, rootOf(root), { partyId: PARTY }).keyId).toBe("ed-1");
    expect(() => verifyRootRevocation({ ...revocation, key_id: "ed-2" }, rootOf(root))).toThrow(DelegationInvalid);
    const spare = new Ed25519Signer(generatePrivateKey(), "ed-2");
    const doc = trustDoc(root, [delegate(root, issuing), delegate(root, spare)], [revocation]);
    const registry = new TrustAnchorRegistry([rootedTenBackend(doc, rootOf(root), { now: NOW })]);
    expect(() => verifyCapcert(certFor(issuing), registry, { now: new Date(NOW.getTime() + MIN) })).toThrow(CapCertRevoked);
  });

  it.skipIf(!pqSupported(ALG_MLDSA65_ED25519))("accepts a hybrid ML-DSA-65-Ed25519 root (alg agility)", () => {
    const pqRoot = generatePqSigner(ALG_MLDSA65_ED25519, "root-pq");
    const doc = trustDoc(pqRoot, [delegate(pqRoot, issuing)], [], [issuing]);
    const registry = new TrustAnchorRegistry([rootedTenBackend(doc, rootOf(pqRoot), { now: NOW })]);
    expect(verifyCapcert(certFor(issuing), registry, { now: new Date(NOW.getTime() + MIN) }).alg).toBe("EdDSA");
    expect(() => verifyTrustDocument(doc, new RootKey("root-pq", issuing.publicKeyB64u(), "EdDSA"))).toThrow(DelegationInvalid);
  });
});
