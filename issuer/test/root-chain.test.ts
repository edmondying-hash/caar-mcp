import { afterEach, describe, expect, it } from "vitest";
import {
  DelegationExpired,
  DelegationInvalid,
  Ed25519Signer,
  TrustAnchorRegistry,
  generatePrivateKey,
  rootedTenBackend,
  signDelegation,
  signRootRevocation,
  verifyCapcert,
  verifyTrustDocument,
  type CapCert,
  type TrustDocumentV1,
} from "caar-mcp";
import { windowOpen } from "../src/admin-window.js";
import { loadConfig } from "../src/config.js";
import { createLogger } from "../src/log.js";
import { buildRuntime } from "../src/runtime.js";
import { MemoryStore } from "../src/store.js";
import {
  ADMIN_KEY,
  MemoryAlerts,
  PARTY_ID,
  adminCreateClient,
  callerPolicy,
  makeChain,
  makeKeys,
  postIssue,
  rootEnv,
  rootKeyOf,
  startFixture,
  type Fixture,
} from "./helpers.js";

const open: Fixture[] = [];
afterEach(async () => {
  while (open.length > 0) {
    await open.pop()?.close();
  }
});

async function boot(options: Parameters<typeof startFixture>[0] = {}): Promise<Fixture> {
  const fixture = await startFixture(options);
  open.push(fixture);
  return fixture;
}

function localKeyEnv(signer: Ed25519Signer, passphrase = "correct-horse-battery"): string {
  // A local key PEM for the config path (production with ALLOW_LOCAL_KEYS).
  const pem = (signer as unknown as { _privateKey: import("node:crypto").KeyObject })._privateKey.export({
    type: "pkcs8",
    format: "pem",
    cipher: "aes-256-cbc",
    passphrase,
  }) as string;
  return JSON.stringify({
    active_key_id: signer.keyId,
    keys: [{ key_id: signer.keyId, alg: "EdDSA", encrypted_pkcs8_pem: pem, passphrase }],
  });
}

function prodEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  return {
    CAAR_ISSUER_MODE: "production",
    CAAR_ISSUER_PARTY_ID: "pty_caar",
    CAAR_ISSUER_EPOCH: "1",
    CAAR_ISSUER_ADMIN_KEY: ADMIN_KEY,
    DATABASE_URL: "postgres://issuer:secret@127.0.0.1:5432/caar",
    CAAR_ISSUER_ALLOW_LOCAL_KEYS: "1",
    ...extra,
  };
}

describe("startup refuses without a valid delegation", () => {
  const logger = createLogger(() => {});
  const issuing = new Ed25519Signer(generatePrivateKey(), "ed-2026");
  const keys = localKeyEnv(issuing);
  const entry = { keyId: "ed-2026", alg: "EdDSA", publicKey: issuing.publicKeyB64u() };

  it("starts with a matching, unexpired delegation", () => {
    const config = loadConfig(prodEnv({ CAAR_ISSUER_KEYS: keys, ...rootEnv([entry]) }), logger);
    expect(config.chain.delegations).toHaveLength(1);
    expect(config.chain.softwareRoot).toBeNull();
  });

  it("refuses without a root, without delegations, or without a TOTP secret", () => {
    const env = rootEnv([entry]);
    expect(() => loadConfig(prodEnv({ CAAR_ISSUER_KEYS: keys }), logger)).toThrow(/CAAR_ISSUER_ROOT/);
    expect(() =>
      loadConfig(prodEnv({ CAAR_ISSUER_KEYS: keys, CAAR_ISSUER_ROOT: env.CAAR_ISSUER_ROOT! }), logger),
    ).toThrow(/CAAR_ISSUER_DELEGATIONS/);
    const { CAAR_ISSUER_ADMIN_TOTP_SECRET: _drop, ...noTotp } = env;
    expect(() => loadConfig(prodEnv({ CAAR_ISSUER_KEYS: keys, ...noTotp }), logger)).toThrow(/TOTP/);
  });

  it("refuses a delegation for another key, an expired one, one not yet valid, and another root", () => {
    const other = new Ed25519Signer(generatePrivateKey(), "x");
    expect(() =>
      loadConfig(prodEnv({ CAAR_ISSUER_KEYS: keys, ...rootEnv([{ ...entry, publicKey: other.publicKeyB64u() }]) }), logger),
    ).toThrow(/different public key/);
    expect(() =>
      loadConfig(prodEnv({ CAAR_ISSUER_KEYS: keys, ...rootEnv([{ ...entry, keyId: "ed-other" }]) }), logger),
    ).toThrow(/has no root delegation/);
    const past = new Date(Date.now() - 40 * 86_400_000);
    expect(() => loadConfig(prodEnv({ CAAR_ISSUER_KEYS: keys, ...rootEnv([entry], { now: past }) }), logger)).toThrow(
      /expired or not yet valid/,
    );
    const future = new Date(Date.now() + 86_400_000);
    expect(() => loadConfig(prodEnv({ CAAR_ISSUER_KEYS: keys, ...rootEnv([entry], { now: future }) }), logger)).toThrow(
      /expired or not yet valid/,
    );
    const env = rootEnv([entry]);
    const swapped = rootEnv([entry]);
    expect(() =>
      loadConfig(
        prodEnv({ CAAR_ISSUER_KEYS: keys, ...env, CAAR_ISSUER_DELEGATIONS: swapped.CAAR_ISSUER_DELEGATIONS! }),
        logger,
      ),
    ).toThrow(/delegation 0 was rejected/);
  });

  it("enforces the configured lifetime cap and the 90-day hard cap", () => {
    const root = new Ed25519Signer(generatePrivateKey(), "root-x");
    const long = signDelegation(root, {
      rootKeyId: "root-x",
      partyId: "pty_caar",
      epoch: 1,
      keyId: "ed-2026",
      alg: "EdDSA",
      publicKey: issuing.publicKeyB64u(),
      notBefore: new Date(Date.now() - 60_000),
      lifetimeSeconds: 60 * 86_400,
      maxLifetimeSeconds: 90 * 86_400,
    });
    const base = {
      CAAR_ISSUER_KEYS: keys,
      ...rootEnv([entry], { root }),
      CAAR_ISSUER_DELEGATIONS: JSON.stringify([long]),
    };
    expect(() => loadConfig(prodEnv(base), logger)).toThrow(/delegation 0 was rejected/);
    expect(loadConfig(prodEnv({ ...base, CAAR_ISSUER_MAX_DELEGATION_DAYS: "60" }), logger).chain.delegations).toHaveLength(1);
    expect(() => loadConfig(prodEnv({ ...base, CAAR_ISSUER_MAX_DELEGATION_DAYS: "91" }), logger)).toThrow(
      /CAAR_ISSUER_MAX_DELEGATION_DAYS/,
    );
    expect(() =>
      signDelegation(root, {
        rootKeyId: "root-x",
        partyId: "pty_caar",
        epoch: 1,
        keyId: "ed-2026",
        alg: "EdDSA",
        publicKey: issuing.publicKeyB64u(),
        lifetimeSeconds: 91 * 86_400,
        maxLifetimeSeconds: 91 * 86_400,
      }),
    ).toThrow();
  });

  it("refuses to start when the active key is root-revoked (config or stored break-glass)", async () => {
    const root = new Ed25519Signer(generatePrivateKey(), "root-x");
    const revocation = signRootRevocation(root, {
      rootKeyId: "root-x",
      partyId: "pty_caar",
      keyId: "ed-2026",
      alg: "EdDSA",
      publicKey: issuing.publicKeyB64u(),
      reason: "compromised",
    });
    expect(() =>
      loadConfig(
        prodEnv({ CAAR_ISSUER_KEYS: keys, ...rootEnv([entry], { root }), CAAR_ISSUER_ROOT_REVOCATIONS: JSON.stringify([revocation]) }),
        logger,
      ),
    ).toThrow(/revoked by the root/);
    const config = loadConfig(prodEnv({ CAAR_ISSUER_KEYS: keys, ...rootEnv([entry], { root }) }), logger);
    const store = new MemoryStore(86_400);
    await store.saveRootRevocation({ revocationId: revocation.revocation_id!, keyId: "ed-2026", document: revocation });
    await expect(buildRuntime(config, store, logger, { alerts: new MemoryAlerts() })).rejects.toThrow(/revoked by the root/);
  });

  it("rejects revoked entries in CAAR_ISSUER_KEYS (revocation is root-signed now)", () => {
    const parsed = JSON.parse(keys) as { active_key_id: string; keys: unknown[] };
    parsed.keys.push({ key_id: "old", alg: "EdDSA", revoked: true, public_key: issuing.publicKeyB64u() });
    expect(() => loadConfig(prodEnv({ CAAR_ISSUER_KEYS: JSON.stringify(parsed), ...rootEnv([entry]) }), logger)).toThrow(
      /root-signed revocation/,
    );
  });
});

describe("delegation window while running", () => {
  it("clamps CapCerts to the delegation, returns 503 after expiry, and alerts", async () => {
    let nowMs = Date.now();
    const alerts = new MemoryAlerts();
    const fixture = await boot({ clock: () => new Date(nowMs), delegationSeconds: 3_600, alerts });
    const subject = generatePrivateKey();
    const apiKey = await adminCreateClient(fixture.url, "ten-exchange", callerPolicy(subject));
    const trust = (await (await fetch(`${fixture.url}/v1/trust`)).json()) as TrustDocumentV1;
    const delegation = trust.delegations.find((item) => item.key_id === "ed-1")!;
    const end = Date.parse(delegation.not_after);
    expect(alerts.named("delegation_expiring")).toHaveLength(0);

    nowMs = end - 120_000;
    const issued = await postIssue(fixture.url, apiKey, subject, { ttl_seconds: 900 });
    expect(issued.status, JSON.stringify(issued.json)).toBe(201);
    const cert = issued.json.capcert as unknown as CapCert;
    expect(Date.parse(String(cert.not_after))).toBe(end);
    expect(alerts.named("delegation_expiring")).toHaveLength(1);

    const registry = new TrustAnchorRegistry([rootedTenBackend(trust, rootKeyOf(fixture.root), { now: new Date(nowMs) })]);
    verifyCapcert(cert, registry, { now: new Date(nowMs) });
    // A verifier refuses the issuing key once its delegation has lapsed.
    expect(() => verifyCapcert(cert, registry, { now: new Date(end + 1_000) })).toThrow();

    nowMs = end + 1_000;
    const late = await postIssue(fixture.url, apiKey, subject, {});
    expect(late.status).toBe(503);
    expect(late.json.error).toBe("unavailable");
    expect(alerts.named("delegation_expired").length).toBeGreaterThan(0);
    // The issuer's own verifier (local TEN backend) also refuses the expired key.
    expect(() => verifyCapcert(cert, fixture.runtime.registry, { now: new Date(nowMs) })).toThrow(DelegationExpired);
  });

  it("refuses at verification a CapCert that outlives its delegation", async () => {
    const keys = makeKeys();
    const now = new Date();
    const chain = makeChain(
      keys.root,
      [
        { keyId: "ed-1", alg: "EdDSA", publicKey: keys.ed.publicKeyB64u() },
        { keyId: "p256-1", alg: "ES256", publicKey: keys.p256.publicKeyB64u() },
      ],
      {
      now,
        lifetimeSeconds: 600,
      },
    );
    const fixture = await boot({ keys, chain });
    const { issueCapcertAsync } = await import("caar-mcp");
    const cert = await issueCapcertAsync({
      issuerPrivateKey: keys.ed,
      issuerId: PARTY_ID,
      issuerPartyId: PARTY_ID,
      subjectId: "adapter-1",
      subjectPublicKey: keys.p256.publicKeyB64u(),
      subjectAlg: "ES256",
      epoch: 1,
      notBefore: new Date(now.getTime() - 1_000),
      notAfter: new Date(now.getTime() + 3_600_000),
      allowedTools: ["book.top"],
      allowedScopes: ["trade.read"],
      role: "caller",
      anchor: "ten",
      includeAlg: true,
      issuerKeyId: "ed-1",
    });
    expect(() => verifyCapcert(cert, fixture.runtime.registry)).toThrow(DelegationInvalid);
  });
});

describe("break-glass root revocation", () => {
  it("is accepted at any time without credentials, applied at once, stored, and alerted", async () => {
    const alerts = new MemoryAlerts();
    // Admin window closed for this whole test. The clock stays near the wall
    // clock: the fixture delegation is minted here, and sample-hop measurement
    // checks that delegation at the real time.
    const adminWindow = { startSeconds: 0, durationSeconds: 10, skewSeconds: 0, timeZone: "Pacific/Kiritimati" };
    let frozen = Date.now() - 60_000;
    if (windowOpen(adminWindow, new Date(frozen))) {
      frozen -= 60_000;
    }
    const fixture = await boot({
      alerts,
      adminWindow,
      clock: () => new Date(frozen),
    });
    const subject = generatePrivateKey();
    const before = await postIssue(fixture.url, "cak_unknown-client-key-000000", subject, {});
    expect(before.status).toBe(401);

    const forged = signRootRevocation(makeKeys().root, {
      rootKeyId: fixture.root.keyId,
      partyId: PARTY_ID,
      keyId: "ed-1",
      alg: "EdDSA",
      publicKey: fixture.ed.publicKeyB64u(),
      reason: "forged",
    });
    const post = (body: unknown) =>
      fetch(`${fixture.url}/v1/root/revocations`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
    expect((await post(forged)).status).toBe(400);
    expect((await post({ hello: "world" })).status).toBe(400);

    const real = signRootRevocation(fixture.root, {
      rootKeyId: fixture.root.keyId,
      partyId: PARTY_ID,
      keyId: "ed-1",
      alg: "EdDSA",
      publicKey: fixture.ed.publicKeyB64u(),
      reason: "issuing key compromised",
    });
    const accepted = await post(real);
    expect(accepted.status).toBe(200);
    expect(((await accepted.json()) as { already: boolean }).already).toBe(false);
    const again = await post(real);
    expect(((await again.json()) as { already: boolean }).already).toBe(true);
    expect(await fixture.store.rootRevocations(10)).toHaveLength(1);
    expect(alerts.named("root_revocation_applied")).toHaveLength(1);
    expect(alerts.named("root_revocation_applied")[0]?.active_key_revoked).toBe(true);

    const trust = (await (await fetch(`${fixture.url}/v1/trust`)).json()) as TrustDocumentV1;
    expect(trust.revocations.map((item) => item.revocation_id)).toContain(real.revocation_id);
    // The revoked key no longer signs the trust document.
    expect(trust.signatures.map((item) => item.key_id)).not.toContain("ed-1");
    const doc = verifyTrustDocument(trust, rootKeyOf(fixture.root));
    expect(doc.parties.find((party) => party.keyId === "ed-1")?.revoked).toBe(true);
  });

  it("stops issuance with the revoked key and a restart refuses to start", async () => {
    const store = new MemoryStore(86_400);
    const keys = makeKeys();
    const fixture = await boot({ keys, store });
    const subject = generatePrivateKey();
    const apiKey = await adminCreateClient(fixture.url, "ten-exchange", callerPolicy(subject));
    expect((await postIssue(fixture.url, apiKey, subject, {})).status).toBe(201);
    const revocation = signRootRevocation(keys.root, {
      rootKeyId: keys.root.keyId,
      partyId: PARTY_ID,
      keyId: "ed-1",
      alg: "EdDSA",
      publicKey: keys.ed.publicKeyB64u(),
      reason: "compromised",
    });
    const response = await fetch(`${fixture.url}/v1/root/revocations`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(revocation),
    });
    expect(response.status).toBe(200);
    const refused = await postIssue(fixture.url, apiKey, subject, {});
    expect(refused.status).toBe(503);
    await expect(startFixture({ keys, store })).rejects.toThrow(/revoked by the root/);
  });
});
