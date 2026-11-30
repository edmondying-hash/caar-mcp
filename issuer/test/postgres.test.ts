import { generatePrivateKey } from "caar-mcp";
import { afterAll, describe, expect, it } from "vitest";
import { verifyCapcert, PartyIssuerKey, TenTrustBackend, TrustAnchorRegistry } from "caar-mcp";
import { ADMIN_KEY } from "./helpers.js";
import { callerPolicy, postIssue, startFixture } from "./helpers.js";
import { openStore, truncateIssuerTables } from "../src/store.js";

const databaseUrl = process.env.DATABASE_URL;

describe.skipIf(databaseUrl === undefined)("postgres persistence", () => {
  afterAll(async () => {
    if (databaseUrl !== undefined) {
      await truncateIssuerTables(databaseUrl).catch(() => undefined);
    }
  });

  it("keeps a revocation across a new store connection", async () => {
    if (databaseUrl === undefined) {
      return;
    }
    const first = await openStore({
      kind: "postgres",
      databaseUrl,
      ssl: undefined,
      maxTtlCeiling: 86_400,
    });
    await first.migrate();
    await truncateIssuerTables(databaseUrl);
    const fixture = await startFixture({ store: first });
    try {
      const subject = generatePrivateKey();
      const response = await fetch(`${fixture.url}/v1/admin/clients`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${ADMIN_KEY}` },
        body: JSON.stringify({ client_id: "ten-exchange", policy: callerPolicy(subject) }),
      });
      const created = (await response.json()) as { api_key: string };
      expect(response.status).toBe(201);
      const issued = await postIssue(fixture.url, created.api_key, subject, {});
      expect(issued.status).toBe(201);
      const certId = issued.json.capcert?.cert_id ?? "";
      const revoked = await fetch(`${fixture.url}/v1/revocations`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${ADMIN_KEY}` },
        body: JSON.stringify({ cert_id: certId, reason: "test" }),
      });
      expect(revoked.status).toBe(200);
      await first.close();

      const second = await openStore({
        kind: "postgres",
        databaseUrl,
        ssl: undefined,
        maxTtlCeiling: 86_400,
      });
      try {
        await second.migrate();
        const ids = await second.revokedIds(10);
        expect(ids).toContain(certId);
        const trust = (await (await fetch(`${fixture.url}/v1/trust`)).json()) as {
          party_id: string;
          keys: Array<{ key_id: string; alg: string; public_key: string; epoch: number; revoked: boolean }>;
        };
        const registry = new TrustAnchorRegistry([
          new TenTrustBackend(null, {
            parties: trust.keys.map(
              (key) =>
                new PartyIssuerKey(trust.party_id, key.public_key, key.epoch, {
                  alg: key.alg,
                  keyId: key.key_id,
                  revoked: key.revoked,
                }),
            ),
          }),
        ]);
        expect(() => verifyCapcert(issued.json.capcert, registry, { revoked: new Set(ids) })).toThrow();
      } finally {
        await second.close();
      }
    } finally {
      await fixture.close();
    }
  });
});
