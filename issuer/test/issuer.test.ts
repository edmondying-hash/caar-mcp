import type { KeyObject } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import {
  CapCertRevoked,
  PartyIssuerKey,
  ScopeViolation,
  TenRelationship,
  TenTrustBackend,
  TrustAnchorRegistry,
  canonicalize,
  buildPresentation,
  capcertDigest,
  encodePresentHeader,
  generatePrivateKey,
  issueCapcertAsync,
  loadPublicKey,
  publicKeyB64u,
  signRequestHop,
  verifyBytes,
  verifyCapcert,
  verifyReceipt,
  resultDigestFromWire,
} from "caar-mcp";
import { demoCallerPolicy } from "../src/demo.js";
import { policyToJson } from "../src/policy.js";
import {
  ADMIN_KEY,
  CALLER_POLICY,
  PARTY_ID,
  adminCreateClient,
  callerPolicy,
  makeKeys,
  postIssue,
  startFixture,
  type Fixture,
} from "./helpers.js";

const open: Fixture[] = [];

afterEach(async () => {
  while (open.length > 0) {
    const fixture = open.pop();
    if (fixture !== undefined) {
      await fixture.close();
    }
  }
});

async function boot(options: Parameters<typeof startFixture>[0] = {}): Promise<Fixture> {
  const fixture = await startFixture(options);
  open.push(fixture);
  return fixture;
}

async function clientFor(fixture: Fixture, subject: KeyObject, clientId = "ten-exchange"): Promise<string> {
  return adminCreateClient(fixture.url, clientId, callerPolicy(subject));
}

describe("issuance", () => {
  it("rejects anonymous and bad credentials", async () => {
    const fixture = await boot();
    const missing = await fetch(`${fixture.url}/v1/capcerts`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    expect(missing.status).toBe(401);
    const missingBody = (await missing.json()) as { error: string; message: string };
    expect(missingBody.error).toBe("unauthorized");
    expect(JSON.stringify(missingBody)).not.toMatch(/at |\.ts:/);

    const wrong = await fetch(`${fixture.url}/v1/capcerts`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer cak_not-a-real-client-key-0001",
      },
      body: "{}",
    });
    expect(wrong.status).toBe(401);

    const subject = generatePrivateKey();
    const apiKey = await clientFor(fixture, subject);
    const noPop = await postIssue(fixture.url, apiKey, subject, {}, { pop: false });
    expect(noPop.status).toBe(401);
    expect(noPop.json.error).toBe("pop_invalid");

    const other = generatePrivateKey();
    const wrongKey = await postIssue(fixture.url, apiKey, subject, {}, { publicKey: publicKeyB64u(other) });
    expect(wrongKey.status).toBe(401);
    expect(wrongKey.json.error).toBe("pop_invalid");
  });

  it("issues a certificate that TEN can verify from the published keys", async () => {
    const fixture = await boot();
    const subject = generatePrivateKey();
    const apiKey = await clientFor(fixture, subject);
    const issued = await postIssue(fixture.url, apiKey, subject, {});
    expect(issued.status).toBe(201);
    const cert = issued.json.capcert;
    expect(cert).toBeDefined();
    expect(cert?.issuer_key_id).toBe("ed-1");

    const trustResponse = await fetch(`${fixture.url}/v1/trust`);
    expect(trustResponse.status).toBe(200);
    const trust = (await trustResponse.json()) as {
      v: string;
      party_id: string;
      epoch: number;
      active_key_id: string;
      keys: Array<{
        key_id: string;
        alg: string;
        public_key: string;
        epoch: number;
        revoked: boolean;
      }>;
      signatures: Array<{ key_id: string; signature: string }>;
    };
    expect(trust.v).toBe("caar.ten-trust/v0");
    expect(trust.party_id).toBe(PARTY_ID);
    expect(trust.active_key_id).toBe("ed-1");
    const { signatures, ...signed } = trust;
    const bytes = canonicalize(signed);
    const active = trust.keys.find((key) => key.key_id === "ed-1");
    const signature = signatures.find((item) => item.key_id === "ed-1");
    expect(active).toBeDefined();
    expect(signature).toBeDefined();
    verifyBytes(loadPublicKey(active?.public_key), signature?.signature ?? "", bytes, "capcert");
    const tampered = { ...signed, epoch: signed.epoch + 1 };
    expect(() =>
      verifyBytes(loadPublicKey(active?.public_key), signature?.signature ?? "", canonicalize(tampered), "capcert"),
    ).toThrow();

    const parties = trust.keys.map(
      (key) =>
        new PartyIssuerKey(trust.party_id, key.public_key, key.epoch, {
          alg: key.alg,
          keyId: key.key_id,
          revoked: key.revoked,
        }),
    );
    const registry = new TrustAnchorRegistry([new TenTrustBackend(null, { parties })]);
    const verified = verifyCapcert(cert, registry);
    expect(verified.subject_id).toBe("adapter-1");
    expect(verified.role).toBe("caller");
    expect(verified.alg).toBe("EdDSA");
    expect(verified.subject_alg).toBe("EdDSA");
    expect(verified.issuer_party_id).toBe(PARTY_ID);
    expect(verified.anchor).toBe("ten");

    const narrowed = new TrustAnchorRegistry([
      new TenTrustBackend(null, {
        parties,
        relationships: [
          new TenRelationship(
            PARTY_ID,
            "adapter-1",
            publicKeyB64u(subject),
            "caller",
            ["trade.read"],
            ["book.top"],
          ),
        ],
      }),
    ]);
    verifyCapcert(cert, narrowed);
    const wide = await issueCapcertAsync({
      issuerPrivateKey: fixture.ed,
      issuerId: PARTY_ID,
      issuerPartyId: PARTY_ID,
      subjectId: "adapter-1",
      subjectPublicKey: publicKeyB64u(subject),
      epoch: 1,
      notBefore: new Date(Date.now() - 1000),
      notAfter: new Date(Date.now() + 60_000),
      allowedTools: ["book.top"],
      allowedScopes: ["trade.read", "trade.write"],
      role: "caller",
      anchor: "ten",
      includeAlg: true,
      issuerKeyId: "ed-1",
    });
    expect(() => verifyCapcert(wide, narrowed)).toThrow(ScopeViolation);

    const version = (await (await fetch(`${fixture.url}/version`)).json()) as { caar: string; active_key_id: string };
    expect(version.caar).toBe("0.6.0");
    expect(version.active_key_id).toBe("ed-1");
    const health = await fetch(`${fixture.url}/health`);
    expect(health.status).toBe(200);
    expect(await (await fetch(`${fixture.url}/demo`)).status).toBe(404);

    const audit = (await (
      await fetch(`${fixture.url}/v1/admin/audit`, { headers: { authorization: `Bearer ${ADMIN_KEY}` } })
    ).json()) as { events: Array<{ detail: Record<string, unknown> }> };
    const serialized = JSON.stringify(audit);
    expect(serialized).not.toContain(apiKey);
    expect(serialized).not.toContain("signature");
    expect(audit.events.some((event) => event.detail.subject_id === "adapter-1")).toBe(true);
  });

  it("denies scope, tool, ttl, role, subject, and subject-key overreach", async () => {
    const fixture = await boot();
    const subject = generatePrivateKey();
    const apiKey = await clientFor(fixture, subject);
    const cases: Array<{ fields: Record<string, unknown>; error: string }> = [
      { fields: { allowed_scopes: ["trade.write"] }, error: "scope_not_allowed" },
      { fields: { allowed_tools: ["book.drop"] }, error: "tool_not_allowed" },
      { fields: { ttl_seconds: 901 }, error: "ttl_exceeds_policy" },
      { fields: { role: "server", tool_digests: { "book.top": "ab".repeat(32) } }, error: "role_not_allowed" },
      { fields: { subject_id: "other-adapter" }, error: "subject_not_allowed" },
    ];
    for (const item of cases) {
      const result = await postIssue(fixture.url, apiKey, subject, item.fields);
      expect(result.status, JSON.stringify(result.json)).toBe(403);
      expect(result.json.error).toBe(item.error);
    }
    const outsider = generatePrivateKey();
    const outsiderKey = await adminCreateClient(fixture.url, "narrow", callerPolicy(subject));
    const wrongSubjectKey = await postIssue(fixture.url, outsiderKey, outsider, {});
    expect(wrongSubjectKey.status).toBe(403);
    expect(wrongSubjectKey.json.error).toBe("subject_key_not_allowed");

    const empty = await adminCreateClient(fixture.url, "empty-policy", {
      rules: [
        {
          subject_id: "nobody",
          subject_public_keys: [publicKeyB64u(subject)],
          roles: ["caller"],
          scopes: ["trade.read"],
          tools: [],
          max_ttl_seconds: 60,
        },
      ],
    });
    expect(empty.startsWith("cak_")).toBe(true);
    expect(CALLER_POLICY.rules[0]?.roles).toEqual(["caller"]);
  });

  it("disables a client and replays an idempotent request", async () => {
    const fixture = await boot();
    const subject = generatePrivateKey();
    const apiKey = await clientFor(fixture, subject);
    const first = await postIssue(fixture.url, apiKey, subject, {}, { idempotencyKey: "req-1" });
    const second = await postIssue(fixture.url, apiKey, subject, {}, { idempotencyKey: "req-1" });
    expect(first.status).toBe(201);
    expect(second.status).toBe(200);
    expect(second.json.capcert?.cert_id).toBe(first.json.capcert?.cert_id);
    const conflict = await postIssue(
      fixture.url,
      apiKey,
      subject,
      { ttl_seconds: 120 },
      { idempotencyKey: "req-1" },
    );
    expect(conflict.status).toBe(409);
    expect(conflict.json.error).toBe("idempotency_conflict");

    const disabled = await fetch(`${fixture.url}/v1/admin/clients/ten-exchange/disable`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${ADMIN_KEY}` },
      body: JSON.stringify({ disabled: true }),
    });
    expect(disabled.status).toBe(200);
    const after = await postIssue(fixture.url, apiKey, subject, {}, { idempotencyKey: "req-2" });
    expect(after.status).toBe(403);
    expect(after.json.error).toBe("client_disabled");
  });

  it("rotates the active key and publishes a revoked key TEN rejects", async () => {
    const keys = makeKeys();
    const current = await boot({ keys, activeKeyId: "ed-1" });
    const next = await boot({ keys, activeKeyId: "p256-1" });
    const subject = generatePrivateKey();
    const apiKey = await clientFor(current, subject);
    const apiKeyNext = await adminCreateClient(next.url, "ten-exchange", callerPolicy(subject));
    const edCert = (await postIssue(current.url, apiKey, subject, {})).json.capcert;
    const p256Cert = (await postIssue(next.url, apiKeyNext, subject, {})).json.capcert;
    expect(edCert?.issuer_key_id).toBe("ed-1");
    expect(p256Cert?.issuer_key_id).toBe("p256-1");

    const trust = (await (await fetch(`${next.url}/v1/trust`)).json()) as {
      party_id: string;
      keys: Array<{ key_id: string; alg: string; public_key: string; epoch: number; revoked: boolean }>;
    };
    const retired = trust.keys.find((key) => key.key_id === "ed-retired");
    expect(retired?.revoked).toBe(true);
    const parties = trust.keys.map(
      (key) =>
        new PartyIssuerKey(trust.party_id, key.public_key, key.epoch, {
          alg: key.alg,
          keyId: key.key_id,
          revoked: key.revoked,
        }),
    );
    const registry = new TrustAnchorRegistry([new TenTrustBackend(null, { parties })]);
    verifyCapcert(edCert, registry);
    const verifiedP256 = verifyCapcert(p256Cert, registry);
    expect(verifiedP256.alg).toBe("ES256");

    const refused = await postIssue(current.url, apiKey, subject, { issuer_key_id: "ed-retired" });
    expect(refused.status).toBe(403);
    expect(refused.json.error).toBe("key_not_active");

    const forged = await import("caar-mcp").then(({ issueCapcertAsync }) =>
      issueCapcertAsync({
        issuerPrivateKey: keys.retired,
        issuerId: PARTY_ID,
        issuerPartyId: PARTY_ID,
        subjectId: "adapter-1",
        subjectPublicKey: publicKeyB64u(subject),
        epoch: 1,
        notBefore: new Date(Date.now() - 1000),
        notAfter: new Date(Date.now() + 60_000),
        allowedTools: ["book.top"],
        allowedScopes: ["trade.read"],
        role: "caller",
        anchor: "ten",
        includeAlg: true,
        issuerKeyId: "ed-retired",
      }),
    );
    expect(() => verifyCapcert(forged, registry)).toThrow(CapCertRevoked);
  });

  it("revokes a certificate and publishes the deny-list", async () => {
    const fixture = await boot();
    const subject = generatePrivateKey();
    const apiKey = await clientFor(fixture, subject);
    const otherKey = await adminCreateClient(fixture.url, "other", callerPolicy(generatePrivateKey()));
    const issued = await postIssue(fixture.url, apiKey, subject, {});
    const cert = issued.json.capcert;
    expect(cert).toBeDefined();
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
    verifyCapcert(cert, registry);

    const hidden = await fetch(`${fixture.url}/v1/revocations`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${otherKey}`,
      },
      body: JSON.stringify({ cert_id: cert?.cert_id }),
    });
    expect(hidden.status).toBe(404);

    const revoked = await fetch(`${fixture.url}/v1/revocations`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${apiKey}` },
      body: JSON.stringify({ cert_id: cert?.cert_id, reason: "subject key rotated" }),
    });
    expect(revoked.status).toBe(200);
    const list = (await (await fetch(`${fixture.url}/v1/revocations`)).json()) as { revoked: string[] };
    expect(list.revoked).toContain(cert?.cert_id);
    expect(() => verifyCapcert(cert, registry, { revoked: new Set(list.revoked) })).toThrow(CapCertRevoked);
    const one = (await (await fetch(`${fixture.url}/v1/revocations/${cert?.cert_id}`)).json()) as { revoked: boolean };
    expect(one.revoked).toBe(true);
  });

  it("rate limits by IP and does not leak internal errors", async () => {
    const fixture = await boot({ ipWritePerWindow: 2, clientWritePerWindow: 100 });
    const body = JSON.stringify({});
    const headers = { "content-type": "application/json" };
    expect((await fetch(`${fixture.url}/v1/capcerts`, { method: "POST", headers, body })).status).toBe(401);
    expect((await fetch(`${fixture.url}/v1/capcerts`, { method: "POST", headers, body })).status).toBe(401);
    const limited = await fetch(`${fixture.url}/v1/capcerts`, { method: "POST", headers, body });
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBeTruthy();
    const limitedBody = await limited.text();
    expect(limitedBody).toContain("rate_limited");
    expect(limitedBody).not.toMatch(/at |\.ts:|Error/);

    const clientLimited = await boot({ ipWritePerWindow: 100, clientWritePerWindow: 2 });
    const subject = generatePrivateKey();
    const apiKey = await clientFor(clientLimited, subject);
    expect((await postIssue(clientLimited.url, apiKey, subject, {})).status).toBe(201);
    expect((await postIssue(clientLimited.url, apiKey, subject, {})).status).toBe(201);
    const third = await postIssue(clientLimited.url, apiKey, subject, {});
    expect(third.status).toBe(429);
    expect(third.json.error).toBe("rate_limited");

    const boom = await boot();
    const boomKey = await clientFor(boom, subject, "boom-client");
    boom.store.saveIssued = () => Promise.reject(new Error("secret boom\n    at Object.handler (/app/src/server.ts:1:1)"));
    const failed = await postIssue(boom.url, boomKey, subject, {});
    expect(failed.status).toBe(500);
    const text = JSON.stringify(failed.json);
    expect(text).toContain("request failed");
    expect(text).not.toContain("secret boom");
    expect(text).not.toContain("server.ts");
    expect(failed.json.error).toBe("internal");
  });
});

describe("demo tools", () => {
  it("accepts one hop, rejects a replay, and rejects a tampered body", async () => {
    const fixture = await boot({ demoTools: true });
    const subject = generatePrivateKey();
    const apiKey = await adminCreateClient(fixture.url, "visitor", policyToJson(demoCallerPolicy(86_400)));
    const issued = await postIssue(fixture.url, apiKey, subject, {
      subject_id: "demo-caller",
      role: "caller",
      allowed_scopes: ["demo.echo"],
      allowed_tools: ["echo"],
      ttl_seconds: 300,
    });
    expect(issued.status).toBe(201);
    const demo = (await (await fetch(`${fixture.url}/demo`)).json()) as {
      audience: string;
      tools: Array<{ name: string; digest: string }>;
      server_capcert: { subject_public_key: string; cert_id: string };
    };
    const echo = demo.tools.find((tool) => tool.name === "echo");
    expect(echo).toBeDefined();
    const trust = (await (await fetch(`${fixture.url}/v1/trust`)).json()) as {
      party_id: string;
      keys: Array<{ key_id: string; alg: string; public_key: string; epoch: number; revoked: boolean }>;
    };
    const anchor = new TrustAnchorRegistry([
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
    const raw = Buffer.from(JSON.stringify({ text: "hello" }));
    const hop = signRequestHop({
      privateKey: subject,
      capcert: issued.json.capcert as never,
      anchor,
      toolName: "echo",
      scopes: ["demo.echo"],
      body: raw,
      toolDigest: echo?.digest ?? "",
      audience: demo.audience,
      method: "POST",
      target: "/demo/call",
    });
    const header = hop.token;
    const call = async (body: Buffer, hopHeader: string, presentHeader?: string) => {
      const response = await fetch(`${fixture.url}/demo/call`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-caar-hop": hopHeader,
          ...(presentHeader === undefined ? {} : { "x-caar-present": presentHeader }),
        },
        body,
      });
      return {
        status: response.status,
        json: (await response.json()) as {
          ok: boolean;
          error?: string;
          missing?: string[];
          result?: { text: string };
          receipt?: { signature: string };
        },
      };
    };
    // Cold server, token only: refused with the digest it lacks, nonce not spent.
    const cold = await call(raw, header);
    expect(cold.status).toBe(400);
    expect(cold.json.error).toBe("artifact_unknown");
    expect(cold.json.missing).toEqual([`capcert:${capcertDigest(issued.json.capcert)}`]);
    // A tampered presentation cannot answer for the digest.
    const forged = { ...(issued.json.capcert as Record<string, unknown>), allowed_scopes: ["demo.echo", "demo.add"] };
    const poisoned = await call(raw, header, encodePresentHeader(buildPresentation([forged as never])));
    expect(poisoned.json.error).toBe("artifact_unknown");
    // Preflight over the body, then the token alone is enough.
    const preflight = await fetch(`${fixture.url}/demo/present`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(hop.presentation()),
    });
    expect(preflight.status).toBe(200);
    expect(((await preflight.json()) as { accepted: string[] }).accepted).toEqual(cold.json.missing);
    const success = await call(raw, header);
    expect(success.status).toBe(200);
    expect(success.json.result).toEqual({ text: "hello" });
    const wire = {
      content: [{ type: "text" as const, text: JSON.stringify(success.json.result) }],
      isError: false,
      resultType: "complete",
      structuredContent: { result: success.json.result },
    };
    verifyReceipt(success.json.receipt, {
      serverSubjectPublicKey: demo.server_capcert.subject_public_key,
      serverCertId: demo.server_capcert.cert_id,
      hop,
      resultDigest: resultDigestFromWire(wire),
    });
    const replay = await call(raw, header);
    expect(replay.status).toBe(400);
    expect(replay.json.error).toBe("replay");
    const tamperedBody = Buffer.from(JSON.stringify({ text: "hello!" }));
    const tamperHop = signRequestHop({
      privateKey: subject,
      capcert: issued.json.capcert as never,
      anchor,
      toolName: "echo",
      scopes: ["demo.echo"],
      body: raw,
      toolDigest: echo?.digest ?? "",
      audience: demo.audience,
      method: "POST",
      target: "/demo/call",
    }).token;
    const tampered = await call(tamperedBody, tamperHop);
    expect(tampered.status).toBe(400);
    expect(tampered.json.error).toBe("args_digest_mismatch");
  });
});
