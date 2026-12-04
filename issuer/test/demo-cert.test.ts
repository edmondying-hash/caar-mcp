import { describe, expect, it } from "vitest";
import {
  CapCertExpired,
  Ed25519Signer,
  HOP_HEADER,
  PRESENT_HEADER,
  requestHeaders,
  generatePrivateKey,
  issueCapcertAsync,
  publicKeyB64u,
  signRequestHop,
  verifyCapcert,
} from "caar-mcp";
import {
  DEMO_AUDIENCE,
  DEMO_SERVER_CERT_RENEW_BEFORE_MS,
  DEMO_SERVER_CERT_TTL_MS,
  createDemoState,
} from "../src/demo.js";
import { registryFromPublished } from "../src/trust.js";
import { publishKey, startFixture } from "./helpers.js";

describe("demo server certificate", () => {
  it("renews before expiry on a fake clock and outlives the issuer max TTL", async () => {
    const issuer = new Ed25519Signer(generatePrivateKey(), "ed-1");
    const anchor = registryFromPublished("pty_demo", [publishKey(issuer)]);
    let nowMs = Date.parse("2026-11-30T12:00:00.000Z");
    const clock = (): Date => new Date(nowMs);
    const demo = await createDemoState({
      partyId: "pty_demo",
      epoch: 1,
      issuer,
      anchor,
      now: clock,
    });

    const first = await demo.serverCapcert();
    expect(typeof first.not_after).toBe("string");
    const start = Date.parse(first.not_before);
    const end = Date.parse(first.not_after ?? "");
    expect(end - start).toBe(DEMO_SERVER_CERT_TTL_MS);

    const caller = generatePrivateKey();
    const callerCert = await issueCapcertAsync({
      issuerPrivateKey: issuer,
      issuerId: "pty_demo",
      issuerPartyId: "pty_demo",
      subjectId: "demo-caller",
      subjectPublicKey: publicKeyB64u(caller),
      epoch: 1,
      notBefore: new Date(nowMs - 1000),
      notAfter: new Date(nowMs + 7 * 24 * 60 * 60 * 1000),
      allowedTools: ["echo"],
      allowedScopes: ["demo.echo"],
      role: "caller",
      anchor: "ten",
      includeAlg: true,
      issuerKeyId: "ed-1",
    });
    const echo = demo.tools.find((tool) => tool.name === "echo");
    expect(echo).toBeDefined();

    const callEcho = async () => {
      const body = Buffer.from(JSON.stringify({ text: "hello" }));
      const hop = signRequestHop({
        privateKey: caller,
        capcert: callerCert,
        anchor,
        toolName: "echo",
        scopes: ["demo.echo"],
        body,
        toolDigest: echo?.digest ?? "",
        audience: DEMO_AUDIENCE,
        method: "POST",
        target: "/demo/call",
        now: clock(),
      });
      const headers = requestHeaders(hop, { present: true });
      return demo.call(headers[HOP_HEADER] ?? "", body, headers[PRESENT_HEADER] ?? null);
    };

    expect((await callEcho()).serverCapcert.cert_id).toBe(first.cert_id);

    nowMs = end - DEMO_SERVER_CERT_RENEW_BEFORE_MS - 1000;
    expect((await demo.serverCapcert()).cert_id).toBe(first.cert_id);

    nowMs = end - DEMO_SERVER_CERT_RENEW_BEFORE_MS;
    const renewed = await callEcho();
    expect(renewed.result).toEqual({ text: "hello" });
    expect(renewed.serverCapcert.cert_id).not.toBe(first.cert_id);
    verifyCapcert(renewed.serverCapcert, anchor, { now: clock(), expectedRole: "server" });

    nowMs = end + 60_000;
    const afterExpiry = await callEcho();
    expect(afterExpiry.result).toEqual({ text: "hello" });
    expect(afterExpiry.serverCapcert.cert_id).toBe(renewed.serverCapcert.cert_id);
    verifyCapcert(afterExpiry.serverCapcert, anchor, { now: clock(), expectedRole: "server" });
    expect(() => verifyCapcert(first, anchor, { now: clock(), expectedRole: "server" })).toThrow(CapCertExpired);

    const manifest = await demo.manifest();
    expect(manifest.capcert).toMatchObject({ cert_id: afterExpiry.serverCapcert.cert_id });
  });

  it("does not shorten the demo server cert when CAAR_ISSUER_MAX_TTL_SECONDS is 60", async () => {
    const fixture = await startFixture({ demoTools: true, maxTtlSeconds: 60 });
    try {
      const response = await fetch(`${fixture.url}/demo`);
      expect(response.status).toBe(200);
      const body = (await response.json()) as { server_capcert: { not_before: string; not_after: string } };
      const life = Date.parse(body.server_capcert.not_after) - Date.parse(body.server_capcert.not_before);
      expect(life).toBe(DEMO_SERVER_CERT_TTL_MS);
    } finally {
      await fixture.close();
    }
  });

  it("leaves demo routes unmounted when demo tools are off", async () => {
    const fixture = await startFixture({ demoTools: false, maxTtlSeconds: 60 });
    try {
      expect((await fetch(`${fixture.url}/demo`)).status).toBe(404);
      expect((await fetch(`${fixture.url}/demo/call`, { method: "POST" })).status).toBe(404);
    } finally {
      await fixture.close();
    }
  });
});
