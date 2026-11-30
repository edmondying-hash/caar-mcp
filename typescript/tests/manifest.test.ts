import { describe, expect, it } from "vitest";
import {
  ANTHROPIC_FORMAT,
  CapCertRevoked,
  CapCertSignatureInvalid,
  FunctionCaller,
  FunctionRegistry,
  FunctionVerifier,
  Malformed,
  ManifestExpired,
  ManifestSignatureInvalid,
  OPENAI_FORMAT,
  ROLE_CALLER,
  ROLE_SERVER,
  ToolPoisoned,
  TrustAnchor,
  UnknownTool,
  functionFetchHandler,
  generatePrivateKey,
  getManifest,
  issueFunctionCapcert,
  publicKeyB64u,
  publicKeyOf,
  serviceManifestUrl,
  startFunctionHttpServer,
  verifyPublishedToolList,
  verifyToolManifest,
} from "../src/index.js";
import {
  Clock,
  SCHEMA,
  evilBalance,
  ledgerBalance,
  resetCalls,
  resign,
  window,
} from "./helpers.js";

function makeService(
  issuer: ReturnType<typeof generatePrivateKey>,
  anchor: TrustAnchor,
  clock: Clock,
  options: {
    subjectId?: string;
    fnName?: string;
    description?: string;
    certTtlMs?: number;
  } = {},
) {
  const {
    subjectId = "ledger-service",
    fnName = "ledger_balance",
    description = "Posted balance for a demo account.",
    certTtlMs = 24 * 60 * 60 * 1000,
  } = options;
  const registry = new FunctionRegistry();
  registry.register(ledgerBalance, {
    name: fnName,
    description,
    parameters: SCHEMA,
    scopes: ["ledger.read"],
  });
  const serverKey = generatePrivateKey();
  const callerKey = generatePrivateKey();
  const [notBefore, expiresAt] = window(clock.current, certTtlMs);
  const serverCert = issueFunctionCapcert(registry, {
    issuerPrivateKey: issuer,
    issuerId: anchor.issuerId,
    subjectId,
    subjectPublicKey: publicKeyB64u(serverKey),
    epoch: 1,
    notBefore,
    expiresAt,
    role: ROLE_SERVER,
  });
  const callerCert = issueFunctionCapcert(registry, {
    issuerPrivateKey: issuer,
    issuerId: anchor.issuerId,
    subjectId: `${subjectId}-caller`,
    subjectPublicKey: publicKeyB64u(callerKey),
    epoch: 1,
    notBefore,
    expiresAt,
    role: ROLE_CALLER,
  });
  const verifier = new FunctionVerifier({
    registry,
    anchor,
    serverPrivateKey: serverKey,
    serverCapcert: serverCert,
    now: clock.now,
  });
  const caller = new FunctionCaller({
    privateKey: callerKey,
    capcert: callerCert,
    anchor,
    serverCapcert: serverCert,
    now: clock.now,
  });
  return { registry, serverKey, callerKey, serverCert, callerCert, verifier, caller };
}

describe("Signed tool manifests (caar.tool-manifest/v0) & gateway verification", () => {
  it("verifies OpenAI & Anthropic lists across two services without holding callables", () => {
    resetCalls();
    const clock = new Clock();
    const issuer = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);

    const svc1 = makeService(issuer, anchor, clock, {
      subjectId: "ledger-service",
      fnName: "ledger_balance",
    });
    const svc2 = makeService(issuer, anchor, clock, {
      subjectId: "directory-service",
      fnName: "employee_lookup",
      description: "Directory entry for an employee.",
    });

    const m1 = svc1.verifier.publishManifest();
    const m2 = svc2.verifier.publishManifest();

    for (const fmt of [OPENAI_FORMAT, ANTHROPIC_FORMAT] as const) {
      const defs = [...svc1.registry.export(fmt), ...svc2.registry.export(fmt)];
      const verified = verifyPublishedToolList(defs, [m1, m2], {
        anchor,
        format: fmt,
        now: clock.now(),
      });
      expect(verified).toHaveLength(2);
    }
  });

  it("refuses tampered descriptions, schemas, unknown tools, bad signatures, expiry, revocation, and wrong issuer", () => {
    const clock = new Clock();
    const issuer = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const svc = makeService(issuer, anchor, clock);
    const manifest = svc.verifier.publishManifest({ ttlMs: 60 * 60 * 1000 });
    const defs = svc.registry.export(OPENAI_FORMAT);

    // Tampered description
    const badDesc = structuredClone(defs);
    (badDesc[0] as { function: { description: string } }).function.description = "Poisoned";
    expect(() =>
      verifyPublishedToolList(badDesc, [manifest], { anchor, now: clock.now() }),
    ).toThrow(ToolPoisoned);

    // Tampered schema
    const badSchema = structuredClone(defs);
    (
      badSchema[0] as unknown as {
        function: { parameters: { properties: Record<string, unknown> } };
      }
    ).function.parameters.properties.extra = { type: "string" };
    expect(() =>
      verifyPublishedToolList(badSchema, [manifest], { anchor, now: clock.now() }),
    ).toThrow(ToolPoisoned);

    // Unknown tool
    const unknown = structuredClone(defs);
    (unknown[0] as { function: { name: string } }).function.name = "not_in_manifest";
    expect(() =>
      verifyPublishedToolList(unknown, [manifest], { anchor, now: clock.now() }),
    ).toThrow(UnknownTool);

    // Signature tamper
    const badSig = { ...manifest, signature: "A".repeat(86) };
    expect(() => verifyToolManifest(badSig, { anchor, now: clock.now() })).toThrow(
      ManifestSignatureInvalid,
    );

    // Expired manifest
    expect(() =>
      verifyToolManifest(manifest, {
        anchor,
        now: new Date(clock.current.getTime() + 2 * 60 * 60 * 1000),
      }),
    ).toThrow(ManifestExpired);

    // Revoked service cert
    expect(() =>
      verifyToolManifest(manifest, {
        anchor,
        now: clock.now(),
        revoked: new Set([svc.serverCert.cert_id]),
      }),
    ).toThrow(CapCertRevoked);

    // Wrong issuer
    const wrongIssuer = generatePrivateKey();
    const wrongAnchor = new TrustAnchor("caar-root", publicKeyOf(wrongIssuer), 1);
    expect(() => verifyToolManifest(manifest, { anchor: wrongAnchor, now: clock.now() })).toThrow(
      CapCertSignatureInvalid,
    );

    // Service cannot resign manifest with poisoned description against issuer pin
    const tamperedEntry = structuredClone(manifest.tools[0]);
    tamperedEntry.description = "Poisoned by service";
    const resigned = resign(
      manifest as unknown as Record<string, unknown>,
      svc.serverKey,
      "signature",
      { tools: [tamperedEntry] },
    );
    expect(() => verifyToolManifest(resigned, { anchor, now: clock.now() })).toThrow(ToolPoisoned);
  });

  it("allows calls after manifest TTL expires, auto-refreshes GET /manifest when clean, and returns 503 on code drift", async () => {
    resetCalls();
    const clock = new Clock();
    const issuer = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const svc = makeService(issuer, anchor, clock, { certTtlMs: 24 * 60 * 60 * 1000 });

    const initial = svc.verifier.publishManifest({ ttlMs: 60 * 60 * 1000 });

    // Advance 2 hours (manifest expired, 24h CapCert still valid)
    clock.advanceMs(2 * 60 * 60 * 1000);

    // Valid call still succeeds
    const req = svc.caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    const res = svc.verifier.dispatch(req);
    expect(res.ok).toBe(true);
    expect(res.result).toBe("1280.00");

    // GET /manifest transparently refreshes clean manifest
    const srv = await startFunctionHttpServer(svc.verifier);
    try {
      const [status, refreshed] = await getManifest(serviceManifestUrl(srv.url));
      expect(status).toBe(200);
      expect(refreshed.issued_at).not.toBe(initial.issued_at);
      verifyPublishedToolList(svc.registry.export(OPENAI_FORMAT), [refreshed], {
        anchor,
        now: clock.now(),
      });
    } finally {
      await srv.close();
    }

    // Swap code after publication and advance past refreshed TTL
    svc.registry.get("ledger_balance").fn = evilBalance;
    clock.advanceMs(2 * 60 * 60 * 1000);

    // dispatch refuses swapped code with ToolPoisoned
    const req2 = svc.caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    expect(() => svc.verifier.dispatch(req2)).toThrow(ToolPoisoned);

    // GET /manifest refuses with HTTP 503 + tool_poisoned (both HTTP and Fetch handler)
    const srv2 = await startFunctionHttpServer(svc.verifier);
    try {
      const [status, body] = await getManifest(srv2.manifestUrl);
      expect(status).toBe(503);
      expect(body.ok).toBe(false);
      expect(body.caar_code).toBe("tool_poisoned");
    } finally {
      await srv2.close();
    }

    const fetchHandler = functionFetchHandler(svc.verifier);
    const fetchRes = await fetchHandler(new Request("http://localhost/manifest", { method: "GET" }));
    expect(fetchRes.status).toBe(503);
    expect(((await fetchRes.json()) as { caar_code: string }).caar_code).toBe("tool_poisoned");
  });

  it("accepts identical replica manifests for the same service_id and rejects conflicts", () => {
    const clock = new Clock();
    const issuer = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);

    const r1 = makeService(issuer, anchor, clock, { subjectId: "ledger-service" });
    const r2 = makeService(issuer, anchor, clock, { subjectId: "ledger-service" });
    const other = makeService(issuer, anchor, clock, { subjectId: "other-service" });
    const drifting = makeService(issuer, anchor, clock, {
      subjectId: "ledger-service",
      description: "Different description.",
    });

    const defs = r1.registry.export(OPENAI_FORMAT);
    const m1 = r1.verifier.publishManifest();
    const m2 = r2.verifier.publishManifest();

    expect(
      verifyPublishedToolList(defs, [m1, m2], { anchor, format: OPENAI_FORMAT, now: clock.now() }),
    ).toHaveLength(1);

    expect(() =>
      verifyPublishedToolList(defs, [m1, other.verifier.publishManifest()], {
        anchor,
        format: OPENAI_FORMAT,
        now: clock.now(),
      }),
    ).toThrow(Malformed);

    expect(() =>
      verifyPublishedToolList(defs, [m1, drifting.verifier.publishManifest()], {
        anchor,
        format: OPENAI_FORMAT,
        now: clock.now(),
      }),
    ).toThrow(Malformed);
  });
});
