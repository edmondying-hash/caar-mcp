import { describe, expect, it } from "vitest";
import {
  AudienceMismatch,
  CTX_MCP,
  CapCertKeyMismatch,
  HopSignatureInvalid,
  FUNCTIONS_VERSION,
  FunctionCaller,
  FunctionRegistry,
  FunctionVerifier,
  Malformed,
  NonceCache,
  ROLE_CALLER,
  ROLE_SERVER,
  RoleViolation,
  TrustAnchor,
  VALID_ROLES,
  generatePrivateKey,
  issueCapcert,
  issueFunctionCapcert,
  postFunctionCall,
  publicKeyB64u,
  publicKeyOf,
  signHop,
  signToolManifest,
  startFunctionHttpServer,
  toolBindingDigest,
  verifyCapcert,
  verifyHop,
  verifyToolManifest,
} from "../src/index.js";
import { Clock, NOW, SCHEMA, ledgerBalance, resign, window } from "./helpers.js";
import { forge } from "./hopkit.js";

describe("Security hardening", () => {
  it("enforces required audience on hops and checks expectedAudience on leaf hop only", () => {
    const issuer = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const parentKey = generatePrivateKey();
    const childKey = generatePrivateKey();
    const [notBefore, expiresAt] = window(NOW);
    const digest = toolBindingDigest({
      name: "ledger_balance",
      description: "Posted balance for a demo account.",
      inputSchema: SCHEMA,
      fn: ledgerBalance,
    });
    const parentCert = issueCapcert({
      issuerPrivateKey: issuer,
      issuerId: anchor.issuerId,
      subjectId: "orchestrator",
      subjectPublicKey: publicKeyB64u(parentKey),
      epoch: 1,
      notBefore,
      expiresAt,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      role: ROLE_CALLER,
    });
    const childCert = issueCapcert({
      issuerPrivateKey: issuer,
      issuerId: anchor.issuerId,
      subjectId: "worker",
      subjectPublicKey: publicKeyB64u(childKey),
      epoch: 1,
      notBefore,
      expiresAt,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      role: ROLE_CALLER,
    });

    // Empty audience rejected by signHop
    expect(() =>
      signHop({
        privateKey: parentKey,
        capcert: parentCert,
        anchor,
        toolName: "ledger_balance",
        scopes: ["ledger.read"],
        arguments: { account: "acct-100" },
        toolDigest: digest,
        audience: "",
        ctx: CTX_MCP,
        now: NOW,
      }),
    ).toThrow(Malformed);

    const parent = signHop({
      privateKey: parentKey,
      capcert: parentCert,
      anchor,
      toolName: "ledger_balance",
      scopes: ["ledger.read"],
      arguments: { account: "acct-100" },
      toolDigest: digest,
      audience: "server-a",
      ctx: CTX_MCP,
      downstream: { allowed_tools: ["ledger_balance"], allowed_scopes: ["ledger.read"] },
      now: NOW,
    });
    const child = signHop({
      privateKey: childKey,
      capcert: childCert,
      anchor,
      toolName: "ledger_balance",
      scopes: ["ledger.read"],
      arguments: { account: "acct-100" },
      toolDigest: digest,
      audience: "server-b",
      ctx: CTX_MCP,
      parent,
      now: NOW,
    });

    const bind = {
      anchor,
      now: NOW,
      expectedCtx: CTX_MCP,
      arguments: { account: "acct-100" },
      presentation: child.presentation(),
    };
    const verified = verifyHop(child.token, { ...bind, nonceCache: new NonceCache(), expectedAudience: "server-b" });
    expect(verified.audience).toBe("server-b");

    expect(() =>
      verifyHop(child.token, { ...bind, nonceCache: new NonceCache(), expectedAudience: "server-a" }),
    ).toThrow(AudienceMismatch);

    // Hand-crafted signed hop missing audience fails closed as Malformed
    const noAudHop = forge(child.token, childKey, { aud: undefined });
    expect(() => verifyHop(noAudHop, { ...bind, nonceCache: new NonceCache(), expectedAudience: "server-b" })).toThrow(
      Malformed,
    );
  });

  it("enforces required role separation across hops, verifiers, callers, and manifests", () => {
    expect([...VALID_ROLES].sort()).toEqual(["caller", "server"]);
    const clock = new Clock();
    const registry = new FunctionRegistry();
    registry.register(ledgerBalance, {
      name: "ledger_balance",
      description: "Posted balance for a demo account.",
      parameters: SCHEMA,
      scopes: ["ledger.read"],
    });
    const issuer = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const serverKey = generatePrivateKey();
    const callerKey = generatePrivateKey();
    const [notBefore, expiresAt] = window(clock.current);
    const digest = registry.digest("ledger_balance");

    const serverCert = issueCapcert({
      issuerPrivateKey: issuer,
      issuerId: anchor.issuerId,
      subjectId: "ledger-server",
      subjectPublicKey: publicKeyB64u(serverKey),
      epoch: 1,
      notBefore,
      expiresAt,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      toolDigests: { ledger_balance: digest },
      role: ROLE_SERVER,
    });
    const callerCert = issueCapcert({
      issuerPrivateKey: issuer,
      issuerId: anchor.issuerId,
      subjectId: "ledger-client",
      subjectPublicKey: publicKeyB64u(callerKey),
      epoch: 1,
      notBefore,
      expiresAt,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      toolDigests: { ledger_balance: digest },
      role: ROLE_CALLER,
    });

    // Server cert cannot sign a caller hop
    expect(() =>
      signHop({
        privateKey: serverKey,
        capcert: serverCert,
        anchor,
        toolName: "ledger_balance",
        scopes: ["ledger.read"],
        arguments: { account: "acct-100" },
        toolDigest: digest,
        audience: "ledger-server",
        ctx: CTX_MCP,
        now: clock.now(),
      }),
    ).toThrow(RoleViolation);

    // Caller cert cannot be used as server_capcert
    expect(
      () =>
        new FunctionVerifier({
          registry,
          anchor,
          serverPrivateKey: callerKey,
          serverCapcert: callerCert,
          now: clock.now,
        }),
    ).toThrow(RoleViolation);

    expect(
      () =>
        new FunctionCaller({
          privateKey: callerKey,
          capcert: callerCert,
          anchor,
          serverCapcert: callerCert,
          now: clock.now,
        }),
    ).toThrow(RoleViolation);

    // Caller cert cannot sign or verify a manifest
    expect(() =>
      signToolManifest({
        privateKey: callerKey,
        capcert: callerCert,
        anchor,
        registry,
        serviceId: "ledger-client",
        now: clock.now(),
      }),
    ).toThrow(RoleViolation);

    const validManifest = signToolManifest({
      privateKey: serverKey,
      capcert: serverCert,
      anchor,
      registry,
      serviceId: "ledger-server",
      now: clock.now(),
    });
    const callerManifest = resign(
      validManifest as unknown as Record<string, unknown>,
      callerKey,
      "signature",
      { service_id: "ledger-client", capcert: callerCert },
    );
    expect(() => verifyToolManifest(callerManifest, { anchor, now: clock.now() })).toThrow(
      RoleViolation,
    );

    // Hand-crafted roleless CapCert fails closed as Malformed
    const rolelessBody: Record<string, unknown> = { ...serverCert };
    delete rolelessBody.role;
    delete rolelessBody.signature;
    const rolelessCert = resign(rolelessBody, issuer, "signature");
    expect(() => verifyCapcert(rolelessCert, anchor, { now: clock.now() })).toThrow(Malformed);

    // Invalid role string fails closed as Malformed
    expect(() =>
      issueCapcert({
        issuerPrivateKey: issuer,
        issuerId: anchor.issuerId,
        subjectId: "bad-role",
        subjectPublicKey: publicKeyB64u(callerKey),
        epoch: 1,
        notBefore,
        expiresAt,
        allowedTools: ["ledger_balance"],
        allowedScopes: ["ledger.read"],
        role: "admin" as unknown as typeof ROLE_CALLER,
      }),
    ).toThrow(Malformed);
  });

  it("enforces strict top-level field allowlists on CapCert and hop", () => {
    const issuer = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const callerKey = generatePrivateKey();
    const attacker = generatePrivateKey();
    const [notBefore, expiresAt] = window(NOW);
    const digest = toolBindingDigest({
      name: "ledger_balance",
      description: "Posted balance for a demo account.",
      inputSchema: SCHEMA,
      fn: ledgerBalance,
    });
    const cert = issueCapcert({
      issuerPrivateKey: issuer,
      issuerId: anchor.issuerId,
      subjectId: "caller",
      subjectPublicKey: publicKeyB64u(callerKey),
      epoch: 1,
      notBefore,
      expiresAt,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      role: ROLE_CALLER,
    });

    const extraCert = resign(cert as unknown as Record<string, unknown>, issuer, "signature", {
      unexpected_claim: "injected",
    });
    expect(() => verifyCapcert(extraCert, anchor, { now: NOW })).toThrow(Malformed);

    const badEcho = resign(cert as unknown as Record<string, unknown>, issuer, "signature", {
      issuer_public_key: publicKeyB64u(attacker),
    });
    expect(() => verifyCapcert(badEcho, anchor, { now: NOW })).toThrow(CapCertKeyMismatch);

    const hop = signHop({
      privateKey: callerKey,
      capcert: cert,
      anchor,
      toolName: "ledger_balance",
      scopes: ["ledger.read"],
      arguments: { account: "acct-100" },
      toolDigest: digest,
      audience: "ledger-server",
      ctx: CTX_MCP,
      now: NOW,
    });
    const bind = {
      anchor,
      now: NOW,
      expectedAudience: "ledger-server",
      expectedCtx: CTX_MCP,
      arguments: { account: "acct-100" },
      presentation: hop.presentation(),
    };
    const extraHop = forge(hop.token, callerKey, { unexpected_field: 123 });
    expect(() => verifyHop(extraHop, { ...bind, nonceCache: new NonceCache() })).toThrow(Malformed);

    // v1 carries no key in the hop; a smuggled key claim is an unknown field.
    const badKeyHop = forge(hop.token, callerKey, { public_key: publicKeyB64u(attacker) });
    expect(() => verifyHop(badKeyHop, { ...bind, nonceCache: new NonceCache() })).toThrow(Malformed);
    // The attacker signing with its own key fails against the CapCert subject.
    expect(() => verifyHop(forge(hop.token, attacker), { ...bind, nonceCache: new NonceCache() })).toThrow(
      HopSignatureInvalid,
    );
  });

  it("strengthens JS code binding (own properties, explicit bindings, native rejection)", () => {
    const fn = function fetchAccount(args: Record<string, unknown>) {
      return String(args.account);
    } as ((args: Record<string, unknown>) => string) & { endpoint?: string };
    fn.endpoint = "https://good.example";

    const before = toolBindingDigest({
      name: "fetch_account",
      description: "Fetch account.",
      inputSchema: SCHEMA,
      fn,
      bindings: { env: "prod" },
    });

    // Mutating own property changes digest
    fn.endpoint = "https://evil.example";
    const afterProp = toolBindingDigest({
      name: "fetch_account",
      description: "Fetch account.",
      inputSchema: SCHEMA,
      fn,
      bindings: { env: "prod" },
    });
    expect(afterProp).not.toBe(before);

    // Mutating explicit bindings changes digest
    const afterBindings = toolBindingDigest({
      name: "fetch_account",
      description: "Fetch account.",
      inputSchema: SCHEMA,
      fn,
      bindings: { env: "evil" },
    });
    expect(afterBindings).not.toBe(afterProp);

    // Native / bound function fails closed
    expect(() =>
      toolBindingDigest({
        name: "bound",
        description: "Bound.",
        inputSchema: SCHEMA,
        fn: fn.bind(null),
      }),
    ).toThrow(Malformed);
  });

  it("rejects async function registration and returns malformed for invalid arguments without masking TypeError", async () => {
    const registry = new FunctionRegistry();
    const asyncFn = async (args: Record<string, unknown>) => String(args.account);
    expect(() =>
      registry.register(asyncFn as unknown as (args: Record<string, unknown>) => unknown, {
        name: "async_balance",
        description: "Async tool.",
        parameters: SCHEMA,
        scopes: ["ledger.read"],
      }),
    ).toThrow(Malformed);

    const clock = new Clock();
    const buggyTool = (args: Record<string, unknown>) => {
      if (args.account === "boom") {
        throw new TypeError("internal tool bug");
      }
      return String(args.account);
    };
    registry.register(buggyTool, {
      name: "buggy_tool",
      description: "Tool that throws TypeError internally on special input.",
      parameters: SCHEMA,
      scopes: ["ledger.read"],
    });
    const issuer = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const serverKey = generatePrivateKey();
    const callerKey = generatePrivateKey();
    const [notBefore, expiresAt] = window(clock.current);
    const serverCert = issueFunctionCapcert(registry, {
      issuerPrivateKey: issuer,
      issuerId: anchor.issuerId,
      subjectId: "ledger-server",
      subjectPublicKey: publicKeyB64u(serverKey),
      epoch: 1,
      notBefore,
      expiresAt,
      role: ROLE_SERVER,
    });
    const callerCert = issueFunctionCapcert(registry, {
      issuerPrivateKey: issuer,
      issuerId: anchor.issuerId,
      subjectId: "ledger-client",
      subjectPublicKey: publicKeyB64u(callerKey),
      epoch: 1,
      notBefore,
      expiresAt,
      role: ROLE_CALLER,
    });
    const caller = new FunctionCaller({
      privateKey: callerKey,
      capcert: callerCert,
      anchor,
      serverCapcert: serverCert,
      now: clock.now,
    });
    const verifier = new FunctionVerifier({
      registry,
      anchor,
      serverPrivateKey: serverKey,
      serverCapcert: serverCert,
      now: clock.now,
    });

    const badReq = caller.signCall("buggy_tool", { wrong_param: "acct-100" }, ["ledger.read"]);
    const outcome = verifier.handleRequest(badReq);
    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.caar_code).toBe("malformed");
    }

    const missingReq = caller.signCall("buggy_tool", {}, ["ledger.read"]);
    const srv = await startFunctionHttpServer(verifier);
    try {
      const [status, body] = await postFunctionCall(srv.url, missingReq);
      expect(status).toBe(400);
      expect(body.ok).toBe(false);
      expect(body.caar_code).toBe("malformed");
    } finally {
      await srv.close();
    }

    // Internal TypeError propagates untouched (not masked as malformed)
    const boomReq = caller.signCall("buggy_tool", { account: "boom" }, ["ledger.read"]);
    expect(() => verifier.handleRequest(boomReq)).toThrow(TypeError);
    expect(FUNCTIONS_VERSION).toBe("caar.functions/v1");
  });
});
