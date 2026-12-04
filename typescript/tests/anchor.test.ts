/**
 * Trust-anchor backends: TEN compatibility, a second cache, policy, staleness.
 */

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { McpError } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";
import {
  ALG_EDDSA,
  ANCHOR_TEN,
  AcceptAnyOf,
  AcceptTenOnly,
  AnchorCacheStale,
  AnchorKeyConflict,
  AnchorNotAccepted,
  AttestedTools,
  CachedGrant,
  CachedIssuer,
  CachedRegistryBackend,
  CaarClientMiddleware,
  CapCertEpochMismatch,
  CapCertKeyMismatch,
  CapCertRevoked,
  FunctionCaller,
  FunctionRegistry,
  FunctionVerifier,
  IssuerPartyMismatch,
  Malformed,
  MemoryNonceStore,
  OPENAI_FORMAT,
  PartyIssuerKey,
  ROLE_CALLER,
  ROLE_SERVER,
  RequireAll,
  RoleViolation,
  ScopeViolation,
  TenRelationship,
  TenTrustBackend,
  TrustAnchor,
  TrustAnchorRegistry,
  attachCaarServerMiddleware,
  generateEs256PrivateKey,
  generatePrivateKey,
  issueCapcert,
  issueFunctionCapcert,
  publicKeyB64u,
  publicKeyOf,
  signHop,
  verifyCapcert,
  verifyHop,
  verifyPublishedToolList,
  ArtifactUnknown,
  CTX_MCP,
  buildPresentation,
  capcertDigest,
} from "../src/index.js";
import { claimsOf, forge } from "./hopkit.js";
import { Clock, NOW, SCHEMA, callCounts, ledgerBalance, resetCalls, resign, window } from "./helpers.js";

function grant(
  issuerKey: ReturnType<typeof generatePrivateKey>,
  subjectId: string,
  subjectKey: ReturnType<typeof generatePrivateKey>,
  role: typeof ROLE_CALLER | typeof ROLE_SERVER,
): CachedGrant {
  return new CachedGrant(
    publicKeyB64u(issuerKey),
    subjectId,
    publicKeyB64u(subjectKey),
    role,
    ["ledger.read"],
    ["ledger_balance"],
  );
}

function chainRegistry(options: {
  issuer: ReturnType<typeof generatePrivateKey>;
  grants: CachedGrant[];
  policy: AcceptAnyOf | RequireAll | AcceptTenOnly;
  syncedAt?: Date;
  maxAgeMs?: number;
  ten?: TrustAnchor;
  toolPolicies?: Map<string, AcceptAnyOf | AcceptTenOnly | RequireAll>;
  registryId?: string;
  epoch?: number;
}): { backend: CachedRegistryBackend; registry: TrustAnchorRegistry } {
  const backend = new CachedRegistryBackend(options.registryId ?? "demo", {
    issuers: [new CachedIssuer("chain-root", publicKeyB64u(options.issuer), options.epoch ?? 1)],
    grants: options.grants,
    syncedAt: options.syncedAt ?? NOW,
    maxAgeMs: options.maxAgeMs ?? 5 * 60 * 1000,
  });
  const backends = options.ten ? [new TenTrustBackend(options.ten), backend] : [backend];
  return {
    backend,
    registry: new TrustAnchorRegistry(backends, {
      policy: options.policy,
      toolPolicies: options.toolPolicies ?? null,
    }),
  };
}

function cert(
  issuer: ReturnType<typeof generatePrivateKey>,
  issuerId: string,
  subjectId: string,
  subject: ReturnType<typeof generatePrivateKey>,
  role: typeof ROLE_CALLER | typeof ROLE_SERVER,
  extra: { anchor?: string; epoch?: number; issuerPartyId?: string } = {},
) {
  const [notBefore, expiresAt] = window(NOW);
  return issueCapcert({
    issuerPrivateKey: issuer,
    issuerId,
    subjectId,
    subjectPublicKey: publicKeyB64u(subject),
    epoch: extra.epoch ?? 1,
    notBefore,
    expiresAt,
    allowedTools: ["ledger_balance"],
    allowedScopes: ["ledger.read"],
    role,
    anchor: extra.anchor ?? null,
    issuerPartyId: extra.issuerPartyId ?? null,
  });
}

describe("trust-anchor backends", () => {
  it("treats a missing anchor as ten and accepts an explicit ten", () => {
    const issuer = generatePrivateKey();
    const subject = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const issued = cert(issuer, "caar-root", "subject", subject, ROLE_CALLER);
    expect(issued.anchor).toBeUndefined();
    const verified = verifyCapcert(issued, anchor, { now: NOW });
    expect(verified.anchor).toBeUndefined();
    const explicit = cert(issuer, "caar-root", "subject", subject, ROLE_CALLER, { anchor: ANCHOR_TEN });
    expect(verifyCapcert(explicit, anchor, { now: NOW }).anchor).toBe("ten");
  });

  it("rejects unknown anchor kinds and a chain anchor under the default policy", () => {
    const issuer = generatePrivateKey();
    const subject = generatePrivateKey();
    const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    const issued = cert(issuer, "caar-root", "subject", subject, ROLE_CALLER);
    const forged = resign(issued as unknown as Record<string, unknown>, issuer, "signature", { anchor: "eth:1" });
    expect(() => verifyCapcert(forged, anchor, { now: NOW })).toThrow(AnchorNotAccepted);
    const empty = resign(issued as unknown as Record<string, unknown>, issuer, "signature", { anchor: "chain:" });
    expect(() => verifyCapcert(empty, anchor, { now: NOW })).toThrow(AnchorNotAccepted);
    const chain = cert(issuer, "caar-root", "subject", subject, ROLE_CALLER, { anchor: "chain:demo" });
    expect(() => verifyCapcert(chain, anchor, { now: NOW })).toThrow(AnchorNotAccepted);
  });

  it("verifies a cached registry and rejects a self-signed issuer, bad epoch, role, and scope", () => {
    const issuer = generatePrivateKey();
    const subject = generatePrivateKey();
    const attacker = generatePrivateKey();
    const { registry } = chainRegistry({
      issuer,
      grants: [grant(issuer, "subject", subject, ROLE_CALLER)],
      policy: new AcceptAnyOf(["chain:demo"]),
    });
    const issued = cert(issuer, "chain-root", "subject", subject, ROLE_CALLER, { anchor: "chain:demo" });
    expect(verifyCapcert(issued, registry, { now: NOW, expectedRole: ROLE_CALLER }).anchor).toBe("chain:demo");

    const forged = resign(
      cert(attacker, "chain-root", "subject", subject, ROLE_CALLER, { anchor: "chain:demo" }) as unknown as Record<
        string,
        unknown
      >,
      attacker,
      "signature",
      { issuer_public_key: publicKeyB64u(attacker) },
    );
    expect(() => verifyCapcert(forged, registry, { now: NOW })).toThrow(CapCertKeyMismatch);
    expect(() =>
      verifyCapcert(cert(issuer, "chain-root", "subject", subject, ROLE_CALLER, { anchor: "chain:demo", epoch: 2 }), registry, {
        now: NOW,
      }),
    ).toThrow(CapCertEpochMismatch);
    expect(() => verifyCapcert(issued, registry, { now: NOW, expectedRole: ROLE_SERVER })).toThrow(RoleViolation);

    const narrow = new CachedGrant(
      publicKeyB64u(issuer),
      "subject",
      publicKeyB64u(subject),
      ROLE_CALLER,
      ["other"],
      ["ledger_balance"],
    );
    const strict = chainRegistry({
      issuer,
      grants: [narrow],
      policy: new AcceptAnyOf(["chain:demo"]),
    }).registry;
    expect(() => verifyCapcert(issued, strict, { now: NOW })).toThrow(ScopeViolation);
  });

  it("fails closed when the cache is older than max age or timestamped in the future", () => {
    const issuer = generatePrivateKey();
    const subject = generatePrivateKey();
    const { backend, registry } = chainRegistry({
      issuer,
      grants: [grant(issuer, "subject", subject, ROLE_CALLER)],
      policy: new AcceptAnyOf(["chain:demo"]),
      maxAgeMs: 30_000,
    });
    const issued = cert(issuer, "chain-root", "subject", subject, ROLE_CALLER, { anchor: "chain:demo" });
    verifyCapcert(issued, registry, { now: NOW });
    verifyCapcert(issued, registry, { now: new Date(NOW.getTime() + 30_000) });
    expect(() => verifyCapcert(issued, registry, { now: new Date(NOW.getTime() + 31_000) })).toThrow(AnchorCacheStale);
    backend.updateSnapshot({ syncedAt: new Date(NOW.getTime() + 5_000) });
    expect(() => verifyCapcert(issued, registry, { now: NOW })).toThrow(AnchorCacheStale);
  });

  it("rejects one issuer key trusted by two backends at registration and at verification", () => {
    const issuer = generatePrivateKey();
    const subject = generatePrivateKey();
    const ten = new TrustAnchor("caar-root", publicKeyOf(issuer), 1);
    expect(
      () =>
        chainRegistry({
          issuer,
          grants: [grant(issuer, "subject", subject, ROLE_CALLER)],
          policy: new AcceptAnyOf(["ten", "chain:demo"]),
          ten,
        }),
    ).toThrow(AnchorKeyConflict);

    const other = generatePrivateKey();
    const { backend, registry } = chainRegistry({
      issuer: other,
      grants: [grant(other, "subject", subject, ROLE_CALLER)],
      policy: new AcceptAnyOf(["ten", "chain:demo"]),
      ten,
    });
    const issued = cert(issuer, "caar-root", "subject", subject, ROLE_CALLER);
    verifyCapcert(issued, registry, { now: NOW });
    backend.updateSnapshot({
      issuers: [
        new CachedIssuer("chain-root", publicKeyB64u(other), 1),
        new CachedIssuer("caar-root", publicKeyB64u(issuer), 1),
      ],
    });
    expect(() => verifyCapcert(issued, registry, { now: NOW })).toThrow(AnchorKeyConflict);
  });

  it("requires every anchor on a require-all hop", () => {
    const tenKey = generatePrivateKey();
    const chainKey = generatePrivateKey();
    const caller = generatePrivateKey();
    const ten = new TrustAnchor("caar-root", publicKeyOf(tenKey), 1);
    const { registry } = chainRegistry({
      issuer: chainKey,
      grants: [grant(chainKey, "caller", caller, ROLE_CALLER)],
      policy: new RequireAll(["ten", "chain:demo"]),
      ten,
    });
    const tenCert = cert(tenKey, "caar-root", "caller", caller, ROLE_CALLER);
    const chainCert = cert(chainKey, "chain-root", "caller", caller, ROLE_CALLER, { anchor: "chain:demo" });
    const digest = "ab".repeat(32);
    const sign = (backing: typeof chainCert[] | null) =>
      signHop({
        privateKey: caller,
        capcert: tenCert,
        anchor: registry,
        toolName: "ledger_balance",
        scopes: ["ledger.read"],
        arguments: { account: "acct-100" },
        toolDigest: digest,
        audience: "ledger-server",
        ctx: CTX_MCP,
        now: NOW,
        backingCapcerts: backing,
      });
    expect(() => sign(null)).toThrow(AnchorNotAccepted);
    const hop = sign([chainCert]);
    expect(claimsOf(hop.token).bck).toEqual([capcertDigest(chainCert)]);
    const bind = {
      anchor: registry,
      now: NOW,
      recordNonce: false,
      expectedAudience: "ledger-server",
      expectedCtx: CTX_MCP,
      arguments: { account: "acct-100" },
      presentation: hop.presentation(),
    };
    const verified = verifyHop(hop.token, { ...bind, nonceCache: new MemoryNonceStore({ now: () => NOW }) });
    expect(verified.toolName).toBe("ledger_balance");
    // Dropping bck and re-signing with the subject key leaves only the TEN cert: refused.
    const stripped = forge(hop.token, caller, { bck: undefined });
    expect(() =>
      verifyHop(stripped, { ...bind, nonceCache: new MemoryNonceStore({ now: () => NOW }) }),
    ).toThrow(AnchorNotAccepted);
    // Without the backing cert in the presentation, the reference is unknown.
    expect(() =>
      verifyHop(hop.token, {
        ...bind,
        presentation: buildPresentation([tenCert]),
        nonceCache: new MemoryNonceStore({ now: () => NOW }),
      }),
    ).toThrow(ArtifactUnknown);
  });

  it("binds a TEN CapCert to the party that owns the signing key", () => {
    const partyA = generatePrivateKey();
    const partyB = generatePrivateKey();
    const subject = generatePrivateKey();
    const parties = [
      new PartyIssuerKey("pty_a", publicKeyB64u(partyA), 1, { keyId: "a-1" }),
      new PartyIssuerKey("pty_b", publicKeyB64u(partyB), 1, { keyId: "b-1" }),
    ];
    expect(parties[0]!.alg).toBe(ALG_EDDSA);
    const backend = new TenTrustBackend(undefined, { parties });
    const registry = new TrustAnchorRegistry([backend]);
    const issued = cert(partyA, "pty_a", "subject", subject, ROLE_CALLER, { issuerPartyId: "pty_a" });
    const verified = verifyCapcert(issued, registry, { now: NOW, expectedRole: ROLE_CALLER });
    expect(verified.issuer_party_id).toBe("pty_a");

    const stolen = resign(
      cert(partyB, "pty_a", "subject", subject, ROLE_CALLER) as unknown as Record<string, unknown>,
      partyB,
      "signature",
      { issuer_party_id: "pty_a", issuer_public_key: publicKeyB64u(partyB) },
    );
    expect(() => verifyCapcert(stolen, registry, { now: NOW })).toThrow(IssuerPartyMismatch);

    const revoked = new TenTrustBackend(undefined, {
      parties: [
        new PartyIssuerKey("pty_a", publicKeyB64u(partyA), 1, { keyId: "a-1", revoked: true }),
        parties[1]!,
      ],
    });
    expect(() => verifyCapcert(issued, new TrustAnchorRegistry([revoked]), { now: NOW })).toThrow(CapCertRevoked);

    const narrow = new TenTrustBackend(undefined, {
      parties,
      relationships: [
        new TenRelationship(
          "pty_a",
          "subject",
          publicKeyB64u(subject),
          ROLE_CALLER,
          ["other"],
          ["ledger_balance"],
        ),
      ],
    });
    expect(() => verifyCapcert(issued, new TrustAnchorRegistry([narrow]), { now: NOW })).toThrow(ScopeViolation);

    const allowed = new TenTrustBackend(undefined, {
      parties,
      relationships: [
        new TenRelationship(
          "pty_a",
          "subject",
          publicKeyB64u(subject),
          ROLE_CALLER,
          ["ledger.read"],
          ["ledger_balance"],
        ),
      ],
    });
    expect(verifyCapcert(issued, new TrustAnchorRegistry([allowed]), { now: NOW }).subject_id).toBe("subject");

    const p256 = generateEs256PrivateKey();
    const esKey = new PartyIssuerKey("pty_a", publicKeyB64u(p256), 1, { alg: "ES256", keyId: "es-1" });
    expect(esKey.alg).toBe("ES256");
    expect(() => new PartyIssuerKey("pty_a", publicKeyB64u(partyA), 1, { alg: "ES256" })).toThrow(Malformed);
    expect(
      () =>
        new TenTrustBackend(undefined, {
          parties: [
            new PartyIssuerKey("pty_a", publicKeyB64u(partyA), 1),
            new PartyIssuerKey("pty_b", publicKeyB64u(partyA), 1),
          ],
        }),
    ).toThrow(Malformed);

    const anchor = new TrustAnchor("caar-root", publicKeyOf(partyA), 1);
    const legacy = cert(partyA, "caar-root", "subject", subject, ROLE_CALLER);
    expect(verifyCapcert(legacy, anchor, { now: NOW }).issuer_party_id).toBeUndefined();
    const mismatched = resign(legacy as unknown as Record<string, unknown>, partyA, "signature", {
      issuer_party_id: "pty_other",
    });
    expect(() => verifyCapcert(mismatched, anchor, { now: NOW })).toThrow(IssuerPartyMismatch);
  });

  it("lets a tool policy accept a chain CapCert the server policy rejects", () => {
    const tenKey = generatePrivateKey();
    const chainKey = generatePrivateKey();
    const subject = generatePrivateKey();
    const ten = new TrustAnchor("caar-root", publicKeyOf(tenKey), 1);
    const { registry } = chainRegistry({
      issuer: chainKey,
      grants: [grant(chainKey, "subject", subject, ROLE_CALLER)],
      policy: new AcceptTenOnly(),
      ten,
      toolPolicies: new Map([["ledger_balance", new AcceptAnyOf(["ten", "chain:demo"])]]),
    });
    const issued = cert(chainKey, "chain-root", "subject", subject, ROLE_CALLER, { anchor: "chain:demo" });
    expect(() => verifyCapcert(issued, registry, { now: NOW })).toThrow(AnchorNotAccepted);
    expect(verifyCapcert(issued, registry, { now: NOW, toolName: "ledger_balance" }).subject_id).toBe("subject");
  });

  it("accepts a cached anchor on function calls and manifests until the cache is stale", () => {
    resetCalls();
    const clock = new Clock();
    const registry = new FunctionRegistry();
    registry.register(ledgerBalance, {
      name: "ledger_balance",
      description: "Posted balance for a demo account.",
      parameters: SCHEMA,
      scopes: ["ledger.read"],
    });
    const issuer = generatePrivateKey();
    const serverKey = generatePrivateKey();
    const callerKey = generatePrivateKey();
    const [notBefore, expiresAt] = window(clock.current);
    const { backend, registry: anchors } = chainRegistry({
      issuer,
      grants: [
        grant(issuer, "ledger-server", serverKey, ROLE_SERVER),
        grant(issuer, "ledger-client", callerKey, ROLE_CALLER),
      ],
      policy: new AcceptAnyOf(["chain:demo"]),
      maxAgeMs: 30_000,
    });
    const common = {
      issuerPrivateKey: issuer,
      issuerId: "chain-root",
      epoch: 1,
      notBefore,
      expiresAt,
      anchor: "chain:demo",
    };
    const serverCert = issueFunctionCapcert(registry, {
      ...common,
      subjectId: "ledger-server",
      subjectPublicKey: publicKeyB64u(serverKey),
      role: ROLE_SERVER,
    });
    const callerCert = issueFunctionCapcert(registry, {
      ...common,
      subjectId: "ledger-client",
      subjectPublicKey: publicKeyB64u(callerKey),
      role: ROLE_CALLER,
    });
    const verifier = new FunctionVerifier({
      registry,
      anchor: anchors,
      serverPrivateKey: serverKey,
      serverCapcert: serverCert,
      now: clock.now,
    });
    const caller = new FunctionCaller({
      privateKey: callerKey,
      capcert: callerCert,
      anchor: anchors,
      serverCapcert: serverCert,
      now: clock.now,
    });
    const manifest = verifier.publishManifest();
    const defs = registry.export(OPENAI_FORMAT);
    expect(verifyPublishedToolList(defs, [manifest], { anchor: anchors, format: OPENAI_FORMAT, now: clock.now() })).toHaveLength(1);
    const request = caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    const response = verifier.dispatch(request);
    expect(response.ok).toBe(true);
    if (response.ok) {
      expect(response.result).toBe("1280.00");
      caller.verifyResponse(response, request);
    }
    const fresh = caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    clock.advanceMs(31_000);
    expect(() => verifier.dispatch(fresh)).toThrow(AnchorCacheStale);
    expect(() =>
      verifyPublishedToolList(defs, [manifest], { anchor: anchors, format: OPENAI_FORMAT, now: clock.now() }),
    ).toThrow(AnchorCacheStale);
    expect(backend.anchorId).toBe("chain:demo");
  });

  it("requires both anchors for a function call and allows a per-tool chain caller", () => {
    resetCalls();
    const clock = new Clock();
    const registry = new FunctionRegistry();
    registry.register(ledgerBalance, {
      name: "ledger_balance",
      description: "Posted balance for a demo account.",
      parameters: SCHEMA,
      scopes: ["ledger.read"],
    });
    const tenKey = generatePrivateKey();
    const chainKey = generatePrivateKey();
    const serverKey = generatePrivateKey();
    const callerKey = generatePrivateKey();
    const ten = new TrustAnchor("caar-root", publicKeyOf(tenKey), 1);
    const [notBefore, expiresAt] = window(clock.current);
    const { backend, registry: anchors } = chainRegistry({
      issuer: chainKey,
      grants: [
        grant(chainKey, "ledger-server", serverKey, ROLE_SERVER),
        grant(chainKey, "ledger-client", callerKey, ROLE_CALLER),
      ],
      policy: new RequireAll(["ten", "chain:demo"]),
      ten,
    });
    const tenCommon = {
      issuerPrivateKey: tenKey,
      issuerId: "caar-root",
      epoch: 1,
      notBefore,
      expiresAt,
    };
    const chainCommon = {
      issuerPrivateKey: chainKey,
      issuerId: "chain-root",
      epoch: 1,
      notBefore,
      expiresAt,
      anchor: "chain:demo",
    };
    const serverCert = issueFunctionCapcert(registry, {
      ...tenCommon,
      subjectId: "ledger-server",
      subjectPublicKey: publicKeyB64u(serverKey),
      role: ROLE_SERVER,
    });
    const serverChain = issueFunctionCapcert(registry, {
      ...chainCommon,
      subjectId: "ledger-server",
      subjectPublicKey: publicKeyB64u(serverKey),
      role: ROLE_SERVER,
    });
    const callerCert = issueFunctionCapcert(registry, {
      ...tenCommon,
      subjectId: "ledger-client",
      subjectPublicKey: publicKeyB64u(callerKey),
      role: ROLE_CALLER,
    });
    const callerChain = issueFunctionCapcert(registry, {
      ...chainCommon,
      subjectId: "ledger-client",
      subjectPublicKey: publicKeyB64u(callerKey),
      role: ROLE_CALLER,
    });
    const verifier = new FunctionVerifier({
      registry,
      anchor: anchors,
      serverPrivateKey: serverKey,
      serverCapcert: serverCert,
      serverBackingCapcerts: [serverChain],
      now: clock.now,
    });
    const caller = new FunctionCaller({
      privateKey: callerKey,
      capcert: callerCert,
      anchor: anchors,
      serverCapcert: serverCert,
      serverBackingCapcerts: [serverChain],
      backingCapcerts: [callerChain],
      now: clock.now,
    });
    const request = caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    const response = verifier.dispatch(request);
    expect(response.ok).toBe(true);
    if (response.ok) {
      expect(response.server_backing_capcerts).toBeDefined();
      caller.verifyResponse(response, request);
    }

    const perTool = new TrustAnchorRegistry([new TenTrustBackend(ten), backend], {
      policy: new AcceptTenOnly(),
      toolPolicies: new Map([["ledger_balance", new AcceptAnyOf(["ten", "chain:demo"])]]),
    });
    const opted = new FunctionCaller({
      privateKey: callerKey,
      capcert: callerChain,
      anchor: perTool,
      serverCapcert: serverCert,
      now: clock.now,
    });
    const optedVerifier = new FunctionVerifier({
      registry,
      anchor: perTool,
      serverPrivateKey: serverKey,
      serverCapcert: serverCert,
      now: clock.now,
    });
    const optedRequest = opted.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
    const optedResponse = optedVerifier.dispatch(optedRequest);
    expect(optedResponse.ok && optedResponse.result).toBe("1280.00");
  });

  it("accepts a cached anchor through MCP middleware until the cache is stale", async () => {
    resetCalls();
    const clock = new Clock();
    const issuer = generatePrivateKey();
    const serverKey = generatePrivateKey();
    const clientKey = generatePrivateKey();
    const server = new Server({ name: "ledger-demo", version: "0.5.0" }, { capabilities: { tools: {} } });
    const attested = new AttestedTools(server);
    attested.register({
      name: "ledger_balance",
      description: "Posted balance for a demo account.",
      inputSchema: SCHEMA,
      scopes: ["ledger.read"],
      fn: ledgerBalance,
    });
    const digest = attested.digest("ledger_balance");
    const [notBefore, expiresAt] = window(clock.current);
    const { registry: anchors } = chainRegistry({
      issuer,
      grants: [
        grant(issuer, "ledger-server", serverKey, ROLE_SERVER),
        grant(issuer, "ledger-client", clientKey, ROLE_CALLER),
      ],
      policy: new AcceptAnyOf(["chain:demo"]),
      maxAgeMs: 30_000,
    });
    const serverCert = issueCapcert({
      issuerPrivateKey: issuer,
      issuerId: "chain-root",
      subjectId: "ledger-server",
      subjectPublicKey: publicKeyB64u(serverKey),
      epoch: 1,
      notBefore,
      expiresAt,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      toolDigests: { ledger_balance: digest },
      role: ROLE_SERVER,
      anchor: "chain:demo",
    });
    const clientCert = issueCapcert({
      issuerPrivateKey: issuer,
      issuerId: "chain-root",
      subjectId: "ledger-client",
      subjectPublicKey: publicKeyB64u(clientKey),
      epoch: 1,
      notBefore,
      expiresAt,
      allowedTools: ["ledger_balance"],
      allowedScopes: ["ledger.read"],
      role: ROLE_CALLER,
      anchor: "chain:demo",
    });
    attachCaarServerMiddleware({
      anchor: anchors,
      attested,
      serverPrivateKey: serverKey,
      serverCapcert: serverCert,
      now: clock.now,
    });
    const clientMw = new CaarClientMiddleware({
      privateKey: clientKey,
      capcert: clientCert,
      anchor: anchors,
      serverCapcert: serverCert,
      now: clock.now,
    });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "ledger-client", version: "0.5.0" });
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    try {
      const result = await clientMw.callTool(client, "ledger_balance", { account: "acct-100" }, {
        scopes: ["ledger.read"],
      });
      expect((result._meta as { caar: { receipt: { status: string } } }).caar.receipt.status).toBe("ok");
      expect(callCounts.balance).toBe(1);
      const staleMeta = clientMw.buildMeta({
        toolName: "ledger_balance",
        arguments: { account: "acct-100" },
        scopes: ["ledger.read"],
      });
      clock.advanceMs(31_000);
      let caught: unknown;
      try {
        await client.callTool({
          name: "ledger_balance",
          arguments: { account: "acct-100" },
          _meta: staleMeta,
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(McpError);
      expect(((caught as McpError).data as { caar_code?: string }).caar_code).toBe("anchor_cache_stale");
    } finally {
      await client.close();
      await server.close();
    }
  });
});
