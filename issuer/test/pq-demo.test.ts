import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  ALG_EDDSA,
  ALG_MLDSA65,
  ALG_MLDSA65_ED25519,
  MemoryNonceStore,
  RootKey,
  TrustAnchorRegistry,
  rootedTenBackend,
  verifyDelegation,
  type TrustDocumentV1,
  canonicalize,
  CTX_MCP,
  ALG_SLHDSA_SHA2_128S,
  DEFAULT_HEADER_BUDGET,
  generatePqSigner,
  generatePrivateKey,
  loadPublicKey,
  pqSupported,
  publicKeyB64u,
  signHop,
  verifyBytes,
  verifyHop,
  type CapCert,
} from "caar-mcp";
import { loadConfig, rootKeyFingerprint } from "../src/config.js";
import { createLogger } from "../src/log.js";
import { NGINX_HEADER_LIMIT } from "../src/preview.js";
import { createServer } from "../src/server.js";
import { MemoryStore } from "../src/store.js";
import { buildRuntime } from "../src/runtime.js";
import { ADMIN_KEY, callerPolicy, postIssue, rootEnv } from "./helpers.js";

const pq = pqSupported(ALG_MLDSA65) && pqSupported(ALG_MLDSA65_ED25519);

function capture(): { logger: ReturnType<typeof createLogger>; lines: string[] } {
  const lines: string[] = [];
  return { logger: createLogger((line) => lines.push(line)), lines };
}

async function startDemo(alg: string, demoTools = false, extraEnv: Record<string, string> = {}): Promise<{
  url: string;
  lines: string[];
  close(): Promise<void>;
}> {
  const { logger, lines } = capture();
  const config = loadConfig(
    {
      CAAR_ISSUER_MODE: "demo",
      CAAR_ISSUER_PARTY_ID: "pty_pq_demo",
      CAAR_ISSUER_ADMIN_KEY: ADMIN_KEY,
      CAAR_ISSUER_STORE: "memory",
      CAAR_ISSUER_DEMO_ALG: alg,
      CAAR_ISSUER_ADMIN_WINDOW: "always",
      ...(demoTools ? { CAAR_ISSUER_DEMO_TOOLS: "1" } : {}),
      ...extraEnv,
    },
    logger,
  );
  const store = new MemoryStore(config.maxTtlSeconds);
  const runtime = await buildRuntime(config, store, logger);
  const server = createServer(runtime);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve();
    });
  });
  const address = server.address();
  if (address === null || typeof address === "string") {
    throw new Error("test server did not bind a port");
  }
  return {
    url: `http://127.0.0.1:${address.port}`,
    lines,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

type TrustBody = TrustDocumentV1;

describe.skipIf(!pq)("post-quantum demo issuer", () => {
  for (const alg of [ALG_MLDSA65, ALG_MLDSA65_ED25519]) {
    it(`issues an Ed25519 subject under ${alg}, publishes trust, and keeps the hop under 8 KB`, async () => {
      const demo = await startDemo(alg, alg === ALG_MLDSA65_ED25519);
      try {
        const text = demo.lines.join("\n");
        expect(text).toContain("issuer_keys_ephemeral");
        expect(text).toContain(`"alg":"${alg}"`);
        expect(text).not.toContain("PRIVATE KEY");

        const version = (await (await fetch(`${demo.url}/version`)).json()) as {
          issuer_alg: string;
          subject_alg: string;
          x_caar_hop_bytes: number;
          active_key_id: string;
        };
        expect(version.active_key_id).toBe("ephemeral");
        expect(version.issuer_alg).toBe(alg);
        expect(version.subject_alg).toBe(ALG_EDDSA);
        expect(version.x_caar_hop_bytes).toBeGreaterThan(0);
        expect(version.x_caar_hop_bytes).toBeLessThan(NGINX_HEADER_LIMIT);

        const trust = (await (await fetch(`${demo.url}/v1/trust`)).json()) as TrustBody;
        expect(trust.v).toBe("caar.ten-trust/v1");
        expect(trust.active_key_id).toBe("ephemeral");
        // Demo mode mints an in-memory software root of the same alg (the PQ preview root).
        expect(trust.root.key_id).toBe("demo-root");
        expect(trust.root.alg).toBe(alg);
        expect(trust.delegations).toHaveLength(1);
        const published = trust.delegations[0];
        expect(published?.key_id).toBe("ephemeral");
        expect(published?.alg).toBe(alg);
        expect(published?.public_key.length).toBeGreaterThan(32);
        expect(trust.revocations).toEqual([]);
        expect(trust.signatures).toEqual([
          expect.objectContaining({ key_id: "ephemeral", alg }),
        ]);
        const { signatures, ...signed } = trust;
        verifyBytes(
          loadPublicKey(published?.public_key, alg),
          signatures[0]?.signature ?? "",
          canonicalize(signed),
          "capcert",
        );
        // A real verifier pins the root out of band; this test pins what the demo published.
        const pinnedRoot = RootKey.fromJson(trust.root);
        const delegation = verifyDelegation(published, pinnedRoot);
        expect(delegation.alg).toBe(alg);

        if (alg === ALG_MLDSA65_ED25519) {
          const demoDoc = (await (await fetch(`${demo.url}/demo`)).json()) as {
            issuer_alg: string;
            subject_alg: string;
            x_caar_hop_bytes: number;
            server_capcert: CapCert;
          };
          expect(demoDoc.issuer_alg).toBe(alg);
          expect(demoDoc.subject_alg).toBe(ALG_EDDSA);
          expect(demoDoc.x_caar_hop_bytes).toBe(version.x_caar_hop_bytes);
          expect(demoDoc.server_capcert.alg).toBe(alg);
          expect(demoDoc.server_capcert.subject_alg).toBe(ALG_EDDSA);
        }

        const subject = generatePrivateKey();
        const apiKey = await adminCreate(
          demo.url,
          "caller",
          callerPolicy(subject),
        );
        const issued = await postIssue(demo.url, apiKey, subject, {});
        expect(issued.status, JSON.stringify(issued.json)).toBe(201);
        const cert = issued.json.capcert as CapCert;
        expect(cert.alg).toBe(alg);
        expect(cert.subject_alg).toBe(ALG_EDDSA);
        expect(cert.issuer_key_id).toBe("ephemeral");

        const anchor = new TrustAnchorRegistry([rootedTenBackend(trust, pinnedRoot)]);
        const now = new Date();
        const hop = signHop({
          privateKey: subject,
          capcert: cert,
          anchor,
          toolName: "book.top",
          scopes: ["trade.read"],
          arguments: { account: "acct-100" },
          toolDigest: "ab".repeat(32),
          audience: "ledger",
          ctx: CTX_MCP,
          now,
          ttlMs: 60_000,
        });
        expect(hop.token.length).toBeLessThan(NGINX_HEADER_LIMIT);
        const verified = verifyHop(hop.token, {
          anchor,
          now,
          nonceCache: new MemoryNonceStore(),
          expectedAudience: "ledger",
          expectedCtx: CTX_MCP,
          arguments: { account: "acct-100" },
          presentation: hop.presentation(),
        });
        expect(verified.toolName).toBe("book.top");
        if (alg === ALG_MLDSA65) {
          expect(verified.capcert.alg).toBe(ALG_MLDSA65);
        }
      } finally {
        await demo.close();
      }
    });
  }

  it("rejects a post-quantum subject key and a post-quantum subject_alg", async () => {
    const demo = await startDemo(ALG_MLDSA65);
    try {
      const subject = generatePrivateKey();
      const apiKey = await adminCreate(demo.url, "caller", callerPolicy(subject));
      for (const pqAlg of [ALG_MLDSA65, ALG_MLDSA65_ED25519]) {
        const pqKey = publicKeyB64u(generatePqSigner(pqAlg).publicKey());
        const rejected = await postIssue(demo.url, apiKey, subject, {}, { publicKey: pqKey });
        expect(rejected.status, JSON.stringify(rejected.json)).toBe(400);
        expect(rejected.json.error).toBe("malformed");
        expect(rejected.json.message).toMatch(/Ed25519 or P-256/);
      }
      const named = await postIssue(demo.url, apiKey, subject, { subject_alg: ALG_MLDSA65 });
      expect(named.status).toBe(400);
      expect(named.json.message).toMatch(/post-quantum subject keys are not enabled/);

      const policy = await fetch(`${demo.url}/v1/admin/clients`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${ADMIN_KEY}`,
        },
        body: JSON.stringify({
          client_id: "pq-subject",
          policy: {
            rules: [
              {
                subject_id: "adapter-1",
                subject_public_keys: [publicKeyB64u(generatePqSigner(ALG_MLDSA65).publicKey())],
                roles: ["caller"],
                scopes: ["trade.read"],
                tools: ["book.top"],
                max_ttl_seconds: 900,
              },
            ],
          },
        }),
      });
      expect(policy.status).toBe(400);
      const policyBody = (await policy.json()) as { message?: string };
      expect(policyBody.message).toMatch(/Ed25519 or P-256/);
    } finally {
      await demo.close();
    }
  });
});

describe.skipIf(!pq)("CAAR_ISSUER_ALLOW_PQ_SUBJECTS", () => {
  const PQ_ENV = { CAAR_ISSUER_ALLOW_PQ_SUBJECTS: "1" };

  for (const subjectAlg of [ALG_MLDSA65, ALG_MLDSA65_ED25519, ALG_SLHDSA_SHA2_128S] as const) {
    it.skipIf(!pqSupported(subjectAlg))(`issues a ${subjectAlg} subject when enabled and the hop verifies`, async () => {
      const demo = await startDemo(ALG_EDDSA, false, PQ_ENV);
      try {
        const version = (await (await fetch(`${demo.url}/version`)).json()) as { pq_subjects: boolean };
        expect(version.pq_subjects).toBe(true);
        const subject = generatePqSigner(subjectAlg);
        const pin = publicKeyB64u(subject.publicKey());
        const apiKey = await adminCreate(demo.url, "pq-caller", {
          rules: [
            {
              subject_id: "adapter-1",
              subject_public_keys: [pin],
              roles: ["caller"],
              scopes: ["trade.read"],
              tools: ["book.top"],
              max_ttl_seconds: 900,
            },
          ],
        });
        // The alg must be declared; it is never inferred from the key length.
        const undeclared = await postIssue(demo.url, apiKey, subject, {});
        expect(undeclared.status).toBe(subjectAlg === ALG_SLHDSA_SHA2_128S ? 401 : 400);
        const issued = await postIssue(demo.url, apiKey, subject, { subject_alg: subjectAlg });
        expect(issued.status, JSON.stringify(issued.json)).toBe(201);
        const cert = issued.json.capcert as unknown as CapCert;
        expect(cert.subject_alg).toBe(subjectAlg);
        expect(cert.subject_public_key).toBe(pin);

        const trust = (await (await fetch(`${demo.url}/v1/trust`)).json()) as TrustBody;
        const anchor = new TrustAnchorRegistry([
          rootedTenBackend(trust, RootKey.fromJson(trust.root)),
        ]);
        const now = new Date();
        const hop = signHop({
          privateKey: subject,
          capcert: cert,
          anchor,
          toolName: "book.top",
          scopes: ["trade.read"],
          arguments: { account: "acct-100" },
          toolDigest: "ab".repeat(32),
          audience: "ledger",
          ctx: CTX_MCP,
          now,
        });
        const verified = verifyHop(hop.token, {
          anchor,
          now,
          nonceCache: new MemoryNonceStore(),
          expectedAudience: "ledger",
          expectedCtx: CTX_MCP,
          arguments: { account: "acct-100" },
          presentation: hop.presentation(),
        });
        expect(verified.alg).toBe(subjectAlg);
        // ML-DSA subjects fit one header line; SLH-DSA-SHA2-128s needs a body carrier.
        if (subjectAlg === ALG_SLHDSA_SHA2_128S) {
          expect(hop.token.length).toBeGreaterThan(DEFAULT_HEADER_BUDGET);
        } else {
          expect(hop.token.length).toBeLessThan(DEFAULT_HEADER_BUDGET);
        }
      } finally {
        await demo.close();
      }
    });
  }

  it("still refuses a PQ key under a classical subject_alg and an oversize PoP", async () => {
    const demo = await startDemo(ALG_EDDSA, false, PQ_ENV);
    try {
      const subject = generatePqSigner(ALG_MLDSA65);
      const apiKey = await adminCreate(demo.url, "pq-caller", {
        rules: [
          {
            subject_id: "adapter-1",
            subject_public_keys: [publicKeyB64u(subject.publicKey())],
            roles: ["caller"],
            scopes: ["trade.read"],
            tools: ["book.top"],
            max_ttl_seconds: 900,
          },
        ],
      });
      const asEd = await postIssue(demo.url, apiKey, subject, { subject_alg: ALG_EDDSA });
      expect(asEd.status).toBe(400);
      const unknown = await postIssue(demo.url, apiKey, subject, { subject_alg: "SLH-DSA-SHA2-128f" });
      expect(unknown.status).toBe(400);
      expect(unknown.json.message).toMatch(/subject_alg must be/);
      const classical = generatePrivateKey();
      const classicalKey = await adminCreate(demo.url, "classical", callerPolicy(classical));
      const big = generatePqSigner(ALG_MLDSA65);
      // A classical subject cannot carry a PQ-sized PoP header.
      const raw = Buffer.from(
        JSON.stringify({
          subject_id: "adapter-1",
          role: "caller",
          allowed_scopes: ["trade.read"],
          allowed_tools: ["book.top"],
          ttl_seconds: 300,
          subject_public_key: publicKeyB64u(classical),
        }),
      );
      const response = await fetch(`${demo.url}/v1/capcerts`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${classicalKey}`,
          "x-caar-pop": Buffer.from(big.signSync(raw)).toString("base64url"),
        },
        body: raw,
      });
      expect(response.status).toBe(401);
    } finally {
      await demo.close();
    }
  });
});

describe("CAAR_ISSUER_DEMO_ALG", () => {
  it("is ignored in production, which still requires CAAR_ISSUER_KEYS", () => {
    const { logger } = capture();
    const { privateKey, publicKey } = encryptedEd25519();
    expect(() =>
      loadConfig(
        {
          CAAR_ISSUER_MODE: "production",
          CAAR_ISSUER_PARTY_ID: "pty_caar",
          CAAR_ISSUER_EPOCH: "1",
          CAAR_ISSUER_ADMIN_KEY: ADMIN_KEY,
          DATABASE_URL: "postgres://issuer:secret@127.0.0.1:5432/caar",
          CAAR_ISSUER_DEMO_ALG: "not-an-alg",
        },
        logger,
      ),
    ).toThrow(/CAAR_ISSUER_KEYS/);

    const config = loadConfig(
      {
        CAAR_ISSUER_MODE: "production",
        CAAR_ISSUER_PARTY_ID: "pty_caar",
        CAAR_ISSUER_EPOCH: "1",
        CAAR_ISSUER_ADMIN_KEY: ADMIN_KEY,
        DATABASE_URL: "postgres://issuer:secret@127.0.0.1:5432/caar",
        CAAR_ISSUER_DEMO_ALG: ALG_MLDSA65_ED25519,
        CAAR_ISSUER_KEYS: privateKey,
        CAAR_ISSUER_ALLOW_LOCAL_KEYS: "1",
        ...rootEnv([{ keyId: "ed-2026", alg: ALG_EDDSA, publicKey }]),
      },
      logger,
    );
    expect(config.mode).toBe("production");
    expect(config.keys.ephemeral).toBe(false);
    expect(config.keys.activeKeyId).toBe("ed-2026");
    expect(config.keys.signers.get("ed-2026")?.alg).toBe(ALG_EDDSA);
    expect(config.keys.published[0]?.alg).toBe(ALG_EDDSA);
  });

  it("rejects an unknown demo algorithm", () => {
    const { logger } = capture();
    expect(() =>
      loadConfig(
        {
          CAAR_ISSUER_MODE: "demo",
          CAAR_ISSUER_PARTY_ID: "pty_demo",
          CAAR_ISSUER_ADMIN_KEY: ADMIN_KEY,
          CAAR_ISSUER_STORE: "memory",
          CAAR_ISSUER_DEMO_ALG: "SLH-DSA-SHA2-128f",
        },
        logger,
      ),
    ).toThrow(/CAAR_ISSUER_DEMO_ALG/);
  });

  it.skipIf(pq)("fails closed when Node cannot mint the requested post-quantum key", () => {
    const { logger } = capture();
    expect(() =>
      loadConfig(
        {
          CAAR_ISSUER_MODE: "demo",
          CAAR_ISSUER_PARTY_ID: "pty_demo",
          CAAR_ISSUER_ADMIN_KEY: ADMIN_KEY,
          CAAR_ISSUER_STORE: "memory",
          CAAR_ISSUER_DEMO_ALG: ALG_MLDSA65,
        },
        logger,
      ),
    ).toThrow(/24\.7/);
  });
});

function encryptedEd25519(): { privateKey: string; publicKey: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const pem = privateKey.export({
    type: "pkcs8",
    format: "pem",
    cipher: "aes-256-cbc",
    passphrase: "correct-horse-battery",
  });
  if (typeof pem !== "string") {
    throw new Error("pem export failed");
  }
  return {
    publicKey: publicKeyB64u(publicKey),
    privateKey: JSON.stringify({
      active_key_id: "ed-2026",
      keys: [
        {
          key_id: "ed-2026",
          alg: "EdDSA",
          encrypted_pkcs8_pem: pem,
          passphrase: "correct-horse-battery",
        },
      ],
    }),
  };
}

async function adminCreate(url: string, clientId: string, policy: Record<string, unknown>): Promise<string> {
  const response = await fetch(`${url}/v1/admin/clients`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${ADMIN_KEY}`,
    },
    body: JSON.stringify({ client_id: clientId, policy }),
  });
  const body = (await response.json()) as { api_key?: string };
  if (response.status !== 201 || typeof body.api_key !== "string") {
    throw new Error(`admin create failed: ${response.status} ${JSON.stringify(body)}`);
  }
  return body.api_key;
}

describe.skipIf(!pq)("root fingerprint in the startup log", () => {
  it("logs root_public_key_sha256 of a hybrid demo root, never the truncated key", async () => {
    const demo = await startDemo("ML-DSA-65-Ed25519");
    try {
      const line = demo.lines.map((l) => JSON.parse(l) as Record<string, unknown>).find((l) => l.event === "issuer_root_ephemeral");
      expect(line).toBeDefined();
      const trust = (await (await fetch(`${demo.url}/v1/trust`)).json()) as { root: { public_key: string } };
      expect(trust.root.public_key.length).toBeGreaterThan(2_000); // the logger cuts strings over 2,000 chars
      expect(line!.root_public_key).toBeUndefined();
      expect(line!.root_public_key_sha256).toBe(rootKeyFingerprint(trust.root.public_key));
      expect(String(line!.root_public_key_sha256)).toMatch(/^[A-Za-z0-9_-]{43}$/);
    } finally {
      await demo.close();
    }
  });
});
