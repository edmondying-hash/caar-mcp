import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  ALG_EDDSA,
  ALG_MLDSA65,
  ALG_MLDSA65_ED25519,
  MemoryNonceStore,
  PartyIssuerKey,
  TenTrustBackend,
  TrustAnchorRegistry,
  canonicalize,
  encodeHopHeader,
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
import { loadConfig } from "../src/config.js";
import { createLogger } from "../src/log.js";
import { NGINX_HEADER_LIMIT } from "../src/preview.js";
import { createServer } from "../src/server.js";
import { MemoryStore } from "../src/store.js";
import { buildRuntime } from "../src/runtime.js";
import { ADMIN_KEY, callerPolicy, postIssue } from "./helpers.js";

const pq = pqSupported(ALG_MLDSA65) && pqSupported(ALG_MLDSA65_ED25519);

function capture(): { logger: ReturnType<typeof createLogger>; lines: string[] } {
  const lines: string[] = [];
  return { logger: createLogger((line) => lines.push(line)), lines };
}

async function startDemo(alg: string, demoTools = false): Promise<{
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
      ...(demoTools ? { CAAR_ISSUER_DEMO_TOOLS: "1" } : {}),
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

interface TrustBody {
  v: string;
  party_id: string;
  epoch: number;
  active_key_id: string;
  keys: Array<{
    key_id: string;
    alg: string;
    public_key: string;
    public_key_pem?: string;
    epoch: number;
    revoked: boolean;
  }>;
  signatures: Array<{ key_id: string; alg: string; signature: string }>;
}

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
        expect(trust.v).toBe("caar.ten-trust/v0");
        expect(trust.active_key_id).toBe("ephemeral");
        expect(trust.keys).toHaveLength(1);
        const published = trust.keys[0];
        expect(published?.key_id).toBe("ephemeral");
        expect(published?.alg).toBe(alg);
        expect(published?.revoked).toBe(false);
        expect(published?.public_key.length).toBeGreaterThan(32);
        if (alg === ALG_MLDSA65) {
          expect(published?.public_key_pem).toMatch(/BEGIN PUBLIC KEY/);
        } else {
          expect(published?.public_key_pem).toBeUndefined();
        }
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

        const parties = trust.keys.map(
          (key) =>
            new PartyIssuerKey(trust.party_id, key.public_key, key.epoch, {
              alg: key.alg,
              keyId: key.key_id,
              revoked: key.revoked,
            }),
        );
        const anchor = new TrustAnchorRegistry([new TenTrustBackend(null, { parties })]);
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
          now,
          ttlMs: 60_000,
          includeAlg: true,
        });
        const header = encodeHopHeader(hop);
        expect(header.length).toBeLessThan(NGINX_HEADER_LIMIT);
        const verified = verifyHop(hop, {
          anchor,
          now,
          nonceCache: new MemoryNonceStore(),
          expectedAudience: "ledger",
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
      expect(named.json.message).toMatch(/subject_alg must be EdDSA or ES256/);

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

describe("CAAR_ISSUER_DEMO_ALG", () => {
  it("is ignored in production, which still requires CAAR_ISSUER_KEYS", () => {
    const { logger } = capture();
    const { privateKey } = encryptedEd25519();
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

function encryptedEd25519(): { privateKey: string } {
  const { privateKey } = generateKeyPairSync("ed25519");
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
