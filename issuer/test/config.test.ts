import { createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { publicKeyB64u } from "caar-mcp";
import { loadConfig } from "../src/config.js";
import { createLogger } from "../src/log.js";
import { rootEnv } from "./helpers.js";

function rootFor(pem: string, passphrase: string, keyId = "ed-2026"): Record<string, string> {
  const pub = createPublicKey(createPrivateKey({ key: pem, passphrase }));
  return rootEnv([{ keyId, alg: "EdDSA", publicKey: publicKeyB64u(pub) }]);
}

const ADMIN = "admin-test-key-0123456789-abcdef";

function encryptedEd25519(passphrase: string): string {
  const { privateKey } = generateKeyPairSync("ed25519");
  const pem = privateKey.export({
    type: "pkcs8",
    format: "pem",
    cipher: "aes-256-cbc",
    passphrase,
  });
  if (typeof pem !== "string") {
    throw new Error("pem export failed");
  }
  return pem;
}

function baseEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    CAAR_ISSUER_MODE: "production",
    CAAR_ISSUER_PARTY_ID: "pty_caar",
    CAAR_ISSUER_EPOCH: "1",
    CAAR_ISSUER_ADMIN_KEY: ADMIN,
    DATABASE_URL: "postgres://issuer:secret@127.0.0.1:5432/caar",
    // These tests use local PEM keys; the KMS-only default is covered in kms.test.ts.
    CAAR_ISSUER_ALLOW_LOCAL_KEYS: "1",
    ...extra,
  };
}

function capture(): { logger: ReturnType<typeof createLogger>; lines: string[] } {
  const lines: string[] = [];
  return { logger: createLogger((line) => lines.push(line)), lines };
}

describe("loadConfig", () => {
  it("refuses production without keys, with demo flags, or with a memory store", () => {
    const { logger } = capture();
    expect(() => loadConfig(baseEnv(), logger)).toThrow(/CAAR_ISSUER_KEYS/);
    expect(() =>
      loadConfig(baseEnv({ CAAR_ISSUER_DEMO_TOOLS: "1", CAAR_ISSUER_KEYS: "{}" }), logger),
    ).toThrow(/DEMO_TOOLS/);
    expect(() =>
      loadConfig(baseEnv({ CAAR_ISSUER_STORE: "memory", CAAR_ISSUER_KEYS: "{}" }), logger),
    ).toThrow(/postgres/);
    expect(() => loadConfig(baseEnv({ CAAR_ISSUER_DEMO_CLIENT_KEY: ADMIN }), logger)).toThrow(
      /DEMO_CLIENT_KEY/,
    );
  });

  it("loads an encrypted key and does not log the passphrase or PEM", () => {
    const passphrase = "correct-horse-battery";
    const pem = encryptedEd25519(passphrase);
    const { logger, lines } = capture();
    const config = loadConfig(
      baseEnv({
        CAAR_ISSUER_KEYS: JSON.stringify({
          active_key_id: "ed-2026",
          keys: [
            {
              key_id: "ed-2026",
              alg: "EdDSA",
              encrypted_pkcs8_pem: pem,
              passphrase,
            },
          ],
        }),
        CAAR_ISSUER_KEY_PEPPER: "pepper-value-not-logged",
        ...rootFor(pem, passphrase),
      }),
      logger,
    );
    expect(config.keys.ephemeral).toBe(false);
    expect(config.keys.activeKeyId).toBe("ed-2026");
    expect(config.mode).toBe("production");
    expect(config.keys.signers.get("ed-2026")?.alg).toBe("EdDSA");
    const text = lines.join("\n");
    expect(text).not.toContain(passphrase);
    expect(text).not.toContain("PRIVATE KEY");
    expect(text).not.toContain("pepper-value-not-logged");
    expect(text).toContain(config.keys.published[0]?.publicKey ?? "missing");

    const { logger: badLogger } = capture();
    expect(() =>
      loadConfig(
        baseEnv({
          CAAR_ISSUER_KEYS: JSON.stringify({
            active_key_id: "ed-2026",
            keys: [
              {
                key_id: "ed-2026",
                alg: "EdDSA",
                encrypted_pkcs8_pem: pem,
                passphrase: "wrong-passphrase-value",
              },
            ],
          }),
          ...rootFor(pem, passphrase),
        }),
        badLogger,
      ),
    ).toThrow(/could not be decrypted/);
  });

  it("ignores CAAR_ISSUER_ALLOW_PQ_SUBJECTS in production and honors it in demo", () => {
    const pem = encryptedEd25519("correct-horse-battery");
    const keys = JSON.stringify({
      active_key_id: "ed-2026",
      keys: [{ key_id: "ed-2026", alg: "EdDSA", encrypted_pkcs8_pem: pem, passphrase: "correct-horse-battery" }],
    });
    const { logger, lines } = capture();
    const production = loadConfig(
      baseEnv({ CAAR_ISSUER_KEYS: keys, CAAR_ISSUER_ALLOW_PQ_SUBJECTS: "1", ...rootFor(pem, "correct-horse-battery") }),
      logger,
    );
    expect(production.mode).toBe("production");
    expect(production.allowPqSubjects).toBe(false);
    expect(lines.join("\n")).toMatch(/CAAR_ISSUER_ALLOW_PQ_SUBJECTS is demo-only/);

    const { logger: demoLogger, lines: demoLines } = capture();
    const demo = loadConfig(
      {
        CAAR_ISSUER_MODE: "demo",
        CAAR_ISSUER_PARTY_ID: "pty_demo",
        CAAR_ISSUER_ADMIN_KEY: ADMIN,
        CAAR_ISSUER_STORE: "memory",
        CAAR_ISSUER_ALLOW_PQ_SUBJECTS: "true",
      },
      demoLogger,
    );
    expect(demo.mode).toBe("demo");
    expect(demo.allowPqSubjects).toBe(true);
    expect(demoLines.join("\n")).not.toMatch(/demo-only/);
  });

  it("generates an ephemeral key only in explicit demo mode", () => {
    const { logger, lines } = capture();
    const config = loadConfig(
      {
        CAAR_ISSUER_MODE: "demo",
        CAAR_ISSUER_PARTY_ID: "pty_demo",
        CAAR_ISSUER_ADMIN_KEY: ADMIN,
        CAAR_ISSUER_STORE: "memory",
      },
      logger,
    );
    expect(config.keys.ephemeral).toBe(true);
    expect(config.keys.activeKeyId).toBe("ephemeral");
    expect(config.demoTools).toBe(false);
    const text = lines.join("\n");
    expect(text).toContain("ephemeral");
    expect(text).toContain(config.keys.published[0]?.publicKey ?? "missing");
    expect(text).not.toContain("PRIVATE KEY");
  });
});
