import { generateKeyPairSync, sign as cryptoSign, type KeyObject } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  ALG_MLDSA65,
  RootKey,
  pqSupported,
  publicKeyB64u,
  verifyDelegation,
  verifyRootRevocation,
  type IssuingDelegation,
} from "caar-mcp";
import { runCeremony, type CeremonyIo, type RootKmsApi } from "../src/ceremony.js";
import { loadConfig } from "../src/config.js";
import { createLogger } from "../src/log.js";
import { buildRuntime } from "../src/runtime.js";
import { MemoryStore } from "../src/store.js";
import { ADMIN_KEY, EXAMPLE_WINDOW_ENV, MemoryAlerts } from "./helpers.js";

const ARN = "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab";

class FakeRootKms implements RootKmsApi {
  state = "Disabled";
  readonly calls: string[] = [];
  failSign = false;
  failDisable = 0;
  constructor(readonly key: { privateKey: KeyObject; publicKey: KeyObject }) {}
  async describeKey() {
    this.calls.push("describe");
    return { keyState: this.state };
  }
  async enableKey() {
    this.calls.push("enable");
    this.state = "Enabled";
  }
  async disableKey() {
    this.calls.push("disable");
    if (this.failDisable > 0) {
      this.failDisable -= 1;
      throw new Error("ThrottlingException");
    }
    this.state = "Disabled";
  }
  async getPublicKey(keyArn: string) {
    this.calls.push("getPublicKey");
    if (this.state !== "Enabled") throw new Error("DisabledException");
    return {
      keyArn,
      publicKeyDer: this.key.publicKey.export({ format: "der", type: "spki" }),
      keySpec: "ECC_NIST_EDWARDS25519",
      keyUsage: "SIGN_VERIFY",
      signingAlgorithms: ["ED25519_SHA_512"],
    };
  }
  async sign(input: { keyArn: string; message: Uint8Array; signingAlgorithm: string }) {
    this.calls.push("sign");
    if (this.state !== "Enabled") throw new Error("DisabledException");
    if (this.failSign) throw new Error("KMSInternalException");
    return { keyArn: input.keyArn, signature: cryptoSign(null, Buffer.from(input.message), this.key.privateKey), signingAlgorithm: input.signingAlgorithm };
  }
}

function io(kms: FakeRootKms | null, env: NodeJS.ProcessEnv = {}): CeremonyIo & { out: string[]; err: string[] } {
  const out: string[] = [];
  const err: string[] = [];
  return {
    env,
    out,
    err,
    stdout: (text) => out.push(text),
    stderr: (text) => err.push(text),
    kmsFactory: kms === null ? undefined : async () => kms,
    sleep: async () => {},
  };
}

function tmp(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "caar-ceremony-"));
}

describe("root ceremony with a KMS root", () => {
  const issuing = generateKeyPairSync("ed25519");
  const issuingB64u = publicKeyB64u(issuing.publicKey);

  it("pins, delegates and revokes, disabling the root after each step", async () => {
    const kms = new FakeRootKms(generateKeyPairSync("ed25519"));
    const dir = tmp();
    const pinFile = path.join(dir, "root.json");
    const pinIo = io(kms);
    expect(await runCeremony(["pin", "--root", `kms:${ARN}`, "--key-id", "root-2026", "--alg", "EdDSA", "--out", pinFile], pinIo)).toBe(0);
    expect(kms.state).toBe("Disabled");
    const pin = RootKey.fromJson(JSON.parse(fs.readFileSync(pinFile, "utf8")));
    expect(pin.publicKey).toBe(publicKeyB64u(kms.key.publicKey));

    kms.calls.length = 0;
    const delegations = path.join(dir, "delegations.json");
    const delegateIo = io(kms);
    const args = ["--root", `kms:${ARN}`, "--pin", pinFile, "--party", "pty_caar", "--epoch", "1"];
    expect(
      await runCeremony(
        ["delegate", ...args, "--key-id", "ed-2026", "--alg", "EdDSA", "--public-key", issuingB64u, "--append", delegations],
        delegateIo,
      ),
      delegateIo.err.join(""),
    ).toBe(0);
    expect(kms.calls[0]).toBe("describe");
    expect(kms.calls).toContain("enable");
    expect(kms.calls.at(-2)).toBe("disable");
    expect(kms.state).toBe("Disabled");
    const list = JSON.parse(fs.readFileSync(delegations, "utf8")) as IssuingDelegation[];
    expect(list).toHaveLength(1);
    const verified = verifyDelegation(list[0], pin);
    expect(Math.round((verified.notAfter.getTime() - verified.notBefore.getTime()) / 86_400_000)).toBe(30);
    // Never prints the ARN or account id.
    expect([...delegateIo.err, ...delegateIo.out].join("")).not.toContain("123456789012");

    const revokeIo = io(kms);
    expect(
      await runCeremony(
        ["revoke", "--root", `kms:${ARN}`, "--pin", pinFile, "--party", "pty_caar", "--key-id", "ed-2026", "--alg", "EdDSA", "--public-key", issuingB64u, "--reason", "rotation"],
        revokeIo,
      ),
    ).toBe(0);
    const revocation = JSON.parse(revokeIo.out.join(""));
    expect(verifyRootRevocation(revocation, pin).keyId).toBe("ed-2026");
    expect(kms.state).toBe("Disabled");

    // verify reads the files back.
    const verifyIo = io(null);
    expect(await runCeremony(["verify", "--pin", pinFile, "--delegations", delegations], verifyIo)).toBe(0);
    expect(JSON.parse(verifyIo.out.join("")).delegations[0]).toMatchObject({ key_id: "ed-2026", valid_now: true, days_left: 29 });
  });

  it("disables the root in finally when signing fails, and retries the disable", async () => {
    const kms = new FakeRootKms(generateKeyPairSync("ed25519"));
    const dir = tmp();
    const pinFile = path.join(dir, "root.json");
    fs.writeFileSync(pinFile, JSON.stringify(new RootKey("root-2026", publicKeyB64u(kms.key.publicKey), "EdDSA").toJson()));
    const args = ["delegate", "--root", `kms:${ARN}`, "--pin", pinFile, "--party", "pty_caar", "--epoch", "1", "--key-id", "ed-2026", "--alg", "EdDSA", "--public-key", issuingB64u];
    kms.failSign = true;
    kms.failDisable = 2;
    const failed = io(kms);
    expect(await runCeremony(args, failed)).toBe(1);
    expect(kms.state).toBe("Disabled");
    expect(kms.calls.filter((call) => call === "disable")).toHaveLength(3);
  });

  it("refuses a lifetime over the cap, a wrong pin, and a key in an odd state", async () => {
    const kms = new FakeRootKms(generateKeyPairSync("ed25519"));
    const dir = tmp();
    const pinFile = path.join(dir, "root.json");
    fs.writeFileSync(pinFile, JSON.stringify(new RootKey("root-2026", publicKeyB64u(kms.key.publicKey), "EdDSA").toJson()));
    const base = ["delegate", "--root", `kms:${ARN}`, "--pin", pinFile, "--party", "pty_caar", "--epoch", "1", "--key-id", "ed-2026", "--alg", "EdDSA", "--public-key", issuingB64u];
    expect(await runCeremony([...base, "--days", "31"], io(kms))).toBe(1);
    expect(await runCeremony([...base, "--max-days", "91"], io(kms))).toBe(1);
    expect(kms.state).toBe("Disabled");

    const wrongPin = path.join(dir, "wrong.json");
    fs.writeFileSync(wrongPin, JSON.stringify(new RootKey("root-2026", publicKeyB64u(generateKeyPairSync("ed25519").publicKey), "EdDSA").toJson()));
    const wrong = io(kms);
    kms.calls.length = 0;
    expect(await runCeremony(base.map((item) => (item === pinFile ? wrongPin : item)), wrong)).toBe(1);
    expect(kms.state).toBe("Disabled");
    // The pin check fails before anything is signed.
    expect(kms.calls).not.toContain("sign");

    kms.state = "PendingDeletion";
    expect(await runCeremony(base, io(kms))).toBe(1);
  });
});

describe("software root (tests and demos)", () => {
  it("generates, pins and delegates, and the issuer accepts the result", async () => {
    const dir = tmp();
    const env = { CAAR_ROOT_PASSPHRASE: "a-long-test-passphrase" };
    const pem = path.join(dir, "root.pem");
    expect(await runCeremony(["keygen", "--out", pem], io(null, env))).toBe(0);
    expect(fs.readFileSync(pem, "utf8")).toContain("ENCRYPTED PRIVATE KEY");
    const pinIo = io(null, env);
    expect(await runCeremony(["pin", "--root", `software:${pem}`, "--key-id", "root-soft"], pinIo)).toBe(0);
    const pinFile = path.join(dir, "root.json");
    fs.writeFileSync(pinFile, pinIo.out.join(""));

    const issuing = generateKeyPairSync("ed25519");
    const keysPem = issuing.privateKey.export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: "issuer-pass-123" }) as string;
    const delegateIo = io(null, env);
    expect(
      await runCeremony(
        ["delegate", "--root", `software:${pem}`, "--pin", pinFile, "--party", "pty_caar", "--epoch", "1", "--key-id", "ed-2026", "--alg", "EdDSA", "--public-key", publicKeyB64u(issuing.publicKey), "--days", "7"],
        delegateIo,
      ),
      delegateIo.err.join(""),
    ).toBe(0);
    const config = loadConfig(
      {
        CAAR_ISSUER_MODE: "production",
        CAAR_ISSUER_PARTY_ID: "pty_caar",
        CAAR_ISSUER_EPOCH: "1",
        CAAR_ISSUER_ADMIN_KEY: ADMIN_KEY,
        DATABASE_URL: "postgres://issuer:secret@127.0.0.1:5432/caar",
        CAAR_ISSUER_ALLOW_LOCAL_KEYS: "1",
        CAAR_ISSUER_KEYS: JSON.stringify({
          active_key_id: "ed-2026",
          keys: [{ key_id: "ed-2026", alg: "EdDSA", encrypted_pkcs8_pem: keysPem, passphrase: "issuer-pass-123" }],
        }),
        CAAR_ISSUER_ROOT: fs.readFileSync(pinFile, "utf8"),
        CAAR_ISSUER_DELEGATIONS: `[${delegateIo.out.join("")}]`,
        CAAR_ISSUER_ADMIN_TOTP_SECRET: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        ...EXAMPLE_WINDOW_ENV,
      },
      createLogger(() => {}),
    );
    expect(config.chain.root.keyId).toBe("root-soft");
    // Wrong passphrase fails without printing it.
    const bad = io(null, { CAAR_ROOT_PASSPHRASE: "not-the-right-one" });
    expect(await runCeremony(["pin", "--root", `software:${pem}`, "--key-id", "root-soft"], bad)).toBe(1);
    expect(bad.err.join("")).not.toContain("not-the-right-one");
  });

  it.skipIf(!pqSupported(ALG_MLDSA65))("supports an ML-DSA-65 software root (PQ preview)", async () => {
    const dir = tmp();
    const env = { CAAR_ROOT_PASSPHRASE: "a-long-test-passphrase" };
    const pem = path.join(dir, "root.pem");
    expect(await runCeremony(["keygen", "--out", pem, "--alg", ALG_MLDSA65], io(null, env))).toBe(0);
    const pinIo = io(null, env);
    expect(await runCeremony(["pin", "--root", `software:${pem}`, "--key-id", "root-pq"], pinIo)).toBe(0);
    expect(JSON.parse(pinIo.out.join("")).alg).toBe(ALG_MLDSA65);
  });
});

describe("demo software root", () => {
  it("renews delegations before they expire and keeps issuing", async () => {
    // buildRuntime measures a sample hop on the wall clock (preview.ts). The
    // software root's one-day delegation is minted at this instant, so the
    // fake clock has to start inside that window and then move only by offsets.
    let nowMs = Date.now() - 5_000;
    const env = {
      CAAR_ISSUER_MODE: "demo",
      CAAR_ISSUER_PARTY_ID: "pty_demo",
      CAAR_ISSUER_ADMIN_KEY: ADMIN_KEY,
      CAAR_ISSUER_STORE: "memory",
      CAAR_ISSUER_MAX_DELEGATION_DAYS: "1",
    };
    const logger = createLogger(() => {});
    const config = loadConfig(env, logger, { now: new Date(nowMs) });
    expect(config.chain.softwareRoot).not.toBeNull();
    const runtime = await buildRuntime(config, new MemoryStore(86_400), logger, {
      clock: () => new Date(nowMs),
      alerts: new MemoryAlerts(),
    });
    const first = await runtime.currentTrust();
    expect(first.delegations).toHaveLength(1);
    nowMs += 20 * 3_600_000;
    const { delegation } = await runtime.issuingKey(new Date(nowMs));
    expect(delegation.notAfter.getTime()).toBeGreaterThan(nowMs + 12 * 3_600_000);
    nowMs += 10 * 3_600_000;
    const later = await runtime.currentTrust();
    expect(later.delegations.every((item) => Date.parse(item.not_after) > nowMs)).toBe(true);
    expect(runtime.chain.delegations.length).toBeLessThanOrEqual(2);
  });
});
