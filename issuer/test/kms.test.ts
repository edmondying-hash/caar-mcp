/**
 * KMS-held issuer keys, against an in-memory fake of the two KMS calls.
 * No AWS SDK and no network: `KmsKeyApi` is the seam.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign as cryptoSign, type KeyObject } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import {
  canonicalize,
  es256SignatureIsCanonical,
  generatePrivateKey,
  loadPublicKey,
  publicKeyB64u,
  rootedTenBackend,
  TrustAnchorRegistry,
  verifyBytes,
  verifyCapcert,
  type TrustDocumentV1,
} from "caar-mcp";
import { loadConfig } from "../src/config.js";
import { ConfigError } from "../src/http-error.js";
import {
  AWS_KMS_PROFILES,
  AwsKmsSigner,
  RemoteSignerError,
  awsKmsApiFromSdk,
  awsSdkKmsApi,
  describeKmsKey,
  parseKeyArn,
  type KmsApiFactory,
  type KmsKeyApi,
  type KmsPublicKeyInfo,
  type KmsSignResult,
} from "../src/kms.js";
import { describeIssuerKeys, loadIssuerKeys } from "../src/keys.js";
import { createLogger } from "../src/log.js";
import {
  ADMIN_KEY,
  PARTY_ID,
  adminCreateClient,
  callerPolicy,
  postIssue,
  publishKey,
  rootEnv,
  rootKeyOf,
  startFixture,
  type Fixture,
} from "./helpers.js";

const ACCOUNT = "123456789012";
const ARN = `arn:aws:kms:us-east-1:${ACCOUNT}:key/1234abcd-12ab-34cd-56ef-1234567890ab`;
const OTHER_ARN = `arn:aws:kms:us-east-1:${ACCOUNT}:key/ffffffff-12ab-34cd-56ef-1234567890ab`;

// ---- P-256 ECDSA over a prehashed digest, as KMS does for MessageType=DIGEST.
// Node's crypto cannot sign a caller-supplied digest, so the fake does the math.
const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const A = P - 3n;
const G: [bigint, bigint] = [
  0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
];
const mod = (a: bigint, m: bigint): bigint => ((a % m) + m) % m;
function inv(a: bigint, m: bigint): bigint {
  let [r0, r1, s0, s1] = [mod(a, m), m, 1n, 0n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  return mod(s0, m);
}
type Pt = [bigint, bigint] | null;
function add(p: Pt, q: Pt): Pt {
  if (p === null) return q;
  if (q === null) return p;
  if (p[0] === q[0] && mod(p[1] + q[1], P) === 0n) return null;
  const l =
    p[0] === q[0]
      ? mod((3n * p[0] * p[0] + A) * inv(2n * p[1], P), P)
      : mod((q[1] - p[1]) * inv(q[0] - p[0], P), P);
  const x = mod(l * l - p[0] - q[0], P);
  return [x, mod(l * (p[0] - x) - p[1], P)];
}
function mul(k: bigint, p: Pt): Pt {
  let out: Pt = null;
  let acc = p;
  while (k > 0n) {
    if (k & 1n) out = add(out, acc);
    acc = add(acc, acc);
    k >>= 1n;
  }
  return out;
}
const big = (b: Buffer): bigint => BigInt(`0x${b.toString("hex") || "0"}`);
function derInt(v: bigint): Buffer {
  let hex = v.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  let b = Buffer.from(hex, "hex");
  if (b[0]! & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return Buffer.concat([Buffer.from([0x02, b.length]), b]);
}
function derSig(r: bigint, s: bigint): Buffer {
  const body = Buffer.concat([derInt(r), derInt(s)]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}
/** ECDSA over `digest`; returns DER with the high-S or low-S form as asked. */
function ecdsaDigest(key: KeyObject, digest: Buffer, form: "high" | "low"): Buffer {
  const d = big(Buffer.from(key.export({ format: "jwk" }).d as string, "base64url"));
  const z = big(digest);
  for (;;) {
    const k = mod(big(randomBytes(32)), N);
    if (k === 0n) continue;
    const r = mod(mul(k, G)![0], N);
    if (r === 0n) continue;
    let s = mod(inv(k, N) * (z + r * d), N);
    if (s === 0n) continue;
    const high = s > N / 2n;
    if ((form === "high") !== high) s = N - s;
    return derSig(r, s);
  }
}

// ---- Fake KMS

interface FakeKey {
  arn: string;
  keySpec: string;
  keyUsage: string;
  algs: string[];
  privateKey: KeyObject;
  publicKey: KeyObject;
}

class FakeKms implements KmsKeyApi {
  readonly signCalls: Array<{ message: Buffer; messageType: string; signingAlgorithm: string }> = [];
  outage = false;
  hang = false;
  highS = true;
  wrongKeySignature: KeyObject | null = null;
  reportArn: string | null = null;
  reportPublicKey: KeyObject | null = null;
  responseAlg: string | null = null;

  constructor(readonly key: FakeKey) {}

  async getPublicKey(keyArn: string): Promise<KmsPublicKeyInfo> {
    if (this.outage) throw new Error(`AccessDeniedException for ${keyArn} account ${ACCOUNT}`);
    if (keyArn !== this.key.arn) throw new Error("NotFoundException");
    return {
      keyArn: this.reportArn ?? this.key.arn,
      publicKeyDer: (this.reportPublicKey ?? this.key.publicKey).export({ format: "der", type: "spki" }),
      keySpec: this.key.keySpec,
      keyUsage: this.key.keyUsage,
      signingAlgorithms: this.key.algs,
    };
  }

  async sign(
    input: { keyArn: string; message: Uint8Array; messageType: "RAW" | "DIGEST"; signingAlgorithm: string },
    signal: AbortSignal,
  ): Promise<KmsSignResult> {
    const message = Buffer.from(input.message);
    this.signCalls.push({ message, messageType: input.messageType, signingAlgorithm: input.signingAlgorithm });
    if (this.hang) {
      await new Promise((_, reject) => signal.addEventListener("abort", () => reject(new Error("aborted"))));
    }
    if (this.outage) throw new Error(`ThrottlingException ${input.keyArn}`);
    const key = this.wrongKeySignature ?? this.key.privateKey;
    let signature: Buffer;
    if (input.signingAlgorithm === "ECDSA_SHA_256") {
      if (input.messageType !== "DIGEST" || message.length !== 32) throw new Error("ValidationException");
      signature = ecdsaDigest(key, message, this.highS ? "high" : "low");
    } else {
      if (input.messageType !== "RAW") throw new Error("ValidationException");
      signature = cryptoSign(null, message, key);
    }
    return { keyArn: this.key.arn, signature, signingAlgorithm: this.responseAlg ?? input.signingAlgorithm };
  }
}

function fakeKey(alg: "ES256" | "EdDSA", arn = ARN): FakeKey {
  const pair = alg === "ES256" ? generateKeyPairSync("ec", { namedCurve: "P-256" }) : generateKeyPairSync("ed25519");
  const profile = AWS_KMS_PROFILES[alg];
  return {
    arn,
    keySpec: profile.keySpec,
    keyUsage: "SIGN_VERIFY",
    algs: [profile.signingAlgorithm],
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
  };
}

function signerFor(fake: FakeKms, alg: "ES256" | "EdDSA", options: { pin?: KeyObject; keyId?: string; timeoutMs?: number } = {}) {
  return new AwsKmsSigner({
    keyId: options.keyId ?? (alg === "ES256" ? "kms-es-1" : "kms-ed-1"),
    alg,
    arn: parseKeyArn(fake.key.arn)!,
    publicKey: options.pin ?? fake.key.publicKey,
    timeoutMs: options.timeoutMs ?? 2_000,
    apiFactory: async () => fake,
  });
}

const open: Fixture[] = [];
afterEach(async () => {
  while (open.length) await open.pop()!.close();
});

describe("AwsKmsSigner", () => {
  it("turns a high-S DER ECDSA signature from KMS into low-S r||s that verifies", async () => {
    const fake = new FakeKms(fakeKey("ES256"));
    const signer = signerFor(fake, "ES256");
    await signer.verify();
    const payload = Buffer.from("caar test payload");
    for (let i = 0; i < 4; i += 1) {
      const sig = Buffer.from(await signer.sign(payload));
      expect(sig.length).toBe(64);
      expect(es256SignatureIsCanonical(sig)).toBe(true);
      verifyBytes(fake.key.publicKey, sig.toString("base64url"), payload, "capcert");
    }
    const last = fake.signCalls.at(-1)!;
    expect(last.messageType).toBe("DIGEST");
    expect(last.signingAlgorithm).toBe("ECDSA_SHA_256");
    expect(last.message.equals(createHash("sha256").update(payload).digest())).toBe(true);
  });

  it("signs Ed25519 RAW and refuses documents over the 4096-byte KMS limit without calling KMS", async () => {
    const fake = new FakeKms(fakeKey("EdDSA"));
    const signer = signerFor(fake, "EdDSA");
    await signer.verify();
    const payload = Buffer.alloc(4096, 0x61);
    const sig = Buffer.from(await signer.sign(payload));
    verifyBytes(fake.key.publicKey, sig.toString("base64url"), payload, "capcert");
    expect(fake.signCalls.at(-1)!.messageType).toBe("RAW");
    expect(fake.signCalls.at(-1)!.signingAlgorithm).toBe("ED25519_SHA_512");
    const calls = fake.signCalls.length;
    await expect(signer.sign(Buffer.alloc(4097))).rejects.toMatchObject({ code: "kms_message_too_large" });
    expect(fake.signCalls.length).toBe(calls);
  });

  it("refuses to sign before startup verification", async () => {
    const fake = new FakeKms(fakeKey("ES256"));
    const signer = signerFor(fake, "ES256");
    await expect(signer.sign(Buffer.from("x"))).rejects.toMatchObject({ code: "kms_not_verified" });
    expect(fake.signCalls.length).toBe(0);
  });

  it("fails closed at startup on any mismatch with the pinned configuration", async () => {
    const cases: Array<[string, (fake: FakeKms) => void, RegExp, KeyObject?]> = [
      ["pin", () => undefined, /does not match the pinned public_key/, generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey],
      ["reported key", (f) => (f.reportPublicKey = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey), /pinned public_key/],
      ["key spec", (f) => (f.key.keySpec = "ECC_NIST_P384"), /KeySpec/],
      ["usage", (f) => (f.key.keyUsage = "ENCRYPT_DECRYPT"), /SIGN_VERIFY/],
      ["algorithms", (f) => (f.key.algs = ["ECDSA_SHA_384"]), /ECDSA_SHA_256/],
      ["arn", (f) => (f.reportArn = OTHER_ARN), /different key ARN/],
      ["outage", (f) => (f.outage = true), /GetPublicKey failed/],
      ["probe", (f) => (f.wrongKeySignature = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey), /signing probe/],
    ];
    for (const [name, mutate, message, pin] of cases) {
      const fake = new FakeKms(fakeKey("ES256"));
      mutate(fake);
      const signer = signerFor(fake, "ES256", pin ? { pin } : {});
      const err = await signer.verify().then(
        () => null,
        (e: unknown) => e,
      );
      expect(err, name).toBeInstanceOf(ConfigError);
      expect(String((err as Error).message), name).toMatch(message);
      expect(String((err as Error).message), name).not.toContain(ACCOUNT);
      expect(signer.isVerified, name).toBe(false);
      await expect(signer.sign(Buffer.from("x")), name).rejects.toBeInstanceOf(RemoteSignerError);
    }
  });

  it("rejects bad sign responses and outages after startup", async () => {
    const fake = new FakeKms(fakeKey("ES256"));
    const signer = signerFor(fake, "ES256", { timeoutMs: 100 });
    await signer.verify();

    fake.wrongKeySignature = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
    await expect(signer.sign(Buffer.from("x"))).rejects.toMatchObject({ code: "kms_bad_response" });
    fake.wrongKeySignature = null;

    fake.responseAlg = "ECDSA_SHA_384";
    await expect(signer.sign(Buffer.from("x"))).rejects.toMatchObject({ code: "kms_bad_response" });
    fake.responseAlg = null;

    fake.outage = true;
    const err = (await signer.sign(Buffer.from("x")).catch((e: unknown) => e)) as RemoteSignerError;
    expect(err).toMatchObject({ code: "kms_unavailable", keyId: "kms-es-1" });
    expect(err.message).not.toContain("arn:");
    expect(err.message).not.toContain("Throttling");
    fake.outage = false;

    fake.hang = true;
    const started = Date.now();
    await expect(signer.sign(Buffer.from("x"))).rejects.toMatchObject({ code: "kms_unavailable" });
    expect(Date.now() - started).toBeLessThan(2_000);
    fake.hang = false;

    const ok = Buffer.from(await signer.sign(Buffer.from("x")));
    expect(ok.length).toBe(64);
  });
});

describe("AWS SDK adapter", () => {
  it("maps the two commands and passes the abort signal", async () => {
    const sent: Array<{ name: string; input: Record<string, unknown>; signal: unknown }> = [];
    class GetPublicKeyCommand {
      constructor(readonly input: Record<string, unknown>) {}
    }
    class SignCommand {
      constructor(readonly input: Record<string, unknown>) {}
    }
    const client = {
      async send(cmd: { input: Record<string, unknown> }, opts: { abortSignal?: unknown }) {
        sent.push({ name: cmd.constructor.name, input: cmd.input, signal: opts.abortSignal });
        if (cmd instanceof GetPublicKeyCommand) {
          return { KeyId: ARN, PublicKey: new Uint8Array([1]), KeySpec: "ECC_NIST_P256", KeyUsage: "SIGN_VERIFY", SigningAlgorithms: ["ECDSA_SHA_256", 7] };
        }
        return { KeyId: ARN, Signature: new Uint8Array([2]), SigningAlgorithm: "ECDSA_SHA_256" };
      },
    };
    const sdk = { KMSClient: class {}, GetPublicKeyCommand, SignCommand };
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const api = awsSdkKmsApi(sdk as any, client as any);
    const controller = new AbortController();
    const info = await api.getPublicKey(ARN, controller.signal);
    expect(info).toMatchObject({ keyArn: ARN, keySpec: "ECC_NIST_P256", keyUsage: "SIGN_VERIFY", signingAlgorithms: ["ECDSA_SHA_256"] });
    const digest = new Uint8Array(32);
    const out = await api.sign({ keyArn: ARN, message: digest, messageType: "DIGEST", signingAlgorithm: "ECDSA_SHA_256" }, controller.signal);
    expect(out.signature).toEqual(new Uint8Array([2]));
    expect(sent[0]).toMatchObject({ name: "GetPublicKeyCommand", input: { KeyId: ARN }, signal: controller.signal });
    expect(sent[1]).toMatchObject({
      name: "SignCommand",
      input: { KeyId: ARN, Message: digest, MessageType: "DIGEST", SigningAlgorithm: "ECDSA_SHA_256" },
      signal: controller.signal,
    });
  });

  it("reports a missing optional SDK as a configuration error", async () => {
    let installed = true;
    try {
      await import("@aws-sdk/client-kms" as string);
    } catch {
      installed = false;
    }
    if (installed) return;
    await expect(awsKmsApiFromSdk("us-east-1")).rejects.toThrow(/optional @aws-sdk\/client-kms/);
  });
});

function kmsKeysEnv(fake: FakeKms, extra: Record<string, unknown> = {}, kms: Record<string, unknown> = {}): string {
  return JSON.stringify({
    active_key_id: "kms-es-1",
    keys: [
      {
        key_id: "kms-es-1",
        alg: "ES256",
        public_key: publicKeyB64u(fake.key.publicKey),
        kms: { provider: "aws", key_arn: fake.key.arn, ...kms },
        ...extra,
      },
    ],
  });
}

function prodEnv(keys: string, extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    CAAR_ISSUER_MODE: "production",
    CAAR_ISSUER_PARTY_ID: "pty_caar",
    CAAR_ISSUER_EPOCH: "1",
    CAAR_ISSUER_ADMIN_KEY: ADMIN_KEY,
    DATABASE_URL: "postgres://issuer:secret@127.0.0.1:5432/caar",
    CAAR_ISSUER_KEYS: keys,
    ...rootEnvForKeys(keys, extra),
    ...extra,
  };
}

/** Delegate every key in a CAAR_ISSUER_KEYS JSON (pinned public_key or decrypted PEM). */
function rootEnvForKeys(keys: string, extra: NodeJS.ProcessEnv): Record<string, string> {
  const parsed = JSON.parse(keys) as { keys: Array<Record<string, unknown>> };
  const entries: Array<{ keyId: string; alg: string; publicKey: string }> = [];
  for (const item of parsed.keys) {
    try {
      entries.push(entryFor(item));
    } catch {
      // Malformed entries are what some tests check; they get no delegation.
    }
  }
  return entries.length === 0 ? {} : rootEnv(entries);
  function entryFor(item: Record<string, unknown>): { keyId: string; alg: string; publicKey: string } {
    {
      let publicKey = item.public_key as string | undefined;
      if (publicKey === undefined) {
        const passphrase = (item.passphrase as string | undefined) ?? extra[String(item.passphrase_env)] ?? "";
        publicKey = publicKeyB64u(createPublicKey(createPrivateKey({ key: String(item.encrypted_pkcs8_pem), passphrase })));
      }
      return { keyId: String(item.key_id), alg: String(item.alg), publicKey };
    }
  }
}

describe("kms key configuration", () => {
  it("loads a pinned kms entry, keeps the ARN out of key ids and logs", () => {
    const fake = new FakeKms(fakeKey("ES256"));
    const lines: string[] = [];
    const config = loadConfig(prodEnv(kmsKeysEnv(fake)), createLogger((l) => lines.push(l)), {
      kmsApiFactory: async () => fake,
    });
    expect(config.keys.activeKeyId).toBe("kms-es-1");
    expect(config.allowLocalKeys).toBe(false);
    const described = describeIssuerKeys(config.keys);
    expect(described[0]).toMatchObject({ key_id: "kms-es-1", source: "aws-kms" });
    expect(String(described[0]!.kms_key)).toMatch(/^aws-kms:us-east-1:[A-Za-z0-9_-]{12}$/);
    const joined = lines.join("\n");
    expect(joined).toContain("issuer_keys_loaded");
    expect(joined).not.toContain("arn:");
    expect(joined).not.toContain(ACCOUNT);
    expect(describeKmsKey(parseKeyArn(ARN)!)).not.toContain(ACCOUNT);
  });

  it("rejects aliases, missing pins, PEM material and unknown fields on kms entries", () => {
    const fake = new FakeKms(fakeKey("ES256"));
    const load = (keys: string) => () => loadIssuerKeys(prodEnv(keys), { mode: "production", epoch: 1, kmsApiFactory: async () => fake });
    expect(load(kmsKeysEnv(fake, {}, { key_arn: `arn:aws:kms:us-east-1:${ACCOUNT}:alias/caar` }))).toThrow(/aliases/);
    expect(load(kmsKeysEnv(fake, {}, { key_arn: "alias/caar" }))).toThrow(/aliases/);
    expect(load(kmsKeysEnv(fake, { public_key: undefined }))).toThrow(/pinned public_key/);
    expect(load(kmsKeysEnv(fake, { passphrase: "nope" }))).toThrow(/unknown fields/);
    expect(load(kmsKeysEnv(fake, { encrypted_pkcs8_pem: "nope" }))).toThrow(/unknown fields/);
    expect(load(kmsKeysEnv(fake, {}, { provider: "gcp" }))).toThrow(/provider/);
    expect(load(kmsKeysEnv(fake, {}, { access_key_id: "AKIA" }))).toThrow(/unknown fields/);
    expect(load(kmsKeysEnv(fake, {}, { timeout_ms: 5 }))).toThrow(/timeout_ms/);
    expect(load(kmsKeysEnv(fake, { key_id: ARN }))).toThrow();
    expect(load(kmsKeysEnv(fake, { public_key: publicKeyB64u(generateKeyPairSync("ed25519").publicKey) }))).toThrow();
  });

  it("production refuses local PEM keys unless CAAR_ISSUER_ALLOW_LOCAL_KEYS=1", () => {
    const { privateKey } = generateKeyPairSync("ed25519");
    const pem = privateKey.export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: "pass-phrase-123" }) as string;
    const keys = JSON.stringify({
      active_key_id: "ed-1",
      keys: [{ key_id: "ed-1", alg: "EdDSA", encrypted_pkcs8_pem: pem, passphrase_env: "PASS" }],
    });
    const lines: string[] = [];
    const logger = createLogger((l) => lines.push(l));
    expect(() => loadConfig(prodEnv(keys, { PASS: "pass-phrase-123" }), logger)).toThrow(/CAAR_ISSUER_ALLOW_LOCAL_KEYS/);
    const config = loadConfig(prodEnv(keys, { PASS: "pass-phrase-123", CAAR_ISSUER_ALLOW_LOCAL_KEYS: "1" }), logger);
    expect(config.allowLocalKeys).toBe(true);
    expect(lines.join("\n")).toContain("issuer_local_keys_allowed");
    expect(lines.join("\n")).not.toContain("pass-phrase-123");
    expect(lines.join("\n")).not.toContain("PRIVATE KEY");
  });
});

describe("issuance with a KMS key", () => {
  async function bootKms(fake: FakeKms, logs?: string[]) {
    const signer = signerFor(fake, "ES256");
    const published = publishKey(signer);
    const fixture = await startFixture({ remote: { signer, published }, ...(logs ? { logs } : {}) });
    open.push(fixture);
    return { fixture, signer };
  }

  it("verifies at startup, issues certs with the short key id, and never writes the ARN", async () => {
    const fake = new FakeKms(fakeKey("ES256"));
    const { fixture, signer } = await bootKms(fake);
    expect(signer.isVerified).toBe(true);
    const subject = generatePrivateKey();
    const apiKey = await adminCreateClient(fixture.url, "ten-exchange", callerPolicy(subject));
    const issued = await postIssue(fixture.url, apiKey, subject, {});
    expect(issued.status).toBe(201);
    const cert = issued.json.capcert!;
    expect(cert.issuer_key_id).toBe("kms-es-1");
    expect(JSON.stringify(cert)).not.toContain("arn:");
    expect(JSON.stringify(cert)).not.toContain(ACCOUNT);
    expect(Buffer.from(cert.signature, "base64url").length).toBe(64);

    const trust = (await (await fetch(`${fixture.url}/v1/trust`)).json()) as TrustDocumentV1;
    expect(trust.active_key_id).toBe("kms-es-1");
    const text = JSON.stringify(trust);
    expect(text).not.toContain("arn:");
    expect(text).not.toContain(ACCOUNT);
    const { signatures, ...signed } = trust;
    const sig = signatures.find((s) => s.key_id === "kms-es-1")!;
    verifyBytes(loadPublicKey(trust.delegations.find((k) => k.key_id === "kms-es-1")!.public_key), sig.signature, canonicalize(signed), "capcert");
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const verified = verifyCapcert(cert as any, new TrustAnchorRegistry([rootedTenBackend(trust, rootKeyOf(fixture.root), { partyId: PARTY_ID })]));
    expect(verified.subject_id).toBe("adapter-1");
    expect(fixture.logs.join("\n")).not.toContain("arn:");
  });

  it("returns 503 and stores nothing when KMS is down", async () => {
    const fake = new FakeKms(fakeKey("ES256"));
    const logs: string[] = [];
    const { fixture } = await bootKms(fake, logs);
    const subject = generatePrivateKey();
    const apiKey = await adminCreateClient(fixture.url, "ten-exchange", callerPolicy(subject));
    fake.outage = true;
    const issued = await postIssue(fixture.url, apiKey, subject, {}, { idempotencyKey: "k-1" });
    expect(issued.status).toBe(503);
    expect(issued.json.error).toBe("unavailable");
    expect(issued.json.capcert).toBeUndefined();
    expect(JSON.stringify(issued.json)).not.toContain("Throttling");
    const audit = await fixture.store.recentAudit(100);
    expect(audit.some((event) => event.event === "issued")).toBe(false);
    expect(await fixture.store.findIdempotent("ten-exchange", "k-1")).toBeNull();
    const joined = logs.join("\n");
    expect(joined).toContain("signer_unavailable");
    expect(joined).toContain("kms_unavailable");
    expect(joined).not.toContain("arn:");

    fake.outage = false;
    const retry = await postIssue(fixture.url, apiKey, subject, {}, { idempotencyKey: "k-1" });
    expect(retry.status).toBe(201);
  });

  it("does not start when the KMS key fails verification", async () => {
    const fake = new FakeKms(fakeKey("ES256"));
    fake.reportPublicKey = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey;
    await expect(bootKms(fake)).rejects.toBeInstanceOf(ConfigError);
  });
});

describe("log redaction", () => {
  it("strips the account id and key from any ARN in a log line", () => {
    const lines: string[] = [];
    const logger = createLogger((l) => lines.push(l));
    logger.error("oops", { detail: `failed for ${ARN} today`, nested: { a: [ARN] } });
    const joined = lines.join("\n");
    expect(joined).not.toContain(ACCOUNT);
    expect(joined).not.toContain("1234abcd");
    expect(joined).toContain("arn:aws:kms:us-east-1:[account]:[redacted]");
  });
});

// Keep the fake factory type honest.
const _factory: KmsApiFactory = async () => new FakeKms(fakeKey("EdDSA"));
void _factory;
