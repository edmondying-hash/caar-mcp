/**
 * Root ceremony CLI (`npm run ceremony -- <command>` or `caar-root-ceremony`).
 *
 * Run locally by the root holder with their own MFA'd AWS session. The
 * online issuer never runs this and never holds root credentials.
 *
 *   pin       --root <spec> --key-id <id>                      print the root pin
 *   delegate  --root <spec> --pin <file> --party <id> --epoch <n>
 *             --key-id <id> --alg <alg> --public-key <b64u>
 *             [--days 30] [--max-days 30] [--not-before <rfc3339>]
 *             [--out <file>] [--append <delegations.json>]
 *   revoke    --root <spec> --pin <file> --party <id> --key-id <id>
 *             --alg <alg> --public-key <b64u> --reason <text> [--out <file>]
 *   verify    --pin <file> [--delegations <file>] [--revocations <file>]
 *             [--trust <file>] [--party <id>] [--max-days 30]
 *   keygen    --out <pem> [--alg EdDSA|ES256|ML-DSA-65]   software root (tests, demos)
 *
 * Root spec: `kms:<key ARN>` (AWS KMS, disabled at rest) or
 * `software:<encrypted PKCS#8 PEM path>` with the passphrase in
 * `CAAR_ROOT_PASSPHRASE`. For KMS the flow is: DescribeKey, EnableKey, wait
 * for Enabled, check the key against the pin, sign, and in a `finally` block
 * DisableKey and confirm Disabled. Output documents go to stdout or `--out`;
 * progress goes to stderr. Secrets and the key ARN are never printed.
 */

import { rootKeyFingerprint } from "./config.js";
import { createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from "node:crypto";
import fs from "node:fs";
import { parseArgs } from "node:util";
import {
  ALG_EDDSA,
  ALG_ES256,
  ALG_MLDSA65,
  DEFAULT_MAX_DELEGATION_SECONDS,
  Ed25519Signer,
  ES256Signer,
  HARD_MAX_DELEGATION_SECONDS,
  PqSigner,
  RootKey,
  loadPublicKey,
  parseTime,
  publicKeyB64u,
  signDelegationAsync,
  signRootRevocationAsync,
  verifyDelegation,
  verifyRootRevocation,
  verifyTrustDocument,
  type Signer,
} from "caar-mcp";
import { ConfigError } from "./http-error.js";
import {
  AWS_KMS_SDK,
  AwsKmsSigner,
  describeKmsKey,
  parseKeyArn,
  type KmsAlg,
  type KmsKeyApi,
  type ParsedKeyArn,
} from "./kms.js";

/** KMS calls the ceremony needs on top of the issuer's GetPublicKey and Sign. */
export interface RootKmsApi extends KmsKeyApi {
  describeKey(keyArn: string, signal: AbortSignal): Promise<{ keyState: string | undefined }>;
  enableKey(keyArn: string, signal: AbortSignal): Promise<void>;
  disableKey(keyArn: string, signal: AbortSignal): Promise<void>;
}

export type RootKmsFactory = (region: string) => Promise<RootKmsApi>;

export interface CeremonyIo {
  env: NodeJS.ProcessEnv;
  stdout(text: string): void;
  stderr(text: string): void;
  kmsFactory?: RootKmsFactory;
  sleep?(ms: number): Promise<void>;
  now?(): Date;
}

interface SdkModule {
  KMSClient: new (config: Record<string, unknown>) => {
    send(command: unknown, options?: { abortSignal?: AbortSignal }): Promise<Record<string, unknown>>;
  };
  GetPublicKeyCommand: new (input: Record<string, unknown>) => unknown;
  SignCommand: new (input: Record<string, unknown>) => unknown;
  DescribeKeyCommand: new (input: Record<string, unknown>) => unknown;
  EnableKeyCommand: new (input: Record<string, unknown>) => unknown;
  DisableKeyCommand: new (input: Record<string, unknown>) => unknown;
}

/** Default: the optional AWS SDK with the caller's own credential chain (their MFA'd session). */
export const rootKmsFromSdk: RootKmsFactory = async (region) => {
  let sdk: SdkModule;
  try {
    const specifier: string = AWS_KMS_SDK;
    sdk = (await import(specifier)) as SdkModule;
  } catch {
    throw new ConfigError(`the KMS root ceremony needs ${AWS_KMS_SDK} (npm install ${AWS_KMS_SDK})`);
  }
  const client = new sdk.KMSClient({ region, maxAttempts: 3 });
  const bytes = (value: unknown): Uint8Array | undefined => (value instanceof Uint8Array ? value : undefined);
  const text = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined);
  return {
    async getPublicKey(keyArn, signal) {
      const out = await client.send(new sdk.GetPublicKeyCommand({ KeyId: keyArn }), { abortSignal: signal });
      return {
        keyArn: text(out.KeyId),
        publicKeyDer: bytes(out.PublicKey),
        keySpec: text(out.KeySpec),
        keyUsage: text(out.KeyUsage),
        signingAlgorithms: Array.isArray(out.SigningAlgorithms)
          ? out.SigningAlgorithms.filter((item): item is string => typeof item === "string")
          : [],
      };
    },
    async sign(input, signal) {
      const out = await client.send(
        new sdk.SignCommand({
          KeyId: input.keyArn,
          Message: input.message,
          MessageType: input.messageType,
          SigningAlgorithm: input.signingAlgorithm,
        }),
        { abortSignal: signal },
      );
      return { keyArn: text(out.KeyId), signature: bytes(out.Signature), signingAlgorithm: text(out.SigningAlgorithm) };
    },
    async describeKey(keyArn, signal) {
      const out = await client.send(new sdk.DescribeKeyCommand({ KeyId: keyArn }), { abortSignal: signal });
      const meta = out.KeyMetadata as Record<string, unknown> | undefined;
      return { keyState: text(meta?.KeyState) };
    },
    async enableKey(keyArn, signal) {
      await client.send(new sdk.EnableKeyCommand({ KeyId: keyArn }), { abortSignal: signal });
    },
    async disableKey(keyArn, signal) {
      await client.send(new sdk.DisableKeyCommand({ KeyId: keyArn }), { abortSignal: signal });
    },
  };
};

function readText(path: string, what: string): string {
  try {
    return fs.readFileSync(path, "utf8");
  } catch {
    throw new ConfigError(`${what} could not be read`);
  }
}

function readJsonFile(path: string, what: string): unknown {
  try {
    return JSON.parse(readText(path, what));
  } catch (err) {
    if (err instanceof ConfigError) {
      throw err;
    }
    throw new ConfigError(`${what} is not valid JSON`);
  }
}

function listOf(value: unknown, field: string): unknown[] {
  if (Array.isArray(value)) {
    return value;
  }
  if (typeof value === "object" && value !== null && Array.isArray((value as Record<string, unknown>)[field])) {
    return (value as Record<string, unknown[]>)[field]!;
  }
  throw new ConfigError(`expected a JSON list or {"${field}": [...]}`);
}

function need(values: Record<string, string | undefined>, name: string): string {
  const value = values[name];
  if (value === undefined || value === "") {
    throw new ConfigError(`--${name} is required`);
  }
  return value;
}

/** `--days`-style option to seconds; `fallbackDays` when unset. */
function days(raw: string | undefined, fallbackDays: number, name: string): number {
  if (raw === undefined) {
    return Math.round(fallbackDays * 86_400);
  }
  if (!/^[0-9]+(\.[0-9]+)?$/.test(raw)) {
    throw new ConfigError(`--${name} must be a number of days`);
  }
  return Math.round(Number(raw) * 86_400);
}

function softwareSigner(path: string, env: NodeJS.ProcessEnv, keyId: string): Signer {
  const passphrase = env.CAAR_ROOT_PASSPHRASE;
  if (passphrase === undefined || passphrase.length < 12) {
    throw new ConfigError("set CAAR_ROOT_PASSPHRASE (12+ characters) for a software root");
  }
  let key: KeyObject;
  try {
    key = createPrivateKey({ key: readText(path, "software root"), format: "pem", passphrase });
  } catch (err) {
    if (err instanceof ConfigError) {
      throw err;
    }
    throw new ConfigError("software root could not be decrypted");
  }
  if (key.asymmetricKeyType === "ed25519") {
    return new Ed25519Signer(key, keyId);
  }
  if (key.asymmetricKeyType === "ec") {
    return new ES256Signer(key, keyId);
  }
  try {
    return new PqSigner(key, keyId);
  } catch {
    throw new ConfigError("software root key type is not supported");
  }
}

const KMS_STATE_WAIT_MS = 1_000;
const KMS_STATE_POLLS = 30;
const CALL_TIMEOUT_MS = 10_000;

async function timed<T>(run: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), CALL_TIMEOUT_MS);
  timer.unref?.();
  try {
    return await run(controller.signal);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Run `use` with the root signer. For a KMS root: enable, verify against the
 * pin, run, and always disable again (with retries) before returning.
 */
export async function withRoot<T>(
  spec: string,
  pin: RootKey,
  io: CeremonyIo,
  use: (signer: Signer) => Promise<T>,
): Promise<T> {
  if (spec.startsWith("software:")) {
    const signer = softwareSigner(spec.slice("software:".length), io.env, pin.keyId);
    if (signer.publicKeyB64u() !== pin.publicKey || signer.alg !== pin.alg) {
      throw new ConfigError("software root does not match the pin");
    }
    return use(signer);
  }
  if (!spec.startsWith("kms:")) {
    throw new ConfigError("--root must be kms:<key ARN> or software:<pem path>");
  }
  const arn: ParsedKeyArn | null = parseKeyArn(spec.slice("kms:".length));
  if (arn === null) {
    throw new ConfigError("--root kms: needs a full key ARN (not an alias)");
  }
  if (pin.alg !== ALG_EDDSA && pin.alg !== ALG_ES256) {
    throw new ConfigError("a KMS root must be EdDSA or ES256 in this release");
  }
  return withEnabledKms(arn, io, async (api) => {
    const signer = new AwsKmsSigner({
      keyId: pin.keyId,
      alg: pin.alg as KmsAlg,
      arn,
      publicKey: loadPublicKey(pin.publicKey, pin.alg) as KeyObject,
      apiFactory: async () => api,
    });
    // Same check as the issuer's startup: key spec, usage and a probe signature under the pin.
    await signer.verify();
    return use(signer);
  });
}

/**
 * Enable the KMS root, run `use`, and always disable it again in `finally`
 * (with retries, confirmed by DescribeKey). The window is seconds long.
 */
export async function withEnabledKms<T>(
  arn: ParsedKeyArn,
  io: CeremonyIo,
  use: (api: RootKmsApi) => Promise<T>,
): Promise<T> {
  const label = describeKmsKey(arn);
  const sleep = io.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const api = await (io.kmsFactory ?? rootKmsFromSdk)(arn.region);
  const state = async (): Promise<string | undefined> =>
    (await timed((signal) => api.describeKey(arn.arn, signal))).keyState;

  const before = await state();
  if (before !== "Disabled" && before !== "Enabled") {
    throw new ConfigError(`root ${label} is in state ${before ?? "unknown"}; refusing to continue`);
  }
  if (before === "Enabled") {
    io.stderr(`WARNING: root ${label} was already ENABLED before this ceremony. Investigate CloudTrail.\n`);
  }
  try {
    io.stderr(`enabling root ${label}\n`);
    await timed((signal) => api.enableKey(arn.arn, signal));
    let polls = 0;
    while ((await state()) !== "Enabled") {
      polls += 1;
      if (polls >= KMS_STATE_POLLS) {
        throw new ConfigError(`root ${label} did not become Enabled`);
      }
      await sleep(KMS_STATE_WAIT_MS);
    }
    return await use(api);
  } finally {
    let disabled = false;
    for (let attempt = 1; attempt <= 5 && !disabled; attempt += 1) {
      try {
        await timed((signal) => api.disableKey(arn.arn, signal));
        disabled = (await state()) === "Disabled";
      } catch {
        disabled = false;
      }
      if (!disabled) {
        await sleep(KMS_STATE_WAIT_MS * attempt);
      }
    }
    if (disabled) {
      io.stderr(`root ${label} is disabled again\n`);
    } else {
      io.stderr(
        `ERROR: root ${label} could NOT be confirmed disabled. Disable it now: ` +
          "aws kms disable-key --key-id <root key ARN>. The EventBridge safety net will also disable it.\n",
      );
      process.exitCode = 3;
    }
  }
}

function emit(io: CeremonyIo, out: string | undefined, value: unknown): void {
  const text = `${JSON.stringify(value, null, 2)}\n`;
  if (out === undefined) {
    io.stdout(text);
  } else {
    fs.writeFileSync(out, text, { mode: 0o644 });
    io.stderr(`wrote ${out}\n`);
  }
}

function loadPin(values: Record<string, string | undefined>): RootKey {
  try {
    return RootKey.fromJson(readJsonFile(need(values, "pin"), "--pin"));
  } catch (err) {
    if (err instanceof ConfigError) {
      throw err;
    }
    throw new ConfigError("--pin must hold {key_id, alg, public_key}");
  }
}

const OPTIONS = {
  root: { type: "string" },
  pin: { type: "string" },
  party: { type: "string" },
  epoch: { type: "string" },
  "key-id": { type: "string" },
  alg: { type: "string" },
  "public-key": { type: "string" },
  days: { type: "string" },
  "max-days": { type: "string" },
  "not-before": { type: "string" },
  reason: { type: "string" },
  out: { type: "string" },
  append: { type: "string" },
  delegations: { type: "string" },
  revocations: { type: "string" },
  trust: { type: "string" },
} as const;

export async function runCeremony(argv: string[], io: CeremonyIo): Promise<number> {
  const [command, ...rest] = argv;
  let values: Record<string, string | undefined>;
  try {
    values = parseArgs({ args: rest, options: OPTIONS, strict: true, allowPositionals: false }).values as Record<
      string,
      string | undefined
    >;
  } catch (err) {
    io.stderr(`${err instanceof Error ? err.message : "bad arguments"}\n`);
    return 2;
  }
  const now = io.now?.() ?? new Date();
  try {
    switch (command) {
      case "keygen": {
        const out = need(values, "out");
        const alg = values.alg ?? ALG_EDDSA;
        const passphrase = io.env.CAAR_ROOT_PASSPHRASE;
        if (passphrase === undefined || passphrase.length < 12) {
          throw new ConfigError("set CAAR_ROOT_PASSPHRASE (12+ characters)");
        }
        const pair =
          alg === ALG_EDDSA
            ? generateKeyPairSync("ed25519")
            : alg === ALG_ES256
              ? generateKeyPairSync("ec", { namedCurve: "P-256" })
              : alg === ALG_MLDSA65
                ? generateKeyPairSync("ml-dsa-65" as never)
                : null;
        if (pair === null) {
          throw new ConfigError("--alg must be EdDSA, ES256 or ML-DSA-65 for a software root");
        }
        const pem = pair.privateKey.export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase });
        fs.writeFileSync(out, pem, { mode: 0o600 });
        io.stderr(`wrote encrypted software root to ${out} (tests and demos only; production uses KMS)\n`);
        return 0;
      }
      case "pin": {
        const keyId = need(values, "key-id");
        const spec = need(values, "root");
        if (spec.startsWith("software:")) {
          const signer = softwareSigner(spec.slice("software:".length), io.env, keyId);
          emit(io, values.out, new RootKey(keyId, signer.publicKeyB64u(), signer.alg).toJson());
          return 0;
        }
        const arn = parseKeyArn(spec.slice("kms:".length));
        if (!spec.startsWith("kms:") || arn === null) {
          throw new ConfigError("--root must be kms:<key ARN> or software:<pem path>");
        }
        const alg = need(values, "alg");
        // GetPublicKey needs the key enabled, so this is a short ceremony too.
        const info = await withEnabledKms(arn, io, (api) => timed((signal) => api.getPublicKey(arn.arn, signal)));
        if (info.publicKeyDer === undefined) {
          throw new ConfigError("KMS returned no public key");
        }
        const pub = createPublicKey({ key: Buffer.from(info.publicKeyDer), format: "der", type: "spki" });
        const pin = new RootKey(keyId, publicKeyB64u(pub), alg);
        emit(io, values.out, pin.toJson());
        io.stderr("compare this pin out of band before you publish it (CAAR_ISSUER_ROOT)\n");
        return 0;
      }
      case "delegate": {
        const pin = loadPin(values);
        const maxSeconds = days(values["max-days"], DEFAULT_MAX_DELEGATION_SECONDS / 86_400, "max-days");
        if (maxSeconds > HARD_MAX_DELEGATION_SECONDS) {
          throw new ConfigError("--max-days exceeds the 90-day hard cap");
        }
        const lifetime = days(values.days, maxSeconds / 86_400, "days");
        const epoch = Number(need(values, "epoch"));
        const notBefore = values["not-before"] === undefined ? now : parseTime(values["not-before"], "not_before");
        const doc = await withRoot(need(values, "root"), pin, io, (signer) =>
          signDelegationAsync(signer, {
            rootKeyId: pin.keyId,
            partyId: need(values, "party"),
            epoch,
            keyId: need(values, "key-id"),
            alg: need(values, "alg"),
            publicKey: need(values, "public-key"),
            notBefore,
            lifetimeSeconds: lifetime,
            maxLifetimeSeconds: maxSeconds,
          }),
        );
        const checked = verifyDelegation(doc, pin, { maxLifetimeSeconds: maxSeconds });
        io.stderr(
          `delegation ${checked.delegationId}: ${checked.keyId} valid ${checked.notBefore.toISOString()} to ${checked.notAfter.toISOString()}\n`,
        );
        if (values.append !== undefined) {
          const existing = fs.existsSync(values.append) ? listOf(readJsonFile(values.append, "--append"), "delegations") : [];
          // Keep only delegations that still verify and have not expired.
          const kept = existing.filter((item) => {
            try {
              return verifyDelegation(item, pin, { maxLifetimeSeconds: HARD_MAX_DELEGATION_SECONDS }).notAfter > now;
            } catch {
              return false;
            }
          });
          emit(io, values.append, [...kept, doc]);
        } else {
          emit(io, values.out, doc);
        }
        return 0;
      }
      case "revoke": {
        const pin = loadPin(values);
        const doc = await withRoot(need(values, "root"), pin, io, (signer) =>
          signRootRevocationAsync(signer, {
            rootKeyId: pin.keyId,
            partyId: need(values, "party"),
            keyId: need(values, "key-id"),
            alg: need(values, "alg"),
            publicKey: need(values, "public-key"),
            reason: need(values, "reason"),
            revokedAt: now,
          }),
        );
        const checked = verifyRootRevocation(doc, pin);
        io.stderr(`revocation ${checked.revocationId} for ${checked.keyId}. POST it to /v1/root/revocations.\n`);
        emit(io, values.out, doc);
        return 0;
      }
      case "verify": {
        const pin = loadPin(values);
        const maxSeconds = days(values["max-days"], HARD_MAX_DELEGATION_SECONDS / 86_400, "max-days");
        const report: Record<string, unknown> = { root: pin.toJson(), root_public_key_sha256: rootKeyFingerprint(pin.publicKey) };
        if (values.delegations !== undefined) {
          report.delegations = listOf(readJsonFile(values.delegations, "--delegations"), "delegations").map((item) => {
            const d = verifyDelegation(item, pin, { maxLifetimeSeconds: maxSeconds, partyId: values.party ?? null });
            return {
              delegation_id: d.delegationId,
              key_id: d.keyId,
              alg: d.alg,
              not_before: d.notBefore.toISOString(),
              not_after: d.notAfter.toISOString(),
              valid_now: d.notBefore <= now && now < d.notAfter,
              days_left: Math.max(0, Math.floor((d.notAfter.getTime() - now.getTime()) / 86_400_000)),
            };
          });
        }
        if (values.revocations !== undefined) {
          report.revocations = listOf(readJsonFile(values.revocations, "--revocations"), "revocations").map((item) => {
            const r = verifyRootRevocation(item, pin, { partyId: values.party ?? null });
            return { revocation_id: r.revocationId, key_id: r.keyId, revoked_at: r.revokedAt.toISOString() };
          });
        }
        if (values.trust !== undefined) {
          const doc = verifyTrustDocument(readJsonFile(values.trust, "--trust"), pin, {
            now,
            maxLifetimeSeconds: maxSeconds,
            partyId: values.party ?? null,
          });
          report.trust = { party_id: doc.partyId, epoch: doc.epoch, active_key_id: doc.activeKeyId, ok: true };
        }
        emit(io, values.out, report);
        return 0;
      }
      default:
        io.stderr("usage: caar-root-ceremony keygen|pin|delegate|revoke|verify [options]\n");
        return 2;
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : "ceremony failed";
    io.stderr(`error: ${message}\n`);
    return 1;
  }
}

const invoked = process.argv[1] ?? "";
if (invoked.endsWith("ceremony.js") || invoked.endsWith("ceremony.ts")) {
  void runCeremony(process.argv.slice(2), {
    env: process.env,
    stdout: (text) => process.stdout.write(text),
    stderr: (text) => process.stderr.write(text),
  }).then((code) => {
    process.exitCode = process.exitCode ?? code;
    if (code !== 0) {
      process.exitCode = code;
    }
  });
}
