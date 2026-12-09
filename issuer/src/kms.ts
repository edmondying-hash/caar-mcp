/**
 * Issuer keys held in a cloud KMS. AWS KMS is the only provider in this
 * release, for ES256 (`ECC_NIST_P256`) and EdDSA (`ECC_NIST_EDWARDS25519`).
 *
 * The private key never enters this process. The configuration pins the
 * public key, so the KMS is not trusted to say which key it holds:
 *
 * - At startup `verify()` calls `GetPublicKey` and refuses to continue unless
 *   the returned key ARN, `KeySpec`, `KeyUsage` (`SIGN_VERIFY`), signing
 *   algorithm and SPKI public key all match the configuration. It then signs a
 *   probe and checks it against the pinned key.
 * - Every signature is checked against the pinned key before it is returned.
 *   A KMS that answers with another key, a failed call, a timeout, or a
 *   signature that does not verify raises `RemoteSignerError`. Nothing is
 *   issued (fail closed). There is no fallback key.
 * - ES256: the message is SHA-256 hashed here and sent as `DIGEST` with
 *   `ECDSA_SHA_256`. KMS returns ASN.1 DER with an unnormalized S. It is
 *   converted to 64-byte low-S `r || s`, the wire form caar-mcp verifies.
 * - EdDSA: pure Ed25519 (`ED25519_SHA_512`, `RAW`). KMS accepts at most
 *   4096 bytes for a `RAW` message, so a larger document is refused. Do not
 *   use `ED25519_PH_SHA_512`: it is a different algorithm (Ed25519ph).
 *
 * `@aws-sdk/client-kms` is an optional peer dependency. It is imported only
 * when a `kms` key is configured, so the default local Ed25519 issuer has no
 * extra dependency.
 *
 * Later providers and algorithms (ML-DSA-65, ML-DSA-65-Ed25519 as two KMS keys)
 * add a profile to `AWS_KMS_PROFILES` and, for the hybrid, a signer that holds
 * two `KmsKeyApi` handles. The `Signer` contract stays the same.
 */

import { KeyObject, createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import {
  ALG_EDDSA,
  ALG_ES256,
  canonicalEs256Signature,
  publicKeyB64u,
  type Signer,
} from "caar-mcp";
import { ConfigError } from "./http-error.js";

/** Algorithms a KMS key may hold in this release. */
export type KmsAlg = typeof ALG_EDDSA | typeof ALG_ES256;

export interface AwsKmsProfile {
  keySpec: string;
  signingAlgorithm: string;
  messageType: "RAW" | "DIGEST";
  /** Bytes KMS accepts in `Message` for this profile. */
  maxMessageBytes: number;
}

/** caar-mcp alg -> AWS KMS key spec and signing parameters. */
export const AWS_KMS_PROFILES: Readonly<Record<KmsAlg, AwsKmsProfile>> = Object.freeze({
  [ALG_ES256]: {
    keySpec: "ECC_NIST_P256",
    signingAlgorithm: "ECDSA_SHA_256",
    messageType: "DIGEST",
    maxMessageBytes: Number.MAX_SAFE_INTEGER,
  },
  [ALG_EDDSA]: {
    keySpec: "ECC_NIST_EDWARDS25519",
    signingAlgorithm: "ED25519_SHA_512",
    messageType: "RAW",
    maxMessageBytes: 4096,
  },
});

export const DEFAULT_KMS_TIMEOUT_MS = 5_000;
export const AWS_KMS_SDK = "@aws-sdk/client-kms";

/** A key ARN: `arn:<partition>:kms:<region>:<12-digit account>:key/<key id>`. Aliases are refused. */
const KEY_ARN_RE = /^arn:(aws|aws-cn|aws-us-gov):kms:([a-z]{2}(?:-[a-z]+)+-[0-9]):([0-9]{12}):key\/((?:mrk-)?[A-Za-z0-9-]{1,128})$/;

const PROBE_PREFIX = Buffer.from("caar-issuer/kms-probe/v1\n", "utf8");

export type RemoteSignerCode =
  | "kms_not_verified"
  | "kms_unavailable"
  | "kms_bad_response"
  | "kms_message_too_large";

/**
 * A remote signer refused or failed. The message never contains the key ARN,
 * the account id, credentials, or the provider's error text.
 */
export class RemoteSignerError extends Error {
  readonly code: RemoteSignerCode;
  readonly keyId: string;

  constructor(code: RemoteSignerCode, keyId: string, message: string) {
    super(message);
    this.name = "RemoteSignerError";
    this.code = code;
    this.keyId = keyId;
  }
}

export interface KmsPublicKeyInfo {
  keyArn: string | undefined;
  publicKeyDer: Uint8Array | undefined;
  keySpec: string | undefined;
  keyUsage: string | undefined;
  signingAlgorithms: readonly string[];
}

export interface KmsSignResult {
  keyArn: string | undefined;
  signature: Uint8Array | undefined;
  signingAlgorithm: string | undefined;
}

/** The two KMS operations the issuer uses. The AWS SDK adapter and test fakes implement it. */
export interface KmsKeyApi {
  getPublicKey(keyArn: string, signal: AbortSignal): Promise<KmsPublicKeyInfo>;
  sign(
    input: { keyArn: string; message: Uint8Array; messageType: "RAW" | "DIGEST"; signingAlgorithm: string },
    signal: AbortSignal,
  ): Promise<KmsSignResult>;
}

/** Builds a `KmsKeyApi` for one region. Injected in tests; defaults to the AWS SDK. */
export type KmsApiFactory = (region: string) => Promise<KmsKeyApi>;

export interface ParsedKeyArn {
  arn: string;
  partition: string;
  region: string;
  account: string;
  keyRef: string;
}

export function parseKeyArn(value: unknown): ParsedKeyArn | null {
  if (typeof value !== "string" || value.length > 256) {
    return null;
  }
  const match = KEY_ARN_RE.exec(value);
  if (match === null) {
    return null;
  }
  return { arn: value, partition: match[1]!, region: match[2]!, account: match[3]!, keyRef: match[4]! };
}

/**
 * A short, non-identifying description for logs and diagnostics:
 * `aws-kms:<region>:<sha256(arn) prefix>`. The account id and key id are not shown.
 */
export function describeKmsKey(arn: ParsedKeyArn): string {
  const tag = createHash("sha256").update(arn.arn, "utf8").digest("base64url").slice(0, 12);
  return `aws-kms:${arn.region}:${tag}`;
}

interface SdkModule {
  KMSClient: new (config: Record<string, unknown>) => {
    send(command: unknown, options?: { abortSignal?: AbortSignal }): Promise<Record<string, unknown>>;
  };
  GetPublicKeyCommand: new (input: Record<string, unknown>) => unknown;
  SignCommand: new (input: Record<string, unknown>) => unknown;
}

function asBytes(value: unknown): Uint8Array | undefined {
  return value instanceof Uint8Array ? value : undefined;
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

/** Wrap an AWS SDK v3 module and client. Exported so the adapter can be tested with a fake module. */
export function awsSdkKmsApi(sdk: SdkModule, client: InstanceType<SdkModule["KMSClient"]>): KmsKeyApi {
  return {
    async getPublicKey(keyArn, signal) {
      const out = await client.send(new sdk.GetPublicKeyCommand({ KeyId: keyArn }), { abortSignal: signal });
      const algs = Array.isArray(out.SigningAlgorithms)
        ? out.SigningAlgorithms.filter((item): item is string => typeof item === "string")
        : [];
      return {
        keyArn: asString(out.KeyId),
        publicKeyDer: asBytes(out.PublicKey),
        keySpec: asString(out.KeySpec),
        keyUsage: asString(out.KeyUsage),
        signingAlgorithms: algs,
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
      return {
        keyArn: asString(out.KeyId),
        signature: asBytes(out.Signature),
        signingAlgorithm: asString(out.SigningAlgorithm),
      };
    },
  };
}

/**
 * Default factory: load the optional SDK and build a client for `region`.
 * Credentials come from the SDK default provider chain (environment, shared
 * config, container or instance role). They are never read from CAAR_ISSUER_KEYS.
 */
export const awsKmsApiFromSdk: KmsApiFactory = async (region) => {
  let sdk: SdkModule;
  try {
    // A variable specifier keeps the optional package out of type resolution
    // and out of the default install.
    const specifier: string = AWS_KMS_SDK;
    sdk = (await import(specifier)) as SdkModule;
  } catch {
    throw new ConfigError(`kms issuer keys need the optional ${AWS_KMS_SDK} package`);
  }
  const client = new sdk.KMSClient({ region, maxAttempts: 3 });
  return awsSdkKmsApi(sdk, client);
};

function keyObjectFromDer(der: Uint8Array): KeyObject | null {
  try {
    return createPublicKey({ key: Buffer.from(der), format: "der", type: "spki" });
  } catch {
    return null;
  }
}

function verifyWithPin(alg: KmsAlg, pin: KeyObject, signature: Buffer, payload: Buffer): boolean {
  try {
    if (alg === ALG_ES256) {
      return cryptoVerify("sha256", payload, { key: pin, dsaEncoding: "ieee-p1363" }, signature);
    }
    return cryptoVerify(null, payload, pin, signature);
  } catch {
    return false;
  }
}

export interface AwsKmsSignerOptions {
  keyId: string;
  alg: KmsAlg;
  arn: ParsedKeyArn;
  /** The pinned public key from the configuration. */
  publicKey: KeyObject;
  timeoutMs?: number;
  apiFactory?: KmsApiFactory;
}

/**
 * caar-mcp `Signer` backed by one AWS KMS asymmetric key. `keyId` is the
 * short local id published in the trust document and in CapCerts
 * (`issuer_key_id`); the ARN is never written into a signed document.
 */
export class AwsKmsSigner implements Signer {
  readonly keyId: string;
  readonly alg: KmsAlg;
  readonly provider = "aws-kms" as const;
  readonly reference: string;
  private readonly arn: ParsedKeyArn;
  private readonly pin: KeyObject;
  private readonly pinB64u: string;
  private readonly profile: AwsKmsProfile;
  private readonly timeoutMs: number;
  private readonly apiFactory: KmsApiFactory;
  private api: Promise<KmsKeyApi> | null = null;
  private verified = false;

  constructor(options: AwsKmsSignerOptions) {
    this.keyId = options.keyId;
    this.alg = options.alg;
    this.arn = options.arn;
    this.pin = options.publicKey;
    this.pinB64u = publicKeyB64u(options.publicKey);
    this.profile = AWS_KMS_PROFILES[options.alg];
    this.timeoutMs = options.timeoutMs ?? DEFAULT_KMS_TIMEOUT_MS;
    this.apiFactory = options.apiFactory ?? awsKmsApiFromSdk;
    this.reference = describeKmsKey(options.arn);
  }

  get isVerified(): boolean {
    return this.verified;
  }

  publicKey(): KeyObject {
    return this.pin;
  }

  publicKeyB64u(): string {
    return this.pinB64u;
  }

  private client(): Promise<KmsKeyApi> {
    if (this.api === null) {
      this.api = this.apiFactory(this.arn.region);
      // A failed SDK load is retried on the next call rather than cached.
      this.api.catch(() => {
        this.api = null;
      });
    }
    return this.api;
  }

  private async call<T>(run: (api: KmsKeyApi, signal: AbortSignal) => Promise<T>): Promise<T> {
    const api = await this.client();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    timer.unref?.();
    try {
      return await run(api, controller.signal);
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Startup check. Throws `ConfigError` (the process must not start) on any
   * mismatch with the pinned configuration or if KMS cannot be reached.
   */
  async verify(): Promise<void> {
    const fail = (why: string): never => {
      throw new ConfigError(`kms issuer key '${this.keyId}' ${why}`);
    };
    let info: KmsPublicKeyInfo;
    try {
      info = await this.call((api, signal) => api.getPublicKey(this.arn.arn, signal));
    } catch (err) {
      if (err instanceof ConfigError) {
        throw err;
      }
      return fail("could not be read from KMS (GetPublicKey failed)");
    }
    if (info.keyArn !== this.arn.arn) {
      fail("GetPublicKey returned a different key ARN");
    }
    if (info.keySpec !== this.profile.keySpec) {
      fail(`KeySpec does not match alg ${this.alg}`);
    }
    if (info.keyUsage !== "SIGN_VERIFY") {
      fail("KeyUsage is not SIGN_VERIFY");
    }
    if (!info.signingAlgorithms.includes(this.profile.signingAlgorithm)) {
      fail(`does not support ${this.profile.signingAlgorithm}`);
    }
    const reported = info.publicKeyDer === undefined ? null : keyObjectFromDer(info.publicKeyDer);
    if (reported === null) {
      fail("GetPublicKey returned an unreadable public key");
    }
    let reportedB64u: string;
    try {
      reportedB64u = publicKeyB64u(reported as KeyObject);
    } catch {
      return fail("GetPublicKey returned an unsupported public key");
    }
    if (reportedB64u !== this.pinB64u) {
      fail("public key in KMS does not match the pinned public_key");
    }
    this.verified = true;
    const probe = Buffer.concat([PROBE_PREFIX, Buffer.from(this.keyId, "utf8")]);
    try {
      await this.sign(probe);
    } catch {
      this.verified = false;
      fail("failed the startup signing probe");
    }
  }

  async sign(payload: Uint8Array): Promise<Uint8Array> {
    if (!this.verified) {
      throw new RemoteSignerError("kms_not_verified", this.keyId, "kms signer was not verified at startup");
    }
    const message = Buffer.from(payload);
    if (message.length > this.profile.maxMessageBytes) {
      throw new RemoteSignerError(
        "kms_message_too_large",
        this.keyId,
        `document is larger than ${this.profile.maxMessageBytes} bytes, the KMS limit for ${this.alg}`,
      );
    }
    const kmsMessage =
      this.profile.messageType === "DIGEST" ? createHash("sha256").update(message).digest() : message;
    let result: KmsSignResult;
    try {
      result = await this.call((api, signal) =>
        api.sign(
          {
            keyArn: this.arn.arn,
            message: kmsMessage,
            messageType: this.profile.messageType,
            signingAlgorithm: this.profile.signingAlgorithm,
          },
          signal,
        ),
      );
    } catch {
      throw new RemoteSignerError("kms_unavailable", this.keyId, "kms sign call failed");
    }
    if (
      result.keyArn !== this.arn.arn ||
      result.signingAlgorithm !== this.profile.signingAlgorithm ||
      result.signature === undefined
    ) {
      throw new RemoteSignerError("kms_bad_response", this.keyId, "kms sign response did not match the request");
    }
    let wire: Buffer;
    try {
      wire = this.alg === ALG_ES256 ? canonicalEs256Signature(Buffer.from(result.signature)) : Buffer.from(result.signature);
    } catch {
      throw new RemoteSignerError("kms_bad_response", this.keyId, "kms returned a malformed signature");
    }
    if (!verifyWithPin(this.alg, this.pin, wire, message)) {
      throw new RemoteSignerError("kms_bad_response", this.keyId, "kms signature does not verify under the pinned key");
    }
    return new Uint8Array(wire);
  }
}

/** True for signers whose private key is outside this process. */
export function isRemoteSigner(signer: unknown): signer is AwsKmsSigner {
  return signer instanceof AwsKmsSigner;
}
