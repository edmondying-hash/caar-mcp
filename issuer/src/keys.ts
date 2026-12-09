/**
 * Issuer keys.
 *
 * `CAAR_ISSUER_KEYS` or `CAAR_ISSUER_KEYS_FILE` lists the keys. A signing key
 * is either held in AWS KMS (`kms`, with a pinned `public_key`; see kms.ts) or
 * an encrypted PKCS#8 PEM decrypted into this process. Production refuses a
 * local PEM unless `CAAR_ISSUER_ALLOW_LOCAL_KEYS=1` (config.ts). A revoked key
 * is public-only, so a compromised private key is not decrypted into this
 * process. Demo mode may generate one
 * ephemeral key when no material is configured. That path is refused in
 * production. Demo mode may set `CAAR_ISSUER_DEMO_ALG` to mint ML-DSA-65 or
 * ML-DSA-65-Ed25519 instead of Ed25519. Production ignores that variable.
 */

import { KeyObject, createPrivateKey } from "node:crypto";
import fs from "node:fs";
import {
  ALG_EDDSA,
  ALG_ES256,
  ALG_MLDSA65,
  ALG_MLDSA65_ED25519,
  Ed25519Signer,
  ES256Signer,
  algorithmOfPublicKey,
  generatePqSigner,
  loadPublicKey,
  pqSupported,
  publicKeyB64u,
  type PublicKeyLike,
  type Signer,
  type SyncSigner,
} from "caar-mcp";
import { ConfigError } from "./http-error.js";
import {
  AwsKmsSigner,
  DEFAULT_KMS_TIMEOUT_MS,
  isRemoteSigner,
  parseKeyArn,
  type KmsApiFactory,
} from "./kms.js";

/** Algorithms this process will publish. Configured PEMs stay EdDSA or ES256. */
export type IssuerAlg = "EdDSA" | "ES256" | "ML-DSA-65" | "ML-DSA-65-Ed25519";

export function issuerAlg(alg: string): IssuerAlg {
  if (alg === ALG_EDDSA || alg === ALG_ES256 || alg === ALG_MLDSA65 || alg === ALG_MLDSA65_ED25519) {
    return alg;
  }
  throw new ConfigError(`issuer alg '${alg}' is not enabled on this issuer`);
}

/**
 * Configured PKCS#8 keys are Ed25519 or P-256. The demo ephemeral path is
 * the only place this process constructs a post-quantum signer.
 */
export function asClassicalKey(key: unknown, what = "issuer key"): KeyObject {
  if (!(key instanceof KeyObject)) {
    throw new ConfigError(`${what} must be an Ed25519 or P-256 key`);
  }
  return key;
}

export function asClassicalAlg(alg: string): "EdDSA" | "ES256" {
  if (alg !== ALG_EDDSA && alg !== ALG_ES256) {
    throw new ConfigError(`issuer alg '${alg}' is not enabled on this issuer`);
  }
  return alg;
}

const KEY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const MAX_KEYS_JSON = 256 * 1024;

export interface PublishedKey {
  keyId: string;
  alg: IssuerAlg;
  /** Raw FIPS or classical public key, unpadded base64url. */
  publicKey: string;
  /**
   * SPKI PEM for a single key (Ed25519, P-256, ML-DSA-65 when Node can export
   * it). Omitted for ML-DSA-65-Ed25519, which has no single SPKI.
   */
  publicKeyPem?: string;
  epoch: number;
  revoked: boolean;
}

export interface LoadedIssuerKeys {
  activeKeyId: string;
  /** In-process (`SyncSigner`) or remote (`AwsKmsSigner`) signers, by local key_id. */
  signers: Map<string, Signer>;
  published: PublishedKey[];
  ephemeral: boolean;
}

export interface LoadKeyOptions {
  mode: "production" | "demo";
  epoch: number;
  demoAlg?: IssuerAlg;
  /** Test hook. Defaults to the optional AWS SDK. */
  kmsApiFactory?: KmsApiFactory;
}

/** Signing keys whose private key is in this process memory (PEM or ephemeral). */
export function localSigningKeyIds(keys: LoadedIssuerKeys): string[] {
  return [...keys.signers.entries()].filter(([, signer]) => !isRemoteSigner(signer)).map(([id]) => id).sort();
}

/** Where each key lives, for logs. Never includes a PEM, passphrase, ARN, or account id. */
export function describeIssuerKeys(keys: LoadedIssuerKeys): Array<Record<string, unknown>> {
  return keys.published.map((key) => {
    const signer = keys.signers.get(key.keyId);
    const source = key.revoked
      ? "public-only"
      : signer !== undefined && isRemoteSigner(signer)
        ? signer.provider
        : keys.ephemeral
          ? "ephemeral"
          : "local-pkcs8";
    return {
      key_id: key.keyId,
      alg: key.alg,
      revoked: key.revoked,
      source,
      ...(signer !== undefined && isRemoteSigner(signer) ? { kms_key: signer.reference } : {}),
      public_key: key.publicKey,
    };
  });
}

/**
 * Check every KMS-held key against its pin and sign a probe. Must complete
 * before the trust document is signed or any certificate is issued; a
 * `ConfigError` here means the process must exit.
 */
export async function verifyRemoteSigners(keys: LoadedIssuerKeys): Promise<number> {
  let count = 0;
  for (const signer of keys.signers.values()) {
    if (isRemoteSigner(signer)) {
      await signer.verify();
      count += 1;
    }
  }
  return count;
}

interface SigningKeySpec {
  key_id: string;
  alg: "EdDSA" | "ES256";
  revoked?: false;
  encrypted_pkcs8_pem: string;
  passphrase?: string;
  passphrase_env?: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function pemWithNewlines(value: string): string {
  return value.includes("\\n") ? value.replace(/\\n/g, "\n") : value;
}

function requireAlg(value: unknown): "EdDSA" | "ES256" {
  if (value !== ALG_EDDSA && value !== ALG_ES256) {
    throw new ConfigError("issuer key alg must be EdDSA or ES256");
  }
  return value;
}

function requireKeyId(value: unknown): string {
  if (typeof value !== "string" || !KEY_ID_RE.test(value)) {
    throw new ConfigError("issuer key_id must be a short token");
  }
  return value;
}

function spkiPem(key: PublicKeyLike): string | undefined {
  if (!(key instanceof KeyObject)) {
    return undefined;
  }
  try {
    const pem = key.export({ type: "spki", format: "pem" });
    if (typeof pem !== "string" || !pem.includes("BEGIN PUBLIC KEY")) {
      return undefined;
    }
    return pem;
  } catch {
    return undefined;
  }
}

function publishedKey(
  publicKey: PublicKeyLike,
  spec: { keyId: string; alg: IssuerAlg; epoch: number; revoked: boolean },
): PublishedKey {
  let actual: string;
  try {
    actual = algorithmOfPublicKey(publicKey);
  } catch {
    throw new ConfigError(`issuer key '${spec.keyId}' algorithm is not supported`);
  }
  if (actual !== spec.alg) {
    throw new ConfigError(`issuer key '${spec.keyId}' alg does not match the key`);
  }
  const pem = spec.alg === ALG_MLDSA65_ED25519 ? undefined : spkiPem(publicKey);
  if ((spec.alg === ALG_EDDSA || spec.alg === ALG_ES256) && pem === undefined) {
    throw new ConfigError(`issuer key '${spec.keyId}' public key could not be exported`);
  }
  return {
    keyId: spec.keyId,
    alg: spec.alg,
    publicKey: publicKeyB64u(publicKey),
    ...(pem === undefined ? {} : { publicKeyPem: pem }),
    epoch: spec.epoch,
    revoked: spec.revoked,
  };
}

function kmsSigningKey(
  item: Record<string, unknown>,
  keyId: string,
  alg: "EdDSA" | "ES256",
  factory: KmsApiFactory | undefined,
): AwsKmsSigner {
  const kms = item.kms;
  if (!isPlainObject(kms)) {
    throw new ConfigError(`issuer key '${keyId}' kms must be an object`);
  }
  const kmsAllowed = new Set(["provider", "key_arn", "timeout_ms"]);
  for (const key of Object.keys(kms)) {
    if (!kmsAllowed.has(key)) {
      throw new ConfigError(`issuer key '${keyId}' kms has unknown fields`);
    }
  }
  if (kms.provider !== "aws") {
    throw new ConfigError(`issuer key '${keyId}' kms.provider must be aws`);
  }
  const arn = parseKeyArn(kms.key_arn);
  if (arn === null) {
    throw new ConfigError(`issuer key '${keyId}' kms.key_arn must be a KMS key ARN (aliases are not accepted)`);
  }
  let timeoutMs = DEFAULT_KMS_TIMEOUT_MS;
  if (kms.timeout_ms !== undefined) {
    if (typeof kms.timeout_ms !== "number" || !Number.isInteger(kms.timeout_ms) || kms.timeout_ms < 100 || kms.timeout_ms > 30_000) {
      throw new ConfigError(`issuer key '${keyId}' kms.timeout_ms must be an integer from 100 to 30000`);
    }
    timeoutMs = kms.timeout_ms;
  }
  if (item.public_key === undefined) {
    throw new ConfigError(`issuer key '${keyId}' needs a pinned public_key for its KMS key`);
  }
  let pin: KeyObject;
  try {
    pin = asClassicalKey(loadPublicKey(item.public_key, alg));
  } catch {
    throw new ConfigError(`issuer key '${keyId}' public_key was rejected`);
  }
  return new AwsKmsSigner({ keyId, alg, arn, publicKey: pin, timeoutMs, ...(factory ? { apiFactory: factory } : {}) });
}

function decryptSigningKey(spec: SigningKeySpec, env: NodeJS.ProcessEnv): SyncSigner {
  if (typeof spec.encrypted_pkcs8_pem !== "string" || spec.encrypted_pkcs8_pem.length > 32_768) {
    throw new ConfigError(`issuer key '${spec.key_id}' PEM is missing`);
  }
  const pem = pemWithNewlines(spec.encrypted_pkcs8_pem);
  if (!pem.includes("BEGIN ENCRYPTED PRIVATE KEY")) {
    throw new ConfigError(`issuer key '${spec.key_id}' must be an encrypted PKCS#8 PEM`);
  }
  let passphrase: string | undefined;
  if (spec.passphrase !== undefined && spec.passphrase_env !== undefined) {
    throw new ConfigError(`issuer key '${spec.key_id}' must set only one passphrase source`);
  }
  if (typeof spec.passphrase === "string") {
    passphrase = spec.passphrase;
  } else if (typeof spec.passphrase_env === "string") {
    if (!KEY_ID_RE.test(spec.passphrase_env) && !/^[A-Z][A-Z0-9_]{0,63}$/.test(spec.passphrase_env)) {
      throw new ConfigError(`issuer key '${spec.key_id}' passphrase_env is not a name`);
    }
    passphrase = env[spec.passphrase_env];
  }
  if (typeof passphrase !== "string" || passphrase.length < 8 || passphrase.length > 1024) {
    throw new ConfigError(`issuer key '${spec.key_id}' passphrase was rejected`);
  }
  let privateKey: KeyObject;
  try {
    privateKey = createPrivateKey({ key: pem, format: "pem", passphrase });
  } catch {
    throw new ConfigError(`issuer key '${spec.key_id}' could not be decrypted`);
  }
  try {
    if (spec.alg === ALG_EDDSA) {
      return new Ed25519Signer(privateKey, spec.key_id);
    }
    return new ES256Signer(privateKey, spec.key_id);
  } catch {
    throw new ConfigError(`issuer key '${spec.key_id}' alg does not match the key`);
  }
}

function parseSpec(
  raw: unknown,
  env: NodeJS.ProcessEnv,
  epoch: number,
  factory: KmsApiFactory | undefined,
): LoadedIssuerKeys {
  if (!isPlainObject(raw)) {
    throw new ConfigError("CAAR_ISSUER_KEYS must be a JSON object");
  }
  const allowed = new Set(["active_key_id", "keys"]);
  for (const key of Object.keys(raw)) {
    if (!allowed.has(key)) {
      throw new ConfigError("CAAR_ISSUER_KEYS has unknown fields");
    }
  }
  const activeKeyId = requireKeyId(raw.active_key_id);
  if (!Array.isArray(raw.keys) || raw.keys.length === 0 || raw.keys.length > 8) {
    throw new ConfigError("CAAR_ISSUER_KEYS needs between 1 and 8 keys");
  }
  const signers = new Map<string, Signer>();
  const published: PublishedKey[] = [];
  for (const item of raw.keys) {
    if (!isPlainObject(item)) {
      throw new ConfigError("issuer key entry must be an object");
    }
    const keyId = requireKeyId(item.key_id);
    if (signers.has(keyId) || published.some((key) => key.keyId === keyId)) {
      throw new ConfigError("issuer key_id values must be unique");
    }
    const alg = requireAlg(item.alg);
    if (item.revoked === true) {
      const revokedAllowed = new Set(["key_id", "alg", "revoked", "public_key"]);
      for (const key of Object.keys(item)) {
        if (!revokedAllowed.has(key)) {
          throw new ConfigError(`revoked issuer key '${keyId}' must not include private key material`);
        }
      }
      let publicKey: KeyObject;
      try {
        publicKey = asClassicalKey(loadPublicKey(item.public_key));
      } catch {
        throw new ConfigError(`revoked issuer key '${keyId}' public key was rejected`);
      }
      published.push(publishedKey(publicKey, { keyId, alg, epoch, revoked: true }));
      continue;
    }
    if (item.revoked !== undefined && item.revoked !== false) {
      throw new ConfigError(`issuer key '${keyId}' revoked must be a boolean`);
    }
    if (item.kms !== undefined) {
      const kmsAllowed = new Set(["key_id", "alg", "revoked", "public_key", "kms"]);
      for (const key of Object.keys(item)) {
        if (!kmsAllowed.has(key)) {
          throw new ConfigError(`kms issuer key '${keyId}' has unknown fields (no PEM or passphrase with kms)`);
        }
      }
      const signer = kmsSigningKey(item, keyId, alg, factory);
      signers.set(keyId, signer);
      published.push(publishedKey(signer.publicKey(), { keyId, alg, epoch, revoked: false }));
      continue;
    }
    const signingAllowed = new Set([
      "key_id",
      "alg",
      "revoked",
      "encrypted_pkcs8_pem",
      "passphrase",
      "passphrase_env",
    ]);
    for (const key of Object.keys(item)) {
      if (!signingAllowed.has(key)) {
        throw new ConfigError(`issuer key '${keyId}' has unknown fields`);
      }
    }
    const signer = decryptSigningKey(item as unknown as SigningKeySpec, env);
    signers.set(keyId, signer);
    published.push(
      publishedKey(asClassicalKey(signer.publicKey()), { keyId, alg, epoch, revoked: false }),
    );
  }
  if (!signers.has(activeKeyId)) {
    throw new ConfigError("active_key_id must name a non-revoked signing key");
  }
  const seenPublic = new Set<string>();
  for (const key of published) {
    if (seenPublic.has(key.publicKey)) {
      throw new ConfigError("issuer public keys must be unique");
    }
    seenPublic.add(key.publicKey);
  }
  published.sort((a, b) => (a.keyId < b.keyId ? -1 : a.keyId > b.keyId ? 1 : 0));
  return { activeKeyId, signers, published, ephemeral: false };
}

function ephemeralSigner(alg: IssuerAlg): SyncSigner {
  if (alg === ALG_EDDSA) {
    return new Ed25519Signer(null, "ephemeral");
  }
  if (alg !== ALG_MLDSA65 && alg !== ALG_MLDSA65_ED25519) {
    throw new ConfigError(`issuer alg '${alg}' is not enabled on this issuer`);
  }
  if (!pqSupported(alg)) {
    throw new ConfigError(`${alg} needs Node.js 24.7 or later`);
  }
  return generatePqSigner(alg, "ephemeral");
}

export function loadIssuerKeys(env: NodeJS.ProcessEnv, options: LoadKeyOptions): LoadedIssuerKeys {
  const inline = env.CAAR_ISSUER_KEYS;
  const file = env.CAAR_ISSUER_KEYS_FILE;
  if (inline !== undefined && inline !== "" && file !== undefined && file !== "") {
    throw new ConfigError("set CAAR_ISSUER_KEYS or CAAR_ISSUER_KEYS_FILE, not both");
  }
  let rawText: string | undefined;
  if (file !== undefined && file !== "") {
    if (file.includes("\0") || file.length > 512) {
      throw new ConfigError("CAAR_ISSUER_KEYS_FILE was rejected");
    }
    try {
      const stat = fs.statSync(file);
      if (!stat.isFile() || stat.size > MAX_KEYS_JSON) {
        throw new ConfigError("CAAR_ISSUER_KEYS_FILE was rejected");
      }
      rawText = fs.readFileSync(file, "utf8");
    } catch (err) {
      if (err instanceof ConfigError) {
        throw err;
      }
      throw new ConfigError("CAAR_ISSUER_KEYS_FILE could not be read");
    }
  } else if (inline !== undefined && inline !== "") {
    if (inline.length > MAX_KEYS_JSON) {
      throw new ConfigError("CAAR_ISSUER_KEYS is too large");
    }
    rawText = inline;
  }
  if (rawText === undefined) {
    if (options.mode !== "demo") {
      throw new ConfigError("production mode requires CAAR_ISSUER_KEYS or CAAR_ISSUER_KEYS_FILE");
    }
    const alg = options.demoAlg ?? ALG_EDDSA;
    const signer = ephemeralSigner(alg);
    const published = publishedKey(signer.publicKey(), {
      keyId: "ephemeral",
      alg,
      epoch: options.epoch,
      revoked: false,
    });
    return {
      activeKeyId: "ephemeral",
      signers: new Map([["ephemeral", signer]]),
      published: [published],
      ephemeral: true,
    };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new ConfigError("issuer key configuration is not valid JSON");
  }
  return parseSpec(parsed, env, options.epoch, options.kmsApiFactory);
}

export function ephemeralDemoKeys(epoch: number, alg: IssuerAlg = ALG_EDDSA): LoadedIssuerKeys {
  return loadIssuerKeys({}, { mode: "demo", epoch, demoAlg: alg });
}
