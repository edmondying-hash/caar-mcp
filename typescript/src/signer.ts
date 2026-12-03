/**
 * Signer interface.
 *
 * `sign` returns raw signature bytes (64-byte Ed25519, ES256 as 64-byte
 * JOSE `r || s` or DER, or the exact FIPS 204 / FIPS 205 / composite length
 * for the post-quantum algorithms in `pq.ts`). The wire encoding is unpadded base64url and, for
 * ES256, low-S. An in-process signer is the default. A KMS, HSM, or other
 * remote signer implements the same methods and keeps the private key elsewhere.
 *
 * Sync APIs accept a `SyncSigner` or a `KeyObject`. Async APIs accept any
 * `Signer` and return a Promise.
 */

import { KeyObject, generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { Malformed, UnsupportedAlg } from "./errors.js";
import {
  ALG_EDDSA,
  ALG_ES256,
  SUPPORTED_ALGS,
  b64uEncode,
  canonicalEs256Signature,
  isEd25519PrivateKey,
  isP256PrivateKey,
  type Algorithm,
  type PrivateKeyLike,
  type PublicKeyLike,
  publicKeyB64u,
  publicKeyOf,
} from "./keys.js";
import {
  ALG_MLDSA65,
  ALG_MLDSA65_ED25519,
  CompositePrivateKey,
  PQ_ALGS,
  type PqAlgorithm,
  SIGNATURE_SIZES,
  generatePqPrivateKey,
  pqAlgorithmOfKeyObject,
  pqSign,
} from "./pq.js";

export interface Signer {
  /** `""` means the signed document omits the key id. */
  readonly keyId: string;
  readonly alg: Algorithm;
  sign(bytes: Uint8Array): Promise<Uint8Array>;
  publicKey(): PublicKeyLike;
  publicKeyB64u(): string;
}

export interface SyncSigner extends Signer {
  signSync(payload: Uint8Array): Uint8Array;
}

function checkKeyId(keyId: string | null): void {
  if (keyId !== null && !keyId) {
    throw new Malformed("signer key_id must be a non-empty string");
  }
}

export class Ed25519Signer implements SyncSigner {
  readonly alg = ALG_EDDSA;
  readonly keyId: string;
  private readonly _privateKey: KeyObject;

  constructor(privateKey?: KeyObject | null, keyId: string | null = null) {
    const key = privateKey ?? generateKeyPairSync("ed25519").privateKey;
    if (!isEd25519PrivateKey(key)) {
      throw new Malformed("Ed25519Signer requires an Ed25519 private key");
    }
    checkKeyId(keyId);
    this._privateKey = key;
    this.keyId = keyId ?? "";
  }

  publicKey(): KeyObject {
    return publicKeyOf(this._privateKey);
  }

  publicKeyB64u(): string {
    return publicKeyB64u(this._privateKey);
  }

  signSync(payload: Uint8Array): Uint8Array {
    return cryptoSign(null, Buffer.from(payload), this._privateKey);
  }

  async sign(payload: Uint8Array): Promise<Uint8Array> {
    return this.signSync(payload);
  }
}

export class ES256Signer implements SyncSigner {
  readonly alg = ALG_ES256;
  readonly keyId: string;
  private readonly _privateKey: KeyObject;

  constructor(privateKey?: KeyObject | null, keyId: string | null = null) {
    const key = privateKey ?? generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
    if (!isP256PrivateKey(key)) {
      throw new Malformed("ES256Signer requires a P-256 private key");
    }
    checkKeyId(keyId);
    this._privateKey = key;
    this.keyId = keyId ?? "";
  }

  publicKey(): KeyObject {
    return publicKeyOf(this._privateKey);
  }

  publicKeyB64u(): string {
    return publicKeyB64u(this._privateKey);
  }

  signSync(payload: Uint8Array): Uint8Array {
    const raw = cryptoSign("sha256", Buffer.from(payload), {
      key: this._privateKey,
      dsaEncoding: "ieee-p1363",
    });
    return canonicalEs256Signature(raw);
  }

  async sign(payload: Uint8Array): Promise<Uint8Array> {
    return this.signSync(payload);
  }
}

/**
 * In-process post-quantum signer: ML-DSA-65, ML-DSA-65-Ed25519 (composite),
 * SLH-DSA-SHA2-128s or SLH-DSA-SHA2-128f. Needs Node.js with OpenSSL 3.5+.
 */
export class PqSigner implements SyncSigner {
  readonly alg: PqAlgorithm;
  readonly keyId: string;
  private readonly _privateKey: KeyObject | CompositePrivateKey;

  constructor(
    privateKey?: KeyObject | CompositePrivateKey | null,
    keyId: string | null = null,
    alg: PqAlgorithm = ALG_MLDSA65,
  ) {
    const key = privateKey ?? generatePqPrivateKey(alg);
    const keyAlg =
      key instanceof CompositePrivateKey
        ? ALG_MLDSA65_ED25519
        : key.type === "private"
          ? pqAlgorithmOfKeyObject(key)
          : null;
    if (keyAlg === null) {
      throw new Malformed("PqSigner requires an ML-DSA-65, composite, or SLH-DSA private key");
    }
    checkKeyId(keyId);
    this._privateKey = key;
    this.alg = keyAlg;
    this.keyId = keyId ?? "";
  }

  publicKey(): PublicKeyLike {
    return this._privateKey instanceof CompositePrivateKey
      ? this._privateKey.publicKey()
      : publicKeyOf(this._privateKey);
  }

  publicKeyB64u(): string {
    return publicKeyB64u(this.publicKey());
  }

  signSync(payload: Uint8Array): Uint8Array {
    return pqSign(this._privateKey, Buffer.from(payload));
  }

  async sign(payload: Uint8Array): Promise<Uint8Array> {
    return this.signSync(payload);
  }
}

/** Convenience: a fresh in-process signer for a PQ alg (tests, demo). */
export function generatePqSigner(alg: PqAlgorithm = ALG_MLDSA65, keyId: string | null = null): PqSigner {
  return new PqSigner(null, keyId, alg);
}

export function isSyncSigner(value: unknown): value is SyncSigner {
  if (
    value instanceof KeyObject ||
    value instanceof CompositePrivateKey ||
    typeof value !== "object" ||
    value === null
  ) {
    return false;
  }
  const candidate = value as Partial<SyncSigner>;
  return (
    typeof candidate.alg === "string" &&
    typeof candidate.signSync === "function" &&
    typeof candidate.sign === "function" &&
    typeof candidate.publicKey === "function"
  );
}

export function isSigner(value: unknown): value is Signer {
  if (
    value instanceof KeyObject ||
    value instanceof CompositePrivateKey ||
    typeof value !== "object" ||
    value === null
  ) {
    return false;
  }
  const candidate = value as Partial<Signer>;
  return (
    typeof candidate.alg === "string" &&
    typeof candidate.sign === "function" &&
    typeof candidate.publicKey === "function"
  );
}

export function asSyncSigner(value: PrivateKeyLike | SyncSigner): SyncSigner {
  if (value instanceof Ed25519Signer || value instanceof ES256Signer || value instanceof PqSigner) {
    return value;
  }
  if (value instanceof CompositePrivateKey) {
    return new PqSigner(value);
  }
  if (value instanceof KeyObject && value.type === "private" && pqAlgorithmOfKeyObject(value) !== null) {
    return new PqSigner(value);
  }
  if (isSyncSigner(value)) {
    if (!SUPPORTED_ALGS.has(value.alg)) {
      throw new UnsupportedAlg(`unsupported alg '${value.alg}'`);
    }
    if (value.keyId !== "") {
      checkKeyId(value.keyId);
    }
    return value;
  }
  if (isEd25519PrivateKey(value)) {
    return new Ed25519Signer(value);
  }
  if (isP256PrivateKey(value)) {
    return new ES256Signer(value);
  }
  throw new Malformed("signing key must be a Signer, an Ed25519 private key, or a P-256 private key");
}

export function asSigner(value: PrivateKeyLike | Signer): Signer {
  if (value instanceof KeyObject || value instanceof CompositePrivateKey) {
    return asSyncSigner(value);
  }
  if (isSyncSigner(value) || value instanceof Ed25519Signer || value instanceof ES256Signer) {
    return asSyncSigner(value as SyncSigner);
  }
  if (isSigner(value)) {
    if (!SUPPORTED_ALGS.has(value.alg)) {
      throw new UnsupportedAlg(`unsupported alg '${value.alg}'`);
    }
    if (value.keyId !== "") {
      checkKeyId(value.keyId);
    }
    return value;
  }
  throw new Malformed("signing key must be a Signer, an Ed25519 private key, or a P-256 private key");
}

export interface SignatureClaimOptions {
  includeAlg?: boolean | null;
  keyId?: string | null;
  keyIdField?: string | null;
}

/**
 * Optional `alg` and key-id fields. ES256 always includes `alg`. EdDSA omits
 * it unless `includeAlg` is true. `keyId` overrides `signer.keyId`.
 */
export function signatureClaims(signer: Signer, options: SignatureClaimOptions = {}): Record<string, string> {
  const { includeAlg = null, keyId = null, keyIdField = null } = options;
  const algorithm = signer.alg;
  if (!SUPPORTED_ALGS.has(algorithm)) {
    throw new UnsupportedAlg(`unsupported alg '${algorithm}'`);
  }
  if (includeAlg !== null && typeof includeAlg !== "boolean") {
    throw new Malformed("include_alg must be a boolean");
  }
  const fields: Record<string, string> = {};
  if (algorithm !== ALG_EDDSA) {
    if (includeAlg === false) {
      throw new Malformed(`${algorithm} signatures must include alg`);
    }
    fields.alg = algorithm;
  } else if (includeAlg) {
    fields.alg = ALG_EDDSA;
  }
  const resolved = keyIdField === null ? null : (keyId ?? (signer.keyId || null));
  if (resolved !== null && resolved !== undefined) {
    if (!resolved) {
      throw new Malformed("key id must be a non-empty string");
    }
    if (!keyIdField) {
      throw new Malformed("key id field is required when a key id is set");
    }
    fields[keyIdField] = resolved;
  }
  return fields;
}

export function signEncodedSync(signer: SyncSigner, payload: Buffer): string {
  const raw = signer.signSync(payload);
  return b64uEncode(wireSignature(signer.alg, Buffer.from(raw)));
}

export async function signEncodedAsync(signer: Signer, payload: Buffer): Promise<string> {
  const raw = await signer.sign(payload);
  return b64uEncode(wireSignature(signer.alg, Buffer.from(raw)));
}

function wireSignature(algorithm: string, raw: Buffer): Buffer {
  if (algorithm === ALG_EDDSA) {
    if (raw.length !== 64) {
      throw new Malformed("Ed25519 signature must be 64 bytes");
    }
    return raw;
  }
  if (algorithm === ALG_ES256) {
    return canonicalEs256Signature(raw);
  }
  if (PQ_ALGS.has(algorithm)) {
    const expected = SIGNATURE_SIZES[algorithm as PqAlgorithm];
    if (raw.length !== expected) {
      throw new Malformed(`${algorithm} signature must be ${expected} bytes`);
    }
    return raw;
  }
  throw new UnsupportedAlg(`unsupported alg '${algorithm}'`);
}
