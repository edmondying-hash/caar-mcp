/**
 * Signer interface.
 *
 * `sign` returns raw signature bytes (64-byte Ed25519, or ES256 as 64-byte
 * JOSE `r || s` or DER). The wire encoding is unpadded base64url and, for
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
  publicKeyB64u,
  publicKeyOf,
} from "./keys.js";

export interface Signer {
  /** `""` means the signed document omits the key id. */
  readonly keyId: string;
  readonly alg: "EdDSA" | "ES256";
  sign(bytes: Uint8Array): Promise<Uint8Array>;
  publicKey(): KeyObject;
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

export function isSyncSigner(value: unknown): value is SyncSigner {
  if (value instanceof KeyObject || typeof value !== "object" || value === null) {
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
  if (value instanceof KeyObject || typeof value !== "object" || value === null) {
    return false;
  }
  const candidate = value as Partial<Signer>;
  return (
    typeof candidate.alg === "string" &&
    typeof candidate.sign === "function" &&
    typeof candidate.publicKey === "function"
  );
}

export function asSyncSigner(value: KeyObject | SyncSigner): SyncSigner {
  if (value instanceof Ed25519Signer || value instanceof ES256Signer) {
    return value;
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

export function asSigner(value: KeyObject | Signer): Signer {
  if (value instanceof KeyObject) {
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
  throw new UnsupportedAlg(`unsupported alg '${algorithm}'`);
}
