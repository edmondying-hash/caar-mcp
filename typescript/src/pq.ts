/**
 * Post-quantum signature algorithms (optional upgrade path).
 *
 * EdDSA (Ed25519) stays the default and the zero-dependency baseline. These
 * algorithms use `node:crypto` only (no npm dependency) and need a Node.js
 * build with OpenSSL 3.5+: ML-DSA from Node 24.6, SLH-DSA in Node 24.x builds
 * that expose `slh-dsa-*` key types. Use `pqSupported()` to feature-detect.
 * On Node 22 every PQ alg fails closed with `UnsupportedAlg`.
 *
 * Byte encodings (unpadded base64url on the wire, no ASN.1/DER):
 *
 * | alg                | public key | signature | ctx   |
 * |--------------------|-----------:|----------:|-------|
 * | ML-DSA-65          | 1952       | 3309      | empty |
 * | ML-DSA-65-Ed25519  | 1984       | 3373      | empty |
 * | SLH-DSA-SHA2-128s  | 32         | 7856      | empty |
 * | SLH-DSA-SHA2-128f  | 32         | 17088     | empty |
 *
 * Composite (draft-ietf-jose-pq-composite-sigs-06 / draft-ietf-lamps-pq-composite-sigs):
 * pk = mldsa_pk || ed25519_pk; sig = mldsa_sig || ed25519_sig;
 * M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA65-Ed25519-SHA512" || 0x00 || SHA-512(M);
 * mldsa_sig = ML-DSA.Sign(sk, M', ctx = label); ed25519_sig = Ed25519.Sign(sk, M').
 */

import {
  KeyObject,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from "node:crypto";
import { Malformed, UnsupportedAlg } from "./errors.js";

export const ALG_MLDSA65 = "ML-DSA-65" as const;
export const ALG_MLDSA65_ED25519 = "ML-DSA-65-Ed25519" as const;
export const ALG_SLHDSA_SHA2_128S = "SLH-DSA-SHA2-128s" as const;
export const ALG_SLHDSA_SHA2_128F = "SLH-DSA-SHA2-128f" as const;

export type PqAlgorithm =
  | typeof ALG_MLDSA65
  | typeof ALG_MLDSA65_ED25519
  | typeof ALG_SLHDSA_SHA2_128S
  | typeof ALG_SLHDSA_SHA2_128F;

export const PQ_ALGS: ReadonlySet<string> = new Set([
  ALG_MLDSA65,
  ALG_MLDSA65_ED25519,
  ALG_SLHDSA_SHA2_128S,
  ALG_SLHDSA_SHA2_128F,
]);

export const PUBLIC_KEY_SIZES: Readonly<Record<PqAlgorithm, number>> = {
  [ALG_MLDSA65]: 1952,
  [ALG_MLDSA65_ED25519]: 1984,
  [ALG_SLHDSA_SHA2_128S]: 32,
  [ALG_SLHDSA_SHA2_128F]: 32,
};

export const SIGNATURE_SIZES: Readonly<Record<PqAlgorithm, number>> = {
  [ALG_MLDSA65]: 3309,
  [ALG_MLDSA65_ED25519]: 3373,
  [ALG_SLHDSA_SHA2_128S]: 7856,
  [ALG_SLHDSA_SHA2_128F]: 17088,
};

const MLDSA65_SIG = 3309;
const MLDSA65_PK = 1952;
export const COMPOSITE_PREFIX = Buffer.from("CompositeAlgorithmSignatures2025", "ascii");
export const COMPOSITE_LABEL = Buffer.from("COMPSIG-MLDSA65-Ed25519-SHA512", "ascii");

/** node:crypto asymmetricKeyType for each single-key PQ alg. */
const KEY_TYPE: Readonly<Record<string, string>> = {
  [ALG_MLDSA65]: "ml-dsa-65",
  [ALG_SLHDSA_SHA2_128S]: "slh-dsa-sha2-128s",
  [ALG_SLHDSA_SHA2_128F]: "slh-dsa-sha2-128f",
};
const ALG_OF_KEY_TYPE: Readonly<Record<string, PqAlgorithm>> = {
  "ml-dsa-65": ALG_MLDSA65,
  "slh-dsa-sha2-128s": ALG_SLHDSA_SHA2_128S,
  "slh-dsa-sha2-128f": ALG_SLHDSA_SHA2_128F,
};

/** SPKI DER prefixes: NIST OIDs 2.16.840.1.101.3.4.3.18 (ML-DSA-65), .20 (SLH-DSA-SHA2-128s), .21 (SLH-DSA-SHA2-128f), no parameters. */
const SPKI_PREFIX: Readonly<Record<string, Buffer>> = {
  [ALG_MLDSA65]: Buffer.from("308207b2300b0609608648016503040312038207a100", "hex"),
  [ALG_SLHDSA_SHA2_128S]: Buffer.from("3030300b0609608648016503040314032100", "hex"),
  [ALG_SLHDSA_SHA2_128F]: Buffer.from("3030300b0609608648016503040315032100", "hex"),
};
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

const support = new Map<string, boolean>();

/** True when this Node.js build can sign and verify `alg`. */
export function pqSupported(alg: PqAlgorithm = ALG_MLDSA65): boolean {
  const cached = support.get(alg);
  if (cached !== undefined) {
    return cached;
  }
  let ok = false;
  try {
    const type = alg === ALG_MLDSA65_ED25519 ? "ml-dsa-65" : KEY_TYPE[alg];
    generateKeyPairSync(type as never);
    ok = true;
  } catch {
    ok = false;
  }
  support.set(alg, ok);
  return ok;
}

function requireSupport(alg: PqAlgorithm): void {
  if (!pqSupported(alg)) {
    throw new UnsupportedAlg(`${alg} needs Node.js with OpenSSL 3.5+ (Node 24.7 or later)`);
  }
}

/** Algorithm of a single-key PQ KeyObject, or null. */
export function pqAlgorithmOfKeyObject(key: KeyObject): PqAlgorithm | null {
  const type = key.asymmetricKeyType;
  return type && Object.prototype.hasOwnProperty.call(ALG_OF_KEY_TYPE, type) ? ALG_OF_KEY_TYPE[type] : null;
}

/** Raw FIPS 204 / FIPS 205 public key bytes of a PQ KeyObject. */
export function pqRawPublicKey(key: KeyObject): Buffer {
  const pub = key.type === "private" ? createPublicKey(key) : key;
  const alg = pqAlgorithmOfKeyObject(pub);
  if (alg === null) {
    throw new Malformed("key is not a post-quantum key");
  }
  const spki = pub.export({ type: "spki", format: "der" }) as Buffer;
  const prefix = SPKI_PREFIX[alg];
  if (!spki.subarray(0, prefix.length).equals(prefix) || spki.length !== prefix.length + PUBLIC_KEY_SIZES[alg]) {
    throw new Malformed(`${alg} public key has an unexpected encoding`);
  }
  return spki.subarray(prefix.length);
}

function keyObjectFromRaw(alg: string, raw: Buffer): KeyObject {
  const der = Buffer.concat([SPKI_PREFIX[alg], raw]);
  try {
    return createPublicKey({ key: der, format: "der", type: "spki" });
  } catch {
    throw new Malformed(`${alg} public key is not valid`);
  }
}

/** Composite ML-DSA-65 + Ed25519 public key. Immutable. */
export class CompositePublicKey {
  readonly alg = ALG_MLDSA65_ED25519;
  readonly raw: Buffer;
  private readonly mldsa: KeyObject;
  private readonly ed25519: KeyObject;

  constructor(mldsa: KeyObject, ed25519: KeyObject) {
    if (pqAlgorithmOfKeyObject(mldsa) !== ALG_MLDSA65 || ed25519.asymmetricKeyType !== "ed25519") {
      throw new Malformed("composite key needs an ML-DSA-65 and an Ed25519 public key");
    }
    this.mldsa = mldsa.type === "private" ? createPublicKey(mldsa) : mldsa;
    this.ed25519 = ed25519.type === "private" ? createPublicKey(ed25519) : ed25519;
    const edSpki = this.ed25519.export({ type: "spki", format: "der" }) as Buffer;
    this.raw = Buffer.concat([pqRawPublicKey(this.mldsa), edSpki.subarray(edSpki.length - 32)]);
  }

  static fromRaw(raw: Buffer): CompositePublicKey {
    if (raw.length !== PUBLIC_KEY_SIZES[ALG_MLDSA65_ED25519]) {
      throw new Malformed("ML-DSA-65-Ed25519 public key must be 1984 bytes");
    }
    requireSupport(ALG_MLDSA65_ED25519);
    const mldsa = keyObjectFromRaw(ALG_MLDSA65, raw.subarray(0, MLDSA65_PK));
    const ed = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, raw.subarray(MLDSA65_PK)]),
      format: "der",
      type: "spki",
    });
    return new CompositePublicKey(mldsa, ed);
  }

  /** Both components must verify. A stripped or truncated signature fails on length. */
  verify(signature: Buffer, payload: Buffer): boolean {
    if (signature.length !== SIGNATURE_SIZES[ALG_MLDSA65_ED25519]) {
      return false;
    }
    const mPrime = compositeMessageRepresentative(payload);
    const okMldsa = cryptoVerify(
      null,
      mPrime,
      { key: this.mldsa, context: COMPOSITE_LABEL } as never,
      signature.subarray(0, MLDSA65_SIG),
    );
    const okEd = cryptoVerify(null, mPrime, this.ed25519, signature.subarray(MLDSA65_SIG));
    return okMldsa && okEd;
  }

  equals(other: unknown): boolean {
    return other instanceof CompositePublicKey && timingSafeEqual(this.raw, other.raw);
  }
}

/** Composite private key. Components are generated together and never reused alone. */
export class CompositePrivateKey {
  readonly alg = ALG_MLDSA65_ED25519;
  private readonly mldsa: KeyObject;
  private readonly ed25519: KeyObject;

  private constructor(mldsa: KeyObject, ed25519: KeyObject) {
    this.mldsa = mldsa;
    this.ed25519 = ed25519;
  }

  static generate(): CompositePrivateKey {
    requireSupport(ALG_MLDSA65_ED25519);
    return new CompositePrivateKey(
      generateKeyPairSync("ml-dsa-65" as never).privateKey as KeyObject,
      generateKeyPairSync("ed25519").privateKey,
    );
  }

  /** 64 bytes: ML-DSA-65 seed (32) || Ed25519 seed (32). */
  static fromRaw(raw: Buffer): CompositePrivateKey {
    if (raw.length !== 64) {
      throw new Malformed("ML-DSA-65-Ed25519 private key must be 64 bytes (two 32-byte seeds)");
    }
    requireSupport(ALG_MLDSA65_ED25519);
    const mldsa = createPrivateKey({
      key: Buffer.concat([
        // PKCS#8 seed-only ML-DSA-65 private key (RFC 9881): SEQUENCE { 0, AlgId, OCTET STRING { [0] seed } }
        Buffer.from("3034020100300b060960864801650304031204228020", "hex"),
        raw.subarray(0, 32),
      ]),
      format: "der",
      type: "pkcs8",
    });
    const ed = createPrivateKey({
      key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), raw.subarray(32)]),
      format: "der",
      type: "pkcs8",
    });
    return new CompositePrivateKey(mldsa, ed);
  }

  publicKey(): CompositePublicKey {
    return new CompositePublicKey(createPublicKey(this.mldsa), createPublicKey(this.ed25519));
  }

  sign(payload: Buffer): Buffer {
    const mPrime = compositeMessageRepresentative(payload);
    return Buffer.concat([
      cryptoSign(null, mPrime, { key: this.mldsa, context: COMPOSITE_LABEL } as never),
      cryptoSign(null, mPrime, this.ed25519),
    ]);
  }
}

export function compositeMessageRepresentative(payload: Buffer): Buffer {
  return Buffer.concat([
    COMPOSITE_PREFIX,
    COMPOSITE_LABEL,
    Buffer.from([0]),
    createHash("sha512").update(payload).digest(),
  ]);
}

/** Load a raw PQ public key for a trusted `alg`. Exact lengths are enforced. */
export function pqLoadPublicKey(alg: PqAlgorithm, raw: Buffer): KeyObject | CompositePublicKey {
  const size = PUBLIC_KEY_SIZES[alg];
  if (size === undefined) {
    throw new UnsupportedAlg(`unsupported alg '${String(alg)}'`);
  }
  if (raw.length !== size) {
    throw new Malformed(`${alg} public key must be ${size} bytes`);
  }
  if (alg === ALG_MLDSA65_ED25519) {
    return CompositePublicKey.fromRaw(raw);
  }
  requireSupport(alg);
  return keyObjectFromRaw(alg, raw);
}

/** Generate a PQ private key (tests, demo, or a KMS-less prototype). */
export function generatePqPrivateKey(alg: PqAlgorithm): KeyObject | CompositePrivateKey {
  if (alg === ALG_MLDSA65_ED25519) {
    return CompositePrivateKey.generate();
  }
  requireSupport(alg);
  return generateKeyPairSync(KEY_TYPE[alg] as never).privateKey as KeyObject;
}

/** Verify a PQ signature with exact length checks before the primitive runs. */
export function pqVerify(key: KeyObject | CompositePublicKey, signature: Buffer, payload: Buffer): boolean {
  if (key instanceof CompositePublicKey) {
    return key.verify(signature, payload);
  }
  const alg = pqAlgorithmOfKeyObject(key);
  if (alg === null) {
    throw new UnsupportedAlg("verification key algorithm is not supported");
  }
  if (signature.length !== SIGNATURE_SIZES[alg]) {
    return false;
  }
  return cryptoVerify(null, payload, key, signature);
}

export function pqSign(key: KeyObject | CompositePrivateKey, payload: Buffer): Buffer {
  if (key instanceof CompositePrivateKey) {
    return key.sign(payload);
  }
  const alg = pqAlgorithmOfKeyObject(key);
  if (alg === null || key.type !== "private") {
    throw new Malformed("signing key must be a post-quantum private key");
  }
  const sig = cryptoSign(null, payload, key);
  if (sig.length !== SIGNATURE_SIZES[alg]) {
    throw new Malformed(`${alg} signature must be ${SIGNATURE_SIZES[alg]} bytes`);
  }
  return sig;
}
