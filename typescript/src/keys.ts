/**
 * Ed25519 and ES256 keys. Public keys and signatures use unpadded base64url.
 *
 * - EdDSA (Ed25519): raw 32-byte public key, raw 64-byte signature.
 * - ES256 (ECDSA P-256 with SHA-256): SEC1 uncompressed point, 65 bytes
 *   `04 || X || Y`, validated on-curve. Signatures are JOSE raw `r || s`
 *   (32-byte big-endian integers). `s` must be low (`1 <= s <= n/2`).
 *   High-S, zero, or out-of-range components are rejected. Signers emit low-S.
 *
 * - ML-DSA-65, ML-DSA-65-Ed25519, SLH-DSA-SHA2-128s/f: raw FIPS 204 / FIPS 205 /
 *   composite bytes with exact lengths, behind Node 24.7+ (see `pq.ts`).
 *
 * Absent `alg` on a signed document means EdDSA. Verification takes the
 * algorithm from the trusted key and rejects a document whose `alg` disagrees.
 *
 * Issuer private keys for anything other than tests and the demo are PKCS#8 PEMs
 * encrypted with `CAAR_ISSUER_PASSPHRASE`. Verifiers load only the public PEM.
 * `generatePrivateKey` keeps an unencrypted key in process memory; that path
 * is for tests and the demo, not for a server start.
 */

import {
  KeyObject,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  AlgMismatch,
  CapCertSignatureInvalid,
  DelegationInvalid,
  HopSignatureInvalid,
  IssuerKeyError,
  Malformed,
  ManifestSignatureInvalid,
  ReceiptInvalid,
  RevocationSignatureInvalid,
  UnsupportedAlg,
} from "./errors.js";
import {
  ALG_MLDSA65,
  ALG_MLDSA65_ED25519,
  CompositePrivateKey,
  CompositePublicKey,
  PQ_ALGS,
  type PqAlgorithm,
  pqAlgorithmOfKeyObject,
  pqLoadPublicKey,
  pqRawPublicKey,
  pqSign,
  pqVerify,
} from "./pq.js";

/** A verification key: a node:crypto KeyObject or a composite ML-DSA-65-Ed25519 key. */
export type PublicKeyLike = KeyObject | CompositePublicKey;
/** A signing key: a node:crypto KeyObject or a composite ML-DSA-65-Ed25519 key. */
export type PrivateKeyLike = KeyObject | CompositePrivateKey;

export const PASSPHRASE_ENV = "CAAR_ISSUER_PASSPHRASE";

export const ALG_EDDSA = "EdDSA" as const;
export const ALG_ES256 = "ES256" as const;
export type Algorithm = typeof ALG_EDDSA | typeof ALG_ES256 | PqAlgorithm;
/** The alg field is the switch. Every value a verifier accepts is listed here. */
export const SUPPORTED_ALGS: ReadonlySet<string> = new Set([ALG_EDDSA, ALG_ES256, ...PQ_ALGS]);

/** SEC 1 / FIPS 186-4 group order of P-256. */
export const P256_ORDER = BigInt(
  "0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
);
export const P256_HALF_ORDER = P256_ORDER >> 1n;

/** DER SubjectPublicKeyInfo prefix for a 32-byte raw Ed25519 public key (RFC 8410). */
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** DER SubjectPublicKeyInfo prefix for a 65-byte uncompressed P-256 point. */
const P256_SPKI_PREFIX = Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex");

const B64U_RE = /^[A-Za-z0-9_-]+$/;

export function isEd25519PrivateKey(value: unknown): value is KeyObject {
  return (
    value instanceof KeyObject &&
    value.type === "private" &&
    value.asymmetricKeyType === "ed25519"
  );
}

export function isEd25519PublicKey(value: unknown): value is KeyObject {
  return (
    value instanceof KeyObject &&
    value.type === "public" &&
    value.asymmetricKeyType === "ed25519"
  );
}

export function isP256PrivateKey(value: unknown): value is KeyObject {
  return (
    value instanceof KeyObject &&
    value.type === "private" &&
    value.asymmetricKeyType === "ec" &&
    value.asymmetricKeyDetails?.namedCurve === "prime256v1"
  );
}

export function isP256PublicKey(value: unknown): value is KeyObject {
  return (
    value instanceof KeyObject &&
    value.type === "public" &&
    value.asymmetricKeyType === "ec" &&
    value.asymmetricKeyDetails?.namedCurve === "prime256v1"
  );
}

export function isSupportedPublicKey(value: unknown): value is PublicKeyLike {
  if (value instanceof CompositePublicKey) {
    return true;
  }
  if (value instanceof KeyObject && value.type === "public" && pqAlgorithmOfKeyObject(value) !== null) {
    return true;
  }
  return isEd25519PublicKey(value) || isP256PublicKey(value);
}

/** Algorithm a verifier must use for this trusted key. Never taken from `alg`. */
export function algorithmOfPublicKey(key: PublicKeyLike | CompositePrivateKey): Algorithm {
  if (key instanceof CompositePublicKey || key instanceof CompositePrivateKey) {
    return ALG_MLDSA65_ED25519;
  }
  const pub = key.type === "private" ? createPublicKey(key) : key;
  const pqAlg = pqAlgorithmOfKeyObject(pub);
  if (pqAlg !== null) {
    return pqAlg;
  }
  if (isEd25519PublicKey(pub)) {
    return ALG_EDDSA;
  }
  if (isP256PublicKey(pub)) {
    return ALG_ES256;
  }
  throw new UnsupportedAlg("verification key algorithm is not supported");
}

/**
 * Ephemeral Ed25519 key in process memory. Tests and the demo only.
 *
 * A production issuer loads `loadIssuerPrivateKey` instead. This function
 * does not write a file and does not take a passphrase.
 */
export function generatePrivateKey(): KeyObject {
  return generateKeyPairSync("ed25519").privateKey;
}

/** Ephemeral P-256 key in process memory. Tests and the demo only. */
export function generateEs256PrivateKey(): KeyObject {
  return generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
}

export function publicKeyOf(privateKey: KeyObject): KeyObject {
  const isPq = privateKey instanceof KeyObject && privateKey.type === "private" && pqAlgorithmOfKeyObject(privateKey) !== null;
  if (!isEd25519PrivateKey(privateKey) && !isP256PrivateKey(privateKey) && !isPq) {
    throw new Malformed("key must be an Ed25519 or P-256 private key");
  }
  return createPublicKey(privateKey);
}

export function b64uEncode(raw: Buffer | Uint8Array): string {
  return Buffer.from(raw).toString("base64url");
}

export function b64uDecode(value: unknown, what: string): Buffer {
  if (typeof value !== "string" || !value || !B64U_RE.test(value)) {
    throw new Malformed(`${what} must be unpadded base64url`);
  }
  if (value.length % 4 === 1) {
    throw new Malformed(`${what} is not valid base64url`);
  }
  const decoded = Buffer.from(value, "base64url");
  // Reject non-canonical trailing bits that round-trip differently.
  if (decoded.toString("base64url") !== value) {
    throw new Malformed(`${what} is not canonical unpadded base64url`);
  }
  return decoded;
}

function signerPublicKey(key: unknown): PublicKeyLike | null {
  if (
    typeof key !== "object" ||
    key === null ||
    key instanceof KeyObject ||
    key instanceof CompositePublicKey
  ) {
    return null;
  }
  const getter = (key as { publicKey?: unknown }).publicKey;
  if (typeof getter !== "function") {
    return null;
  }
  const pub = getter.call(key) as PublicKeyLike;
  return pub instanceof KeyObject || pub instanceof CompositePublicKey ? pub : null;
}

export function publicKeyB64u(key: KeyObject | object): string {
  const fromSigner = signerPublicKey(key);
  const material = fromSigner ?? key;
  if (material instanceof CompositePublicKey) {
    return b64uEncode(material.raw);
  }
  if (!(material instanceof KeyObject)) {
    throw new Malformed("key must be an Ed25519 or P-256 key");
  }
  const pub: KeyObject = material.type === "private" ? createPublicKey(material) : material;
  const algorithm = algorithmOfPublicKey(pub);
  if (PQ_ALGS.has(algorithm)) {
    return b64uEncode(pqRawPublicKey(pub));
  }
  const spki = pub.export({ type: "spki", format: "der" }) as Buffer;
  if (algorithm === ALG_EDDSA) {
    return b64uEncode(spki.subarray(spki.length - 32));
  }
  const point = spki.subarray(spki.length - 65);
  if (point.length !== 65 || point[0] !== 0x04) {
    throw new Malformed("ES256 public key must be a 65-byte uncompressed P-256 point");
  }
  return b64uEncode(point);
}

/**
 * Load a wire public key.
 *
 * With `alg` the bytes are parsed strictly for that algorithm. `alg` must come
 * from a trusted context (a configured anchor, a party key's `alg`, or a
 * CapCert's issuer-signed `subject_alg`), never from the document being verified.
 * Without `alg` the length decides: 32 Ed25519, 65 P-256, 1952 ML-DSA-65,
 * 1984 ML-DSA-65-Ed25519. SLH-DSA (32 bytes) is never inferred.
 */
export function loadPublicKey(value: unknown, alg?: string | null): PublicKeyLike {
  const raw = b64uDecode(value, "public key");
  if (alg !== undefined && alg !== null) {
    if (typeof alg !== "string") {
      throw new Malformed("alg must be a string");
    }
    if (alg === ALG_EDDSA) {
      if (raw.length !== 32) {
        throw new Malformed("EdDSA public key must be 32 bytes");
      }
    } else if (alg === ALG_ES256) {
      if (raw.length !== 65 || raw[0] !== 0x04) {
        throw new Malformed("ES256 public key must be a 65-byte uncompressed P-256 point");
      }
    } else if (PQ_ALGS.has(alg)) {
      return pqLoadPublicKey(alg as PqAlgorithm, raw);
    } else {
      throw new UnsupportedAlg(`unsupported alg '${alg}'`);
    }
  }
  if (raw.length === 1952) {
    return pqLoadPublicKey(ALG_MLDSA65, raw);
  }
  if (raw.length === 1984) {
    return pqLoadPublicKey(ALG_MLDSA65_ED25519, raw);
  }
  if (raw.length === 32) {
    const der = Buffer.concat([ED25519_SPKI_PREFIX, raw]);
    return createPublicKey({ key: der, format: "der", type: "spki" });
  }
  if (raw.length === 65 && raw[0] === 0x04) {
    const der = Buffer.concat([P256_SPKI_PREFIX, raw]);
    try {
      const key = createPublicKey({ key: der, format: "der", type: "spki" });
      if (!isP256PublicKey(key)) {
        throw new Malformed("ES256 public key is not a point on P-256");
      }
      return key;
    } catch (err) {
      if (err instanceof Malformed) {
        throw err;
      }
      throw new Malformed("ES256 public key is not a point on P-256");
    }
  }
  throw new Malformed(
    "public key must be a 32-byte Ed25519 key or a 65-byte uncompressed P-256 point",
  );
}

/** Subject key of a CapCert, typed by its issuer-signed `subject_alg` (absent means EdDSA). */
export function loadSubjectPublicKey(document: Record<string, unknown>): PublicKeyLike {
  const subject = document.subject_public_key;
  if (typeof subject !== "string" || !subject) {
    throw new Malformed("subject_public_key must be a non-empty string");
  }
  const declared = Object.prototype.hasOwnProperty.call(document, "subject_alg")
    ? document.subject_alg
    : ALG_EDDSA;
  if (typeof declared !== "string") {
    throw new Malformed("subject_alg must be a string");
  }
  if (!SUPPORTED_ALGS.has(declared)) {
    throw new UnsupportedAlg(`unsupported alg '${declared}'`);
  }
  return loadPublicKey(subject, declared);
}

/** Constant-time compare of two base64url public keys. */
export function samePublicKey(left: string, right: string): boolean {
  let leftRaw: Buffer;
  let rightRaw: Buffer;
  try {
    leftRaw = b64uDecode(left, "public key");
    rightRaw = b64uDecode(right, "public key");
  } catch (err) {
    if (err instanceof Malformed) {
      return false;
    }
    throw err;
  }
  if (leftRaw.length !== rightRaw.length) {
    return false;
  }
  return timingSafeEqual(leftRaw, rightRaw);
}

export function sameDigest(left: unknown, right: unknown): boolean {
  if (typeof left !== "string" || typeof right !== "string" || left.length !== right.length) {
    return false;
  }
  const a = Buffer.from(left, "utf-8");
  const b = Buffer.from(right, "utf-8");
  if (a.length !== b.length) {
    return false;
  }
  return timingSafeEqual(a, b);
}

function readBigUInt(raw: Buffer): bigint {
  if (raw.length === 0) {
    return 0n;
  }
  return BigInt(`0x${raw.toString("hex")}`);
}

function writeFixed32(value: bigint): Buffer {
  if (value < 0n || value >= 1n << 256n) {
    throw new Malformed("ES256 signature component is out of range");
  }
  const hex = value.toString(16).padStart(64, "0");
  return Buffer.from(hex, "hex");
}

function derInteger(bytes: Buffer): bigint {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) {
    start += 1;
  }
  return readBigUInt(bytes.subarray(start));
}

/** Parse an ECDSA DER signature into r and s. Used only when normalizing a signer output. */
function parseDerEcdsa(der: Buffer): { r: bigint; s: bigint } {
  if (der.length < 8 || der[0] !== 0x30) {
    throw new Malformed("ES256 signature must be 64-byte raw r||s or DER");
  }
  let offset = 2;
  if ((der[1] & 0x80) !== 0) {
    const nbytes = der[1] & 0x7f;
    offset = 2 + nbytes;
  }
  const readInt = (): bigint => {
    if (der[offset] !== 0x02) {
      throw new Malformed("ES256 signature must be 64-byte raw r||s or DER");
    }
    const len = der[offset + 1];
    if (len === undefined || offset + 2 + len > der.length) {
      throw new Malformed("ES256 signature must be 64-byte raw r||s or DER");
    }
    const body = der.subarray(offset + 2, offset + 2 + len);
    offset += 2 + len;
    return derInteger(body);
  };
  try {
    const r = readInt();
    const s = readInt();
    return { r, s };
  } catch (err) {
    if (err instanceof Malformed) {
      throw err;
    }
    throw new Malformed("ES256 signature must be 64-byte raw r||s or DER");
  }
}

/** Return 64-byte low-S `r || s`. Accepts raw JOSE or DER at sign time. */
export function canonicalEs256Signature(raw: Buffer): Buffer {
  let r: bigint;
  let s: bigint;
  if (raw.length === 64) {
    r = readBigUInt(raw.subarray(0, 32));
    s = readBigUInt(raw.subarray(32));
  } else {
    ({ r, s } = parseDerEcdsa(raw));
  }
  if (!(r >= 1n && r < P256_ORDER && s >= 1n && s < P256_ORDER)) {
    throw new Malformed("ES256 signature is not a valid P-256 signature");
  }
  if (s > P256_HALF_ORDER) {
    s = P256_ORDER - s;
  }
  return Buffer.concat([writeFixed32(r), writeFixed32(s)]);
}

export function es256SignatureIsCanonical(raw: Buffer): boolean {
  if (raw.length !== 64) {
    return false;
  }
  const r = readBigUInt(raw.subarray(0, 32));
  const s = readBigUInt(raw.subarray(32));
  return r >= 1n && r < P256_ORDER && s >= 1n && s <= P256_HALF_ORDER;
}

export function signBytes(privateKey: PrivateKeyLike, payload: Buffer): string {
  if (privateKey instanceof CompositePrivateKey) {
    return b64uEncode(pqSign(privateKey, payload));
  }
  if (privateKey.type === "private" && pqAlgorithmOfKeyObject(privateKey) !== null) {
    return b64uEncode(pqSign(privateKey, payload));
  }
  if (isEd25519PrivateKey(privateKey)) {
    return b64uEncode(cryptoSign(null, payload, privateKey));
  }
  if (isP256PrivateKey(privateKey)) {
    const raw = cryptoSign("sha256", payload, { key: privateKey, dsaEncoding: "ieee-p1363" });
    return b64uEncode(canonicalEs256Signature(raw));
  }
  throw new Malformed("signing key must be an Ed25519 or P-256 private key");
}

/**
 * Derive the algorithm from `publicKey` and reject a disagreeing `alg`.
 *
 * Absent `alg` means EdDSA. `none` and any other value are `unsupported_alg`.
 * A supported value that does not match the key is `alg_mismatch`.
 */
export function bindSubjectAlgorithm(document: Record<string, unknown>): Algorithm {
  const subject = document.subject_public_key;
  if (typeof subject !== "string" || !subject) {
    throw new Malformed("subject_public_key must be a non-empty string");
  }
  const signedAlg = document.subject_alg;
  const keyAlg =
    typeof signedAlg === "string" && signedAlg.startsWith("SLH-DSA-") && SUPPORTED_ALGS.has(signedAlg)
      ? // SLH-DSA cannot be inferred from length; the signed subject_alg types it.
        algorithmOfPublicKey(loadPublicKey(subject, signedAlg))
      : algorithmOfPublicKey(loadPublicKey(subject));
  let declared: string;
  if (!Object.prototype.hasOwnProperty.call(document, "subject_alg")) {
    declared = ALG_EDDSA;
  } else {
    const raw = document.subject_alg;
    if (typeof raw !== "string") {
      throw new Malformed("subject_alg must be a string");
    }
    if (!SUPPORTED_ALGS.has(raw)) {
      throw new UnsupportedAlg(`unsupported alg '${raw}'`);
    }
    declared = raw;
  }
  if (declared !== keyAlg) {
    throw new AlgMismatch(
      `subject_alg '${declared}' does not match subject key algorithm '${keyAlg}'`,
    );
  }
  return keyAlg;
}

export function bindAlgorithm(
  document: Record<string, unknown>,
  publicKey: PublicKeyLike,
): Algorithm {
  const keyAlg = algorithmOfPublicKey(publicKey);
  let declared: string;
  if (!Object.prototype.hasOwnProperty.call(document, "alg")) {
    declared = ALG_EDDSA;
  } else {
    const raw = document.alg;
    if (typeof raw !== "string") {
      throw new Malformed("alg must be a string");
    }
    if (!SUPPORTED_ALGS.has(raw)) {
      throw new UnsupportedAlg(`unsupported alg '${raw}'`);
    }
    declared = raw;
  }
  if (declared !== keyAlg) {
    throw new AlgMismatch(
      `alg '${declared}' does not match verification key algorithm '${keyAlg}'`,
    );
  }
  return keyAlg;
}

export type SignatureKind = "capcert" | "hop" | "receipt" | "manifest" | "revocation" | "root";

export function verifyBytes(
  publicKey: PublicKeyLike,
  signature: string,
  payload: Buffer,
  kind: SignatureKind,
): void {
  const raw = b64uDecode(signature, `${kind} signature`);
  if (publicKey instanceof CompositePublicKey || pqAlgorithmOfKeyObject(publicKey) !== null) {
    // Exact length check happens inside pqVerify before the primitive runs.
    if (!pqVerify(publicKey, raw, payload)) {
      raiseSig(kind);
    }
    return;
  }
  if (isEd25519PublicKey(publicKey)) {
    if (raw.length !== 64 || !cryptoVerify(null, payload, publicKey, raw)) {
      raiseSig(kind);
    }
    return;
  }
  if (isP256PublicKey(publicKey)) {
    if (
      !es256SignatureIsCanonical(raw) ||
      !cryptoVerify("sha256", payload, { key: publicKey, dsaEncoding: "ieee-p1363" }, raw)
    ) {
      raiseSig(kind);
    }
    return;
  }
  throw new UnsupportedAlg("verification key algorithm is not supported");
}

function passphraseBuffer(passphrase?: string | Buffer | null): Buffer {
  let effective = passphrase;
  if (effective === undefined || effective === null) {
    const fromEnv = process.env[PASSPHRASE_ENV];
    if (!fromEnv) {
      throw new IssuerKeyError(`${PASSPHRASE_ENV} is not set`);
    }
    effective = fromEnv;
  }
  if (typeof effective === "string") {
    if (!effective) {
      throw new IssuerKeyError("issuer passphrase is empty");
    }
    return Buffer.from(effective, "utf-8");
  }
  if (effective.length === 0) {
    throw new IssuerKeyError("issuer passphrase is empty");
  }
  return effective;
}

export function defaultPublicKeyPath(privatePath: string): string {
  const parsed = path.parse(privatePath);
  return path.join(parsed.dir, `${parsed.name}.pub.pem`);
}

/**
 * Write an encrypted PKCS#8 private key (atomically with `0o600` permissions)
 * and a SubjectPublicKeyInfo public PEM.
 *
 * Compatible with Python `cryptography` (`load_issuer_private_key`).
 */
export function writeIssuerKeypair(
  privatePath: string,
  publicPath?: string | null,
  passphrase?: string | Buffer | null,
  algorithm: Algorithm = ALG_EDDSA,
): KeyObject {
  const password = passphraseBuffer(passphrase);
  const { privateKey, publicKey } =
    algorithm === ALG_ES256
      ? generateKeyPairSync("ec", { namedCurve: "P-256" })
      : algorithm === ALG_EDDSA
        ? generateKeyPairSync("ed25519")
        : (() => {
            throw new UnsupportedAlg(`unsupported alg '${String(algorithm)}'`);
          })();
  const privatePem = privateKey.export({
    type: "pkcs8",
    format: "pem",
    cipher: "aes-256-cbc",
    passphrase: password,
  }) as string;

  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC;
  const fd = fs.openSync(privatePath, flags, 0o600);
  try {
    fs.writeFileSync(fd, privatePem, "utf-8");
  } finally {
    fs.closeSync(fd);
  }
  fs.chmodSync(privatePath, 0o600);

  const pubDest = publicPath ?? defaultPublicKeyPath(privatePath);
  writeIssuerPublicKey(publicKey, pubDest);
  return privateKey;
}

export function writeIssuerPublicKey(publicKey: KeyObject, filePath: string): void {
  const pub = publicKey.type === "private" ? createPublicKey(publicKey) : publicKey;
  if (!isSupportedPublicKey(pub)) {
    throw new IssuerKeyError("issuer public key must be an Ed25519 or P-256 public key");
  }
  const pem = pub.export({ type: "spki", format: "pem" }) as string;
  fs.writeFileSync(filePath, pem, "utf-8");
}

/** Load an encrypted PKCS#8 Ed25519 issuer key. Wrong passphrase fails closed. */
export function loadIssuerPrivateKey(
  filePath: string,
  passphrase?: string | Buffer | null,
): KeyObject {
  const password = passphraseBuffer(passphrase);
  let pem: Buffer;
  try {
    pem = fs.readFileSync(filePath);
  } catch {
    throw new IssuerKeyError("could not read issuer private key file");
  }
  let key: KeyObject;
  try {
    key = createPrivateKey({ key: pem, format: "pem", passphrase: password });
  } catch {
    throw new IssuerKeyError("could not decrypt the issuer key; the passphrase was rejected");
  }
  if (!isEd25519PrivateKey(key) && !isP256PrivateKey(key)) {
    throw new IssuerKeyError("issuer PEM is not an Ed25519 or P-256 private key");
  }
  return key;
}

/** Load an issuer public key. No passphrase and no private key. */
export function loadIssuerPublicKey(filePath: string): KeyObject {
  let pem: Buffer;
  try {
    pem = fs.readFileSync(filePath);
  } catch {
    throw new IssuerKeyError("issuer public PEM could not be read");
  }
  let key: KeyObject;
  try {
    key = createPublicKey({ key: pem, format: "pem" });
  } catch {
    throw new IssuerKeyError("issuer public PEM could not be read");
  }
  if (!isSupportedPublicKey(key)) {
    throw new IssuerKeyError("issuer public PEM is not an Ed25519 or P-256 public key");
  }
  return key;
}

function raiseSig(kind: SignatureKind): never {
  if (kind === "root") {
    throw new DelegationInvalid("root signature did not verify under the pinned root key");
  }
  if (kind === "capcert") {
    throw new CapCertSignatureInvalid("CapCert signature did not verify under the trust anchor");
  }
  if (kind === "hop") {
    throw new HopSignatureInvalid("hop_signature did not verify under the CapCert subject key");
  }
  if (kind === "receipt") {
    throw new ReceiptInvalid("receipt signature did not verify under the server CapCert subject key");
  }
  if (kind === "manifest") {
    throw new ManifestSignatureInvalid(
      "manifest signature did not verify under the service CapCert subject key",
    );
  }
  if (kind === "revocation") {
    throw new RevocationSignatureInvalid(
      "revocation list signature did not verify under the pinned issuer key",
    );
  }
  throw new Malformed(`unknown signature kind ${String(kind)}`);
}
