/**
 * Ed25519 keys. Raw 32-byte public keys and 64-byte signatures use unpadded base64url.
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
  CapCertSignatureInvalid,
  HopSignatureInvalid,
  IssuerKeyError,
  Malformed,
  ManifestSignatureInvalid,
  ReceiptInvalid,
} from "./errors.js";

export const PASSPHRASE_ENV = "CAAR_ISSUER_PASSPHRASE";

/** DER SubjectPublicKeyInfo prefix for a 32-byte raw Ed25519 public key (RFC 8410). */
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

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

/**
 * Ephemeral Ed25519 key in process memory. Tests and the demo only.
 *
 * A production issuer loads `loadIssuerPrivateKey` instead. This function
 * does not write a file and does not take a passphrase.
 */
export function generatePrivateKey(): KeyObject {
  return generateKeyPairSync("ed25519").privateKey;
}

export function publicKeyOf(privateKey: KeyObject): KeyObject {
  if (!isEd25519PrivateKey(privateKey)) {
    throw new Malformed("key must be an Ed25519 private key");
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

export function publicKeyB64u(key: KeyObject): string {
  const pub = isEd25519PrivateKey(key) ? createPublicKey(key) : key;
  if (!isEd25519PublicKey(pub)) {
    throw new Malformed("key must be an Ed25519 key");
  }
  const spki = pub.export({ type: "spki", format: "der" }) as Buffer;
  const raw = spki.subarray(spki.length - 32);
  return b64uEncode(raw);
}

export function loadPublicKey(value: unknown): KeyObject {
  const raw = b64uDecode(value, "public key");
  if (raw.length !== 32) {
    throw new Malformed("Ed25519 public key must be 32 bytes");
  }
  const der = Buffer.concat([ED25519_SPKI_PREFIX, raw]);
  return createPublicKey({ key: der, format: "der", type: "spki" });
}

/** Constant-time compare of two base64url Ed25519 public keys. */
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

export function signBytes(privateKey: KeyObject, payload: Buffer): string {
  if (!isEd25519PrivateKey(privateKey)) {
    throw new Malformed("signing key must be an Ed25519 private key");
  }
  const sig = cryptoSign(null, payload, privateKey);
  return b64uEncode(sig);
}

export type SignatureKind = "capcert" | "hop" | "receipt" | "manifest";

export function verifyBytes(
  publicKey: KeyObject,
  signature: string,
  payload: Buffer,
  kind: SignatureKind,
): void {
  const raw = b64uDecode(signature, `${kind} signature`);
  if (raw.length !== 64) {
    raiseSig(kind);
  }
  const ok = cryptoVerify(null, payload, publicKey, raw);
  if (!ok) {
    raiseSig(kind);
  }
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
): KeyObject {
  const password = passphraseBuffer(passphrase);
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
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
  if (!isEd25519PublicKey(publicKey)) {
    throw new IssuerKeyError("issuer public key must be an Ed25519 public key");
  }
  const pem = publicKey.export({ type: "spki", format: "pem" }) as string;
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
  if (!isEd25519PrivateKey(key)) {
    throw new IssuerKeyError("issuer PEM is not an Ed25519 private key");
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
  if (!isEd25519PublicKey(key)) {
    throw new IssuerKeyError("issuer public PEM is not an Ed25519 public key");
  }
  return key;
}

function raiseSig(kind: SignatureKind): never {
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
  throw new Malformed(`unknown signature kind ${String(kind)}`);
}
