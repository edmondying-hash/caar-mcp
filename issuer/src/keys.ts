/**
 * Issuer keys.
 *
 * Production loads encrypted PKCS#8 PEMs from `CAAR_ISSUER_KEYS` or
 * `CAAR_ISSUER_KEYS_FILE`. A revoked key is public-only, so a compromised
 * private key is not decrypted into this process. Demo mode may generate one
 * ephemeral Ed25519 key when no material is configured. That path is refused
 * in production.
 */

import { KeyObject, createPrivateKey } from "node:crypto";
import fs from "node:fs";
import {
  ALG_EDDSA,
  ALG_ES256,
  Ed25519Signer,
  ES256Signer,
  loadPublicKey,
  publicKeyB64u,
  type SyncSigner,
} from "caar-mcp";
import { ConfigError } from "./http-error.js";

/**
 * The issuer signs with EdDSA or ES256 only. caar-mcp's key types also cover
 * the optional post-quantum algorithms; this narrows them back for the issuer.
 * Adding a PQ issuer key is a separate, reviewed rollout step.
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
  alg: "EdDSA" | "ES256";
  publicKey: string;
  publicKeyPem: string;
  epoch: number;
  revoked: boolean;
}

export interface LoadedIssuerKeys {
  activeKeyId: string;
  signers: Map<string, SyncSigner>;
  published: PublishedKey[];
  ephemeral: boolean;
}

interface SigningKeySpec {
  key_id: string;
  alg: "EdDSA" | "ES256";
  revoked?: false;
  encrypted_pkcs8_pem: string;
  passphrase?: string;
  passphrase_env?: string;
}

function algOf(key: KeyObject): "EdDSA" | "ES256" {
  if (key.asymmetricKeyType === "ed25519") {
    return ALG_EDDSA;
  }
  if (key.asymmetricKeyType === "ec") {
    return ALG_ES256;
  }
  throw new ConfigError("issuer key algorithm is not supported");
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

function publicMaterial(publicKey: KeyObject, spec: { keyId: string; alg: "EdDSA" | "ES256"; epoch: number; revoked: boolean }): PublishedKey {
  if (algOf(publicKey) !== spec.alg) {
    throw new ConfigError(`issuer key '${spec.keyId}' alg does not match the key`);
  }
  const pem = publicKey.export({ type: "spki", format: "pem" });
  if (typeof pem !== "string") {
    throw new ConfigError(`issuer key '${spec.keyId}' public key could not be exported`);
  }
  return {
    keyId: spec.keyId,
    alg: spec.alg,
    publicKey: publicKeyB64u(publicKey),
    publicKeyPem: pem,
    epoch: spec.epoch,
    revoked: spec.revoked,
  };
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

function parseSpec(raw: unknown, env: NodeJS.ProcessEnv, epoch: number): LoadedIssuerKeys {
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
  const signers = new Map<string, SyncSigner>();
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
      published.push(publicMaterial(publicKey, { keyId, alg, epoch, revoked: true }));
      continue;
    }
    if (item.revoked !== undefined && item.revoked !== false) {
      throw new ConfigError(`issuer key '${keyId}' revoked must be a boolean`);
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
      publicMaterial(asClassicalKey(signer.publicKey()), { keyId, alg, epoch, revoked: false }),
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

export function loadIssuerKeys(
  env: NodeJS.ProcessEnv,
  options: { mode: "production" | "demo"; epoch: number },
): LoadedIssuerKeys {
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
    const signer = new Ed25519Signer(null, "ephemeral");
    const published = publicMaterial(asClassicalKey(signer.publicKey()), {
      keyId: "ephemeral",
      alg: ALG_EDDSA,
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
  return parseSpec(parsed, env, options.epoch);
}

export function ephemeralDemoKeys(epoch: number): LoadedIssuerKeys {
  return loadIssuerKeys({}, { mode: "demo", epoch });
}
