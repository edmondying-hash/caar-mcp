/**
 * Process configuration. Production refuses to start unless issuer keys,
 * the pinned root and a valid root delegation for every issuing key, an
 * admin credential with a TOTP secret, and Postgres are set, and unless every
 * signing key is held in a KMS. A local encrypted PKCS#8 key in production needs
 * `CAAR_ISSUER_ALLOW_LOCAL_KEYS=1`. Messages thrown from here do not include
 * secret values, key ARNs, or account ids.
 */

import { createHash } from "node:crypto";
import { ALG_EDDSA, ALG_MLDSA65, ALG_MLDSA65_ED25519 } from "caar-mcp";
import { hashApiKey } from "./api-key.js";
import { ConfigError } from "./http-error.js";
import {
  describeIssuerKeys,
  loadIssuerKeys,
  localSigningKeyIds,
  type IssuerAlg,
  type LoadedIssuerKeys,
} from "./keys.js";
import type { KmsApiFactory } from "./kms.js";
import type { Logger } from "./log.js";
import { pgSslOption } from "./store.js";
import { describeWindow, parseAdminWindow, type AdminWindow } from "./admin-window.js";
import { alertUrlFromEnv } from "./alert.js";
import { parseDeception, type DeceptionConfig } from "./deception.js";
import { loadRootChain, requireDelegatedSigners, type RootChain } from "./root-chain.js";
import { TotpVerifier, base32Decode } from "./totp.js";

/**
 * SHA-256 (unpadded base64url) of the decoded root public key. Logged instead
 * of the key itself: a post-quantum root key is about 2.6 KB and log
 * pipelines may cut long values. Compute the same value from the pin or from
 * `root.public_key` in `GET /v1/trust` and compare it out of band.
 */
export function rootKeyFingerprint(publicKeyB64u: string): string {
  return createHash("sha256").update(Buffer.from(publicKeyB64u, "base64url")).digest("base64url");
}

export const SERVICE_NAME = "caar-issuer";
export const SERVICE_VERSION = "0.7.0";
export const LISTEN_HOST = "0.0.0.0";

const PARTY_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const TOKEN_RE = /^[A-Za-z0-9._~+-]{32,256}$/;

export interface Limits {
  maxBodyBytes: number;
  requestTimeoutMs: number;
  ipReadPerWindow: number;
  ipWritePerWindow: number;
  clientWritePerWindow: number;
  windowMs: number;
  maxKeys: number;
}

export interface ServiceConfig {
  mode: "production" | "demo";
  partyId: string;
  epoch: number;
  keys: LoadedIssuerKeys;
  adminKeyHash: Buffer;
  pepper: string;
  limits: Limits;
  demoTools: boolean;
  trustProxy: boolean;
  maxTtlSeconds: number;
  allowPqSubjects: boolean;
  notBeforeSkewSeconds: number;
  revocationListCap: number;
  storeKind: "memory" | "postgres";
  databaseUrl: string | null;
  /** `CAAR_ISSUER_ALLOW_LOCAL_KEYS`: production accepted a key held in process memory. */
  allowLocalKeys: boolean;
  /** Pinned root, root-signed delegations and revocations. */
  chain: RootChain;
  adminWindow: AdminWindow;
  /** RFC 6238 secret for admin calls. Required in production. */
  adminTotpSecret: Buffer | null;
  deception: DeceptionConfig;
  alerts: { url: string | null; maxPerMinute: number; timeoutMs: number };
  pgSsl: false | { rejectUnauthorized: boolean } | undefined;
  demoClientKeyHash: string | null;
  port: number;
}

function intEnv(env: NodeJS.ProcessEnv, name: string, fallback: number, min: number, max: number): number {
  const raw = env[name];
  if (raw === undefined || raw === "") {
    return fallback;
  }
  if (!/^[0-9]+$/.test(raw)) {
    throw new ConfigError(`${name} must be an integer`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new ConfigError(`${name} is out of range`);
  }
  return value;
}

function flag(value: string | undefined): boolean {
  return value === "1" || value === "true";
}

function demoAlgFromEnv(env: NodeJS.ProcessEnv, mode: "production" | "demo"): IssuerAlg {
  if (mode !== "demo") {
    return ALG_EDDSA;
  }
  const raw = env.CAAR_ISSUER_DEMO_ALG;
  if (raw === undefined || raw === "") {
    return ALG_EDDSA;
  }
  if (raw !== ALG_EDDSA && raw !== ALG_MLDSA65 && raw !== ALG_MLDSA65_ED25519) {
    throw new ConfigError("CAAR_ISSUER_DEMO_ALG must be EdDSA, ML-DSA-65, or ML-DSA-65-Ed25519");
  }
  return raw;
}

function requireToken(value: string | undefined, name: string): string {
  if (value === undefined || !TOKEN_RE.test(value)) {
    throw new ConfigError(`${name} must be 32-256 URL-safe characters`);
  }
  if (new Set(value).size < 8) {
    throw new ConfigError(`${name} does not have enough distinct characters`);
  }
  return value;
}

export interface LoadConfigOptions {
  /** Test hook for the KMS client. Defaults to the optional AWS SDK. */
  kmsApiFactory?: KmsApiFactory;
  /** Test clock for delegation checks. */
  now?: Date;
}

export function loadConfig(env: NodeJS.ProcessEnv, logger: Logger, options: LoadConfigOptions = {}): ServiceConfig {
  const modeRaw = env.CAAR_ISSUER_MODE ?? "production";
  if (modeRaw !== "production" && modeRaw !== "demo") {
    throw new ConfigError("CAAR_ISSUER_MODE must be production or demo");
  }
  const mode = modeRaw;
  const partyId = env.CAAR_ISSUER_PARTY_ID ?? "";
  if (!PARTY_RE.test(partyId)) {
    throw new ConfigError("CAAR_ISSUER_PARTY_ID must be a short party id");
  }
  let epoch: number;
  if (env.CAAR_ISSUER_EPOCH === undefined || env.CAAR_ISSUER_EPOCH === "") {
    if (mode !== "demo") {
      throw new ConfigError("CAAR_ISSUER_EPOCH is required in production");
    }
    epoch = 1;
  } else {
    epoch = intEnv(env, "CAAR_ISSUER_EPOCH", 1, 0, 1_000_000);
  }
  const maxTtlSeconds = intEnv(env, "CAAR_ISSUER_MAX_TTL_SECONDS", 86_400, 60, 604_800);
  const demoTools = flag(env.CAAR_ISSUER_DEMO_TOOLS);
  // PQ subject keys are a demo. Production ignores the flag so a copied
  // environment cannot certify ML-DSA or SLH-DSA subjects.
  let allowPqSubjects = false;
  if (flag(env.CAAR_ISSUER_ALLOW_PQ_SUBJECTS)) {
    if (mode === "production") {
      logger.info("pq_subjects_ignored", {
        warning: "CAAR_ISSUER_ALLOW_PQ_SUBJECTS is demo-only and is ignored in production mode",
      });
    } else {
      allowPqSubjects = true;
    }
  }
  const demoClientKey = env.CAAR_ISSUER_DEMO_CLIENT_KEY;
  const storeRaw = env.CAAR_ISSUER_STORE ?? "postgres";
  if (storeRaw !== "memory" && storeRaw !== "postgres") {
    throw new ConfigError("CAAR_ISSUER_STORE must be postgres or memory");
  }
  const databaseUrl = env.CAAR_ISSUER_DATABASE_URL || env.DATABASE_URL || null;
  if (mode === "production") {
    if (demoTools) {
      throw new ConfigError("CAAR_ISSUER_DEMO_TOOLS must be off in production");
    }
    if (demoClientKey !== undefined && demoClientKey !== "") {
      throw new ConfigError("CAAR_ISSUER_DEMO_CLIENT_KEY must be unset in production");
    }
    if (storeRaw === "memory") {
      throw new ConfigError("production mode requires CAAR_ISSUER_STORE=postgres");
    }
    if (databaseUrl === null) {
      throw new ConfigError("production mode requires DATABASE_URL");
    }
  }
  const demoAlg = demoAlgFromEnv(env, mode);
  const keys = loadIssuerKeys(env, {
    mode,
    epoch,
    demoAlg,
    ...(options.kmsApiFactory ? { kmsApiFactory: options.kmsApiFactory } : {}),
  });
  if (mode === "production" && keys.ephemeral) {
    throw new ConfigError("production mode cannot use ephemeral issuer keys");
  }
  if (keys.signers.size === 0 || !keys.signers.has(keys.activeKeyId)) {
    throw new ConfigError("issuer has no signing key for active_key_id");
  }
  const allowLocalKeys = flag(env.CAAR_ISSUER_ALLOW_LOCAL_KEYS);
  const localKeys = localSigningKeyIds(keys);
  if (mode === "production" && localKeys.length > 0) {
    if (!allowLocalKeys) {
      throw new ConfigError(
        "production mode requires KMS-held issuer keys; set CAAR_ISSUER_ALLOW_LOCAL_KEYS=1 to accept an encrypted PKCS#8 key held in process memory",
      );
    }
    logger.info("issuer_local_keys_allowed", {
      key_ids: localKeys,
      warning: "CAAR_ISSUER_ALLOW_LOCAL_KEYS=1: these production signing keys are decrypted into process memory",
    });
  }
  if (storeRaw === "postgres" && databaseUrl === null) {
    throw new ConfigError("postgres store requires DATABASE_URL");
  }
  const now = options.now ?? new Date();
  const chain = loadRootChain(env, { mode, partyId, epoch, keys, now });
  // Fail closed: every issuing key needs a matching root delegation valid now.
  const active = requireDelegatedSigners(chain, keys, now).get(keys.activeKeyId);
  if (active === undefined) {
    throw new ConfigError("active issuing key has no root delegation");
  }
  const daysLeft = Math.floor((active.notAfter.getTime() - now.getTime()) / 86_400_000);
  logger.info(chain.softwareRoot === null ? "issuer_root_loaded" : "issuer_root_ephemeral", {
    root_key_id: chain.root.keyId,
    root_alg: chain.root.alg,
    root_public_key_sha256: rootKeyFingerprint(chain.root.publicKey),
    delegations: chain.delegations.length,
    root_revocations: chain.revocations.length,
    active_key_id: keys.activeKeyId,
    active_delegation_not_after: active.notAfter.toISOString(),
    active_delegation_days_left: daysLeft,
    ...(chain.softwareRoot === null
      ? {}
      : { warning: "demo mode generated an in-memory software root; this process is not a production issuer" }),
  });
  const adminWindow = parseAdminWindow(env, mode);
  const totpRaw = env.CAAR_ISSUER_ADMIN_TOTP_SECRET;
  let adminTotpSecret: Buffer | null = null;
  if (totpRaw !== undefined && totpRaw !== "") {
    adminTotpSecret = base32Decode(totpRaw);
    new TotpVerifier(adminTotpSecret);
  } else if (mode === "production") {
    throw new ConfigError("production mode requires CAAR_ISSUER_ADMIN_TOTP_SECRET (base32, 16+ bytes)");
  } else {
    logger.info("admin_totp_unset", { warning: "demo mode: admin calls need only the admin key inside the window" });
  }
  const adminKey = requireToken(env.CAAR_ISSUER_ADMIN_KEY, "CAAR_ISSUER_ADMIN_KEY");
  const pepper = env.CAAR_ISSUER_KEY_PEPPER ?? "";
  if (pepper.length > 256 || pepper.includes("\n") || pepper.includes("\0")) {
    throw new ConfigError("CAAR_ISSUER_KEY_PEPPER was rejected");
  }
  const deception = parseDeception(env, mode, (token) => hashApiKey(token, pepper));
  if (deception.decoyAdminKeyHash !== null && deception.decoyAdminKeyHash.equals(hashApiKey(adminKey, pepper))) {
    throw new ConfigError("CAAR_ISSUER_DECOY_ADMIN_KEY must differ from CAAR_ISSUER_ADMIN_KEY");
  }
  const alertUrl = alertUrlFromEnv(env, mode);
  logger.info("deception_configured", {
    decoy: deception.decoyUrl === null ? "unset (404)" : "set",
    decoy_admin_key: deception.decoyAdminKeyHash !== null,
    bait_paths: deception.baitPaths.size,
    failure_threshold: deception.failureThreshold,
    alert_webhook: alertUrl !== null,
    admin_window: describeWindow(adminWindow),
  });
  if (mode === "production" && pepper.length === 0) {
    logger.info("pepper_unset", {
      warning: "CAAR_ISSUER_KEY_PEPPER is unset; set a stable pepper before creating clients",
    });
  }
  let demoClientKeyHash: string | null = null;
  if (demoClientKey !== undefined && demoClientKey !== "") {
    if (!demoTools || mode !== "demo") {
      throw new ConfigError("CAAR_ISSUER_DEMO_CLIENT_KEY requires demo mode and CAAR_ISSUER_DEMO_TOOLS=1");
    }
    requireToken(demoClientKey, "CAAR_ISSUER_DEMO_CLIENT_KEY");
    demoClientKeyHash = hashApiKey(demoClientKey, pepper).toString("hex");
  }
  if (keys.ephemeral) {
    const active = keys.published.find((key) => key.keyId === keys.activeKeyId);
    logger.info("issuer_keys_ephemeral", {
      key_id: keys.activeKeyId,
      alg: active?.alg ?? keys.signers.get(keys.activeKeyId)?.alg ?? ALG_EDDSA,
      public_key: active?.publicKey ?? "",
      warning: "demo mode generated an ephemeral issuer key; this process is not a production issuer",
    });
  } else {
    logger.info("issuer_keys_loaded", {
      active_key_id: keys.activeKeyId,
      keys: describeIssuerKeys(keys),
    });
  }
  const port = intEnv(env, "PORT", 8080, 1, 65_535);
  return {
    mode,
    partyId,
    epoch,
    keys,
    adminKeyHash: hashApiKey(adminKey, pepper),
    pepper,
    limits: {
      maxBodyBytes: intEnv(env, "CAAR_ISSUER_MAX_BODY_BYTES", 65_536, 1_024, 1_048_576),
      requestTimeoutMs: intEnv(env, "CAAR_ISSUER_REQUEST_TIMEOUT_MS", 5_000, 100, 30_000),
      ipReadPerWindow: intEnv(env, "CAAR_ISSUER_IP_READ_LIMIT", 120, 1, 100_000),
      ipWritePerWindow: intEnv(env, "CAAR_ISSUER_IP_WRITE_LIMIT", 30, 1, 100_000),
      clientWritePerWindow: intEnv(env, "CAAR_ISSUER_CLIENT_WRITE_LIMIT", 20, 1, 100_000),
      windowMs: intEnv(env, "CAAR_ISSUER_RATE_WINDOW_MS", 60_000, 1_000, 3_600_000),
      maxKeys: intEnv(env, "CAAR_ISSUER_RATE_MAX_KEYS", 10_000, 100, 1_000_000),
    },
    demoTools,
    trustProxy: flag(env.CAAR_ISSUER_TRUST_PROXY),
    maxTtlSeconds,
    allowPqSubjects,
    notBeforeSkewSeconds: intEnv(env, "CAAR_ISSUER_NOT_BEFORE_SKEW_SECONDS", 60, 0, 300),
    revocationListCap: intEnv(env, "CAAR_ISSUER_REVOCATION_CAP", 10_000, 1, 100_000),
    storeKind: storeRaw,
    databaseUrl,
    allowLocalKeys: mode === "production" && allowLocalKeys,
    chain,
    adminWindow,
    adminTotpSecret,
    deception,
    alerts: {
      url: alertUrl,
      maxPerMinute: intEnv(env, "CAAR_ISSUER_ALERT_MAX_PER_MINUTE", 10, 1, 600),
      timeoutMs: intEnv(env, "CAAR_ISSUER_ALERT_TIMEOUT_MS", 3_000, 100, 30_000),
    },
    pgSsl: pgSslOption(env.CAAR_ISSUER_PGSSL),
    demoClientKeyHash,
    port,
  };
}
