/**
 * Process configuration. Production refuses to start unless issuer keys,
 * an admin credential, and Postgres are set. Messages thrown from here do
 * not include secret values.
 */

import { ALG_EDDSA, ALG_MLDSA65, ALG_MLDSA65_ED25519 } from "caar-mcp";
import { hashApiKey } from "./api-key.js";
import { ConfigError } from "./http-error.js";
import { loadIssuerKeys, type IssuerAlg, type LoadedIssuerKeys } from "./keys.js";
import type { Logger } from "./log.js";
import { pgSslOption } from "./store.js";

export const SERVICE_NAME = "caar-issuer";
export const SERVICE_VERSION = "0.1.0";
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

export function loadConfig(env: NodeJS.ProcessEnv, logger: Logger): ServiceConfig {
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
  const keys = loadIssuerKeys(env, { mode, epoch, demoAlg });
  if (mode === "production" && keys.ephemeral) {
    throw new ConfigError("production mode cannot use ephemeral issuer keys");
  }
  if (storeRaw === "postgres" && databaseUrl === null) {
    throw new ConfigError("postgres store requires DATABASE_URL");
  }
  const adminKey = requireToken(env.CAAR_ISSUER_ADMIN_KEY, "CAAR_ISSUER_ADMIN_KEY");
  const pepper = env.CAAR_ISSUER_KEY_PEPPER ?? "";
  if (pepper.length > 256 || pepper.includes("\n") || pepper.includes("\0")) {
    throw new ConfigError("CAAR_ISSUER_KEY_PEPPER was rejected");
  }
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
      keys: keys.published.map((key) => ({
        key_id: key.keyId,
        alg: key.alg,
        revoked: key.revoked,
        public_key: key.publicKey,
      })),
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
    pgSsl: pgSslOption(env.CAAR_ISSUER_PGSSL),
    demoClientKeyHash,
    port,
  };
}
