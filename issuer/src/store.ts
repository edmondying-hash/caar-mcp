/**
 * Clients, issued certificates, the revocation deny-list, and the audit log.
 *
 * Production uses Postgres (`DATABASE_URL`). `CAAR_ISSUER_STORE=memory` is
 * refused in production because a restart would drop revocations.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import type { CapCert } from "caar-mcp";
import { ConfigError } from "./http-error.js";
import { parseClientPolicy, policyToJson, type ClientPolicy } from "./policy.js";

export interface ClientRecord {
  clientId: string;
  keyHash: string;
  policy: ClientPolicy;
  disabled: boolean;
}

export interface IssuedRecord {
  certId: string;
  clientId: string;
  bodySha256: string;
  cert: CapCert;
}

export interface AuditEvent {
  event: string;
  clientId: string | null;
  certId: string | null;
  detail: Record<string, unknown>;
}

export interface IssueInsert {
  cert: CapCert;
  clientId: string;
  subjectId: string;
  role: string;
  issuerKeyId: string;
  notBefore: Date;
  notAfter: Date;
  bodySha256: string;
  idempotencyKey: string | null;
  audit: AuditEvent;
}

export type SaveResult =
  | { kind: "created" }
  | { kind: "replay"; cert: CapCert }
  | { kind: "conflict" };

export interface Store {
  migrate(): Promise<void>;
  ready(): Promise<boolean>;
  close(): Promise<void>;
  createClient(input: { clientId: string; keyHash: string; policy: ClientPolicy }): Promise<"created" | "exists">;
  upsertDemoClient(input: { clientId: string; keyHash: string; policy: ClientPolicy }): Promise<void>;
  clientByKeyHash(keyHash: string): Promise<ClientRecord | null>;
  listClients(): Promise<Array<{ clientId: string; disabled: boolean; policy: ClientPolicy }>>;
  setDisabled(clientId: string, disabled: boolean): Promise<"ok" | "missing">;
  findIdempotent(clientId: string, idempotencyKey: string): Promise<IssuedRecord | null>;
  saveIssued(input: IssueInsert): Promise<SaveResult>;
  getIssued(certId: string): Promise<IssuedRecord | null>;
  revoke(input: {
    certId: string;
    actor: string;
    reason: string;
    ownerClientId: string | null;
  }): Promise<"revoked" | "already" | "missing" | "forbidden">;
  revokedIds(limit: number): Promise<string[]>;
  isRevoked(certId: string): Promise<boolean>;
  audit(event: AuditEvent): Promise<void>;
  recentAudit(limit: number): Promise<AuditEvent[]>;
  /** Store a verified root-signed revocation. Idempotent on `revocation_id`. */
  saveRootRevocation(input: { revocationId: string; keyId: string; document: unknown }): Promise<"created" | "exists">;
  rootRevocations(limit: number): Promise<unknown[]>;
}

const migrationsDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../migrations");

function splitSql(sql: string): string[] {
  const withoutComments = sql
    .split("\n")
    .filter((line) => !line.trim().startsWith("--"))
    .join("\n");
  return withoutComments
    .split(/;\s*(?:\n|$)/)
    .map((statement) => statement.trim())
    .filter((statement) => statement.length > 0);
}

function asPolicy(value: unknown, ceiling: number): ClientPolicy {
  try {
    return parseClientPolicy(value, ceiling, { allowPq: true });
  } catch {
    throw new ConfigError("stored client policy failed validation");
  }
}

function asCert(value: unknown): CapCert {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new ConfigError("stored certificate is not an object");
  }
  return value as CapCert;
}

export class MemoryStore implements Store {
  private readonly clients = new Map<string, ClientRecord>();
  private readonly byHash = new Map<string, string>();
  private readonly issued = new Map<string, IssuedRecord & { idempotencyKey: string | null }>();
  private readonly idem = new Map<string, string>();
  private readonly revoked = new Set<string>();
  private readonly events: AuditEvent[] = [];
  readonly maxTtlCeiling: number;

  constructor(maxTtlCeiling: number) {
    this.maxTtlCeiling = maxTtlCeiling;
  }

  async migrate(): Promise<void> {}

  async ready(): Promise<boolean> {
    return true;
  }

  async close(): Promise<void> {}

  async createClient(input: { clientId: string; keyHash: string; policy: ClientPolicy }): Promise<"created" | "exists"> {
    if (this.clients.has(input.clientId) || this.byHash.has(input.keyHash)) {
      return "exists";
    }
    this.clients.set(input.clientId, {
      clientId: input.clientId,
      keyHash: input.keyHash,
      policy: input.policy,
      disabled: false,
    });
    this.byHash.set(input.keyHash, input.clientId);
    return "created";
  }

  async upsertDemoClient(input: { clientId: string; keyHash: string; policy: ClientPolicy }): Promise<void> {
    const existing = this.clients.get(input.clientId);
    if (existing !== undefined && existing.keyHash !== input.keyHash) {
      this.byHash.delete(existing.keyHash);
    }
    const occupant = this.byHash.get(input.keyHash);
    if (occupant !== undefined && occupant !== input.clientId) {
      throw new ConfigError("demo client key hash is already used by another client");
    }
    this.clients.set(input.clientId, {
      clientId: input.clientId,
      keyHash: input.keyHash,
      policy: input.policy,
      disabled: false,
    });
    this.byHash.set(input.keyHash, input.clientId);
  }

  async clientByKeyHash(keyHash: string): Promise<ClientRecord | null> {
    const id = this.byHash.get(keyHash);
    if (id === undefined) {
      return null;
    }
    const record = this.clients.get(id);
    return record === undefined ? null : record;
  }

  async listClients(): Promise<Array<{ clientId: string; disabled: boolean; policy: ClientPolicy }>> {
    return [...this.clients.values()]
      .map((client) => ({
        clientId: client.clientId,
        disabled: client.disabled,
        policy: client.policy,
      }))
      .sort((a, b) => (a.clientId < b.clientId ? -1 : 1));
  }

  async setDisabled(clientId: string, disabled: boolean): Promise<"ok" | "missing"> {
    const record = this.clients.get(clientId);
    if (record === undefined) {
      return "missing";
    }
    record.disabled = disabled;
    return "ok";
  }

  async findIdempotent(clientId: string, idempotencyKey: string): Promise<IssuedRecord | null> {
    const certId = this.idem.get(`${clientId}\0${idempotencyKey}`);
    if (certId === undefined) {
      return null;
    }
    const row = this.issued.get(certId);
    if (row === undefined) {
      return null;
    }
    return { certId: row.certId, clientId: row.clientId, bodySha256: row.bodySha256, cert: row.cert };
  }

  async saveIssued(input: IssueInsert): Promise<SaveResult> {
    if (input.idempotencyKey !== null) {
      const existing = await this.findIdempotent(input.clientId, input.idempotencyKey);
      if (existing !== null) {
        if (existing.bodySha256 !== input.bodySha256) {
          return { kind: "conflict" };
        }
        return { kind: "replay", cert: existing.cert };
      }
    }
    if (this.issued.has(input.cert.cert_id)) {
      return { kind: "conflict" };
    }
    this.issued.set(input.cert.cert_id, {
      certId: input.cert.cert_id,
      clientId: input.clientId,
      bodySha256: input.bodySha256,
      cert: input.cert,
      idempotencyKey: input.idempotencyKey,
    });
    if (input.idempotencyKey !== null) {
      this.idem.set(`${input.clientId}\0${input.idempotencyKey}`, input.cert.cert_id);
    }
    this.events.push(input.audit);
    return { kind: "created" };
  }

  async getIssued(certId: string): Promise<IssuedRecord | null> {
    const row = this.issued.get(certId);
    if (row === undefined) {
      return null;
    }
    return { certId: row.certId, clientId: row.clientId, bodySha256: row.bodySha256, cert: row.cert };
  }

  async revoke(input: {
    certId: string;
    actor: string;
    reason: string;
    ownerClientId: string | null;
  }): Promise<"revoked" | "already" | "missing" | "forbidden"> {
    const row = this.issued.get(input.certId);
    if (row === undefined) {
      return "missing";
    }
    if (input.ownerClientId !== null && row.clientId !== input.ownerClientId) {
      return "forbidden";
    }
    if (this.revoked.has(input.certId)) {
      return "already";
    }
    this.revoked.add(input.certId);
    this.events.push({
      event: "revoked",
      clientId: input.ownerClientId ?? row.clientId,
      certId: input.certId,
      detail: { reason: input.reason, actor: input.actor },
    });
    return "revoked";
  }

  async revokedIds(limit: number): Promise<string[]> {
    return [...this.revoked].sort().slice(0, limit);
  }

  async isRevoked(certId: string): Promise<boolean> {
    return this.revoked.has(certId);
  }

  async audit(event: AuditEvent): Promise<void> {
    this.events.push(event);
  }

  async recentAudit(limit: number): Promise<AuditEvent[]> {
    return this.events.slice(-limit).reverse();
  }

  private readonly rootRevoked = new Map<string, unknown>();

  async saveRootRevocation(input: { revocationId: string; keyId: string; document: unknown }): Promise<"created" | "exists"> {
    if (this.rootRevoked.has(input.revocationId)) {
      return "exists";
    }
    this.rootRevoked.set(input.revocationId, structuredClone(input.document));
    return "created";
  }

  async rootRevocations(limit: number): Promise<unknown[]> {
    return [...this.rootRevoked.values()].slice(0, limit).map((item) => structuredClone(item));
  }
}

interface PgConfig {
  connectionString: string;
  ssl: false | { rejectUnauthorized: boolean } | undefined;
  maxTtlCeiling: number;
}

export class PgStore implements Store {
  private readonly pool: pg.Pool;
  private readonly ceiling: number;

  constructor(config: PgConfig) {
    this.ceiling = config.maxTtlCeiling;
    const options: pg.PoolConfig = {
      connectionString: config.connectionString,
      max: 5,
      connectionTimeoutMillis: 5_000,
      idleTimeoutMillis: 30_000,
      statement_timeout: 5_000,
      application_name: "caar-issuer",
    };
    if (config.ssl !== undefined) {
      options.ssl = config.ssl;
    }
    this.pool = new pg.Pool(options);
  }

  async migrate(): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query("SELECT pg_advisory_lock(81427633)");
      await client.query(
        `CREATE TABLE IF NOT EXISTS schema_migrations (
           version TEXT PRIMARY KEY,
           applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
         )`,
      );
      const files = fs
        .readdirSync(migrationsDir)
        .filter((name) => name.endsWith(".sql"))
        .sort();
      for (const name of files) {
        const version = name.replace(/\.sql$/, "");
        const seen = await client.query("SELECT 1 FROM schema_migrations WHERE version = $1", [version]);
        if (seen.rowCount !== 0) {
          continue;
        }
        const sql = fs.readFileSync(path.join(migrationsDir, name), "utf8");
        await client.query("BEGIN");
        try {
          for (const statement of splitSql(sql)) {
            await client.query(statement);
          }
          await client.query("INSERT INTO schema_migrations (version) VALUES ($1)", [version]);
          await client.query("COMMIT");
        } catch (err) {
          await client.query("ROLLBACK");
          throw err;
        }
      }
    } finally {
      await client.query("SELECT pg_advisory_unlock(81427633)").catch(() => undefined);
      client.release();
    }
  }

  async ready(): Promise<boolean> {
    try {
      await this.pool.query("SELECT 1");
      return true;
    } catch {
      return false;
    }
  }

  async close(): Promise<void> {
    await this.pool.end();
  }

  private clientFromRow(row: { client_id: string; key_hash: string; policy_json: unknown; disabled: boolean }): ClientRecord {
    return {
      clientId: row.client_id,
      keyHash: row.key_hash,
      policy: asPolicy(row.policy_json, this.ceiling),
      disabled: row.disabled,
    };
  }

  async createClient(input: { clientId: string; keyHash: string; policy: ClientPolicy }): Promise<"created" | "exists"> {
    const result = await this.pool.query(
      `INSERT INTO clients (client_id, key_hash, policy_json)
       VALUES ($1, $2, $3::jsonb)
       ON CONFLICT DO NOTHING`,
      [input.clientId, input.keyHash, JSON.stringify(policyToJson(input.policy))],
    );
    return result.rowCount === 1 ? "created" : "exists";
  }

  async upsertDemoClient(input: { clientId: string; keyHash: string; policy: ClientPolicy }): Promise<void> {
    await this.pool.query(
      `INSERT INTO clients (client_id, key_hash, policy_json, disabled)
       VALUES ($1, $2, $3::jsonb, FALSE)
       ON CONFLICT (client_id) DO UPDATE
         SET key_hash = EXCLUDED.key_hash,
             policy_json = EXCLUDED.policy_json,
             disabled = FALSE`,
      [input.clientId, input.keyHash, JSON.stringify(policyToJson(input.policy))],
    );
  }

  async clientByKeyHash(keyHash: string): Promise<ClientRecord | null> {
    const result = await this.pool.query(
      "SELECT client_id, key_hash, policy_json, disabled FROM clients WHERE key_hash = $1",
      [keyHash],
    );
    const row = result.rows[0] as
      | { client_id: string; key_hash: string; policy_json: unknown; disabled: boolean }
      | undefined;
    return row === undefined ? null : this.clientFromRow(row);
  }

  async listClients(): Promise<Array<{ clientId: string; disabled: boolean; policy: ClientPolicy }>> {
    const result = await this.pool.query(
      "SELECT client_id, key_hash, policy_json, disabled FROM clients ORDER BY client_id",
    );
    return result.rows.map((row: { client_id: string; key_hash: string; policy_json: unknown; disabled: boolean }) => {
      const client = this.clientFromRow(row);
      return { clientId: client.clientId, disabled: client.disabled, policy: client.policy };
    });
  }

  async setDisabled(clientId: string, disabled: boolean): Promise<"ok" | "missing"> {
    const result = await this.pool.query("UPDATE clients SET disabled = $2 WHERE client_id = $1", [
      clientId,
      disabled,
    ]);
    return result.rowCount === 1 ? "ok" : "missing";
  }

  private issuedFromRow(row: {
    cert_id: string;
    client_id: string;
    body_sha256: string;
    cert_json: unknown;
  }): IssuedRecord {
    return {
      certId: row.cert_id,
      clientId: row.client_id,
      bodySha256: row.body_sha256,
      cert: asCert(row.cert_json),
    };
  }

  async findIdempotent(clientId: string, idempotencyKey: string): Promise<IssuedRecord | null> {
    const result = await this.pool.query(
      `SELECT cert_id, client_id, body_sha256, cert_json
       FROM issued_certs
       WHERE client_id = $1 AND idempotency_key = $2`,
      [clientId, idempotencyKey],
    );
    const row = result.rows[0] as
      | { cert_id: string; client_id: string; body_sha256: string; cert_json: unknown }
      | undefined;
    return row === undefined ? null : this.issuedFromRow(row);
  }

  async saveIssued(input: IssueInsert): Promise<SaveResult> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const inserted = await client.query(
        `INSERT INTO issued_certs (
           cert_id, client_id, subject_id, role, issuer_key_id, not_before, not_after,
           body_sha256, idempotency_key, cert_json
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb)
         ON CONFLICT (client_id, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING
         RETURNING cert_id`,
        [
          input.cert.cert_id,
          input.clientId,
          input.subjectId,
          input.role,
          input.issuerKeyId,
          input.notBefore,
          input.notAfter,
          input.bodySha256,
          input.idempotencyKey,
          JSON.stringify(input.cert),
        ],
      );
      if (inserted.rowCount !== 1) {
        await client.query("ROLLBACK");
        if (input.idempotencyKey === null) {
          return { kind: "conflict" };
        }
        const existing = await this.findIdempotent(input.clientId, input.idempotencyKey);
        if (existing === null) {
          return { kind: "conflict" };
        }
        if (existing.bodySha256 !== input.bodySha256) {
          return { kind: "conflict" };
        }
        return { kind: "replay", cert: existing.cert };
      }
      await client.query(
        `INSERT INTO audit_log (event, client_id, cert_id, detail)
         VALUES ($1, $2, $3, $4::jsonb)`,
        [input.audit.event, input.audit.clientId, input.audit.certId, JSON.stringify(input.audit.detail)],
      );
      await client.query("COMMIT");
      return { kind: "created" };
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  async getIssued(certId: string): Promise<IssuedRecord | null> {
    const result = await this.pool.query(
      "SELECT cert_id, client_id, body_sha256, cert_json FROM issued_certs WHERE cert_id = $1",
      [certId],
    );
    const row = result.rows[0] as
      | { cert_id: string; client_id: string; body_sha256: string; cert_json: unknown }
      | undefined;
    return row === undefined ? null : this.issuedFromRow(row);
  }

  async revoke(input: {
    certId: string;
    actor: string;
    reason: string;
    ownerClientId: string | null;
  }): Promise<"revoked" | "already" | "missing" | "forbidden"> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const found = await client.query("SELECT client_id FROM issued_certs WHERE cert_id = $1", [input.certId]);
      const row = found.rows[0] as { client_id: string } | undefined;
      if (row === undefined) {
        await client.query("ROLLBACK");
        return "missing";
      }
      if (input.ownerClientId !== null && row.client_id !== input.ownerClientId) {
        await client.query("ROLLBACK");
        return "forbidden";
      }
      const inserted = await client.query(
        `INSERT INTO revocations (cert_id, revoked_by, reason)
         VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING`,
        [input.certId, input.actor, input.reason],
      );
      if (inserted.rowCount !== 1) {
        await client.query("ROLLBACK");
        return "already";
      }
      await client.query(
        `INSERT INTO audit_log (event, client_id, cert_id, detail)
         VALUES ('revoked', $1, $2, $3::jsonb)`,
        [
          input.ownerClientId ?? row.client_id,
          input.certId,
          JSON.stringify({ reason: input.reason, actor: input.actor }),
        ],
      );
      await client.query("COMMIT");
      return "revoked";
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  async revokedIds(limit: number): Promise<string[]> {
    const result = await this.pool.query(
      "SELECT cert_id FROM revocations ORDER BY cert_id LIMIT $1",
      [limit],
    );
    return result.rows.map((row: { cert_id: string }) => row.cert_id);
  }

  async isRevoked(certId: string): Promise<boolean> {
    const result = await this.pool.query("SELECT 1 FROM revocations WHERE cert_id = $1", [certId]);
    return result.rowCount === 1;
  }

  async audit(event: AuditEvent): Promise<void> {
    await this.pool.query(
      `INSERT INTO audit_log (event, client_id, cert_id, detail) VALUES ($1, $2, $3, $4::jsonb)`,
      [event.event, event.clientId, event.certId, JSON.stringify(event.detail)],
    );
  }

  async recentAudit(limit: number): Promise<AuditEvent[]> {
    const result = await this.pool.query(
      `SELECT event, client_id, cert_id, detail
       FROM audit_log
       ORDER BY id DESC
       LIMIT $1`,
      [limit],
    );
    return result.rows.map(
      (row: { event: string; client_id: string | null; cert_id: string | null; detail: unknown }) => ({
        event: row.event,
        clientId: row.client_id,
        certId: row.cert_id,
        detail: typeof row.detail === "object" && row.detail !== null ? (row.detail as Record<string, unknown>) : {},
      }),
    );
  }

  async saveRootRevocation(input: { revocationId: string; keyId: string; document: unknown }): Promise<"created" | "exists"> {
    const result = await this.pool.query(
      `INSERT INTO root_revocations (revocation_id, revoked_key_id, document)
       VALUES ($1, $2, $3::jsonb)
       ON CONFLICT (revocation_id) DO NOTHING`,
      [input.revocationId, input.keyId, JSON.stringify(input.document)],
    );
    return result.rowCount === 1 ? "created" : "exists";
  }

  async rootRevocations(limit: number): Promise<unknown[]> {
    const result = await this.pool.query(
      `SELECT document FROM root_revocations ORDER BY created_at, revocation_id LIMIT $1`,
      [limit],
    );
    return result.rows.map((row: { document: unknown }) => row.document);
  }
}

export function pgSslOption(
  mode: string | undefined,
): false | { rejectUnauthorized: boolean } | undefined {
  if (mode === undefined || mode === "") {
    return undefined;
  }
  if (mode === "disable") {
    return false;
  }
  if (mode === "require") {
    return { rejectUnauthorized: true };
  }
  if (mode === "require-insecure") {
    return { rejectUnauthorized: false };
  }
  throw new ConfigError("CAAR_ISSUER_PGSSL must be disable, require, or require-insecure");
}

export async function openStore(options: {
  kind: "memory" | "postgres";
  databaseUrl: string | null;
  ssl: false | { rejectUnauthorized: boolean } | undefined;
  maxTtlCeiling: number;
}): Promise<Store> {
  if (options.kind === "memory") {
    return new MemoryStore(options.maxTtlCeiling);
  }
  if (options.databaseUrl === null || options.databaseUrl === "") {
    throw new ConfigError("postgres store requires DATABASE_URL");
  }
  return new PgStore({
    connectionString: options.databaseUrl,
    ssl: options.ssl,
    maxTtlCeiling: options.maxTtlCeiling,
  });
}

/** Test helper. Drops issuer rows without dropping schema_migrations. */
export async function truncateIssuerTables(connectionString: string): Promise<void> {
  const pool = new pg.Pool({ connectionString, max: 1 });
  try {
    await pool.query("TRUNCATE audit_log, revocations, issued_certs, clients RESTART IDENTITY CASCADE");
  } finally {
    await pool.end();
  }
}
