/**
 * Nonce stores for hop replay protection.
 *
 * `NonceStore.checkAndRecord(nonce, issuedAt)` returns `true` when this call
 * inserts the nonce and `false` when that nonce is already recorded. Rows older
 * than the freshness window are pruned, so the store only has to remember
 * nonces that can still be fresh.
 *
 * `MemoryNonceStore` is process-local and bounded: at capacity it evicts the
 * oldest `issued_at` entry instead of refusing valid calls (a legitimate burst
 * should not be a self-DoS). An evicted nonce is no longer replay-protected
 * within the window, so size it above the expected concurrent hop count; the
 * shared SQLite and Postgres stores keep every unexpired nonce.
 *
 * `SqliteNonceStore` keeps the same contract in a SQLite file (WAL, PRIMARY KEY
 * on nonce, `idx_nonces_issued_at` index, `busy_timeout=5000`, `BEGIN IMMEDIATE`)
 * using Node 22's built-in `node:sqlite`, so a new process opening the file
 * still rejects a replay.
 * `PostgresNonceStore` keeps it in Postgres so several hosts share one replay
 * state; the pg-style executor is injected, not imported. Because node-postgres
 * is async-only, `PostgresNonceStore` is the async shape: its `checkAndRecord`
 * returns a Promise.
 */

import { DatabaseSync } from "node:sqlite";
import { NonceCacheFull, ReplayError } from "./errors.js";
import { ensureUtc, formatTime, utcNow } from "./timeutil.js";

export const DEFAULT_FRESHNESS_WINDOW_MS = 300 * 1000;

export interface NonceStore {
  readonly windowMs?: number;
  /** Insert `nonce` at `issuedAt`. `false` means it was already stored. */
  checkAndRecord(nonce: string, issuedAt: Date): boolean;
}

export interface MemoryNonceStoreOptions {
  maxEntries?: number;
  windowMs?: number;
  now?: () => Date;
}

/** In-memory `NonceStore`. Lost on restart; evicts the oldest entry at capacity. */
export class MemoryNonceStore implements NonceStore {
  readonly maxEntries: number;
  readonly windowMs: number;
  private readonly _now: () => Date;
  protected readonly _entries = new Map<string, Date>();

  constructor(options: MemoryNonceStoreOptions = {}) {
    const {
      maxEntries = 10_000,
      windowMs = DEFAULT_FRESHNESS_WINDOW_MS,
      now = utcNow,
    } = options;
    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new RangeError("maxEntries must be a positive integer");
    }
    if (!Number.isFinite(windowMs) || windowMs <= 0) {
      throw new RangeError("windowMs must be positive");
    }
    this.maxEntries = maxEntries;
    this.windowMs = windowMs;
    this._now = now;
  }

  get size(): number {
    return this._entries.size;
  }

  checkAndRecord(nonce: string, issuedAt: Date): boolean {
    const stamp = ensureUtc(issuedAt, "issued_at");
    this._purge(this._reference(stamp));
    if (this._entries.has(nonce)) {
      return false;
    }
    if (this._entries.size >= this.maxEntries) {
      let oldestKey: string | null = null;
      let oldestStamp = Number.POSITIVE_INFINITY;
      for (const [key, value] of this._entries.entries()) {
        if (value.getTime() <= oldestStamp) {
          oldestStamp = value.getTime();
          oldestKey = key;
        }
      }
      if (oldestKey !== null) {
        this._entries.delete(oldestKey);
      }
    }
    this._entries.set(nonce, stamp);
    return true;
  }

  private _reference(issuedAt: Date): Date {
    const wall = ensureUtc(this._now(), "now");
    if (Math.abs(wall.getTime() - issuedAt.getTime()) > this.windowMs) {
      return issuedAt;
    }
    return wall;
  }

  private _purge(now: Date): void {
    const cutoff = now.getTime() - this.windowMs;
    for (const [item, stamp] of this._entries.entries()) {
      if (stamp.getTime() < cutoff) {
        this._entries.delete(item);
      }
    }
  }
}

/** Legacy alias for `MemoryNonceStore` with `remember()` helper. */
export class NonceCache extends MemoryNonceStore {
  remember(nonce: string, expiresAt: Date, now: Date): void {
    const until = ensureUtc(expiresAt, "nonce expiry");
    const ref = ensureUtc(now, "now");
    for (const [item, exp] of this._entries.entries()) {
      if (exp.getTime() <= ref.getTime()) {
        this._entries.delete(item);
      }
    }
    if (this._entries.has(nonce)) {
      throw new ReplayError("nonce was already used in this process");
    }
    if (this._entries.size >= this.maxEntries) {
      throw new NonceCacheFull(
        `process-local nonce cache is full (${this.maxEntries} unexpired entries)`,
      );
    }
    this._entries.set(nonce, until);
  }
}

export interface SqliteNonceStoreOptions {
  windowMs?: number;
  now?: () => Date;
}

function isUniqueConstraintError(err: unknown): boolean {
  if (!err || typeof err !== "object") {
    return false;
  }
  const e = err as { errcode?: number; errstr?: string; message?: string };
  if (e.errcode === 1555 || e.errcode === 2067 || e.errcode === 19) {
    return true;
  }
  const msg = `${e.errstr ?? ""} ${e.message ?? ""}`.toLowerCase();
  return msg.includes("unique constraint") || msg.includes("primary key");
}

function isBusyError(err: unknown): boolean {
  if (!err || typeof err !== "object") {
    return false;
  }
  const e = err as { errcode?: number; errstr?: string; message?: string };
  if (e.errcode === 5 || e.errcode === 6 || e.errcode === 261) {
    return true;
  }
  const msg = `${e.errstr ?? ""} ${e.message ?? ""}`.toLowerCase();
  return msg.includes("database is locked") || msg.includes("busy");
}

/** File-backed `NonceStore`. UNIQUE nonce; a second insert loses the race. */
export class SqliteNonceStore implements NonceStore {
  readonly path: string;
  readonly windowMs: number;
  private readonly _now: () => Date;
  private _db: DatabaseSync | null = null;
  private _pid: number = process.pid;

  constructor(dbPath: string, options: SqliteNonceStoreOptions = {}) {
    const { windowMs = DEFAULT_FRESHNESS_WINDOW_MS, now = utcNow } = options;
    if (!Number.isFinite(windowMs) || windowMs <= 0) {
      throw new RangeError("windowMs must be positive");
    }
    this.path = dbPath;
    this.windowMs = windowMs;
    this._now = now;
    const db = this._connection();
    db.exec(
      "CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, issued_at TEXT NOT NULL);",
    );
    db.exec("CREATE INDEX IF NOT EXISTS idx_nonces_issued_at ON nonces(issued_at);");
  }

  checkAndRecord(nonce: string, issuedAt: Date): boolean {
    const stamp = ensureUtc(issuedAt, "issued_at");
    const wall = ensureUtc(this._now(), "now");
    const reference =
      Math.abs(wall.getTime() - stamp.getTime()) > this.windowMs ? stamp : wall;
    const cutoff = formatTime(new Date(reference.getTime() - this.windowMs));
    const formattedStamp = formatTime(stamp);

    const db = this._connection();
    const deleteStmt = db.prepare("DELETE FROM nonces WHERE issued_at < ?");
    const insertStmt = db.prepare("INSERT INTO nonces (nonce, issued_at) VALUES (?, ?)");

    // Retry briefly if another OS process holds a transient write lock on BEGIN IMMEDIATE.
    for (let attempt = 0; attempt < 5; attempt += 1) {
      let inTx = false;
      try {
        db.exec("BEGIN IMMEDIATE");
        inTx = true;
        deleteStmt.run(cutoff);
        try {
          insertStmt.run(nonce, formattedStamp);
        } catch (err) {
          if (isUniqueConstraintError(err)) {
            db.exec("ROLLBACK");
            inTx = false;
            return false;
          }
          throw err;
        }
        db.exec("COMMIT");
        inTx = false;
        return true;
      } catch (err) {
        if (inTx) {
          try {
            db.exec("ROLLBACK");
          } catch {
            // ignore rollback error
          }
        }
        if (isBusyError(err) && attempt < 4) {
          continue;
        }
        throw err;
      }
    }
    return false;
  }

  close(): void {
    if (this._db !== null) {
      this._db.close();
      this._db = null;
    }
  }

  [Symbol.dispose](): void {
    this.close();
  }

  private _connection(): DatabaseSync {
    const pid = process.pid;
    if (this._db !== null && this._pid !== pid) {
      this._db = null;
    }
    if (this._db === null) {
      const db = new DatabaseSync(this.path, { timeout: 5000 });
      db.exec("PRAGMA busy_timeout=5000;");
      db.exec("PRAGMA journal_mode=WAL;");
      this._db = db;
      this._pid = pid;
    }
    return this._db;
  }
}

export interface AsyncNonceStore {
  readonly windowMs?: number;
  /** Insert `nonce` at `issuedAt`. `false` means it was already stored. */
  checkAndRecord(nonce: string, issuedAt: Date): Promise<boolean>;
}

class AsyncMutex {
  private _chain: Promise<void> = Promise.resolve();

  run<T>(fn: () => T): Promise<T> {
    const run = this._chain.then(fn, fn);
    this._chain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }
}

/** Async in-memory store. A mutex makes check-and-record atomic across tasks. */
export class AsyncMemoryNonceStore implements AsyncNonceStore {
  readonly maxEntries: number;
  readonly windowMs: number;
  private readonly _sync: MemoryNonceStore;
  private readonly _mutex = new AsyncMutex();

  constructor(options: MemoryNonceStoreOptions = {}) {
    this._sync = new MemoryNonceStore(options);
    this.maxEntries = this._sync.maxEntries;
    this.windowMs = this._sync.windowMs;
  }

  get size(): number {
    return this._sync.size;
  }

  checkAndRecord(nonce: string, issuedAt: Date): Promise<boolean> {
    return this._mutex.run(() => this._sync.checkAndRecord(nonce, issuedAt));
  }
}

/** Async file-backed store. SQLite calls are serialized on the event loop. */
export class AsyncSqliteNonceStore implements AsyncNonceStore {
  readonly path: string;
  readonly windowMs: number;
  private readonly _sync: SqliteNonceStore;
  private readonly _mutex = new AsyncMutex();

  constructor(dbPath: string, options: SqliteNonceStoreOptions = {}) {
    this._sync = new SqliteNonceStore(dbPath, options);
    this.path = this._sync.path;
    this.windowMs = this._sync.windowMs;
  }

  checkAndRecord(nonce: string, issuedAt: Date): Promise<boolean> {
    return this._mutex.run(() => this._sync.checkAndRecord(nonce, issuedAt));
  }

  close(): void {
    this._sync.close();
  }
}

const SQL_IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_$]*$/;

export interface PostgresQueryResult {
  rowCount?: number | null;
}

/**
 * Minimal pg-style executor: anything whose `query(text, values)` resolves to
 * a result carrying `rowCount`. node-postgres `Pool` and `Client` both fit;
 * the executor must autocommit each statement (node-postgres does outside an
 * explicit transaction).
 */
export interface PostgresQueryExecutor {
  query(text: string, values?: readonly unknown[]): Promise<PostgresQueryResult>;
}

export interface PostgresNonceStoreOptions {
  windowMs?: number;
  now?: () => Date;
  table?: string;
}

// SQLSTATEs the Postgres store retries: 40001 serialization_failure,
// 40P01 deadlock_detected, 23505 unique_violation. The last one only arises
// when concurrent writers race the one-time CREATE TABLE/INDEX IF NOT EXISTS
// bootstrap (a catalog composite-type index), never from the nonce INSERT
// itself, which uses ON CONFLICT DO NOTHING.
const TRANSIENT_SQLSTATES = new Set(["40001", "40P01", "23505"]);
const TRANSIENT_ATTEMPTS = 5;
const TRANSIENT_BACKOFF_MS = 5;

function isTransientPostgresError(exc: unknown): boolean {
  const code = (exc as { code?: unknown } | null | undefined)?.code;
  return typeof code === "string" && TRANSIENT_SQLSTATES.has(code);
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

/**
 * Postgres-backed `NonceStore` so several hosts share one replay state.
 *
 * The pg-style executor is injected, not imported: pass a node-postgres `Pool`
 * or `Client` (or anything matching `PostgresQueryExecutor`). Unlike the
 * Python `PostgresNonceStore`, which is sync because DB-API is sync, this one
 * implements `AsyncNonceStore` because node-postgres is async-only.
 *
 * `checkAndRecord` runs two statements:
 *
 * - `INSERT ... ON CONFLICT DO NOTHING` — the PRIMARY KEY on `nonce` decides
 *   exactly one concurrent writer, so a replayed nonce loses the race on every
 *   host and returns false.
 * - `DELETE ... WHERE issued_at < cutoff` prunes rows that can no longer be
 *   fresh, keeping the table bounded.
 *
 * The freshness-window reference rule matches `SqliteNonceStore`: an `issuedAt`
 * far from the wall clock is its own reference, so an injected test clock does
 * not age rows away.
 *
 * Concurrent writers that race the one-time CREATE TABLE/INDEX bootstrap can
 * hit catalog contention (deadlock_detected, serialization_failure, catalog
 * unique_violation); `checkAndRecord` retries those transient SQLSTATEs a
 * bounded number of times with a short backoff.
 */
export class PostgresNonceStore implements AsyncNonceStore {
  readonly windowMs: number;
  readonly table: string;
  private readonly _now: () => Date;
  private readonly _exec: PostgresQueryExecutor;
  private readonly _index: string;
  private readonly _mutex = new AsyncMutex();
  private _ready = false;

  constructor(exec: PostgresQueryExecutor, options: PostgresNonceStoreOptions = {}) {
    const { windowMs = DEFAULT_FRESHNESS_WINDOW_MS, now = utcNow, table = "caar_nonces" } = options;
    if (!Number.isFinite(windowMs) || windowMs <= 0) {
      throw new RangeError("windowMs must be positive");
    }
    if (typeof table !== "string" || !SQL_IDENTIFIER.test(table) || table.length > 63) {
      throw new RangeError("table must be a plain SQL identifier of at most 63 characters");
    }
    this.windowMs = windowMs;
    this.table = table;
    this._index = `${table}_issued_at_idx`.slice(0, 63);
    this._now = now;
    this._exec = exec;
  }

  async checkAndRecord(nonce: string, issuedAt: Date): Promise<boolean> {
    const stamp = ensureUtc(issuedAt, "issued_at");
    const wall = ensureUtc(this._now(), "now");
    const reference =
      Math.abs(wall.getTime() - stamp.getTime()) > this.windowMs ? stamp : wall;
    const cutoff = new Date(reference.getTime() - this.windowMs);
    return this._mutex.run(() => this._record(nonce, stamp, cutoff));
  }

  private async _record(nonce: string, stamp: Date, cutoff: Date): Promise<boolean> {
    let last: unknown = new Error("postgres transient errors exhausted retries");
    for (let attempt = 0; attempt < TRANSIENT_ATTEMPTS; attempt++) {
      try {
        return await this._recordOnce(nonce, stamp, cutoff);
      } catch (exc) {
        if (!isTransientPostgresError(exc)) throw exc;
        last = exc;
        await this._recoverAfterError();
        await delay(TRANSIENT_BACKOFF_MS * (attempt + 1));
      }
    }
    throw last;
  }

  private async _recordOnce(nonce: string, stamp: Date, cutoff: Date): Promise<boolean> {
    if (!this._ready) {
      await this._exec.query(
        `CREATE TABLE IF NOT EXISTS ${this.table} (nonce TEXT PRIMARY KEY, issued_at TIMESTAMPTZ NOT NULL)`,
      );
      await this._exec.query(
        `CREATE INDEX IF NOT EXISTS ${this._index} ON ${this.table} (issued_at)`,
      );
      this._ready = true;
    }
    await this._exec.query(`DELETE FROM ${this.table} WHERE issued_at < $1`, [cutoff]);
    const result = await this._exec.query(
      `INSERT INTO ${this.table} (nonce, issued_at) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
      [nonce, stamp],
    );
    return (result.rowCount ?? 0) === 1;
  }

  private async _recoverAfterError(): Promise<void> {
    // Best effort: an autocommit executor (node-postgres default) needs no
    // rollback after a failed statement, but one running inside an explicit
    // transaction does. The retry loop is the real recovery.
    try {
      await this._exec.query("ROLLBACK");
    } catch {
      // ignore; the retry loop is the real recovery
    }
  }
}

/** Run a sync `NonceStore` from async code. */
export class SyncNonceStoreAdapter implements AsyncNonceStore {
  readonly windowMs?: number;
  private readonly _store: NonceStore;
  private readonly _mutex = new AsyncMutex();

  constructor(store: NonceStore) {
    this._store = store;
    if (typeof store.windowMs === "number") {
      this.windowMs = store.windowMs;
    }
  }

  checkAndRecord(nonce: string, issuedAt: Date): Promise<boolean> {
    return this._mutex.run(() => this._store.checkAndRecord(nonce, issuedAt));
  }
}
