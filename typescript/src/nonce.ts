/**
 * Nonce stores for hop replay protection.
 *
 * `NonceStore.checkAndRecord(nonce, issuedAt)` returns `true` when this call
 * inserts the nonce and `false` when that nonce is already recorded. Rows older
 * than the freshness window are pruned, so the store only has to remember
 * nonces that can still be fresh.
 *
 * `MemoryNonceStore` is process-local. `SqliteNonceStore` keeps the same
 * contract in a SQLite file (WAL, PRIMARY KEY on nonce, `idx_nonces_issued_at`
 * index, `busy_timeout=5000`, `BEGIN IMMEDIATE`) using Node 22's built-in
 * `node:sqlite`, so a new process opening the file still rejects a replay.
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

/** In-memory `NonceStore`. Lost on restart. Bounded; full means fail closed. */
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
      throw new NonceCacheFull(
        `process-local nonce cache is full (${this.maxEntries} unexpired entries)`,
      );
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
