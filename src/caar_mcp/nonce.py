"""Nonce stores for hop replay protection.

``NonceStore.check_and_record(nonce, issued_at)`` returns True when this call
inserts the nonce and False when that nonce is already recorded. Rows older
than the freshness window are pruned, so the store only has to remember
nonces that can still be fresh.

``MemoryNonceStore`` is process-local. ``SqliteNonceStore`` keeps the same
contract in a SQLite file (WAL, PRIMARY KEY on nonce) so a new process that
opens the file still rejects a replay. ``PostgresNonceStore`` keeps it in
Postgres so several hosts share one replay state; the driver is injected, not
imported. Redis is out of scope.

``NonceCache`` is the v0 name of the in-memory store. ``remember`` is kept so
callers of that method still get ``ReplayError`` and ``NonceCacheFull``.
Hop verification uses ``check_and_record``, which bounds memory by evicting
the oldest ``issued_at`` entry when the cache is full instead of refusing
valid calls (a legitimate caller burst should not be a self-DoS).
"""

from __future__ import annotations

import asyncio
import os
import re
import sqlite3
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from caar_mcp.errors import NonceCacheFull, ReplayError
from caar_mcp.timeutil import ensure_utc, format_time, utc_now

DEFAULT_FRESHNESS_WINDOW = timedelta(seconds=300)

# SQLSTATEs the Postgres store retries: 40001 serialization_failure,
# 40P01 deadlock_detected and 23505 unique_violation. The last one only
# arises when concurrent writers race the one-time CREATE TABLE/INDEX
# IF NOT EXISTS bootstrap (a catalog composite-type index), never from the
# nonce INSERT itself, which uses ON CONFLICT DO NOTHING.
_TRANSIENT_SQLSTATES = frozenset({"40001", "40P01", "23505"})
_TRANSIENT_ATTEMPTS = 5
_TRANSIENT_BACKOFF_SECONDS = 0.005


def _transient_sqlstate(exc: BaseException) -> bool:
    """True for psycopg 2/3 errors whose SQLSTATE is retryable."""
    code = getattr(exc, "sqlstate", None) or getattr(exc, "pgcode", None)
    return isinstance(code, str) and code in _TRANSIENT_SQLSTATES


class NonceStore(Protocol):
    def check_and_record(self, nonce: str, issued_at: datetime) -> bool:
        """Insert ``nonce`` at ``issued_at``. False means it was already stored."""


class MemoryNonceStore:
    """In-memory ``NonceStore``. Lost on restart.

    Bounded by ``max_entries``. At capacity, the entry with the oldest
    ``issued_at`` is evicted so a burst of legitimate hops cannot lock the
    verifier out. An evicted nonce is no longer replay-protected within the
    window, so size the cache above the expected concurrent hop count; the
    shared SQLite and Postgres stores keep every unexpired nonce.
    """

    def __init__(
        self,
        max_entries: int = 10_000,
        *,
        window: timedelta = DEFAULT_FRESHNESS_WINDOW,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer")
        if window <= timedelta(0):
            raise ValueError("window must be positive")
        self.max_entries = max_entries
        self.window = window
        self._now = now or utc_now
        self._entries: dict[str, datetime] = {}
        self._lock = threading.Lock()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def check_and_record(self, nonce: str, issued_at: datetime) -> bool:
        issued_at = ensure_utc(issued_at, what="issued_at")
        with self._lock:
            self._purge_locked(self._reference(issued_at))
            if nonce in self._entries:
                return False
            if len(self._entries) >= self.max_entries:
                oldest = min(self._entries, key=self._entries.__getitem__)
                del self._entries[oldest]
            self._entries[nonce] = issued_at
            return True

    def _reference(self, issued_at: datetime) -> datetime:
        """Wall clock, unless ``issued_at`` is outside that window.

        Tests and verifiers pass an injected ``now``. A nonce recorded at that
        time must still be a replay on the next call, not pruned because the
        wall clock has moved on.
        """
        wall = ensure_utc(self._now(), what="now")
        if abs(wall - issued_at) > self.window:
            return issued_at
        return wall

    def _purge_locked(self, now: datetime) -> None:
        cutoff = now - self.window
        expired = [item for item, stamp in self._entries.items() if stamp < cutoff]
        for item in expired:
            del self._entries[item]


class NonceCache(MemoryNonceStore):
    """v0 name for the in-memory store.

    ``remember`` still raises ``ReplayError`` / ``NonceCacheFull`` and retains
    entries until the hop ``expires_at`` you pass. Prefer ``check_and_record``
    for the freshness-window contract.
    """

    def remember(self, nonce: str, expires_at: datetime, now: datetime) -> None:
        expires_at = ensure_utc(expires_at, what="nonce expiry")
        now = ensure_utc(now, what="now")
        with self._lock:
            expired = [item for item, until in self._entries.items() if until <= now]
            for item in expired:
                del self._entries[item]
            if nonce in self._entries:
                raise ReplayError("nonce was already used in this process")
            if len(self._entries) >= self.max_entries:
                raise NonceCacheFull(
                    f"process-local nonce cache is full ({self.max_entries} unexpired entries)"
                )
            self._entries[nonce] = expires_at


class SqliteNonceStore:
    """File-backed ``NonceStore``. UNIQUE nonce; a second insert loses the race."""

    def __init__(
        self,
        path: str | Path,
        *,
        window: timedelta = DEFAULT_FRESHNESS_WINDOW,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        if window <= timedelta(0):
            raise ValueError("window must be positive")
        self.path = str(path)
        self.window = window
        self._now = now or utc_now
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self._pid: int = os.getpid()
        with self._lock:
            conn = self._connection_locked()
            conn.execute(
                "CREATE TABLE IF NOT EXISTS nonces ("
                "nonce TEXT PRIMARY KEY, issued_at TEXT NOT NULL)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_nonces_issued_at ON nonces(issued_at)"
            )

    def check_and_record(self, nonce: str, issued_at: datetime) -> bool:
        issued_at = ensure_utc(issued_at, what="issued_at")
        wall = ensure_utc(self._now(), what="now")
        reference = issued_at if abs(wall - issued_at) > self.window else wall
        cutoff = format_time(reference - self.window)
        stamp = format_time(issued_at)
        with self._lock:
            conn = self._connection_locked()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM nonces WHERE issued_at < ?", (cutoff,))
                try:
                    conn.execute(
                        "INSERT INTO nonces (nonce, issued_at) VALUES (?, ?)",
                        (nonce, stamp),
                    )
                except sqlite3.IntegrityError:
                    conn.execute("ROLLBACK")
                    return False
                conn.execute("COMMIT")
                return True
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> SqliteNonceStore:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        conn = getattr(self, "_conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            self._conn = None

    def _connection_locked(self) -> sqlite3.Connection:
        pid = os.getpid()
        if self._conn is not None and self._pid != pid:
            self._conn = None
        if self._conn is None:
            self._conn = self._connect()
            self._pid = pid
        return self._conn

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.path,
            timeout=5,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA journal_mode=WAL")
        return conn


_SQL_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*$")


class PostgresNonceStore:
    """Postgres-backed ``NonceStore`` so several hosts share one replay state.

    The driver is injected, not imported: pass a DB-API connection (psycopg 2
    or psycopg 3) or a psycopg 3 pool whose ``connection()`` method yields a
    connection. The store never opens a transaction of its own; after each
    ``check_and_record`` it commits the connection when the driver exposes
    ``commit`` (psycopg connections do, and a pool context manager commits on
    exit), so a plain connection works whether or not it is in autocommit.

    Concurrent writers that race the one-time CREATE TABLE/INDEX bootstrap can
    hit catalog contention (deadlock_detected, serialization_failure, catalog
    unique_violation); ``check_and_record`` retries those transient SQLSTATEs
    a bounded number of times with a short backoff.

    ``check_and_record`` runs two statements:

    * ``INSERT ... ON CONFLICT DO NOTHING`` — the PRIMARY KEY on ``nonce``
      decides exactly one concurrent writer, so a replayed nonce loses the race
      on every host and returns False.
    * ``DELETE ... WHERE issued_at < cutoff`` prunes rows that can no longer
      be fresh, keeping the table bounded.

    The freshness-window reference rule matches ``SqliteNonceStore``: an
    ``issued_at`` far from the wall clock is its own reference, so an injected
    test clock does not age rows away.
    """

    def __init__(
        self,
        conn: Any,
        *,
        window: timedelta = DEFAULT_FRESHNESS_WINDOW,
        now: Callable[[], datetime] | None = None,
        table: str = "caar_nonces",
    ) -> None:
        if window <= timedelta(0):
            raise ValueError("window must be positive")
        if not isinstance(table, str) or not _SQL_IDENTIFIER.match(table) or len(table) > 63:
            raise ValueError("table must be a plain SQL identifier of at most 63 characters")
        self.window = window
        self.table = table
        self._index = f"{table}_issued_at_idx"[:63]
        self._now = now or utc_now
        self._conn = conn
        self._lock = threading.Lock()
        self._ready = False

    def check_and_record(self, nonce: str, issued_at: datetime) -> bool:
        issued_at = ensure_utc(issued_at, what="issued_at")
        wall = ensure_utc(self._now(), what="now")
        reference = issued_at if abs(wall - issued_at) > self.window else wall
        cutoff = reference - self.window
        with self._lock:
            return self._run(lambda conn: self._record_locked(conn, nonce, issued_at, cutoff))

    def _record_locked(
        self, conn: Any, nonce: str, issued_at: datetime, cutoff: datetime
    ) -> bool:
        self._ensure_schema_locked(conn)
        self._execute(conn, f"DELETE FROM {self.table} WHERE issued_at < %s", (cutoff,))
        inserted = self._execute(
            conn,
            f"INSERT INTO {self.table} (nonce, issued_at) VALUES (%s, %s) "
            "ON CONFLICT DO NOTHING",
            (nonce, issued_at),
        ) == 1
        commit = getattr(conn, "commit", None)
        if callable(commit):
            commit()
        return inserted

    def _ensure_schema_locked(self, conn: Any) -> None:
        if self._ready:
            return
        self._execute(
            conn,
            f"CREATE TABLE IF NOT EXISTS {self.table} "
            "(nonce TEXT PRIMARY KEY, issued_at TIMESTAMPTZ NOT NULL)",
            None,
        )
        self._execute(
            conn,
            f"CREATE INDEX IF NOT EXISTS {self._index} ON {self.table} (issued_at)",
            None,
        )
        self._ready = True

    def _run(self, fn: Callable[[Any], bool]) -> bool:
        """Run ``fn`` with bounded retries on Postgres transient errors.

        Concurrent writers can race the one-time CREATE TABLE/INDEX bootstrap;
        the catalog contention surfaces as deadlock_detected,
        serialization_failure, or a catalog unique_violation. Retrying with a
        short backoff lets the losers back off instead of failing (the standard
        Postgres optimistic-concurrency pattern). The nonce INSERT itself uses
        ON CONFLICT DO NOTHING and never raises unique_violation.
        """
        last: BaseException | None = None
        for attempt in range(_TRANSIENT_ATTEMPTS):
            try:
                return self._run_once(fn)
            except Exception as exc:
                if not _transient_sqlstate(exc):
                    raise
                last = exc
                self._recover_after_error()
                time.sleep(_TRANSIENT_BACKOFF_SECONDS * (attempt + 1))
        assert last is not None
        raise last

    def _run_once(self, fn: Callable[[Any], bool]) -> bool:
        conn = self._conn
        factory = getattr(conn, "connection", None)
        if callable(factory):
            # psycopg 3 pool: borrow a connection for this call, then return it.
            with factory() as pooled:
                return fn(pooled)
        return fn(conn)

    def _recover_after_error(self) -> None:
        """Roll back a failed statement so the connection can be reused.

        A DB-API connection (psycopg 2/3) aborts its transaction after an
        error, so the retry needs a rollback first. A psycopg 3 pool has no
        ``rollback`` of its own — it rolls back when its ``connection()``
        context manager exits after an exception — so this is a no-op there.
        An autocommit connection needs no rollback either; best effort covers
        both.
        """
        rollback = getattr(self._conn, "rollback", None)
        if callable(rollback):
            try:
                rollback()
            except Exception:  # the retry loop is the real recovery
                pass

    def _execute(self, conn: Any, sql: str, params: tuple[Any, ...] | None) -> int:
        """Run one statement on ``conn`` and return its affected-row count."""
        cur = conn.cursor()
        try:
            if params is None:
                cur.execute(sql)
            else:
                cur.execute(sql, params)
            return cur.rowcount
        finally:
            cur.close()


class AsyncNonceStore(Protocol):
    async def check_and_record(self, nonce: str, issued_at: datetime) -> bool:
        """Insert ``nonce`` at ``issued_at``. False means it was already stored."""


class AsyncMemoryNonceStore:
    """Async in-memory ``NonceStore``. One ``asyncio.Lock`` makes check-and-record atomic."""

    def __init__(
        self,
        max_entries: int = 10_000,
        *,
        window: timedelta = DEFAULT_FRESHNESS_WINDOW,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self._sync = MemoryNonceStore(max_entries, window=window, now=now)
        self.window = self._sync.window
        self.max_entries = self._sync.max_entries
        self._lock = asyncio.Lock()

    def __len__(self) -> int:
        return len(self._sync)

    async def check_and_record(self, nonce: str, issued_at: datetime) -> bool:
        async with self._lock:
            return self._sync.check_and_record(nonce, issued_at)


class AsyncSqliteNonceStore:
    """Async file-backed store. SQLite runs on a worker thread via ``asyncio.to_thread``."""

    def __init__(
        self,
        path: str | Path,
        *,
        window: timedelta = DEFAULT_FRESHNESS_WINDOW,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self._sync = SqliteNonceStore(path, window=window, now=now)
        self.path = self._sync.path
        self.window = self._sync.window

    async def check_and_record(self, nonce: str, issued_at: datetime) -> bool:
        return await asyncio.to_thread(self._sync.check_and_record, nonce, issued_at)

    async def aclose(self) -> None:
        await asyncio.to_thread(self._sync.close)

    async def __aenter__(self) -> AsyncSqliteNonceStore:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.aclose()

    def close(self) -> None:
        self._sync.close()


class SyncNonceStoreAdapter:
    """Run a sync ``NonceStore`` from async code, on a worker thread."""

    def __init__(self, store: NonceStore) -> None:
        self._store = store
        window = getattr(store, "window", None)
        if isinstance(window, timedelta):
            self.window = window

    async def check_and_record(self, nonce: str, issued_at: datetime) -> bool:
        return await asyncio.to_thread(self._store.check_and_record, nonce, issued_at)
