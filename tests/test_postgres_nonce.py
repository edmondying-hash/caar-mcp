"""Postgres nonce store: shared replay state, a concurrent duplicate insert, pruning.

The DB-backed tests need a live Postgres: set ``DATABASE_URL`` (for example
``postgres://caar:caar@localhost:5432/caar_nonce``) and install the postgres
extra (``pip install -e ".[postgres]"``). Without it they skip; the table-name
and window validation tests run everywhere because they need no connection.
"""

from __future__ import annotations

import os
import re
import threading
from datetime import timedelta

import pytest

from caar_mcp import PostgresNonceStore
from tests.conftest import NOW, Clock

DATABASE_URL = os.environ.get("DATABASE_URL")

psycopg: object | None = None
psycopg_pool: object | None = None
if DATABASE_URL is not None:
    try:
        import psycopg
    except ImportError:  # pragma: no cover - driver missing despite DATABASE_URL
        psycopg = None
    if psycopg is not None:
        try:
            import psycopg_pool
        except ImportError:  # pragma: no cover - pool extra missing
            psycopg_pool = None

requires_postgres = pytest.mark.skipif(
    DATABASE_URL is None or psycopg is None,
    reason="DATABASE_URL with an installed psycopg driver is required",
)


def _table_for(name: str) -> str:
    """A valid, test-scoped table name (the store validates identifiers too)."""
    safe = re.sub(r"[^A-Za-z0-9_$]", "_", name)
    return f"caar_nct_{safe}"[:63]


def _connect():
    assert DATABASE_URL is not None and psycopg is not None
    return psycopg.connect(DATABASE_URL)


@pytest.fixture(autouse=True)
def _drop_tables():
    """Drop every test table before and after each test so runs are repeatable.

    Each test picks its own table with ``_table_for``; dropping the whole
    ``caar_nct_*`` family guarantees a clean slate even after an aborted run.
    """
    if DATABASE_URL is None or psycopg is None:
        yield
        return

    def drop_all() -> None:
        conn = _connect()
        try:
            rows = conn.execute(
                "SELECT tablename FROM pg_tables"
                " WHERE schemaname = current_schema()"
                " AND LEFT(tablename, 9) = 'caar_nct_'"
            ).fetchall()
            for (name,) in rows:
                conn.execute(f'DROP TABLE IF EXISTS "{name}"')
            conn.commit()
        finally:
            conn.close()

    drop_all()
    yield
    drop_all()


@requires_postgres
def test_postgres_replay_survives_a_new_store_on_the_same_database() -> None:
    table = _table_for("restart")
    clock = Clock(NOW)
    first_conn = _connect()
    first = PostgresNonceStore(first_conn, table=table, now=clock)
    assert first.check_and_record("nonce-restart", NOW) is True
    first_conn.close()
    # Simulated second host: new store instance, new connection, same database.
    second_conn = _connect()
    second = PostgresNonceStore(second_conn, table=table, now=clock)
    assert second.check_and_record("nonce-restart", NOW) is False
    assert second.check_and_record("nonce-other", NOW) is True
    second_conn.close()


@requires_postgres
def test_postgres_creates_the_issued_at_index() -> None:
    table = _table_for("index")
    conn = _connect()
    try:
        store = PostgresNonceStore(conn, table=table, now=lambda: NOW)
        assert store.check_and_record("index-nonce", NOW) is True
        rows = conn.execute(
            "SELECT indexname FROM pg_indexes WHERE tablename = %s", (table,)
        ).fetchall()
        assert (f"{table}_issued_at_idx",) in rows
    finally:
        conn.close()


@requires_postgres
def test_postgres_concurrent_duplicate_insert_succeeds_once() -> None:
    table = _table_for("concurrent")
    clock = Clock(NOW)
    # Warm up the table first, exactly like the SQLite concurrency test.
    warm_conn = _connect()
    warm = PostgresNonceStore(warm_conn, table=table, now=clock)
    warm.check_and_record("warmup", NOW - timedelta(seconds=1))
    warm_conn.close()

    barrier = threading.Barrier(8)
    results: list[bool] = []
    lock = threading.Lock()

    def worker() -> None:
        conn = _connect()
        try:
            store = PostgresNonceStore(conn, table=table, now=clock)
            barrier.wait()
            accepted = store.check_and_record("same-nonce", NOW)
            with lock:
                results.append(accepted)
        finally:
            conn.close()

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count(True) == 1
    assert results.count(False) == 7
    assert PostgresNonceStore(_connect(), table=table, now=clock).check_and_record(
        "same-nonce", NOW
    ) is False


@requires_postgres
def test_postgres_prunes_rows_outside_the_freshness_window() -> None:
    table = _table_for("prune")
    clock = Clock(NOW)
    conn = _connect()
    try:
        store = PostgresNonceStore(
            conn, table=table, window=timedelta(seconds=300), now=clock
        )
        assert store.check_and_record("aged", NOW) is True
        clock.advance(timedelta(seconds=301))
        assert store.check_and_record("fresh", clock.now) is True
        # The aged row was pruned, so the nonce can be recorded again at the new time.
        assert store.check_and_record("aged", clock.now) is True
    finally:
        conn.close()


@pytest.mark.skipif(
    DATABASE_URL is None or psycopg is None or psycopg_pool is None,
    reason="DATABASE_URL with the psycopg pool extra is required",
)
def test_postgres_works_with_a_connection_pool() -> None:
    table = _table_for("pool")
    clock = Clock(NOW)
    pool = psycopg_pool.ConnectionPool(DATABASE_URL, min_size=1, max_size=2, open=False)
    pool.open()
    try:
        store = PostgresNonceStore(pool, table=table, now=clock)
        assert store.check_and_record("pooled-nonce", NOW) is True
        assert store.check_and_record("pooled-nonce", NOW) is False
        assert store.check_and_record("pooled-other", NOW) is True
    finally:
        pool.close()


def test_postgres_rejects_invalid_table_and_window() -> None:
    # Constructor validation needs no connection.
    for bad in ["", "1abc", "bad;drop", "two words", "a" * 64]:
        with pytest.raises(ValueError):
            PostgresNonceStore(None, table=bad)
    with pytest.raises(ValueError):
        PostgresNonceStore(None, window=timedelta(0))
