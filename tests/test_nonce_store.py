"""SQLite nonce store: restart and a concurrent duplicate insert."""

from __future__ import annotations

import threading
from datetime import timedelta

from caar_mcp import SqliteNonceStore
from caar_mcp.nonce import MemoryNonceStore
from tests.conftest import NOW, Clock


def test_sqlite_replay_survives_a_new_store_on_the_same_file(tmp_path) -> None:
    path = tmp_path / "nonces.sqlite"
    clock = Clock(NOW)
    first = SqliteNonceStore(path, now=clock)
    assert first.check_and_record("nonce-restart", NOW) is True
    # Simulated restart: new instance, same file, no in-memory residue.
    second = SqliteNonceStore(path, now=clock)
    assert second.check_and_record("nonce-restart", NOW) is False
    assert second.check_and_record("nonce-other", NOW) is True


def test_sqlite_concurrent_duplicate_insert_succeeds_once(tmp_path) -> None:
    path = tmp_path / "nonces.sqlite"
    store = SqliteNonceStore(path, now=lambda: NOW)
    store.check_and_record("warmup", NOW - timedelta(seconds=1))
    barrier = threading.Barrier(8)
    results: list[bool] = []
    lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        accepted = store.check_and_record("same-nonce", NOW)
        with lock:
            results.append(accepted)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count(True) == 1
    assert results.count(False) == 7
    assert SqliteNonceStore(path, now=lambda: NOW).check_and_record("same-nonce", NOW) is False


def test_sqlite_prunes_rows_outside_the_freshness_window(tmp_path) -> None:
    path = tmp_path / "nonces.sqlite"
    clock = Clock(NOW)
    store = SqliteNonceStore(path, window=timedelta(seconds=300), now=clock)
    assert store.check_and_record("aged", NOW) is True
    clock.advance(timedelta(seconds=301))
    assert store.check_and_record("fresh", clock.now) is True
    # The aged row was pruned, so the nonce can be recorded again at the new time.
    assert store.check_and_record("aged", clock.now) is True


def test_memory_store_rejects_a_duplicate_and_forgets_it_on_a_new_instance() -> None:
    store = MemoryNonceStore(now=lambda: NOW)
    assert store.check_and_record("once", NOW) is True
    assert store.check_and_record("once", NOW) is False
    assert MemoryNonceStore(now=lambda: NOW).check_and_record("once", NOW) is True
