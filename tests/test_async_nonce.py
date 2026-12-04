"""Async nonce stores keep the sync check-and-record contract."""

from __future__ import annotations

import asyncio
from datetime import timedelta

from caar_mcp import (
    ROLE_CALLER,
    AsyncMemoryNonceStore,
    AsyncSqliteNonceStore,
    MemoryNonceStore,
    SqliteNonceStore,
    SyncNonceStoreAdapter,
    TrustAnchor,
    generate_private_key,
    issue_capcert,
    public_key_b64u,
    sign_hop,
    verify_hop_async,
)
from caar_mcp.errors import ReplayError
from tests.conftest import NOW, Clock, window
from caar_mcp import CTX_MCP


def _run(coro):
    return asyncio.run(coro)


def test_async_memory_rejects_a_duplicate_and_prunes() -> None:
    async def scenario() -> None:
        clock = Clock(NOW)
        store = AsyncMemoryNonceStore(window=timedelta(seconds=300), now=clock)
        assert await store.check_and_record("once", NOW) is True
        assert await store.check_and_record("once", NOW) is False
        clock.advance(timedelta(seconds=301))
        assert await store.check_and_record("once", clock.now) is True

    _run(scenario())


def test_async_memory_concurrent_race_accepts_one() -> None:
    async def scenario() -> None:
        store = AsyncMemoryNonceStore(now=lambda: NOW)
        results = await asyncio.gather(*[store.check_and_record("same-nonce", NOW) for _ in range(8)])
        assert results.count(True) == 1
        assert results.count(False) == 7

    _run(scenario())


def test_async_sqlite_restart_prune_and_concurrent_race(tmp_path) -> None:
    path = tmp_path / "async-nonces.sqlite"

    async def restart_and_prune() -> None:
        clock = Clock(NOW)
        first = AsyncSqliteNonceStore(path, now=clock)
        assert await first.check_and_record("nonce-restart", NOW) is True
        await first.aclose()
        second = AsyncSqliteNonceStore(path, now=clock)
        assert await second.check_and_record("nonce-restart", NOW) is False
        clock.advance(timedelta(seconds=301))
        assert await second.check_and_record("nonce-restart", clock.now) is True
        await second.aclose()

    async def race() -> None:
        race_path = tmp_path / "race.sqlite"
        store = AsyncSqliteNonceStore(race_path, now=lambda: NOW)
        await store.check_and_record("warmup", NOW - timedelta(seconds=1))
        results = await asyncio.gather(*[store.check_and_record("same-nonce", NOW) for _ in range(8)])
        await store.aclose()
        assert results.count(True) == 1
        assert results.count(False) == 7
        assert SqliteNonceStore(race_path, now=lambda: NOW).check_and_record("same-nonce", NOW) is False

    _run(restart_and_prune())
    _run(race())


def test_async_adapter_and_verify_hop_async_record_once() -> None:
    issuer = generate_private_key()
    subject = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    not_before, not_after = window(NOW)
    cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id="caller",
        subject_public_key=public_key_b64u(subject),
        epoch=1,
        not_before=not_before,
        not_after=not_after,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
        tool_digests={"ledger_balance": "ab" * 32},
    )
    hop = sign_hop(
        private_key=subject,
        capcert=cert,
        anchor=anchor,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        arguments={"account": "acct-100"},
        tool_digest="ab" * 32,
        audience="ledger",
        ctx=CTX_MCP,
        now=NOW,
        nonce="b" * 22,
    )
    vkw = dict(
        anchor=anchor,
        now=NOW,
        arguments={"account": "acct-100"},
        presentation=hop.presentation(),
        expected_audience="ledger",
        expected_ctx=CTX_MCP,
    )

    async def scenario() -> None:
        store = AsyncMemoryNonceStore(now=lambda: NOW)
        verified = await verify_hop_async(hop.token, nonce_store=store, **vkw)
        assert verified.nonce == "b" * 22
        try:
            await verify_hop_async(hop.token, nonce_store=store, **vkw)
            raise AssertionError("replay was accepted")
        except ReplayError as exc:
            assert exc.code == "replay"
        adapter = SyncNonceStoreAdapter(MemoryNonceStore(now=lambda: NOW))
        assert await adapter.check_and_record("adapter", NOW) is True
        assert await adapter.check_and_record("adapter", NOW) is False

    _run(scenario())
