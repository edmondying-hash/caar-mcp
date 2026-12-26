"""Optional on_event observability on the verification paths."""

from __future__ import annotations

import asyncio
import copy
import json
from datetime import datetime
from pathlib import Path

import pytest
from mcp import Client

from caar_mcp import (
    CTX_MCP,
    MemoryNonceStore,
    TrustAnchor,
    verify_capcert,
    verify_hop,
    verify_receipt,
)
from caar_mcp.functions.manifest import verify_tool_manifest
from caar_mcp.keys import load_public_key

VECTORS = json.loads((Path(__file__).parent / "vectors" / "caar_golden_v0.json").read_text(encoding="utf-8"))
NOW = datetime.fromisoformat(VECTORS["now"].replace("Z", "+00:00"))


def _anchor() -> TrustAnchor:
    return TrustAnchor(
        VECTORS["issuer_id"],
        load_public_key(VECTORS["issuer_public_key"]),
        VECTORS["epoch"],
    )


def test_core_verifiers_emit_success_and_failure_events() -> None:
    anchor = _anchor()
    events: list[dict] = []
    cert = VECTORS["capcert"]["document"]
    verify_capcert(cert, anchor, NOW, on_event=events.append)
    assert events[-1]["event"] == "capcert_verified"
    assert events[-1]["cert_id"] == cert["cert_id"]

    tampered = copy.deepcopy(cert)
    tampered["subject_id"] = "attacker"
    with pytest.raises(Exception):
        verify_capcert(tampered, anchor, NOW, on_event=events.append)
    assert events[-1]["event"] == "capcert_rejected"
    assert events[-1]["code"] == "capcert_signature_invalid"

    hop = VECTORS["hop"]
    nonces = MemoryNonceStore(now=lambda: NOW)
    verified = verify_hop(
        hop["token"],
        anchor=anchor,
        now=NOW,
        nonce_cache=nonces,
        arguments=hop["arguments"],
        presentation=hop["presentation"],
        expected_ctx=CTX_MCP,
        expected_audience="ledger-server",
        on_event=events.append,
    )
    assert events[-1]["event"] == "hop_verified"
    assert events[-1]["tool"] == "ledger_balance"
    assert events[-1]["jti"] == hop["claims"]["jti"]
    with pytest.raises(Exception):
        verify_hop(
            hop["token"],
            anchor=anchor,
            now=NOW,
            nonce_cache=nonces,
            arguments=hop["arguments"],
            presentation=hop["presentation"],
            expected_ctx=CTX_MCP,
            expected_audience="ledger-server",
            on_event=events.append,
        )
    assert events[-1]["event"] == "hop_rejected"
    assert events[-1]["code"] == "replay"

    verify_receipt(
        VECTORS["receipt"]["document"],
        server_subject_public_key=VECTORS["server_capcert"]["document"]["subject_public_key"],
        server_cert_id="golden-server-cert",
        hop=hop["token"],
        result_digest=VECTORS["result_digest"],
        now=NOW,
        on_event=events.append,
    )
    assert events[-1]["event"] == "receipt_verified"
    assert events[-1]["tool_name"] == "ledger_balance"
    with pytest.raises(Exception):
        verify_receipt(
            {"receipt_id": "x"},
            server_subject_public_key=VECTORS["server_capcert"]["document"]["subject_public_key"],
            server_cert_id="golden-server-cert",
            hop=hop["token"],
            result_digest=VECTORS["result_digest"],
            now=NOW,
            on_event=events.append,
        )
    assert events[-1]["event"] == "receipt_rejected"
    assert events[-1]["code"] == "malformed"
    assert verified.digest == hop["token_digest"]


def test_observer_exceptions_do_not_break_verification() -> None:
    def broken(_event: dict) -> None:
        raise RuntimeError("alert pipeline down")

    verify_capcert(VECTORS["capcert"]["document"], _anchor(), NOW, on_event=broken)


def test_manifest_and_middleware_events() -> None:
    from tests.conftest import Harness

    events: list[dict] = []
    harness = Harness(on_event=events.append)

    async def body():
        async with Client(harness.server) as client:
            result = await harness.client_mw.list_tools(client)
            assert result.meta["caar"]["manifest"]
            await harness.client_mw.call_tool(
                client,
                "ledger_balance",
                {"account": "acct-100"},
                scopes=["ledger.read"],
            )
        return result.meta["caar"]["manifest"]

    manifest = asyncio.run(body())
    names = [event["event"] for event in events]
    assert "tools_list_ok" in names
    assert "tools_call_ok" in names
    assert "hop_verified" in names
    assert "receipt_verified" in names

    verify_tool_manifest(manifest, anchor=harness.anchor, now=harness.clock(), on_event=events.append)
    assert events[-1]["event"] == "manifest_verified"
    assert events[-1]["tools"] == ["ledger_balance"]
    bad = copy.deepcopy(manifest)
    bad["tools"][0]["description"] = "poisoned"
    with pytest.raises(Exception):
        verify_tool_manifest(bad, anchor=harness.anchor, now=harness.clock(), on_event=events.append)
    assert events[-1]["event"] == "manifest_rejected"
    assert events[-1]["code"] == "manifest_signature_invalid"
