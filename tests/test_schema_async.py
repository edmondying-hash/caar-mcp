"""Argument schema validation and async function dispatch."""

from __future__ import annotations

import asyncio
from datetime import timedelta

import pytest
from mcp import Client
from mcp.shared.exceptions import MCPError

from caar_mcp import TrustAnchor, generate_private_key, issue_function_capcert, public_key_b64u
from caar_mcp.errors import Malformed, ReceiptInvalid
from caar_mcp.functions import (
    FunctionCaller,
    FunctionRegistry,
    FunctionVerifier,
    validate_arguments,
)
from caar_mcp.functions.manifest import verify_tool_manifest
from tests.conftest import Harness, Clock, window

SCHEMA = {
    "type": "object",
    "properties": {"account": {"type": "string"}},
    "required": ["account"],
    "additionalProperties": False,
}


class Calls:
    def __init__(self) -> None:
        self.count = 0


def make_world(fn, schema=SCHEMA, *, argument_validator=None):
    clock = Clock()
    registry = FunctionRegistry()
    registry.register(
        fn,
        name="ledger_balance",
        description="Posted balance for a demo account.",
        parameters=schema,
        scopes=("ledger.read",),
    )
    issuer = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    server_key = generate_private_key()
    caller_key = generate_private_key()
    not_before, expires_at = window(clock.now)
    common = dict(
        issuer_private_key=issuer,
        issuer_id=anchor.issuer_id,
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
        allowed_scopes=["ledger.read"],
    )
    server_cert = issue_function_capcert(
        registry,
        subject_id="ledger-server",
        subject_public_key=public_key_b64u(server_key),
        role="server",
        **common,
    )
    caller_cert = issue_function_capcert(
        registry,
        subject_id="ledger-client",
        subject_public_key=public_key_b64u(caller_key),
        role="caller",
        **common,
    )
    caller = FunctionCaller(
        private_key=caller_key,
        capcert=caller_cert,
        anchor=anchor,
        server_capcert=server_cert,
        now=clock,
    )
    verifier = FunctionVerifier(
        registry=registry,
        anchor=anchor,
        server_private_key=server_key,
        server_capcert=server_cert,
        now=clock,
        argument_validator=argument_validator,
    )
    return clock, anchor, registry, caller, verifier


def test_default_validator_rejects_missing_wrong_type_and_extra_before_running() -> None:
    calls = Calls()

    def balance(account: str) -> str:
        """Posted balance for a demo account."""
        calls.count += 1
        return "1280.00"

    _, _, _, caller, verifier = make_world(balance)
    for bad in ({}, {"account": 7}, {"account": "acct-100", "extra": True}):
        request = caller.sign_call("ledger_balance", bad, ["ledger.read"])
        with pytest.raises(Malformed):
            verifier.dispatch(request)
    assert calls.count == 0
    response = verifier.dispatch(
        caller.sign_call("ledger_balance", {"account": "acct-100"}, ["ledger.read"])
    )
    assert response["ok"] is True
    assert calls.count == 1


def test_validator_covers_nested_schema_keywords() -> None:
    schema = {
        "type": "object",
        "properties": {
            "account": {"type": "string", "pattern": "^acct-[0-9]+$", "minLength": 7},
            "amount": {"type": "number", "minimum": 0, "exclusiveMaximum": 100, "multipleOf": 5},
            "mode": {"enum": ["read", "write"]},
            "tags": {
                "type": "array",
                "items": {"type": "string"},
                "minItems": 1,
                "uniqueItems": True,
            },
            "note": {"anyOf": [{"type": "string", "maxLength": 3}, {"type": "null"}]},
        },
        "required": ["account"],
        "additionalProperties": False,
    }
    good = {
        "account": "acct-100",
        "amount": 15,
        "mode": "read",
        "tags": ["a", "b"],
        "note": "ok",
    }
    validate_arguments(good, schema)
    for bad in (
        {"account": "nope"},
        {"account": "acct-100", "amount": 150},
        {"account": "acct-100", "amount": 7},
        {"account": "acct-100", "mode": "delete"},
        {"account": "acct-100", "tags": []},
        {"account": "acct-100", "tags": ["a", "a"]},
        {"account": "acct-100", "note": "too long"},
        {"account": "acct-100", "hidden": 1},
    ):
        with pytest.raises(Malformed):
            validate_arguments(bad, schema)


def test_pluggable_validator_replaces_the_default() -> None:
    calls = Calls()

    def balance(account: str, **kwargs: object) -> str:
        """Posted balance for a demo account."""
        calls.count += 1
        return account

    seen: list[dict] = []

    def custom(arguments: dict, schema: dict) -> None:
        seen.append(dict(arguments))
        if arguments.get("account") != "acct-100":
            raise Malformed("custom policy: only acct-100")

    _, _, _, caller, verifier = make_world(balance, argument_validator=custom)
    # The custom validator decides, even where the default schema would refuse.
    request = caller.sign_call("ledger_balance", {"account": "acct-100", "extra": 1}, ["ledger.read"])
    response = verifier.dispatch(request)
    assert response["ok"] is True
    assert response["result"] == "acct-100"
    assert seen == [{"account": "acct-100", "extra": 1}]

    bad = caller.sign_call("ledger_balance", {"account": "acct-999"}, ["ledger.read"])
    with pytest.raises(Malformed) as raised:
        verifier.dispatch(bad)
    assert "custom policy" in str(raised.value)
    assert calls.count == 1


def test_async_function_is_attested_dispatched_awaited_and_manifested() -> None:
    calls = Calls()

    async def async_balance(account: str) -> str:
        """Posted balance for a demo account."""
        await asyncio.sleep(0)
        calls.count += 1
        return "1280.00"

    _, anchor, registry, caller, verifier = make_world(async_balance)
    request = caller.sign_call("ledger_balance", {"account": "acct-100"}, ["ledger.read"])
    with pytest.raises(Malformed) as raised:
        verifier.dispatch(request)
    assert "dispatch_async" in str(raised.value)

    # The sync refusal consumed that hop's nonce, so sign a fresh call.
    request = caller.sign_call("ledger_balance", {"account": "acct-100"}, ["ledger.read"])
    response = asyncio.run(verifier.dispatch_async(request))
    assert response["ok"] is True
    assert response["result"] == "1280.00"
    assert calls.count == 1
    caller.verify_response(response, request=request)

    handled = asyncio.run(
        verifier.handle_request_async(
            caller.sign_call("ledger_balance", {"account": "acct-100"}, ["ledger.read"])
        )
    )
    assert handled["ok"] is True
    assert calls.count == 2

    manifest = verifier.publish_manifest()
    checked = verify_tool_manifest(manifest, anchor=anchor, now=verifier._now())
    assert checked["tools"][0]["name"] == "ledger_balance"
    assert checked["tools"][0]["binding_digest"] == registry.digest("ledger_balance")

    bad = caller.sign_call("ledger_balance", {"account": 9}, ["ledger.read"])
    refused = asyncio.run(verifier.handle_request_async(bad))
    assert refused["ok"] is False
    assert refused["caar_code"] == "malformed"


def test_mcp_middleware_validates_arguments_against_signed_schema() -> None:
    harness = Harness()

    async def body():
        async with Client(harness.server) as client:
            with pytest.raises(MCPError) as raised:
                await harness.client_mw.call_tool(
                    client,
                    "ledger_balance",
                    {"account": 123},
                    scopes=["ledger.read"],
                )
            assert raised.value.data["caar_code"] == "malformed"
        assert harness.calls()["balance"] == 0

        # A valid call still works after the refusal.
        async with Client(harness.server) as client:
            result = await harness.client_mw.call_tool(
                client,
                "ledger_balance",
                {"account": "acct-100"},
                scopes=["ledger.read"],
            )
            assert result.is_error is False
        assert harness.calls()["balance"] == 1

    asyncio.run(body())
