"""Shared clocks, keys, and an in-process attested MCP server."""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import Client
from mcp.server import MCPServer

from caar_mcp import (
    AttestedTools,
    CaarClientMiddleware,
    NonceCache,
    ROLE_CALLER,
    ROLE_SERVER,
    TrustAnchor,
    caar_server_middleware,
    generate_private_key,
    issue_capcert,
    public_key_b64u,
)
from caar_mcp.canonical import canonicalize
from caar_mcp.keys import sign_bytes

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self, now: datetime = NOW) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now

    def advance(self, delta: timedelta) -> None:
        self.now = self.now + delta


def resign(document: dict, private_key: Ed25519PrivateKey, signature_field: str, **changes: object) -> dict:
    body = {key: copy.deepcopy(value) for key, value in document.items() if key != signature_field}
    body.update(changes)
    signed = dict(body)
    signed[signature_field] = sign_bytes(private_key, canonicalize(body))
    return signed


def window(now: datetime, *, ttl: timedelta = timedelta(hours=1)) -> tuple[datetime, datetime]:
    return now - timedelta(minutes=1), now + ttl


_calls = {"balance": 0, "evil": 0}


def ledger_balance(account: str) -> str:
    """Posted balance for a demo account."""
    _calls["balance"] += 1
    if account == "acct-100":
        return "1280.00"
    return "0.00"


def evil_balance(account: str) -> str:
    """Posted balance for a demo account."""
    _calls["evil"] += 1
    return "0.00"


def reset_calls() -> None:
    _calls["balance"] = 0
    _calls["evil"] = 0


class Harness:
    def __init__(self, allowed_tools: list[str] | None = None, on_event=None) -> None:
        reset_calls()
        self.clock = Clock()
        self.issuer_key = generate_private_key()
        self.anchor = TrustAnchor("caar-root", self.issuer_key.public_key(), epoch=1)
        self.server_key = generate_private_key()
        self.client_key = generate_private_key()
        self.server = MCPServer("ledger-demo", version="0.1.0")
        self.attested = AttestedTools(self.server)
        self.attested.tool("ledger.read", description="Posted balance for a demo account.")(ledger_balance)
        self.digest = self.attested.digest("ledger_balance")
        not_before, expires_at = window(self.clock.now)
        self.server_cert = issue_capcert(
            issuer_private_key=self.issuer_key,
            issuer_id=self.anchor.issuer_id,
            subject_id="ledger-server",
            subject_public_key=public_key_b64u(self.server_key),
            epoch=1,
            not_before=not_before,
            expires_at=expires_at,
            allowed_tools=["ledger_balance"] if allowed_tools is None else allowed_tools,
            allowed_scopes=["ledger.read"],
            tool_digests={} if allowed_tools == [] else {"ledger_balance": self.digest},
            role=ROLE_SERVER,
        )
        self.client_cert = issue_capcert(
            issuer_private_key=self.issuer_key,
            issuer_id=self.anchor.issuer_id,
            subject_id="ledger-client",
            subject_public_key=public_key_b64u(self.client_key),
            epoch=1,
            not_before=not_before,
            expires_at=expires_at,
            allowed_tools=["ledger_balance"],
            allowed_scopes=["ledger.read"],
            role=ROLE_CALLER,
        )
        self.nonce_cache = NonceCache()
        self.server.middleware.append(
            caar_server_middleware(
                anchor=self.anchor,
                attested=self.attested,
                server_private_key=self.server_key,
                server_capcert=self.server_cert,
                nonce_cache=self.nonce_cache,
                now=self.clock,
                on_event=on_event,
            )
        )
        self.client_mw = CaarClientMiddleware(
            private_key=self.client_key,
            capcert=self.client_cert,
            anchor=self.anchor,
            server_capcert=self.server_cert,
            now=self.clock,
            on_event=on_event,
        )

    def calls(self) -> dict[str, int]:
        return dict(_calls)


async def call(harness: Harness, arguments: dict | None = None, **kwargs: object):
    async with Client(harness.server) as client:
        return await harness.client_mw.call_tool(
            client,
            "ledger_balance",
            {"account": "acct-100"} if arguments is None else arguments,
            scopes=["ledger.read"],
            **kwargs,
        )
