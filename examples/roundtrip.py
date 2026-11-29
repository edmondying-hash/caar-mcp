"""Minimal MCP server and client wired with CAAR attestation.

Run from the repo root:

    PYTHONPATH=src python examples/roundtrip.py

Nothing listens on a port. The official SDK connects the client to the server
in process. The keys below are ephemeral demo keys from generate_private_key().
A production issuer loads an encrypted PKCS#8 PEM (python -m caar_mcp.keygen);
verifiers load only the public PEM.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

from mcp import Client
from mcp.server import MCPServer

from caar_mcp import (
    AttestedTools,
    CaarClientMiddleware,
    TrustAnchor,
    caar_server_middleware,
    generate_private_key,
    issue_capcert,
    public_key_b64u,
)


def ledger_balance(account: str) -> str:
    """Posted balance for a demo account. Not a ledger and not a shell."""
    if account == "acct-100":
        return "1280.00"
    return "0.00"


async def main() -> None:
    def now() -> datetime:
        return datetime.now(timezone.utc)

    # Ephemeral demo keys. Not loaded from PEM and not safe to keep as a root.
    issuer = generate_private_key()
    anchor = TrustAnchor(issuer_id="caar-root-demo", public_key=issuer.public_key(), epoch=1)
    issued_at = now()
    server_key = generate_private_key()
    client_key = generate_private_key()

    server = MCPServer("ledger-demo", version="0.2.0")
    attested = AttestedTools(server)
    attested.tool("ledger.read", description="Posted balance for a demo account. Not a ledger and not a shell.")(
        ledger_balance
    )
    digest = attested.digest("ledger_balance")
    not_before, expires_at = issued_at - timedelta(seconds=1), issued_at + timedelta(hours=1)
    server_cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id=anchor.issuer_id,
        subject_id="ledger-server",
        subject_public_key=public_key_b64u(server_key),
        epoch=anchor.epoch,
        not_before=not_before,
        expires_at=expires_at,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        tool_digests={"ledger_balance": digest},
        role="server",
    )
    client_cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id=anchor.issuer_id,
        subject_id="ledger-client",
        subject_public_key=public_key_b64u(client_key),
        epoch=anchor.epoch,
        not_before=not_before,
        expires_at=expires_at,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role="caller",
    )
    server.middleware.append(
        caar_server_middleware(
            anchor=anchor,
            attested=attested,
            server_private_key=server_key,
            server_capcert=server_cert,
            now=now,
        )
    )
    client_mw = CaarClientMiddleware(
        private_key=client_key,
        capcert=client_cert,
        anchor=anchor,
        server_capcert=server_cert,
        now=now,
    )
    async with Client(server) as client:
        result = await client_mw.call_tool(
            client,
            "ledger_balance",
            {"account": "acct-100"},
            scopes=["ledger.read"],
        )
    text = result.content[0].text
    receipt = result.meta["caar"]["receipt"]
    print(f"balance: {text}")
    print(f"receipt: {receipt['receipt_id']} status={receipt['status']} tool={receipt['tool_name']}")
    print("server CapCert subject verified; receipt signature matched that subject key")
    print("demo keys were ephemeral; replace generate_private_key() with a PEM before any real issuer")


if __name__ == "__main__":
    asyncio.run(main())
