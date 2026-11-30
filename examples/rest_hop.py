"""REST hop, not MCP.

The hop is the ``X-CAAR-Hop`` header: base64url of the RFC 8785 hop bytes.
``args_digest`` is SHA-256 of the raw request body.

    PYTHONPATH=src python examples/rest_hop.py
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from caar_mcp import (
    HOP_HEADER,
    ROLE_CALLER,
    TrustAnchor,
    encode_hop_header,
    generate_private_key,
    issue_capcert,
    public_key_b64u,
    sign_request_hop,
    verify_request_hop,
)
from caar_mcp.nonce import MemoryNonceStore

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


def main() -> None:
    issuer = generate_private_key()
    caller = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id="caller",
        subject_public_key=public_key_b64u(caller),
        epoch=1,
        not_before=NOW - timedelta(minutes=1),
        not_after=NOW + timedelta(hours=1),
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
        tool_digests={"ledger_balance": "ab" * 32},
    )
    body = b'{"account":"acct-100"}'
    hop = sign_request_hop(
        private_key=caller,
        capcert=cert,
        anchor=anchor,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        body=body,
        tool_digest="ab" * 32,
        audience="ledger",
        now=NOW,
    )
    header = encode_hop_header(hop)
    verified = verify_request_hop(
        header,
        body=body,
        anchor=anchor,
        nonce_cache=MemoryNonceStore(now=lambda: NOW),
        expected_audience="ledger",
        now=NOW,
    )
    print(f"{HOP_HEADER}: {header[:48]}...")
    print(f"verified {verified.tool_name} for {len(body)} body bytes")


if __name__ == "__main__":
    main()
