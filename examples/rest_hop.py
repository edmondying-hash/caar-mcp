"""REST hop, not MCP.

The hop is the ``X-CAAR-Hop`` header: the compact v1 token. ``adg`` is SHA-256
of the raw request body and ``ctx`` binds the method and path. The first call
also sends ``X-CAAR-Present``; after that the server's ArtifactCache resolves
the CapCert by digest and the token alone is enough.

    PYTHONPATH=src python examples/rest_hop.py
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from caar_mcp import (
    HOP_HEADER,
    PRESENT_HEADER,
    ROLE_CALLER,
    ArtifactCache,
    TrustAnchor,
    request_headers,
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
        method="POST",
        target="/v1/balance",
        now=NOW,
    )
    cache = ArtifactCache()
    nonces = MemoryNonceStore(now=lambda: NOW)

    def serve(headers: dict[str, str]):
        return verify_request_hop(
            headers[HOP_HEADER],
            present_header=headers.get(PRESENT_HEADER),
            body=body,
            method="POST",
            target="/v1/balance",
            anchor=anchor,
            nonce_cache=nonces,
            cache=cache,
            expected_audience="ledger",
            now=NOW,
        )

    first = request_headers(hop, present=True)
    verified = serve(first)
    print(f"{HOP_HEADER}: {first[HOP_HEADER][:48]}... ({len(first[HOP_HEADER])} bytes)")
    print(f"{PRESENT_HEADER}: {len(first.get(PRESENT_HEADER, ''))} bytes on the first call")
    second = sign_request_hop(
        private_key=caller,
        capcert=cert,
        anchor=anchor,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        body=body,
        tool_digest="ab" * 32,
        audience="ledger",
        method="POST",
        target="/v1/balance",
        now=NOW,
    )
    serve(request_headers(second))
    print(f"verified {verified.tool_name} for {len(body)} body bytes; second call sent only {HOP_HEADER}")


if __name__ == "__main__":
    main()
