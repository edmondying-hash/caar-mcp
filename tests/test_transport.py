"""X-CAAR-Hop is independent of MCP _meta."""

from __future__ import annotations

from datetime import timedelta

import pytest

from caar_mcp import (
    HOP_HEADER,
    ROLE_CALLER,
    MemoryNonceStore,
    TrustAnchor,
    decode_hop_header,
    encode_hop_header,
    generate_private_key,
    issue_capcert,
    public_key_b64u,
    sign_request_hop,
    verify_request_hop,
)
from caar_mcp.errors import ArgsDigestMismatch, ReplayError
from tests.conftest import NOW, window


def _hop(body: bytes = b'{"account":"acct-100"}'):
    issuer = generate_private_key()
    caller = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    not_before, not_after = window(NOW)
    cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id="caller",
        subject_public_key=public_key_b64u(caller),
        epoch=1,
        not_before=not_before,
        not_after=not_after,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
        tool_digests={"ledger_balance": "ab" * 32},
    )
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
    return anchor, hop, body


def test_header_round_trip_checks_body_audience_and_replay() -> None:
    anchor, hop, body = _hop()
    header = encode_hop_header(hop)
    assert HOP_HEADER == "X-CAAR-Hop"
    assert decode_hop_header(header)["tool_name"] == "ledger_balance"
    store = MemoryNonceStore(now=lambda: NOW)
    verified = verify_request_hop(
        header,
        body=body,
        anchor=anchor,
        nonce_cache=store,
        expected_audience="ledger",
        now=NOW,
    )
    assert verified.tool_name == "ledger_balance"
    with pytest.raises(ArgsDigestMismatch):
        verify_request_hop(
            header,
            body=body + b" ",
            anchor=anchor,
            nonce_cache=MemoryNonceStore(now=lambda: NOW),
            expected_audience="ledger",
            now=NOW,
        )
    with pytest.raises(ReplayError):
        verify_request_hop(
            header,
            body=body,
            anchor=anchor,
            nonce_cache=store,
            expected_audience="ledger",
            now=NOW,
        )


def test_header_rejects_noncanonical_json() -> None:
    _anchor, hop, _body = _hop()
    from caar_mcp.keys import b64u_encode

    raw = b64u_encode(b'{"hop_signature":"x", "v":"caar.hop/v0"}')
    with pytest.raises(Exception):
        decode_hop_header(raw)
