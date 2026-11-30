"""Hop issued_at is inside the signed envelope and inside a freshness window."""

from datetime import timedelta

import pytest

from caar_mcp import NonceCache, ROLE_CALLER, generate_private_key, issue_capcert, public_key_b64u, sign_hop, verify_hop
from caar_mcp.capcert import TrustAnchor
from caar_mcp.errors import HopFuture, HopStale
from caar_mcp.timeutil import format_time
from tests.conftest import NOW, resign


def _wide_hop():
    issuer = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    subject = generate_private_key()
    cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id="caller",
        subject_public_key=public_key_b64u(subject),
        epoch=1,
        not_before=NOW - timedelta(hours=2),
        expires_at=NOW + timedelta(hours=2),
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
    )
    hop = sign_hop(
        private_key=subject,
        capcert=cert,
        anchor=anchor,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        arguments={"account": "acct-100"},
        tool_digest="ab" * 32,
        audience="ledger-server",
        now=NOW,
        ttl=timedelta(minutes=10),
    )
    return anchor, subject, hop


def test_stale_hop_is_rejected() -> None:
    anchor, subject, hop = _wide_hop()
    stale = resign(hop, subject, "hop_signature", issued_at=format_time(NOW - timedelta(seconds=301)))
    with pytest.raises(HopStale) as raised:
        verify_hop(stale, anchor=anchor, now=NOW, nonce_cache=NonceCache())
    assert raised.value.code == "stale"


def test_future_hop_is_rejected() -> None:
    anchor, subject, hop = _wide_hop()
    ahead = resign(hop, subject, "hop_signature", issued_at=format_time(NOW + timedelta(seconds=31)))
    with pytest.raises(HopFuture) as raised:
        verify_hop(ahead, anchor=anchor, now=NOW, nonce_cache=NonceCache())
    assert raised.value.code == "future"


def test_hop_inside_the_freshness_window_verifies() -> None:
    anchor, subject, hop = _wide_hop()
    recent = resign(hop, subject, "hop_signature", issued_at=format_time(NOW - timedelta(seconds=30)))
    verified = verify_hop(recent, anchor=anchor, now=NOW, nonce_cache=NonceCache())
    assert verified.issued_at == NOW - timedelta(seconds=30)
    on_the_skew = resign(hop, subject, "hop_signature", issued_at=format_time(NOW + timedelta(seconds=30)))
    verify_hop(on_the_skew, anchor=anchor, now=NOW, nonce_cache=NonceCache())
