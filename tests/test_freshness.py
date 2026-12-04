"""Hop iat is a signed claim and must sit inside the freshness window and skew."""

from datetime import timedelta

import pytest

from caar_mcp.errors import HopFuture, HopStale
from tests.conftest import NOW
from tests.hopkit import caller_cert, check, claims_of, forge, materials, mint


def _wide_hop():
    issuer, anchor, subject, _, _ = materials()
    cert = caller_cert(issuer, subject, not_before=NOW - timedelta(hours=2), expires_at=NOW + timedelta(hours=2))
    hop = mint(subject, cert, anchor, ttl=timedelta(minutes=10))
    return anchor, subject, hop


def _at(hop, subject, offset: int) -> str:
    iat = claims_of(hop.token)["iat"] + offset
    return forge(hop.token, subject, iat=iat)


def test_stale_hop_is_rejected() -> None:
    anchor, subject, hop = _wide_hop()
    with pytest.raises(HopStale) as raised:
        check(_at(hop, subject, -301), anchor, presentation=hop.presentation())
    assert raised.value.code == "stale"


def test_future_hop_is_rejected() -> None:
    anchor, subject, hop = _wide_hop()
    with pytest.raises(HopFuture) as raised:
        check(_at(hop, subject, 31), anchor, presentation=hop.presentation())
    assert raised.value.code == "future"


def test_hop_inside_the_freshness_window_verifies() -> None:
    anchor, subject, hop = _wide_hop()
    verified = check(_at(hop, subject, -30), anchor, presentation=hop.presentation())
    assert verified.issued_at == NOW - timedelta(seconds=30)
    check(_at(hop, subject, 30), anchor, presentation=hop.presentation())
