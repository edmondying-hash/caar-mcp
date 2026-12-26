"""Trust-anchor epoch rollover grace."""

from __future__ import annotations

from datetime import timedelta

import pytest

from caar_mcp import (
    ROLE_CALLER,
    AcceptAnyOf,
    CachedGrant,
    CachedIssuer,
    CachedRegistryBackend,
    PartyIssuerKey,
    TenTrustBackend,
    TrustAnchor,
    TrustAnchorRegistry,
    generate_private_key,
    issue_capcert,
    public_key_b64u,
    verify_capcert,
)
from caar_mcp.errors import CapCertEpochMismatch
from tests.conftest import NOW, window


def _cert(issuer, subject, epoch: int, *, anchor: str | None = None) -> dict:
    not_before, expires_at = window(NOW)
    return issue_capcert(
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id="subject",
        subject_public_key=public_key_b64u(subject),
        epoch=epoch,
        not_before=not_before,
        expires_at=expires_at,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
        anchor=anchor,
    )


def test_anchor_epoch_grace_accepts_previous_epochs_but_not_future() -> None:
    issuer = generate_private_key()
    subject = generate_private_key()
    old = _cert(issuer, subject, 1)
    current = _cert(issuer, subject, 2)
    future = _cert(issuer, subject, 3)
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=2, epoch_grace=1)
    assert verify_capcert(old, anchor, NOW)["epoch"] == 1
    assert verify_capcert(current, anchor, NOW)["epoch"] == 2
    with pytest.raises(CapCertEpochMismatch):
        verify_capcert(future, anchor, NOW)

    # Default grace 0 preserves exact matching.
    strict = TrustAnchor("caar-root", issuer.public_key(), epoch=2)
    with pytest.raises(CapCertEpochMismatch):
        verify_capcert(old, strict, NOW)


def test_party_key_and_cached_issuer_carry_epoch_grace() -> None:
    issuer = generate_private_key()
    subject = generate_private_key()
    old = _cert(issuer, subject, 1)
    pub = public_key_b64u(issuer.public_key())

    backend = TenTrustBackend(parties=[PartyIssuerKey("caar-root", pub, 2, epoch_grace=1)])
    registry = TrustAnchorRegistry([backend])
    assert verify_capcert(old, registry, NOW, enforce_policy=False)["epoch"] == 1

    grace_cert = _cert(issuer, subject, 1, anchor="chain:grace-registry")
    strict_cert = _cert(issuer, subject, 1, anchor="chain:strict-registry")
    grant = CachedGrant(
        issuer_public_key=pub,
        subject_id="subject",
        subject_public_key=public_key_b64u(subject),
        role=ROLE_CALLER,
        scopes=frozenset({"ledger.read"}),
        tools=frozenset({"ledger_balance"}),
    )
    cached = CachedRegistryBackend(
        "grace-registry",
        issuers=[CachedIssuer("caar-root", pub, 2, epoch_grace=1)],
        grants=[grant],
        synced_at=NOW,
        max_age=timedelta(days=1),
    )
    policy = AcceptAnyOf(frozenset({cached.anchor_id}))
    assert verify_capcert(grace_cert, TrustAnchorRegistry([cached], policy=policy), NOW)["epoch"] == 1

    strict_cached = CachedRegistryBackend(
        "strict-registry",
        issuers=[CachedIssuer("caar-root", pub, 2)],
        grants=[grant],
        synced_at=NOW,
        max_age=timedelta(days=1),
    )
    strict_policy = AcceptAnyOf(frozenset({strict_cached.anchor_id}))
    with pytest.raises(CapCertEpochMismatch):
        verify_capcert(strict_cert, TrustAnchorRegistry([strict_cached], policy=strict_policy), NOW)
