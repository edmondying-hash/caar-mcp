"""CapCert issue and verify: subject binding, epoch, expiry, trust anchor."""

import copy
from datetime import timedelta

import pytest

from caar_mcp import ROLE_CALLER, TrustAnchor, generate_private_key, issue_capcert, public_key_b64u, verify_capcert
from caar_mcp.errors import (
    CapCertEpochMismatch,
    CapCertExpired,
    CapCertKeyMismatch,
    CapCertNotYetValid,
    CapCertSignatureInvalid,
)
from caar_mcp.canonical import canonicalize
from caar_mcp.keys import b64u_decode, sign_bytes
from tests.conftest import NOW, resign, window


def _issue(issuer, anchor, subject, **kwargs):
    not_before, expires_at = window(NOW)
    fields = dict(
        issuer_private_key=issuer,
        issuer_id=anchor.issuer_id,
        subject_id="subject",
        subject_public_key=public_key_b64u(subject),
        epoch=anchor.epoch,
        not_before=not_before,
        expires_at=expires_at,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
    )
    fields.update(kwargs)
    return issue_capcert(**fields)


def test_round_trip_binds_subject_key() -> None:
    issuer = generate_private_key()
    subject = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=3)
    cert = _issue(issuer, anchor, subject)
    verified = verify_capcert(cert, anchor, NOW)
    assert verified["subject_public_key"] == public_key_b64u(subject)
    assert verified["epoch"] == 3
    assert "ledger_balance" in verified["allowed_tools"]


def test_swapped_subject_key_breaks_the_issuer_signature() -> None:
    issuer = generate_private_key()
    subject = generate_private_key()
    other = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    cert = _issue(issuer, anchor, subject)
    cert["subject_public_key"] = public_key_b64u(other)
    with pytest.raises(CapCertSignatureInvalid):
        verify_capcert(cert, anchor, NOW)


def test_epoch_must_match_the_anchor() -> None:
    issuer = generate_private_key()
    subject = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    cert = _issue(issuer, anchor, subject, epoch=2)
    with pytest.raises(CapCertEpochMismatch):
        verify_capcert(cert, anchor, NOW)


def test_expired_and_not_yet_valid() -> None:
    issuer = generate_private_key()
    subject = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    not_before, expires_at = window(NOW, ttl=timedelta(minutes=10))
    cert = _issue(issuer, anchor, subject, not_before=not_before, expires_at=expires_at)
    with pytest.raises(CapCertExpired):
        verify_capcert(cert, anchor, expires_at + timedelta(seconds=1))
    with pytest.raises(CapCertNotYetValid):
        verify_capcert(cert, anchor, not_before - timedelta(seconds=5))


def test_self_signed_cert_is_rejected_even_when_it_names_its_own_key() -> None:
    """A verifier that trusted issuer_public_key from the document would accept this."""
    issuer = generate_private_key()
    attacker = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    forged = _issue(attacker, TrustAnchor("caar-root", attacker.public_key(), epoch=1), attacker)
    body = {key: copy.deepcopy(value) for key, value in forged.items() if key != "signature"}
    body["issuer_public_key"] = public_key_b64u(attacker)
    forged = dict(body)
    forged["signature"] = sign_bytes(attacker, canonicalize(body))
    # The forged signature is valid under the attacker's key.
    attacker.public_key().verify(b64u_decode(forged["signature"], what="sig"), canonicalize(body))
    with pytest.raises(CapCertKeyMismatch):
        verify_capcert(forged, anchor, NOW)


def test_self_signed_cert_without_an_echoed_key_fails_the_anchor_signature() -> None:
    issuer = generate_private_key()
    attacker = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    forged = _issue(attacker, TrustAnchor("caar-root", attacker.public_key(), epoch=1), attacker)
    with pytest.raises(CapCertSignatureInvalid):
        verify_capcert(forged, anchor, NOW)


def test_resign_helper_changes_the_signature() -> None:
    issuer = generate_private_key()
    subject = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    cert = _issue(issuer, anchor, subject)
    changed = resign(cert, issuer, "signature", subject_id="other-subject")
    verified = verify_capcert(changed, anchor, NOW)
    assert verified["subject_id"] == "other-subject"
