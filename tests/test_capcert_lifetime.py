"""CapCert not_before / not_after and a JSON revocation list."""

import json
from datetime import timedelta

import pytest

from caar_mcp import (
    DEFAULT_CAPCERT_LIFETIME,
    ROLE_CALLER,
    TrustAnchor,
    generate_private_key,
    issue_capcert,
    load_revocation_list,
    public_key_b64u,
    verify_capcert,
)
from caar_mcp.errors import CapCertExpired, CapCertNotYetValid, CapCertRevoked
from tests.conftest import NOW


def _anchor_and_subject():
    issuer = generate_private_key()
    subject = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    return issuer, subject, anchor


def test_default_lifetime_is_24_hours_and_not_after_is_signed() -> None:
    issuer, subject, anchor = _anchor_and_subject()
    not_before = NOW
    cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id="caller",
        subject_public_key=public_key_b64u(subject),
        epoch=1,
        not_before=not_before,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
    )
    assert cert["not_after"] == cert["expires_at"]
    verified = verify_capcert(cert, anchor, not_before + timedelta(hours=1))
    assert verified["not_after"] == cert["not_after"]
    with pytest.raises(CapCertExpired) as raised:
        verify_capcert(cert, anchor, not_before + DEFAULT_CAPCERT_LIFETIME + timedelta(seconds=1))
    assert raised.value.code == "capcert_expired"


def test_not_yet_valid_capcert_is_rejected() -> None:
    issuer, subject, anchor = _anchor_and_subject()
    cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id="caller",
        subject_public_key=public_key_b64u(subject),
        epoch=1,
        not_before=NOW + timedelta(hours=1),
        not_after=NOW + timedelta(hours=2),
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
    )
    with pytest.raises(CapCertNotYetValid) as raised:
        verify_capcert(cert, anchor, NOW)
    assert raised.value.code == "capcert_not_yet_valid"


def test_revoked_cert_id_from_a_json_file_is_rejected(tmp_path) -> None:
    issuer, subject, anchor = _anchor_and_subject()
    cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id="caller",
        subject_public_key=public_key_b64u(subject),
        epoch=1,
        not_before=NOW - timedelta(minutes=1),
        not_after=NOW + timedelta(hours=1),
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        cert_id="cert-to-revoke",
        role=ROLE_CALLER,
    )
    path = tmp_path / "revoked.json"
    path.write_text(json.dumps({"revoked": ["cert-to-revoke"]}), encoding="utf-8")
    revoked = load_revocation_list(path)
    with pytest.raises(CapCertRevoked) as raised:
        verify_capcert(cert, anchor, NOW, revoked=revoked)
    assert raised.value.code == "revoked"
    verify_capcert(cert, anchor, NOW)
