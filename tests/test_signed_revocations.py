"""Signed revocation lists: verification, expiry, and file loading."""

from __future__ import annotations

import copy
import json
from datetime import timedelta

import pytest

from caar_mcp import (
    ROLE_CALLER,
    TrustAnchor,
    generate_private_key,
    issue_capcert,
    load_revocation_list,
    load_signed_revocation_list,
    public_key_b64u,
    sign_revocation_list,
    verify_capcert,
    verify_revocation_list,
)
from caar_mcp.errors import (
    CapCertRevoked,
    Malformed,
    RevocationExpired,
    RevocationNotYetValid,
    RevocationSignatureInvalid,
)
from tests.conftest import NOW, window


def _setup():
    issuer = generate_private_key()
    subject = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    not_before, expires_at = window(NOW)
    cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id="subject",
        subject_public_key=public_key_b64u(subject),
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
    )
    return issuer, subject, anchor, cert


def test_signed_revocation_list_verifies_and_revokes_a_cert() -> None:
    issuer, _, anchor, cert = _setup()
    document = sign_revocation_list(
        private_key=issuer,
        issuer_id="caar-root",
        revoked=[cert["cert_id"]],
        issued_at=NOW,
        lifetime=timedelta(days=1),
    )
    assert document["v"] == "caar.revocations/v0"
    assert document["revoked"] == [cert["cert_id"]]
    assert "signature" in document

    ids = verify_revocation_list(document, anchor=anchor, now=NOW)
    assert ids == {cert["cert_id"]}
    assert verify_revocation_list(document, public_key=issuer.public_key(), now=NOW) == ids
    with pytest.raises(CapCertRevoked):
        verify_capcert(cert, anchor, NOW, revoked=ids)


def test_tampered_signed_revocation_list_is_refused() -> None:
    issuer, _, anchor, cert = _setup()
    document = sign_revocation_list(
        private_key=issuer,
        issuer_id="caar-root",
        revoked=[cert["cert_id"]],
        issued_at=NOW,
    )
    tampered = copy.deepcopy(document)
    tampered["revoked"].append("attacker-cert")
    with pytest.raises(RevocationSignatureInvalid):
        verify_revocation_list(tampered, anchor=anchor, now=NOW)

    attacker = generate_private_key()
    forged = sign_revocation_list(
        private_key=attacker,
        issuer_id="caar-root",
        revoked=[cert["cert_id"]],
        issued_at=NOW,
    )
    with pytest.raises(RevocationSignatureInvalid):
        verify_revocation_list(forged, anchor=anchor, now=NOW)


def test_revocation_list_expiry_and_future_skew() -> None:
    issuer, _, anchor, cert = _setup()
    document = sign_revocation_list(
        private_key=issuer,
        issuer_id="caar-root",
        revoked=[cert["cert_id"]],
        issued_at=NOW,
        lifetime=timedelta(seconds=10),
    )
    with pytest.raises(RevocationExpired):
        verify_revocation_list(document, anchor=anchor, now=NOW + timedelta(seconds=20))

    future = sign_revocation_list(
        private_key=issuer,
        issuer_id="caar-root",
        revoked=[cert["cert_id"]],
        issued_at=NOW + timedelta(seconds=120),
    )
    with pytest.raises(RevocationNotYetValid):
        verify_revocation_list(future, anchor=anchor, now=NOW)


def test_load_revocation_list_verifies_signed_files_and_gates_legacy(tmp_path) -> None:
    issuer, _, anchor, cert = _setup()
    document = sign_revocation_list(
        private_key=issuer,
        issuer_id="caar-root",
        revoked=[cert["cert_id"]],
        issued_at=NOW,
    )
    signed_path = tmp_path / "signed.json"
    signed_path.write_text(json.dumps(document), encoding="utf-8")
    assert load_revocation_list(signed_path, anchor=anchor, now=NOW) == {cert["cert_id"]}
    assert load_signed_revocation_list(signed_path, anchor=anchor, now=NOW) == {cert["cert_id"]}

    unsigned_path = tmp_path / "unsigned.json"
    unsigned_path.write_text(json.dumps({"revoked": [cert["cert_id"]]}), encoding="utf-8")
    assert load_revocation_list(unsigned_path) == {cert["cert_id"]}
    with pytest.raises(Malformed):
        load_revocation_list(unsigned_path, anchor=anchor, now=NOW)
    with pytest.raises(Malformed):
        load_signed_revocation_list(unsigned_path, anchor=anchor, now=NOW)
