"""Signer interface: in-process Ed25519, ES256, and an async remote-style signer."""

from __future__ import annotations

import asyncio
from datetime import timedelta

import pytest

from caar_mcp import (
    ALG_EDDSA,
    ALG_ES256,
    ROLE_CALLER,
    Ed25519Signer,
    ES256Signer,
    TrustAnchor,
    generate_es256_private_key,
    generate_private_key,
    issue_capcert,
    issue_capcert_async,
    public_key_b64u,
    verify_capcert,
)
from caar_mcp.errors import Malformed
from caar_mcp.keys import P256_HALF_ORDER, P256_ORDER, b64u_decode, es256_signature_is_canonical
from caar_mcp.signer import as_signer
from tests.conftest import NOW, window


def _issue(signer, subject, *, cert_id: str = "cert-signer", include_alg=None, issuer_key_id=None):
    not_before, not_after = window(NOW)
    return issue_capcert(
        issuer_private_key=signer,
        issuer_id="caar-root",
        subject_id="caller",
        subject_public_key=public_key_b64u(subject),
        epoch=1,
        not_before=not_before,
        not_after=not_after,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
        cert_id=cert_id,
        include_alg=include_alg,
        issuer_key_id=issuer_key_id,
    )


def test_ed25519_signer_matches_raw_key_bytes() -> None:
    key = generate_private_key()
    subject = generate_private_key()
    raw = _issue(key, subject)
    wrapped = _issue(Ed25519Signer(key), subject)
    assert "alg" not in raw
    assert "issuer_key_id" not in raw
    assert raw == wrapped
    anchor = TrustAnchor("caar-root", key.public_key(), epoch=1)
    assert verify_capcert(wrapped, anchor, NOW)["cert_id"] == "cert-signer"


def test_ed25519_signer_can_emit_alg_and_key_id() -> None:
    key = generate_private_key()
    signer = Ed25519Signer(key, key_id="root-1")
    cert = _issue(signer, generate_private_key(), include_alg=True)
    assert cert["alg"] == ALG_EDDSA
    assert cert["issuer_key_id"] == "root-1"
    anchor = TrustAnchor("caar-root", key.public_key(), epoch=1, key_id="root-1")
    assert verify_capcert(cert, anchor, NOW)["issuer_key_id"] == "root-1"


def test_es256_signer_emits_low_s_and_verifies() -> None:
    signer = ES256Signer(key_id="p256-1")
    seen = set()
    for index in range(20):
        cert = _issue(signer, generate_es256_private_key(), cert_id=f"c{index}")
        raw = b64u_decode(cert["signature"], what="signature")
        assert es256_signature_is_canonical(raw)
        s = int.from_bytes(raw[32:], "big")
        assert 1 <= s <= P256_HALF_ORDER
        assert s < P256_ORDER
        seen.add(cert["signature"])
        assert cert["alg"] == ALG_ES256
        assert cert["issuer_key_id"] == "p256-1"
    assert len(seen) > 1
    anchor = TrustAnchor("caar-root", signer.public_key(), epoch=1, key_id="p256-1")
    verify_capcert(cert, anchor, NOW)


def test_as_signer_accepts_raw_p256_and_rejects_other_curves() -> None:
    key = generate_es256_private_key()
    signer = as_signer(key)
    assert signer.alg == ALG_ES256
    assert signer.public_key().public_numbers().curve.name == "secp256r1"
    from cryptography.hazmat.primitives.asymmetric import ec

    with pytest.raises(Malformed):
        as_signer(ec.generate_private_key(ec.SECP384R1()))


def test_sync_api_refuses_an_async_only_signer() -> None:
    key = generate_private_key()

    class Remote:
        alg = ALG_EDDSA
        key_id = "kms-1"

        def public_key(self):
            return key.public_key()

        def sign_sync(self, payload: bytes) -> bytes:
            raise Malformed("async signer must be used with the async signing API")

        async def sign(self, payload: bytes) -> bytes:
            await asyncio.sleep(0)
            return key.sign(payload)

    subject = generate_private_key()
    with pytest.raises(Malformed, match="async signing API"):
        _issue(Remote(), subject)

    async def issue() -> dict:
        not_before, not_after = window(NOW)
        return await issue_capcert_async(
            issuer_private_key=Remote(),
            issuer_id="caar-root",
            subject_id="caller",
            subject_public_key=public_key_b64u(subject),
            epoch=1,
            not_before=not_before,
            not_after=not_after,
            allowed_tools=["ledger_balance"],
            allowed_scopes=["ledger.read"],
            role=ROLE_CALLER,
            cert_id="async-cert",
            include_alg=True,
        )

    cert = asyncio.run(issue())
    assert cert["alg"] == "EdDSA"
    assert cert["issuer_key_id"] == "kms-1"
    anchor = TrustAnchor("caar-root", key.public_key(), epoch=1, key_id="kms-1")
    assert verify_capcert(cert, anchor, NOW)["cert_id"] == "async-cert"


def test_es256_include_alg_false_is_rejected() -> None:
    with pytest.raises(Malformed, match="must include alg"):
        _issue(ES256Signer(), generate_private_key(), include_alg=False)


def test_signer_key_id_must_be_non_empty() -> None:
    with pytest.raises(Malformed):
        Ed25519Signer(generate_private_key(), key_id="")
    with pytest.raises(Malformed):
        _issue(Ed25519Signer(generate_private_key()), generate_private_key(), issuer_key_id="")
