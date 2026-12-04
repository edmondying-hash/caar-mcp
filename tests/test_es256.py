"""ES256 wire format, algorithm binding, and issuer key rotation."""

from __future__ import annotations

import copy

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from caar_mcp import (
    ROLE_CALLER,
    ROLE_SERVER,
    ES256Signer,
    Ed25519Signer,
    FunctionRegistry,
    MemoryNonceStore,
    TrustAnchor,
    TrustAnchorKey,
    generate_es256_private_key,
    generate_private_key,
    issue_capcert,
    issue_function_capcert,
    public_key_b64u,
    sign_hop,
    sign_receipt,
    verify_capcert,
    verify_hop,
    verify_receipt,
)
from caar_mcp.canonical import canonicalize
from caar_mcp.errors import (
    AlgMismatch,
    CapCertSignatureInvalid,
    HopSignatureInvalid,
    Malformed,
    UnknownKeyId,
    UnsupportedAlg,
)
from caar_mcp.functions import sign_tool_manifest, verify_tool_manifest
from caar_mcp.keys import P256_ORDER, b64u_decode, b64u_encode, load_public_key
from tests.conftest import NOW, resign, window
from tests.hopkit import claims_of
from caar_mcp import CTX_MCP

SCHEMA = {
    "type": "object",
    "properties": {"account": {"type": "string"}},
    "required": ["account"],
    "additionalProperties": False,
}


def ledger_balance(account: str) -> str:
    """Posted balance for a demo account."""
    return "1280.00" if account == "acct-100" else "0.00"


def _registry() -> FunctionRegistry:
    registry = FunctionRegistry()
    registry.register(
        ledger_balance,
        name="ledger_balance",
        description="Posted balance for a demo account.",
        parameters=SCHEMA,
        scopes=["ledger.read"],
    )
    return registry


def _window():
    return window(NOW)


def _anchor(key, *, key_id=None, keys=()):
    return TrustAnchor("caar-root", key.public_key(), epoch=1, key_id=key_id, keys=keys)


def _cert(issuer, subject, *, role=ROLE_CALLER, subject_id="caller", cert_id="cert-es", include_alg=None, issuer_key_id=None):
    not_before, not_after = _window()
    return issue_capcert(
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id=subject_id,
        subject_public_key=public_key_b64u(subject),
        epoch=1,
        not_before=not_before,
        not_after=not_after,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=role,
        cert_id=cert_id,
        include_alg=include_alg,
        issuer_key_id=issuer_key_id,
        tool_digests={"ledger_balance": "ab" * 32} if role == ROLE_CALLER else None,
    )


def test_public_key_is_uncompressed_p256_point() -> None:
    key = generate_es256_private_key()
    raw = b64u_decode(public_key_b64u(key), what="public key")
    assert len(raw) == 65 and raw[0] == 0x04
    loaded = load_public_key(public_key_b64u(key))
    assert loaded.public_numbers() == key.public_key().public_numbers()


def test_wrong_curve_compressed_and_off_curve_keys_are_rejected() -> None:
    p384 = ec.generate_private_key(ec.SECP384R1())
    point = p384.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    assert len(point) == 97
    with pytest.raises(Malformed):
        load_public_key(b64u_encode(point))
    with pytest.raises(Malformed):
        load_public_key(b64u_encode(b"\x02" + b"\x11" * 32))
    good = b64u_decode(public_key_b64u(generate_es256_private_key()), what="public key")
    flipped = bytearray(good)
    flipped[-1] ^= 0x01
    with pytest.raises(Malformed, match="not a point on P-256"):
        load_public_key(b64u_encode(bytes(flipped)))
    with pytest.raises(Malformed):
        TrustAnchor("caar-root", p384.public_key(), epoch=1)


def test_es256_capcert_hop_receipt_and_manifest_round_trip() -> None:
    issuer = ES256Signer(key_id="iss-1")
    server = ES256Signer(key_id="srv")
    caller = ES256Signer(key_id="cli")
    registry = _registry()
    not_before, not_after = _window()
    anchor = _anchor(issuer, key_id="iss-1")
    server_cert = issue_function_capcert(
        registry,
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id="ledger",
        subject_public_key=public_key_b64u(server),
        epoch=1,
        not_before=not_before,
        not_after=not_after,
        role=ROLE_SERVER,
        cert_id="server-es",
    )
    caller_cert = issue_function_capcert(
        registry,
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id="caller",
        subject_public_key=public_key_b64u(caller),
        epoch=1,
        not_before=not_before,
        not_after=not_after,
        role=ROLE_CALLER,
        cert_id="caller-es",
    )
    assert server_cert["alg"] == "ES256"
    assert server_cert["issuer_key_id"] == "iss-1"
    verify_capcert(server_cert, anchor, NOW, expected_role=ROLE_SERVER)
    hop = sign_hop(
        private_key=caller,
        capcert=caller_cert,
        anchor=anchor,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        arguments={"account": "acct-100"},
        tool_digest=caller_cert["tool_digests"]["ledger_balance"],
        audience="ledger",
        ctx=CTX_MCP,
        now=NOW,
    )
    assert claims_of(hop.token)["alg"] == "ES256"
    assert caller_cert["subject_alg"] == "ES256"
    verified = verify_hop(
        hop.token,
        presentation=hop.presentation(),
        expected_ctx=CTX_MCP,
        anchor=anchor,
        now=NOW,
        nonce_cache=MemoryNonceStore(now=lambda: NOW),
        arguments={"account": "acct-100"},
        expected_audience="ledger",
    )
    receipt = sign_receipt(
        private_key=server,
        server_subject_public_key=server_cert["subject_public_key"],
        server_cert_id=server_cert["cert_id"],
        hop=verified,
        result={"content": [{"type": "text", "text": "1280.00"}], "isError": False},
        now=NOW,
    )
    assert receipt["alg"] == "ES256"
    assert receipt["server_key_id"] == "srv"
    from caar_mcp.receipt import result_digest_from_wire

    verify_receipt(
        receipt,
        server_subject_public_key=server_cert["subject_public_key"],
        server_cert_id=server_cert["cert_id"],
        hop=hop,
        result_digest=result_digest_from_wire(
            {"content": [{"type": "text", "text": "1280.00"}], "isError": False}
        ),
        now=NOW,
    )
    manifest = sign_tool_manifest(
        private_key=server,
        capcert=server_cert,
        anchor=anchor,
        registry=registry,
        service_id="ledger",
        now=NOW,
    )
    assert manifest["alg"] == "ES256"
    verified_manifest = verify_tool_manifest(manifest, anchor=anchor, now=NOW)
    assert verified_manifest["tools"][0]["name"] == "ledger_balance"


def test_absent_alg_on_es256_and_alg_mismatch_and_none() -> None:
    issuer = generate_es256_private_key()
    anchor = _anchor(issuer)
    cert = _cert(issuer, generate_private_key())
    assert cert["alg"] == "ES256"
    stripped = resign(cert, issuer, "signature")
    del stripped["alg"]
    stripped = resign(stripped, issuer, "signature")
    with pytest.raises(AlgMismatch) as missing:
        verify_capcert(stripped, anchor, NOW)
    assert missing.value.code == "alg_mismatch"

    ed = generate_private_key()
    ed_anchor = _anchor(ed)
    ed_cert = _cert(ed, generate_private_key(), cert_id="ed")
    mismatched = resign(ed_cert, ed, "signature", alg="ES256")
    with pytest.raises(AlgMismatch) as mismatch:
        verify_capcert(mismatched, ed_anchor, NOW)
    assert mismatch.value.code == "alg_mismatch"

    none_alg = resign(ed_cert, ed, "signature", alg="none")
    with pytest.raises(UnsupportedAlg) as unsupported:
        verify_capcert(none_alg, ed_anchor, NOW)
    assert unsupported.value.code == "unsupported_alg"

    with pytest.raises(Malformed):
        verify_capcert(resign(ed_cert, ed, "signature", alg=1), ed_anchor, NOW)


def test_high_s_is_rejected_even_though_the_math_verifies() -> None:
    issuer = generate_es256_private_key()
    anchor = _anchor(issuer)
    cert = _cert(issuer, generate_private_key())
    raw = b64u_decode(cert["signature"], what="signature")
    r = int.from_bytes(raw[:32], "big")
    s = int.from_bytes(raw[32:], "big")
    high_s = P256_ORDER - s
    assert high_s > P256_ORDER // 2
    body = {key: value for key, value in cert.items() if key != "signature"}
    payload = canonicalize(body)
    issuer.public_key().verify(encode_dss_signature(r, high_s), payload, ec.ECDSA(hashes.SHA256()))
    forged = dict(cert)
    forged["signature"] = b64u_encode(r.to_bytes(32, "big") + high_s.to_bytes(32, "big"))
    with pytest.raises(CapCertSignatureInvalid) as raised:
        verify_capcert(forged, anchor, NOW)
    assert raised.value.code == "capcert_signature_invalid"


def test_tampered_es256_signature_and_body_fail() -> None:
    issuer = generate_es256_private_key()
    anchor = _anchor(issuer)
    cert = _cert(issuer, generate_private_key())
    flipped = bytearray(b64u_decode(cert["signature"], what="signature"))
    flipped[0] ^= 0x01
    bad = dict(cert)
    bad["signature"] = b64u_encode(bytes(flipped))
    with pytest.raises(CapCertSignatureInvalid):
        verify_capcert(bad, anchor, NOW)
    tampered = copy.deepcopy(cert)
    tampered["subject_id"] = "other"
    with pytest.raises(CapCertSignatureInvalid):
        verify_capcert(tampered, anchor, NOW)


def test_issuer_key_id_selects_one_key_and_is_not_trusted_alone() -> None:
    primary = generate_private_key()
    rotated = generate_private_key()
    attacker = generate_private_key()
    anchor = TrustAnchor(
        "caar-root",
        primary.public_key(),
        epoch=1,
        key_id="primary",
        keys=(TrustAnchorKey(rotated.public_key(), "rotated"),),
    )
    current = _cert(Ed25519Signer(primary, key_id="primary"), generate_private_key(), cert_id="current", include_alg=True)
    nxt = _cert(Ed25519Signer(rotated, key_id="rotated"), generate_private_key(), cert_id="next", include_alg=True)
    assert verify_capcert(current, anchor, NOW)["cert_id"] == "current"
    assert verify_capcert(nxt, anchor, NOW)["cert_id"] == "next"

    omitted = _cert(primary, generate_private_key(), cert_id="omit")
    assert "issuer_key_id" not in omitted
    assert verify_capcert(omitted, anchor, NOW)["cert_id"] == "omit"
    signed_by_rotated = _cert(rotated, generate_private_key(), cert_id="no-hint")
    with pytest.raises(CapCertSignatureInvalid):
        verify_capcert(signed_by_rotated, anchor, NOW)

    unknown = _cert(primary, generate_private_key(), cert_id="missing", issuer_key_id="attacker-key")
    with pytest.raises(UnknownKeyId) as raised:
        verify_capcert(unknown, anchor, NOW)
    assert raised.value.code == "unknown_key_id"

    claimed = _cert(attacker, generate_private_key(), cert_id="claimed", issuer_key_id="primary")
    with pytest.raises(CapCertSignatureInvalid):
        verify_capcert(claimed, anchor, NOW)

    with pytest.raises(Malformed, match="unique"):
        TrustAnchor(
            "caar-root",
            primary.public_key(),
            epoch=1,
            key_id="primary",
            keys=(TrustAnchorKey(rotated.public_key(), "primary"),),
        )


def test_receipt_server_key_id_is_a_hint_and_high_s_hop_fails() -> None:
    issuer = generate_private_key()
    subject = generate_es256_private_key()
    anchor = _anchor(issuer)
    cert = _cert(issuer, subject, cert_id="caller-es")
    digest = "ab" * 32
    hop = sign_hop(
        private_key=subject,
        capcert=cert,
        anchor=anchor,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        arguments={"account": "acct-100"},
        tool_digest=digest,
        audience="ledger",
        ctx=CTX_MCP,
        now=NOW,
        nonce="a" * 22,
    )
    vkw = dict(
        anchor=anchor,
        now=NOW,
        nonce_cache=MemoryNonceStore(now=lambda: NOW),
        record_nonce=False,
        presentation=hop.presentation(),
        expected_audience="ledger",
        expected_ctx=CTX_MCP,
        arguments={"account": "acct-100"},
    )
    verified = verify_hop(hop.token, **vkw)
    from caar_mcp import sign_receipt

    receipt = sign_receipt(
        private_key=subject,
        server_subject_public_key=cert["subject_public_key"],
        server_cert_id=cert["cert_id"],
        hop=verified,
        result={"content": [], "isError": False},
        now=NOW,
        server_key_id="hint-only",
    )
    assert receipt["server_key_id"] == "hint-only"
    from caar_mcp.receipt import result_digest_from_wire, verify_receipt

    verify_receipt(
        receipt,
        server_subject_public_key=cert["subject_public_key"],
        server_cert_id=cert["cert_id"],
        hop=hop,
        result_digest=result_digest_from_wire({"content": [], "isError": False}),
        now=NOW,
    )
    broken = copy.deepcopy(receipt)
    broken["server_key_id"] = "changed"
    from caar_mcp.errors import ReceiptInvalid

    with pytest.raises(ReceiptInvalid):
        from caar_mcp.receipt import verify_receipt as _verify_receipt

        _verify_receipt(
            broken,
            server_subject_public_key=cert["subject_public_key"],
            server_cert_id=cert["cert_id"],
            hop=hop,
            result_digest=result_digest_from_wire({"content": [], "isError": False}),
            now=NOW,
        )
    head, sig = hop.token.split(".")
    raw = b64u_decode(sig, what="signature")
    r = int.from_bytes(raw[:32], "big")
    high_s = P256_ORDER - int.from_bytes(raw[32:], "big")
    malleable = f"{head}.{b64u_encode(r.to_bytes(32, 'big') + high_s.to_bytes(32, 'big'))}"
    with pytest.raises(HopSignatureInvalid):
        verify_hop(malleable, **vkw)


def test_eddsa_object_without_alg_still_verifies() -> None:
    issuer = generate_private_key()
    cert = _cert(issuer, generate_private_key(), cert_id="legacy")
    assert "alg" not in cert
    verify_capcert(cert, _anchor(issuer), NOW)
    explicit = resign(cert, issuer, "signature", alg="EdDSA")
    verify_capcert(explicit, _anchor(issuer), NOW)
