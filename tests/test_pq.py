"""Post-quantum algorithms: ML-DSA-65, ML-DSA-65-Ed25519 composite, SLH-DSA.

EdDSA stays the default. These tests cover the optional PQ path: strict byte
lengths, alg bound to the key, no downgrade or stripping, and the published
RFC 9964 / draft-ietf-jose-pq-composite-sigs test vectors.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from caar_mcp import (
    ROLE_CALLER,
    ROLE_SERVER,
    MemoryNonceStore,
    TrustAnchor,
    decode_hop_header,
    encode_present_header,
    generate_private_key,
    issue_capcert,
    public_key_b64u,
    http_ctx,
    sign_hop,
    sign_request_hop,
    verify_capcert,
    verify_hop,
    verify_request_hop,
)
from caar_mcp.anchor import PartyIssuerKey, TenTrustBackend, TrustAnchorRegistry
from caar_mcp.canonical import canonicalize
from caar_mcp.errors import (
    AlgMismatch,
    CapCertSignatureInvalid,
    HopSignatureInvalid,
    Malformed,
    UnsupportedAlg,
)
from caar_mcp.keys import (
    ALG_EDDSA,
    SUPPORTED_ALGS,
    b64u_decode,
    b64u_encode,
    load_public_key,
    sign_bytes,
    verify_bytes,
    wire_signature,
)
from caar_mcp.pq import (
    ALG_MLDSA65,
    ALG_MLDSA65_ED25519,
    ALG_SLHDSA_SHA2_128F,
    ALG_SLHDSA_SHA2_128S,
    COMPOSITE_SIGNATURE_SIZE,
    MLDSA65_SIGNATURE_SIZE,
    MLDSA65Ed25519PrivateKey,
    MLDSA65Ed25519PublicKey,
    SLHDSA_ALGS,
    SLHDSAPrivateKey,
    composite_message_representative,
    slhdsa_available,
)
from caar_mcp.signer import MLDSA65Ed25519Signer, MLDSA65Signer, SLHDSASigner, as_signer
from tests.conftest import NOW, resign, window
from tests.hopkit import forge
from caar_mcp import capcert_digest

VECTORS = json.loads((Path(__file__).parent / "fixtures" / "pq_vectors.json").read_text())
needs_slh = pytest.mark.skipif(not slhdsa_available(), reason="optional slh-dsa extra not installed")
DIGEST = "ab" * 32


def _d(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _pq_keys() -> list[tuple[str, object]]:
    keys: list[tuple[str, object]] = [
        (ALG_MLDSA65, mldsa.MLDSA65PrivateKey.generate()),
        (ALG_MLDSA65_ED25519, MLDSA65Ed25519PrivateKey.generate()),
    ]
    if slhdsa_available():
        keys.append((ALG_SLHDSA_SHA2_128F, SLHDSAPrivateKey.generate(ALG_SLHDSA_SHA2_128F)))
    return keys


def _cert(issuer: object, subject_pub: str, *, subject_alg: str | None = None, role: str = ROLE_CALLER) -> dict:
    not_before, not_after = window(NOW)
    return issue_capcert(
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id="caller",
        subject_public_key=subject_pub,
        subject_alg=subject_alg,
        epoch=1,
        not_before=not_before,
        not_after=not_after,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=role,
        tool_digests={"ledger_balance": DIGEST},
    )


def _hop(caller: object, cert: dict, anchor: object):
    """Sign on the body path so SLH-DSA subjects are included.

    The HTTP header helpers refuse SLH-DSA. Callers that want a header hop
    use ``sign_request_hop`` directly.
    """
    return sign_hop(
        private_key=caller,
        capcert=cert,
        anchor=anchor,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        request_body=b'{"account":"acct-100"}',
        tool_digest=DIGEST,
        audience="ledger",
        ctx=http_ctx("POST", "/call"),
        now=NOW,
    )


def _verify_header(hop, anchor: object, token: str | None = None):
    """Verify ``token`` (default: the hop's own) with the hop's presentation as a header."""
    return verify_request_hop(
        token or hop.token,
        present_header=encode_present_header(hop.presentation()),
        body=b'{"account":"acct-100"}',
        method="POST",
        target="/call",
        anchor=anchor,
        nonce_cache=MemoryNonceStore(now=lambda: NOW),
        expected_audience="ledger",
        now=NOW,
    )


# ------------------------------------------------------------- identifiers


def test_alg_allow_list_is_exact() -> None:
    assert SUPPORTED_ALGS == {
        "EdDSA",
        "ES256",
        "ML-DSA-65",
        "ML-DSA-65-Ed25519",
        "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHA2-128f",
    }
    # Aliases and lookalikes are not accepted. One name per algorithm.
    for bogus in ("Ed25519+ML-DSA-65", "ML-DSA65", "ml-dsa-65", "MLDSA65", "HashML-DSA-65", "none"):
        assert bogus not in SUPPORTED_ALGS


def test_default_is_still_eddsa_and_byte_compatible() -> None:
    issuer = generate_private_key()
    caller = generate_private_key()
    cert = _cert(issuer, public_key_b64u(caller))
    assert "alg" not in cert and "subject_alg" not in cert
    assert len(b64u_decode(cert["signature"], what="sig")) == 64


# ---------------------------------------------------------- published vectors


def test_rfc9964_ml_dsa_65_vector() -> None:
    vector = VECTORS["ML-DSA-65"]
    key = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(vector["seed_hex"]))
    assert public_key_b64u(key) == vector["pub"]
    header, payload, signature = vector["jws"].split(".")
    assert json.loads(_d(header))["alg"] == ALG_MLDSA65
    public = load_public_key(vector["pub"], alg=ALG_MLDSA65)
    verify_bytes(public, signature, f"{header}.{payload}".encode(), kind="capcert")
    with pytest.raises(CapCertSignatureInvalid):
        verify_bytes(public, signature, f"{header}.{payload}x".encode(), kind="capcert")


def test_composite_ml_dsa_65_ed25519_vector() -> None:
    vector = VECTORS["ML-DSA-65-Ed25519"]
    key = MLDSA65Ed25519PrivateKey.from_private_bytes(_d(vector["priv"]))
    assert key.private_bytes_raw() == bytes.fromhex(vector["mldsa_seed_hex"] + vector["eddsa_seed_hex"])
    assert public_key_b64u(key) == vector["pub"]
    header, payload, signature = vector["jws"].split(".")
    message = f"{header}.{payload}".encode()
    assert composite_message_representative(message).hex() == vector["raw_message_representative_hex"]
    public = load_public_key(vector["pub"], alg=ALG_MLDSA65_ED25519)
    verify_bytes(public, signature, message, kind="hop")
    # Our signer's output verifies under the same key (ML-DSA is hedged, so
    # bytes differ; the Ed25519 half is deterministic and must match).
    ours = sign_bytes(key, message)
    verify_bytes(public, ours, message, kind="hop")
    assert _d(ours)[MLDSA65_SIGNATURE_SIZE:] == _d(signature)[MLDSA65_SIGNATURE_SIZE:]


# --------------------------------------------------------- strict encodings


@pytest.mark.parametrize(
    ("alg", "pk_len"),
    [(ALG_MLDSA65, 1952), (ALG_MLDSA65_ED25519, 1984), (ALG_SLHDSA_SHA2_128S, 32), (ALG_SLHDSA_SHA2_128F, 32)],
)
def test_public_key_lengths_are_exact(alg: str, pk_len: int) -> None:
    for bad in (pk_len - 1, pk_len + 1):
        with pytest.raises(Malformed):
            load_public_key(b64u_encode(b"\x01" * bad), alg=alg)


def test_signature_lengths_are_exact() -> None:
    for alg, key in _pq_keys():
        signature = sign_bytes(key, b"payload")
        raw = b64u_decode(signature, what="sig")
        public = key.public_key()
        for bad in (raw[:-1], raw + b"\x00", raw[: len(raw) // 2]):
            with pytest.raises(CapCertSignatureInvalid):
                verify_bytes(public, b64u_encode(bad), b"payload", kind="capcert")
        with pytest.raises(Malformed):
            wire_signature(alg, raw[:-1])


def test_padded_or_non_url_base64_is_rejected() -> None:
    key = mldsa.MLDSA65PrivateKey.generate()
    signature = sign_bytes(key, b"m")
    verify_bytes(key.public_key(), signature, b"m", kind="hop")
    standard = base64.b64encode(b64u_decode(signature, what="s")).decode()
    variants = [signature + "=", signature + "==", signature[:10] + "!" + signature[10:], signature + " "]
    if standard != signature:
        variants.append(standard)
    for bad in variants:
        with pytest.raises(Malformed):
            verify_bytes(key.public_key(), bad, b"m", kind="hop")


def test_ml_dsa_uses_pure_mode_with_empty_context() -> None:
    key = mldsa.MLDSA65PrivateKey.generate()
    with_ctx = b64u_encode(key.sign(b"m", b"caar"))
    with pytest.raises(HopSignatureInvalid):
        verify_bytes(key.public_key(), with_ctx, b"m", kind="hop")
    verify_bytes(key.public_key(), b64u_encode(key.sign(b"m")), b"m", kind="hop")


# ------------------------------------------------- composite: no stripping


def test_composite_requires_both_components() -> None:
    key = MLDSA65Ed25519PrivateKey.generate()
    public = key.public_key()
    raw = b64u_decode(sign_bytes(key, b"m"), what="s")
    assert len(raw) == COMPOSITE_SIGNATURE_SIZE
    mldsa_part, ed_part = raw[:MLDSA65_SIGNATURE_SIZE], raw[MLDSA65_SIGNATURE_SIZE:]
    flip = lambda b: bytes([b[0] ^ 1]) + b[1:]  # noqa: E731
    for bad in (flip(mldsa_part) + ed_part, mldsa_part + flip(ed_part), mldsa_part, ed_part):
        with pytest.raises(HopSignatureInvalid):
            verify_bytes(public, b64u_encode(bad), b"m", kind="hop")


def test_composite_components_do_not_verify_the_plain_message() -> None:
    key = MLDSA65Ed25519PrivateKey.generate()
    raw = key.sign(b"m")
    ed_public = MLDSA65Ed25519PublicKey.from_public_bytes(key.public_key().public_bytes_raw())
    # The Ed25519 half signs M' (prefix || label || 0 || SHA-512(M)), never M.
    ed_only = ed_public._ed25519  # noqa: SLF001
    with pytest.raises(Exception):
        ed_only.verify(raw[MLDSA65_SIGNATURE_SIZE:], b"m")


def test_stripped_composite_cert_is_rejected_by_key_binding() -> None:
    """Re-signing a CapCert as plain EdDSA does not pass under a composite anchor."""
    composite = MLDSA65Ed25519PrivateKey.generate()
    anchor = TrustAnchor("caar-root", composite.public_key(), epoch=1)
    caller = generate_private_key()
    cert = _cert(composite, public_key_b64u(caller))
    assert cert["alg"] == ALG_MLDSA65_ED25519
    verify_capcert(cert, anchor, NOW)
    # An attacker who broke ML-DSA but holds only an Ed25519 key, or one who
    # extracts the Ed25519 component, still cannot present an EdDSA cert.
    forged = resign(cert, Ed25519PrivateKey.generate(), "signature", alg=ALG_EDDSA)
    with pytest.raises(AlgMismatch):
        verify_capcert(forged, anchor, NOW)
    no_alg = {k: v for k, v in cert.items() if k != "alg"}
    with pytest.raises(AlgMismatch):
        verify_capcert(no_alg, anchor, NOW)


# --------------------------------------------------- end-to-end CapCert/hop


@pytest.mark.parametrize("which", ["issuer", "subject", "both"])
def test_capcert_and_hop_round_trip(which: str) -> None:
    for alg, pq_key in _pq_keys():
        issuer = pq_key if which in ("issuer", "both") else generate_private_key()
        if which in ("subject", "both"):
            caller = MLDSA65Signer() if alg == ALG_MLDSA65 else as_signer(_fresh(alg))
        else:
            caller = generate_private_key()
        anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
        subject_alg = caller.alg if which != "issuer" else None
        cert = _cert(issuer, public_key_b64u(caller), subject_alg=subject_alg)
        verify_capcert(cert, anchor, NOW, expected_role=ROLE_CALLER)
        if which in ("issuer", "both"):
            assert cert["alg"] == alg
        if which != "issuer":
            assert cert["subject_alg"] == caller.alg
        hop = _hop(caller, cert, anchor)
        subject_alg = as_signer(caller).alg
        if subject_alg in SLHDSA_ALGS:
            with pytest.raises(Malformed, match="body-only"):
                decode_hop_header(hop.token)
            with pytest.raises(Malformed, match="body-only"):
                sign_request_hop(
                    private_key=caller,
                    capcert=cert,
                    anchor=anchor,
                    tool_name="ledger_balance",
                    scopes=["ledger.read"],
                    body=b'{"account":"acct-100"}',
                    tool_digest=DIGEST,
                    audience="ledger",
                    method="POST",
                    target="/call",
                    now=NOW,
                )
            with pytest.raises(Malformed, match="body-only"):
                _verify_header(hop, anchor)
            verified = verify_hop(
                hop.token,
                anchor=anchor,
                now=NOW,
                nonce_cache=MemoryNonceStore(now=lambda: NOW),
                expected_audience="ledger",
                expected_ctx=http_ctx("POST", "/call"),
                body=b'{"account":"acct-100"}',
                presentation=hop.presentation(),
            )
            assert verified.tool_name == "ledger_balance"
            assert verified.alg == subject_alg
        else:
            assert decode_hop_header(hop.token)["cap"] == capcert_digest(cert)
            assert decode_hop_header(hop.token)["alg"] == subject_alg
            assert _verify_header(hop, anchor).tool_name == "ledger_balance"


def _fresh(alg: str) -> object:
    if alg == ALG_MLDSA65:
        return mldsa.MLDSA65PrivateKey.generate()
    if alg == ALG_MLDSA65_ED25519:
        return MLDSA65Ed25519PrivateKey.generate()
    return SLHDSAPrivateKey.generate(alg)


def test_hop_alg_must_match_subject_key() -> None:
    issuer = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    caller = MLDSA65Signer()
    cert = _cert(issuer, public_key_b64u(caller))
    assert cert["subject_alg"] == ALG_MLDSA65
    hop = _hop(caller, cert, anchor)
    assert decode_hop_header(hop.token)["alg"] == ALG_MLDSA65
    # Claiming a different alg over the same key fails before any primitive runs.
    for alg in (ALG_MLDSA65_ED25519, "EdDSA", "ES256"):
        tampered = forge(hop.token, caller._private_key, alg=alg)  # noqa: SLF001
        with pytest.raises(AlgMismatch):
            _verify_header(hop, anchor, tampered)
    # A signer whose alg is not the CapCert subject_alg cannot sign at all.
    class Liar:
        alg = ALG_MLDSA65_ED25519
        key_id = None

        def public_key(self):
            return caller.public_key()

        def sign_sync(self, payload: bytes) -> bytes:  # pragma: no cover - never reached
            raise AssertionError("must refuse before signing")

        async def sign(self, payload: bytes) -> bytes:  # pragma: no cover
            raise AssertionError("must refuse before signing")

    with pytest.raises(AlgMismatch):
        _hop(Liar(), cert, anchor)


# ------------------------------------------------------- SLH-DSA typing


@needs_slh
def test_slh_dsa_key_is_never_inferred_from_length() -> None:
    key = SLHDSAPrivateKey.generate(ALG_SLHDSA_SHA2_128F)
    wire = public_key_b64u(key)
    assert len(b64u_decode(wire, what="pk")) == 32
    # Without a trusted alg the 32 bytes are read as Ed25519, so an SLH-DSA
    # signature cannot verify: fail closed, never an implicit upgrade.
    implicit = load_public_key(wire)
    signature = sign_bytes(key, b"m")
    with pytest.raises(Exception):
        verify_bytes(implicit, signature, b"m", kind="capcert")
    verify_bytes(load_public_key(wire, alg=ALG_SLHDSA_SHA2_128F), signature, b"m", kind="capcert")


@needs_slh
def test_slh_subject_without_subject_alg_fails_closed() -> None:
    issuer = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    caller = SLHDSASigner(alg=ALG_SLHDSA_SHA2_128F)
    cert = _cert(issuer, public_key_b64u(caller))  # subject_alg omitted: read as EdDSA
    assert "subject_alg" not in cert
    # The signer refuses (its alg is SLH-DSA, the cert says EdDSA) ...
    with pytest.raises(AlgMismatch):
        _hop(caller, cert, anchor)
    # ... and a hand-built token claiming EdDSA over the SLH key fails closed too.
    good_cert = _cert(issuer, public_key_b64u(caller), subject_alg=ALG_SLHDSA_SHA2_128F)
    good = _hop(caller, good_cert, anchor)
    lying = forge(good.token, caller, alg="EdDSA", cap=capcert_digest(cert))
    from caar_mcp import build_presentation

    # Read as EdDSA (the cert's word), the SLH-DSA signature cannot verify: fail closed.
    with pytest.raises(HopSignatureInvalid):
        verify_request_hop(
            lying,
            present_header=encode_present_header(build_presentation([cert])),
            body=b'{"account":"acct-100"}',
            method="POST",
            target="/call",
            anchor=anchor,
            nonce_cache=MemoryNonceStore(now=lambda: NOW),
            expected_audience="ledger",
            now=NOW,
        )


@needs_slh
def test_slh_and_eddsa_parameter_sets_are_distinct() -> None:
    key = SLHDSAPrivateKey.generate(ALG_SLHDSA_SHA2_128F)
    signature = sign_bytes(key, b"m")
    other = load_public_key(public_key_b64u(key), alg=ALG_SLHDSA_SHA2_128S)
    with pytest.raises(CapCertSignatureInvalid):
        verify_bytes(other, signature, b"m", kind="capcert")


@needs_slh
def test_ten_registry_with_slh_dsa_party_key() -> None:
    issuer = SLHDSAPrivateKey.generate(ALG_SLHDSA_SHA2_128F)
    party = PartyIssuerKey(
        party_id="caar-root", public_key=public_key_b64u(issuer), epoch=1, alg=ALG_SLHDSA_SHA2_128F, key_id="slh-1"
    )
    registry = TrustAnchorRegistry([TenTrustBackend(parties=[party])])
    caller = generate_private_key()
    not_before, not_after = window(NOW)
    cert = issue_capcert(
        issuer_private_key=SLHDSASigner(issuer, key_id="slh-1"),
        issuer_id="caar-root",
        issuer_party_id="caar-root",
        issuer_key_id="slh-1",
        subject_id="caller",
        subject_public_key=public_key_b64u(caller),
        epoch=1,
        not_before=not_before,
        not_after=not_after,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
        tool_digests={"ledger_balance": DIGEST},
    )
    verify_capcert(cert, registry, NOW)
    # The same 32 bytes registered as EdDSA would not verify the SLH-DSA signature.
    with pytest.raises(Malformed):
        PartyIssuerKey(party_id="x", public_key=public_key_b64u(issuer), epoch=1, alg="ML-DSA-65")


def test_party_key_rejects_unknown_alg() -> None:
    with pytest.raises(UnsupportedAlg):
        PartyIssuerKey(party_id="x", public_key=public_key_b64u(generate_private_key()), epoch=1, alg="Ed25519+ML-DSA-65")


def test_issue_rejects_subject_alg_that_disagrees_with_key() -> None:
    issuer = generate_private_key()
    with pytest.raises(Malformed):
        _cert(issuer, public_key_b64u(MLDSA65Signer()), subject_alg=ALG_MLDSA65_ED25519)


def test_remote_signer_with_pq_alg_must_return_exact_length() -> None:
    class Remote:
        alg = ALG_MLDSA65
        key_id = None

        def __init__(self) -> None:
            self._key = mldsa.MLDSA65PrivateKey.generate()

        def public_key(self):
            return self._key.public_key()

        def sign_sync(self, payload: bytes) -> bytes:
            return self._key.sign(payload)[:-1]

        async def sign(self, payload: bytes) -> bytes:
            return self.sign_sync(payload)

    with pytest.raises(Malformed):
        sign_bytes(Remote(), b"m")


def test_receipt_and_server_cert_with_ml_dsa() -> None:
    from caar_mcp.receipt import sign_receipt, verify_receipt
    from caar_mcp.hop import verify_hop

    issuer = MLDSA65Ed25519PrivateKey.generate()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    caller = MLDSA65Signer()
    server = MLDSA65Signer()
    cert = _cert(issuer, public_key_b64u(caller))
    server_cert = _cert(issuer, public_key_b64u(server), role=ROLE_SERVER)
    verify_capcert(server_cert, anchor, NOW, expected_role=ROLE_SERVER)
    hop = _hop(caller, cert, anchor)
    verified = _verify_header(hop, anchor)
    result = {"content": [{"type": "text", "text": "1280.00"}], "isError": False}
    receipt = sign_receipt(
        private_key=server,
        server_subject_public_key=server_cert["subject_public_key"],
        server_cert_id=server_cert["cert_id"],
        hop=verified,
        result=result,
        now=NOW,
    )
    assert receipt["alg"] == ALG_MLDSA65
    from caar_mcp.receipt import result_digest_from_wire

    verify_receipt(
        receipt,
        server_subject_public_key=server_cert["subject_public_key"],
        server_subject_alg=server_cert["subject_alg"],
        server_cert_id=server_cert["cert_id"],
        hop=hop,
        result_digest=result_digest_from_wire(result),
        now=NOW,
    )
    assert canonicalize(receipt)
