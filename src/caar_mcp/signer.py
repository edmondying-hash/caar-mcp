"""Signer interface.

``Signer.sign`` returns raw signature bytes (64-byte Ed25519, ES256 as
64-byte JOSE ``r || s`` or DER, or the exact FIPS 204 / FIPS 205 / composite
length for the post-quantum algorithms in ``caar_mcp.pq``). The wire encoding is unpadded base64url and,
for ES256, low-S. An in-process signer is the default. A KMS, HSM, or other
remote signer implements the same methods and keeps the private key elsewhere.

Sync call sites accept a ``Signer`` or a ``cryptography`` private key. Async
call sites accept the same objects. A signer whose ``sign`` (or ``sign_async``)
returns an awaitable must be used through the async API.
"""

from __future__ import annotations

from collections.abc import Awaitable
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from caar_mcp.errors import Malformed, UnsupportedAlg
from caar_mcp.keys import (
    ALG_EDDSA,
    ALG_ES256,
    SUPPORTED_ALGS,
    PrivateKey,
    PublicKey,
    es256_sign,
)
from caar_mcp.pq import (
    ALG_MLDSA65,
    ALG_MLDSA65_ED25519,
    ALG_SLHDSA_SHA2_128S,
    MLDSA65Ed25519PrivateKey,
    MLDSA65Ed25519PublicKey,
    SLHDSAPrivateKey,
    SLHDSAPublicKey,
)

_PRIVATE_KEY_TYPES = (
    Ed25519PrivateKey,
    ec.EllipticCurvePrivateKey,
    mldsa.MLDSA65PrivateKey,
    MLDSA65Ed25519PrivateKey,
    SLHDSAPrivateKey,
)


class Signer(Protocol):
    """Something that can sign bytes. The private key need not be in this process.

    ``alg`` is one of ``SUPPORTED_ALGS``: ``EdDSA`` (default), ``ES256``,
    ``ML-DSA-65``, ``ML-DSA-65-Ed25519``, ``SLH-DSA-SHA2-128s`` or
    ``SLH-DSA-SHA2-128f``. ``key_id`` is optional. ``sign`` is async
    and returns raw signature bytes.
    """

    alg: str
    key_id: str | None

    def public_key(self) -> PublicKey:
        """Public key that verifies signatures from ``sign``."""

    def sign(self, payload: bytes) -> Awaitable[bytes]:
        """Raw signature. In-process signers also provide ``sign_sync``."""


def is_signer(value: object) -> bool:
    if isinstance(value, _PRIVATE_KEY_TYPES):
        return False
    return (
        isinstance(getattr(value, "alg", None), str)
        and callable(getattr(value, "sign", None))
        and callable(getattr(value, "public_key", None))
    )


class Ed25519Signer:
    """In-process Ed25519 signer. This is the default, current behavior."""

    alg = ALG_EDDSA

    def __init__(self, private_key: Ed25519PrivateKey | None = None, *, key_id: str | None = None) -> None:
        if private_key is None:
            private_key = Ed25519PrivateKey.generate()
        if not isinstance(private_key, Ed25519PrivateKey):
            raise Malformed("Ed25519Signer requires an Ed25519 private key")
        _check_key_id(key_id)
        self._private_key = private_key
        self.key_id = key_id

    def public_key(self) -> Ed25519PublicKey:
        return self._private_key.public_key()

    def sign_sync(self, payload: bytes) -> bytes:
        if not isinstance(payload, (bytes, bytearray)):
            raise Malformed("payload must be bytes")
        return self._private_key.sign(bytes(payload))

    async def sign(self, payload: bytes) -> bytes:
        return self.sign_sync(payload)


class ES256Signer:
    """In-process ECDSA P-256 signer. Signatures are low-S JOSE ``r || s``."""

    alg = ALG_ES256

    def __init__(
        self,
        private_key: ec.EllipticCurvePrivateKey | None = None,
        *,
        key_id: str | None = None,
    ) -> None:
        if private_key is None:
            private_key = ec.generate_private_key(ec.SECP256R1())
        if not isinstance(private_key, ec.EllipticCurvePrivateKey) or private_key.curve.name != "secp256r1":
            raise Malformed("ES256Signer requires a P-256 private key")
        _check_key_id(key_id)
        self._private_key = private_key
        self.key_id = key_id

    def public_key(self) -> ec.EllipticCurvePublicKey:
        return self._private_key.public_key()

    def sign_sync(self, payload: bytes) -> bytes:
        if not isinstance(payload, (bytes, bytearray)):
            raise Malformed("payload must be bytes")
        return es256_sign(self._private_key, bytes(payload))

    async def sign(self, payload: bytes) -> bytes:
        return self.sign_sync(payload)


class MLDSA65Signer:
    """In-process ML-DSA-65 signer (FIPS 204, pure, empty context, hedged).

    Uses ``cryptography`` (>= 48, OpenSSL 3.5+ wheels). No extra dependency.
    """

    alg = ALG_MLDSA65

    def __init__(self, private_key: mldsa.MLDSA65PrivateKey | None = None, *, key_id: str | None = None) -> None:
        if private_key is None:
            private_key = mldsa.MLDSA65PrivateKey.generate()
        if not isinstance(private_key, mldsa.MLDSA65PrivateKey):
            raise Malformed("MLDSA65Signer requires an ML-DSA-65 private key")
        _check_key_id(key_id)
        self._private_key = private_key
        self.key_id = key_id

    def public_key(self) -> mldsa.MLDSA65PublicKey:
        return self._private_key.public_key()

    def sign_sync(self, payload: bytes) -> bytes:
        if not isinstance(payload, (bytes, bytearray)):
            raise Malformed("payload must be bytes")
        return self._private_key.sign(bytes(payload))

    async def sign(self, payload: bytes) -> bytes:
        return self.sign_sync(payload)


class MLDSA65Ed25519Signer:
    """In-process composite ML-DSA-65 + Ed25519 signer. Both signatures are emitted."""

    alg = ALG_MLDSA65_ED25519

    def __init__(self, private_key: MLDSA65Ed25519PrivateKey | None = None, *, key_id: str | None = None) -> None:
        if private_key is None:
            private_key = MLDSA65Ed25519PrivateKey.generate()
        if not isinstance(private_key, MLDSA65Ed25519PrivateKey):
            raise Malformed("MLDSA65Ed25519Signer requires a composite ML-DSA-65-Ed25519 private key")
        _check_key_id(key_id)
        self._private_key = private_key
        self.key_id = key_id

    def public_key(self) -> MLDSA65Ed25519PublicKey:
        return self._private_key.public_key()

    def sign_sync(self, payload: bytes) -> bytes:
        if not isinstance(payload, (bytes, bytearray)):
            raise Malformed("payload must be bytes")
        return self._private_key.sign(bytes(payload))

    async def sign(self, payload: bytes) -> bytes:
        return self.sign_sync(payload)


class SLHDSASigner:
    """In-process SLH-DSA signer. Needs the optional ``slh-dsa`` extra."""

    def __init__(
        self,
        private_key: SLHDSAPrivateKey | None = None,
        *,
        alg: str = ALG_SLHDSA_SHA2_128S,
        key_id: str | None = None,
    ) -> None:
        if private_key is None:
            private_key = SLHDSAPrivateKey.generate(alg)
        if not isinstance(private_key, SLHDSAPrivateKey):
            raise Malformed("SLHDSASigner requires an SLH-DSA private key")
        _check_key_id(key_id)
        self._private_key = private_key
        self.alg = private_key.alg
        self.key_id = key_id

    def public_key(self) -> SLHDSAPublicKey:
        return self._private_key.public_key()

    def sign_sync(self, payload: bytes) -> bytes:
        if not isinstance(payload, (bytes, bytearray)):
            raise Malformed("payload must be bytes")
        return self._private_key.sign(bytes(payload))

    async def sign(self, payload: bytes) -> bytes:
        return self.sign_sync(payload)


_IN_PROCESS = (Ed25519Signer, ES256Signer, MLDSA65Signer, MLDSA65Ed25519Signer, SLHDSASigner)


def as_signer(value: object) -> Signer:
    """Wrap a private key in the in-process signer. A ``Signer`` is returned as-is."""
    if isinstance(value, _IN_PROCESS):
        return value
    if isinstance(value, Ed25519PrivateKey):
        return Ed25519Signer(value)
    if isinstance(value, ec.EllipticCurvePrivateKey):
        if value.curve.name != "secp256r1":
            raise Malformed("ES256 private key must be P-256")
        return ES256Signer(value)
    if isinstance(value, mldsa.MLDSA65PrivateKey):
        return MLDSA65Signer(value)
    if isinstance(value, MLDSA65Ed25519PrivateKey):
        return MLDSA65Ed25519Signer(value)
    if isinstance(value, SLHDSAPrivateKey):
        return SLHDSASigner(value)
    if is_signer(value):
        algorithm = value.alg
        if algorithm not in SUPPORTED_ALGS:
            raise UnsupportedAlg(f"unsupported alg {algorithm!r}")
        _check_key_id(getattr(value, "key_id", None))
        return value  # type: ignore[return-value]
    raise Malformed("signing key must be a Signer, an Ed25519 private key, or a P-256 private key")


def signature_claims(
    signer: Signer,
    *,
    include_alg: bool | None = None,
    key_id: str | None = None,
    key_id_field: str | None = None,
) -> dict[str, str]:
    """Optional ``alg`` and key-id fields for a signed document.

    ES256 always includes ``alg``. EdDSA omits it unless ``include_alg`` is
    true, so existing documents stay byte-compatible. ``key_id`` overrides
    ``signer.key_id``. Absent means the field is left out. A key id is a hint,
    not a verification key.
    """
    algorithm = signer.alg
    if algorithm not in SUPPORTED_ALGS:
        raise UnsupportedAlg(f"unsupported alg {algorithm!r}")
    if include_alg is not None and not isinstance(include_alg, bool):
        raise Malformed("include_alg must be a boolean")
    fields: dict[str, str] = {}
    if algorithm != ALG_EDDSA:
        if include_alg is False:
            raise Malformed(f"{algorithm} signatures must include alg")
        fields["alg"] = algorithm
    elif include_alg:
        fields["alg"] = ALG_EDDSA
    if key_id_field is None:
        resolved = None
    else:
        resolved = signer.key_id if key_id is None else key_id
    if resolved is not None:
        if not isinstance(resolved, str) or not resolved:
            raise Malformed("key id must be a non-empty string")
        if not key_id_field:
            raise Malformed("key id field is required when a key id is set")
        fields[key_id_field] = resolved
    return fields


def _check_key_id(key_id: object) -> None:
    if key_id is None:
        return
    if not isinstance(key_id, str) or not key_id:
        raise Malformed("signer key_id must be a non-empty string")


SigningKey = PrivateKey | Signer
