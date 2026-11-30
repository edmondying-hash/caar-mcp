"""Ed25519 and ES256 keys.

Public keys and signatures use unpadded base64url.

* **EdDSA** (Ed25519): raw 32-byte public key, raw 64-byte signature.
* **ES256** (ECDSA P-256 with SHA-256): SEC1 uncompressed point, 65 bytes
  ``0x04 || X || Y``, validated on-curve. Signatures are JOSE raw ``r || s``
  (32-byte big-endian integers). ``s`` must be low (``1 <= s <= n/2``).
  High-S, zero, or out-of-range components are rejected. Signers emit low-S.

Absent ``alg`` on a signed document means EdDSA. Verification takes the
algorithm from the trusted key and rejects a document whose ``alg`` disagrees.

Issuer private keys for anything other than tests and the demo are PKCS#8 PEMs
encrypted with ``CAAR_ISSUER_PASSPHRASE``. Verifiers load only the public PEM.
``generate_private_key`` keeps an unencrypted key in process memory; that path
is for tests and the demo, not for a server start.
"""

from __future__ import annotations

import base64
import hmac
import inspect
import os
from collections.abc import Mapping
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)

from caar_mcp.errors import (
    AlgMismatch,
    CapCertSignatureInvalid,
    HopSignatureInvalid,
    IssuerKeyError,
    Malformed,
    ManifestSignatureInvalid,
    ReceiptInvalid,
    UnsupportedAlg,
)

PASSPHRASE_ENV = "CAAR_ISSUER_PASSPHRASE"

ALG_EDDSA = "EdDSA"
ALG_ES256 = "ES256"
SUPPORTED_ALGS = frozenset({ALG_EDDSA, ALG_ES256})

# SEC 1 / FIPS 186-4 group order of P-256.
P256_ORDER = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
P256_HALF_ORDER = P256_ORDER // 2

PublicKey = Ed25519PublicKey | ec.EllipticCurvePublicKey
PrivateKey = Ed25519PrivateKey | ec.EllipticCurvePrivateKey


def generate_private_key() -> Ed25519PrivateKey:
    """Ephemeral Ed25519 key in process memory. Tests and the demo only.

    A production issuer loads ``load_issuer_private_key`` instead. This function
    does not write a file and does not take a passphrase.
    """
    return Ed25519PrivateKey.generate()


def generate_es256_private_key() -> ec.EllipticCurvePrivateKey:
    """Ephemeral P-256 key in process memory. Tests and the demo only."""
    return ec.generate_private_key(ec.SECP256R1())


def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(value: str, *, what: str) -> bytes:
    if not isinstance(value, str) or not value or any(ch.isspace() for ch in value):
        raise Malformed(f"{what} must be unpadded base64url")
    pad = "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(value + pad)
    except Exception as exc:
        raise Malformed(f"{what} is not base64url") from exc


def is_supported_public_key(key: object) -> bool:
    if isinstance(key, Ed25519PublicKey):
        return True
    return isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp256r1"


def algorithm_of_public_key(key: object) -> str:
    """Algorithm a verifier must use for this trusted key. Never taken from ``alg``."""
    if isinstance(key, Ed25519PublicKey):
        return ALG_EDDSA
    if isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp256r1":
        return ALG_ES256
    raise UnsupportedAlg("verification key algorithm is not supported")


def export_public_key(public: PublicKey) -> bytes:
    if isinstance(public, Ed25519PublicKey):
        return public.public_bytes(encoding=Encoding.Raw, format=PublicFormat.Raw)
    if isinstance(public, ec.EllipticCurvePublicKey) and public.curve.name == "secp256r1":
        point = public.public_bytes(encoding=Encoding.X962, format=PublicFormat.UncompressedPoint)
        if len(point) != 65 or point[0] != 0x04:
            raise Malformed("ES256 public key must be a 65-byte uncompressed P-256 point")
        return point
    raise Malformed("key must be an Ed25519 or P-256 public key")


def _as_public_key(key: object) -> PublicKey:
    if isinstance(key, (Ed25519PrivateKey, ec.EllipticCurvePrivateKey)):
        key = key.public_key()
    elif not isinstance(key, (Ed25519PublicKey, ec.EllipticCurvePublicKey)):
        getter = getattr(key, "public_key", None)
        if not callable(getter):
            raise Malformed("key must be an Ed25519 or P-256 key")
        key = getter()
        if isinstance(key, (Ed25519PrivateKey, ec.EllipticCurvePrivateKey)):
            key = key.public_key()
    if isinstance(key, Ed25519PublicKey):
        return key
    if isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp256r1":
        return key
    raise Malformed("key must be an Ed25519 or P-256 key")


def public_key_b64u(key: object) -> str:
    return b64u_encode(export_public_key(_as_public_key(key)))


def load_public_key(value: str) -> PublicKey:
    """Load a wire public key: 32-byte Ed25519 or 65-byte uncompressed P-256."""
    raw = b64u_decode(value, what="public key")
    if len(raw) == 32:
        return Ed25519PublicKey.from_public_bytes(raw)
    if len(raw) == 65 and raw[0] == 0x04:
        try:
            point = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
        except ValueError as exc:
            raise Malformed("ES256 public key is not a point on P-256") from exc
        return point
    raise Malformed(
        "public key must be a 32-byte Ed25519 key or a 65-byte uncompressed P-256 point"
    )


def same_public_key(left: str, right: str) -> bool:
    """Constant-time compare of two base64url public keys (Ed25519 or P-256)."""
    try:
        left_raw = b64u_decode(left, what="public key")
        right_raw = b64u_decode(right, what="public key")
    except Malformed:
        return False
    if len(left_raw) != len(right_raw):
        return False
    return hmac.compare_digest(left_raw, right_raw)


def same_digest(left: str, right: str) -> bool:
    if not isinstance(left, str) or not isinstance(right, str) or len(left) != len(right):
        return False
    return hmac.compare_digest(left.encode("ascii", "strict"), right.encode("ascii", "strict"))


def bind_subject_algorithm(document: Mapping[str, object]) -> str:
    """``subject_alg`` must match the subject public key. Absent means EdDSA."""
    subject = document.get("subject_public_key")
    if not isinstance(subject, str):
        raise Malformed("subject_public_key must be a non-empty string")
    key_alg = algorithm_of_public_key(load_public_key(subject))
    if "subject_alg" not in document:
        declared = ALG_EDDSA
    else:
        raw = document["subject_alg"]
        if not isinstance(raw, str):
            raise Malformed("subject_alg must be a string")
        if raw not in SUPPORTED_ALGS:
            raise UnsupportedAlg(f"unsupported alg {raw!r}")
        declared = raw
    if declared != key_alg:
        raise AlgMismatch(
            f"subject_alg {declared!r} does not match subject key algorithm {key_alg!r}"
        )
    return key_alg


def bind_algorithm(document: Mapping[str, object], public_key: object) -> str:
    """Derive the algorithm from ``public_key`` and reject a disagreeing ``alg``.

    Absent ``alg`` means EdDSA. ``none`` and any other value are ``unsupported_alg``.
    A supported value that does not match the key is ``alg_mismatch``. This runs
    before signature verification so the ``alg`` field cannot choose the primitive.
    """
    key_alg = algorithm_of_public_key(public_key)
    if "alg" not in document:
        declared = ALG_EDDSA
    else:
        raw = document["alg"]
        if not isinstance(raw, str):
            raise Malformed("alg must be a string")
        if raw not in SUPPORTED_ALGS:
            raise UnsupportedAlg(f"unsupported alg {raw!r}")
        declared = raw
    if declared != key_alg:
        raise AlgMismatch(f"alg {declared!r} does not match verification key algorithm {key_alg!r}")
    return key_alg


def canonical_es256_signature(raw: bytes) -> bytes:
    """Return 64-byte low-S ``r || s``. Accepts raw JOSE or DER at sign time."""
    if len(raw) == 64:
        r = int.from_bytes(raw[:32], "big")
        s = int.from_bytes(raw[32:], "big")
    else:
        try:
            r, s = decode_dss_signature(raw)
        except Exception as exc:
            raise Malformed("ES256 signature must be 64-byte raw r||s or DER") from exc
    if not (1 <= r < P256_ORDER and 1 <= s < P256_ORDER):
        raise Malformed("ES256 signature is not a valid P-256 signature")
    if s > P256_HALF_ORDER:
        s = P256_ORDER - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def es256_signature_is_canonical(raw: bytes) -> bool:
    if len(raw) != 64:
        return False
    r = int.from_bytes(raw[:32], "big")
    s = int.from_bytes(raw[32:], "big")
    return 1 <= r < P256_ORDER and 1 <= s <= P256_HALF_ORDER


def es256_sign(private_key: ec.EllipticCurvePrivateKey, payload: bytes) -> bytes:
    if private_key.curve.name != "secp256r1":
        raise Malformed("ES256 private key must be P-256")
    der = private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
    return canonical_es256_signature(der)


def wire_signature(algorithm: str, raw: bytes | bytearray) -> bytes:
    if not isinstance(raw, (bytes, bytearray)):
        raise Malformed("signature must be bytes")
    material = bytes(raw)
    if algorithm == ALG_EDDSA:
        if len(material) != 64:
            raise Malformed("Ed25519 signature must be 64 bytes")
        return material
    if algorithm == ALG_ES256:
        return canonical_es256_signature(material)
    raise UnsupportedAlg(f"unsupported alg {algorithm!r}")


def sign_bytes(private_key: object, payload: bytes) -> str:
    """Sign ``payload``. Accepts an Ed25519 key, a P-256 key, or a ``Signer``."""
    from caar_mcp.signer import as_signer

    signer = as_signer(private_key)
    sign_sync = getattr(signer, "sign_sync", None)
    if callable(sign_sync):
        raw = sign_sync(payload)
    else:
        raw = signer.sign(payload)
        if inspect.isawaitable(raw):
            raw.close()
            raise Malformed("async signer must be used with the async signing API")
    if not isinstance(raw, (bytes, bytearray)):
        raise Malformed("signature must be bytes")
    return b64u_encode(wire_signature(signer.alg, raw))


async def sign_bytes_async(private_key: object, payload: bytes) -> str:
    """Async counterpart of ``sign_bytes``. A sync signer is awaited via ``sign_async``."""
    from caar_mcp.signer import as_signer

    signer = as_signer(private_key)
    signature = signer.sign(payload)
    if inspect.isawaitable(signature):
        signature = await signature
    if not isinstance(signature, (bytes, bytearray)):
        raise Malformed("signature must be bytes")
    return b64u_encode(wire_signature(signer.alg, signature))


def verify_bytes(public_key: PublicKey, signature: str, payload: bytes, *, kind: str) -> None:
    raw = b64u_decode(signature, what=f"{kind} signature")
    try:
        if isinstance(public_key, Ed25519PublicKey):
            if len(raw) != 64:
                _raise_sig(kind)
            public_key.verify(raw, payload)
            return
        if isinstance(public_key, ec.EllipticCurvePublicKey) and public_key.curve.name == "secp256r1":
            if not es256_signature_is_canonical(raw):
                _raise_sig(kind)
            r = int.from_bytes(raw[:32], "big")
            s = int.from_bytes(raw[32:], "big")
            der = encode_dss_signature(r, s)
            public_key.verify(der, payload, ec.ECDSA(hashes.SHA256()))
            return
    except InvalidSignature:
        _raise_sig(kind)
    raise UnsupportedAlg("verification key algorithm is not supported")


def _passphrase_bytes(passphrase: str | bytes | None) -> bytes:
    if passphrase is None:
        from_env = os.environ.get(PASSPHRASE_ENV)
        if not from_env:
            raise IssuerKeyError(f"{PASSPHRASE_ENV} is not set")
        passphrase = from_env
    if isinstance(passphrase, str):
        if not passphrase:
            raise IssuerKeyError("issuer passphrase is empty")
        return passphrase.encode("utf-8")
    if not passphrase:
        raise IssuerKeyError("issuer passphrase is empty")
    return passphrase


def write_issuer_keypair(
    private_path: str | Path,
    public_path: str | Path | None = None,
    passphrase: str | bytes | None = None,
    *,
    algorithm: str = ALG_EDDSA,
) -> PrivateKey:
    """Write an encrypted PKCS#8 private key and a SubjectPublicKeyInfo public PEM.

    ``algorithm`` is ``EdDSA`` (default, unchanged) or ``ES256``. The private
    key is encrypted. The public file has no secret. Passphrase defaults to
    ``CAAR_ISSUER_PASSPHRASE``.
    """
    password = _passphrase_bytes(passphrase)
    if algorithm == ALG_EDDSA:
        private_key: PrivateKey = Ed25519PrivateKey.generate()
    elif algorithm == ALG_ES256:
        private_key = ec.generate_private_key(ec.SECP256R1())
    else:
        raise UnsupportedAlg(f"unsupported alg {algorithm!r}")
    private_pem = private_key.private_bytes(
        encoding=Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=BestAvailableEncryption(password),
    )
    destination = Path(private_path)
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(private_pem)
    os.chmod(destination, 0o600)
    public_destination = Path(public_path) if public_path is not None else destination.with_suffix(".pub.pem")
    write_issuer_public_key(private_key.public_key(), public_destination)
    return private_key


def write_issuer_public_key(public_key: PublicKey, path: str | Path) -> None:
    if isinstance(public_key, (Ed25519PrivateKey, ec.EllipticCurvePrivateKey)):
        public_key = public_key.public_key()
    if not is_supported_public_key(public_key):
        raise IssuerKeyError("issuer public key must be an Ed25519 or P-256 public key")
    pem = public_key.public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    )
    Path(path).write_bytes(pem)


def load_issuer_private_key(
    path: str | Path,
    passphrase: str | bytes | None = None,
) -> PrivateKey:
    """Load an encrypted PKCS#8 Ed25519 or P-256 issuer key. Wrong passphrase fails closed."""
    password = _passphrase_bytes(passphrase)
    try:
        key = load_pem_private_key(Path(path).read_bytes(), password=password)
    except (ValueError, TypeError) as exc:
        raise IssuerKeyError("could not decrypt the issuer key; the passphrase was rejected") from exc
    if isinstance(key, Ed25519PrivateKey):
        return key
    if isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name == "secp256r1":
        return key
    raise IssuerKeyError("issuer PEM is not an Ed25519 or P-256 private key")


def load_issuer_public_key(path: str | Path) -> PublicKey:
    """Load an issuer public key. No passphrase and no private key."""
    try:
        key = load_pem_public_key(Path(path).read_bytes())
    except (ValueError, TypeError) as exc:
        raise IssuerKeyError("issuer public PEM could not be read") from exc
    if isinstance(key, Ed25519PublicKey):
        return key
    if isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp256r1":
        return key
    raise IssuerKeyError("issuer public PEM is not an Ed25519 or P-256 public key")


def _raise_sig(kind: str) -> None:
    if kind == "capcert":
        raise CapCertSignatureInvalid("CapCert signature did not verify under the trust anchor")
    if kind == "hop":
        raise HopSignatureInvalid("hop_signature did not verify under the CapCert subject key")
    if kind == "receipt":
        raise ReceiptInvalid("receipt signature did not verify under the server CapCert subject key")
    if kind == "manifest":
        raise ManifestSignatureInvalid(
            "manifest signature did not verify under the service CapCert subject key"
        )
    raise Malformed(f"unknown signature kind {kind}")
