"""Ed25519 keys. Raw 32-byte public keys and 64-byte signatures use unpadded base64url.

Issuer private keys for anything other than tests and the demo are PKCS#8 PEMs
encrypted with ``CAAR_ISSUER_PASSPHRASE``. Verifiers load only the public PEM.
``generate_private_key`` keeps an unencrypted key in process memory; that path
is for tests and the demo, not for a server start.
"""

from __future__ import annotations

import base64
import hmac
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)

from caar_mcp.errors import (
    CapCertSignatureInvalid,
    HopSignatureInvalid,
    IssuerKeyError,
    Malformed,
    ManifestSignatureInvalid,
    ReceiptInvalid,
)

PASSPHRASE_ENV = "CAAR_ISSUER_PASSPHRASE"


def generate_private_key() -> Ed25519PrivateKey:
    """Ephemeral Ed25519 key in process memory. Tests and the demo only.

    A production issuer loads ``load_issuer_private_key`` instead. This function
    does not write a file and does not take a passphrase.
    """
    return Ed25519PrivateKey.generate()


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


def public_key_b64u(key: Ed25519PrivateKey | Ed25519PublicKey) -> str:
    public = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    raw = public.public_bytes(encoding=Encoding.Raw, format=PublicFormat.Raw)
    return b64u_encode(raw)


def load_public_key(value: str) -> Ed25519PublicKey:
    raw = b64u_decode(value, what="public key")
    if len(raw) != 32:
        raise Malformed("Ed25519 public key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def same_public_key(left: str, right: str) -> bool:
    """Constant-time compare of two base64url Ed25519 public keys."""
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


def sign_bytes(private_key: Ed25519PrivateKey, payload: bytes) -> str:
    return b64u_encode(private_key.sign(payload))


def verify_bytes(public_key: Ed25519PublicKey, signature: str, payload: bytes, *, kind: str) -> None:
    raw = b64u_decode(signature, what=f"{kind} signature")
    if len(raw) != 64:
        _raise_sig(kind)
    try:
        public_key.verify(raw, payload)
    except InvalidSignature:
        _raise_sig(kind)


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
) -> Ed25519PrivateKey:
    """Write an encrypted PKCS#8 private key and a SubjectPublicKeyInfo public PEM.

    The private key is encrypted. The public file has no secret. Passphrase
    defaults to ``CAAR_ISSUER_PASSPHRASE``.
    """
    password = _passphrase_bytes(passphrase)
    private_key = Ed25519PrivateKey.generate()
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


def write_issuer_public_key(public_key: Ed25519PublicKey, path: str | Path) -> None:
    pem = public_key.public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    )
    Path(path).write_bytes(pem)


def load_issuer_private_key(
    path: str | Path,
    passphrase: str | bytes | None = None,
) -> Ed25519PrivateKey:
    """Load an encrypted PKCS#8 Ed25519 issuer key. Wrong passphrase fails closed."""
    password = _passphrase_bytes(passphrase)
    try:
        key = load_pem_private_key(Path(path).read_bytes(), password=password)
    except (ValueError, TypeError) as exc:
        raise IssuerKeyError("could not decrypt the issuer key; the passphrase was rejected") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise IssuerKeyError("issuer PEM is not an Ed25519 private key")
    return key


def load_issuer_public_key(path: str | Path) -> Ed25519PublicKey:
    """Load an issuer public key. No passphrase and no private key."""
    try:
        key = load_pem_public_key(Path(path).read_bytes())
    except (ValueError, TypeError) as exc:
        raise IssuerKeyError("issuer public PEM could not be read") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise IssuerKeyError("issuer public PEM is not an Ed25519 public key")
    return key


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
