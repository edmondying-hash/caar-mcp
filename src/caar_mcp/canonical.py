"""RFC 8785 JSON Canonicalization Scheme (JCS).

Signatures and digests are computed over these bytes. ``json.dumps(..., sort_keys=True)``
is not JCS: object keys sort by UTF-16 code units, and numbers use the ECMAScript
serialization. Both differences are covered by tests.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from typing import Any

import rfc8785

from caar_mcp.errors import CanonicalizationError, Malformed


def canonicalize(value: Any) -> bytes:
    """Return the RFC 8785 canonical UTF-8 encoding of ``value``."""
    try:
        return rfc8785.dumps(value)
    except (rfc8785.CanonicalizationError, TypeError, ValueError) as exc:
        raise CanonicalizationError(f"value is not RFC 8785 canonicalizable: {exc}") from exc


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def json_digest(value: Any) -> str:
    """SHA-256 hex of the JCS encoding of ``value``.

    CapCert ``tool_digests`` pins, tool-binding documents, and manifests keep
    this encoding. Hop claims and receipt binding use ``json_digest_b64u``.
    """
    return sha256_hex(canonicalize(value))


def sha256_b64u(data: bytes) -> str:
    """Unpadded base64url of SHA-256(``data``). 32 bytes, 43 characters."""
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


def json_digest_b64u(value: Any) -> str:
    """Unpadded base64url SHA-256 of the JCS encoding of ``value``."""
    return sha256_b64u(canonicalize(value))


_HEX = frozenset("0123456789abcdef")
_B64U = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def digest_b64u_ok(value: object) -> bool:
    """True for a canonical unpadded base64url encoding of exactly 32 bytes."""
    return _b64u_sha256(value) is not None


def sha256_digest_bytes(value: object) -> bytes | None:
    """Decode a SHA-256 written as lowercase hex or unpadded base64url."""
    if isinstance(value, str) and len(value) == 64 and all(ch in _HEX for ch in value):
        return bytes.fromhex(value)
    return _b64u_sha256(value)


def to_hop_digest(value: str) -> str:
    """Hop encoding of a SHA-256 pin.

    CapCert pins and ``tool_binding_digest`` stay lowercase hex. A v1 hop
    stores the same 32 bytes as unpadded base64url. A value that is already
    that encoding is returned unchanged.
    """
    raw = sha256_digest_bytes(value)
    if raw is None:
        raise Malformed("digest must be lowercase SHA-256 hex or unpadded base64url SHA-256")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def same_sha256(left: object, right: object) -> bool:
    """Compare two SHA-256 digests that may use hex or unpadded base64url."""
    left_raw = sha256_digest_bytes(left)
    right_raw = sha256_digest_bytes(right)
    if left_raw is None or right_raw is None:
        return False
    return hmac.compare_digest(left_raw, right_raw)


def _b64u_sha256(value: object) -> bytes | None:
    if not isinstance(value, str) or len(value) != 43 or not set(value) <= _B64U:
        return None
    try:
        raw = base64.urlsafe_b64decode(value + "=")
    except Exception:
        return None
    if len(raw) != 32:
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
        return None
    return raw
