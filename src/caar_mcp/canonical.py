"""RFC 8785 JSON Canonicalization Scheme (JCS).

Signatures and digests are computed over these bytes. ``json.dumps(..., sort_keys=True)``
is not JCS: object keys sort by UTF-16 code units, and numbers use the ECMAScript
serialization. Both differences are covered by tests.
"""

from __future__ import annotations

from typing import Any

import rfc8785

from caar_mcp.errors import CanonicalizationError


def canonicalize(value: Any) -> bytes:
    """Return the RFC 8785 canonical UTF-8 encoding of ``value``."""
    try:
        return rfc8785.dumps(value)
    except (rfc8785.CanonicalizationError, TypeError, ValueError) as exc:
        raise CanonicalizationError(f"value is not RFC 8785 canonicalizable: {exc}") from exc


def sha256_hex(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def json_digest(value: Any) -> str:
    """SHA-256 hex of the JCS encoding of ``value``."""
    return sha256_hex(canonicalize(value))
