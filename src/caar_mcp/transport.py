"""Transport-agnostic hop carriage.

TEN sends a hop as the ``X-CAAR-Hop`` header: unpadded base64url of the RFC 8785
bytes of the hop object. ``args_digest`` is SHA-256 of the raw request body.
Verification does not read MCP ``_meta``.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any

from caar_mcp.canonical import canonicalize
from caar_mcp.capcert import TrustAnchor
from caar_mcp.errors import ArgsDigestMismatch, Malformed
from caar_mcp.hop import (
    DEFAULT_FUTURE_SKEW,
    VerifiedHop,
    request_body_digest,
    sign_hop,
    verify_hop,
    verify_hop_async,
)
from caar_mcp.keys import b64u_decode, b64u_encode, same_digest
from caar_mcp.nonce import DEFAULT_FRESHNESS_WINDOW, AsyncNonceStore, NonceStore

HOP_HEADER = "X-CAAR-Hop"


def encode_hop_header(hop: dict[str, Any]) -> str:
    """Base64url of the JCS encoding of ``hop``, including ``hop_signature``."""
    if not isinstance(hop, dict):
        raise Malformed("hop must be an object")
    return b64u_encode(canonicalize(hop))


def decode_hop_header(header: str) -> dict[str, Any]:
    """Decode ``X-CAAR-Hop``. The payload must be RFC 8785 JSON."""
    raw = b64u_decode(header, what="X-CAAR-Hop")
    try:
        hop = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise Malformed("X-CAAR-Hop is not JSON") from exc
    if not isinstance(hop, dict):
        raise Malformed("X-CAAR-Hop must be an object")
    if canonicalize(hop) != raw:
        raise Malformed("X-CAAR-Hop is not RFC 8785 JSON")
    return hop


def sign_request_hop(
    *,
    private_key: object,
    capcert: dict[str, Any],
    anchor: TrustAnchor | Any,
    tool_name: str,
    scopes: list[str],
    body: bytes,
    tool_digest: str,
    audience: str,
    now: datetime | None = None,
    ttl: timedelta = timedelta(seconds=60),
    include_alg: bool | None = None,
    backing_capcerts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Sign a hop whose ``args_digest`` is SHA-256 of the raw request body."""
    return sign_hop(
        private_key=private_key,
        capcert=capcert,
        anchor=anchor,
        tool_name=tool_name,
        scopes=scopes,
        arguments=None,
        tool_digest=tool_digest,
        audience=audience,
        now=now,
        ttl=ttl,
        include_alg=include_alg,
        request_body=body,
        backing_capcerts=backing_capcerts,
    )


def verify_request_hop(
    header: str,
    *,
    body: bytes,
    anchor: TrustAnchor | Any,
    nonce_cache: NonceStore,
    expected_audience: str,
    now: datetime | None = None,
    record_nonce: bool = True,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
    revoked: set[str] | None = None,
) -> VerifiedHop:
    """Verify a header hop against an arbitrary request body."""
    hop = decode_hop_header(header)
    verified = verify_hop(
        hop,
        anchor=anchor,
        now=now,
        nonce_cache=nonce_cache,
        record_nonce=record_nonce,
        expected_audience=expected_audience,
        max_future_skew=max_future_skew,
        freshness_window=freshness_window,
        revoked=revoked,
    )
    if not same_digest(verified.args_digest, request_body_digest(body)):
        raise ArgsDigestMismatch("request body does not match the signed args_digest")
    return verified


async def verify_request_hop_async(
    header: str,
    *,
    body: bytes,
    anchor: TrustAnchor | Any,
    nonce_store: AsyncNonceStore,
    expected_audience: str,
    now: datetime | None = None,
    record_nonce: bool = True,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
    revoked: set[str] | None = None,
) -> VerifiedHop:
    """Async ``verify_request_hop``. ``check_and_record`` may return a coroutine."""
    hop = decode_hop_header(header)
    verified = await verify_hop_async(
        hop,
        anchor=anchor,
        now=now,
        nonce_store=nonce_store,
        record_nonce=record_nonce,
        expected_audience=expected_audience,
        max_future_skew=max_future_skew,
        freshness_window=freshness_window,
        revoked=revoked,
    )
    if not same_digest(verified.args_digest, request_body_digest(body)):
        raise ArgsDigestMismatch("request body does not match the signed args_digest")
    return verified
