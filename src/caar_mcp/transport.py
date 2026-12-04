"""HTTP carriage for v1 hops.

``X-CAAR-Hop`` carries the compact token unchanged (it is already ASCII).
``adg`` is SHA-256 of the raw request body and ``ctx`` is
``http:<METHOD> <target>``, so a token cannot be moved to another method,
path, body or transport. ``X-CAAR-Present`` optionally carries a
``caar.present/v1`` presentation as unpadded base64url of its JCS bytes. A
warm verifier needs only ``X-CAAR-Hop``. When the presentation does not fit
the header budget, send it once with a preflight (``accept_presentation`` on
the server) and retry; ``ArtifactUnknown`` lists the missing digests.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from caar_mcp.capcert import TrustAnchor
from caar_mcp.hop import (
    DEFAULT_FUTURE_SKEW,
    SignedHop,
    VerifiedHop,
    decode_token,
    http_ctx,
    sign_hop,
    verify_hop,
    verify_hop_async,
)
from caar_mcp.nonce import DEFAULT_FRESHNESS_WINDOW, AsyncNonceStore, NonceStore
from caar_mcp.present import PRESENT_HEADER, ArtifactCache, decode_present_header, encode_present_header

HOP_HEADER = "X-CAAR-Hop"
# One header line under Nginx's default 8 KiB large_client_header_buffers,
# leaving room for the field name and other request-line overhead.
DEFAULT_HEADER_BUDGET = 7680


def decode_hop_header(header: str) -> dict[str, Any]:
    """Return the claims of an ``X-CAAR-Hop`` token after strict syntax checks. Not a verification."""
    return decode_token(header)[0]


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
    method: str,
    target: str,
    now: datetime | None = None,
    ttl: timedelta = timedelta(seconds=60),
    backing_capcerts: list[dict[str, Any]] | None = None,
    downstream: dict[str, Any] | None = None,
    parent: Any = None,
) -> SignedHop:
    """Sign a hop bound to ``method``, ``target`` and SHA-256 of ``body``."""
    return sign_hop(
        private_key=private_key,
        capcert=capcert,
        anchor=anchor,
        tool_name=tool_name,
        scopes=scopes,
        tool_digest=tool_digest,
        audience=audience,
        ctx=http_ctx(method, target),
        request_body=body,
        now=now,
        ttl=ttl,
        backing_capcerts=backing_capcerts,
        downstream=downstream,
        parent=parent,
    )


def request_headers(
    hop: SignedHop,
    *,
    present: bool = False,
    budget: int = DEFAULT_HEADER_BUDGET,
) -> dict[str, str]:
    """Headers for ``hop``. With ``present``, add ``X-CAAR-Present`` if it fits ``budget``.

    Returns only ``X-CAAR-Hop`` when the presentation is too large for one
    header line; the caller then preflights it. Check ``PRESENT_HEADER in``
    the result to know which happened.
    """
    headers = {HOP_HEADER: hop.token}
    if present:
        value = encode_present_header(hop.presentation())
        if len(PRESENT_HEADER) + 2 + len(value) <= budget:
            headers[PRESENT_HEADER] = value
    return headers


def verify_request_hop(
    header: str,
    *,
    body: bytes,
    method: str,
    target: str,
    anchor: TrustAnchor | Any,
    nonce_cache: NonceStore,
    expected_audience: str,
    present_header: str | None = None,
    cache: ArtifactCache | None = None,
    now: datetime | None = None,
    record_nonce: bool = True,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
    revoked: set[str] | None = None,
) -> VerifiedHop:
    """Verify ``X-CAAR-Hop`` (and optional ``X-CAAR-Present``) for this request."""
    return verify_hop(
        header,
        anchor=anchor,
        nonce_cache=nonce_cache,
        expected_audience=expected_audience,
        expected_ctx=http_ctx(method, target),
        body=body,
        presentation=decode_present_header(present_header) if present_header else None,
        cache=cache,
        now=now,
        record_nonce=record_nonce,
        max_future_skew=max_future_skew,
        freshness_window=freshness_window,
        revoked=revoked,
    )


async def verify_request_hop_async(
    header: str,
    *,
    body: bytes,
    method: str,
    target: str,
    anchor: TrustAnchor | Any,
    nonce_store: AsyncNonceStore,
    expected_audience: str,
    present_header: str | None = None,
    cache: ArtifactCache | None = None,
    now: datetime | None = None,
    record_nonce: bool = True,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
    revoked: set[str] | None = None,
) -> VerifiedHop:
    """Async ``verify_request_hop``. ``check_and_record`` may return a coroutine."""
    return await verify_hop_async(
        header,
        anchor=anchor,
        nonce_store=nonce_store,
        expected_audience=expected_audience,
        expected_ctx=http_ctx(method, target),
        body=body,
        presentation=decode_present_header(present_header) if present_header else None,
        cache=cache,
        now=now,
        record_nonce=record_nonce,
        max_future_skew=max_future_skew,
        freshness_window=freshness_window,
        revoked=revoked,
    )
