"""Signed hops, wire version ``caar.hop/v1``.

A hop is a compact token::

    token  = B64U(claims) "." B64U(signature)
    claims = RFC 8785 (JCS) bytes of the claims object
    signature = Sign(subject key, "caar.hop/v1" || 0x00 || claims)

Each part is base64url exactly once. The claims name the signing CapCert
(``cap``), any backing CapCerts (``bck``) and the parent hop (``par``) by
unpadded base64url SHA-256 instead of embedding them, so the token stays the same size
however long the chain is. The artifacts travel in a ``caar.present/v1``
presentation, or are already in the verifier's ``ArtifactCache``.

The only verification key is the subject key of the issuer-signed CapCert
whose JCS digest equals ``cap``. ``alg`` is required and must equal that
key's algorithm (the CapCert ``subject_alg``). There is no default.
"""

from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from caar_mcp.anchor import coerce_registry, require_distinct_anchors, require_one_subject
from caar_mcp.canonical import canonicalize, digest_b64u_ok, json_digest_b64u, same_sha256, sha256_b64u, to_hop_digest
from caar_mcp.capcert import ROLE_CALLER, TrustAnchor, cert_not_after, verify_capcert
from caar_mcp.events import EventCallback, emit
from caar_mcp.errors import (
    AnchorNotAccepted,
    ArgsDigestMismatch,
    ArtifactUnknown,
    AudienceMismatch,
    CapCertKeyMismatch,
    DownstreamViolation,
    HopExpired,
    HopFuture,
    HopStale,
    Malformed,
    ReplayError,
    ScopeViolation,
    ToolPoisoned,
    AlgMismatch,
)
from caar_mcp.keys import (
    algorithm_of_public_key,
    b64u_decode,
    b64u_encode,
    bind_algorithm,
    load_subject_public_key,
    public_key_b64u,
    same_digest,
    same_public_key,
    sign_bytes,
    sign_bytes_async,
    verify_bytes,
)
from caar_mcp.nonce import DEFAULT_FRESHNESS_WINDOW, AsyncNonceStore, MemoryNonceStore, NonceStore
from caar_mcp.present import (
    KIND_CAPCERT,
    KIND_HOP,
    MAX_TOKEN_CHARS,
    ArtifactCache,
    Presentation,
    build_presentation,
    capcert_digest,
    parse_presentation,
    ref,
    token_digest,
)
from caar_mcp.signer import as_signer
from caar_mcp.timeutil import ensure_utc, parse_time, utc_now

DEFAULT_FUTURE_SKEW = timedelta(seconds=30)
HOP_VERSION = "caar.hop/v1"
SIGNING_PREFIX = HOP_VERSION.encode("ascii") + b"\x00"
MAX_HOP_DEPTH = 4
MAX_CTX_CHARS = 1024
CTX_MCP = "mcp:tools/call"
CTX_FUNCTIONS = "fn:call"
_REQUIRED = frozenset({"v", "alg", "cap", "aud", "ctx", "tool", "scp", "tdg", "adg", "iat", "exp", "jti"})
_OPTIONAL = frozenset({"bck", "dsg", "par"})
_ALLOWED = _REQUIRED | _OPTIONAL
_B64U = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_CTX_RE = re.compile(r"[\x21-\x7e]+(?: [\x21-\x7e]+)*")
_METHOD_RE = re.compile(r"[A-Z]+")
_MAX_TIME = 2**53 - 1


def http_ctx(method: str, target: str) -> str:
    """``ctx`` for an HTTP request: ``http:<METHOD> <origin-form target>``.

    ``target`` is the path plus query exactly as the origin server sees it.
    A proxy that rewrites the path must re-sign or the hop fails.
    """
    if not isinstance(method, str) or not _METHOD_RE.fullmatch(method):
        raise Malformed("HTTP method must be an uppercase token")
    if not isinstance(target, str) or not target.startswith("/") or not _CTX_RE.fullmatch(target) or " " in target:
        raise Malformed("HTTP target must be an origin-form path without spaces")
    return check_ctx(f"http:{method} {target}")


def check_ctx(value: object) -> str:
    if not isinstance(value, str) or len(value) > MAX_CTX_CHARS or not _CTX_RE.fullmatch(value):
        raise Malformed("hop ctx must be printable ASCII with single spaces")
    return value


@dataclass(frozen=True)
class SignedHop:
    """A freshly signed hop plus the artifacts a verifier may need.

    ``capcerts`` holds the signing, backing and ancestor CapCerts. ``hops`` holds
    ancestor tokens, nearest parent first.
    """

    token: str
    digest: str
    claims: dict[str, Any]
    expires_at: datetime
    capcerts: tuple[dict[str, Any], ...] = ()
    hops: tuple[str, ...] = ()

    def presentation(self) -> dict[str, Any]:
        return build_presentation(self.capcerts, self.hops)


@dataclass(frozen=True)
class VerifiedHop:
    token: str
    digest: str
    jti: str
    alg: str
    tool_name: str
    scopes: tuple[str, ...]
    args_digest: str
    tool_digest: str
    audience: str
    ctx: str
    issued_at: datetime
    expires_at: datetime
    subject_public_key: str
    capcert: dict[str, Any]
    claims: dict[str, Any]
    parent: VerifiedHop | None = None
    capcerts: tuple[dict[str, Any], ...] = field(default=(), repr=False)
    hops: tuple[str, ...] = field(default=(), repr=False)

    @property
    def nonce(self) -> str:
        return self.jti

    def presentation(self) -> dict[str, Any]:
        """Artifacts for this hop's chain. An intermediary uses it as a parent."""
        return build_presentation(self.capcerts, self.hops)


def request_body_digest(body: bytes) -> str:
    if not isinstance(body, (bytes, bytearray)):
        raise Malformed("request body must be bytes")
    return sha256_b64u(bytes(body))


def args_digest(arguments: dict[str, Any] | None) -> str:
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise Malformed("tool arguments must be a JSON object")
    return json_digest_b64u(arguments)


def encode_token(claims: dict[str, Any], signature: str) -> str:
    return f"{b64u_encode(canonicalize(claims))}.{signature}"


def decode_token(token: object) -> tuple[dict[str, Any], bytes, str]:
    """Split and strictly decode a token. Does not verify anything.

    Returns ``(claims, claims_bytes, signature_b64u)``. The claims must be
    exactly their own RFC 8785 encoding, so one claims object has one token
    form per signature.
    """
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS:
        raise Malformed("hop token must be a non-empty string within the size limit")
    parts = token.split(".")
    if len(parts) != 2:
        raise Malformed("hop token must be two base64url segments")
    raw = b64u_decode(parts[0], what="hop claims")
    b64u_decode(parts[1], what="hop signature")
    try:
        claims = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise Malformed("hop claims are not JSON") from exc
    if not isinstance(claims, dict) or canonicalize(claims) != raw:
        raise Malformed("hop claims are not RFC 8785 JSON")
    _check_shape(claims)
    return claims, raw, parts[1]


def _epoch(value: datetime) -> int:
    return int(ensure_utc(value, what="time").timestamp())


def _from_epoch(value: int) -> datetime:
    return datetime.fromtimestamp(value, tz=timezone.utc)


def _check_shape(claims: dict[str, Any]) -> None:
    unknown = set(claims) - _ALLOWED
    if unknown:
        raise Malformed(f"hop has unknown claims: {', '.join(sorted(unknown))}")
    missing = _REQUIRED - set(claims)
    if missing:
        raise Malformed(f"hop is missing required claims: {', '.join(sorted(missing))}")
    if claims["v"] != HOP_VERSION:
        raise Malformed("unsupported hop version")
    for name in ("alg", "aud", "tool"):
        if not isinstance(claims[name], str) or not claims[name]:
            raise Malformed(f"hop {name} must be a non-empty string")
    check_ctx(claims["ctx"])
    _check_nonce(claims["jti"])
    for name in ("cap", "tdg", "adg"):
        if not digest_b64u_ok(claims[name]):
            raise Malformed(f"hop {name} must be unpadded base64url SHA-256")
    if claims["scp"] != _string_list(claims["scp"], "scp"):
        raise Malformed("hop scp must be sorted unique strings")
    for name in ("iat", "exp"):
        value = claims[name]
        if type(value) is not int or not 0 < value <= _MAX_TIME:
            raise Malformed(f"hop {name} must be a positive integer of seconds")
    if claims["exp"] <= claims["iat"]:
        raise Malformed("hop exp must be after iat")
    if "bck" in claims:
        backing = claims["bck"]
        if not isinstance(backing, list) or not backing or not all(digest_b64u_ok(item) for item in backing):
            raise Malformed("hop bck must be a non-empty list of unpadded base64url SHA-256")
        if backing != sorted(set(backing)) or claims["cap"] in backing:
            raise Malformed("hop bck must be sorted, unique and distinct from cap")
    if "dsg" in claims and _downstream(claims["dsg"]) != claims["dsg"]:
        raise Malformed("hop dsg must hold sorted unique tools and scopes")
    if "par" in claims and not digest_b64u_ok(claims["par"]):
        raise Malformed("hop par must be unpadded base64url SHA-256")


def _check_nonce(nonce: object) -> None:
    if not isinstance(nonce, str) or not 22 <= len(nonce) <= 128 or not set(nonce) <= _B64U:
        raise Malformed("jti must be 22 to 128 base64url characters (at least 128 bits)")


def _downstream(value: object) -> dict[str, list[str]]:
    if not isinstance(value, dict) or set(value) != {"tools", "scopes"}:
        raise Malformed("downstream grant must be {tools, scopes}")
    return {
        "tools": _string_list(value["tools"], "dsg.tools"),
        "scopes": _string_list(value["scopes"], "dsg.scopes"),
    }


def _coerce_downstream(value: dict[str, Any]) -> dict[str, list[str]]:
    """Accept ``{tools, scopes}`` or the CapCert spelling ``{allowed_tools, allowed_scopes}``."""
    if isinstance(value, dict) and set(value) == {"allowed_tools", "allowed_scopes"}:
        value = {"tools": value["allowed_tools"], "scopes": value["allowed_scopes"]}
    return _downstream(value)


def _string_list(values: object, what: str) -> list[str]:
    if not isinstance(values, list) or not all(isinstance(item, str) and item for item in values):
        raise Malformed(f"{what} must be a list of non-empty strings")
    if len(set(values)) != len(values):
        raise Malformed(f"{what} contains duplicates")
    return sorted(values)


# --------------------------------------------------------------------- signing


def sign_hop(
    *,
    private_key: object,
    capcert: dict[str, Any],
    anchor: TrustAnchor | Any,
    tool_name: str,
    scopes: list[str],
    tool_digest: str,
    audience: str,
    ctx: str,
    arguments: dict[str, Any] | None = None,
    request_body: bytes | None = None,
    now: datetime | None = None,
    ttl: timedelta = timedelta(seconds=60),
    downstream: dict[str, Any] | None = None,
    parent: SignedHop | VerifiedHop | None = None,
    nonce: str | None = None,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
    backing_capcerts: list[dict[str, Any]] | None = None,
) -> SignedHop:
    """Sign a v1 hop with the CapCert subject's private key or sync ``Signer``."""
    claims, extra = _prepare(
        private_key=private_key, capcert=capcert, anchor=anchor, tool_name=tool_name, scopes=scopes,
        tool_digest=tool_digest, audience=audience, ctx=ctx, arguments=arguments, request_body=request_body,
        now=now, ttl=ttl, downstream=downstream, parent=parent, nonce=nonce, max_future_skew=max_future_skew,
        freshness_window=freshness_window, backing_capcerts=backing_capcerts,
    )
    signature = sign_bytes(as_signer(private_key), SIGNING_PREFIX + canonicalize(claims))
    return _finish(claims, signature, extra, parent)


async def sign_hop_async(
    *,
    private_key: object,
    capcert: dict[str, Any],
    anchor: TrustAnchor | Any,
    tool_name: str,
    scopes: list[str],
    tool_digest: str,
    audience: str,
    ctx: str,
    arguments: dict[str, Any] | None = None,
    request_body: bytes | None = None,
    now: datetime | None = None,
    ttl: timedelta = timedelta(seconds=60),
    downstream: dict[str, Any] | None = None,
    parent: SignedHop | VerifiedHop | None = None,
    nonce: str | None = None,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
    backing_capcerts: list[dict[str, Any]] | None = None,
) -> SignedHop:
    """Async ``sign_hop``. ``sign`` may be a coroutine (KMS, HSM)."""
    claims, extra = _prepare(
        private_key=private_key, capcert=capcert, anchor=anchor, tool_name=tool_name, scopes=scopes,
        tool_digest=tool_digest, audience=audience, ctx=ctx, arguments=arguments, request_body=request_body,
        now=now, ttl=ttl, downstream=downstream, parent=parent, nonce=nonce, max_future_skew=max_future_skew,
        freshness_window=freshness_window, backing_capcerts=backing_capcerts,
    )
    signature = await sign_bytes_async(as_signer(private_key), SIGNING_PREFIX + canonicalize(claims))
    return _finish(claims, signature, extra, parent)


def _finish(
    claims: dict[str, Any],
    signature: str,
    own_certs: list[dict[str, Any]],
    parent: SignedHop | VerifiedHop | None,
) -> SignedHop:
    token = encode_token(claims, signature)
    certs = list(own_certs)
    hops: list[str] = []
    if parent is not None:
        certs.extend(parent.capcerts)
        hops = [parent.token, *parent.hops]
    return SignedHop(
        token=token,
        digest=token_digest(token),
        claims=claims,
        expires_at=_from_epoch(claims["exp"]),
        capcerts=tuple(certs),
        hops=tuple(hops),
    )


def _prepare(
    *,
    private_key: object,
    capcert: dict[str, Any],
    anchor: TrustAnchor | Any,
    tool_name: str,
    scopes: list[str],
    tool_digest: str,
    audience: str,
    ctx: str,
    arguments: dict[str, Any] | None,
    request_body: bytes | None,
    now: datetime | None,
    ttl: timedelta,
    downstream: dict[str, Any] | None,
    parent: SignedHop | VerifiedHop | None,
    nonce: str | None,
    max_future_skew: timedelta,
    freshness_window: timedelta,
    backing_capcerts: list[dict[str, Any]] | None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    signer = as_signer(private_key)
    now = utc_now() if now is None else ensure_utc(now, what="now")
    if not isinstance(tool_name, str) or not tool_name:
        raise Malformed("tool_name must be a non-empty string")
    verified = verify_capcert(capcert, anchor, now, expected_role=ROLE_CALLER, tool_name=tool_name)
    if not same_public_key(verified["subject_public_key"], public_key_b64u(signer)):
        raise CapCertKeyMismatch("hop signing key is not the CapCert subject")
    subject_alg = algorithm_of_public_key(load_subject_public_key(verified))
    if signer.alg != subject_alg:
        raise AlgMismatch(f"signer alg {signer.alg!r} is not the CapCert subject_alg {subject_alg!r}")
    tool_claim = to_hop_digest(tool_digest)
    if not isinstance(audience, str) or not audience:
        raise Malformed("hop audience must be a non-empty string")
    check_ctx(ctx)
    if arguments is not None and request_body is not None:
        raise Malformed("pass arguments or request_body, not both")
    scope_list = _string_list(scopes, "scopes")
    grant = _coerce_downstream(downstream) if downstream is not None else None
    backing = list(backing_capcerts or [])
    verified_backing = []
    for cert in backing:
        extra = verify_capcert(cert, anchor, now, expected_role=ROLE_CALLER, tool_name=tool_name)
        if extra["subject_public_key"] != verified["subject_public_key"]:
            raise CapCertKeyMismatch("backing CapCerts must share the caller subject key")
        verified_backing.append(extra)
    presented = [verified, *verified_backing]
    if verified_backing:
        require_distinct_anchors(presented)
    policy = coerce_registry(anchor).policy_for(tool_name)
    if policy.kind == "require-all":
        if not policy.coverage_ok(require_distinct_anchors(presented)):
            raise AnchorNotAccepted("call is not backed by every required anchor")
    else:
        presented = [verified]
    for cert in presented:
        _check_caller_grant(cert, tool_name, scope_list, tool_claim, grant)
    iat = _epoch(now)
    exp = min(_epoch(now + ttl), int(cert_not_after(verified).timestamp()))
    if exp <= iat:
        raise HopExpired("CapCert expires before the hop can be issued")
    claims: dict[str, Any] = {
        "v": HOP_VERSION,
        "alg": subject_alg,
        "cap": capcert_digest(verified),
        "aud": audience,
        "ctx": ctx,
        "tool": tool_name,
        "scp": scope_list,
        "tdg": tool_claim,
        "adg": request_body_digest(request_body) if request_body is not None else args_digest(arguments),
        "iat": iat,
        "exp": exp,
        "jti": nonce if nonce is not None else secrets.token_urlsafe(16),
    }
    if verified_backing:
        claims["bck"] = sorted({capcert_digest(cert) for cert in verified_backing})
    if grant is not None:
        claims["dsg"] = grant
    if parent is not None:
        if not isinstance(parent, (SignedHop, VerifiedHop)):
            raise Malformed("parent must be a SignedHop or VerifiedHop")
        # Confirm the parent grant is real, and allows this child, before signing.
        parent_verified = _verify_chain_member(
            parent.token,
            resolver=_Resolver(parse_presentation(parent.presentation()), None, now),
            anchor=anchor,
            now=now,
            revoked=None,
            max_future_skew=max_future_skew,
            freshness_window=freshness_window,
            depth=1,
            seen={claims["jti"]},
        )
        claims["par"] = parent_verified.digest
        _check_downstream(parent_verified, claims)
    _check_shape(claims)
    return claims, [verified, *verified_backing]


# ---------------------------------------------------------------- verification


class _Resolver:
    """Look up artifacts by digest: the request's presentation, then the cache."""

    def __init__(self, presentation: Presentation, cache: ArtifactCache | None, now: datetime) -> None:
        self.presentation = presentation
        self.cache = cache
        self.now = now

    def capcert(self, digest: str) -> dict[str, Any] | None:
        found = self.presentation.capcert(digest)
        if found is None and self.cache is not None:
            found = self.cache.get_capcert(digest, self.now)
        return found

    def hop(self, digest: str) -> str | None:
        found = self.presentation.hop(digest)
        if found is None and self.cache is not None:
            found = self.cache.get_hop(digest, self.now)
        return found


def verify_hop(
    token: str,
    *,
    anchor: TrustAnchor | Any,
    nonce_cache: NonceStore,
    expected_audience: str,
    expected_ctx: str,
    arguments: dict[str, Any] | None = None,
    body: bytes | None = None,
    presentation: dict[str, Any] | Presentation | None = None,
    cache: ArtifactCache | None = None,
    now: datetime | None = None,
    record_nonce: bool = True,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
    revoked: set[str] | None = None,
    on_event: EventCallback | None = None,
) -> VerifiedHop:
    try:
        result = _verify_hop(
            token, anchor=anchor, nonce_cache=nonce_cache,
            expected_audience=expected_audience, expected_ctx=expected_ctx,
            arguments=arguments, body=body, presentation=presentation, cache=cache,
            now=now, record_nonce=record_nonce, max_future_skew=max_future_skew,
            freshness_window=freshness_window, revoked=revoked,
        )
    except Exception as exc:
        emit(
            on_event, "hop_rejected",
            code=getattr(exc, "code", "error"), message=str(exc),
            audience=expected_audience, ctx=expected_ctx,
        )
        raise
    emit(
        on_event, "hop_verified",
        tool=result.tool_name, jti=result.jti, audience=result.audience,
        ctx=result.ctx, args_digest=result.args_digest,
    )
    return result


def _verify_hop(
    token: str,
    *,
    anchor: TrustAnchor | Any,
    nonce_cache: NonceStore,
    expected_audience: str,
    expected_ctx: str,
    arguments: dict[str, Any] | None = None,
    body: bytes | None = None,
    presentation: dict[str, Any] | Presentation | None = None,
    cache: ArtifactCache | None = None,
    now: datetime | None = None,
    record_nonce: bool = True,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
    revoked: set[str] | None = None,
) -> VerifiedHop:
    """Verify a v1 hop token and bind it to this request.

    Exactly one of ``arguments`` (MCP and function calls: JCS digest) or
    ``body`` (HTTP: SHA-256 of the raw body) is required. ``expected_audience``
    and ``expected_ctx`` are required. Referenced artifacts come from
    ``presentation`` or ``cache``; a miss raises ``ArtifactUnknown`` before any
    nonce is consumed. On success the nonce is recorded and the CapCerts and
    parent tokens that verified are cached.
    """
    if record_nonce:
        store_window = getattr(nonce_cache, "window", None)
        if isinstance(store_window, timedelta) and store_window < freshness_window:
            raise Malformed("nonce store window must be at least the hop freshness_window")
    verified, now = _verify_top(
        token, anchor=anchor, expected_audience=expected_audience, expected_ctx=expected_ctx,
        arguments=arguments, body=body, presentation=presentation, cache=cache, now=now,
        max_future_skew=max_future_skew, freshness_window=freshness_window, revoked=revoked,
    )
    if record_nonce and not nonce_cache.check_and_record(verified.jti, verified.issued_at):
        raise ReplayError("jti was already used")
    _remember(cache, verified, now)
    return verified


async def verify_hop_async(
    token: str,
    *,
    anchor: TrustAnchor | Any,
    nonce_store: AsyncNonceStore,
    expected_audience: str,
    expected_ctx: str,
    arguments: dict[str, Any] | None = None,
    body: bytes | None = None,
    presentation: dict[str, Any] | Presentation | None = None,
    cache: ArtifactCache | None = None,
    now: datetime | None = None,
    record_nonce: bool = True,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
    revoked: set[str] | None = None,
    on_event: EventCallback | None = None,
) -> VerifiedHop:
    try:
        result = await _verify_hop_async(
            token, anchor=anchor, nonce_store=nonce_store,
            expected_audience=expected_audience, expected_ctx=expected_ctx,
            arguments=arguments, body=body, presentation=presentation, cache=cache,
            now=now, record_nonce=record_nonce, max_future_skew=max_future_skew,
            freshness_window=freshness_window, revoked=revoked,
        )
    except Exception as exc:
        emit(
            on_event, "hop_rejected",
            code=getattr(exc, "code", "error"), message=str(exc),
            audience=expected_audience, ctx=expected_ctx,
        )
        raise
    emit(
        on_event, "hop_verified",
        tool=result.tool_name, jti=result.jti, audience=result.audience,
        ctx=result.ctx, args_digest=result.args_digest,
    )
    return result


async def _verify_hop_async(
    token: str,
    *,
    anchor: TrustAnchor | Any,
    nonce_store: AsyncNonceStore,
    expected_audience: str,
    expected_ctx: str,
    arguments: dict[str, Any] | None = None,
    body: bytes | None = None,
    presentation: dict[str, Any] | Presentation | None = None,
    cache: ArtifactCache | None = None,
    now: datetime | None = None,
    record_nonce: bool = True,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
    revoked: set[str] | None = None,
) -> VerifiedHop:
    """``verify_hop`` with an async nonce store. Signature checks stay synchronous."""
    if record_nonce:
        store_window = getattr(nonce_store, "window", None)
        if isinstance(store_window, timedelta) and store_window < freshness_window:
            raise Malformed("nonce store window must be at least the hop freshness_window")
    verified, now = _verify_top(
        token, anchor=anchor, expected_audience=expected_audience, expected_ctx=expected_ctx,
        arguments=arguments, body=body, presentation=presentation, cache=cache, now=now,
        max_future_skew=max_future_skew, freshness_window=freshness_window, revoked=revoked,
    )
    if record_nonce and not await nonce_store.check_and_record(verified.jti, verified.issued_at):
        raise ReplayError("jti was already used")
    _remember(cache, verified, now)
    return verified


def _verify_top(
    token: str,
    *,
    anchor: TrustAnchor | Any,
    expected_audience: str,
    expected_ctx: str,
    arguments: dict[str, Any] | None,
    body: bytes | None,
    presentation: dict[str, Any] | Presentation | None,
    cache: ArtifactCache | None,
    now: datetime | None,
    max_future_skew: timedelta,
    freshness_window: timedelta,
    revoked: set[str] | None,
) -> tuple[VerifiedHop, datetime]:
    if not isinstance(expected_audience, str) or not expected_audience:
        raise Malformed("expected_audience must be a non-empty string")
    check_ctx(expected_ctx)
    if (arguments is None) == (body is None):
        raise Malformed("pass exactly one of arguments or body")
    expected_args = request_body_digest(body) if body is not None else args_digest(arguments)
    now = utc_now() if now is None else ensure_utc(now, what="now")
    resolver = _Resolver(parse_presentation(presentation), cache, now)
    verified = _verify_chain_member(
        token, resolver=resolver, anchor=anchor, now=now, revoked=revoked,
        max_future_skew=max_future_skew, freshness_window=freshness_window, depth=0, seen=set(),
    )
    if verified.audience != expected_audience:
        raise AudienceMismatch("hop aud does not match the verifying server")
    if verified.ctx != expected_ctx:
        raise AudienceMismatch("hop ctx does not match this request")
    if not same_digest(verified.args_digest, expected_args):
        raise ArgsDigestMismatch("request does not match the signed adg")
    return verified, now


def _remember(cache: ArtifactCache | None, verified: VerifiedHop, now: datetime) -> None:
    if cache is None:
        return
    for cert in verified.capcerts:
        cache.put_capcert(cert, expires_at=cert_not_after(cert), now=now)
    node = verified.parent
    while node is not None:
        cache.put_hop(node.token, expires_at=node.expires_at, now=now)
        node = node.parent


def _verify_chain_member(
    token: str,
    *,
    resolver: _Resolver,
    anchor: TrustAnchor | Any,
    now: datetime,
    revoked: set[str] | None,
    max_future_skew: timedelta,
    freshness_window: timedelta,
    depth: int,
    seen: set[str],
) -> VerifiedHop:
    if depth > MAX_HOP_DEPTH:
        raise Malformed("hop chain is too deep")
    claims, raw, signature = decode_token(token)
    refs = [claims["cap"], *claims.get("bck", [])]
    found = {digest: resolver.capcert(digest) for digest in refs}
    missing = [ref(KIND_CAPCERT, digest) for digest, cert in found.items() if cert is None]
    if missing:
        raise ArtifactUnknown("hop references CapCerts the verifier does not hold", missing)
    tool_name = claims["tool"]
    certs = [found[digest] for digest in refs]
    verified_certs = [
        verify_capcert(cert, anchor, now, revoked=revoked, expected_role=ROLE_CALLER, tool_name=tool_name)
        for cert in certs
    ]
    primary = verified_certs[0]
    if len(verified_certs) > 1:
        require_one_subject(verified_certs)
        require_distinct_anchors(verified_certs)
    policy = coerce_registry(anchor).policy_for(tool_name)
    if policy.kind == "require-all":
        if not policy.coverage_ok(require_distinct_anchors(verified_certs)):
            raise AnchorNotAccepted("call is not backed by every required anchor")
        granting = verified_certs
    else:
        granting = [primary]
    subject_key = load_subject_public_key(primary)
    bind_algorithm({"alg": claims["alg"]}, subject_key)
    verify_bytes(subject_key, signature, SIGNING_PREFIX + raw, kind="hop")
    issued_at = _from_epoch(claims["iat"])
    expires_at = _from_epoch(claims["exp"])
    cert_start = parse_time(primary["not_before"], what="not_before")
    if issued_at < cert_start.replace(microsecond=0) or expires_at > cert_not_after(primary):
        raise Malformed("hop lifetime is outside the CapCert lifetime")
    if issued_at > now + max_future_skew:
        raise HopFuture("hop iat is outside the future clock skew")
    if now - issued_at > freshness_window:
        raise HopStale("hop iat is outside the freshness window")
    if now >= expires_at:
        raise HopExpired("hop is expired")
    grant = claims.get("dsg")
    for cert in granting:
        _check_caller_grant(cert, tool_name, claims["scp"], claims["tdg"], grant)
    if claims["jti"] in seen:
        raise Malformed("hop chain repeats a jti")
    seen = seen | {claims["jti"]}
    parent: VerifiedHop | None = None
    chain_certs = list(certs)
    chain_hops: list[str] = []
    if "par" in claims:
        parent_token = resolver.hop(claims["par"])
        if parent_token is None:
            raise ArtifactUnknown("hop references a parent hop the verifier does not hold", [ref(KIND_HOP, claims["par"])])
        parent = _verify_chain_member(
            parent_token, resolver=resolver, anchor=anchor, now=now, revoked=revoked,
            max_future_skew=max_future_skew, freshness_window=freshness_window, depth=depth + 1, seen=seen,
        )
        _check_downstream(parent, claims)
        chain_certs.extend(parent.capcerts)
        chain_hops = [parent.token, *parent.hops]
    return VerifiedHop(
        token=token,
        digest=token_digest(token),
        jti=claims["jti"],
        alg=claims["alg"],
        tool_name=tool_name,
        scopes=tuple(claims["scp"]),
        args_digest=claims["adg"],
        tool_digest=claims["tdg"],
        audience=claims["aud"],
        ctx=claims["ctx"],
        issued_at=issued_at,
        expires_at=expires_at,
        subject_public_key=primary["subject_public_key"],
        capcert=primary,
        claims=claims,
        parent=parent,
        capcerts=tuple(chain_certs),
        hops=tuple(chain_hops),
    )


def accept_presentation(
    presentation: dict[str, Any] | Presentation,
    *,
    anchor: TrustAnchor | Any,
    cache: ArtifactCache,
    now: datetime | None = None,
    revoked: set[str] | None = None,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
) -> dict[str, list[str]]:
    """Verify every artifact in ``presentation`` and cache it (preflight).

    All or nothing: one invalid artifact rejects the whole presentation and
    nothing is cached. CapCerts must verify as caller CapCerts under ``anchor``.
    Hop tokens must verify (signature, CapCert, lifetime, chain) but are not
    audience- or request-bound and consume no nonce; they can only ever be
    used as a parent. Returns the accepted ``capcert:``/``hop:`` references.
    """
    if not isinstance(cache, ArtifactCache) and not all(
        hasattr(cache, name) for name in ("get_capcert", "get_hop", "put_capcert", "put_hop")
    ):
        raise Malformed("cache must be an ArtifactCache")
    now = utc_now() if now is None else ensure_utc(now, what="now")
    parsed = parse_presentation(presentation)
    certs: list[dict[str, Any]] = []
    for digest in parsed.capcerts:
        cert = parsed.capcert(digest)
        assert cert is not None
        certs.append(verify_capcert(cert, anchor, now, revoked=revoked, expected_role=ROLE_CALLER))
    hops: list[VerifiedHop] = []
    resolver = _Resolver(parsed, cache, now)
    for digest in parsed.hops:
        hops.append(
            _verify_chain_member(
                parsed.hops[digest], resolver=resolver, anchor=anchor, now=now, revoked=revoked,
                max_future_skew=max_future_skew, freshness_window=freshness_window, depth=1, seen=set(),
            )
        )
    accepted: list[str] = []
    for cert in certs:
        if cache.put_capcert(cert, expires_at=cert_not_after(cert), now=now):
            accepted.append(ref(KIND_CAPCERT, capcert_digest(cert)))
    for hop in hops:
        if cache.put_hop(hop.token, expires_at=hop.expires_at, now=now):
            accepted.append(ref(KIND_HOP, hop.digest))
    return {"accepted": accepted}


# ---------------------------------------------------------------------- grants


def _check_caller_grant(
    capcert: dict[str, Any],
    tool_name: str,
    scopes: list[str],
    tool_digest: str,
    downstream: dict[str, Any] | None,
) -> None:
    if tool_name not in capcert["allowed_tools"]:
        raise ScopeViolation(f"tool {tool_name!r} is not in the CapCert allowed_tools")
    if not set(scopes) <= set(capcert["allowed_scopes"]):
        raise ScopeViolation("hop scopes are not a subset of the CapCert allowed_scopes")
    pinned = capcert["tool_digests"].get(tool_name)
    if pinned is not None and not same_sha256(pinned, tool_digest):
        raise ToolPoisoned("hop tool_digest does not match the CapCert pin")
    if downstream is None:
        return
    if not set(downstream["tools"]) <= set(capcert["allowed_tools"]):
        raise DownstreamViolation("downstream tools widen the CapCert")
    if not set(downstream["scopes"]) <= set(capcert["allowed_scopes"]):
        raise DownstreamViolation("downstream scopes widen the CapCert")


def _check_downstream(parent: VerifiedHop, child: dict[str, Any]) -> None:
    grant = parent.claims.get("dsg")
    if not isinstance(grant, dict):
        raise DownstreamViolation("parent hop grants no downstream call")
    if child["tool"] not in grant["tools"]:
        raise DownstreamViolation("child tool is outside the parent downstream grant")
    if not set(child["scp"]) <= set(grant["scopes"]):
        raise DownstreamViolation("child scopes widen the parent downstream grant")
    child_grant = child.get("dsg")
    if isinstance(child_grant, dict):
        if not set(child_grant["tools"]) <= set(grant["tools"]):
            raise DownstreamViolation("child downstream tools widen the parent grant")
        if not set(child_grant["scopes"]) <= set(grant["scopes"]):
            raise DownstreamViolation("child downstream scopes widen the parent grant")
    if child["exp"] > parent.claims["exp"]:
        raise DownstreamViolation("child hop outlives the parent grant")
