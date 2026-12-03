"""Signed hop envelopes.

``hop_signature`` is a signature over the JCS encoding of the envelope with
that field removed. Verification uses the subject public key inside the
issuer-signed CapCert, and the algorithm of that key. ``signer_public_key`` or
``public_key`` on the envelope, when present, must equal that subject key and
are never the verification key. Absent ``alg`` means EdDSA. A non-Ed25519
subject key requires an explicit ``alg``, which must match the CapCert
``subject_alg``.
"""

from __future__ import annotations

import copy
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from caar_mcp.anchor import capcert_anchor_id, coerce_registry, require_distinct_anchors, require_one_subject
from caar_mcp.canonical import canonicalize, json_digest, sha256_hex
from caar_mcp.capcert import ROLE_CALLER, TrustAnchor, cert_not_after, verify_capcert
from caar_mcp.errors import (
    AnchorNotAccepted,
    ArgsDigestMismatch,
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
)
from caar_mcp.keys import (
    bind_algorithm,
    load_public_key,
    load_subject_public_key,
    public_key_b64u,
    same_digest,
    same_public_key,
    sign_bytes,
    sign_bytes_async,
    verify_bytes,
)
from caar_mcp.binding import digest_hex_ok
from caar_mcp.nonce import DEFAULT_FRESHNESS_WINDOW, AsyncNonceStore, MemoryNonceStore, NonceCache, NonceStore
from caar_mcp.signer import as_signer, signature_claims

DEFAULT_FUTURE_SKEW = timedelta(seconds=30)
from caar_mcp.timeutil import ensure_utc, format_time, parse_time, utc_now

HOP_VERSION = "caar.hop/v0"
MAX_HOP_DEPTH = 4
_ENVELOPE_KEY_FIELDS = ("signer_public_key", "public_key")
_HOP_REQUIRED = frozenset(
    {
        "v",
        "hop_id",
        "nonce",
        "issued_at",
        "expires_at",
        "capcert",
        "audience",
        "tool_name",
        "scopes",
        "args_digest",
        "tool_digest",
        "downstream",
        "parent_hop",
    }
)
_HOP_OPTIONAL = frozenset({"signer_public_key", "public_key", "backing_capcerts", "alg"})
_HOP_ALLOWED = _HOP_REQUIRED | _HOP_OPTIONAL


@dataclass(frozen=True)
class VerifiedHop:
    hop_id: str
    nonce: str
    tool_name: str
    scopes: tuple[str, ...]
    args_digest: str
    tool_digest: str
    issued_at: datetime
    expires_at: datetime
    subject_public_key: str
    capcert: dict[str, Any]
    raw: dict[str, Any]
    audience: str


def request_body_digest(body: bytes) -> str:
    if not isinstance(body, (bytes, bytearray)):
        raise Malformed("request body must be bytes")
    return sha256_hex(bytes(body))


def args_digest(arguments: dict[str, Any] | None) -> str:
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise Malformed("tool arguments must be a JSON object")
    return json_digest(arguments)


def sign_hop(
    *,
    private_key: object,
    capcert: dict[str, Any],
    anchor: TrustAnchor | Any,
    tool_name: str,
    scopes: list[str],
    arguments: dict[str, Any] | None,
    tool_digest: str,
    audience: str,
    now: datetime | None = None,
    ttl: timedelta = timedelta(seconds=60),
    downstream: dict[str, Any] | None = None,
    parent_hop: dict[str, Any] | None = None,
    hop_id: str | None = None,
    nonce: str | None = None,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
    backing_capcerts: list[dict[str, Any]] | None = None,
    include_alg: bool | None = None,
    request_body: bytes | None = None,
) -> dict[str, Any]:
    """Sign a hop with the CapCert subject's private key or ``Signer``."""
    body = _hop_body(
        private_key=private_key,
        capcert=capcert,
        anchor=anchor,
        tool_name=tool_name,
        scopes=scopes,
        arguments=arguments,
        tool_digest=tool_digest,
        audience=audience,
        now=now,
        ttl=ttl,
        downstream=downstream,
        parent_hop=parent_hop,
        hop_id=hop_id,
        nonce=nonce,
        max_future_skew=max_future_skew,
        freshness_window=freshness_window,
        backing_capcerts=backing_capcerts,
        include_alg=include_alg,
        request_body=request_body,
    )
    signed = dict(body)
    signed["hop_signature"] = sign_bytes(as_signer(private_key), canonicalize(body))
    return signed


async def sign_hop_async(
    *,
    private_key: object,
    capcert: dict[str, Any],
    anchor: TrustAnchor,
    tool_name: str,
    scopes: list[str],
    arguments: dict[str, Any] | None,
    tool_digest: str,
    audience: str,
    now: datetime | None = None,
    ttl: timedelta = timedelta(seconds=60),
    downstream: dict[str, Any] | None = None,
    parent_hop: dict[str, Any] | None = None,
    hop_id: str | None = None,
    nonce: str | None = None,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
    backing_capcerts: list[dict[str, Any]] | None = None,
    include_alg: bool | None = None,
    request_body: bytes | None = None,
) -> dict[str, Any]:
    """Async ``sign_hop``. ``sign`` may be a coroutine."""
    body = _hop_body(
        private_key=private_key,
        capcert=capcert,
        anchor=anchor,
        tool_name=tool_name,
        scopes=scopes,
        arguments=arguments,
        tool_digest=tool_digest,
        audience=audience,
        now=now,
        ttl=ttl,
        downstream=downstream,
        parent_hop=parent_hop,
        hop_id=hop_id,
        nonce=nonce,
        max_future_skew=max_future_skew,
        freshness_window=freshness_window,
        backing_capcerts=backing_capcerts,
        include_alg=include_alg,
        request_body=request_body,
    )
    signed = dict(body)
    signed["hop_signature"] = await sign_bytes_async(as_signer(private_key), canonicalize(body))
    return signed


def _hop_body(
    *,
    private_key: object,
    capcert: dict[str, Any],
    anchor: TrustAnchor,
    tool_name: str,
    scopes: list[str],
    arguments: dict[str, Any] | None,
    tool_digest: str,
    audience: str,
    now: datetime | None,
    ttl: timedelta,
    downstream: dict[str, Any] | None,
    parent_hop: dict[str, Any] | None,
    hop_id: str | None,
    nonce: str | None,
    max_future_skew: timedelta,
    freshness_window: timedelta,
    backing_capcerts: list[dict[str, Any]] | None,
    include_alg: bool | None,
    request_body: bytes | None,
) -> dict[str, Any]:
    signer = as_signer(private_key)
    now = utc_now() if now is None else ensure_utc(now, what="now")
    verified = verify_capcert(
        capcert,
        anchor,
        now,
        expected_role=ROLE_CALLER,
        tool_name=tool_name,
    )
    subject = verified["subject_public_key"]
    if not same_public_key(subject, public_key_b64u(signer)):
        raise CapCertKeyMismatch("hop signing key is not the CapCert subject")
    if not digest_hex_ok(tool_digest):
        raise Malformed("tool_digest must be lowercase sha256 hex")
    if not isinstance(audience, str) or not audience:
        raise Malformed("hop audience must be a non-empty string")
    scope_list = _string_list(scopes, "scopes")
    verified_backing = _verify_backing_capcerts(
        backing_capcerts,
        anchor=anchor,
        now=now,
        tool_name=tool_name,
        subject_public_key=verified["subject_public_key"],
    )
    if verified_backing:
        require_distinct_anchors([verified, *verified_backing])
    _check_caller_grant(verified, tool_name, scope_list, tool_digest, downstream)
    policy = coerce_registry(anchor).policy_for(tool_name)
    if policy.kind == "require-all":
        anchor_ids = require_distinct_anchors([verified, *verified_backing])
        if not policy.coverage_ok(anchor_ids):
            raise AnchorNotAccepted("call is not backed by every required anchor")
        for extra in verified_backing:
            _check_caller_grant(extra, tool_name, scope_list, tool_digest, downstream)
    issued_at = now
    expires_at = now + ttl
    cert_expiry = cert_not_after(verified)
    if expires_at > cert_expiry:
        expires_at = cert_expiry
    if expires_at <= issued_at:
        raise HopExpired("CapCert expires before the hop can be issued")
    body: dict[str, Any] = {
        "v": HOP_VERSION,
        "hop_id": hop_id or str(uuid.uuid4()),
        "nonce": nonce or secrets.token_urlsafe(16),
        "issued_at": format_time(issued_at),
        "expires_at": format_time(expires_at),
        "capcert": copy.deepcopy(verified),
        "audience": audience,
        "tool_name": tool_name,
        "scopes": scope_list,
        "args_digest": request_body_digest(request_body) if request_body is not None else args_digest(arguments),
        "tool_digest": tool_digest,
        "downstream": _downstream(downstream) if downstream is not None else None,
        "parent_hop": copy.deepcopy(parent_hop) if parent_hop is not None else None,
    }
    if verified_backing:
        body["backing_capcerts"] = verified_backing
    if not isinstance(body["hop_id"], str) or not body["hop_id"]:
        raise Malformed("hop_id must be a non-empty string")
    _check_nonce(body["nonce"])
    if parent_hop is not None:
        # Confirm the embedded grant is real before the child signs it.
        verify_hop(
            parent_hop,
            anchor=anchor,
            now=now,
            nonce_cache=NonceCache(window=freshness_window),
            record_nonce=False,
            max_future_skew=max_future_skew,
            freshness_window=freshness_window,
        )
    body.update(
        signature_claims(
            signer,
            include_alg=include_alg,
        )
    )
    return body


def verify_hop(
    hop: dict[str, Any],
    *,
    anchor: TrustAnchor | Any,
    now: datetime | None = None,
    nonce_cache: NonceStore,
    record_nonce: bool = True,
    arguments: dict[str, Any] | None = None,
    expected_audience: str | None = None,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
    revoked: set[str] | None = None,
    _depth: int = 0,
    _seen: set[str] | None = None,
) -> VerifiedHop:
    """Verify a hop. The CapCert subject key is the only hop verification key."""
    if _depth > MAX_HOP_DEPTH:
        raise Malformed("hop chain is too deep")
    if not isinstance(hop, dict):
        raise Malformed("hop must be an object")
    if expected_audience is not None and (not isinstance(expected_audience, str) or not expected_audience):
        raise Malformed("expected_audience must be a non-empty string")
    if record_nonce:
        store_window = getattr(nonce_cache, "window", None)
        if isinstance(store_window, timedelta) and store_window < freshness_window:
            raise Malformed("nonce store window must be at least the hop freshness_window")
    now = utc_now() if now is None else ensure_utc(now, what="now")
    signature = hop.get("hop_signature")
    if not isinstance(signature, str):
        raise Malformed("hop_signature is missing")
    body = {key: copy.deepcopy(value) for key, value in hop.items() if key != "hop_signature"}
    _check_hop_shape(body)
    capcert, presented = _verify_presented_caller_certs(
        body,
        anchor=anchor,
        now=now,
        revoked=revoked,
    )
    subject = capcert["subject_public_key"]
    _reject_unbound_key(body, subject)
    subject_key = load_subject_public_key(capcert)
    bind_algorithm(body, subject_key)
    verify_bytes(subject_key, signature, canonicalize(body), kind="hop")
    issued_at = parse_time(body["issued_at"], what="issued_at")
    expires_at = parse_time(body["expires_at"], what="expires_at")
    cert_expiry = cert_not_after(capcert)
    cert_start = parse_time(capcert["not_before"], what="not_before")
    if expires_at <= issued_at:
        raise Malformed("hop expires_at must be after issued_at")
    if issued_at < cert_start or expires_at > cert_expiry:
        raise Malformed("hop lifetime is outside the CapCert lifetime")
    if issued_at > now + max_future_skew:
        raise HopFuture("hop issued_at is outside the future clock skew")
    if now - issued_at > freshness_window:
        raise HopStale("hop issued_at is outside the freshness window")
    if now >= expires_at:
        raise HopExpired("hop is expired")
    if expected_audience is not None and body["audience"] != expected_audience:
        raise AudienceMismatch("hop audience does not match the verifying server")
    scopes = tuple(body["scopes"])
    for presented_cert in presented:
        _check_caller_grant(
            presented_cert,
            body["tool_name"],
            list(scopes),
            body["tool_digest"],
            body["downstream"],
        )
    seen = set() if _seen is None else set(_seen)
    if body["hop_id"] in seen:
        raise Malformed("hop chain repeats hop_id")
    seen.add(body["hop_id"])
    if body["parent_hop"] is not None:
        parent = verify_hop(
            body["parent_hop"],
            anchor=anchor,
            now=now,
            nonce_cache=nonce_cache,
            record_nonce=False,
            max_future_skew=max_future_skew,
            freshness_window=freshness_window,
            revoked=revoked,
            _depth=_depth + 1,
            _seen=seen,
        )
        _check_downstream(parent, body, expires_at)
    if arguments is not None and not same_digest(body["args_digest"], args_digest(arguments)):
        raise ArgsDigestMismatch("arguments do not match the signed args_digest")
    if record_nonce:
        if not nonce_cache.check_and_record(body["nonce"], issued_at):
            raise ReplayError("nonce was already used")
    return VerifiedHop(
        hop_id=body["hop_id"],
        nonce=body["nonce"],
        tool_name=body["tool_name"],
        scopes=scopes,
        args_digest=body["args_digest"],
        tool_digest=body["tool_digest"],
        issued_at=issued_at,
        expires_at=expires_at,
        subject_public_key=subject,
        capcert=capcert,
        raw=hop,
        audience=body["audience"],
    )


async def verify_hop_async(
    hop: dict[str, Any],
    *,
    anchor: TrustAnchor,
    now: datetime | None = None,
    nonce_store: AsyncNonceStore,
    record_nonce: bool = True,
    arguments: dict[str, Any] | None = None,
    expected_audience: str | None = None,
    max_future_skew: timedelta = DEFAULT_FUTURE_SKEW,
    freshness_window: timedelta = DEFAULT_FRESHNESS_WINDOW,
    revoked: set[str] | None = None,
) -> VerifiedHop:
    """Verify a hop, then record the nonce on ``nonce_store``.

    Signature checks stay synchronous. The async store is used only for the
    atomic check-and-record that the sync path performs on ``NonceStore``.
    """
    if record_nonce:
        store_window = getattr(nonce_store, "window", None)
        if isinstance(store_window, timedelta) and store_window < freshness_window:
            raise Malformed("nonce store window must be at least the hop freshness_window")
    verified = verify_hop(
        hop,
        anchor=anchor,
        now=now,
        nonce_cache=MemoryNonceStore(window=freshness_window),
        record_nonce=False,
        arguments=arguments,
        expected_audience=expected_audience,
        max_future_skew=max_future_skew,
        freshness_window=freshness_window,
        revoked=revoked,
    )
    if record_nonce:
        if not await nonce_store.check_and_record(verified.nonce, verified.issued_at):
            raise ReplayError("nonce was already used")
    return verified


def _reject_unbound_key(body: dict[str, Any], subject: str) -> None:
    """Envelope keys are claims, not verification keys.

    A signature that is valid under ``signer_public_key`` and invalid under the
    CapCert subject is a mismatch, not a success. A signature that is valid
    under the subject while the envelope names a different key is also a mismatch.
    """
    for field in _ENVELOPE_KEY_FIELDS:
        if field not in body:
            continue
        claimed = body[field]
        if not isinstance(claimed, str) or not same_public_key(claimed, subject):
            raise CapCertKeyMismatch(
                f"{field} does not match the CapCert subject public key; "
                "hop_signature is not checked against an envelope key"
            )


def _check_hop_shape(body: dict[str, Any]) -> None:
    unknown = set(body) - _HOP_ALLOWED
    if unknown:
        raise Malformed(f"hop has unknown fields: {', '.join(sorted(unknown))}")
    missing = _HOP_REQUIRED - set(body)
    if missing:
        raise Malformed(f"hop is missing required fields: {', '.join(sorted(missing))}")
    if body.get("v") != HOP_VERSION:
        raise Malformed("unsupported hop version")
    if "alg" in body and not isinstance(body["alg"], str):
        raise Malformed("alg must be a string")
    for field in ("hop_id", "nonce", "audience", "tool_name"):
        if not isinstance(body.get(field), str) or not body[field]:
            raise Malformed(f"hop {field} must be a non-empty string")
    _check_nonce(body["nonce"])
    if not digest_hex_ok(body.get("args_digest")) or not digest_hex_ok(body.get("tool_digest")):
        raise Malformed("hop digests must be lowercase sha256 hex")
    scopes = body.get("scopes")
    if not isinstance(scopes, list) or scopes != _string_list(scopes, "scopes"):
        raise Malformed("hop scopes must be sorted unique strings")
    if not isinstance(body.get("capcert"), dict):
        raise Malformed("hop capcert must be an object")
    if "backing_capcerts" in body:
        extras = body["backing_capcerts"]
        if not isinstance(extras, list) or not extras or not all(isinstance(item, dict) for item in extras):
            raise Malformed("backing_capcerts must be a non-empty list of CapCerts")
    downstream = body.get("downstream")
    if downstream is not None and _downstream(downstream) != downstream:
        raise Malformed("hop downstream must be sorted unique string lists")
    parent = body.get("parent_hop")
    if parent is not None and not isinstance(parent, dict):
        raise Malformed("parent_hop must be an object or null")


def _check_nonce(nonce: str) -> None:
    if len(nonce) < 22 or any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-" for ch in nonce):
        raise Malformed("nonce must be at least 128 bits of unpadded base64url")


def _downstream(value: object) -> dict[str, list[str]]:
    if not isinstance(value, dict):
        raise Malformed("downstream must be an object")
    if set(value) != {"allowed_tools", "allowed_scopes"}:
        raise Malformed("downstream has unknown fields")
    return {
        "allowed_tools": _string_list(value.get("allowed_tools"), "downstream.allowed_tools"),
        "allowed_scopes": _string_list(value.get("allowed_scopes"), "downstream.allowed_scopes"),
    }


def _string_list(values: object, what: str) -> list[str]:
    if not isinstance(values, list) or not all(isinstance(item, str) and item for item in values):
        raise Malformed(f"{what} must be a list of non-empty strings")
    if len(set(values)) != len(values):
        raise Malformed(f"{what} contains duplicates")
    return sorted(values)


def _verify_backing_capcerts(
    backing: list[dict[str, Any]] | None,
    *,
    anchor: TrustAnchor | Any,
    now: datetime,
    tool_name: str,
    subject_public_key: str,
    revoked: set[str] | None = None,
) -> list[dict[str, Any]]:
    if backing is None:
        backing = []
    if not isinstance(backing, list):
        raise Malformed("backing_capcerts must be a non-empty list of CapCerts")
    verified: list[dict[str, Any]] = []
    for cert in backing:
        extra = verify_capcert(
            cert,
            anchor,
            now,
            revoked=revoked,
            expected_role=ROLE_CALLER,
            tool_name=tool_name,
        )
        if extra["subject_public_key"] != subject_public_key:
            raise CapCertKeyMismatch("backing CapCerts must share the caller subject key")
        verified.append(extra)
    if not verified:
        return verified
    ids = [capcert_anchor_id(extra) for extra in verified]
    if len(ids) != len(set(ids)):
        raise Malformed("CapCerts repeat an anchor")
    return verified


def _verify_presented_caller_certs(
    body: dict[str, Any],
    *,
    anchor: TrustAnchor | Any,
    now: datetime,
    revoked: set[str] | None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Return the signing CapCert and every CapCert that must grant the call."""
    tool_name = body["tool_name"]
    extras = body.get("backing_capcerts") or []
    policy = coerce_registry(anchor).policy_for(tool_name)
    if policy.kind == "require-all":
        verified = [
            verify_capcert(
                cert,
                anchor,
                now,
                revoked=revoked,
                expected_role=ROLE_CALLER,
                tool_name=tool_name,
            )
            for cert in [body["capcert"], *extras]
        ]
        require_one_subject(verified)
        anchor_ids = require_distinct_anchors(verified)
        if not policy.coverage_ok(anchor_ids):
            raise AnchorNotAccepted("call is not backed by every required anchor")
        return verified[0], verified
    primary = verify_capcert(
        body["capcert"],
        anchor,
        now,
        revoked=revoked,
        expected_role=ROLE_CALLER,
        tool_name=tool_name,
    )
    verified_extras = []
    for cert in extras:
        extra = verify_capcert(
            cert,
            anchor,
            now,
            revoked=revoked,
            expected_role=ROLE_CALLER,
            tool_name=tool_name,
        )
        if extra["subject_public_key"] != primary["subject_public_key"]:
            raise CapCertKeyMismatch("backing CapCerts must share the caller subject key")
        verified_extras.append(extra)
    if verified_extras:
        require_distinct_anchors([primary, *verified_extras])
    return primary, [primary]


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
    if pinned is not None and not same_digest(pinned, tool_digest):
        raise ToolPoisoned("hop tool_digest does not match the CapCert pin")
    if downstream is None:
        return
    grant = _downstream(downstream)
    if not set(grant["allowed_tools"]) <= set(capcert["allowed_tools"]):
        raise DownstreamViolation("downstream tools widen the CapCert")
    if not set(grant["allowed_scopes"]) <= set(capcert["allowed_scopes"]):
        raise DownstreamViolation("downstream scopes widen the CapCert")


def _check_downstream(parent: VerifiedHop, child: dict[str, Any], child_expiry: datetime) -> None:
    grant = parent.raw.get("downstream")
    if not isinstance(grant, dict):
        # The signed body is what was verified. Read it from the parent envelope
        # excluding the signature so a stripped field cannot be invented.
        parent_body = {key: value for key, value in parent.raw.items() if key != "hop_signature"}
        grant = parent_body.get("downstream")
    if not isinstance(grant, dict):
        raise DownstreamViolation("parent hop grants no downstream call")
    if child["tool_name"] not in grant["allowed_tools"]:
        raise DownstreamViolation("child tool is outside the parent downstream grant")
    if not set(child["scopes"]) <= set(grant["allowed_scopes"]):
        raise DownstreamViolation("child scopes widen the parent downstream grant")
    child_grant = child.get("downstream")
    if isinstance(child_grant, dict):
        if not set(child_grant["allowed_tools"]) <= set(grant["allowed_tools"]):
            raise DownstreamViolation("child downstream tools widen the parent grant")
        if not set(child_grant["allowed_scopes"]) <= set(grant["allowed_scopes"]):
            raise DownstreamViolation("child downstream scopes widen the parent grant")
    if child_expiry > parent.expires_at:
        raise DownstreamViolation("child hop outlives the parent grant")
