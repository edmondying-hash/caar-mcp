"""CapCert: an issuer-signed capability certificate bound to an Ed25519 subject key.

The signature is verified against the configured trust anchor. A public key
carried inside the certificate is never the verification key. If the document
contains ``issuer_public_key``, it must equal the anchor or verification fails.
"""

from __future__ import annotations

import copy
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from caar_mcp.canonical import canonicalize
from caar_mcp.errors import (
    CapCertEpochMismatch,
    CapCertExpired,
    CapCertKeyMismatch,
    CapCertNotYetValid,
    CapCertRevoked,
    Malformed,
    RoleViolation,
)
from caar_mcp.keys import (
    load_public_key,
    public_key_b64u,
    same_public_key,
    sign_bytes,
    verify_bytes,
)
from caar_mcp.binding import digest_hex_ok
from caar_mcp.timeutil import ensure_utc, format_time, parse_time, utc_now

CAPCERT_VERSION = "caar.capcert/v0"
DEFAULT_CAPCERT_LIFETIME = timedelta(hours=24)

ROLE_CALLER = "caller"
ROLE_SERVER = "server"
VALID_ROLES = frozenset({ROLE_CALLER, ROLE_SERVER})

_CAPCERT_REQUIRED = frozenset(
    {
        "v",
        "cert_id",
        "issuer_id",
        "subject_id",
        "subject_public_key",
        "epoch",
        "not_before",
        "allowed_tools",
        "allowed_scopes",
        "tool_digests",
    }
)
_CAPCERT_OPTIONAL = frozenset({"not_after", "expires_at", "role", "issuer_public_key"})
_CAPCERT_ALLOWED = _CAPCERT_REQUIRED | _CAPCERT_OPTIONAL


@dataclass(frozen=True)
class TrustAnchor:
    """Out-of-band issuer identity. Not read from the certificate."""

    issuer_id: str
    public_key: Ed25519PublicKey
    epoch: int

    def __post_init__(self) -> None:
        if not isinstance(self.issuer_id, str) or not self.issuer_id:
            raise Malformed("issuer_id must be a non-empty string")
        if isinstance(self.epoch, bool) or not isinstance(self.epoch, int) or self.epoch < 0:
            raise Malformed("epoch must be a non-negative integer")
        if not isinstance(self.public_key, Ed25519PublicKey):
            raise Malformed("trust anchor public_key must be an Ed25519 public key")


def _string_set(values: object, *, what: str) -> list[str]:
    if not isinstance(values, list) or not all(isinstance(item, str) and item for item in values):
        raise Malformed(f"{what} must be a list of non-empty strings")
    if len(set(values)) != len(values):
        raise Malformed(f"{what} contains duplicates")
    return sorted(values)


def issue_capcert(
    *,
    issuer_private_key: Ed25519PrivateKey,
    issuer_id: str,
    subject_id: str,
    subject_public_key: str,
    epoch: int,
    not_before: datetime,
    expires_at: datetime | None = None,
    not_after: datetime | None = None,
    lifetime: timedelta = DEFAULT_CAPCERT_LIFETIME,
    allowed_tools: list[str],
    allowed_scopes: list[str],
    tool_digests: dict[str, str] | None = None,
    cert_id: str | None = None,
    role: str | None = None,
) -> dict[str, Any]:
    """Sign a CapCert with the issuer key. The subject key is inside the signed body."""
    if not isinstance(issuer_private_key, Ed25519PrivateKey):
        raise Malformed("issuer_private_key must be an Ed25519 private key")
    if not isinstance(issuer_id, str) or not issuer_id:
        raise Malformed("issuer_id must be a non-empty string")
    if not isinstance(subject_id, str) or not subject_id:
        raise Malformed("subject_id must be a non-empty string")
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise Malformed("epoch must be a non-negative integer")
    if role is not None and (not isinstance(role, str) or role not in VALID_ROLES):
        raise Malformed("CapCert role must be 'caller' or 'server'")
    # Reject a key we cannot load. The bytes are what the signature covers.
    load_public_key(subject_public_key)
    not_before = ensure_utc(not_before, what="not_before")
    end = _resolve_not_after(not_before, expires_at, not_after, lifetime)
    if end <= not_before:
        raise Malformed("not_after must be after not_before")
    tools = _string_set(allowed_tools, what="allowed_tools")
    scopes = _string_set(allowed_scopes, what="allowed_scopes")
    digests = _normalize_digests(tool_digests or {}, tools)
    body: dict[str, Any] = {
        "v": CAPCERT_VERSION,
        "cert_id": cert_id or str(uuid.uuid4()),
        "issuer_id": issuer_id,
        "subject_id": subject_id,
        "subject_public_key": subject_public_key,
        "epoch": epoch,
        "not_before": format_time(not_before),
        "not_after": format_time(end),
        # Same instant as not_after. Kept so v0 callers and hop lifetime checks
        # that read expires_at still see the signed end.
        "expires_at": format_time(end),
        "allowed_tools": tools,
        "allowed_scopes": scopes,
        "tool_digests": digests,
    }
    if role is not None:
        body["role"] = role
    if not isinstance(body["cert_id"], str) or not body["cert_id"]:
        raise Malformed("cert_id must be a non-empty string")
    signed = dict(body)
    signed["signature"] = sign_bytes(issuer_private_key, canonicalize(body))
    return signed


def _normalize_digests(digests: object, tools: list[str]) -> dict[str, str]:
    if not isinstance(digests, dict):
        raise Malformed("tool_digests must be an object")
    clean: dict[str, str] = {}
    for name, digest in digests.items():
        if not isinstance(name, str) or name not in tools:
            raise Malformed("tool_digests keys must be members of allowed_tools")
        if not digest_hex_ok(digest):
            raise Malformed("tool_digests values must be lowercase sha256 hex")
        clean[name] = digest
    return clean


def load_revocation_list(path: str | Path) -> set[str]:
    """Load revoked CapCert ids from a JSON list or ``{"revoked": [...]}``."""
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise Malformed("revocation file is not readable JSON") from exc
    if isinstance(raw, dict):
        values = raw.get("revoked", raw.get("cert_ids"))
        if values is None:
            raise Malformed("revocation file needs a revoked list")
    elif isinstance(raw, list):
        values = raw
    else:
        raise Malformed("revocation file must be a list or an object")
    if not isinstance(values, list) or not all(isinstance(item, str) and item for item in values):
        raise Malformed("revoked cert ids must be non-empty strings")
    return set(values)


def cert_not_after(cert: dict[str, Any]) -> datetime:
    """Signed end of a CapCert. ``not_after`` wins; ``expires_at`` must match it."""
    not_after = cert.get("not_after")
    expires_at = cert.get("expires_at")
    if not_after is None and expires_at is None:
        raise Malformed("CapCert needs not_after or expires_at")
    end = parse_time(not_after if not_after is not None else expires_at, what="not_after")
    if not_after is not None and expires_at is not None:
        other = parse_time(expires_at, what="expires_at")
        if other != end:
            raise Malformed("not_after and expires_at disagree")
    return end


def verify_capcert(
    cert: dict[str, Any],
    anchor: TrustAnchor,
    now: datetime | None = None,
    *,
    revoked: set[str] | None = None,
    expected_role: str | None = None,
    require_role: bool = False,
) -> dict[str, Any]:
    """Verify ``cert`` under ``anchor``. Returns a deep copy of the document.

    The anchor public key is the only key that can make the signature succeed.
    """
    if not isinstance(cert, dict):
        raise Malformed("CapCert must be an object")
    if not isinstance(anchor, TrustAnchor):
        raise Malformed("anchor must be a TrustAnchor")
    if expected_role is not None and (not isinstance(expected_role, str) or expected_role not in VALID_ROLES):
        raise Malformed("expected_role must be 'caller' or 'server'")
    now = utc_now() if now is None else ensure_utc(now, what="now")
    signature = cert.get("signature")
    if not isinstance(signature, str):
        raise Malformed("CapCert signature is missing")
    body = {key: copy.deepcopy(value) for key, value in cert.items() if key != "signature"}
    _check_shape(body)
    echoed = body.get("issuer_public_key")
    if echoed is not None and not same_public_key(str(echoed), public_key_b64u(anchor.public_key)):
        raise CapCertKeyMismatch("issuer_public_key does not match the trust anchor")
    verify_bytes(anchor.public_key, signature, canonicalize(body), kind="capcert")
    if body["issuer_id"] != anchor.issuer_id:
        raise CapCertKeyMismatch("issuer_id does not match the trust anchor")
    if body["epoch"] != anchor.epoch:
        raise CapCertEpochMismatch(
            f"CapCert epoch {body['epoch']} does not match anchor epoch {anchor.epoch}"
        )
    if revoked is not None and body["cert_id"] in revoked:
        raise CapCertRevoked("CapCert is revoked")
    not_before = parse_time(body["not_before"], what="not_before")
    end = cert_not_after(body)
    if end <= not_before:
        raise Malformed("not_after must be after not_before")
    if now < not_before:
        raise CapCertNotYetValid("CapCert is not yet valid")
    if now >= end:
        raise CapCertExpired("CapCert is expired")
    if expected_role is not None:
        actual_role = body.get("role")
        if actual_role is None:
            if require_role:
                raise RoleViolation(f"CapCert is missing required role {expected_role!r}")
        elif actual_role != expected_role:
            raise RoleViolation(
                f"CapCert role {actual_role!r} does not match expected role {expected_role!r}"
            )
    verified = dict(body)
    verified["signature"] = signature
    return verified


def _check_shape(body: dict[str, Any]) -> None:
    unknown = set(body) - _CAPCERT_ALLOWED
    if unknown:
        raise Malformed(f"CapCert has unknown fields: {', '.join(sorted(unknown))}")
    if body.get("v") != CAPCERT_VERSION:
        raise Malformed("unsupported CapCert version")
    for field in ("cert_id", "issuer_id", "subject_id", "subject_public_key"):
        if not isinstance(body.get(field), str) or not body[field]:
            raise Malformed(f"CapCert {field} must be a non-empty string")
    load_public_key(body["subject_public_key"])
    epoch = body.get("epoch")
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise Malformed("CapCert epoch must be a non-negative integer")
    if "role" in body:
        role = body["role"]
        if not isinstance(role, str) or role not in VALID_ROLES:
            raise Malformed("CapCert role must be 'caller' or 'server'")
    tools = body.get("allowed_tools")
    scopes = body.get("allowed_scopes")
    if tools != _string_set(tools, what="allowed_tools"):
        raise Malformed("allowed_tools must be sorted unique strings")
    if scopes != _string_set(scopes, what="allowed_scopes"):
        raise Malformed("allowed_scopes must be sorted unique strings")
    digests = body.get("tool_digests")
    if digests != _normalize_digests(digests, tools):
        raise Malformed("tool_digests must be a sorted-ready map of pinned tools")
    # _normalize_digests does not require sorted keys; JCS sorts them. Reject
    # non-string keys and bad digests via the equality check above. A dict with
    # the same pairs compares equal regardless of insertion order.


def _resolve_not_after(
    not_before: datetime,
    expires_at: datetime | None,
    not_after: datetime | None,
    lifetime: timedelta,
) -> datetime:
    if lifetime <= timedelta(0):
        raise Malformed("lifetime must be positive")
    if expires_at is not None and not_after is not None:
        left = ensure_utc(expires_at, what="expires_at").replace(microsecond=0)
        right = ensure_utc(not_after, what="not_after").replace(microsecond=0)
        if left != right:
            raise Malformed("not_after and expires_at must be the same instant")
        return right
    if not_after is not None:
        return ensure_utc(not_after, what="not_after")
    if expires_at is not None:
        return ensure_utc(expires_at, what="expires_at")
    return not_before + lifetime


def default_window(now: datetime, *, ttl: timedelta = timedelta(hours=1)) -> tuple[datetime, datetime]:
    now = ensure_utc(now, what="now")
    return now - timedelta(seconds=1), now + ttl
