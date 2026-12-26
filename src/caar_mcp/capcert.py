"""CapCert: an issuer-signed capability certificate bound to a subject key.

The signature is verified against the configured trust anchor. A public key
carried inside the certificate is never the verification key. If the document
contains ``issuer_public_key``, it must equal the selected anchor key or
verification fails. ``issuer_key_id`` only chooses which anchor key to try.
``alg`` must match that key. Absent ``alg`` means EdDSA.
"""

from __future__ import annotations

import copy
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from caar_mcp.anchor import (
    TenTrustBackend,
    capcert_anchor_id,
    coerce_registry,
    parse_anchor_id,
    require_distinct_anchors,
    require_one_subject,
)
from caar_mcp.canonical import canonicalize
from caar_mcp.events import EventCallback, emit
from caar_mcp.errors import (
    AnchorNotAccepted,
    CapCertEpochMismatch,
    CapCertExpired,
    CapCertKeyMismatch,
    CapCertNotYetValid,
    CapCertRevoked,
    Malformed,
    RevocationExpired,
    RevocationNotYetValid,
    RoleViolation,
    UnknownKeyId,
)
from caar_mcp.keys import (
    PublicKey,
    bind_algorithm,
    bind_subject_algorithm,
    is_supported_public_key,
    load_public_key,
    load_subject_public_key,
    public_key_b64u,
    same_public_key,
    sign_bytes,
    sign_bytes_async,
    verify_bytes,
)
from caar_mcp.signer import as_signer, signature_claims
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
        "role",
        "epoch",
        "not_before",
        "allowed_tools",
        "allowed_scopes",
        "tool_digests",
    }
)
_CAPCERT_OPTIONAL = frozenset(
    {
        "not_after",
        "expires_at",
        "issuer_public_key",
        "anchor",
        "issuer_party_id",
        "alg",
        "subject_alg",
        "issuer_key_id",
    }
)
_CAPCERT_ALLOWED = _CAPCERT_REQUIRED | _CAPCERT_OPTIONAL


@dataclass(frozen=True)
class TrustAnchorKey:
    """One issuer public key addressed by ``issuer_key_id`` during rotation."""

    public_key: PublicKey
    key_id: str

    def __post_init__(self) -> None:
        if not is_supported_public_key(self.public_key):
            raise Malformed("trust anchor key must be a supported public key (Ed25519, P-256, or a PQ alg)")
        if not isinstance(self.key_id, str) or not self.key_id:
            raise Malformed("trust anchor key_id must be a non-empty string")


@dataclass(frozen=True)
class TrustAnchor:
    """Out-of-band issuer identity. Not read from the certificate.

    ``public_key`` is the primary key, used when a CapCert omits
    ``issuer_key_id``. ``keys`` holds additional rotation keys. A certificate
    that sets ``issuer_key_id`` verifies under that key only. The id is not
    itself a key, and verification does not search the other keys.
    """

    issuer_id: str
    public_key: PublicKey
    epoch: int
    key_id: str | None = None
    keys: tuple[TrustAnchorKey, ...] = ()
    #: Number of earlier epochs still accepted during a rollover (``epoch - grace`` .. ``epoch``).
    epoch_grace: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.issuer_id, str) or not self.issuer_id:
            raise Malformed("issuer_id must be a non-empty string")
        if isinstance(self.epoch, bool) or not isinstance(self.epoch, int) or self.epoch < 0:
            raise Malformed("epoch must be a non-negative integer")
        if (
            isinstance(self.epoch_grace, bool)
            or not isinstance(self.epoch_grace, int)
            or self.epoch_grace < 0
        ):
            raise Malformed("epoch_grace must be a non-negative integer")
        if not is_supported_public_key(self.public_key):
            raise Malformed("trust anchor public_key must be a supported public key (Ed25519, P-256, or a PQ alg)")
        if self.key_id is not None and (not isinstance(self.key_id, str) or not self.key_id):
            raise Malformed("trust anchor key_id must be a non-empty string")
        if isinstance(self.keys, str) or not isinstance(self.keys, tuple):
            raise Malformed("trust anchor keys must be a tuple of TrustAnchorKey")
        seen: set[str] = set()
        if self.key_id is not None:
            seen.add(self.key_id)
        for item in self.keys:
            if not isinstance(item, TrustAnchorKey):
                raise Malformed("trust anchor keys must be TrustAnchorKey values")
            if item.key_id in seen:
                raise Malformed("trust anchor key ids must be unique")
            seen.add(item.key_id)

    def public_key_for(self, key_id: str | None) -> PublicKey:
        """Select the verification key. ``None`` is the primary key."""
        if key_id is None:
            return self.public_key
        if not isinstance(key_id, str) or not key_id:
            raise Malformed("issuer_key_id must be a non-empty string")
        if self.key_id is not None and self.key_id == key_id:
            return self.public_key
        for item in self.keys:
            if item.key_id == key_id:
                return item.public_key
        raise UnknownKeyId(f"unknown issuer_key_id {key_id!r}")


def _string_set(values: object, *, what: str) -> list[str]:
    if not isinstance(values, list) or not all(isinstance(item, str) and item for item in values):
        raise Malformed(f"{what} must be a list of non-empty strings")
    if len(set(values)) != len(values):
        raise Malformed(f"{what} contains duplicates")
    return sorted(values)


def issue_capcert(
    *,
    issuer_private_key: object,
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
    role: str,
    tool_digests: dict[str, str] | None = None,
    cert_id: str | None = None,
    anchor: str | None = None,
    issuer_party_id: str | None = None,
    include_alg: bool | None = None,
    issuer_key_id: str | None = None,
    subject_alg: str | None = None,
) -> dict[str, Any]:
    """Sign a CapCert with the issuer key. The subject key is inside the signed body."""
    body = _capcert_body(
        issuer_private_key=issuer_private_key,
        issuer_id=issuer_id,
        subject_id=subject_id,
        subject_public_key=subject_public_key,
        epoch=epoch,
        not_before=not_before,
        expires_at=expires_at,
        not_after=not_after,
        lifetime=lifetime,
        allowed_tools=allowed_tools,
        allowed_scopes=allowed_scopes,
        role=role,
        tool_digests=tool_digests,
        cert_id=cert_id,
        anchor=anchor,
        issuer_party_id=issuer_party_id,
        include_alg=include_alg,
        issuer_key_id=issuer_key_id,
        subject_alg=subject_alg,
    )
    signer = as_signer(issuer_private_key)
    signed = dict(body)
    signed["signature"] = sign_bytes(signer, canonicalize(body))
    return signed


async def issue_capcert_async(
    *,
    issuer_private_key: object,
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
    role: str,
    tool_digests: dict[str, str] | None = None,
    cert_id: str | None = None,
    anchor: str | None = None,
    issuer_party_id: str | None = None,
    include_alg: bool | None = None,
    issuer_key_id: str | None = None,
    subject_alg: str | None = None,
) -> dict[str, Any]:
    """Async ``issue_capcert``. The signer may implement ``sign`` as a coroutine."""
    body = _capcert_body(
        issuer_private_key=issuer_private_key,
        issuer_id=issuer_id,
        subject_id=subject_id,
        subject_public_key=subject_public_key,
        epoch=epoch,
        not_before=not_before,
        expires_at=expires_at,
        not_after=not_after,
        lifetime=lifetime,
        allowed_tools=allowed_tools,
        allowed_scopes=allowed_scopes,
        role=role,
        tool_digests=tool_digests,
        cert_id=cert_id,
        anchor=anchor,
        issuer_party_id=issuer_party_id,
        include_alg=include_alg,
        issuer_key_id=issuer_key_id,
        subject_alg=subject_alg,
    )
    signer = as_signer(issuer_private_key)
    signed = dict(body)
    signed["signature"] = await sign_bytes_async(signer, canonicalize(body))
    return signed


def _capcert_body(
    *,
    issuer_private_key: object,
    issuer_id: str,
    subject_id: str,
    subject_public_key: str,
    epoch: int,
    not_before: datetime,
    expires_at: datetime | None,
    not_after: datetime | None,
    lifetime: timedelta,
    allowed_tools: list[str],
    allowed_scopes: list[str],
    role: str,
    tool_digests: dict[str, str] | None,
    cert_id: str | None,
    anchor: str | None,
    issuer_party_id: str | None,
    include_alg: bool | None,
    issuer_key_id: str | None,
    subject_alg: str | None = None,
) -> dict[str, Any]:
    signer = as_signer(issuer_private_key)
    if not isinstance(issuer_id, str) or not issuer_id:
        raise Malformed("issuer_id must be a non-empty string")
    if not isinstance(subject_id, str) or not subject_id:
        raise Malformed("subject_id must be a non-empty string")
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise Malformed("epoch must be a non-negative integer")
    if not isinstance(role, str) or role not in VALID_ROLES:
        raise Malformed("CapCert role must be 'caller' or 'server'")
    # Reject a key we cannot load. The bytes are what the signature covers.
    # ``subject_alg`` is only needed for SLH-DSA (32 bytes, same as Ed25519);
    # otherwise the length types the key. A given subject_alg must match it.
    subject_key = load_public_key(subject_public_key, alg=subject_alg)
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
        "role": role,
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
    if not isinstance(body["cert_id"], str) or not body["cert_id"]:
        raise Malformed("cert_id must be a non-empty string")
    # Omitted anchor is ``ten`` on verify. Issuance leaves it off unless the
    # caller names one, so v0.4 certificates stay byte-identical.
    if anchor is not None:
        body["anchor"] = parse_anchor_id(anchor)
    if issuer_party_id is not None:
        if not isinstance(issuer_party_id, str) or not issuer_party_id:
            raise Malformed("issuer_party_id must be a non-empty string")
        if issuer_party_id != issuer_id:
            raise Malformed("issuer_party_id does not match issuer_id")
        body["issuer_party_id"] = issuer_party_id
    body.update(
        signature_claims(
            signer,
            include_alg=include_alg,
            key_id=issuer_key_id,
            key_id_field="issuer_key_id",
        )
    )
    from caar_mcp.keys import algorithm_of_public_key, ALG_EDDSA

    resolved_subject_alg = algorithm_of_public_key(subject_key)
    if subject_alg is not None and subject_alg != resolved_subject_alg:
        raise Malformed("subject_alg does not match the subject public key")
    if resolved_subject_alg != ALG_EDDSA:
        body["subject_alg"] = resolved_subject_alg
    elif include_alg:
        body["subject_alg"] = ALG_EDDSA
    return body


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


REVOCATION_LIST_VERSION = "caar.revocations/v0"
_REVOCATION_REQUIRED = frozenset({"v", "issuer_id", "issued_at", "not_after", "revoked"})
_REVOCATION_OPTIONAL = frozenset({"alg", "issuer_key_id"})


def _revoked_ids(revoked: object) -> list[str]:
    if isinstance(revoked, (str, bytes)) or not isinstance(revoked, (list, tuple, set, frozenset)):
        raise Malformed("revoked cert ids must be a list of non-empty strings")
    ids: list[str] = []
    for item in revoked:
        if not isinstance(item, str) or not item:
            raise Malformed("revoked cert ids must be non-empty strings")
        if item in ids:
            raise Malformed("revoked cert ids contain duplicates")
        ids.append(item)
    return sorted(ids)


def sign_revocation_list(
    *,
    private_key: object,
    issuer_id: str,
    revoked: object,
    issued_at: datetime | None = None,
    lifetime: timedelta = timedelta(days=7),
    not_after: datetime | None = None,
    include_alg: bool | None = None,
    issuer_key_id: str | None = None,
) -> dict[str, Any]:
    """Sign a revocation list document with the issuer key.

    The returned ``caar.revocations/v0`` object carries the sorted cert ids
    and a signature over its canonical body. Consumers verify it with
    :func:`verify_revocation_list` before passing the ids to
    ``verify_capcert(..., revoked=...)``.
    """
    signer = as_signer(private_key)
    if not isinstance(issuer_id, str) or not issuer_id:
        raise Malformed("revocation list issuer_id must be a non-empty string")
    ids = _revoked_ids(revoked)
    now = utc_now() if issued_at is None else ensure_utc(issued_at, what="issued_at")
    end = now + lifetime if not_after is None else ensure_utc(not_after, what="not_after")
    if end <= now:
        raise Malformed("revocation list not_after must be after issued_at")
    body: dict[str, Any] = {
        "v": REVOCATION_LIST_VERSION,
        "issuer_id": issuer_id,
        "issued_at": format_time(now),
        "not_after": format_time(end),
        "revoked": ids,
    }
    body.update(
        signature_claims(
            signer,
            include_alg=include_alg,
            key_id=issuer_key_id,
            key_id_field="issuer_key_id",
        )
    )
    signed = dict(body)
    signed["signature"] = sign_bytes(signer, canonicalize(body))
    return signed


async def sign_revocation_list_async(
    *,
    private_key: object,
    issuer_id: str,
    revoked: object,
    issued_at: datetime | None = None,
    lifetime: timedelta = timedelta(days=7),
    not_after: datetime | None = None,
    include_alg: bool | None = None,
    issuer_key_id: str | None = None,
) -> dict[str, Any]:
    """Async :func:`sign_revocation_list`. The signer may implement ``sign_async``."""
    signer = as_signer(private_key)
    if not isinstance(issuer_id, str) or not issuer_id:
        raise Malformed("revocation list issuer_id must be a non-empty string")
    ids = _revoked_ids(revoked)
    now = utc_now() if issued_at is None else ensure_utc(issued_at, what="issued_at")
    end = now + lifetime if not_after is None else ensure_utc(not_after, what="not_after")
    if end <= now:
        raise Malformed("revocation list not_after must be after issued_at")
    body: dict[str, Any] = {
        "v": REVOCATION_LIST_VERSION,
        "issuer_id": issuer_id,
        "issued_at": format_time(now),
        "not_after": format_time(end),
        "revoked": ids,
    }
    body.update(
        signature_claims(
            signer,
            include_alg=include_alg,
            key_id=issuer_key_id,
            key_id_field="issuer_key_id",
        )
    )
    signed = dict(body)
    signed["signature"] = await sign_bytes_async(signer, canonicalize(body))
    return signed


def verify_revocation_list(
    document: dict[str, Any],
    *,
    anchor: TrustAnchor | None = None,
    public_key: object | None = None,
    issuer_id: str | None = None,
    now: datetime | None = None,
    max_future_skew: timedelta = timedelta(seconds=60),
) -> set[str]:
    """Verify a signed ``caar.revocations/v0`` document and return its cert ids.

    Provide ``anchor`` (the issuer's ``TrustAnchor``) or an explicit
    ``public_key``. If ``anchor`` is given, its issuer id must match the
    document and its key (or a ``keys`` entry named by ``issuer_key_id``) is
    the verification key.
    """
    if not isinstance(document, dict):
        raise Malformed("revocation list must be an object")
    signature = document.get("signature")
    if not isinstance(signature, str):
        raise Malformed("revocation list signature is missing")
    body = {key: copy.deepcopy(value) for key, value in document.items() if key != "signature"}
    if not _REVOCATION_REQUIRED <= set(body) <= (_REVOCATION_REQUIRED | _REVOCATION_OPTIONAL):
        raise Malformed("revocation list has unknown or missing fields")
    if body.get("v") != REVOCATION_LIST_VERSION:
        raise Malformed("unsupported revocation list version")
    doc_issuer = body.get("issuer_id")
    if not isinstance(doc_issuer, str) or not doc_issuer:
        raise Malformed("revocation list issuer_id must be a non-empty string")
    key_id = body.get("issuer_key_id")
    if key_id is not None and (not isinstance(key_id, str) or not key_id):
        raise Malformed("issuer_key_id must be a non-empty string")
    if "alg" in body and not isinstance(body["alg"], str):
        raise Malformed("alg must be a string")
    ids = _revoked_ids(body.get("revoked"))
    if ids != body.get("revoked"):
        raise Malformed("revocation list revoked ids must be sorted")
    if anchor is not None:
        if not isinstance(anchor, TrustAnchor):
            raise Malformed("anchor must be a TrustAnchor")
        if doc_issuer != anchor.issuer_id:
            raise CapCertKeyMismatch("revocation list issuer_id does not match the trust anchor")
        if issuer_id is not None and doc_issuer != issuer_id:
            raise CapCertKeyMismatch("revocation list issuer_id does not match the expected issuer")
        selected = None
        if key_id is None:
            selected = anchor.public_key
        else:
            if anchor.key_id == key_id:
                selected = anchor.public_key
            else:
                selected = next((item.public_key for item in anchor.keys if item.key_id == key_id), None)
            if selected is None:
                # The key id is a hint; fall back to the primary anchor key and
                # let signature verification decide.
                selected = anchor.public_key
        key = selected
    elif public_key is not None:
        if issuer_id is not None and doc_issuer != issuer_id:
            raise CapCertKeyMismatch("revocation list issuer_id does not match the expected issuer")
        key = public_key if is_supported_public_key(public_key) else load_public_key(str(public_key))
    else:
        raise Malformed("revocation list verification requires an anchor or public_key")
    bind_algorithm(body, key)
    verify_bytes(key, signature, canonicalize(body), kind="revocation")
    issued_at = parse_time(body.get("issued_at"), what="issued_at")
    not_after = parse_time(body.get("not_after"), what="not_after")
    if not_after <= issued_at:
        raise Malformed("revocation list not_after must be after issued_at")
    now = utc_now() if now is None else ensure_utc(now, what="now")
    if issued_at > now + max_future_skew:
        raise RevocationNotYetValid("revocation list issued_at is outside the future clock skew")
    if now >= not_after:
        raise RevocationExpired("revocation list not_after has passed")
    return set(ids)


def load_revocation_list(
    path: str | Path,
    *,
    anchor: TrustAnchor | None = None,
    public_key: object | None = None,
    issuer_id: str | None = None,
    now: datetime | None = None,
    max_future_skew: timedelta = timedelta(seconds=60),
    require_signed: bool = False,
) -> set[str]:
    """Load revoked CapCert ids from a JSON file.

    A signed ``caar.revocations/v0`` document is verified with ``anchor`` or
    ``public_key``. A legacy unsigned list or ``{"revoked": [...]}`` object is
    accepted only when no verification key was supplied and ``require_signed``
    is false; prefer :func:`sign_revocation_list` for new deployments.
    """
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise Malformed("revocation file is not readable JSON") from exc
    if isinstance(raw, dict) and ("signature" in raw or raw.get("v") == REVOCATION_LIST_VERSION):
        return verify_revocation_list(
            raw,
            anchor=anchor,
            public_key=public_key,
            issuer_id=issuer_id,
            now=now,
            max_future_skew=max_future_skew,
        )
    if require_signed or anchor is not None or public_key is not None:
        raise Malformed("revocation file is not a signed revocation list")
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


def load_signed_revocation_list(
    path: str | Path,
    *,
    anchor: TrustAnchor | None = None,
    public_key: object | None = None,
    issuer_id: str | None = None,
    now: datetime | None = None,
    max_future_skew: timedelta = timedelta(seconds=60),
) -> set[str]:
    """Load a signed revocation list, refusing unsigned files."""
    return load_revocation_list(
        path,
        anchor=anchor,
        public_key=public_key,
        issuer_id=issuer_id,
        now=now,
        max_future_skew=max_future_skew,
        require_signed=True,
    )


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


def _epoch_in_window(epoch: int, current: int, grace: int) -> bool:
    return current - grace <= epoch <= current


def verify_capcert(
    cert: dict[str, Any],
    anchor: TrustAnchor | Any,
    now: datetime | None = None,
    *,
    revoked: set[str] | None = None,
    expected_role: str | None = None,
    tool_name: str | None = None,
    enforce_policy: bool = True,
    on_event: EventCallback | None = None,
) -> dict[str, Any]:
    cert_id = cert.get("cert_id") if isinstance(cert, dict) else None
    try:
        result = _verify_capcert(
            cert, anchor, now, revoked=revoked, expected_role=expected_role,
            tool_name=tool_name, enforce_policy=enforce_policy,
        )
    except Exception as exc:
        emit(
            on_event, "capcert_rejected",
            code=getattr(exc, "code", "error"), message=str(exc), cert_id=cert_id,
        )
        raise
    emit(
        on_event, "capcert_verified",
        cert_id=result.get("cert_id"), issuer_id=result.get("issuer_id"),
        role=result.get("role"), subject_id=result.get("subject_id"),
    )
    return result


def _verify_capcert(
    cert: dict[str, Any],
    anchor: TrustAnchor | Any,
    now: datetime | None = None,
    *,
    revoked: set[str] | None = None,
    expected_role: str | None = None,
    tool_name: str | None = None,
    enforce_policy: bool = True,
) -> dict[str, Any]:
    """Verify ``cert`` under ``anchor``. Returns a deep copy of the document.

    ``anchor`` is a ``TrustAnchor`` or a ``TrustAnchorRegistry``. A bare
    ``TrustAnchor`` is accept-ten-only. The verification key comes from that
    backend. A public key carried inside the certificate is never the
    verification key by itself.

    ``require-all`` coverage is a property of a call, not of this single
    certificate. This function checks that the certificate's anchor is one
    the policy accepts. Hop and server call paths check that every required
    anchor was presented.
    """
    if not isinstance(cert, dict):
        raise Malformed("CapCert must be an object")
    registry = coerce_registry(anchor)
    if expected_role is not None and (not isinstance(expected_role, str) or expected_role not in VALID_ROLES):
        raise Malformed("expected_role must be 'caller' or 'server'")
    if tool_name is not None and (not isinstance(tool_name, str) or not tool_name):
        raise Malformed("tool_name must be a non-empty string")
    now = utc_now() if now is None else ensure_utc(now, what="now")
    signature = cert.get("signature")
    if not isinstance(signature, str):
        raise Malformed("CapCert signature is missing")
    body = {key: copy.deepcopy(value) for key, value in cert.items() if key != "signature"}
    _check_shape(body)
    bind_subject_algorithm(body)
    anchor_id = capcert_anchor_id(body)
    # Re-read keys so a cache that gained an overlapping issuer fails closed.
    registry.assert_exclusive_keys()
    if enforce_policy:
        registry.enforce_member(anchor_id, tool_name)
    backend = registry.require(anchor_id)
    if isinstance(backend, TenTrustBackend) and backend.legacy_single_key and "issuer_party_id" not in body:
        # Same order as v0.4: echoed key, signature, issuer id, epoch.
        # One TrustAnchor is a one-party registry and takes this path.
        echoed = body.get("issuer_public_key")
        anchor_key = public_key_b64u(backend.anchor.public_key)
        if echoed is not None and not same_public_key(str(echoed), anchor_key):
            raise CapCertKeyMismatch("issuer_public_key does not match the trust anchor")
        selected = backend.anchor.public_key
        bind_algorithm(body, selected)
        verify_bytes(selected, signature, canonicalize(body), kind="capcert")
        if body["issuer_id"] != backend.anchor.issuer_id:
            raise CapCertKeyMismatch("issuer_id does not match the trust anchor")
        if not _epoch_in_window(
            body["epoch"], backend.anchor.epoch, backend.anchor.epoch_grace
        ):
            raise CapCertEpochMismatch(
                f"CapCert epoch {body['epoch']} is outside the accepted anchor epoch window "
                f"({backend.anchor.epoch - backend.anchor.epoch_grace}..{backend.anchor.epoch})"
            )
    else:
        verification_key = backend.trust(
            issuer_public_key=body.get("issuer_public_key")
            if isinstance(body.get("issuer_public_key"), str)
            else None,
            subject_id=body["subject_id"],
            subject_public_key=body["subject_public_key"],
            role=body["role"],
            scopes=body["allowed_scopes"],
            now=now,
            cert=body,
        )
        # A backend may return a typed key (needed for SLH-DSA issuers, whose
        # 32-byte keys cannot be typed by length) or a base64url string.
        if is_supported_public_key(verification_key):
            selected = verification_key
        else:
            selected = load_public_key(verification_key)
        bind_algorithm(body, selected)
        verify_bytes(selected, signature, canonicalize(body), kind="capcert")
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
    if expected_role is not None and body["role"] != expected_role:
        raise RoleViolation(
            f"CapCert role {body['role']!r} does not match expected role {expected_role!r}"
        )
    verified = dict(body)
    verified["signature"] = signature
    return verified


def _check_shape(body: dict[str, Any]) -> None:
    unknown = set(body) - _CAPCERT_ALLOWED
    if unknown:
        raise Malformed(f"CapCert has unknown fields: {', '.join(sorted(unknown))}")
    missing = _CAPCERT_REQUIRED - set(body)
    if missing:
        raise Malformed(f"CapCert is missing required fields: {', '.join(sorted(missing))}")
    if body.get("v") != CAPCERT_VERSION:
        raise Malformed("unsupported CapCert version")
    if "alg" in body and not isinstance(body["alg"], str):
        raise Malformed("alg must be a string")
    if "issuer_key_id" in body:
        key_id = body["issuer_key_id"]
        if not isinstance(key_id, str) or not key_id:
            raise Malformed("issuer_key_id must be a non-empty string")
    if "subject_alg" in body and not isinstance(body["subject_alg"], str):
        raise Malformed("subject_alg must be a string")
    for field in ("cert_id", "issuer_id", "subject_id", "subject_public_key"):
        if not isinstance(body.get(field), str) or not body[field]:
            raise Malformed(f"CapCert {field} must be a non-empty string")
    load_subject_public_key(body)
    epoch = body.get("epoch")
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise Malformed("CapCert epoch must be a non-negative integer")
    role = body.get("role")
    if not isinstance(role, str) or role not in VALID_ROLES:
        raise Malformed("CapCert role must be 'caller' or 'server'")
    if "anchor" in body:
        if not isinstance(body.get("anchor"), str) or not body["anchor"]:
            raise Malformed("CapCert anchor must be a non-empty string")
        parse_anchor_id(body["anchor"])
    if "issuer_party_id" in body:
        party_id = body.get("issuer_party_id")
        if not isinstance(party_id, str) or not party_id:
            raise Malformed("issuer_party_id must be a non-empty string")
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


def load_capcert_set(
    primary: dict[str, Any],
    backing: list[dict[str, Any]] | None,
    anchor: TrustAnchor | Any,
    now: datetime | None = None,
    *,
    revoked: set[str] | None = None,
    expected_role: str,
    apply_server_policy_to_primary: bool,
) -> list[dict[str, Any]]:
    """Verify a primary CapCert and optional backing CapCerts at startup.

    Backing certificates are checked under their own registered backend. The
    primary must be accepted by the server policy when
    ``apply_server_policy_to_primary`` is set, and otherwise by the server
    policy or any per-tool policy. A require-all server policy demands the
    whole set.
    """
    registry = coerce_registry(anchor)
    if apply_server_policy_to_primary:
        verified_primary = verify_capcert(
            primary,
            anchor,
            now,
            revoked=revoked,
            expected_role=expected_role,
        )
    else:
        verified_primary = verify_capcert(
            primary,
            anchor,
            now,
            revoked=revoked,
            expected_role=expected_role,
            enforce_policy=False,
        )
        anchor_id = capcert_anchor_id(verified_primary)
        if not registry.accepts_anywhere(anchor_id):
            raise AnchorNotAccepted(f"anchor {anchor_id!r} is not accepted")
    verified = [verified_primary]
    for cert in backing or []:
        verified.append(
            verify_capcert(
                cert,
                anchor,
                now,
                revoked=revoked,
                expected_role=expected_role,
                enforce_policy=False,
            )
        )
    require_one_subject(verified)
    anchor_ids = require_distinct_anchors(verified)
    if registry.policy.kind == "require-all" and not registry.policy.coverage_ok(anchor_ids):
        raise AnchorNotAccepted("call is not backed by every required anchor")
    return verified


def server_capcerts_for_call(
    primary: dict[str, Any],
    backing: list[dict[str, Any]] | None,
    anchor: TrustAnchor | Any,
    now: datetime | None,
    *,
    revoked: set[str] | None,
    tool_name: str,
) -> list[dict[str, Any]]:
    """Verify the server CapCerts that authorize one tool call."""
    registry = coerce_registry(anchor)
    policy = registry.policy_for(tool_name)
    if policy.kind == "require-all":
        verified = [
            verify_capcert(
                cert,
                anchor,
                now,
                revoked=revoked,
                expected_role=ROLE_SERVER,
                tool_name=tool_name,
            )
            for cert in [primary, *(backing or [])]
        ]
        require_one_subject(verified)
        anchor_ids = require_distinct_anchors(verified)
        if not policy.coverage_ok(anchor_ids):
            raise AnchorNotAccepted("call is not backed by every required anchor")
        return verified
    return [
        verify_capcert(
            primary,
            anchor,
            now,
            revoked=revoked,
            expected_role=ROLE_SERVER,
            tool_name=tool_name,
        )
    ]


def default_window(now: datetime, *, ttl: timedelta = timedelta(hours=1)) -> tuple[datetime, datetime]:
    now = ensure_utc(now, what="now")
    return now - timedelta(seconds=1), now + ttl
