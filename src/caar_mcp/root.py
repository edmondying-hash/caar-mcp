"""Two-tier issuer keys: an offline root key delegates short-lived issuing keys.

The root signs two documents, both over ``ROOT_SIGNING_PREFIX || JCS(body)``:

* ``caar.issuing-delegation/v1``: one issuing public key, its ``alg`` and
  ``key_id``, the party and epoch, and a validity window. The lifetime is
  capped (``DEFAULT_MAX_DELEGATION_SECONDS``, never above
  ``HARD_MAX_DELEGATION_SECONDS``).
* ``caar.root-revocation/v1``: revokes one issuing key (by ``key_id`` and public key).

The trust document (``caar.ten-trust/v1``) carries the root public key, the
delegations, and the revocations. A verifier pins only the root (``RootKey``).
``verify_trust_document`` returns ``PartyIssuerKey`` values carrying the
delegation window, so ``TenTrustBackend`` enforces CapCert -> delegation ->
root on each verification. Nothing here travels in a hop.

The root ``alg`` is any supported signature algorithm, so a hybrid
``ML-DSA-65-Ed25519`` root uses the same code path.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from caar_mcp.anchor import PartyIssuerKey, TenRelationship, TenTrustBackend
from caar_mcp.canonical import canonicalize
from caar_mcp.errors import DelegationExpired, DelegationInvalid, Malformed, UnsupportedAlg
from caar_mcp.keys import (
    SUPPORTED_ALGS,
    algorithm_of_public_key,
    load_public_key,
    public_key_b64u,
    sign_bytes,
    sign_bytes_async,
    verify_bytes,
)
from caar_mcp.timeutil import ensure_utc, format_time, parse_time, utc_now

DELEGATION_VERSION = "caar.issuing-delegation/v1"
ROOT_REVOCATION_VERSION = "caar.root-revocation/v1"
TRUST_DOCUMENT_VERSION = "caar.ten-trust/v1"
ROOT_SIGNING_PREFIX = b"caar.root-signed/v1\n"
DEFAULT_MAX_DELEGATION_SECONDS = 30 * 86_400
HARD_MAX_DELEGATION_SECONDS = 90 * 86_400

_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_REASON_RE = re.compile(r"[\x20-\x7e]{1,200}")
_DELEGATION_FIELDS = frozenset(
    {
        "v",
        "delegation_id",
        "party_id",
        "epoch",
        "root_key_id",
        "key_id",
        "alg",
        "public_key",
        "not_before",
        "not_after",
        "signature",
    }
)
_REVOCATION_FIELDS = frozenset(
    {"v", "revocation_id", "party_id", "root_key_id", "key_id", "public_key", "revoked_at", "reason", "signature"}
)
_TRUST_FIELDS = frozenset(
    {"v", "party_id", "epoch", "issued_at", "root", "active_key_id", "delegations", "revocations", "signatures"}
)


def _check_id(value: object, what: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise Malformed(f"{what} must be 1-128 characters from [A-Za-z0-9._-]")
    return value


def _check_party(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 128:
        raise Malformed("party_id must be a non-empty string")
    return value


def _check_epoch(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise Malformed("epoch must be a non-negative integer")
    return value


def _check_max(value: int | None) -> int:
    limit = DEFAULT_MAX_DELEGATION_SECONDS if value is None else value
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 60 or limit > HARD_MAX_DELEGATION_SECONDS:
        raise Malformed(f"max delegation lifetime must be 60-{HARD_MAX_DELEGATION_SECONDS} seconds")
    return limit


def _exact(doc: object, fields: frozenset[str], what: str) -> dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise DelegationInvalid(f"{what} must be a JSON object")
    if set(doc.keys()) != fields:
        raise DelegationInvalid(f"{what} has missing or unknown fields")
    return dict(doc)


def _typed_key(public_key: object, alg: object, what: str) -> tuple[str, Any, str]:
    if not isinstance(alg, str) or alg not in SUPPORTED_ALGS:
        raise UnsupportedAlg(f"{what} alg is not supported")
    try:
        key = load_public_key(public_key, alg=alg)  # type: ignore[arg-type]
    except Exception as exc:
        raise Malformed(f"{what} public key does not match its alg") from exc
    if algorithm_of_public_key(key) != alg:
        raise Malformed(f"{what} public key does not match its alg")
    return alg, key, public_key_b64u(key)


@dataclass(frozen=True)
class RootKey:
    """The root public key a verifier pins out of band."""

    key_id: str
    public_key: str
    alg: str
    key: Any = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        _check_id(self.key_id, "root key_id")
        alg, key, canonical = _typed_key(self.public_key, self.alg, "root")
        object.__setattr__(self, "alg", alg)
        object.__setattr__(self, "public_key", canonical)
        object.__setattr__(self, "key", key)

    @classmethod
    def from_json(cls, value: object) -> RootKey:
        if not isinstance(value, Mapping) or not set(value.keys()) <= {"key_id", "alg", "public_key"}:
            raise Malformed("root must be an object with key_id, alg, public_key")
        return cls(value.get("key_id"), value.get("public_key"), value.get("alg"))  # type: ignore[arg-type]

    def to_json(self) -> dict[str, str]:
        return {"key_id": self.key_id, "alg": self.alg, "public_key": self.public_key}


def root_signing_bytes(doc: Mapping[str, Any]) -> bytes:
    """Bytes the root signs: the prefix and the JCS of the document without ``signature``."""
    return ROOT_SIGNING_PREFIX + canonicalize({k: v for k, v in doc.items() if k != "signature"})


def _seconds(value: datetime) -> datetime:
    return ensure_utc(value, what="timestamp").replace(microsecond=0)


def _delegation_body(
    *,
    root_key_id: str,
    party_id: str,
    epoch: int,
    key_id: str,
    public_key: str,
    alg: str,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    lifetime_seconds: int | None = None,
    max_lifetime_seconds: int | None = None,
    delegation_id: str | None = None,
) -> dict[str, Any]:
    alg, _, canonical = _typed_key(public_key, alg, "issuing key")
    start = _seconds(not_before if not_before is not None else utc_now())
    limit = _check_max(max_lifetime_seconds)
    if not_after is not None:
        end = _seconds(not_after)
    else:
        lifetime = limit if lifetime_seconds is None else lifetime_seconds
        if isinstance(lifetime, bool) or not isinstance(lifetime, int) or lifetime <= 0:
            raise Malformed("delegation lifetime must be a positive integer of seconds")
        end = start + timedelta(seconds=lifetime)
    span = (end - start).total_seconds()
    if span <= 0:
        raise Malformed("delegation not_after must be after not_before")
    if span > limit:
        raise Malformed(f"delegation lifetime exceeds {limit} seconds")
    return {
        "v": DELEGATION_VERSION,
        "delegation_id": _check_id(delegation_id or str(uuid.uuid4()), "delegation_id"),
        "party_id": _check_party(party_id),
        "epoch": _check_epoch(epoch),
        "root_key_id": _check_id(root_key_id, "root_key_id"),
        "key_id": _check_id(key_id, "key_id"),
        "alg": alg,
        "public_key": canonical,
        "not_before": format_time(start),
        "not_after": format_time(end),
    }


def sign_delegation(root: object, **options: Any) -> dict[str, Any]:
    """Sign an issuing-key delegation with an in-process root key or sync signer."""
    body = _delegation_body(**options)
    return {**body, "signature": sign_bytes(root, root_signing_bytes(body))}


async def sign_delegation_async(root: object, **options: Any) -> dict[str, Any]:
    """Sign an issuing-key delegation with any ``Signer``, including a KMS-held root."""
    body = _delegation_body(**options)
    return {**body, "signature": await sign_bytes_async(root, root_signing_bytes(body))}


def _revocation_body(
    *,
    root_key_id: str,
    party_id: str,
    key_id: str,
    public_key: str,
    alg: str,
    reason: str,
    revoked_at: datetime | None = None,
    revocation_id: str | None = None,
) -> dict[str, Any]:
    _, _, canonical = _typed_key(public_key, alg, "revoked key")
    if not isinstance(reason, str) or not _REASON_RE.fullmatch(reason):
        raise Malformed("reason must be 1-200 printable ASCII characters")
    return {
        "v": ROOT_REVOCATION_VERSION,
        "revocation_id": _check_id(revocation_id or str(uuid.uuid4()), "revocation_id"),
        "party_id": _check_party(party_id),
        "root_key_id": _check_id(root_key_id, "root_key_id"),
        "key_id": _check_id(key_id, "key_id"),
        "public_key": canonical,
        "revoked_at": format_time(revoked_at if revoked_at is not None else utc_now()),
        "reason": reason,
    }


def sign_root_revocation(root: object, **options: Any) -> dict[str, Any]:
    body = _revocation_body(**options)
    return {**body, "signature": sign_bytes(root, root_signing_bytes(body))}


async def sign_root_revocation_async(root: object, **options: Any) -> dict[str, Any]:
    body = _revocation_body(**options)
    return {**body, "signature": await sign_bytes_async(root, root_signing_bytes(body))}


@dataclass(frozen=True)
class VerifiedDelegation:
    delegation_id: str
    party_id: str
    epoch: int
    key_id: str
    alg: str
    public_key: str
    not_before: datetime
    not_after: datetime
    document: Mapping[str, Any]


@dataclass(frozen=True)
class VerifiedRootRevocation:
    revocation_id: str
    party_id: str
    key_id: str
    public_key: str
    revoked_at: datetime
    reason: str
    document: Mapping[str, Any]


def _verify_root_signature(root: RootKey, record: Mapping[str, Any]) -> None:
    if record.get("root_key_id") != root.key_id:
        raise DelegationInvalid("document names a different root key")
    signature = record.get("signature")
    if not isinstance(signature, str):
        raise DelegationInvalid("root signature is missing")
    body = {key: value for key, value in record.items() if key != "signature"}
    try:
        verify_bytes(root.key, signature, root_signing_bytes(body), kind="root")
    except Exception as exc:
        raise DelegationInvalid("root signature did not verify under the pinned root key") from exc


def verify_delegation(
    doc: object,
    root: RootKey,
    *,
    now: datetime | None = None,
    max_lifetime_seconds: int | None = None,
    party_id: str | None = None,
    epoch: int | None = None,
) -> VerifiedDelegation:
    """Verify one delegation under the pinned root."""
    if not isinstance(root, RootKey):
        raise Malformed("root must be a RootKey")
    record = _exact(doc, _DELEGATION_FIELDS, "delegation")
    if record["v"] != DELEGATION_VERSION:
        raise DelegationInvalid("delegation version is not supported")
    _verify_root_signature(root, record)
    try:
        _check_id(record["delegation_id"], "delegation_id")
        party = _check_party(record["party_id"])
        doc_epoch = _check_epoch(record["epoch"])
        key_id = _check_id(record["key_id"], "key_id")
        alg, _, canonical = _typed_key(record["public_key"], record["alg"], "issuing key")
        not_before = parse_time(record["not_before"], what="not_before")
        not_after = parse_time(record["not_after"], what="not_after")
    except Exception as exc:
        raise DelegationInvalid(f"delegation is malformed: {exc}") from exc
    if canonical != record["public_key"]:
        raise DelegationInvalid("delegation public key is not canonical")
    limit = _check_max(max_lifetime_seconds)
    span = (not_after - not_before).total_seconds()
    if span <= 0:
        raise DelegationInvalid("delegation not_after must be after not_before")
    if span > limit:
        raise DelegationInvalid(f"delegation lifetime exceeds the {limit}-second cap")
    if party_id is not None and party != party_id:
        raise DelegationInvalid("delegation names a different party")
    if epoch is not None and doc_epoch != epoch:
        raise DelegationInvalid("delegation names a different epoch")
    if now is not None:
        current = ensure_utc(now, what="now")
        if current < not_before:
            raise DelegationExpired("issuer key delegation is not yet valid")
        if current >= not_after:
            raise DelegationExpired("issuer key delegation has expired")
    return VerifiedDelegation(
        delegation_id=record["delegation_id"],
        party_id=party,
        epoch=doc_epoch,
        key_id=key_id,
        alg=alg,
        public_key=canonical,
        not_before=not_before,
        not_after=not_after,
        document=record,
    )


def verify_root_revocation(doc: object, root: RootKey, *, party_id: str | None = None) -> VerifiedRootRevocation:
    """Verify one root-signed revocation under the pinned root."""
    if not isinstance(root, RootKey):
        raise Malformed("root must be a RootKey")
    record = _exact(doc, _REVOCATION_FIELDS, "root revocation")
    if record["v"] != ROOT_REVOCATION_VERSION:
        raise DelegationInvalid("root revocation version is not supported")
    _verify_root_signature(root, record)
    try:
        _check_id(record["revocation_id"], "revocation_id")
        party = _check_party(record["party_id"])
        _check_id(record["key_id"], "key_id")
        if not isinstance(record["public_key"], str) or not record["public_key"]:
            raise Malformed("public_key must be a string")
        revoked_at = parse_time(record["revoked_at"], what="revoked_at")
        if not isinstance(record["reason"], str) or not _REASON_RE.fullmatch(record["reason"]):
            raise Malformed("reason must be 1-200 printable ASCII characters")
    except Exception as exc:
        raise DelegationInvalid(f"root revocation is malformed: {exc}") from exc
    if party_id is not None and party != party_id:
        raise DelegationInvalid("root revocation names a different party")
    return VerifiedRootRevocation(
        revocation_id=record["revocation_id"],
        party_id=party,
        key_id=record["key_id"],
        public_key=record["public_key"],
        revoked_at=revoked_at,
        reason=record["reason"],
        document=record,
    )


def revocation_covers(revocation: VerifiedRootRevocation, key_id: str, public_key: str) -> bool:
    return revocation.key_id == key_id or revocation.public_key == public_key


@dataclass(frozen=True)
class VerifiedTrustDocument:
    party_id: str
    epoch: int
    active_key_id: str
    issued_at: datetime
    root: RootKey
    delegations: tuple[VerifiedDelegation, ...]
    revocations: tuple[VerifiedRootRevocation, ...]
    parties: tuple[PartyIssuerKey, ...]


def _merge_windows(items: Sequence[VerifiedDelegation], now: datetime) -> tuple[datetime, datetime]:
    chains: list[list[datetime]] = []
    for item in sorted(items, key=lambda entry: entry.not_before):
        if chains and item.not_before <= chains[-1][1]:
            if item.not_after > chains[-1][1]:
                chains[-1][1] = item.not_after
        else:
            chains.append([item.not_before, item.not_after])
    for start, end in chains:
        if start <= now < end:
            return start, end
    for start, end in chains:
        if start > now:
            return start, end
    return chains[-1][0], chains[-1][1]


def verify_trust_document(
    doc: object,
    root: RootKey,
    *,
    now: datetime | None = None,
    max_lifetime_seconds: int | None = None,
    party_id: str | None = None,
) -> VerifiedTrustDocument:
    """Verify a ``caar.ten-trust/v1`` document against the pinned root.

    Every delegation and revocation must verify under ``root``. Document
    ``signatures`` (issuing keys over the document without ``signatures``)
    are checked when present. Expired or revoked keys are kept and flagged.
    """
    if not isinstance(root, RootKey):
        raise Malformed("root must be a RootKey")
    record = _exact(doc, _TRUST_FIELDS, "trust document")
    if record["v"] != TRUST_DOCUMENT_VERSION:
        raise DelegationInvalid("trust document version is not supported")
    try:
        party = _check_party(record["party_id"])
        doc_epoch = _check_epoch(record["epoch"])
        issued_at = parse_time(record["issued_at"], what="issued_at")
        active_key_id = _check_id(record["active_key_id"], "active_key_id")
    except Exception as exc:
        raise DelegationInvalid(f"trust document is malformed: {exc}") from exc
    if party_id is not None and party != party_id:
        raise DelegationInvalid("trust document names a different party")
    try:
        published = RootKey.from_json(record["root"])
    except Exception as exc:
        raise DelegationInvalid("trust document root is malformed") from exc
    if (published.key_id, published.alg, published.public_key) != (root.key_id, root.alg, root.public_key):
        raise DelegationInvalid("trust document root does not match the pinned root")
    delegations_raw = record["delegations"]
    revocations_raw = record["revocations"]
    signatures = record["signatures"]
    if not isinstance(delegations_raw, list) or not 1 <= len(delegations_raw) <= 64:
        raise DelegationInvalid("trust document must carry 1-64 delegations")
    if not isinstance(revocations_raw, list) or len(revocations_raw) > 256:
        raise DelegationInvalid("trust document revocations must be a list of at most 256")
    if not isinstance(signatures, list) or len(signatures) > 16:
        raise DelegationInvalid("trust document signatures must be a list of at most 16")
    delegations = tuple(
        verify_delegation(item, root, max_lifetime_seconds=max_lifetime_seconds, party_id=party, epoch=doc_epoch)
        for item in delegations_raw
    )
    revocations = tuple(verify_root_revocation(item, root, party_id=party) for item in revocations_raw)
    by_key: dict[str, list[VerifiedDelegation]] = {}
    for item in delegations:
        group = by_key.setdefault(item.key_id, [])
        if group and (group[0].public_key != item.public_key or group[0].alg != item.alg):
            raise DelegationInvalid(f"delegations for key_id {item.key_id!r} name different keys")
        group.append(item)
    current = ensure_utc(now if now is not None else datetime.now(timezone.utc), what="now")
    parties: list[PartyIssuerKey] = []
    for key_id in sorted(by_key):
        group = by_key[key_id]
        start, end = _merge_windows(group, current)
        revoked = any(revocation_covers(rev, key_id, group[0].public_key) for rev in revocations)
        parties.append(
            PartyIssuerKey(
                party,
                group[0].public_key,
                doc_epoch,
                alg=group[0].alg,
                key_id=key_id,
                revoked=revoked,
                not_before=start,
                not_after=end,
            )
        )
    if active_key_id not in by_key:
        raise DelegationInvalid("active_key_id has no delegation")
    signed_body = {key: value for key, value in record.items() if key != "signatures"}
    signed_bytes = canonicalize(signed_body)
    for item in signatures:
        if not isinstance(item, Mapping):
            raise DelegationInvalid("trust document signature is malformed")
        key = next((party_key for party_key in parties if party_key.key_id == item.get("key_id")), None)
        if key is None or item.get("alg") != key.alg or not isinstance(item.get("signature"), str):
            raise DelegationInvalid("trust document is signed by a key with no delegation")
        try:
            verify_bytes(load_public_key(key.public_key, alg=key.alg), item["signature"], signed_bytes, kind="root")
        except Exception as exc:
            raise DelegationInvalid("trust document signature did not verify") from exc
    return VerifiedTrustDocument(
        party_id=party,
        epoch=doc_epoch,
        active_key_id=active_key_id,
        issued_at=issued_at,
        root=root,
        delegations=delegations,
        revocations=revocations,
        parties=tuple(parties),
    )


def rooted_ten_backend(
    doc: object,
    root: RootKey,
    *,
    now: datetime | None = None,
    max_lifetime_seconds: int | None = None,
    party_id: str | None = None,
    relationships: Sequence[TenRelationship] | None = None,
) -> TenTrustBackend:
    """A ``TenTrustBackend`` over the delegated keys of a verified trust document."""
    verified = verify_trust_document(
        doc, root, now=now, max_lifetime_seconds=max_lifetime_seconds, party_id=party_id
    )
    return TenTrustBackend(parties=list(verified.parties), relationships=relationships)
